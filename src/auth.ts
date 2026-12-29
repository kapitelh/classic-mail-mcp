import { OAuthProxy, OAuthProxyError, type AuthorizationParams } from 'fastmcp/auth';
import type { FastMCP } from 'fastmcp';
import type { IncomingMessage } from 'node:http';
import type { Database } from './store.js';
import type { Secrets } from './config.js';
import { FirestoreTokenStore, digest, rateLimit } from './store.js';
import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { SignJWT, jwtVerify, decodeJwt } from 'jose';

export type Session = { email: string; sub: string };
export const SCOPES = ['openid', 'email'];
export const CHATGPT_CALLBACK = 'https://chatgpt.com/connector_platform_oauth_redirect';
/** Shared by claude.ai on the web, Desktop, mobile and Cowork. Claude Code uses a loopback callback. */
export const CLAUDE_CALLBACK = 'https://claude.ai/api/mcp/auth_callback';
const HOSTED_CALLBACKS: readonly string[] = [CHATGPT_CALLBACK, CLAUDE_CALLBACK];
const CALLBACK_HINT = 'Use the ChatGPT, Claude or a native loopback callback';
/** How long a rotated refresh token still returns the tokens it was exchanged for. */
export const REFRESH_REPLAY_SECONDS = 120;

/** Native Codex and Claude Code return to a temporary loopback listener, never an arbitrary web host. */
export function isAllowedCallback(uri: unknown): uri is string {
  if (typeof uri !== 'string') return false;
  if (HOSTED_CALLBACKS.includes(uri)) return true;
  const match =
    /^http:\/\/(?:127\.0\.0\.1|localhost):([1-9]\d{0,4})\/callback(?:\/[A-Za-z0-9_-]{1,128})?$/.exec(
      uri,
    );
  return Boolean(match && Number(match[1]) <= 65535);
}

export function createProxy(
  baseUrl: string,
  secrets: Secrets,
  db: Database,
  refreshTokenDays = 180,
) {
  return new OAuthProxy({
    baseUrl,
    upstreamAuthorizationEndpoint: 'https://accounts.google.com/o/oauth2/v2/auth',
    upstreamTokenEndpoint: 'https://oauth2.googleapis.com/token',
    upstreamClientId: secrets.googleClientId,
    upstreamClientSecret: secrets.googleClientSecret,
    upstreamTokenEndpointAuthMethod: 'client_secret_post',
    // Generate an independent upstream challenge/verifier pair. In FastMCP,
    // forwardPkce:true omits the Google challenge but still sends a verifier.
    forwardPkce: false,
    allowPlainPkce: false,
    consentRequired: true,
    authorizationResponseIss: true,
    enableCimd: false,
    // Globs only support transport matching. Routes below enforce the exact native shape
    // before registration/authorization; registered redirect URIs remain exact-match bound.
    allowedRedirectUriPatterns: [
      ...HOSTED_CALLBACKS,
      'http://127.0.0.1:*/callback*',
      'http://localhost:*/callback*',
    ],
    extraAuthorizationParams: { access_type: 'offline', prompt: 'consent' },
    accessTokenTtl: 900,
    // Sliding: every refresh issues a new token with the full lifetime.
    refreshTokenTtl: refreshTokenDays * 24 * 3600,
    authorizationCodeTtl: 120,
    jwtSigningKey: secrets.jwtSigningKey,
    encryptionKey: secrets.encryptionKey,
    consentSigningKey: secrets.consentSigningKey,
    customClaimsPassthrough: false,
    tokenStorage: new FirestoreTokenStore(db),
    scopes: SCOPES,
  });
}

export function allowIdentity(identity: unknown, allowedEmails: string[]): Session {
  const u = identity as { email?: unknown; email_verified?: unknown; sub?: unknown };
  if (
    !u ||
    u.email_verified !== true ||
    typeof u.email !== 'string' ||
    typeof u.sub !== 'string' ||
    !allowedEmails.map((x) => x.toLowerCase()).includes(u.email.toLowerCase())
  )
    throw new Error('Access denied');
  return { email: u.email.toLowerCase(), sub: u.sub };
}

export function authenticate(proxy: OAuthProxy, secrets: Secrets, db: Database, baseUrl: string) {
  return async (req: IncomingMessage): Promise<Session | undefined> => {
    const header = req.headers.authorization;
    if (!header?.startsWith('Bearer ') || header.length > 16000) return undefined;
    let stage = 'token_verification';
    const denied = () => {
      console.info(JSON.stringify({ event: 'mcp_auth_rejected', stage }));
      return undefined;
    };
    // A 401 makes clients discard a valid sign-in, so temporary problems must not produce one.
    const unavailable = (status: 429 | 503, retryAfter: number) => {
      console.info(JSON.stringify({ event: 'mcp_auth_unavailable', stage, status }));
      return new Response(JSON.stringify({ error: 'temporarily_unavailable' }), {
        status,
        headers: { 'Content-Type': 'application/json', 'Retry-After': String(retryAfter) },
      });
    };
    try {
      const { payload } = await jwtVerify(
        header.slice(7),
        new TextEncoder().encode(secrets.jwtSigningKey),
        {
          algorithms: ['HS256'],
          issuer: baseUrl,
          audience: baseUrl,
          requiredClaims: ['exp', 'iat', 'jti', 'scope', 'token_use'],
        },
      );
      if (payload.token_use !== 'access') return denied();
      // FastMCP JWTs use arrays; other compatible issuers use space-separated strings.
      // Google may return the canonical userinfo.email URL for the requested email scope.
      stage = 'identity_scopes';
      const scopes = typeof payload.scope === 'string' ? payload.scope.split(/\s+/) : payload.scope;
      if (!Array.isArray(scopes) || !scopes.every((s) => typeof s === 'string')) return denied();
      const identityScopes = new Set(
        scopes.map((s) => (s === 'https://www.googleapis.com/auth/userinfo.email' ? 'email' : s)),
      );
      if (!SCOPES.every((s) => identityScopes.has(s))) return denied();
      stage = 'token_kind';
      const issued = await new FirestoreTokenStore(db)
        .get('issued-access:' + header.slice(7))
        .catch(() => {
          throw unavailable(503, 5);
        });
      if (!issued) return denied();
      stage = 'token_mapping';
      const tokens = await proxy.loadUpstreamTokens(header.slice(7));
      if (!tokens) return denied();
      // Google userinfo validates the upstream token. Never trust decoded, unverified ID-token claims.
      stage = 'google_identity';
      const response = await fetch('https://openidconnect.googleapis.com/v1/userinfo', {
        headers: { Authorization: `Bearer ${tokens.accessToken}` },
        signal: AbortSignal.timeout(8000),
        redirect: 'error',
      }).catch(() => {
        throw unavailable(503, 5);
      });
      if (response.status === 429 || response.status >= 500) throw unavailable(503, 5);
      if (!response.ok) return denied();
      stage = 'owner_allowlist';
      const session = allowIdentity(await response.json(), secrets.allowedEmails);
      stage = 'rate_limit';
      await rateLimit(db, session.sub, 'mcp', 120, 60).catch(() => {
        throw unavailable(429, 60);
      });
      return session;
    } catch (e) {
      // The HTTP transport answers a thrown Response verbatim.
      if (e instanceof Response) throw e;
      return denied();
    }
  };
}

export function validateOAuthRequest(params: URLSearchParams, baseUrl: string, authorize: boolean) {
  if (
    authorize &&
    (params.getAll('redirect_uri').length !== 1 || !isAllowedCallback(params.get('redirect_uri')))
  )
    throw new OAuthProxyError('invalid_redirect_uri', CALLBACK_HINT);
  const resources = params.getAll('resource');
  // Clients built on the MCP SDK send the canonical origin with a trailing slash; some send the endpoint.
  const accepted = [baseUrl, baseUrl + '/', baseUrl + '/mcp'];
  if (resources.some((x) => !accepted.includes(x)) || resources.length > 1)
    throw new OAuthProxyError('invalid_target', 'Resource does not match this server');
  const scope = params.get('scope');
  if (scope && scope.split(' ').some((s) => !SCOPES.includes(s)))
    throw new OAuthProxyError('invalid_scope', 'Unsupported scope');
  if (
    authorize &&
    (params.get('code_challenge_method') !== 'S256' ||
      !/^[A-Za-z0-9_-]{43}$/.test(params.get('code_challenge') ?? ''))
  )
    throw new OAuthProxyError('invalid_request', 'S256 PKCE is required');
}

/** Reject ambiguous credentials before any authorization code or token is consumed. */
export function tokenCredentials(params: URLSearchParams, authorization?: string) {
  for (const name of [
    'client_id',
    'client_secret',
    'grant_type',
    'code',
    'code_verifier',
    'refresh_token',
    'redirect_uri',
    'scope',
  ]) {
    if (params.getAll(name).length > 1)
      throw new OAuthProxyError('invalid_request', 'Duplicate OAuth parameter');
  }
  let client_id = params.get('client_id') ?? '';
  let client_secret = params.get('client_secret') ?? undefined;
  if (authorization !== undefined) {
    if (params.has('client_id') || params.has('client_secret'))
      throw new OAuthProxyError('invalid_request', 'Use one client authentication method');
    const match = /^Basic ([A-Za-z0-9+/]+={0,2})$/i.exec(authorization);
    if (!match) throw new OAuthProxyError('invalid_client', 'Invalid client authentication');
    try {
      const decoded = new TextDecoder('utf-8', { fatal: true }).decode(
        Buffer.from(match[1], 'base64'),
      );
      const separator = decoded.indexOf(':');
      if (separator < 1) throw Error();
      client_id = decodeURIComponent(decoded.slice(0, separator).replace(/\+/g, ' '));
      client_secret = decodeURIComponent(decoded.slice(separator + 1).replace(/\+/g, ' '));
    } catch {
      throw new OAuthProxyError('invalid_client', 'Invalid client authentication');
    }
  }
  if (!client_id) throw new OAuthProxyError('invalid_client', 'Client ID is required');
  return { client_id, client_secret };
}

/** Use the library's OAuth implementation, preserving cookies and HTTP headers through Cloud Run. */
export function authRoutes(
  server: FastMCP<Session>,
  proxy: OAuthProxy,
  baseUrl: string,
  db: Database,
  consentKey: string,
  accessMode: 'read-only' | 'read-write' = 'read-write',
) {
  const app = server.getApp();
  type Context = Parameters<Parameters<typeof app.onError>[0]>[1];
  // Clients drop the whole sign-in on a 400 from the token endpoint, so outages answer 503 there.
  const oauthFailure = (c: Context, e: unknown) => {
    const body = e instanceof OAuthProxyError ? e.toJSON() : { error: 'server_error' };
    const outage = c.req.path === '/oauth/token' && body.error === 'server_error';
    if (outage) c.header('Retry-After', '5');
    return c.json(body, outage ? 503 : 400);
  };
  app.onError((e, c) => oauthFailure(c, e));
  const signingKey = new TextEncoder().encode(consentKey);
  const codeBindings = new FirestoreTokenStore(db);
  const cookieName = '__Host-classic_mail_oauth';
  async function rememberTokens(
    tokens: { access_token: string; refresh_token?: string },
    clientId: string,
  ) {
    for (const [kind, token] of [
      ['access', tokens.access_token],
      ['refresh', tokens.refresh_token],
    ]) {
      if (!token) continue;
      const payload = decodeJwt(token),
        ttl = Number(payload.exp) - Math.floor(Date.now() / 1000);
      if (!Number.isFinite(ttl) || ttl <= 0)
        throw new OAuthProxyError('server_error', 'Invalid token expiration');
      await codeBindings.save('issued-' + kind + ':' + token, { clientId }, ttl);
    }
  }
  /** Keyed by the presented token itself: the database alone can neither find nor decrypt an entry. */
  const replayCipherKey = (token: string) =>
    createHash('sha256')
      .update('refresh-replay-key:' + token)
      .digest();
  async function rememberRotation(
    token: string,
    clientId: string,
    clientSecret: string | undefined,
    tokens: object,
  ) {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', replayCipherKey(token), iv);
    const sealed = Buffer.concat([
      cipher.update(JSON.stringify({ tokens, issuedAt: Date.now() }), 'utf8'),
      cipher.final(),
    ]);
    await codeBindings.save(
      'rotated-refresh:' + token,
      {
        clientId,
        clientSecretHash: digest(clientSecret ?? ''),
        iv: iv.toString('base64'),
        tag: cipher.getAuthTag().toString('base64'),
        sealed: sealed.toString('base64'),
      },
      REFRESH_REPLAY_SECONDS,
    );
  }
  /**
   * A client whose first response was lost (for example during a cold start) retries with the token
   * it still holds. Without this window that retry would end the sign-in permanently.
   */
  async function replayRotation(token: string, clientId: string, clientSecret?: string) {
    const record = (await codeBindings.get('rotated-refresh:' + token)) as {
      clientId: string;
      clientSecretHash: string;
      iv: string;
      tag: string;
      sealed: string;
    } | null;
    if (!record || record.clientId !== clientId) return null;
    if (record.clientSecretHash !== digest(clientSecret ?? ''))
      throw new OAuthProxyError('invalid_client', 'Client authentication failed');
    const decipher = createDecipheriv(
      'aes-256-gcm',
      replayCipherKey(token),
      Buffer.from(record.iv, 'base64'),
    );
    decipher.setAuthTag(Buffer.from(record.tag, 'base64'));
    const { tokens, issuedAt } = JSON.parse(
      Buffer.concat([
        decipher.update(Buffer.from(record.sealed, 'base64')),
        decipher.final(),
      ]).toString('utf8'),
    ) as { tokens: { expires_in: number }; issuedAt: number };
    const elapsed = Math.ceil((Date.now() - issuedAt) / 1000);
    return { ...tokens, expires_in: Math.max(1, tokens.expires_in - elapsed) };
  }
  async function binding(req: Request, transaction: string | null) {
    const cookie = req.headers
      .get('cookie')
      ?.split(';')
      .map((x) => x.trim())
      .find((x) => x.startsWith(cookieName + '='))
      ?.slice(cookieName.length + 1);
    if (!cookie || !transaction)
      throw new OAuthProxyError('invalid_request', 'Restart sign-in in this browser');
    try {
      const { payload } = await jwtVerify(cookie, signingKey, {
        algorithms: ['HS256'],
        issuer: baseUrl,
        audience: 'oauth-browser',
      });
      if (payload.transaction !== transaction) throw new Error('Mismatch');
      return payload;
    } catch {
      throw new OAuthProxyError('invalid_request', 'Browser binding mismatch; restart sign-in');
    }
  }
  app.use('/oauth/*', async (c, next) => {
    c.header('Cache-Control', 'no-store');
    c.header('Pragma', 'no-cache');
    c.header('Referrer-Policy', 'same-origin');
    c.header('X-Content-Type-Options', 'nosniff');
    try {
      await next();
    } catch (e) {
      return oauthFailure(c, e);
    }
  });
  app.post('/oauth/register', async (c) => {
    await rateLimit(db, 'public', 'dcr', 20, 3600);
    const body = await c.req.json();
    if (
      !Array.isArray(body.redirect_uris) ||
      body.redirect_uris.length < 1 ||
      body.redirect_uris.length > 5 ||
      !body.redirect_uris.every(isAllowedCallback)
    )
      return c.json(
        {
          error: 'invalid_redirect_uri',
          error_description: CALLBACK_HINT,
        },
        400,
      );
    // No caller-controlled remote logos/links on the consent page.
    const request = {
      redirect_uris: body.redirect_uris,
      client_name: 'Classic Mail MCP',
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: body.token_endpoint_auth_method ?? 'none',
      scope: SCOPES.join(' '),
    };
    if (
      !['none', 'client_secret_post', 'client_secret_basic'].includes(
        request.token_endpoint_auth_method,
      )
    )
      return c.json({ error: 'invalid_client_metadata' }, 400);
    return c.json(await proxy.registerClient(request), 201);
  });
  app.get('/oauth/authorize', async (c) => {
    const params = new URL(c.req.url).searchParams;
    validateOAuthRequest(params, baseUrl, true);
    await rateLimit(db, 'public', 'authorize', 100, 3600);
    const response = await proxy.authorize(
      Object.fromEntries(params) as unknown as AuthorizationParams,
    );
    const body = await response.text();
    const transaction = body.match(/name="transaction_id" value="([^"]+)"/)?.[1];
    if (!transaction) throw new OAuthProxyError('server_error', 'Consent transaction missing');
    const cookie = await new SignJWT({
      transaction,
      redirectUri: params.get('redirect_uri'),
      clientId: params.get('client_id'),
      challenge: params.get('code_challenge'),
    })
      .setProtectedHeader({ alg: 'HS256' })
      .setIssuer(baseUrl)
      .setAudience('oauth-browser')
      .setIssuedAt()
      .setExpirationTime('10m')
      .sign(signingKey);
    const headers = new Headers(response.headers);
    headers.set('Referrer-Policy', 'same-origin');
    headers.set(
      'Set-Cookie',
      `${cookieName}=${cookie}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=600`,
    );
    // Make the actual mail permissions explicit; identity scopes alone do not describe tool powers.
    const permissions =
      accessMode === 'read-write'
        ? 'Read mail and attachments, send replies and forwards, manage drafts and folders, and delete messages when you explicitly authorize the action.'
        : 'Read mail and attachments and check connections. Sending, deletion and other write tools are disabled.';
    const consent = body.replace(
      '<h3>This will allow the app to:</h3>',
      '<h3>Access to all configured mailboxes</h3><p>' +
        permissions +
        ' This instance belongs to one operator. Continue only if you trust this client.</p><h3>Google sign-in permissions:</h3>',
    );
    return new Response(consent, { status: response.status, headers });
  });
  app.get('/oauth/callback', async (c) => {
    const bound = await binding(c.req.raw, new URL(c.req.url).searchParams.get('state'));
    const response = await proxy.handleCallback(c.req.raw);
    const location = response.headers.get('location');
    if (location) {
      const callback = new URL(location),
        code = callback.searchParams.get('code');
      if (code) {
        if (
          callback.origin + callback.pathname !== bound.redirectUri ||
          !isAllowedCallback(bound.redirectUri)
        )
          throw new OAuthProxyError('invalid_grant', 'Callback binding mismatch');
        // Extra binding is needed because the library does not check redirect_uri at exchange.
        // Only non-secret metadata is stored here; the document key hashes the authorization code.
        await codeBindings.save(
          'callback-binding:' + code,
          { redirectUri: bound.redirectUri, clientId: bound.clientId, challenge: bound.challenge },
          120,
        );
      }
    }
    response.headers.set(
      'Set-Cookie',
      `${cookieName}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`,
    );
    return response;
  });
  app.post('/oauth/consent', async (c) => {
    if (c.req.header('origin') !== baseUrl)
      throw new OAuthProxyError('invalid_request', 'Invalid consent origin');
    const form = await c.req.raw.clone().formData();
    await binding(c.req.raw, form.get('transaction_id') as string | null);
    return proxy.handleConsent(c.req.raw);
  });
  app.post('/oauth/token', async (c) => {
    const params = new URLSearchParams(await c.req.text());
    validateOAuthRequest(params, baseUrl, false);
    const { client_id, client_secret } = tokenCredentials(params, c.req.header('authorization'));
    const grant = params.get('grant_type');
    if (grant === 'authorization_code') {
      const code = params.get('code') ?? '',
        verifier = params.get('code_verifier') ?? '';
      const bound = (await codeBindings.get('callback-binding:' + code)) as {
        redirectUri: string;
        clientId: string;
        challenge: string;
      } | null;
      if (
        !bound ||
        bound.clientId !== client_id ||
        params.getAll('redirect_uri').length !== 1 ||
        bound.redirectUri !== params.get('redirect_uri') ||
        !/^[A-Za-z0-9._~-]{43,128}$/.test(verifier) ||
        createHash('sha256').update(verifier).digest('base64url') !== bound.challenge
      )
        throw new OAuthProxyError('invalid_grant', 'Authorization code binding or PKCE mismatch');
      const tokens = await proxy.exchangeAuthorizationCode({
        client_id,
        client_secret,
        grant_type: grant,
        code,
        redirect_uri: bound.redirectUri,
        code_verifier: verifier,
      });
      await rememberTokens(tokens, client_id);
      await codeBindings.delete('callback-binding:' + code);
      return c.json(tokens);
    }
    if (grant === 'refresh_token') {
      const token = params.get('refresh_token') ?? '';
      const record = (await codeBindings.get('issued-refresh:' + token)) as {
        clientId: string;
      } | null;
      if (!record) {
        const replayed = token && (await replayRotation(token, client_id, client_secret));
        if (replayed) return c.json(replayed);
      }
      if (!record || record.clientId !== client_id)
        throw new OAuthProxyError('invalid_grant', 'Refresh token binding mismatch');
      // The library atomically consumes its mapping, so concurrent requests rotate only once.
      let tokens;
      try {
        tokens = await proxy.exchangeRefreshToken({
          client_id,
          client_secret,
          grant_type: grant,
          refresh_token: token,
          scope: params.get('scope') ?? undefined,
        });
      } catch (e) {
        if (!(e instanceof OAuthProxyError) || !/already used/.test(e.description ?? '')) throw e;
        // A parallel request is rotating this token right now: hand out its result.
        for (let attempt = 0; attempt < 40; attempt++) {
          const replayed = await replayRotation(token, client_id, client_secret);
          if (replayed) return c.json(replayed);
          await delay(200);
        }
        throw e;
      }
      await rememberTokens(tokens, client_id);
      await rememberRotation(token, client_id, client_secret, tokens);
      await codeBindings.delete('issued-refresh:' + token);
      return c.json(tokens);
    }
    return c.json({ error: 'unsupported_grant_type' }, 400);
  });
}
