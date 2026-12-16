/**
 * Interactive OAuth 2.1 CIMD + PKCE (S256) and RFC 8628 Device Authorization
 * Grant token acquisition helper for Streamable HTTP MCP endpoints.
 *
 * Enforces MCP 2026-07-28 security invariants:
 *  - Requires AS metadata `code_challenge_methods_supported` to include `"S256"`.
 *  - Refuses non-loopback plain `http://` OAuth endpoints unless explicitly opted in.
 *  - Sends RFC 8707 `resource` on authorization, device, and token requests.
 *  - Validates callback `state` in constant time and enforces RFC 9207 `iss`.
 *  - Redacts all secrets (tokens, verifier, codes, client_secret) from errors/notes.
 */
import * as crypto from 'node:crypto';
import * as http from 'node:http';
import * as net from 'node:net';
import { spawn } from 'node:child_process';
import { setTimeout as waitForMs } from 'node:timers/promises';
import { isLoopbackHost } from './config-utils';
import { redactSecretsInText } from './security';
import { isPlainObject } from './schema-dialect';
import { parseWwwAuthenticateChallenges, ProbeError } from './probe';

export type OAuthLoginFlow = 'auto' | 'browser' | 'device';

export interface PkcePair {
  codeVerifier: string;
  codeChallenge: string;
  method: 'S256';
}

export interface DiscoverForLoginOptions {
  timeoutMs?: number;
  allowInsecureHttp?: boolean;
  /** Optional WWW-Authenticate headers already observed from an HTTP 401/403 probe. */
  wwwAuthenticate?: string[];
}

export interface OAuthLoginDiscoveryResult {
  issuer: string;
  asMetadata: Record<string, unknown>;
  asMetadataUrl: string;
  resource: string;
  prmUrl?: string;
  challengedScopes: string[];
  supportedScopes: string[];
  notes: string[];
}

export interface OAuthLoginOptions {
  mcpUrl: string;
  clientId: string;
  clientSecret?: string;
  flow?: OAuthLoginFlow;
  scopes?: string[];
  resource?: string;
  asMetadata?: Record<string, unknown>;
  issuer?: string;
  timeoutMs?: number;
  redirectPort?: number;
  allowInsecureHttp?: boolean;
  openBrowser?: (url: string) => void | Promise<void>;
  onStatus?: (message: string) => void;
  pollIntervalMs?: number;
}

export interface OAuthLoginResult {
  accessToken: string;
  tokenType: string;
  scope?: string;
  expiresIn?: number;
  flowUsed: 'browser' | 'device';
  secrets: string[];
  notes: string[];
}

const DEFAULT_INTERACTIVE_TIMEOUT_MS = 120_000;
const DEFAULT_DISCOVERY_TIMEOUT_MS = 10_000;
const DEFAULT_DEVICE_INTERVAL_SEC = 5;
const RFC8628_SLOW_DOWN_INCREMENT_MS = 5_000;
const DEVICE_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:device_code';

/**
 * Generate an RFC 7636 PKCE verifier (32 random bytes, base64url) and its
 * SHA-256 base64url challenge (`S256`).
 */
export function generatePkcePair(): PkcePair {
  const codeVerifier = crypto.randomBytes(32).toString('base64url');
  const codeChallenge = crypto
    .createHash('sha256')
    .update(codeVerifier, 'ascii')
    .digest('base64url');
  return { codeVerifier, codeChallenge, method: 'S256' };
}

/** Generate an opaque, high-entropy OAuth `state` nonce (base64url). */
export function generateOAuthState(): string {
  return crypto.randomBytes(24).toString('base64url');
}

function constantTimeEqual(left: string, right: string): boolean {
  const a = Buffer.from(left, 'utf8');
  const b = Buffer.from(right, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function asNonEmptyString(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function normalizeScopeList(raw?: string[]): string[] {
  if (!raw || raw.length === 0) return [];
  const seen = new Set<string>();
  for (const item of raw) {
    for (const tok of item.trim().split(/\s+/)) {
      if (tok) seen.add(tok);
    }
  }
  return [...seen];
}

function recordSecret(secrets: Set<string>, value: unknown): void {
  if (typeof value === 'string' && value.length >= 4) {
    secrets.add(value);
  }
}

function redactFail(message: string, secrets: Iterable<string>): never {
  throw new ProbeError(redactSecretsInText(message, secrets));
}

function isMatchingResourceUri(declaredResource: string, mcpUrl: URL): boolean {
  let parsed: URL;
  try {
    parsed = new URL(declaredResource);
  } catch {
    return false;
  }
  if (parsed.origin !== mcpUrl.origin) return false;
  const trimSlash = (u: URL) => u.origin + u.pathname.replace(/\/+$/, '');
  const resPath = trimSlash(parsed);
  const mcpPath = trimSlash(mcpUrl);
  return resPath === mcpPath || resPath === mcpUrl.origin || mcpPath.startsWith(`${resPath}/`);
}

function canonicalizeResourceUri(rawUrl: string, stripFragment: boolean): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new ProbeError(`Invalid OAuth resource URL: "${rawUrl}"`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new ProbeError(`OAuth resource URL must use http or https (got "${parsed.protocol}")`);
  }
  if (parsed.username || parsed.password) {
    throw new ProbeError('OAuth resource URL must not carry userinfo credentials');
  }
  if (parsed.hash) {
    if (!stripFragment) {
      throw new ProbeError('OAuth resource URI must not contain a fragment (#...) per RFC 8707');
    }
    parsed.hash = '';
  }
  return parsed.toString();
}

function validateOAuthEndpointUrl(
  rawUrl: string,
  label: string,
  allowInsecureHttp: boolean,
  notes: string[],
  onStatus?: (message: string) => void,
): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new ProbeError(`Invalid OAuth ${label} URL: "${rawUrl}"`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new ProbeError(
      `OAuth ${label} must use https (or loopback http), got scheme "${parsed.protocol}"`,
    );
  }
  if (parsed.username || parsed.password) {
    throw new ProbeError(`OAuth ${label} URL must not include userinfo credentials`);
  }
  if (parsed.protocol === 'http:' && !isLoopbackHost(parsed.hostname)) {
    if (!allowInsecureHttp) {
      throw new ProbeError(
        `Refusing plain http:// OAuth ${label} on non-loopback host "${parsed.hostname}". Use HTTPS or pass --allow-insecure-http to override.`,
      );
    }
    const warning = `Warning: using plain http:// OAuth ${label} on non-loopback host "${parsed.hostname}" (--allow-insecure-http enabled).`;
    notes.push(warning);
    onStatus?.(warning);
  }
  return parsed;
}

function launchSystemBrowser(url: string): void {
  if (/[\r\n\0]/.test(url)) return;
  try {
    let child;
    if (process.platform === 'win32') {
      // Avoid cmd.exe shell parsing because OAuth query strings contain '&'.
      child = spawn('rundll32', ['url.dll,FileProtocolHandler', url], {
        stdio: 'ignore',
        detached: true,
        windowsHide: true,
      });
    } else if (process.platform === 'darwin') {
      child = spawn('open', [url], { stdio: 'ignore', detached: true });
    } else {
      child = spawn('xdg-open', [url], { stdio: 'ignore', detached: true });
    }
    child.on('error', () => {
      /* headless fallback: URL is always printed via onStatus */
    });
    child.unref();
  } catch {
    /* ignore browser launch failure in headless environments */
  }
}

async function fetchMetadataDocument(
  url: string,
  timeoutMs: number,
): Promise<Record<string, unknown> | null> {
  try {
    const res = await fetch(url, {
      method: 'GET',
      headers: { accept: 'application/json' },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) return null;
    const body = await res.json();
    return isPlainObject(body) ? body : null;
  } catch {
    return null;
  }
}

function buildWellKnownUrls(baseUrl: URL, suffixList: string[], includePathTail: boolean): string[] {
  const cleanPath = baseUrl.pathname.replace(/\/+$/, '');
  const urls: string[] = [];
  for (const wk of suffixList) {
    if (cleanPath) {
      urls.push(`${baseUrl.origin}/.well-known/${wk}${cleanPath}`);
    } else {
      urls.push(`${baseUrl.origin}/.well-known/${wk}`);
    }
  }
  if (cleanPath) {
    if (includePathTail) {
      urls.push(`${baseUrl.origin}${cleanPath}/.well-known/openid-configuration`);
    } else {
      urls.push(`${baseUrl.origin}/.well-known/${suffixList[0]}`);
    }
  }
  return [...new Set(urls)];
}

/**
 * Discover RFC 9728 Protected Resource Metadata and OAuth 2.1 Authorization
 * Server Metadata for an MCP endpoint without sending any auth headers.
 */
export async function discoverForLogin(
  mcpUrl: string,
  opts: DiscoverForLoginOptions = {},
): Promise<OAuthLoginDiscoveryResult> {
  const timeoutMs = opts.timeoutMs ?? DEFAULT_DISCOVERY_TIMEOUT_MS;
  const allowInsecureHttp = Boolean(opts.allowInsecureHttp);
  const notes: string[] = [];
  const defaultResource = canonicalizeResourceUri(mcpUrl, true);
  const mcpParsed = new URL(defaultResource);

  let wwwHeaders = opts.wwwAuthenticate ? [...opts.wwwAuthenticate] : [];
  if (wwwHeaders.length === 0) {
    try {
      const probeRes = await fetch(defaultResource, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (probeRes.status === 401 || probeRes.status === 403) {
        const hdr = probeRes.headers.get('www-authenticate');
        if (hdr) wwwHeaders = [hdr];
      }
      await probeRes.body?.cancel().catch(() => undefined);
    } catch {
      /* proceed directly to well-known discovery */
    }
  }

  const parsedChallenges = wwwHeaders.flatMap(parseWwwAuthenticateChallenges);
  const bearerChallenge =
    parsedChallenges.find(
      (c) => c.scheme.toLowerCase() === 'bearer' && Boolean(c.params.resource_metadata),
    ) ??
    parsedChallenges.find((c) => Boolean(c.params.resource_metadata)) ??
    parsedChallenges.find((c) => c.scheme.toLowerCase() === 'bearer') ??
    parsedChallenges[0];

  const challengedScopes = normalizeScopeList(
    bearerChallenge?.params.scope ? [bearerChallenge.params.scope] : undefined,
  );

  let prmDoc: Record<string, unknown> | null = null;
  let prmUrl: string | undefined;
  const explicitPrm = asNonEmptyString(bearerChallenge?.params.resource_metadata);
  const prmCandidates = explicitPrm
    ? [explicitPrm]
    : buildWellKnownUrls(mcpParsed, ['oauth-protected-resource'], false);

  for (const candidate of prmCandidates) {
    let parsedCandidate: URL;
    try {
      parsedCandidate = validateOAuthEndpointUrl(
        candidate,
        'resource_metadata',
        allowInsecureHttp,
        notes,
      );
    } catch (err) {
      if (explicitPrm) throw err;
      continue;
    }
    const doc = await fetchMetadataDocument(parsedCandidate.toString(), timeoutMs);
    if (doc) {
      prmDoc = doc;
      prmUrl = parsedCandidate.toString();
      break;
    }
  }

  let resource = defaultResource;
  const issuers: string[] = [];
  let prmScopes: string[] = [];

  if (prmDoc) {
    const declaredRes = asNonEmptyString(prmDoc.resource);
    if (declaredRes) {
      const canonicalDeclared = canonicalizeResourceUri(declaredRes, false);
      if (!isMatchingResourceUri(canonicalDeclared, mcpParsed)) {
        throw new ProbeError(
          `Protected Resource Metadata at "${prmUrl}" declares resource "${declaredRes}", which does not match MCP URL "${defaultResource}" (RFC 9728 section 3.3).`,
        );
      }
      resource = canonicalDeclared;
    }
    if (Array.isArray(prmDoc.authorization_servers)) {
      for (const entry of prmDoc.authorization_servers) {
        const s = asNonEmptyString(entry);
        if (s) issuers.push(s);
      }
    }
    if (Array.isArray(prmDoc.scopes_supported)) {
      prmScopes = normalizeScopeList(
        prmDoc.scopes_supported.filter((s): s is string => typeof s === 'string'),
      );
    }
  }

  const candidateIssuers = issuers.length > 0 ? issuers : [mcpParsed.origin];
  for (const issuerCandidate of candidateIssuers) {
    let issuerUrl: URL;
    try {
      issuerUrl = validateOAuthEndpointUrl(
        issuerCandidate,
        'authorization_server',
        allowInsecureHttp,
        notes,
      );
    } catch (err) {
      if (issuers.length === 1) throw err;
      continue;
    }

    const asCandidates = buildWellKnownUrls(
      issuerUrl,
      ['oauth-authorization-server', 'openid-configuration'],
      true,
    );
    for (const metaUrl of asCandidates) {
      const meta = await fetchMetadataDocument(metaUrl, timeoutMs);
      if (
        meta &&
        (asNonEmptyString(meta.authorization_endpoint) ||
          asNonEmptyString(meta.device_authorization_endpoint) ||
          asNonEmptyString(meta.token_endpoint) ||
          asNonEmptyString(meta.issuer))
      ) {
        const resolvedIssuer = asNonEmptyString(meta.issuer) ?? issuerCandidate;
        const asScopes = Array.isArray(meta.scopes_supported)
          ? normalizeScopeList(meta.scopes_supported.filter((s): s is string => typeof s === 'string'))
          : [];
        return {
          issuer: resolvedIssuer,
          asMetadata: meta,
          asMetadataUrl: metaUrl,
          resource,
          prmUrl,
          challengedScopes,
          supportedScopes: prmScopes.length > 0 ? prmScopes : asScopes,
          notes,
        };
      }
    }
  }

  throw new ProbeError(
    `Could not discover OAuth Authorization Server metadata for "${defaultResource}" (checked issuers: ${candidateIssuers.join(', ')}).`,
  );
}

interface TokenEndpointResponse {
  status: number;
  ok: boolean;
  body: Record<string, unknown> | null;
  rawText: string;
}

async function postFormJson(
  endpointUrl: string,
  params: URLSearchParams,
  timeoutMs: number,
  secrets: Set<string>,
): Promise<TokenEndpointResponse> {
  let res: Response;
  try {
    res = await fetch(endpointUrl, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/json',
      },
      body: params.toString(),
      signal: AbortSignal.timeout(Math.max(100, timeoutMs)),
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    redactFail(`OAuth request to "${endpointUrl}" failed: ${msg}`, secrets);
  }

  const rawText = await res.text();
  let body: Record<string, unknown> | null = null;
  try {
    const parsed = JSON.parse(rawText);
    if (isPlainObject(parsed)) {
      body = parsed;
      recordSecret(secrets, body.access_token);
      recordSecret(secrets, body.refresh_token);
      recordSecret(secrets, body.id_token);
      recordSecret(secrets, body.device_code);
    }
  } catch {
    body = null;
  }

  return { status: res.status, ok: res.ok, body, rawText };
}

function buildTokenErrorMessage(label: string, resp: TokenEndpointResponse): string {
  const errCode = asNonEmptyString(resp.body?.error);
  const errDesc = asNonEmptyString(resp.body?.error_description);
  if (errCode) {
    return `${label} failed (${errCode}${errDesc ? `: ${errDesc}` : ''})`;
  }
  const preview = resp.rawText.trim().slice(0, 200);
  return `${label} failed with HTTP ${resp.status}${preview ? `: ${preview}` : ''}`;
}

function extractIssuedToken(
  body: Record<string, unknown> | null,
  flowUsed: 'browser' | 'device',
  secrets: Set<string>,
  notes: string[],
): OAuthLoginResult {
  const accessToken = asNonEmptyString(body?.access_token);
  if (!accessToken) {
    redactFail('OAuth token response succeeded without a non-empty access_token.', secrets);
  }
  recordSecret(secrets, accessToken);
  const tokenType = asNonEmptyString(body?.token_type) ?? 'Bearer';
  const scope = asNonEmptyString(body?.scope);
  const expiresIn =
    typeof body?.expires_in === 'number' && Number.isFinite(body.expires_in) && body.expires_in >= 0
      ? body.expires_in
      : undefined;

  const redactedNotes = notes.map((n) => redactSecretsInText(n, secrets));
  return {
    accessToken,
    tokenType,
    ...(scope !== undefined ? { scope } : {}),
    ...(expiresIn !== undefined ? { expiresIn } : {}),
    flowUsed,
    secrets: [...secrets],
    notes: redactedNotes,
  };
}

interface CallbackServerHandle {
  redirectUri: string;
  waitForCode: () => Promise<string>;
  close: () => Promise<void>;
}

const CALLBACK_SUCCESS_HTML =
  '<!doctype html><html><head><meta charset="utf-8"><title>Authorization complete</title></head>' +
  '<body><h1>Authorization complete</h1><p>You may close this window and return to mcp-vet.</p></body></html>';

const CALLBACK_ERROR_HTML =
  '<!doctype html><html><head><meta charset="utf-8"><title>Authorization failed</title></head>' +
  '<body><h1>Authorization failed</h1><p>Please return to mcp-vet for details.</p></body></html>';

async function startLoopbackCallbackServer(cfg: {
  redirectPort: number;
  expectedState: string;
  expectedIssuer: string;
  requireIss: boolean;
  timeoutMs: number;
  secrets: Set<string>;
}): Promise<CallbackServerHandle> {
  const sockets = new Set<net.Socket>();
  let settled = false;
  let timeoutHandle: ReturnType<typeof setTimeout> | undefined;
  let resolveCode!: (code: string) => void;
  let rejectCode!: (err: Error) => void;

  const codePromise = new Promise<string>((resolve, reject) => {
    resolveCode = resolve;
    rejectCode = reject;
  });
  // Guard against UnhandledPromiseRejection if an early callback rejects before await.
  codePromise.catch(() => undefined);

  const clearTimer = () => {
    if (timeoutHandle !== undefined) {
      clearTimeout(timeoutHandle);
      timeoutHandle = undefined;
    }
  };

  const settleResolve = (code: string) => {
    if (settled) return;
    settled = true;
    clearTimer();
    resolveCode(code);
  };

  const settleReject = (err: Error) => {
    if (settled) return;
    settled = true;
    clearTimer();
    rejectCode(err);
  };

  const writeHtml = (res: http.ServerResponse, status: number, html: string) => {
    res.writeHead(status, {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      connection: 'close',
    });
    res.end(html);
  };

  const server = http.createServer((req, res) => {
    let reqUrl: URL;
    try {
      reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
    } catch {
      res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8', connection: 'close' });
      res.end('Bad request');
      return;
    }
    if (req.method !== 'GET' || reqUrl.pathname !== '/callback') {
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8', connection: 'close' });
      res.end('Not found');
      return;
    }

    if (settled) {
      writeHtml(res, 200, CALLBACK_SUCCESS_HTML);
      return;
    }

    const params = reqUrl.searchParams;
    const oauthError = asNonEmptyString(params.get('error'));
    const oauthErrorDesc = asNonEmptyString(params.get('error_description'));
    const receivedState = params.get('state');

    if (oauthError) {
      writeHtml(res, 400, CALLBACK_ERROR_HTML);
      if (receivedState !== null && !constantTimeEqual(receivedState, cfg.expectedState)) {
        settleReject(
          new ProbeError(
            redactSecretsInText('OAuth callback state mismatch on error response.', cfg.secrets),
          ),
        );
        return;
      }
      const desc = oauthErrorDesc ? `: ${oauthErrorDesc}` : '';
      settleReject(
        new ProbeError(
          redactSecretsInText(`OAuth authorization failed (${oauthError}${desc}).`, cfg.secrets),
        ),
      );
      return;
    }

    if (receivedState === null || !constantTimeEqual(receivedState, cfg.expectedState)) {
      writeHtml(res, 400, CALLBACK_ERROR_HTML);
      settleReject(
        new ProbeError(
          redactSecretsInText(
            'OAuth callback state mismatch (possible CSRF or stale login attempt).',
            cfg.secrets,
          ),
        ),
      );
      return;
    }

    const receivedIss = params.get('iss');
    if (cfg.requireIss && receivedIss === null) {
      writeHtml(res, 400, CALLBACK_ERROR_HTML);
      settleReject(
        new ProbeError(
          redactSecretsInText(
            'OAuth callback omitted required RFC 9207 iss parameter.',
            cfg.secrets,
          ),
        ),
      );
      return;
    }
    if (receivedIss !== null && receivedIss !== cfg.expectedIssuer) {
      writeHtml(res, 400, CALLBACK_ERROR_HTML);
      settleReject(
        new ProbeError(
          redactSecretsInText(
            `OAuth callback issuer mismatch: expected "${cfg.expectedIssuer}", received "${receivedIss}" (RFC 9207 mix-up protection).`,
            cfg.secrets,
          ),
        ),
      );
      return;
    }

    const code = asNonEmptyString(params.get('code'));
    if (!code) {
      writeHtml(res, 400, CALLBACK_ERROR_HTML);
      settleReject(
        new ProbeError(
          redactSecretsInText('OAuth callback omitted required authorization code.', cfg.secrets),
        ),
      );
      return;
    }

    recordSecret(cfg.secrets, code);
    writeHtml(res, 200, CALLBACK_SUCCESS_HTML);
    settleResolve(code);
  });

  server.on('connection', (sock) => {
    sockets.add(sock);
    sock.on('close', () => sockets.delete(sock));
  });

  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error) => {
      reject(new ProbeError(`Failed to bind loopback OAuth callback server: ${err.message}`));
    };
    server.once('error', onError);
    server.listen(cfg.redirectPort, '127.0.0.1', () => {
      server.off('error', onError);
      resolve();
    });
  });

  const addr = server.address();
  if (!addr || typeof addr === 'string') {
    server.close();
    throw new ProbeError('Loopback OAuth callback server did not expose a TCP port.');
  }
  const redirectUri = `http://127.0.0.1:${addr.port}/callback`;

  if (!settled) {
    timeoutHandle = setTimeout(() => {
      settleReject(
        new ProbeError(`OAuth browser login timed out after ${cfg.timeoutMs} ms waiting for callback.`),
      );
    }, cfg.timeoutMs);
  }

  const close = async (): Promise<void> => {
    clearTimer();
    for (const sock of sockets) {
      sock.destroy();
    }
    sockets.clear();
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
  };

  return {
    redirectUri,
    waitForCode: () => codePromise,
    close,
  };
}

interface FlowContext {
  tokenEndpoint: URL;
  clientId: string;
  clientSecret?: string;
  resource: string;
  scopes: string[];
  timeoutMs: number;
  allowInsecureHttp: boolean;
  onStatus?: (message: string) => void;
  secrets: Set<string>;
  notes: string[];
}

async function runBrowserPkceFlow(
  ctx: FlowContext,
  authorizationEndpoint: URL,
  issuer: string,
  requireIss: boolean,
  redirectPort: number,
  openBrowser?: (url: string) => void | Promise<void>,
): Promise<OAuthLoginResult> {
  const pkce = generatePkcePair();
  const state = generateOAuthState();
  recordSecret(ctx.secrets, pkce.codeVerifier);

  const deadline = Date.now() + ctx.timeoutMs;
  const callbackServer = await startLoopbackCallbackServer({
    redirectPort,
    expectedState: state,
    expectedIssuer: issuer,
    requireIss,
    timeoutMs: ctx.timeoutMs,
    secrets: ctx.secrets,
  });

  let code: string;
  try {
    const authUrl = new URL(authorizationEndpoint.toString());
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('client_id', ctx.clientId);
    authUrl.searchParams.set('redirect_uri', callbackServer.redirectUri);
    authUrl.searchParams.set('code_challenge', pkce.codeChallenge);
    authUrl.searchParams.set('code_challenge_method', pkce.method);
    authUrl.searchParams.set('state', state);
    authUrl.searchParams.set('resource', ctx.resource);
    if (ctx.scopes.length > 0) {
      authUrl.searchParams.set('scope', ctx.scopes.join(' '));
    }

    const authorizeUrlStr = authUrl.toString();
    ctx.onStatus?.(`Open this URL in your browser to authorize: ${authorizeUrlStr}`);

    const codePromise = callbackServer.waitForCode();
    if (openBrowser) {
      Promise.resolve()
        .then(() => openBrowser(authorizeUrlStr))
        .catch((err) => {
          const msg = err instanceof Error ? err.message : String(err);
          ctx.onStatus?.(
            redactSecretsInText(
              `Browser launcher reported an error (${msg}); open the URL manually.`,
              ctx.secrets,
            ),
          );
        });
    } else {
      launchSystemBrowser(authorizeUrlStr);
    }

    code = await codePromise;
  } finally {
    await callbackServer.close();
  }

  const remainingMs = Math.max(1_000, deadline - Date.now());
  const tokenParams = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: callbackServer.redirectUri,
    client_id: ctx.clientId,
    code_verifier: pkce.codeVerifier,
    resource: ctx.resource,
  });
  if (ctx.clientSecret) {
    tokenParams.set('client_secret', ctx.clientSecret);
  }

  const tokenResp = await postFormJson(
    ctx.tokenEndpoint.toString(),
    tokenParams,
    remainingMs,
    ctx.secrets,
  );
  if (!tokenResp.ok || asNonEmptyString(tokenResp.body?.error)) {
    redactFail(buildTokenErrorMessage('OAuth token exchange', tokenResp), ctx.secrets);
  }

  return extractIssuedToken(tokenResp.body, 'browser', ctx.secrets, ctx.notes);
}

async function runDeviceAuthorizationFlow(
  ctx: FlowContext,
  deviceEndpoint: URL,
  pollIntervalMs?: number,
): Promise<OAuthLoginResult> {
  const deadline = Date.now() + ctx.timeoutMs;
  const initParams = new URLSearchParams({
    client_id: ctx.clientId,
    resource: ctx.resource,
  });
  if (ctx.scopes.length > 0) {
    initParams.set('scope', ctx.scopes.join(' '));
  }
  if (ctx.clientSecret) {
    initParams.set('client_secret', ctx.clientSecret);
  }

  const initResp = await postFormJson(
    deviceEndpoint.toString(),
    initParams,
    ctx.timeoutMs,
    ctx.secrets,
  );
  if (!initResp.ok || !initResp.body || asNonEmptyString(initResp.body.error)) {
    redactFail(buildTokenErrorMessage('OAuth device authorization', initResp), ctx.secrets);
  }

  const deviceCode = asNonEmptyString(initResp.body.device_code);
  const userCode = asNonEmptyString(initResp.body.user_code);
  const verificationUri = asNonEmptyString(initResp.body.verification_uri);
  const verificationUriComplete = asNonEmptyString(initResp.body.verification_uri_complete);
  if (!deviceCode || !userCode || !verificationUri) {
    redactFail(
      'OAuth device authorization response omitted required device_code, user_code, or verification_uri.',
      ctx.secrets,
    );
  }
  recordSecret(ctx.secrets, deviceCode);

  const safeVerificationUri = validateOAuthEndpointUrl(
    verificationUri,
    'verification_uri',
    ctx.allowInsecureHttp,
    ctx.notes,
    ctx.onStatus,
  ).toString();

  const safeCompleteUri = verificationUriComplete
    ? validateOAuthEndpointUrl(
        verificationUriComplete,
        'verification_uri_complete',
        ctx.allowInsecureHttp,
        ctx.notes,
        ctx.onStatus,
      ).toString()
    : undefined;

  if (safeCompleteUri) {
    ctx.onStatus?.(`Verify device authorization at: ${safeCompleteUri} (code: ${userCode})`);
  } else {
    ctx.onStatus?.(`Visit ${safeVerificationUri} and enter user code: ${userCode}`);
  }

  const expiresInSec =
    typeof initResp.body.expires_in === 'number' &&
    Number.isFinite(initResp.body.expires_in) &&
    initResp.body.expires_in > 0
      ? initResp.body.expires_in
      : undefined;
  const effectiveDeadline = expiresInSec
    ? Math.min(deadline, Date.now() + expiresInSec * 1000)
    : deadline;

  const serverIntervalSec =
    typeof initResp.body.interval === 'number' &&
    Number.isFinite(initResp.body.interval) &&
    initResp.body.interval > 0
      ? initResp.body.interval
      : DEFAULT_DEVICE_INTERVAL_SEC;

  const hasCustomPoll = pollIntervalMs !== undefined;
  let pollMs = hasCustomPoll
    ? Math.max(5, pollIntervalMs)
    : serverIntervalSec * 1000;
  const slowDownIncrementMs = hasCustomPoll
    ? Math.max(5, pollIntervalMs)
    : RFC8628_SLOW_DOWN_INCREMENT_MS;

  while (Date.now() < effectiveDeadline) {
    const remainingBeforeWait = effectiveDeadline - Date.now();
    if (remainingBeforeWait <= 0) break;
    await waitForMs(Math.min(pollMs, remainingBeforeWait));
    const remainingForReq = effectiveDeadline - Date.now();
    if (remainingForReq <= 0) break;

    const pollParams = new URLSearchParams({
      grant_type: DEVICE_GRANT_TYPE,
      device_code: deviceCode,
      client_id: ctx.clientId,
      resource: ctx.resource,
    });
    if (ctx.clientSecret) {
      pollParams.set('client_secret', ctx.clientSecret);
    }

    const pollResp = await postFormJson(
      ctx.tokenEndpoint.toString(),
      pollParams,
      remainingForReq,
      ctx.secrets,
    );

    if (pollResp.ok && asNonEmptyString(pollResp.body?.access_token)) {
      return extractIssuedToken(pollResp.body, 'device', ctx.secrets, ctx.notes);
    }

    const errCode = asNonEmptyString(pollResp.body?.error);
    if (errCode === 'authorization_pending') {
      continue;
    }
    if (errCode === 'slow_down') {
      pollMs += slowDownIncrementMs;
      ctx.notes.push(`Device authorization server requested slow_down; poll interval increased to ${pollMs} ms.`);
      continue;
    }
    if (errCode === 'access_denied') {
      redactFail('OAuth device authorization was denied by the user (access_denied).', ctx.secrets);
    }
    if (errCode === 'expired_token') {
      redactFail('OAuth device code expired before authorization completed (expired_token).', ctx.secrets);
    }

    redactFail(buildTokenErrorMessage('OAuth device token polling', pollResp), ctx.secrets);
  }

  redactFail('OAuth device authorization timed out before a token was issued.', ctx.secrets);
}

/**
 * Acquire an OAuth 2.1 access token for an MCP endpoint using Authorization
 * Code + PKCE (S256) with a loopback callback server or RFC 8628 Device
 * Authorization Grant.
 */
export async function acquireOAuthToken(opts: OAuthLoginOptions): Promise<OAuthLoginResult> {
  const clientId = asNonEmptyString(opts.clientId);
  if (!clientId || /[\r\n\0]/.test(clientId)) {
    throw new ProbeError('OAuth clientId must be a non-empty string without control characters.');
  }

  const timeoutMs = opts.timeoutMs ?? DEFAULT_INTERACTIVE_TIMEOUT_MS;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new ProbeError(`Invalid OAuth timeoutMs "${opts.timeoutMs}" (must be positive).`);
  }

  const redirectPort = opts.redirectPort ?? 0;
  if (!Number.isInteger(redirectPort) || redirectPort < 0 || redirectPort > 65535) {
    throw new ProbeError(`Invalid OAuth redirectPort "${opts.redirectPort}" (must be 0..65535).`);
  }

  if (
    opts.pollIntervalMs !== undefined &&
    (!Number.isFinite(opts.pollIntervalMs) || opts.pollIntervalMs <= 0)
  ) {
    throw new ProbeError(`Invalid OAuth pollIntervalMs "${opts.pollIntervalMs}" (must be positive).`);
  }

  const allowInsecureHttp = Boolean(opts.allowInsecureHttp);
  const secrets = new Set<string>();
  const notes: string[] = [];
  if (opts.clientSecret) {
    recordSecret(secrets, opts.clientSecret);
  }

  try {
    const defaultResource = canonicalizeResourceUri(opts.mcpUrl, true);
    let asMetadata = opts.asMetadata;
    let issuer = asNonEmptyString(opts.issuer);
    let discoveredResource = defaultResource;
    let discoveredScopes: string[] = [];

    if (!asMetadata) {
      const discovered = await discoverForLogin(opts.mcpUrl, {
        timeoutMs: Math.min(timeoutMs, DEFAULT_DISCOVERY_TIMEOUT_MS),
        allowInsecureHttp,
      });
      asMetadata = discovered.asMetadata;
      issuer = issuer ?? discovered.issuer;
      discoveredResource = discovered.resource;
      discoveredScopes = discovered.challengedScopes;
      notes.push(...discovered.notes);
    } else if (!issuer) {
      issuer = asNonEmptyString(asMetadata.issuer);
    }

    if (!issuer) {
      redactFail('OAuth authorization server issuer is required (missing from options and metadata).', secrets);
    }

    const resource = opts.resource
      ? canonicalizeResourceUri(opts.resource, false)
      : discoveredResource;

    const scopes =
      opts.scopes && opts.scopes.length > 0
        ? normalizeScopeList(opts.scopes)
        : discoveredScopes;

    // Enforce MCP 2026-07-28 mandatory PKCE S256 support before touching any flow.
    const supportedPkce = Array.isArray(asMetadata.code_challenge_methods_supported)
      ? asMetadata.code_challenge_methods_supported
      : null;
    if (!supportedPkce || !supportedPkce.includes('S256')) {
      redactFail(
        'Authorization server metadata does not advertise PKCE S256 in code_challenge_methods_supported; refusing to proceed per MCP 2026-07-28.',
        secrets,
      );
    }

    // Warn when using a CIMD HTTPS URL client_id against an AS that omits CIMD advertisement.
    if (/^https:\/\//i.test(clientId) && asMetadata.client_id_metadata_document_supported !== true) {
      const cimdNote =
        'CIMD HTTPS client_id used, but authorization server metadata omits client_id_metadata_document_supported: true; authorization may fail if CIMD is unsupported.';
      notes.push(cimdNote);
      opts.onStatus?.(cimdNote);
    }

    const rawTokenEndpoint = asNonEmptyString(asMetadata.token_endpoint);
    if (!rawTokenEndpoint) {
      redactFail('Authorization server metadata omits required token_endpoint.', secrets);
    }
    const tokenEndpoint = validateOAuthEndpointUrl(
      rawTokenEndpoint,
      'token_endpoint',
      allowInsecureHttp,
      notes,
      opts.onStatus,
    );

    const rawAuthEndpoint = asNonEmptyString(asMetadata.authorization_endpoint);
    const rawDeviceEndpoint = asNonEmptyString(asMetadata.device_authorization_endpoint);
    const requestedFlow: OAuthLoginFlow = opts.flow ?? 'auto';

    let selectedFlow: 'browser' | 'device';
    if (requestedFlow === 'browser') {
      if (!rawAuthEndpoint) {
        redactFail('Browser flow requested, but authorization server metadata omits authorization_endpoint.', secrets);
      }
      selectedFlow = 'browser';
    } else if (requestedFlow === 'device') {
      if (!rawDeviceEndpoint) {
        redactFail('Device flow requested, but authorization server metadata omits device_authorization_endpoint.', secrets);
      }
      selectedFlow = 'device';
    } else if (rawAuthEndpoint) {
      selectedFlow = 'browser';
    } else if (rawDeviceEndpoint) {
      selectedFlow = 'device';
    } else {
      redactFail(
        'Authorization server metadata provides neither authorization_endpoint nor device_authorization_endpoint.',
        secrets,
      );
    }

    const flowCtx: FlowContext = {
      tokenEndpoint,
      clientId,
      clientSecret: opts.clientSecret,
      resource,
      scopes,
      timeoutMs,
      allowInsecureHttp,
      onStatus: opts.onStatus,
      secrets,
      notes,
    };

    if (selectedFlow === 'browser') {
      const authEndpoint = validateOAuthEndpointUrl(
        rawAuthEndpoint!,
        'authorization_endpoint',
        allowInsecureHttp,
        notes,
        opts.onStatus,
      );
      return await runBrowserPkceFlow(
        flowCtx,
        authEndpoint,
        issuer,
        asMetadata.authorization_response_iss_parameter_supported === true,
        redirectPort,
        opts.openBrowser,
      );
    }

    const deviceEndpoint = validateOAuthEndpointUrl(
      rawDeviceEndpoint!,
      'device_authorization_endpoint',
      allowInsecureHttp,
      notes,
      opts.onStatus,
    );
    return await runDeviceAuthorizationFlow(flowCtx, deviceEndpoint, opts.pollIntervalMs);
  } catch (err) {
    if (err instanceof ProbeError) {
      throw new ProbeError(redactSecretsInText(err.message, secrets));
    }
    throw err;
  }
}
