/**
 * Runtime prober (`mcp-vet probe`) — connects to a *running* MCP server over
 * stdio (spawned command) or Streamable HTTP (URL) and vets its wire behavior:
 *
 *  1. `json-schema-dialect` (WARN) — calls tools/list and inspects each tool's
 *     inputSchema/outputSchema for a pre-2020-12 JSON Schema dialect (SEP-2106).
 *  2. `requires-initialize-handshake` (ERROR, only with --spec-version
 *     2026-07-28) — makes a stateless first request (no initialize; capabilities
 *     travel in _meta per the 2026-07-28 RC). A server that rejects or hangs on
 *     it still requires the removed handshake.
 *  3. `missing-server-discover` (ERROR, 2026-07-28 only) — calls the required
 *     server/discover RPC (SEP-2575) and expects a result with a `capabilities`
 *     key. There is no HTTP GET variant — 2026-07-28 removes the GET endpoint.
 *  4. `legacy-resource-error-code` (ERROR, 2026-07-28 only) — reads a
 *     deliberately nonexistent resource URI and flags a server that still
 *     answers with the removed -32002 code instead of -32602 (Invalid Params).
 *     Servers without resources support (-32601) are skipped, not flagged.
 *
 * The stateless verdict is cross-checked: the violation is only emitted when
 * the classic 2025-11-25 handshake path *does* work, so a dead/broken server is
 * reported as an operational error (exit 2), not a false violation. Checks 3-4
 * run on whichever contact path succeeded, so a legacy server gets a complete
 * migration report in one probe.
 */
import { spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { Finding, RuntimeRuleId, SpecVersion } from './types';
import { RUNTIME_RULES } from './rules';
import { getVersion } from './constants';
import { analyzeSchemaDialect, DialectIssue, isPlainObject } from './schema-dialect';
import {
  detectConfigSecretLiteral,
  detectUrlSecretLiterals,
  inspectPromptMetadata,
  inspectResourceMetadata,
  inspectToolMetadata,
  redactSecretsInText,
} from './security';
import { inspectProbeApps } from './apps';
import { isLoopbackHost } from './config-utils';
import {
  DEFAULT_FUZZ_CASES,
  DEFAULT_FUZZ_SEED,
  FuzzReport,
  runWireFuzzer,
} from './fuzz';

/** Operational failure — the server could not be probed at all. */
export class ProbeError extends Error {}

class TimeoutError extends Error {}
class ConnectionClosedError extends Error {}

export type ProbeTarget =
  | { kind: 'stdio'; command: string; args: string[]; env?: Record<string, string>; cwd?: string }
  | { kind: 'http'; url: string; headers?: Record<string, string> };

export interface ProbeOptions {
  specVersion: SpecVersion;
  /** per-request timeout in ms (also the stateless hang-detection window) */
  timeoutMs: number;
  /**
   * Run the `--spec 2026-07-28` compliance suite in addition to the existing
   * checks: stateless-no-session, stateless-no-init, required-headers, and the
   * deprecated-sampling / deprecated-roots / deprecated-logging warnings. Only
   * meaningful together with specVersion '2026-07-28'.
   */
  specChecks?: boolean;
  /**
   * Run the deterministic SEC_* security checks on tool metadata returned by
   * `tools/list` regardless of spec revision (default true; pass false for `--no-security`).
   */
  security?: boolean;
  /**
   * Run deterministic MCP Apps (`@modelcontextprotocol/ext-apps`) checks on
   * UI tools, capabilities, and `resources/read` HTML (default true; pass false for `--no-apps`).
   */
  apps?: boolean;
  /** Allow sending auth headers over plain http:// to non-loopback hosts (with a warning). */
  allowInsecureHttp?: boolean;
  /** Optional secret values resolved from external env references to guarantee redaction. */
  extraSecrets?: Iterable<string>;
  /** Optional warning callback (used by CLI to emit insecure-HTTP warnings to stderr). */
  onWarning?: (message: string) => void;
  /** Run the stateful negative-space protocol & readOnlyHint schema-boundary wire fuzzer. */
  fuzz?: boolean;
  /** Deterministic PRNG seed for `--fuzz` (default 1337). */
  seed?: number;
  /** Maximum number of generated wire fuzz cases when `--fuzz` is set (default 24). */
  fuzzCases?: number;
}

export interface ProbeResult {
  /** human-readable target (the command line or the URL) */
  target: string;
  transport: 'stdio' | 'http';
  specVersion: SpecVersion;
  findings: Finding[];
  /** number of tools returned by tools/list */
  toolCount: number;
  /** raw tool definitions returned by tools/list (used by `mcp-vet audit`) */
  tools: unknown[];
  /** number of prompts returned by prompts/list (0 when unsupported or skipped) */
  promptCount: number;
  /** raw prompt definitions returned by prompts/list */
  prompts: unknown[];
  /** number of resources and resource templates returned by resources/list + resources/templates/list */
  resourceCount: number;
  /** raw resource and resource template definitions */
  resources: unknown[];
  /** stateless first-request verdict; null = not probed (spec 2025-11-25 or 401 skip) */
  statelessOk: boolean | null;
  /** classic initialize-handshake verdict; null = not attempted */
  handshakeOk: boolean | null;
  /** server/discover verdict; null = not probed (spec 2025-11-25 or 401 skip) */
  discoverOk: boolean | null;
  /** nonexistent-resource error-code verdict; null = not probed or inconclusive */
  errorCodeOk: boolean | null;
  /** true when unauthenticated HTTP 401 or HTTP 403 insufficient_scope caused tool/RPC checks to be skipped */
  unauthenticated?: boolean;
  /** true when HTTP 403 insufficient_scope caused tool/RPC checks to be skipped */
  insufficientScope?: boolean;
  /** Deterministic wire-fuzzer report when `fuzz: true` was enabled. */
  fuzz?: FuzzReport;
  notes: string[];
}

interface JsonRpcResponse {
  result?: any;
  error?: { code?: number; message?: string };
  httpStatus?: number;
  wwwAuthenticate?: string[];
  responseSessionId?: string;
}

interface Connection {
  request(
    method: string,
    params: unknown,
    timeoutMs: number,
    extraHeaders?: Record<string, string | null>,
  ): Promise<JsonRpcResponse>;
  notify(method: string, params: unknown): Promise<void>;
  close(): void;
  /**
   * Subscribe to *server-initiated* messages (requests/notifications that are
   * not replies to our own request ids) — used to observe deprecated
   * server→client traffic like sampling/createMessage and notifications/message.
   * Returns an unsubscribe function. Optional: a transport may not surface them.
   */
  onServerMessage?(listener: (msg: any) => void): () => void;
}

// ---------------------------------------------------------------------------
// stdio transport — newline-delimited JSON-RPC over a spawned child process
// ---------------------------------------------------------------------------

/**
 * Windows can't spawn `.cmd`/`.bat` shims (npx, npm, uvx, ...) directly — Node
 * needs a shell for those, and cmd.exe resolves a bare name via PATHEXT itself.
 * A bare command that resolves to an .exe is spawned by full path, shell-free.
 */
function resolveSpawn(command: string): { command: string; shell: boolean } {
  if (process.platform !== 'win32') return { command, shell: false };
  if (/\.(cmd|bat)$/i.test(command)) return { command, shell: true };
  if (/\.exe$/i.test(command) || command.includes('\\') || command.includes('/')) {
    return { command, shell: false };
  }
  for (const dir of (process.env.PATH ?? '').split(';')) {
    if (!dir) continue;
    if (fs.existsSync(path.join(dir, `${command}.exe`))) {
      return { command: path.join(dir, `${command}.exe`), shell: false };
    }
    if (
      fs.existsSync(path.join(dir, `${command}.cmd`)) ||
      fs.existsSync(path.join(dir, `${command}.bat`))
    ) {
      // spawn the BARE name through the shell — cmd.exe finds the shim via
      // PATHEXT, and a bare name never has the quoting problems a full
      // "C:\Program Files\..." path has under shell:true.
      return { command, shell: true };
    }
  }
  return { command, shell: false };
}

function openStdio(
  rawCommand: string,
  args: string[],
  envOverlay?: Record<string, string>,
  cwd?: string,
): Connection {
  const { command, shell } = resolveSpawn(rawCommand);
  const child = spawn(command, args, {
    stdio: ['pipe', 'pipe', 'pipe'],
    windowsHide: true,
    shell,
    ...(cwd ? { cwd } : {}),
    ...(envOverlay ? { env: { ...process.env, ...envOverlay } } : {}),
  });
  let nextId = 1;
  let buf = '';
  let closed = false;
  let closedReason = '';
  const stderrTail: string[] = [];
  const pending = new Map<number, { resolve: (m: JsonRpcResponse) => void; reject: (e: Error) => void }>();
  const serverListeners = new Set<(msg: any) => void>();

  const failAll = (reason: string) => {
    closed = true;
    closedReason = reason;
    for (const p of pending.values()) p.reject(new ConnectionClosedError(reason));
    pending.clear();
  };

  child.stdout.on('data', (d: Buffer) => {
    buf += d.toString('utf8');
    let nl: number;
    while ((nl = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (!line) continue;
      let msg: any;
      try {
        msg = JSON.parse(line);
      } catch {
        continue; // tolerate stray non-JSON stdout lines
      }
      if (msg && typeof msg === 'object' && typeof msg.id === 'number' && pending.has(msg.id)) {
        const p = pending.get(msg.id)!;
        pending.delete(msg.id);
        p.resolve(msg);
      } else if (msg && typeof msg === 'object' && typeof msg.method === 'string') {
        // A server-initiated request or notification (its id, if any, is not one
        // we issued) — surface it to any deprecated-traffic observers.
        for (const l of serverListeners) l(msg);
      }
    }
  });
  child.stderr.on('data', (d: Buffer) => {
    stderrTail.push(d.toString('utf8'));
    while (stderrTail.length > 20) stderrTail.shift();
  });
  child.on('error', (err) => failAll(`failed to spawn "${command}": ${err.message}`));
  child.on('exit', (code, signal) => {
    const tail = stderrTail.join('').trim().split(/\r?\n/).slice(-3).join(' | ');
    failAll(
      `server process exited (${signal ?? `code ${code}`}) before responding` +
        (tail ? ` — stderr: ${tail}` : ''),
    );
  });

  return {
    // extraHeaders is a Streamable-HTTP concept; stdio has no request headers.
    request(method, params, timeoutMs, _extraHeaders) {
      return new Promise<JsonRpcResponse>((resolve, reject) => {
        if (closed) return reject(new ConnectionClosedError(closedReason));
        const id = nextId++;
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(new TimeoutError(`no response to ${method} within ${timeoutMs} ms`));
        }, timeoutMs);
        pending.set(id, {
          resolve: (m) => {
            clearTimeout(timer);
            resolve(m);
          },
          reject: (e) => {
            clearTimeout(timer);
            reject(e);
          },
        });
        try {
          child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
        } catch (err) {
          clearTimeout(timer);
          pending.delete(id);
          reject(new ConnectionClosedError((err as Error).message));
        }
      });
    },
    async notify(method, params) {
      if (closed) return;
      try {
        child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n');
      } catch {
        /* connection already down — the next request reports it */
      }
    },
    onServerMessage(listener) {
      serverListeners.add(listener);
      return () => serverListeners.delete(listener);
    },
    close() {
      closed = true;
      try {
        child.kill();
      } catch {
        /* already gone */
      }
    },
  };
}

// ---------------------------------------------------------------------------
// Streamable HTTP transport — POST JSON-RPC; tolerates JSON or SSE responses
// ---------------------------------------------------------------------------

function parseSse(body: string, id: number): JsonRpcResponse | null {
  for (const line of body.split(/\r?\n/)) {
    if (!line.startsWith('data:')) continue;
    try {
      const msg = JSON.parse(line.slice(5).trim());
      if (msg && typeof msg === 'object' && msg.id === id) return msg;
    } catch {
      /* not a JSON data line */
    }
  }
  return null;
}

/**
 * Encode a 2026-07-28 Streamable HTTP routing header value. Plain visible ASCII
 * without leading/trailing whitespace (and not itself shaped like the sentinel)
 * is sent verbatim; anything else uses `=?base64?<utf8-base64>?=`.
 */
export function encodeRoutingHeaderValue(value: string): string {
  if (isPlainHeaderValue(value)) return value;
  return `=?base64?${Buffer.from(value, 'utf8').toString('base64')}?=`;
}

function isPlainHeaderValue(value: string): boolean {
  if (value.length === 0) return true;
  if (value.startsWith('=?base64?') && value.endsWith('?=')) return false;
  if (/^\s|\s$/.test(value)) return false;
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c < 0x20 || c > 0x7e) return false;
  }
  return true;
}

/**
 * Derive the 2026-07-28 `Mcp-Name` header value for named requests:
 * `params.name` on `tools/call` / `prompts/get`, `params.uri` on `resources/read`.
 */
export function mcpNameForRequest(method: string, params: unknown): string | undefined {
  if (!isPlainObject(params)) return undefined;
  if (method === 'resources/read' && typeof params.uri === 'string') {
    return encodeRoutingHeaderValue(params.uri);
  }
  if ((method === 'tools/call' || method === 'prompts/get') && typeof params.name === 'string') {
    return encodeRoutingHeaderValue(params.name);
  }
  return undefined;
}

function openHttp(
  url: string,
  specVersion: SpecVersion,
  baseHeaders?: Record<string, string>,
): Connection {
  let nextId = 1;
  let sessionId: string | undefined;
  const serverListeners = new Set<(msg: any) => void>();

  // Feed any server-initiated (method-bearing) message from a response body to
  // the deprecated-traffic observers, ignoring replies to our own request id.
  const dispatchServer = (msg: any, ourId: number) => {
    if (msg && typeof msg === 'object' && typeof msg.method === 'string' && msg.id !== ourId) {
      for (const l of serverListeners) l(msg);
    }
  };

  const post = async (
    payload: Record<string, unknown>,
    method: string,
    timeoutMs: number,
    extraHeaders?: Record<string, string | null>,
  ): Promise<Response> => {
    const headers: Record<string, string> = {};
    if (baseHeaders) for (const [k, v] of Object.entries(baseHeaders)) headers[k.toLowerCase()] = v;
    headers['content-type'] = 'application/json';
    headers.accept = 'application/json, text/event-stream';
    if (sessionId) headers['mcp-session-id'] = sessionId;
    // 2026-07-28 Streamable HTTP requires Mcp-Method and MCP-Protocol-Version
    // headers that mirror the JSON-RPC body, plus Mcp-Name on named calls.
    if (specVersion === '2026-07-28') {
      headers['mcp-method'] = method;
      headers['mcp-protocol-version'] = '2026-07-28';
      const mcpName = mcpNameForRequest(method, payload.params);
      if (mcpName !== undefined) headers['mcp-name'] = mcpName;
    }
    if (extraHeaders) {
      for (const [k, v] of Object.entries(extraHeaders)) {
        if (v === null) delete headers[k.toLowerCase()];
        else headers[k.toLowerCase()] = v;
      }
    }
    let res: Response;
    try {
      res = await fetch(url, {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (err) {
      const e = err as Error;
      if (e.name === 'TimeoutError' || e.name === 'AbortError') {
        throw new TimeoutError(`no response to ${method} within ${timeoutMs} ms`);
      }
      throw new ConnectionClosedError(`could not reach ${url}: ${e.message}`);
    }
    const sid = res.headers.get('mcp-session-id');
    if (sid) sessionId = sid;
    return res;
  };

  return {
    async request(method, params, timeoutMs, extraHeaders) {
      const id = nextId++;
      const res = await post({ jsonrpc: '2.0', id, method, params }, method, timeoutMs, extraHeaders);
      const body = await res.text();
      const ct = res.headers.get('content-type') ?? '';
      let msg: JsonRpcResponse | null = null;
      if (ct.includes('text/event-stream')) {
        // A single POST may carry server→client traffic (e.g. a sampling
        // request) alongside our reply in the SSE stream — surface it.
        for (const line of body.split(/\r?\n/)) {
          if (!line.startsWith('data:')) continue;
          try {
            dispatchServer(JSON.parse(line.slice(5).trim()), id);
          } catch {
            /* not a JSON data line */
          }
        }
        msg = parseSse(body, id);
      } else {
        try {
          const parsed = JSON.parse(body);
          if (Array.isArray(parsed)) {
            for (const m of parsed) dispatchServer(m, id);
            msg = parsed.find((m) => m && m.id === id) ?? null;
          } else {
            msg = parsed;
          }
        } catch {
          msg = null;
        }
      }
      const wwwAuthRaw = res.headers.get('www-authenticate');
      const respSid = res.headers.get('mcp-session-id');
      const httpMeta = {
        ...(!res.ok
          ? {
              httpStatus: res.status,
              ...(wwwAuthRaw ? { wwwAuthenticate: [wwwAuthRaw] } : {}),
            }
          : {}),
        ...(respSid ? { responseSessionId: respSid } : {}),
      };
      const isRpcMsg =
        msg && typeof msg === 'object' && ('result' in msg || isPlainObject(msg.error));
      if (isRpcMsg) return { ...msg, ...httpMeta };
      if (!res.ok) {
        // An HTTP-level rejection with no JSON-RPC body (e.g. 400 "missing
        // session" or 401/OAuth JSON error) — preserve status and challenge
        // headers so callers distinguish auth challenges from dead servers.
        const oauthDetail =
          msg && typeof msg === 'object' && typeof (msg as any).error === 'string'
            ? `${(msg as any).error}${typeof (msg as any).error_description === 'string' ? `: ${(msg as any).error_description}` : ''}`
            : body.slice(0, 120).trim();
        return {
          error: {
            code: -res.status,
            message: `HTTP ${res.status}${oauthDetail ? ` ${oauthDetail}` : ''}`,
          },
          ...httpMeta,
        };
      }
      throw new ConnectionClosedError(
        `unparseable response to ${method} (HTTP ${res.status}, content-type ${ct || 'none'})`,
      );
    },
    async notify(method, params) {
      try {
        await post({ jsonrpc: '2.0', method, params }, method, 5000);
      } catch {
        /* notifications are best-effort */
      }
    },
    onServerMessage(listener) {
      serverListeners.add(listener);
      return () => serverListeners.delete(listener);
    },
    close() {
      /* nothing persistent to tear down */
    },
  };
}

// ---------------------------------------------------------------------------
// Probe orchestration
// ---------------------------------------------------------------------------

function openConnection(target: ProbeTarget, specVersion: SpecVersion): Connection {
  return target.kind === 'http'
    ? openHttp(target.url, specVersion, target.headers)
    : openStdio(target.command, target.args, target.env, target.cwd);
}

function clientInfo() {
  return { name: 'mcp-vet', version: getVersion() };
}

/** _meta for a stateless 2026-07-28 request (per the RC's namespaced keys). */
function statelessMeta() {
  return {
    'io.modelcontextprotocol/protocolVersion': '2026-07-28',
    'io.modelcontextprotocol/clientInfo': clientInfo(),
    'io.modelcontextprotocol/clientCapabilities': {},
  };
}

interface AttemptResult {
  ok: boolean;
  tools?: any[];
  capabilities?: Record<string, unknown>;
  evidence: string;
  httpStatus?: number;
  wwwAuthenticate?: string[];
  /** the still-open connection on success — the caller closes it */
  conn?: Connection;
}

/** Stateless 2026-07-28 first contact: tools/list with _meta, NO initialize. */
async function tryStateless(target: ProbeTarget, opts: ProbeOptions): Promise<AttemptResult> {
  const conn = openConnection(target, '2026-07-28');
  try {
    const resp = await conn.request('tools/list', { _meta: statelessMeta() }, opts.timeoutMs);
    if (resp.error) {
      conn.close();
      return {
        ok: false,
        httpStatus: resp.httpStatus,
        wwwAuthenticate: resp.wwwAuthenticate,
        evidence: `stateless tools/list was rejected: ${resp.error.code ?? '?'} ${resp.error.message ?? ''}`.trim(),
      };
    }
    const tools = resp.result?.tools;
    if (!Array.isArray(tools)) {
      conn.close();
      return { ok: false, evidence: 'stateless tools/list answered without a tools array' };
    }
    return { ok: true, tools, conn, evidence: 'server answered a stateless tools/list (no initialize)' };
  } catch (err) {
    conn.close();
    if (err instanceof TimeoutError) {
      return {
        ok: false,
        evidence: `stateless tools/list hung (${err.message}) — server is likely waiting for initialize`,
      };
    }
    return { ok: false, evidence: (err as Error).message };
  }
}

/** Classic 2025-11-25 contact: initialize → notifications/initialized → tools/list. */
async function tryClassic(target: ProbeTarget, opts: ProbeOptions): Promise<AttemptResult> {
  const conn = openConnection(target, '2025-11-25');
  try {
    const init = await conn.request(
      'initialize',
      { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: clientInfo() },
      opts.timeoutMs,
    );
    if (init.error) {
      conn.close();
      return {
        ok: false,
        httpStatus: init.httpStatus,
        wwwAuthenticate: init.wwwAuthenticate,
        evidence: `initialize was rejected: ${init.error.code ?? '?'} ${init.error.message ?? ''}`.trim(),
      };
    }
    await conn.notify('notifications/initialized', {});
    const lst = await conn.request('tools/list', {}, opts.timeoutMs);
    if (lst.error) {
      conn.close();
      return {
        ok: false,
        httpStatus: lst.httpStatus,
        wwwAuthenticate: lst.wwwAuthenticate,
        evidence: `tools/list after handshake was rejected: ${lst.error.code ?? '?'} ${lst.error.message ?? ''}`.trim(),
      };
    }
    const tools = lst.result?.tools;
    if (!Array.isArray(tools)) {
      conn.close();
      return { ok: false, evidence: 'tools/list after handshake answered without a tools array' };
    }
    return {
      ok: true,
      tools,
      ...(isPlainObject(init.result?.capabilities) ? { capabilities: init.result.capabilities } : {}),
      conn,
      evidence: 'initialize handshake + tools/list succeeded',
    };
  } catch (err) {
    conn.close();
    return { ok: false, evidence: (err as Error).message };
  }
}

// ---------------------------------------------------------------------------
// 2026-07-28-only follow-up checks (run on the connection that already worked)
// ---------------------------------------------------------------------------

interface CheckOutcome {
  /** true = passed, false = violation, null = skipped/inconclusive */
  ok: boolean | null;
  capabilities?: Record<string, unknown>;
  finding?: Finding;
  note: string;
}

/** server/discover is REQUIRED on 2026-07-28 (SEP-2575) and must advertise capabilities. */
async function checkServerDiscover(
  conn: Connection,
  label: string,
  opts: ProbeOptions,
): Promise<CheckOutcome> {
  try {
    const resp = await conn.request('server/discover', { _meta: statelessMeta() }, opts.timeoutMs);
    if (resp.error) {
      const evidence =
        `server/discover was rejected: ${resp.error.code ?? '?'} ${resp.error.message ?? ''}`.trim();
      return {
        ok: false,
        finding: runtimeFinding('missing-server-discover', label, evidence, 'high'),
        note: `server/discover: rejected (${resp.error.code ?? '?'})`,
      };
    }
    const caps = resp.result?.capabilities;
    if (!caps || typeof caps !== 'object') {
      const evidence = 'server/discover answered, but its result has no capabilities key';
      return {
        ok: false,
        finding: runtimeFinding('missing-server-discover', label, evidence, 'high'),
        note: 'server/discover: result missing the required capabilities key',
      };
    }
    const versions = Array.isArray(resp.result?.supportedVersions)
      ? ` · supportedVersions: ${resp.result.supportedVersions.join(', ')}`
      : '';
    return {
      ok: true,
      capabilities: caps,
      note: `server/discover: capabilities advertised (${Object.keys(caps).join(', ') || 'empty object'})${versions}`,
    };
  } catch (err) {
    if (err instanceof TimeoutError) {
      // No reply at all — a compliant server (or a legacy one) would at least
      // answer -32601. A hang is a failure, but not a deterministic one.
      return {
        ok: false,
        finding: runtimeFinding(
          'missing-server-discover',
          label,
          `server/discover hung (${err.message})`,
          'medium',
        ),
        note: 'server/discover: no response (hung)',
      };
    }
    return { ok: null, note: `server/discover: check inconclusive — ${(err as Error).message}` };
  }
}

/** A URI no real server should resolve — used to elicit the not-found error code. */
const NONEXISTENT_URI = 'mcp-vet://probe/nonexistent-resource';

/** 2026-07-28 changes resource-not-found from -32002 to -32602 (Invalid Params). */
async function checkResourceErrorCode(
  conn: Connection,
  label: string,
  opts: ProbeOptions,
): Promise<CheckOutcome> {
  try {
    const resp = await conn.request(
      'resources/read',
      { uri: NONEXISTENT_URI, _meta: statelessMeta() },
      opts.timeoutMs,
    );
    if (!resp.error) {
      return {
        ok: null,
        note: `resource error-code check inconclusive — resources/read of ${NONEXISTENT_URI} unexpectedly succeeded`,
      };
    }
    const code = resp.error.code;
    if (code === -32002) {
      const evidence =
        `resources/read of nonexistent ${NONEXISTENT_URI} returned the removed code -32002 (${resp.error.message ?? ''})`.trim();
      return {
        ok: false,
        finding: runtimeFinding('legacy-resource-error-code', label, evidence, 'high'),
        note: 'resource error code: -32002 (legacy — must be -32602)',
      };
    }
    if (code === -32602) {
      return { ok: true, note: 'resource error code: -32602 (Invalid Params — correct for 2026-07-28)' };
    }
    if (code === -32601) {
      return {
        ok: null,
        note: 'resource error-code check skipped — server does not implement resources/read (-32601)',
      };
    }
    return {
      ok: null,
      note: `resource error-code check inconclusive — nonexistent resource returned ${code ?? 'no code'} (neither -32002 nor -32602)`,
    };
  } catch (err) {
    return { ok: null, note: `resource error-code check inconclusive — ${(err as Error).message}` };
  }
}

function runtimeFinding(
  ruleId: RuntimeRuleId,
  targetLabel: string,
  evidence: string,
  confidence: 'high' | 'medium' = 'high',
): Finding {
  const rule = RUNTIME_RULES[ruleId];
  return {
    file: targetLabel,
    line: 1,
    patternId: rule.id,
    patternLabel: rule.label,
    severity: rule.severity,
    confidence,
    explanation: rule.explanation,
    docUrl: rule.docUrl,
    before: evidence,
    after: rule.after,
  };
}

function dialectFinding(
  targetLabel: string,
  toolName: string,
  field: 'inputSchema' | 'outputSchema',
  issue: DialectIssue,
): Finding {
  const evidence =
    issue.kind === 'explicit'
      ? `tool "${toolName}" ${field}: $schema = ${issue.schemaValue} (${issue.dialect})`
      : `tool "${toolName}" ${field}: no $schema, uses ${issue.keywords!.join('; ')}`;
  // an explicit old $schema is deterministic; keyword inference is heuristic
  return runtimeFinding(
    'json-schema-dialect',
    targetLabel,
    evidence,
    issue.kind === 'explicit' ? 'high' : 'medium',
  );
}

export function targetLabel(target: ProbeTarget): string {
  return target.kind === 'http' ? target.url : [target.command, ...target.args].join(' ');
}

// ---------------------------------------------------------------------------
// `--spec 2026-07-28` compliance suite — opt-in, run IN ADDITION to the checks
// above. Each check uses its own fresh connection so the existing probe path is
// left exactly as it was.
// ---------------------------------------------------------------------------

const SESSION_ERR_RE = /session/i;
const UNINIT_ERR_RE = /initial/i; // matches initialize / initialized / uninitialized

function delay(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

/** Resolve once `pred()` is true or `windowMs` elapses (cheap polling). */
async function waitUntil(pred: () => boolean, windowMs: number): Promise<void> {
  const deadline = Date.now() + windowMs;
  while (!pred() && Date.now() < deadline) await delay(25);
}

/**
 * Fetch a JSON document with a bounded timeout; null on any failure. Used for
 * the OAuth well-known metadata lookups — a missing document is an expected,
 * inconclusive outcome (many MCP servers use no OAuth at all), never an error.
 * Never sends target authentication headers to metadata URLs.
 */
async function fetchJson(url: string, timeoutMs: number): Promise<any | null> {
  try {
    const res = await fetch(url, {
      headers: { accept: 'application/json' },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

const HTTP_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const AUTH_HEADER_NAME_RE =
  /^(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token)$/i;
const HEADER_SECRET_KEY_RE =
  /(?:^|[_-])(?:token|secret|password|passwd|pwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth(?:orization)?|credential|bearer|pat|jwt|session[_-]?key|client[_-]?secret)(?:$|[_-])/i;
const HEADER_ENV_SECRET_RE = /token|secret|key|pass|pwd|auth|cred|bearer|pat/i;

export interface ParsedProbeHeaders {
  headers: Record<string, string>;
  secrets: string[];
  authHeaderNames: string[];
}

export function expandDollarEnvTokens(raw: string, lookup: (varName: string) => string): string {
  const prefix = '${env:';
  let cursor = 0;
  let out = '';
  while (cursor < raw.length) {
    const start = raw.indexOf(prefix, cursor);
    if (start === -1) {
      out += raw.slice(cursor);
      break;
    }
    const end = raw.indexOf('}', start + prefix.length);
    if (end === -1) {
      out += raw.slice(cursor);
      break;
    }
    out += raw.slice(cursor, start) + lookup(raw.slice(start + prefix.length, end).trim());
    cursor = end + 1;
  }
  return out;
}

function resolveHeaderEnvValue(
  headerName: string,
  rawVal: string,
): { value: string; resolvedVars: string[] } {
  const resolvedVars: string[] = [];
  const lookup = (varName: string): string => {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(varName)) {
      throw new ProbeError(
        `invalid environment variable name "${varName}" in --header "${headerName}"`,
      );
    }
    const val = process.env[varName];
    if (val === undefined || val === '') {
      throw new ProbeError(
        `environment variable "${varName}" referenced by --header "${headerName}" is not set or empty`,
      );
    }
    if (/[\r\n\0]/.test(val)) {
      throw new ProbeError(
        `environment variable "${varName}" referenced by --header "${headerName}" contains invalid control characters`,
      );
    }
    resolvedVars.push(varName);
    return val;
  };

  if (rawVal.startsWith('env:')) {
    return { value: lookup(rawVal.slice(4).trim()), resolvedVars };
  }
  const spaceIdx = rawVal.search(/\s/);
  if (spaceIdx > 0) {
    const prefix = rawVal.slice(0, spaceIdx);
    const rest = rawVal.slice(spaceIdx).trim();
    if (rest.startsWith('env:')) {
      return { value: `${prefix} ${lookup(rest.slice(4).trim())}`, resolvedVars };
    }
  }
  if (rawVal.includes('${env:')) {
    return { value: expandDollarEnvTokens(rawVal, (v) => lookup(v)), resolvedVars };
  }
  return { value: rawVal, resolvedVars };
}

function analyzeHeaderRecord(
  headers: Record<string, string>,
  sensitiveNames?: Set<string>,
): { secrets: string[]; authHeaderNames: string[] } {
  const secrets = new Set<string>();
  const authHeaderNames: string[] = [];

  for (const [k, v] of Object.entries(headers)) {
    const det = detectConfigSecretLiteral(k, v);
    const schemeSplit = /^(Bearer|Basic|Token|ApiKey)\s+(.+)$/i.exec(v.trim());
    const isAuthName = AUTH_HEADER_NAME_RE.test(k) || HEADER_SECRET_KEY_RE.test(k);
    const isSensitive =
      isAuthName ||
      det !== null ||
      schemeSplit !== null ||
      (sensitiveNames?.has(k.toLowerCase()) ?? false);

    if (isSensitive) {
      authHeaderNames.push(k);
      if (v.trim().length >= 4) secrets.add(v.trim());
      if (schemeSplit && schemeSplit[2].trim().length >= 4) secrets.add(schemeSplit[2].trim());
      if (det) for (const s of det.secrets) if (s.length >= 4) secrets.add(s);
    }
  }
  return { secrets: [...secrets], authHeaderNames };
}

/**
 * Parse repeatable CLI `-H, --header <Name: value>` flags into HTTP headers,
 * expanding `env:VAR` / `Bearer env:VAR` / `${env:VAR}` and collecting secrets.
 */
export function parseProbeHeaders(rawHeaders: string[]): ParsedProbeHeaders {
  const byLower = new Map<string, { name: string; value: string; sensitiveEnv: boolean }>();
  for (const raw of rawHeaders) {
    if (/[\r\n\0]/.test(raw)) {
      throw new ProbeError('invalid --header: header contains CR/LF/NUL control characters');
    }
    const colon = raw.indexOf(':');
    if (colon <= 0) {
      throw new ProbeError(`invalid --header "${raw}": expected "Name: value"`);
    }
    const name = raw.slice(0, colon).trim();
    const rawVal = raw.slice(colon + 1).trim();
    if (!HTTP_HEADER_NAME_RE.test(name)) {
      throw new ProbeError(`invalid header name "${name}" in --header`);
    }
    if (!rawVal) {
      throw new ProbeError(`header "${name}" cannot have an empty value`);
    }
    const { value, resolvedVars } = resolveHeaderEnvValue(name, rawVal);
    const sensitiveEnv = resolvedVars.some((v) => HEADER_ENV_SECRET_RE.test(v));
    byLower.set(name.toLowerCase(), { name, value, sensitiveEnv });
  }

  const headers: Record<string, string> = {};
  const sensitiveNames = new Set<string>();
  for (const [lower, entry] of byLower.entries()) {
    headers[entry.name] = entry.value;
    if (entry.sensitiveEnv) sensitiveNames.add(lower);
  }
  const { secrets, authHeaderNames } = analyzeHeaderRecord(headers, sensitiveNames);
  return { headers, secrets, authHeaderNames };
}

export interface WwwAuthChallenge {
  scheme: string;
  params: Record<string, string>;
}

const isAuthTokenChar = (ch: string): boolean => /[!#$%&'*+\-.^_`|~0-9A-Za-z]/.test(ch);

/**
 * Parse HTTP WWW-Authenticate headers (quoted strings with commas/escapes and
 * multi-challenge headers such as `Basic ..., Bearer resource_metadata="..."`) in O(n) time.
 */
export function parseWwwAuthenticateChallenges(header: string): WwwAuthChallenge[] {
  const challenges: WwwAuthChallenge[] = [];
  const len = header.length;
  let i = 0;

  const skipWsAndCommas = () => {
    while (i < len && (header[i] === ' ' || header[i] === '\t' || header[i] === ',')) i++;
  };
  const skipBws = () => {
    while (i < len && (header[i] === ' ' || header[i] === '\t')) i++;
  };
  const readToken = (): string => {
    const start = i;
    while (i < len && isAuthTokenChar(header[i])) i++;
    return header.slice(start, i);
  };
  const readQuoted = (): string => {
    i++; // opening '"'
    let out = '';
    while (i < len) {
      const ch = header[i++];
      if (ch === '\\' && i < len) {
        out += header[i++];
        continue;
      }
      if (ch === '"') break;
      out += ch;
    }
    return out;
  };

  while (i < len) {
    skipWsAndCommas();
    if (i >= len) break;
    const scheme = readToken();
    if (!scheme) {
      i++;
      continue;
    }
    const challenge: WwwAuthChallenge = { scheme, params: {} };
    challenges.push(challenge);

    skipBws();
    if (i >= len || header[i] === ',') {
      if (header[i] === ',') i++;
      continue;
    }

    while (i < len) {
      skipBws();
      if (i >= len) break;
      if (header[i] === ',') {
        i++;
        skipBws();
        if (i >= len) break;
        let look = i;
        while (look < len && isAuthTokenChar(header[look])) look++;
        if (look === i) break;
        let afterTok = look;
        while (afterTok < len && (header[afterTok] === ' ' || header[afterTok] === '\t')) afterTok++;
        const isParam =
          header[afterTok] === '=' &&
          afterTok + 1 < len &&
          header[afterTok + 1] !== '=' &&
          header[afterTok + 1] !== ',';
        if (!isParam) break;
      }

      const key = readToken();
      if (!key) {
        i++;
        continue;
      }
      skipBws();
      if (header[i] !== '=') {
        while (i < len && header[i] !== ',') i++;
        continue;
      }
      i++;
      skipBws();
      if (i >= len) break;
      let val = '';
      if (header[i] === '"') {
        val = readQuoted();
      } else {
        const start = i;
        while (i < len && header[i] !== ',' && header[i] !== ' ' && header[i] !== '\t') i++;
        val = header.slice(start, i);
      }
      const lowerKey = key.toLowerCase();
      if (!(lowerKey in challenge.params)) challenge.params[lowerKey] = val;
      skipBws();
      if (i < len && header[i] !== ',') break;
    }
  }
  return challenges;
}

function selectChallengeResourceMetadata(
  wwwAuthenticate: string[],
): { scheme?: string; resourceMetadata?: string; scope?: string; error?: string } {
  const challenges = wwwAuthenticate.flatMap(parseWwwAuthenticateChallenges);
  const bearerChallenges = challenges.filter((c) => c.scheme.toLowerCase() === 'bearer');
  const bearerWithRm = bearerChallenges.find((c) => typeof c.params.resource_metadata === 'string');
  const anyWithRm =
    bearerWithRm ?? challenges.find((c) => typeof c.params.resource_metadata === 'string');
  const bearerWithError = bearerChallenges.find((c) => typeof c.params.error === 'string');
  const bearerWithScope = bearerChallenges.find((c) => typeof c.params.scope === 'string');
  const primary =
    bearerWithError ??
    anyWithRm ??
    bearerWithScope ??
    bearerChallenges[0] ??
    challenges[0];
  if (!primary) return {};
  return {
    scheme: primary.scheme,
    resourceMetadata: anyWithRm?.params.resource_metadata,
    scope:
      primary.params.scope ??
      bearerWithScope?.params.scope ??
      challenges.find((c) => typeof c.params.scope === 'string')?.params.scope,
    error:
      primary.params.error ??
      bearerWithError?.params.error ??
      challenges.find((c) => typeof c.params.error === 'string')?.params.error,
  };
}

function validHttpUrls(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== 'string') continue;
    const trimmed = item.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    try {
      const u = new URL(trimmed);
      if (u.protocol === 'http:' || u.protocol === 'https:') {
        seen.add(trimmed);
        out.push(trimmed);
      }
    } catch {
      /* ignore non-URL entries */
    }
  }
  return out;
}

export interface CanonicalResourceResult {
  ok: boolean;
  canonical?: string;
  origin?: string;
  path?: string;
  search?: string;
  reason?: string;
}

/**
 * Canonicalize an RFC 9728 resource URI: lowercase scheme and host, strip
 * default ports (:443 for https, :80 for http), reject fragments and userinfo,
 * and normalize trailing slashes.
 */
export function canonicalizeResourceUri(raw: string): CanonicalResourceResult {
  const trimmed = raw.trim();
  if (!trimmed) return { ok: false, reason: 'resource URI is empty' };
  if (trimmed.includes('#')) {
    return { ok: false, reason: 'resource URI must not contain a fragment (#...)' };
  }
  let u: URL;
  try {
    u = new URL(trimmed);
  } catch {
    return { ok: false, reason: 'resource URI is not a valid absolute URL' };
  }
  const scheme = u.protocol.toLowerCase();
  if (scheme !== 'http:' && scheme !== 'https:') {
    return { ok: false, reason: `unsupported scheme "${scheme}" (expected http: or https:)` };
  }
  if (u.username || u.password) {
    return { ok: false, reason: 'resource URI must not contain userinfo' };
  }
  const host = u.hostname.toLowerCase();
  let port = u.port;
  if ((scheme === 'https:' && port === '443') || (scheme === 'http:' && port === '80')) {
    port = '';
  }
  const origin = `${scheme}//${host}${port ? `:${port}` : ''}`;
  const normPath = u.pathname.replace(/\/+$/, '');
  const search = u.search;
  return {
    ok: true,
    canonical: `${origin}${normPath}${search}`,
    origin,
    path: normPath,
    search,
  };
}

/**
 * Canonical RFC 9728 section 3.3 resource URI matcher. Matches exact canonical
 * URIs as well as a valid hierarchical parent path of the MCP endpoint.
 */
export function matchCanonicalResourceUri(
  declaredResource: string,
  mcpUrl: string,
): { match: boolean; declaredCanonical?: string; targetCanonical?: string; reason?: string } {
  const target = canonicalizeResourceUri(mcpUrl);
  if (!target.ok) {
    return { match: false, reason: `invalid target URL: ${target.reason}` };
  }
  const declared = canonicalizeResourceUri(declaredResource);
  if (!declared.ok) {
    return { match: false, targetCanonical: target.canonical, reason: declared.reason };
  }
  if (declared.canonical === target.canonical) {
    return {
      match: true,
      declaredCanonical: declared.canonical,
      targetCanonical: target.canonical,
    };
  }
  if (declared.origin === target.origin && !declared.search) {
    const isExactPath = declared.path === target.path;
    const isParentPath = declared.path === '' || target.path!.startsWith(`${declared.path}/`);
    if (isExactPath || isParentPath) {
      return {
        match: true,
        declaredCanonical: declared.canonical,
        targetCanonical: target.canonical,
      };
    }
  }
  return {
    match: false,
    declaredCanonical: declared.canonical,
    targetCanonical: target.canonical,
    reason: `normalized "${declared.canonical}" does not match target "${target.canonical}"`,
  };
}

interface ProtectedResourceOutcome {
  status: 'valid' | 'invalid' | 'missing' | 'insecure';
  prmUrl?: string;
  source?: 'www-authenticate' | 'well-known';
  issuers: string[];
  hasBearerMethodsSupported?: boolean;
  bearerMethodsSupported?: unknown;
  hasScopesSupported?: boolean;
  scopesSupported?: string[];
  insecureResourceMetadata?: { url: string; host: string; refused: boolean };
  reason?: string;
  triedUrls: string[];
}

async function discoverProtectedResourceMetadata(
  mcpUrl: string,
  wwwAuthenticate: string[],
  timeoutMs: number,
  notes: string[],
  opts?: { allowInsecureHttp?: boolean; onWarning?: (msg: string) => void },
): Promise<ProtectedResourceOutcome> {
  let u: URL;
  try {
    u = new URL(mcpUrl);
  } catch {
    return { status: 'missing', issuers: [], triedUrls: [] };
  }

  const challenge = selectChallengeResourceMetadata(wwwAuthenticate);
  let explicitUrl: string | undefined;
  let insecureMeta: { url: string; host: string; refused: boolean } | undefined;

  if (challenge.resourceMetadata !== undefined) {
    try {
      const parsed = new URL(challenge.resourceMetadata);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        explicitUrl = parsed.toString();
        if (parsed.protocol === 'http:' && !isLoopbackHost(parsed.hostname)) {
          const refused = !opts?.allowInsecureHttp;
          insecureMeta = { url: explicitUrl, host: parsed.hostname, refused };
          if (refused) {
            return {
              status: 'insecure',
              prmUrl: explicitUrl,
              source: 'www-authenticate',
              issuers: [],
              insecureResourceMetadata: insecureMeta,
              triedUrls: [],
              reason: `WWW-Authenticate resource_metadata URL "${explicitUrl}" uses plain http:// on non-loopback host "${parsed.hostname}" (refused to fetch without --allow-insecure-http)`,
            };
          }
          const warnMsg = `warning: fetching plain http:// resource_metadata URL "${explicitUrl}" on non-loopback host "${parsed.hostname}" because --allow-insecure-http is set`;
          notes.push(warnMsg);
          opts?.onWarning?.(warnMsg);
        }
      } else {
        notes.push(
          `protected-resource-metadata: unsupported scheme in WWW-Authenticate resource_metadata (${parsed.protocol}); falling back to /.well-known/oauth-protected-resource`,
        );
      }
    } catch {
      notes.push(
        `protected-resource-metadata: invalid URL in WWW-Authenticate resource_metadata ("${challenge.resourceMetadata}"); falling back to /.well-known/oauth-protected-resource`,
      );
    }
  }

  const triedUrls: string[] = [];
  let fetchedUrl: string | undefined;
  let prm: any = null;
  let source: 'www-authenticate' | 'well-known' | undefined;

  if (explicitUrl) {
    triedUrls.push(explicitUrl);
    prm = await fetchJson(explicitUrl, timeoutMs);
    fetchedUrl = explicitUrl;
    source = 'www-authenticate';
  } else {
    const mcpPath = u.pathname.replace(/\/+$/, '');
    const candidates = [
      ...new Set([
        `${u.origin}/.well-known/oauth-protected-resource${mcpPath}`,
        `${u.origin}/.well-known/oauth-protected-resource`,
      ]),
    ];
    for (const c of candidates) {
      triedUrls.push(c);
      const doc = await fetchJson(c, timeoutMs);
      if (isPlainObject(doc)) {
        prm = doc;
        fetchedUrl = c;
        source = 'well-known';
        break;
      }
    }
  }

  if (!isPlainObject(prm) || !fetchedUrl) {
    return {
      status: 'missing',
      issuers: [],
      triedUrls,
      ...(insecureMeta ? { insecureResourceMetadata: insecureMeta } : {}),
      reason: `no valid RFC 9728 Protected Resource Metadata document returned (checked ${triedUrls.join(', ')})`,
    };
  }

  if (prm.resource !== undefined && typeof prm.resource !== 'string') {
    return {
      status: 'invalid',
      prmUrl: fetchedUrl,
      source,
      issuers: [],
      triedUrls,
      ...(insecureMeta ? { insecureResourceMetadata: insecureMeta } : {}),
      reason: `protected resource metadata at ${fetchedUrl} declares non-string resource (${typeof prm.resource}) (RFC 9728 §3.3)`,
    };
  }

  if (typeof prm.resource === 'string') {
    const resMatch = matchCanonicalResourceUri(prm.resource, mcpUrl);
    if (!resMatch.match) {
      const detail = resMatch.declaredCanonical
        ? `protected resource metadata at ${fetchedUrl} declares resource "${prm.resource}" (normalized "${resMatch.declaredCanonical}"), which does not match target "${mcpUrl}" (normalized "${resMatch.targetCanonical}") (RFC 9728 §3.3)`
        : `protected resource metadata at ${fetchedUrl} declares invalid resource "${prm.resource}" (${resMatch.reason}) for target "${mcpUrl}" (RFC 9728 §3.3)`;
      return {
        status: 'invalid',
        prmUrl: fetchedUrl,
        source,
        issuers: [],
        triedUrls,
        ...(insecureMeta ? { insecureResourceMetadata: insecureMeta } : {}),
        reason: detail,
      };
    }
  }

  const issuers = validHttpUrls(prm.authorization_servers);
  if (issuers.length === 0) {
    return {
      status: 'invalid',
      prmUrl: fetchedUrl,
      source,
      issuers: [],
      triedUrls,
      ...(insecureMeta ? { insecureResourceMetadata: insecureMeta } : {}),
      reason: `protected resource metadata at ${fetchedUrl} omits a non-empty authorization_servers array`,
    };
  }

  const hasBearerMethodsSupported =
    'bearer_methods_supported' in prm && prm.bearer_methods_supported !== undefined;
  const hasScopesSupported = Array.isArray(prm.scopes_supported);
  const scopesSupported = hasScopesSupported
    ? (prm.scopes_supported as unknown[]).filter((s): s is string => typeof s === 'string')
    : undefined;

  return {
    status: 'valid',
    prmUrl: fetchedUrl,
    source,
    issuers,
    hasBearerMethodsSupported,
    bearerMethodsSupported: hasBearerMethodsSupported ? prm.bearer_methods_supported : undefined,
    hasScopesSupported,
    scopesSupported,
    ...(insecureMeta ? { insecureResourceMetadata: insecureMeta } : {}),
    triedUrls,
  };
}

/**
 * Locate authorization server metadata for a single issuer URL per RFC 8414
 * and OpenID Connect Discovery 1.0 (MCP 2026-07-28 Authorization Server Discovery).
 * Never sends target authentication headers to metadata URLs.
 */
async function discoverSingleAuthServerMetadata(
  issuer: string,
  timeoutMs: number,
): Promise<{ metadata: any; url: string; expectedIssuer: string } | null> {
  let iu: URL;
  try {
    iu = new URL(issuer);
  } catch {
    return null;
  }
  const ipath = iu.pathname.replace(/\/+$/, '');
  const candidates = ipath
    ? [
        `${iu.origin}/.well-known/oauth-authorization-server${ipath}`,
        `${iu.origin}/.well-known/openid-configuration${ipath}`,
        `${iu.origin}${ipath}/.well-known/openid-configuration`,
      ]
    : [
        `${iu.origin}/.well-known/oauth-authorization-server`,
        `${iu.origin}/.well-known/openid-configuration`,
      ];

  const tried = new Set<string>();
  for (const mc of candidates) {
    if (tried.has(mc)) continue;
    tried.add(mc);
    const m = await fetchJson(mc, timeoutMs);
    if (
      isPlainObject(m) &&
      (typeof m.issuer === 'string' ||
        typeof m.authorization_endpoint === 'string' ||
        typeof m.token_endpoint === 'string' ||
        typeof m.registration_endpoint === 'string' ||
        Array.isArray(m.code_challenge_methods_supported))
    ) {
      return { metadata: m, url: mc, expectedIssuer: issuer };
    }
  }
  return null;
}

function validateBearerMethods(
  prm: ProtectedResourceOutcome,
  label: string,
  findings: Finding[],
  notes: string[],
): void {
  if (!prm.hasBearerMethodsSupported) return;
  const raw = prm.bearerMethodsSupported;
  const includesHeader = Array.isArray(raw) && raw.includes('header');
  if (includesHeader) {
    notes.push(
      `auth-unsupported-bearer-method: passed (${prm.prmUrl}) - bearer_methods_supported includes "header"`,
    );
    return;
  }
  const detail = `protected resource metadata at ${prm.prmUrl} advertises bearer_methods_supported=${JSON.stringify(raw)}, which does not include "header" (required by RFC 6750 and MCP OAuth 2.1)`;
  findings.push(runtimeFinding('auth-unsupported-bearer-method', label, detail));
  notes.push(`auth-unsupported-bearer-method: ERROR - ${detail}`);
}

function validateChallengedScopes(
  rawScope: string | undefined,
  supportedScopes: string[] | null,
  scopeSource: string,
  label: string,
  findings: Finding[],
  notes: string[],
): void {
  if (!rawScope || !rawScope.trim()) return;
  const challenged = [...new Set(rawScope.trim().split(/\s+/).filter(Boolean))];
  if (challenged.length === 0) return;
  if (!supportedScopes) {
    notes.push(
      `auth-scope-mismatch: inconclusive - challenged scope(s) (${challenged.join(' ')}) could not be checked because neither PRM nor AS metadata advertises scopes_supported`,
    );
    return;
  }
  const allowed = new Set(supportedScopes);
  const missing = challenged.filter((s) => !allowed.has(s));
  if (missing.length > 0) {
    const detail = `WWW-Authenticate challenged scope(s) ${JSON.stringify(missing)} not listed in scopes_supported (${JSON.stringify(supportedScopes)}) from ${scopeSource}`;
    findings.push(runtimeFinding('auth-scope-mismatch', label, detail));
    notes.push(`auth-scope-mismatch: WARN - ${detail}`);
  } else {
    notes.push(
      `auth-scope-mismatch: passed - challenged scope(s) (${challenged.join(' ')}) listed in scopes_supported (${scopeSource})`,
    );
  }
}

function auditAuthServerMetadata(
  found: { metadata: any; url: string; expectedIssuer: string },
  label: string,
  findings: Finding[],
  notes: string[],
): void {
  const m = found.metadata;
  const issTag = found.expectedIssuer;
  const hasReg = typeof m.registration_endpoint === 'string' && m.registration_endpoint.trim().length > 0;
  const hasCimd = m.client_id_metadata_document_supported === true;

  if (hasReg && !hasCimd) {
    findings.push(
      runtimeFinding(
        'dcr-still-advertised',
        label,
        `authorization-server metadata for issuer "${issTag}" at ${found.url} advertises registration_endpoint (${m.registration_endpoint}) with no client_id_metadata_document_supported alternative`,
      ),
    );
    notes.push(
      `dcr-still-advertised: WARN (${issTag}) - registration_endpoint advertised with no CIMD alternative`,
    );
  } else if (hasReg) {
    notes.push(
      `dcr-still-advertised: passed (${issTag}) - client_id_metadata_document_supported: true (registration_endpoint remains as a backwards-compatibility fallback)`,
    );
    notes.push(`auth-missing-cimd: passed (${issTag}) - client_id_metadata_document_supported: true`);
  } else if (!hasCimd) {
    findings.push(
      runtimeFinding(
        'auth-missing-cimd',
        label,
        `authorization-server metadata for issuer "${issTag}" at ${found.url} omits client_id_metadata_document_supported: true (no Client ID Metadata Document support advertised)`,
      ),
    );
    notes.push(`dcr-still-advertised: clean (${issTag}) - no registration_endpoint advertised`);
    notes.push(
      `auth-missing-cimd: WARN (${issTag}) - metadata omits client_id_metadata_document_supported: true`,
    );
  } else {
    notes.push(`dcr-still-advertised: clean (${issTag}) - no registration_endpoint advertised`);
    notes.push(`auth-missing-cimd: passed (${issTag}) - client_id_metadata_document_supported: true`);
  }

  const hasIssuer = typeof m.issuer === 'string' && m.issuer.trim().length > 0;
  if (!hasIssuer) {
    findings.push(
      runtimeFinding(
        'auth-metadata-missing-iss',
        label,
        `authorization-server metadata for issuer "${issTag}" at ${found.url} omits required issuer field (RFC 8414 §3.3)`,
      ),
    );
    notes.push(`auth-metadata-missing-iss: WARN (${issTag}) - metadata omits required issuer field`);
  } else if (m.issuer !== issTag) {
    findings.push(
      runtimeFinding(
        'auth-metadata-missing-iss',
        label,
        `authorization-server metadata for issuer "${issTag}" at ${found.url} declares issuer "${m.issuer}", which does not match expected issuer "${issTag}" (RFC 8414 §3.3)`,
      ),
    );
    notes.push(
      `auth-metadata-missing-iss: WARN (${issTag}) - metadata issuer "${m.issuer}" does not match expected issuer`,
    );
  } else if (m.authorization_response_iss_parameter_supported === true) {
    notes.push(
      `auth-metadata-missing-iss: passed (${issTag}) - issuer matches and authorization_response_iss_parameter_supported: true`,
    );
  } else {
    findings.push(
      runtimeFinding(
        'auth-metadata-missing-iss',
        label,
        `authorization-server metadata for issuer "${issTag}" at ${found.url} omits authorization_response_iss_parameter_supported (RFC 9207)`,
      ),
    );
    notes.push(
      `auth-metadata-missing-iss: WARN (${issTag}) - metadata omits authorization_response_iss_parameter_supported`,
    );
  }

  const challengeMethods = Array.isArray(m.code_challenge_methods_supported)
    ? m.code_challenge_methods_supported
    : null;
  if (challengeMethods && challengeMethods.includes('S256')) {
    notes.push(
      `auth-missing-pkce-s256: passed (${issTag}) - code_challenge_methods_supported includes S256`,
    );
  } else {
    const detail = challengeMethods
      ? `code_challenge_methods_supported (${JSON.stringify(challengeMethods)}) does not include "S256"`
      : 'omits code_challenge_methods_supported';
    findings.push(
      runtimeFinding(
        'auth-missing-pkce-s256',
        label,
        `authorization-server metadata for issuer "${issTag}" at ${found.url} ${detail}. MCP 2026-07-28 clients MUST verify PKCE S256 support before proceeding`,
      ),
    );
    notes.push(`auth-missing-pkce-s256: ERROR (${issTag}) - ${detail}`);
  }
}

/**
 * Evaluate RFC 9728 Protected Resource Metadata and OAuth 2.1 Authorization
 * Server metadata across all listed issuers (DCR deprecation, CIMD, RFC 9207 /
 * RFC 8414 issuer, PKCE S256, bearer_methods_supported, scopes_supported,
 * HTTPS enforcement, and HTTP 403 insufficient_scope checks).
 */
async function evaluateHttpAuthCompliance(input: {
  mcpUrl: string;
  label: string;
  timeoutMs: number;
  challengeStatus?: 401 | 403;
  wwwAuthenticate: string[];
  allowInsecureHttp?: boolean;
  onWarning?: (msg: string) => void;
}): Promise<{ findings: Finding[]; notes: string[] }> {
  const findings: Finding[] = [];
  const notes: string[] = [];
  let u: URL;
  try {
    u = new URL(input.mcpUrl);
  } catch {
    return { findings, notes };
  }

  const ch = selectChallengeResourceMetadata(input.wwwAuthenticate);
  if (input.challengeStatus === 401) {
    if (input.wwwAuthenticate.length === 0) {
      notes.push(
        '401 challenge: no WWW-Authenticate header present; falling back to /.well-known/oauth-protected-resource',
      );
    } else if (ch.resourceMetadata !== undefined) {
      notes.push(
        `401 challenge: WWW-Authenticate (${ch.scheme ?? 'Bearer'}) resource_metadata: ${ch.resourceMetadata}${ch.scope ? `, scope: ${ch.scope}` : ''}`,
      );
    } else {
      notes.push(
        `401 challenge: WWW-Authenticate (${ch.scheme ?? 'challenge'}) without resource_metadata${ch.scope ? `, scope: ${ch.scope}` : ''}; falling back to /.well-known/oauth-protected-resource`,
      );
    }
  } else if (input.challengeStatus === 403) {
    notes.push(
      `403 insufficient_scope challenge: WWW-Authenticate (${ch.scheme ?? 'Bearer'})${ch.resourceMetadata ? ` resource_metadata: ${ch.resourceMetadata}` : ' without resource_metadata'}${ch.scope ? `, scope: ${ch.scope}` : ', scope: (omitted)'}`,
    );
    if (!ch.scope || !ch.scope.trim()) {
      const detail = `HTTP 403 WWW-Authenticate (${ch.scheme ?? 'Bearer'}) returned error="insufficient_scope" without a non-empty scope="..." parameter`;
      findings.push(runtimeFinding('auth-insufficient-scope-missing-scope', input.label, detail));
      notes.push(`auth-insufficient-scope-missing-scope: WARN - ${detail}`);
    }
  }

  const prm = await discoverProtectedResourceMetadata(
    input.mcpUrl,
    input.wwwAuthenticate,
    input.timeoutMs,
    notes,
    { allowInsecureHttp: input.allowInsecureHttp, onWarning: input.onWarning },
  );

  if (prm.insecureResourceMetadata) {
    const info = prm.insecureResourceMetadata;
    const detail = info.refused
      ? `WWW-Authenticate resource_metadata URL "${info.url}" uses plain http:// on non-loopback host "${info.host}"; refused to fetch (non-loopback metadata URLs MUST use HTTPS)`
      : `WWW-Authenticate resource_metadata URL "${info.url}" uses plain http:// on non-loopback host "${info.host}" (fetched only because --allow-insecure-http was set; non-loopback metadata URLs MUST use HTTPS)`;
    findings.push(runtimeFinding('auth-insecure-resource-metadata', input.label, detail));
    notes.push(`auth-insecure-resource-metadata: ERROR - ${detail}`);
    if (prm.status === 'insecure') {
      notes.push(
        'authorization-server-metadata: skipped - refused to fetch insecure plain http:// resource_metadata URL',
      );
      return { findings, notes };
    }
  }

  if (prm.status === 'valid') {
    const via =
      prm.source === 'www-authenticate'
        ? 'WWW-Authenticate resource_metadata'
        : '.well-known/oauth-protected-resource';
    notes.push(
      `protected-resource-metadata: passed - discovered via ${via} (${prm.prmUrl}); authorization_servers: ${prm.issuers.join(', ')}`,
    );
    validateBearerMethods(prm, input.label, findings, notes);
  } else if (
    input.challengeStatus === 401 ||
    input.challengeStatus === 403 ||
    prm.status === 'invalid'
  ) {
    const detail =
      prm.reason ??
      `HTTP ${input.challengeStatus ?? 401} endpoint yielded no RFC 9728 Protected Resource Metadata`;
    findings.push(runtimeFinding('auth-missing-resource-metadata', input.label, detail));
    notes.push(`auth-missing-resource-metadata: ERROR - ${detail}`);
  }

  const issuersToAudit = prm.status === 'valid' ? prm.issuers : [u.origin];
  let discoveredCount = 0;
  let hasAsScopes = false;
  const asScopes = new Set<string>();

  for (const issuer of issuersToAudit) {
    const found = await discoverSingleAuthServerMetadata(issuer, input.timeoutMs);
    if (!found) {
      if (prm.status === 'valid') {
        notes.push(
          `authorization-server-metadata (${issuer}): inconclusive - could not fetch metadata from RFC 8414 or OIDC discovery endpoints`,
        );
      }
      continue;
    }
    discoveredCount++;
    if (Array.isArray(found.metadata.scopes_supported)) {
      hasAsScopes = true;
      for (const s of found.metadata.scopes_supported) {
        if (typeof s === 'string') asScopes.add(s);
      }
    }
    auditAuthServerMetadata(found, input.label, findings, notes);
  }

  if (discoveredCount === 0) {
    notes.push(
      'dcr-still-advertised / auth-metadata-missing-iss: inconclusive - no authorization-server metadata advertised (the server may not use OAuth)',
    );
    if (prm.status === 'valid') {
      notes.push(
        `auth-missing-pkce-s256 / auth-missing-cimd: inconclusive - could not fetch authorization-server metadata from ${prm.issuers.join(', ')}`,
      );
    }
  }

  if (ch.scope && ch.scope.trim()) {
    const supported = prm.hasScopesSupported
      ? prm.scopesSupported!
      : hasAsScopes
        ? [...asScopes]
        : null;
    const scopeSource = prm.hasScopesSupported
      ? `protected resource metadata (${prm.prmUrl})`
      : 'authorization-server metadata';
    validateChallengedScopes(ch.scope, supported, scopeSource, input.label, findings, notes);
  }

  return { findings, notes };
}

/**
 * Sniff the legacy two-endpoint HTTP+SSE transport (SEP-2596): GET the MCP
 * endpoint with `Accept: text/event-stream` on a fresh connection and watch for
 * an `event: endpoint` frame. Only a 2xx `text/event-stream` response that
 * actually delivers the endpoint event is 'legacy' — 405/404/non-SSE/JSON
 * answers are 'clean' (a correctly migrated Streamable HTTP server has no GET
 * stream), and everything else (network failure, an SSE stream that never
 * names an endpoint before the timeout) is 'inconclusive', never a violation.
 * The stream and its socket are aborted before returning so the event loop
 * drains (no lingering connection, no process.exit).
 */
async function sniffLegacySse(
  url: string,
  timeoutMs: number,
  baseHeaders?: Record<string, string>,
): Promise<{ kind: 'legacy' | 'clean' | 'inconclusive'; detail: string }> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  const headers: Record<string, string> = {};
  if (baseHeaders) for (const [k, v] of Object.entries(baseHeaders)) headers[k.toLowerCase()] = v;
  headers.accept = 'text/event-stream';
  let res: Response;
  try {
    res = await fetch(url, {
      method: 'GET',
      headers,
      signal: ctrl.signal,
    });
  } catch (err) {
    clearTimeout(timer);
    return { kind: 'inconclusive', detail: `GET failed (${(err as Error).message})` };
  }
  try {
    const ct = res.headers.get('content-type') ?? '';
    if (!res.ok || !ct.includes('text/event-stream')) {
      // Drain/cancel whatever body exists so the connection is released.
      return {
        kind: 'clean',
        detail: `GET answered ${res.status}${ct ? ` (content-type ${ct})` : ''} — no legacy SSE stream`,
      };
    }
    const reader = res.body?.getReader();
    if (!reader) {
      return { kind: 'inconclusive', detail: 'SSE response had no readable body' };
    }
    const decoder = new TextDecoder();
    let buf = '';
    try {
      while (buf.length < 65536) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        if (/^event:\s*endpoint\s*$/m.test(buf)) {
          return {
            kind: 'legacy',
            detail: `GET ${url} → ${res.status} text/event-stream delivering an \`event: endpoint\` frame`,
          };
        }
      }
    } catch {
      /* stream aborted (timeout) or broke — fall through to inconclusive */
    }
    return {
      kind: 'inconclusive',
      detail: 'GET returned an SSE stream but no `event: endpoint` frame arrived before the timeout',
    };
  } finally {
    clearTimeout(timer);
    ctrl.abort(); // destroy the stream and its socket so the event loop drains
    try {
      await res.body?.cancel();
    } catch {
      /* already aborted/consumed */
    }
  }
}

/**
 * Runs the seventeen `--spec 2026-07-28` compliance checks and returns the
 * findings plus human-readable notes to fold into the ProbeResult:
 *   1. stateless-no-session          ERROR — a no-session request must not be refused
 *   2. stateless-no-init             ERROR — a no-handshake request must be answered
 *   3. required-headers              ERROR — Mcp-Method must be accepted (HTTP)
 *   3b. header-mismatch-accepted     WARN  — mismatched Mcp-Method must be rejected (HTTP)
 *   4. deprecated-sampling           WARN  — server issued sampling/createMessage
 *   5. deprecated-roots              WARN  — roots/list returned a result
 *   6. deprecated-logging            WARN  — server emitted notifications/message
 *   7. missing-result-type           ERROR — results must carry resultType (SEP-2322)
 *   8. missing-cacheable-fields      WARN  — list results must carry ttlMs/cacheScope (SEP-2549)
 *   9. legacy-error-code-renumbered  ERROR — -32001/-32003/-32004 → -32020/-32021/-32022
 *  10. ping-still-answered           WARN  — the removed ping must be -32601
 *  11. dcr-still-advertised          WARN  — AS metadata advertises registration_endpoint
 *                                            with no CIMD alternative (PR #2858)
 *  12. auth-metadata-missing-iss     WARN  — AS metadata omits/mismatches issuer or omits
 *                                            authorization_response_iss_parameter_supported (SEP-2468)
 *  13. auth-missing-resource-metadata ERROR — HTTP 401 endpoint lacks RFC 9728 PRM or
 *                                            non-empty authorization_servers
 *  14. auth-missing-pkce-s256        ERROR — AS metadata omits code_challenge_methods_supported
 *                                            containing "S256"
 *  15. auth-missing-cimd             WARN  — AS metadata omits client_id_metadata_document_supported: true
 *  16. legacy-sse-transport          WARN  — GET on the endpoint serves the legacy
 *                                            two-endpoint HTTP+SSE transport (SEP-2596)
 */
async function runSpecChecks(
  target: ProbeTarget,
  opts: ProbeOptions,
): Promise<{ findings: Finding[]; notes: string[] }> {
  const label = targetLabel(target);
  const findings: Finding[] = [];
  const notes: string[] = [];
  const isHttp = target.kind === 'http';
  const conn = openConnection(target, '2026-07-28');

  // Passively watch for deprecated server→client traffic while we drive the
  // connection (checks 4 & 6). Register before the first request so the window
  // covers everything the server sends.
  let sawSampling = false;
  let sawLogging = false;
  const unsub = conn.onServerMessage?.((m) => {
    if (m && m.method === 'sampling/createMessage') sawSampling = true;
    if (m && m.method === 'notifications/message') sawLogging = true;
  });

  try {
    // Checks 1 & 2 — a single stateless (no session), no-initialize tools/list.
    let resp: JsonRpcResponse;
    try {
      resp = await conn.request('tools/list', { _meta: statelessMeta() }, opts.timeoutMs);
    } catch (err) {
      resp = { error: { message: (err as Error).message } };
    }
    if (resp.error) {
      const code = resp.error.code;
      const message = resp.error.message ?? '';
      const evidence =
        `stateless tools/list (no session, no initialize) was rejected: ${code ?? '?'} ${message}`.trim();
      const isSession = SESSION_ERR_RE.test(message);
      const isUninit = UNINIT_ERR_RE.test(message);
      if (isSession) {
        findings.push(runtimeFinding('stateless-no-session', label, evidence));
        notes.push(`stateless-no-session: FAIL — server requires a session (${code ?? '?'})`);
      } else {
        notes.push('stateless-no-session: passed — no session was required');
      }
      // Per the brief, an "uninitialized" OR a "session" rejection fails no-init.
      if (isUninit || isSession) {
        findings.push(runtimeFinding('stateless-no-init', label, evidence));
        notes.push(`stateless-no-init: FAIL — request rejected without an initialize handshake (${code ?? '?'})`);
      } else {
        notes.push(`stateless-no-init: inconclusive — rejected for an unrelated reason (${code ?? '?'})`);
      }
    } else if (Array.isArray(resp.result?.tools)) {
      notes.push('stateless-no-session: passed — no session was required');
      notes.push('stateless-no-init: passed — answered the first request with no handshake');
    } else {
      notes.push('stateless-no-session / stateless-no-init: inconclusive — no tools array in the answer');
    }

    // Check 3 — the required Mcp-Method routing header and mismatch rejection
    // (HTTP only; stdio has no request headers).
    if (!isHttp) {
      notes.push(
        'required-headers: skipped — Mcp-Method/Mcp-Name are a Streamable HTTP concern; target is stdio',
      );
    } else {
      let hdrResp: JsonRpcResponse;
      try {
        hdrResp = await conn.request('tools/list', { _meta: statelessMeta() }, opts.timeoutMs, {
          'mcp-method': 'tools/list',
        });
      } catch (err) {
        hdrResp = { error: { message: (err as Error).message } };
      }
      if (!hdrResp.error) {
        try {
          const mismatchResp = await conn.request(
            'tools/list',
            { _meta: statelessMeta() },
            opts.timeoutMs,
            { 'mcp-method': 'prompts/list' },
          );
          if (mismatchResp.error) {
            const mCode = mismatchResp.error.code;
            const mMsg = mismatchResp.error.message ?? '';
            if (mCode === -32001) {
              findings.push(
                runtimeFinding(
                  'legacy-error-code-renumbered',
                  label,
                  'mismatched Mcp-Method header was answered with the pre-final code -32001 (final 2026-07-28 code: -32020)',
                ),
              );
              notes.push(
                'required-headers: passed (accepted Mcp-Method) · legacy-error-code-renumbered: WARN — header mismatch returned pre-final -32001 instead of -32020',
              );
            } else if (
              mCode === -32020 ||
              mCode === -400 ||
              /mismatch|header|mcp-method/i.test(mMsg)
            ) {
              notes.push(
                `required-headers: passed — server accepted Mcp-Method and rejected a mismatched Mcp-Method header (${mCode ?? 'error'})`,
              );
            } else {
              notes.push(
                `required-headers: passed (accepted Mcp-Method) · header-mismatch check inconclusive — server returned ${mCode ?? '?'} instead of -32020 / HTTP 400`,
              );
            }
          } else {
            findings.push(
              runtimeFinding(
                'header-mismatch-accepted',
                label,
                'tools/list carrying mismatched header Mcp-Method: prompts/list was accepted instead of rejected with HTTP 400 / -32020',
              ),
            );
            notes.push(
              'required-headers: passed (accepted Mcp-Method) · header-mismatch-accepted: WARN — mismatched Mcp-Method header was not rejected',
            );
          }
        } catch (err) {
          notes.push(
            `required-headers: passed — server accepted Mcp-Method (mismatch check inconclusive: ${(err as Error).message})`,
          );
        }
      } else if (/header|mcp-method|mcp-name|routing/i.test(hdrResp.error.message ?? '')) {
        const evidence =
          `tools/list carrying the Mcp-Method header was rejected: ${hdrResp.error.code ?? '?'} ${hdrResp.error.message ?? ''}`.trim();
        findings.push(runtimeFinding('required-headers', label, evidence));
        notes.push('required-headers: FAIL — server errored on the required routing headers');
      } else {
        notes.push(
          `required-headers: inconclusive — request errored for an unrelated reason (${hdrResp.error.code ?? '?'})`,
        );
      }
    }

    // Check 5 — a roots/list that returns a result means the deprecated roots
    // capability is in use.
    try {
      const rootsResp = await conn.request('roots/list', { _meta: statelessMeta() }, opts.timeoutMs);
      if (!rootsResp.error && rootsResp.result && typeof rootsResp.result === 'object') {
        const roots = (rootsResp.result as { roots?: unknown }).roots;
        const count = Array.isArray(roots) ? ` (${roots.length} root(s))` : '';
        findings.push(
          runtimeFinding(
            'deprecated-roots',
            label,
            `roots/list returned a result${count} — the deprecated roots capability is in use`,
          ),
        );
        notes.push('deprecated-roots: WARN — server answered roots/list with a result');
      } else {
        notes.push(`deprecated-roots: clean — roots/list not served (${rootsResp.error?.code ?? 'no result'})`);
      }
    } catch (err) {
      notes.push(`deprecated-roots: inconclusive — ${(err as Error).message}`);
    }

    // Checks 4 & 6 — give the server the spec's window (up to 5 s) to emit
    // deprecated server→client traffic, resolving early once both are seen.
    if (conn.onServerMessage) {
      await waitUntil(() => sawSampling && sawLogging, Math.min(5000, opts.timeoutMs));
      if (sawSampling) {
        findings.push(
          runtimeFinding('deprecated-sampling', label, 'server issued a sampling/createMessage request'),
        );
        notes.push('deprecated-sampling: WARN — server issued sampling/createMessage');
      } else {
        notes.push('deprecated-sampling: clean — no sampling/createMessage observed');
      }
      if (sawLogging) {
        findings.push(
          runtimeFinding(
            'deprecated-logging',
            label,
            'server emitted a notifications/message log notification',
          ),
        );
        notes.push('deprecated-logging: WARN — server emitted notifications/message');
      } else {
        notes.push('deprecated-logging: clean — no notifications/message observed');
      }
    } else {
      notes.push(
        'deprecated-sampling / deprecated-logging: skipped — this transport cannot observe server-initiated traffic',
      );
    }

    // --- Checks 7-10 (added in 0.9.0 from the FINAL 2026-07-28 changelog) ---
    // Each is cross-checked like the rest of the suite: a dead or non-MCP
    // server never produces a false violation — an unreachable server already
    // failed the main probe (exit 2), and every inconclusive outcome below is
    // reported as a note, not a finding.

    // Checks 7 & 8 — resultType (SEP-2322) and ttlMs/cacheScope (SEP-2549) on
    // the cacheable list results. tools/list was already fetched above; the
    // other cacheable endpoints are probed and skipped cleanly on -32601.
    {
      const missingResultType: string[] = [];
      const missingCacheable: string[] = [];
      let inspected = 0;
      const inspect = (method: string, result: any) => {
        if (!result || typeof result !== 'object') return;
        inspected++;
        if (result.resultType !== 'complete' && result.resultType !== 'input_required') {
          missingResultType.push(method);
        }
        if (
          typeof result.ttlMs !== 'number' ||
          (result.cacheScope !== 'public' && result.cacheScope !== 'private')
        ) {
          missingCacheable.push(method);
        }
      };
      if (!resp.error && resp.result) inspect('tools/list', resp.result);
      for (const method of ['prompts/list', 'resources/list', 'resources/templates/list']) {
        try {
          const r = await conn.request(method, { _meta: statelessMeta() }, opts.timeoutMs);
          if (!r.error && r.result) inspect(method, r.result);
          // -32601 (not implemented) or any other error: skipped, never flagged.
        } catch {
          /* unreachable/timeout on an optional endpoint — skip */
        }
      }
      if (inspected === 0) {
        notes.push(
          'missing-result-type / missing-cacheable-fields: inconclusive — no successful list result to inspect',
        );
      } else {
        if (missingResultType.length > 0) {
          findings.push(
            runtimeFinding(
              'missing-result-type',
              label,
              `result(s) without a valid resultType ("complete" | "input_required"): ${missingResultType.join(', ')}`,
            ),
          );
          notes.push(`missing-result-type: FAIL — no resultType on ${missingResultType.join(', ')}`);
        } else {
          notes.push(`missing-result-type: passed — every inspected result carries resultType`);
        }
        if (missingCacheable.length > 0) {
          findings.push(
            runtimeFinding(
              'missing-cacheable-fields',
              label,
              `cacheable result(s) without ttlMs + cacheScope ("public" | "private"): ${missingCacheable.join(', ')}`,
            ),
          );
          notes.push(`missing-cacheable-fields: WARN — ttlMs/cacheScope missing on ${missingCacheable.join(', ')}`);
        } else {
          notes.push('missing-cacheable-fields: passed — inspected results carry ttlMs and cacheScope');
        }
      }
    }

    // Check 9 — legacy-error-code-renumbered. Send a request declaring an
    // unsupported protocolVersion: the final spec answers
    // UnsupportedProtocolVersionError -32022; a pre-final server still answers
    // -32004 (or -32001/-32003 for its header/capability cousins).
    try {
      const bogus = {
        ...statelessMeta(),
        'io.modelcontextprotocol/protocolVersion': '2099-01-01',
      };
      const r = await conn.request('tools/list', { _meta: bogus }, opts.timeoutMs, {
        'mcp-protocol-version': '2099-01-01',
      });
      const code = r.error?.code;
      if (code === -32001 || code === -32003 || code === -32004) {
        const renumbered = { '-32001': '-32020', '-32003': '-32021', '-32004': '-32022' }[String(code) as '-32001'];
        findings.push(
          runtimeFinding(
            'legacy-error-code-renumbered',
            label,
            `an unsupported protocolVersion was answered with the pre-final code ${code} (final 2026-07-28 code: ${renumbered})`,
          ),
        );
        notes.push(`legacy-error-code-renumbered: FAIL — server answered ${code} (must be ${renumbered})`);
      } else if (code === -32020 || code === -32021 || code === -32022) {
        notes.push(`legacy-error-code-renumbered: passed — server uses the final code ${code}`);
      } else if (!r.error) {
        notes.push(
          'legacy-error-code-renumbered: inconclusive — server accepted an unsupported protocolVersion (silent acceptance; see fixture 09-downgrade-refusal)',
        );
      } else {
        notes.push(
          `legacy-error-code-renumbered: inconclusive — rejected with an unrelated code (${code ?? '?'})`,
        );
      }
    } catch (err) {
      notes.push(`legacy-error-code-renumbered: inconclusive — ${(err as Error).message}`);
    }

    // Check 10 — ping-still-answered. The removed ping method must be -32601.
    try {
      const r = await conn.request('ping', { _meta: statelessMeta() }, opts.timeoutMs);
      if (!r.error) {
        findings.push(
          runtimeFinding(
            'ping-still-answered',
            label,
            'a ping request returned a result — the method is removed in 2026-07-28 and must be answered -32601',
          ),
        );
        notes.push('ping-still-answered: WARN — server answered the removed ping method with a result');
      } else if (r.error.code === -32601) {
        notes.push('ping-still-answered: passed — ping is answered -32601 (method not found)');
      } else {
        notes.push(
          `ping-still-answered: inconclusive — ping rejected for an unrelated reason (${r.error.code ?? '?'})`,
        );
      }
    } catch (err) {
      notes.push(`ping-still-answered: inconclusive — ${(err as Error).message}`);
    }

    // Checks 11 & 12 (+ 0.19.0 RFC 9728, PKCE S256, CIMD) — authorization-server
    // metadata. Pure well-known HTTP lookups, independent of the MCP connection.
    // Never sends target authentication headers to PRM/AS metadata URLs.
    if (!isHttp) {
      notes.push(
        'dcr-still-advertised / auth-metadata-missing-iss: skipped — authorization-server metadata is an HTTP concern; target is stdio',
      );
      notes.push(
        'auth-missing-resource-metadata / auth-missing-pkce-s256 / auth-missing-cimd: skipped — target is stdio',
      );
    } else {
      const auth = await evaluateHttpAuthCompliance({
        mcpUrl: (target as { url: string }).url,
        label,
        timeoutMs: opts.timeoutMs,
        wwwAuthenticate: [],
        allowInsecureHttp: Boolean(opts.allowInsecureHttp),
        onWarning: opts.onWarning,
      });
      findings.push(...auth.findings);
      notes.push(...auth.notes);
    }

    // Check 13 — legacy-sse-transport (SEP-2596). A fresh GET on the endpoint
    // after the existing path completes; only an actually-delivered
    // `event: endpoint` SSE frame is a WARN — everything else is a clean or
    // inconclusive note, never a violation.
    if (!isHttp) {
      notes.push(
        'legacy-sse-transport: skipped — the HTTP+SSE transport is an HTTP concern; target is stdio',
      );
    } else {
      const sse = await sniffLegacySse(
        (target as { url: string }).url,
        opts.timeoutMs,
        (target as { headers?: Record<string, string> }).headers,
      );
      if (sse.kind === 'legacy') {
        findings.push(runtimeFinding('legacy-sse-transport', label, sse.detail));
        notes.push(
          'legacy-sse-transport: WARN — GET returned an SSE stream whose first event is `endpoint` (legacy HTTP+SSE transport)',
        );
      } else if (sse.kind === 'clean') {
        notes.push(`legacy-sse-transport: clean — ${sse.detail}`);
      } else {
        notes.push(`legacy-sse-transport: inconclusive — ${sse.detail}`);
      }
    }
  } finally {
    unsub?.();
    conn.close();
  }

  return { findings, notes };
}

function redactProbeResult(result: ProbeResult, secrets: Set<string>): ProbeResult {
  const clean = (s: string) => redactSecretsInText(s, secrets);
  return {
    ...result,
    target: clean(result.target),
    notes: result.notes.map(clean),
    ...(result.fuzz
      ? {
          fuzz: {
            ...result.fuzz,
            failures: result.fuzz.failures.map((f) => ({
              ...f,
              summary: clean(f.summary),
              transcript: f.transcript.map((t) => ({
                ...t,
                ...(t.detail ? { detail: clean(t.detail) } : {}),
              })),
            })),
          },
        }
      : {}),
    findings: result.findings.map((f) => ({
      ...f,
      file: clean(f.file),
      explanation: clean(f.explanation),
      before: clean(f.before),
      after: clean(f.after),
    })),
  };
}

export async function probeServer(target: ProbeTarget, opts: ProbeOptions): Promise<ProbeResult> {
  const label = targetLabel(target);
  const findings: Finding[] = [];
  const notes: string[] = [];
  const secretSet = new Set<string>(opts.extraSecrets ?? []);
  const headerInfo =
    target.kind === 'http' && target.headers
      ? analyzeHeaderRecord(target.headers)
      : { secrets: [], authHeaderNames: [] };
  for (const s of headerInfo.secrets) secretSet.add(s);

  const failProbe = (msg: string): never => {
    throw new ProbeError(redactSecretsInText(msg, secretSet));
  };

  if (target.kind === 'http') {
    let targetUrlObj: URL;
    try {
      targetUrlObj = new URL(target.url);
    } catch {
      failProbe(`invalid HTTP target URL: "${target.url}"`);
    }
    for (const urlDet of detectUrlSecretLiterals(target.url)) {
      for (const s of urlDet.secrets) secretSet.add(s);
    }
    if (
      targetUrlObj!.protocol === 'http:' &&
      !isLoopbackHost(targetUrlObj!.hostname) &&
      headerInfo.authHeaderNames.length > 0
    ) {
      const headerList = headerInfo.authHeaderNames.join(', ');
      if (!opts.allowInsecureHttp) {
        failProbe(
          `refusing to send auth header(s) (${headerList}) over plain http:// to non-loopback host "${targetUrlObj!.hostname}". Use https:// or pass --allow-insecure-http`,
        );
      }
      const warnMsg = `warning: sending auth header(s) (${headerList}) over plain http:// to non-loopback host "${targetUrlObj!.hostname}" (non-loopback endpoints MUST use HTTPS)`;
      notes.push(warnMsg);
      opts.onWarning?.(warnMsg);
    }
  }

  let tools: any[] | null = null;
  let prompts: unknown[] = [];
  let resources: unknown[] = [];
  let statelessOk: boolean | null = null;
  let handshakeOk: boolean | null = null;
  let discoverOk: boolean | null = null;
  let errorCodeOk: boolean | null = null;
  let conn: Connection | null = null;
  let serverCapabilities: Record<string, unknown> | undefined = undefined;

  const isInsufficientScope403 = (attempt: AttemptResult): boolean => {
    if (attempt.httpStatus !== 403 || !attempt.wwwAuthenticate?.length) return false;
    const ch = selectChallengeResourceMetadata(attempt.wwwAuthenticate);
    return ch.error?.toLowerCase() === 'insufficient_scope';
  };

  const handleAuthChallenge = async (
    attempt: AttemptResult,
    status: 401 | 403,
  ): Promise<ProbeResult> => {
    if (target.kind !== 'http') {
      failProbe(`unexpected HTTP ${status} on non-HTTP target: ${attempt.evidence}`);
    }
    if (status === 401 && headerInfo.authHeaderNames.length > 0) {
      failProbe(
        `authentication failed (HTTP 401 Unauthorized) with supplied auth header(s): ${attempt.evidence}`,
      );
    }
    if (!opts.specChecks || opts.specVersion !== '2026-07-28') {
      if (status === 403) {
        const ch = selectChallengeResourceMetadata(attempt.wwwAuthenticate ?? []);
        const scopeHint = ch.scope ? ` (required scope: ${ch.scope})` : '';
        failProbe(
          `server returned HTTP 403 Forbidden insufficient_scope${scopeHint} (${attempt.evidence}). Supply a token with the required scope, or use --spec 2026-07-28 to audit OAuth step-up discovery metadata`,
        );
      }
      failProbe(
        `server returned HTTP 401 Unauthorized (${attempt.evidence}). Pass -H "Authorization: Bearer env:MCP_TOKEN" to probe tools, or use --spec 2026-07-28 to audit OAuth discovery metadata`,
      );
    }
    const auth = await evaluateHttpAuthCompliance({
      mcpUrl: (target as { url: string }).url,
      label,
      timeoutMs: opts.timeoutMs,
      challengeStatus: status,
      wwwAuthenticate: attempt.wwwAuthenticate ?? [],
      allowInsecureHttp: Boolean(opts.allowInsecureHttp),
      onWarning: opts.onWarning,
    });
    findings.push(...auth.findings);
    notes.push(...auth.notes);
    if (status === 403) {
      const ch = selectChallengeResourceMetadata(attempt.wwwAuthenticate ?? []);
      const scopePart = ch.scope ? `; required scope: ${ch.scope}` : '';
      notes.push(
        `insufficient-scope-tool-probe-skipped: server returned HTTP 403 Forbidden (insufficient_scope${scopePart}); skipped tools/list, server/discover, resource error code, apps, and RPC checks 1-10`,
      );
    } else {
      notes.push(
        'unauthenticated-tool-probe-skipped: server returned HTTP 401 Unauthorized; skipped tools/list, server/discover, resource error code, apps, and RPC checks 1-10 (pass -H "Authorization: Bearer env:TOKEN" for full probe)',
      );
    }
    return redactProbeResult(
      {
        target: label,
        transport: 'http',
        specVersion: opts.specVersion,
        findings,
        toolCount: 0,
        tools: [],
        promptCount: 0,
        prompts: [],
        resourceCount: 0,
        resources: [],
        statelessOk: null,
        handshakeOk: null,
        discoverOk: null,
        errorCodeOk: null,
        unauthenticated: true,
        ...(status === 403 ? { insufficientScope: true } : {}),
        notes,
      },
      secretSet,
    );
  };

  try {
    if (opts.specVersion === '2026-07-28') {
      const st = await tryStateless(target, opts);
      statelessOk = st.ok;
      notes.push(`stateless probe: ${st.evidence}`);
      if (st.ok) {
        tools = st.tools!;
        conn = st.conn!;
      } else if (st.httpStatus === 401) {
        return await handleAuthChallenge(st, 401);
      } else if (isInsufficientScope403(st)) {
        return await handleAuthChallenge(st, 403);
      } else {
        const cl = await tryClassic(target, opts);
        handshakeOk = cl.ok;
        if (cl.ok) {
          // Confirmed: the server works — but only through the removed handshake.
          tools = cl.tools!;
          conn = cl.conn!;
          if (cl.capabilities) serverCapabilities = cl.capabilities;
          notes.push(`fallback probe: ${cl.evidence}`);
          findings.push(runtimeFinding('requires-initialize-handshake', label, st.evidence));
        } else if (cl.httpStatus === 401) {
          return await handleAuthChallenge(cl, 401);
        } else if (isInsufficientScope403(cl)) {
          return await handleAuthChallenge(cl, 403);
        } else {
          failProbe(
            `could not reach the server statelessly (${st.evidence}) nor via the 2025-11-25 initialize handshake (${cl.evidence}) — is it running and speaking MCP?`,
          );
        }
      }

      // The remaining 2026-07-28 checks run on whichever contact path worked,
      // so even a handshake-only server gets a complete migration report.
      const disc = await checkServerDiscover(conn!, label, opts);
      discoverOk = disc.ok;
      if (disc.capabilities) serverCapabilities = disc.capabilities;
      notes.push(disc.note);
      if (disc.finding) findings.push(disc.finding);

      const ec = await checkResourceErrorCode(conn!, label, opts);
      errorCodeOk = ec.ok;
      notes.push(ec.note);
      if (ec.finding) findings.push(ec.finding);
    } else {
      const cl = await tryClassic(target, opts);
      handshakeOk = cl.ok;
      notes.push(`handshake probe: ${cl.evidence}`);
      if (!cl.ok) {
        if (cl.httpStatus === 401) {
          return await handleAuthChallenge(cl, 401);
        }
        if (isInsufficientScope403(cl)) {
          return await handleAuthChallenge(cl, 403);
        }
        failProbe(`could not connect: ${cl.evidence}`);
      }
      tools = cl.tools!;
      conn = cl.conn!;
      if (cl.capabilities) serverCapabilities = cl.capabilities;
    }

    const listParams = opts.specVersion === '2026-07-28' ? { _meta: statelessMeta() } : {};
    let resourcesListPromise: Promise<JsonRpcResponse> | null = null;
    const listResourcesOnce = (): Promise<JsonRpcResponse> => {
      resourcesListPromise ??= conn!.request('resources/list', listParams, opts.timeoutMs);
      return resourcesListPromise;
    };

    if (opts.apps !== false && tools && conn) {
      const appRes = await inspectProbeApps({
        targetLabel: label,
        tools,
        serverCapabilities,
        listResources: listResourcesOnce,
        readResource: (uri) =>
          conn!.request(
            'resources/read',
            { uri, ...listParams },
            opts.timeoutMs,
          ),
      });
      findings.push(...appRes.findings);
      notes.push(...appRes.notes);
    }

    if (conn) {
      const fetchList = async (
        method: string,
        resultKey: string,
        call: () => Promise<JsonRpcResponse>,
      ): Promise<unknown[]> => {
        try {
          const resp = await call();
          if (resp.error) {
            if (resp.error.code === -32601) {
              notes.push(`${method}: not implemented (-32601), skipped`);
            } else {
              notes.push(
                `${method}: returned error ${resp.error.code ?? '?'} ${resp.error.message ?? ''}`.trim(),
              );
            }
            return [];
          }
          const items = resp.result?.[resultKey];
          return Array.isArray(items) ? items : [];
        } catch (err) {
          notes.push(`${method}: skipped (${(err as Error).message})`);
          return [];
        }
      };

      prompts = await fetchList('prompts/list', 'prompts', () =>
        conn!.request('prompts/list', listParams, opts.timeoutMs),
      );
      const listedResources = await fetchList('resources/list', 'resources', listResourcesOnce);
      const listedTemplates = await fetchList('resources/templates/list', 'resourceTemplates', () =>
        conn!.request('resources/templates/list', listParams, opts.timeoutMs),
      );
      resources = [...listedResources, ...listedTemplates];
    }
  } finally {
    conn?.close();
  }

  for (const tool of tools!) {
    if (!tool || typeof tool !== 'object') continue;
    const name = typeof tool.name === 'string' ? tool.name : '(unnamed tool)';
    for (const field of ['inputSchema', 'outputSchema'] as const) {
      const issue = analyzeSchemaDialect(tool[field]);
      if (issue) findings.push(dialectFinding(label, name, field, issue));
    }
    if (opts.security !== false) {
      findings.push(...inspectToolMetadata(tool, { targetLabel: label }));
    }
  }
  if (opts.security !== false) {
    for (const prompt of prompts) {
      findings.push(...inspectPromptMetadata(prompt, { targetLabel: label }));
    }
    for (const resource of resources) {
      findings.push(...inspectResourceMetadata(resource, { targetLabel: label }));
    }
  }

  // The opt-in `--spec 2026-07-28` compliance suite runs on its own fresh
  // connection(s), in addition to everything above.
  if (opts.specChecks && opts.specVersion === '2026-07-28') {
    const extra = await runSpecChecks(target, opts);
    findings.push(...extra.findings);
    notes.push(...extra.notes);
  }

  let fuzzReport: FuzzReport | undefined;
  if (opts.fuzz) {
    const fuzzRes = await runWireFuzzer({
      targetLabel: label,
      transport: target.kind,
      specVersion: opts.specVersion,
      timeoutMs: opts.timeoutMs,
      seed: opts.seed ?? DEFAULT_FUZZ_SEED,
      maxCases: opts.fuzzCases ?? DEFAULT_FUZZ_CASES,
      tools: tools!,
      statelessMeta: statelessMeta(),
      clientInfo: clientInfo(),
      openConnection: (sv) => openConnection(target, sv),
    });
    fuzzReport = fuzzRes.report;
    findings.push(...fuzzRes.findings);
    notes.push(...fuzzRes.notes);
  }

  return redactProbeResult(
    {
      target: label,
      transport: target.kind,
      specVersion: opts.specVersion,
      findings,
      toolCount: tools!.length,
      tools: tools!,
      promptCount: prompts.length,
      prompts,
      resourceCount: resources.length,
      resources,
      statelessOk,
      handshakeOk,
      discoverOk,
      errorCodeOk,
      ...(fuzzReport ? { fuzz: fuzzReport } : {}),
      notes,
    },
    secretSet,
  );
}
