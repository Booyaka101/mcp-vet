/**
 * Offline AI-client MCP configuration discovery, static auditing, opt-in live
 * probing (`--probe`), cross-server tool shadowing correlation, and SHA-256
 * tool pinning (`mcp-vet audit`).
 *
 * By default this module performs ZERO command execution and ZERO network calls.
 * Live probing only runs when `probe: true` (`--probe`) is explicitly enabled.
 */
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Finding, SpecVersion, ViolationId } from './types';
import { AUDIT_RULES } from './rules';
import { locateKey, remoteUrlIssue } from './config-utils';
import { isPlainObject } from './schema-dialect';
import { probeServer, ProbeError, ProbeTarget } from './probe';
import {
  detectArgsSecretLiterals,
  detectConfigSecretLiteral,
  detectUrlSecretLiterals,
  inspectCrossServerShadowing,
  inspectHiddenUnicodeLines,
  redactSecretsInText,
  sanitizeExcerpt,
  ServerToolInventory,
} from './security';
import {
  LiveServerTools,
  PinFileError,
  loadVerifiedPinLockfile,
  savePinFile,
  signPinFile,
  verifyToolPins,
} from './pinning';

export class ClientAuditError extends Error {}

export interface ClientAuditOptions {
  /** Explicit client config file paths (`--client-config`). Skips auto-discovery when non-empty. */
  clientConfigs?: string[];
  /** Override home directory for deterministic testing (or set `MCP_VET_HOME`). */
  homeDir?: string;
  /** Override working directory for deterministic testing (or set `MCP_VET_CWD`). */
  cwd?: string;
  /** Override OS platform for deterministic path discovery testing. */
  platform?: NodeJS.Platform;
  /** Opt in to spawning stdio servers / contacting remote servers. */
  probe?: boolean;
  /** Allow sending auth headers over plain http:// to non-loopback hosts during --probe. */
  allowInsecureHttp?: boolean;
  /** Write or update SHA-256 tool pins in this lockfile (requires `probe: true`). */
  pinFile?: string;
  /** Optional Ed25519 private key PEM to also emit a DSSE-signed pin envelope alongside `pinFile`. */
  signKeyPem?: string;
  /** Verify live tool hashes against this pin lockfile or DSSE envelope (requires `probe: true`). */
  verifyPinsFile?: string;
  /** Optional Ed25519 public key PEM requiring DSSE signature verification on `verifyPinsFile`. */
  verifyKeyPem?: string;
  /** Spec version passed to `probeServer` when `probe: true` (default `'2025-11-25'`). */
  specVersion?: SpecVersion;
  /** Per-request timeout in ms when `probe: true` (default `8000`). */
  timeoutMs?: number;
  /** Run `SEC_*` checks (default `true`; `false` for `--no-security`). */
  security?: boolean;
  /** Optional allowlist of rule IDs (`--only` / `.mcpvetrc.json`). */
  enabled?: Set<ViolationId>;
  /** Optional denylist of rule IDs (`--disable` / `.mcpvetrc.json`). */
  disabled?: Set<ViolationId>;
  /** Optional hook called immediately before probing active servers. */
  onBeforeProbe?: (servers: ConfiguredServer[]) => void;
  /** Optional callback for runtime probe warnings (such as insecure HTTP auth headers). */
  onWarning?: (message: string) => void;
}

export interface DiscoveredConfig {
  client: string;
  path: string;
  absPath: string;
  exists: boolean;
  parsed: boolean;
  serverCount: number;
  error?: string;
}

export interface ConfiguredServer {
  client: string;
  configFile: string;
  absPath: string;
  configPathSegments: string[];
  line: number;
  serverName: string;
  transport: 'stdio' | 'http' | 'sse';
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  cwd?: string;
  url?: string;
  headers?: Record<string, string>;
  disabled?: boolean;
  redactedTarget: string;
  explicit?: boolean;
  projectScope?: string;
}

export interface ProbedServerSummary {
  client: string;
  configFile: string;
  serverName: string;
  transport: 'stdio' | 'http' | 'sse';
  target: string;
  toolCount: number;
  ok: boolean;
  error?: string;
}

export interface ClientAuditResult {
  configs: DiscoveredConfig[];
  servers: ConfiguredServer[];
  probedServers: ProbedServerSummary[];
  findings: Finding[];
  notes: string[];
  probeEnabled: boolean;
  pinWritten?: { path: string; updatedServers: number; pinnedTools: number };
  pinVerified?: { path: string; verifiedServers: number; driftedServers: number };
}

interface CandidateConfig {
  client: string;
  absPath: string;
  displayPath: string;
  explicit: boolean;
  jsoncAllowed: boolean;
  optionalSettings: boolean;
}

function toPosix(p: string): string {
  return p.split(path.sep).join('/');
}

function canonicalPathKey(p: string): string {
  const resolved = path.resolve(p);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function formatDisplayPath(absPath: string, cwd: string, homeDir: string): string {
  const relCwd = path.relative(cwd, absPath);
  if (relCwd && !relCwd.startsWith('..') && !path.isAbsolute(relCwd)) {
    return toPosix(relCwd);
  }
  const relHome = path.relative(homeDir, absPath);
  if (relHome && !relHome.startsWith('..') && !path.isAbsolute(relHome)) {
    return `~/${toPosix(relHome)}`;
  }
  return toPosix(absPath);
}

function inferClientFromPath(filePath: string): string {
  const norm = toPosix(filePath).toLowerCase();
  if (norm.includes('claude_desktop_config.json')) return 'claude-desktop';
  if (norm.endsWith('/.claude.json') || norm.endsWith('/.mcp.json') || norm === '.mcp.json') {
    return 'claude-code';
  }
  if (norm.includes('.cursor/')) return 'cursor';
  if (norm.includes('.vscode/') || norm.includes('/code/user/')) return 'vscode';
  if (norm.includes('windsurf/')) return 'windsurf';
  if (norm.includes('.gemini/')) return 'gemini-cli';
  return 'client';
}

function isVscodeJsoncPath(filePath: string): boolean {
  const norm = toPosix(filePath).toLowerCase();
  return (
    norm.endsWith('/.vscode/mcp.json') ||
    norm.endsWith('/user/mcp.json') ||
    norm.endsWith('/user/settings.json')
  );
}

/**
 * Strip `//` line comments, `/* ... * /` block comments, and trailing commas
 * outside JSON string literals for VS Code JSONC config files.
 */
function stripJsonc(raw: string): string {
  let out = '';
  let inString = false;
  let escaped = false;
  let i = 0;
  while (i < raw.length) {
    const ch = raw[i];
    const next = raw[i + 1];
    if (inString) {
      out += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
      i++;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      i++;
      continue;
    }
    if (ch === '/' && next === '/') {
      i += 2;
      while (i < raw.length && raw[i] !== '\n' && raw[i] !== '\r') i++;
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < raw.length && !(raw[i] === '*' && raw[i + 1] === '/')) i++;
      i += 2;
      continue;
    }
    out += ch;
    i++;
  }
  // Remove trailing commas before } or ] outside strings.
  let noTrailing = '';
  inString = false;
  escaped = false;
  for (let j = 0; j < out.length; j++) {
    const ch = out[j];
    if (inString) {
      noTrailing += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      noTrailing += ch;
      continue;
    }
    if (ch === ',') {
      let k = j + 1;
      while (k < out.length && /\s/.test(out[k])) k++;
      if (out[k] === '}' || out[k] === ']') continue;
    }
    noTrailing += ch;
  }
  return noTrailing;
}

export function discoverClientConfigCandidates(opts: {
  clientConfigs?: string[];
  homeDir?: string;
  cwd?: string;
  platform?: NodeJS.Platform;
}): { candidates: CandidateConfig[]; homeDir: string; cwd: string; platform: NodeJS.Platform } {
  const hasHomeOverride = opts.homeDir !== undefined || Boolean(process.env.MCP_VET_HOME);
  const homeDir = path.resolve(opts.homeDir ?? process.env.MCP_VET_HOME ?? os.homedir());
  const cwd = path.resolve(opts.cwd ?? process.env.MCP_VET_CWD ?? process.cwd());
  const platform = opts.platform ?? process.platform;

  if (opts.clientConfigs && opts.clientConfigs.length > 0) {
    const seen = new Set<string>();
    const candidates: CandidateConfig[] = [];
    for (const rawPath of opts.clientConfigs) {
      const absPath = path.resolve(rawPath);
      const key = canonicalPathKey(absPath);
      if (seen.has(key)) continue;
      seen.add(key);
      candidates.push({
        client: inferClientFromPath(absPath),
        absPath,
        displayPath: formatDisplayPath(absPath, cwd, homeDir),
        explicit: true,
        jsoncAllowed: isVscodeJsoncPath(absPath),
        optionalSettings: false,
      });
    }
    return { candidates, homeDir, cwd, platform };
  }

  const appData = hasHomeOverride
    ? path.join(homeDir, 'AppData', 'Roaming')
    : process.env.APPDATA || path.join(homeDir, 'AppData', 'Roaming');
  const xdgConfig = hasHomeOverride
    ? path.join(homeDir, '.config')
    : process.env.XDG_CONFIG_HOME || path.join(homeDir, '.config');

  const rawList: { client: string; absPath: string; jsoncAllowed?: boolean; optionalSettings?: boolean }[] = [];

  // Claude Desktop
  if (platform === 'darwin') {
    rawList.push({
      client: 'claude-desktop',
      absPath: path.join(homeDir, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'),
    });
  } else if (platform === 'win32') {
    rawList.push({
      client: 'claude-desktop',
      absPath: path.join(appData, 'Claude', 'claude_desktop_config.json'),
    });
  } else {
    rawList.push({
      client: 'claude-desktop',
      absPath: path.join(xdgConfig, 'Claude', 'claude_desktop_config.json'),
    });
  }

  // Cursor (user + workspace)
  rawList.push(
    { client: 'cursor', absPath: path.join(homeDir, '.cursor', 'mcp.json') },
    { client: 'cursor', absPath: path.join(cwd, '.cursor', 'mcp.json') },
  );

  // Claude Code (user ~/.claude.json or CLAUDE_CONFIG_DIR + workspace .mcp.json)
  if (!hasHomeOverride && process.env.CLAUDE_CONFIG_DIR) {
    rawList.push({
      client: 'claude-code',
      absPath: path.join(path.resolve(process.env.CLAUDE_CONFIG_DIR), '.claude.json'),
    });
  }
  rawList.push(
    { client: 'claude-code', absPath: path.join(homeDir, '.claude.json') },
    { client: 'claude-code', absPath: path.join(cwd, '.mcp.json') },
  );

  // VS Code (workspace + user)
  rawList.push(
    { client: 'vscode', absPath: path.join(cwd, '.vscode', 'mcp.json'), jsoncAllowed: true },
    { client: 'vscode', absPath: path.join(homeDir, '.vscode', 'mcp.json'), jsoncAllowed: true },
  );
  const vscodeUserDir =
    platform === 'darwin'
      ? path.join(homeDir, 'Library', 'Application Support', 'Code', 'User')
      : platform === 'win32'
        ? path.join(appData, 'Code', 'User')
        : path.join(xdgConfig, 'Code', 'User');
  rawList.push(
    { client: 'vscode', absPath: path.join(vscodeUserDir, 'mcp.json'), jsoncAllowed: true },
    {
      client: 'vscode',
      absPath: path.join(vscodeUserDir, 'settings.json'),
      jsoncAllowed: true,
      optionalSettings: true,
    },
  );

  // Windsurf (user + workspace)
  rawList.push(
    { client: 'windsurf', absPath: path.join(homeDir, '.codeium', 'windsurf', 'mcp_config.json') },
    { client: 'windsurf', absPath: path.join(cwd, '.windsurf', 'mcp.json') },
  );

  // Gemini CLI (user + workspace)
  rawList.push(
    {
      client: 'gemini-cli',
      absPath: path.join(homeDir, '.gemini', 'settings.json'),
      optionalSettings: true,
    },
    {
      client: 'gemini-cli',
      absPath: path.join(cwd, '.gemini', 'settings.json'),
      optionalSettings: true,
    },
  );

  const seen = new Set<string>();
  const candidates: CandidateConfig[] = [];
  for (const item of rawList) {
    const absPath = path.resolve(item.absPath);
    const key = canonicalPathKey(absPath);
    if (seen.has(key)) continue;
    seen.add(key);
    candidates.push({
      client: item.client,
      absPath,
      displayPath: formatDisplayPath(absPath, cwd, homeDir),
      explicit: false,
      jsoncAllowed: Boolean(item.jsoncAllowed),
      optionalSettings: Boolean(item.optionalSettings),
    });
  }
  return { candidates, homeDir, cwd, platform };
}

interface ExtractedServerMap {
  segments: string[];
  scopeLabel?: string;
  servers: Record<string, unknown>;
}

function extractServerMaps(doc: Record<string, unknown>): ExtractedServerMap[] {
  const out: ExtractedServerMap[] = [];
  if (isPlainObject(doc.mcpServers)) {
    out.push({ segments: ['mcpServers'], servers: doc.mcpServers });
  }
  if (isPlainObject(doc.servers)) {
    out.push({ segments: ['servers'], servers: doc.servers });
  }
  if (isPlainObject(doc.mcp) && isPlainObject(doc.mcp.servers)) {
    out.push({ segments: ['mcp', 'servers'], servers: doc.mcp.servers });
  }
  if (isPlainObject(doc['mcp.servers'])) {
    out.push({ segments: ['mcp.servers'], servers: doc['mcp.servers'] });
  }
  if (isPlainObject(doc.projects)) {
    for (const [projPath, projCfg] of Object.entries(doc.projects)) {
      if (isPlainObject(projCfg) && isPlainObject(projCfg.mcpServers)) {
        out.push({
          segments: ['projects', projPath, 'mcpServers'],
          scopeLabel: projPath,
          servers: projCfg.mcpServers,
        });
      }
    }
  }
  return out;
}

function toStringRecord(val: unknown): Record<string, string> | undefined {
  if (!isPlainObject(val)) return undefined;
  const rec: Record<string, string> = {};
  for (const [k, v] of Object.entries(val)) {
    if (typeof v === 'string') rec[k] = v;
    else if (typeof v === 'number' || typeof v === 'boolean') rec[k] = String(v);
  }
  return rec;
}

function resolveWorkspacePlaceholders(
  val: string,
  projectRoot: string,
  homeDir: string,
): string {
  return val
    .replace(/\$\{workspaceFolder\}/g, projectRoot)
    .replace(/\$\{userHome\}/g, homeDir);
}

function projectRootForConfig(absConfigPath: string, fallbackCwd: string): string {
  const dir = path.dirname(absConfigPath);
  const base = path.basename(dir).toLowerCase();
  if (base === '.vscode' || base === '.cursor' || base === '.windsurf' || base === '.gemini') {
    return path.dirname(dir);
  }
  if (path.basename(absConfigPath) === '.mcp.json') return dir;
  return fallbackCwd;
}

const ENV_SECRET_HINT_RE = /token|secret|key|pass|pwd|auth|cred|bearer|pat/i;
const HEADER_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const ENV_IDENTIFIER_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const AUTH_HEADER_EXACT_RE =
  /^(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token)$/i;
const HEADER_AUTH_SCHEME_RE = /^(Bearer|Basic|Token|ApiKey)\s+(.+)$/i;

function expandClientHeaders(
  rec: Record<string, string> | undefined,
  projectRoot: string,
  homeDir: string,
  extraSecrets: Set<string>,
): Record<string, string> | undefined {
  if (!rec) return undefined;
  const expanded: Record<string, string> = {};

  for (const [rawName, rawVal] of Object.entries(rec)) {
    const name = rawName.trim();
    if (!name || /[\r\n\0]/.test(rawName) || !HEADER_TOKEN_RE.test(name)) {
      throw new ProbeError(`invalid header name "${sanitizeExcerpt(rawName)}" in client config`);
    }
    if (/[\r\n\0]/.test(rawVal)) {
      throw new ProbeError(
        `header "${sanitizeExcerpt(name)}" contains invalid CR/LF/NUL control characters`,
      );
    }

    const bindings: { varName: string; value: string }[] = [];
    const lookupVar = (rawVar: string): string => {
      const varName = rawVar.trim();
      if (!ENV_IDENTIFIER_RE.test(varName)) {
        throw new ProbeError(
          `header "${sanitizeExcerpt(name)}" references invalid environment variable "${sanitizeExcerpt(varName)}"`,
        );
      }
      const resolved = process.env[varName];
      if (resolved === undefined || resolved.trim() === '') {
        throw new ProbeError(
          `header "${sanitizeExcerpt(name)}" references unset or empty environment variable "${varName}"`,
        );
      }
      if (/[\r\n\0]/.test(resolved)) {
        throw new ProbeError(
          `environment variable "${varName}" used by header "${sanitizeExcerpt(name)}" contains invalid CR/LF/NUL control characters`,
        );
      }
      bindings.push({ varName, value: resolved });
      return resolved;
    };

    const trimmedRaw = rawVal.trim();
    let value: string;
    let usedSchemeEnv = false;

    if (trimmedRaw.startsWith('env:')) {
      value = lookupVar(trimmedRaw.slice(4));
    } else {
      const schemeEnv = /^(\S+)\s+env:(.*)$/.exec(trimmedRaw);
      if (schemeEnv) {
        usedSchemeEnv = true;
        value = `${schemeEnv[1]} ${lookupVar(schemeEnv[2])}`;
      } else {
        value = rawVal.replace(
          /\$\{(env:([^}]*)|([A-Za-z_][A-Za-z0-9_]*))\}/g,
          (_match, _whole, envArg: string | undefined, bareVar: string | undefined) => {
            if (envArg !== undefined) return lookupVar(envArg);
            if (bareVar === 'workspaceFolder') return projectRoot;
            if (bareVar === 'userHome') return homeDir;
            return lookupVar(bareVar!);
          },
        );
      }
    }

    if (/[\r\n\0]/.test(value)) {
      throw new ProbeError(
        `expanded header "${sanitizeExcerpt(name)}" contains invalid CR/LF/NUL control characters`,
      );
    }

    const trimmedVal = value.trim();
    const schemeParts = HEADER_AUTH_SCHEME_RE.exec(trimmedVal);
    const literalDet = detectConfigSecretLiteral(name, trimmedVal);
    const isSensitive =
      usedSchemeEnv ||
      AUTH_HEADER_EXACT_RE.test(name) ||
      ENV_SECRET_HINT_RE.test(name) ||
      schemeParts !== null ||
      literalDet !== null ||
      bindings.some((b) => ENV_SECRET_HINT_RE.test(b.varName));

    if (isSensitive) {
      if (trimmedVal.length >= 4) extraSecrets.add(trimmedVal);
      if (schemeParts && schemeParts[2].trim().length >= 4) {
        extraSecrets.add(schemeParts[2].trim());
      }
      for (const b of bindings) {
        if (b.value.length >= 4) extraSecrets.add(b.value);
      }
      if (literalDet) {
        for (const s of literalDet.secrets) {
          if (s.length >= 4) extraSecrets.add(s);
        }
      }
    }

    expanded[name] = value;
  }

  return expanded;
}

function expandRuntimeValue(
  val: string,
  projectRoot: string,
  homeDir: string,
  extraSecrets: Set<string>,
  keyHint?: string,
): string {
  let out = resolveWorkspacePlaceholders(val, projectRoot, homeDir);
  const sub = (full: string, varName: string): string => {
    const resolved = process.env[varName];
    if (resolved === undefined) return full;
    if (
      resolved.length >= 4 &&
      (ENV_SECRET_HINT_RE.test(varName) || (keyHint !== undefined && ENV_SECRET_HINT_RE.test(keyHint)))
    ) {
      extraSecrets.add(resolved);
    }
    return resolved;
  };
  out = out.replace(/\$\{env:([A-Za-z_][A-Za-z0-9_]*)\}/g, sub);
  out = out.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g, sub);
  out = out.replace(/%([A-Za-z_][A-Za-z0-9_]*)%/g, sub);
  return out;
}

function expandRuntimeMap(
  rec: Record<string, string> | undefined,
  projectRoot: string,
  homeDir: string,
  extraSecrets: Set<string>,
): Record<string, string> | undefined {
  if (!rec) return undefined;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(rec)) {
    out[k] = expandRuntimeValue(v, projectRoot, homeDir, extraSecrets, k);
  }
  return out;
}

function buildProbeTarget(
  srv: ConfiguredServer,
  cwd: string,
  homeDir: string,
  extraSecrets: Set<string>,
): ProbeTarget {
  const projRoot = projectRootForConfig(srv.absPath, cwd);
  if (srv.transport === 'stdio') {
    let command = expandRuntimeValue(srv.command!, projRoot, homeDir, extraSecrets);
    let args = (srv.args ?? []).map((a) => expandRuntimeValue(a, projRoot, homeDir, extraSecrets));
    if (/\.(mjs|cjs|js)$/i.test(command)) {
      args = [command, ...args];
      command = process.execPath;
    }
    let resolvedCwd = srv.cwd
      ? expandRuntimeValue(srv.cwd, projRoot, homeDir, extraSecrets)
      : undefined;
    if (!resolvedCwd) {
      const cfgDir = path.dirname(srv.absPath);
      const relArg = args.find(
        (a) =>
          !path.isAbsolute(a) &&
          !a.startsWith('-') &&
          (fs.existsSync(path.resolve(projRoot, a)) || fs.existsSync(path.resolve(cfgDir, a))),
      );
      if (relArg) {
        resolvedCwd = fs.existsSync(path.resolve(projRoot, relArg)) ? projRoot : cfgDir;
      }
    }
    const env = expandRuntimeMap(srv.env, projRoot, homeDir, extraSecrets);
    return {
      kind: 'stdio',
      command,
      args,
      ...(env ? { env } : {}),
      ...(resolvedCwd ? { cwd: resolvedCwd } : {}),
    };
  }
  const url = expandRuntimeValue(srv.url!, projRoot, homeDir, extraSecrets, 'url');
  const headers = expandClientHeaders(srv.headers, projRoot, homeDir, extraSecrets);
  return {
    kind: 'http',
    url,
    ...(headers ? { headers } : {}),
  };
}

function singleRedactedLine(lines: string[], line: number, secrets: Set<string>): string {
  const raw = lines[line - 1] ?? '';
  return `${line}: ${redactSecretsInText(raw.trim(), secrets)}`;
}

export async function auditClients(opts: ClientAuditOptions = {}): Promise<ClientAuditResult> {
  const specVersion: SpecVersion = opts.specVersion ?? '2025-11-25';
  const timeoutMs = opts.timeoutMs ?? 8000;
  const securityActive = opts.security !== false;
  const probeEnabled = opts.probe === true;
  const isRuleEnabled = (id: ViolationId): boolean =>
    (!opts.enabled || opts.enabled.has(id)) && (!opts.disabled || !opts.disabled.has(id));
  const recordConfigError = (
    cand: CandidateConfig,
    exists: boolean,
    msg: string,
    emitNote = true,
  ) => {
    if (emitNote) notes.push(msg);
    configs.push({
      client: cand.client,
      path: cand.displayPath,
      absPath: cand.absPath,
      exists,
      parsed: false,
      serverCount: 0,
      ...(msg ? { error: msg } : {}),
    });
  };

  if (opts.pinFile && opts.verifyPinsFile) {
    throw new ClientAuditError(
      'cannot combine --pin and --verify-pins in one run; run --verify-pins to check drift or --pin to write/update the lockfile',
    );
  }
  if ((opts.pinFile || opts.verifyPinsFile) && !probeEnabled) {
    throw new ClientAuditError(
      '--pin and --verify-pins require --probe to inspect live server tool definitions (refusing to spawn stdio servers without explicit --probe)',
    );
  }
  // Fail fast before launching any configured servers if the lockfile/envelope is missing or invalid.
  if (opts.verifyPinsFile) {
    try {
      loadVerifiedPinLockfile(opts.verifyPinsFile, opts.verifyKeyPem);
    } catch (err) {
      if (err instanceof PinFileError) throw new ClientAuditError(err.message);
      throw err;
    }
  }

  const { candidates, homeDir, cwd } = discoverClientConfigCandidates(opts);
  const configs: DiscoveredConfig[] = [];
  const servers: ConfiguredServer[] = [];
  const findings: Finding[] = [];
  const notes: string[] = [];
  const knownSecrets = new Set<string>();
  const missingAuto: string[] = [];
  const auditedConfigAbsPaths: string[] = [];

  for (const cand of candidates) {
    let stat: fs.Stats;
    try {
      stat = fs.statSync(cand.absPath);
    } catch (err) {
      if (cand.explicit) {
        const code = (err as NodeJS.ErrnoException).code;
        throw new ClientAuditError(
          code === 'ENOENT'
            ? `client config not found: ${cand.displayPath}`
            : `cannot read client config ${cand.displayPath}: ${(err as Error).message}`,
        );
      }
      configs.push({
        client: cand.client,
        path: cand.displayPath,
        absPath: cand.absPath,
        exists: false,
        parsed: false,
        serverCount: 0,
      });
      missingAuto.push(cand.displayPath);
      continue;
    }

    if (!stat.isFile()) {
      if (cand.explicit) {
        throw new ClientAuditError(`client config path is not a file: ${cand.displayPath}`);
      }
      recordConfigError(cand, true, `client config path is not a regular file: ${cand.displayPath}`);
      continue;
    }

    let raw: string;
    try {
      raw = fs.readFileSync(cand.absPath, 'utf8');
    } catch (err) {
      if (cand.explicit) {
        throw new ClientAuditError(
          `cannot read client config ${cand.displayPath}: ${(err as Error).message}`,
        );
      }
      recordConfigError(
        cand,
        true,
        `unreadable client config ${cand.displayPath}: ${(err as Error).message}`,
      );
      continue;
    }

    const clean = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
    if (!clean.trim()) {
      recordConfigError(
        cand,
        true,
        `client config ${cand.displayPath} is empty (no MCP servers parsed)`,
      );
      continue;
    }

    let doc: unknown;
    try {
      doc = JSON.parse(clean);
    } catch (jsonErr) {
      if (cand.jsoncAllowed) {
        try {
          doc = JSON.parse(stripJsonc(clean));
        } catch (jsoncErr) {
          recordConfigError(
            cand,
            true,
            `malformed JSON in ${cand.displayPath}: ${(jsoncErr as Error).message}`,
          );
          continue;
        }
      } else {
        recordConfigError(
          cand,
          true,
          `malformed JSON in ${cand.displayPath}: ${(jsonErr as Error).message}`,
        );
        continue;
      }
    }

    if (!isPlainObject(doc)) {
      recordConfigError(cand, true, `unexpected JSON root in ${cand.displayPath} (expected object)`);
      continue;
    }

    auditedConfigAbsPaths.push(cand.absPath);
    const lines = clean.split(/\r?\n/);
    const maps = extractServerMaps(doc);
    let configServerCount = 0;

    // Collect secrets across this config first so multi-line snippets never leak adjacent secrets.
    const configSecrets = new Set<string>();
    const pendingSecrets: {
      serverName: string;
      section: 'env' | 'headers' | 'args' | 'url';
      key: string;
      segments: string[];
      detection: { confidence: 'high' | 'medium'; reason: string; secrets: string[] };
    }[] = [];

    for (const m of maps) {
      for (const [rawServerName, rawEntry] of Object.entries(m.servers)) {
        const serverName = m.scopeLabel ? `${rawServerName} (${m.scopeLabel})` : rawServerName;
        const entrySegments = [...m.segments, rawServerName];
        if (!isPlainObject(rawEntry)) {
          notes.push(`server "${serverName}" in ${cand.displayPath}: expected object configuration`);
          continue;
        }
        const envRec = toStringRecord(rawEntry.env);
        const headersRec = toStringRecord(rawEntry.headers);
        const command = typeof rawEntry.command === 'string' && rawEntry.command.trim() ? rawEntry.command : undefined;
        const args = Array.isArray(rawEntry.args)
          ? rawEntry.args.filter((a): a is string => typeof a === 'string')
          : [];
        const urlField =
          typeof rawEntry.url === 'string' && rawEntry.url.trim()
            ? 'url'
            : typeof rawEntry.httpUrl === 'string' && rawEntry.httpUrl.trim()
              ? 'httpUrl'
              : typeof rawEntry.serverUrl === 'string' && rawEntry.serverUrl.trim()
                ? 'serverUrl'
                : null;
        const rawUrl = urlField ? (rawEntry[urlField] as string) : undefined;
        const declaredType = typeof rawEntry.type === 'string' ? rawEntry.type.toLowerCase() : '';

        for (const [section, rec] of [
          ['env', envRec],
          ['headers', headersRec],
        ] as const) {
          if (!rec) continue;
          for (const [k, v] of Object.entries(rec)) {
            const det = detectConfigSecretLiteral(k, v);
            if (!det) continue;
            for (const s of det.secrets) {
              configSecrets.add(s);
              knownSecrets.add(s);
            }
            pendingSecrets.push({
              serverName,
              section,
              key: k,
              segments: [...entrySegments, section, k],
              detection: det,
            });
          }
        }
        if (args.length > 0) {
          for (const argDet of detectArgsSecretLiterals(args)) {
            for (const s of argDet.secrets) {
              configSecrets.add(s);
              knownSecrets.add(s);
            }
            pendingSecrets.push({
              serverName,
              section: 'args',
              key: argDet.key,
              segments: [...entrySegments, 'args'],
              detection: argDet,
            });
          }
        }
        if (rawUrl && urlField) {
          for (const urlDet of detectUrlSecretLiterals(rawUrl)) {
            for (const s of urlDet.secrets) {
              configSecrets.add(s);
              knownSecrets.add(s);
            }
            pendingSecrets.push({
              serverName,
              section: 'url',
              key: urlDet.key,
              segments: [...entrySegments, urlField],
              detection: urlDet,
            });
          }
        }

        if (!command && !rawUrl) {
          notes.push(`server "${serverName}" in ${cand.displayPath}: missing "command" or "url"`);
          continue;
        }

        const loc = locateKey(clean, entrySegments);
        const disabled = rawEntry.disabled === true;
        configServerCount++;

        if (command) {
          const cwdVal = typeof rawEntry.cwd === 'string' && rawEntry.cwd.trim() ? rawEntry.cwd : undefined;
          const redactedTarget = redactSecretsInText([command, ...args].join(' '), configSecrets);
          servers.push({
            client: cand.client,
            configFile: cand.displayPath,
            absPath: cand.absPath,
            configPathSegments: entrySegments,
            line: loc.line,
            serverName,
            transport: 'stdio',
            command,
            args,
            ...(envRec ? { env: envRec } : {}),
            ...(cwdVal ? { cwd: cwdVal } : {}),
            ...(disabled ? { disabled } : {}),
            redactedTarget,
            explicit: cand.explicit,
            ...(m.scopeLabel ? { projectScope: m.scopeLabel } : {}),
          });
        } else if (rawUrl && urlField) {
          const transport = declaredType === 'sse' ? 'sse' : 'http';
          const redactedUrl = redactSecretsInText(rawUrl, configSecrets);
          servers.push({
            client: cand.client,
            configFile: cand.displayPath,
            absPath: cand.absPath,
            configPathSegments: entrySegments,
            line: loc.line,
            serverName,
            transport,
            url: rawUrl,
            ...(headersRec ? { headers: headersRec } : {}),
            ...(disabled ? { disabled } : {}),
            redactedTarget: redactedUrl,
            explicit: cand.explicit,
            ...(m.scopeLabel ? { projectScope: m.scopeLabel } : {}),
          });

          if (securityActive && isRuleEnabled('SEC_CLIENT_INSECURE_URL')) {
            const urlIssue = remoteUrlIssue(rawUrl);
            if (urlIssue !== null) {
              const urlLoc = locateKey(clean, [...entrySegments, urlField]);
              const meta = AUDIT_RULES.SEC_CLIENT_INSECURE_URL;
              findings.push({
                file: cand.displayPath,
                line: urlLoc.line,
                column: urlLoc.col,
                patternId: 'SEC_CLIENT_INSECURE_URL',
                patternLabel: meta.label,
                severity: meta.severity,
                confidence: 'high',
                explanation: redactSecretsInText(
                  `server "${sanitizeExcerpt(serverName)}" ${urlField}: ${urlIssue} — ${meta.explanation}`,
                  configSecrets,
                ),
                docUrl: meta.docUrl,
                before: singleRedactedLine(lines, urlLoc.line, configSecrets),
                after: meta.after,
                absPath: cand.absPath,
              });
            }
          }
        }
      }
    }

    if (securityActive) {
      // Emit secret literal warnings using strictly redacted excerpts.
      if (isRuleEnabled('SEC_CLIENT_SECRET_LITERAL')) {
        const secMeta = AUDIT_RULES.SEC_CLIENT_SECRET_LITERAL;
        for (const item of pendingSecrets) {
          const loc = locateKey(clean, item.segments);
          findings.push({
            file: cand.displayPath,
            line: loc.line,
            column: loc.col,
            patternId: 'SEC_CLIENT_SECRET_LITERAL',
            patternLabel: secMeta.label,
            severity: secMeta.severity,
            confidence: item.detection.confidence,
            explanation: redactSecretsInText(
              `server "${sanitizeExcerpt(item.serverName)}" ${item.section}.${sanitizeExcerpt(item.key)} contains a plaintext ${item.detection.reason} — ${secMeta.explanation}`,
              configSecrets,
            ),
            docUrl: secMeta.docUrl,
            before: singleRedactedLine(lines, loc.line, configSecrets),
            after: secMeta.after,
            absPath: cand.absPath,
          });
        }
      }

      // Check redacted config lines for hidden Bidi / Unicode Tag characters.
      if (isRuleEnabled('SEC_HIDDEN_UNICODE')) {
        const redactedLines = lines.map((l) => redactSecretsInText(l, configSecrets));
        findings.push(
          ...inspectHiddenUnicodeLines(redactedLines, {
            file: cand.displayPath,
            absPath: cand.absPath,
            mode: 'probe',
            sourceLines: redactedLines,
          }),
        );
      }
    }

    configs.push({
      client: cand.client,
      path: cand.displayPath,
      absPath: cand.absPath,
      exists: true,
      parsed: true,
      serverCount: configServerCount,
    });

    if (configServerCount === 0) {
      notes.push(
        cand.optionalSettings
          ? `checked ${cand.displayPath} (${cand.client}): no MCP server entries configured`
          : `config ${cand.displayPath} (${cand.client}): 0 MCP server(s) defined`,
      );
    }
  }

  if (missingAuto.length > 0) {
    const foundCount = configs.filter((c) => c.exists).length;
    if (foundCount === 0) {
      notes.push(
        `no MCP client configuration files found across ${configs.length} standard location(s) (${missingAuto.join(', ')})`,
      );
    } else {
      notes.push(
        `checked ${configs.length} standard location(s): ${foundCount} present, ${missingAuto.length} absent (${missingAuto.join(', ')})`,
      );
    }
  }

  const probedServers: ProbedServerSummary[] = [];

  if (!probeEnabled) {
    if (servers.length > 0) {
      const list = servers
        .map((s) => `${sanitizeExcerpt(s.serverName)} [${s.transport}: ${s.redactedTarget}]`)
        .join(', ');
      notes.push(
        `live probing disabled (static audit only — refusing to spawn stdio servers without --probe); would probe ${servers.length} server(s): ${list}`,
      );
    }
    sortFindings(findings);
    return { configs, servers, probedServers, findings, notes, probeEnabled };
  }

  // Opt-in live probing (--probe)
  const activeServers = servers.filter((s) => !s.disabled);
  for (const s of servers) {
    if (s.disabled) {
      notes.push(`skipped disabled server "${s.serverName}" (${s.configFile})`);
    }
  }
  if (activeServers.length > 0) {
    if (opts.onBeforeProbe) {
      opts.onBeforeProbe(activeServers);
    } else {
      notes.push(
        `probing ${activeServers.length} configured server(s): ${activeServers
          .map((s) => `${sanitizeExcerpt(s.serverName)} (${s.transport}: ${s.redactedTarget})`)
          .join(', ')}`,
      );
    }
  }

  const inventoriesByConfig = new Map<string, ServerToolInventory[]>();
  const inventoriesByClient = new Map<string, ServerToolInventory[]>();
  const liveToolsList: LiveServerTools[] = [];

  for (const s of servers) {
    if (s.disabled) {
      liveToolsList.push({
        client: s.client,
        configAbsPath: s.absPath,
        configDisplay: s.configFile,
        line: s.line,
        serverName: s.serverName,
        transport: s.transport,
        target: s.redactedTarget,
        tools: [],
        probeFailed: true,
      });
    }
  }

  for (const s of activeServers) {
    try {
      const target = buildProbeTarget(s, cwd, homeDir, knownSecrets);
      const probeRes = await probeServer(target, {
        specVersion,
        timeoutMs,
        security: securityActive,
        allowInsecureHttp: Boolean(opts.allowInsecureHttp),
        extraSecrets: knownSecrets,
        onWarning: (msg) => {
          const cleanMsg = redactSecretsInText(msg, knownSecrets);
          notes.push(cleanMsg);
          opts.onWarning?.(cleanMsg);
        },
      });
      const safeTarget = redactSecretsInText(s.redactedTarget, knownSecrets);
      probedServers.push({
        client: s.client,
        configFile: s.configFile,
        serverName: s.serverName,
        transport: s.transport,
        target: safeTarget,
        toolCount: probeRes.toolCount,
        ok: true,
      });
      notes.push(
        redactSecretsInText(
          `probed "${s.serverName}" (${s.configFile}): ${probeRes.toolCount} tool(s) listed`,
          knownSecrets,
        ),
      );

      for (const f of probeRes.findings) {
        if (!isRuleEnabled(f.patternId)) continue;
        findings.push({
          ...f,
          file: s.configFile,
          line: s.line,
          column: undefined,
          endColumn: undefined,
          absPath: s.absPath,
          explanation: redactSecretsInText(
            `server "${sanitizeExcerpt(s.serverName)}": ${f.explanation}`,
            knownSecrets,
          ),
          before: redactSecretsInText(f.before, knownSecrets),
        });
      }

      const invEntry: ServerToolInventory = {
        configFile: s.configFile,
        absPath: s.absPath,
        serverName: s.serverName,
        line: s.line,
        tools: probeRes.tools,
      };
      const invList = inventoriesByConfig.get(s.absPath) ?? [];
      invList.push(invEntry);
      inventoriesByConfig.set(s.absPath, invList);

      // Correlate across user+workspace config files belonging to the same active AI client.
      const cwdKey = canonicalPathKey(cwd);
      const activeProjectScope = !s.projectScope || canonicalPathKey(s.projectScope) === cwdKey;
      if (!s.explicit && activeProjectScope) {
        const clientList = inventoriesByClient.get(s.client) ?? [];
        clientList.push(invEntry);
        inventoriesByClient.set(s.client, clientList);
      }

      liveToolsList.push({
        client: s.client,
        configAbsPath: s.absPath,
        configDisplay: s.configFile,
        line: s.line,
        serverName: s.serverName,
        transport: s.transport,
        target: safeTarget,
        tools: probeRes.tools,
      });
    } catch (err) {
      const msg = redactSecretsInText(
        err instanceof ProbeError ? err.message : (err as Error).message,
        knownSecrets,
      );
      const safeTarget = redactSecretsInText(s.redactedTarget, knownSecrets);
      probedServers.push({
        client: s.client,
        configFile: s.configFile,
        serverName: s.serverName,
        transport: s.transport,
        target: safeTarget,
        toolCount: 0,
        ok: false,
        error: msg,
      });
      notes.push(
        redactSecretsInText(
          `probe failed for "${s.serverName}" (${s.configFile}): ${msg}`,
          knownSecrets,
        ),
      );
      liveToolsList.push({
        client: s.client,
        configAbsPath: s.absPath,
        configDisplay: s.configFile,
        line: s.line,
        serverName: s.serverName,
        transport: s.transport,
        target: safeTarget,
        tools: [],
        probeFailed: true,
      });
    }
  }

  if (securityActive && isRuleEnabled('SEC_CROSS_SERVER_SHADOWING')) {
    const seenShadow = new Set<string>();
    const pushShadow = (list: Finding[]) => {
      for (const f of list) {
        const redacted: Finding = {
          ...f,
          explanation: redactSecretsInText(f.explanation, knownSecrets),
          before: redactSecretsInText(f.before, knownSecrets),
        };
        const key = `${redacted.file}|${redacted.line}|${redacted.patternId}|${redacted.severity}|${redacted.before}`;
        if (seenShadow.has(key)) continue;
        seenShadow.add(key);
        findings.push(redacted);
      }
    };
    for (const inv of inventoriesByConfig.values()) {
      if (inv.length >= 2) pushShadow(inspectCrossServerShadowing(inv));
    }
    for (const inv of inventoriesByClient.values()) {
      if (inv.length >= 2) pushShadow(inspectCrossServerShadowing(inv));
    }
  }

  let pinWritten: ClientAuditResult['pinWritten'];
  let pinVerified: ClientAuditResult['pinVerified'];

  if (opts.pinFile) {
    try {
      const saved = savePinFile(opts.pinFile, liveToolsList);
      pinWritten = {
        path: saved.path,
        updatedServers: saved.updatedServers,
        pinnedTools: saved.pinnedTools,
      };
      notes.push(
        `wrote pin lockfile ${saved.path} (${saved.updatedServers} server(s), ${saved.pinnedTools} tool(s))`,
      );
      if (opts.signKeyPem) {
        const signed = signPinFile(saved.path, opts.signKeyPem);
        notes.push(
          `wrote DSSE/in-toto Ed25519 envelope ${signed.path} (keyId: ${signed.keyId})`,
        );
      }
    } catch (err) {
      if (err instanceof PinFileError) throw new ClientAuditError(err.message);
      throw err;
    }
  }

  if (opts.verifyPinsFile) {
    if (!securityActive || !isRuleEnabled('SEC_TOOL_PIN_MISMATCH')) {
      notes.push('pin verification skipped (disabled by security/rule configuration)');
    } else {
      try {
        const verified = verifyToolPins(
          opts.verifyPinsFile,
          liveToolsList,
          auditedConfigAbsPaths,
          opts.verifyKeyPem ? { publicKeyPem: opts.verifyKeyPem } : undefined,
        );
        findings.push(...verified.findings);
        pinVerified = {
          path: path.resolve(opts.verifyPinsFile),
          verifiedServers: verified.verifiedServers,
          driftedServers: verified.driftedServers,
        };
        const sigNote = verified.signedKeyId ? ` [DSSE Ed25519 verified: ${verified.signedKeyId}]` : '';
        notes.push(
          `verified tool pins against ${pinVerified.path}${sigNote} (${verified.verifiedServers} server(s) checked, ${verified.driftedServers} drifted)`,
        );
      } catch (err) {
        if (err instanceof PinFileError) throw new ClientAuditError(err.message);
        throw err;
      }
    }
  }

  sortFindings(findings);
  return {
    configs,
    servers,
    probedServers,
    findings,
    notes,
    probeEnabled,
    pinWritten,
    pinVerified,
  };
}

function sortFindings(findings: Finding[]): void {
  findings.sort(
    (a, b) =>
      a.file.localeCompare(b.file) ||
      a.line - b.line ||
      (a.column ?? 0) - (b.column ?? 0) ||
      a.patternId.localeCompare(b.patternId),
  );
}
