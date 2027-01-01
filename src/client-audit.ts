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
  promptCount: number;
  resourceCount: number;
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
  pinWritten?: {
    path: string;
    updatedServers: number;
    pinnedTools: number;
    pinnedPrompts?: number;
    pinnedResources?: number;
  };
  pinVerified?: { path: string; verifiedServers: number; driftedServers: number };
}

export interface ParsedCodexMcpConfig {
  servers: Record<string, Record<string, unknown>>;
  lines: Map<string, number>;
  error?: string;
}

interface CandidateConfig {
  client: string;
  absPath: string;
  displayPath: string;
  explicit: boolean;
  jsoncAllowed: boolean;
  tomlAllowed: boolean;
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
  if (norm.includes('saoudrizwan.claude-dev/') || norm.endsWith('/cline_mcp_settings.json')) {
    return 'cline';
  }
  if (norm.includes('rooveterinaryinc.roo-cline/')) return 'roo-code';
  if (norm.includes('claude_desktop_config.json')) return 'claude-desktop';
  if (norm.endsWith('/.claude.json') || norm.endsWith('/.mcp.json') || norm === '.mcp.json') {
    return 'claude-code';
  }
  if (norm.includes('.cursor/')) return 'cursor';
  if (norm.includes('/code - insiders/user/')) return 'vscode-insiders';
  if (norm.includes('.vscode/') || norm.includes('/code/user/')) return 'vscode';
  if (norm.includes('windsurf/')) return 'windsurf';
  if (norm.includes('.gemini/')) return 'gemini-cli';
  if (norm.includes('.codex/') || norm.endsWith('/codex/config.toml') || norm.endsWith('/config.toml')) {
    return 'codex';
  }
  return 'client';
}

function isCodexTomlPath(filePath: string): boolean {
  return path.extname(filePath).toLowerCase() === '.toml';
}

function vscodeUserConfigDir(
  productName: 'Code' | 'Code - Insiders',
  platform: NodeJS.Platform,
  homeDir: string,
  appData: string,
  xdgConfig: string,
): string {
  if (platform === 'darwin') {
    return path.join(homeDir, 'Library', 'Application Support', productName, 'User');
  }
  if (platform === 'win32') return path.join(appData, productName, 'User');
  return path.join(xdgConfig, productName, 'User');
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
        tomlAllowed: isCodexTomlPath(absPath),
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

  const rawList: {
    client: string;
    absPath: string;
    jsoncAllowed?: boolean;
    tomlAllowed?: boolean;
    optionalSettings?: boolean;
  }[] = [];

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
  const vscodeUserDir = vscodeUserConfigDir('Code', platform, homeDir, appData, xdgConfig);
  const vscodeInsidersUserDir = vscodeUserConfigDir('Code - Insiders', platform, homeDir, appData, xdgConfig);
  rawList.push(
    { client: 'vscode', absPath: path.join(vscodeUserDir, 'mcp.json'), jsoncAllowed: true },
    {
      client: 'vscode',
      absPath: path.join(vscodeUserDir, 'settings.json'),
      jsoncAllowed: true,
      optionalSettings: true,
    },
    { client: 'vscode-insiders', absPath: path.join(vscodeInsidersUserDir, 'mcp.json'), jsoncAllowed: true },
    {
      client: 'vscode-insiders',
      absPath: path.join(vscodeInsidersUserDir, 'settings.json'),
      jsoncAllowed: true,
      optionalSettings: true,
    },
  );

  // Cline and Roo Code (VS Code and VS Code Insiders globalStorage)
  for (const userDir of [vscodeUserDir, vscodeInsidersUserDir]) {
    rawList.push(
      {
        client: 'cline',
        absPath: path.join(userDir, 'globalStorage', 'saoudrizwan.claude-dev', 'settings', 'cline_mcp_settings.json'),
      },
      {
        client: 'roo-code',
        absPath: path.join(userDir, 'globalStorage', 'rooveterinaryinc.roo-cline', 'settings', 'mcp_settings.json'),
      },
    );
  }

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

  // OpenAI Codex CLI (CODEX_HOME when no homeDir override, user ~/.codex, workspace .codex)
  if (!hasHomeOverride && process.env.CODEX_HOME) {
    rawList.push({
      client: 'codex',
      absPath: path.join(path.resolve(process.env.CODEX_HOME), 'config.toml'),
      tomlAllowed: true,
    });
  }
  rawList.push(
    { client: 'codex', absPath: path.join(homeDir, '.codex', 'config.toml'), tomlAllowed: true },
    { client: 'codex', absPath: path.join(cwd, '.codex', 'config.toml'), tomlAllowed: true },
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
      tomlAllowed: Boolean(item.tomlAllowed),
      optionalSettings: Boolean(item.optionalSettings),
    });
  }
  return { candidates, homeDir, cwd, platform };
}

class TomlParseError extends Error {}

function segKey(segments: string[]): string {
  return segments.join('\0');
}

const UNSAFE_TOML_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Targeted zero-dependency TOML parser for OpenAI Codex CLI `config.toml`,
 * extracting `[mcp_servers.<name>]` tables (including quoted names, `.env`,
 * `.http_headers`, `.env_http_headers`, inline tables, dotted keys, multiline
 * arrays/strings, and `#` comments) with exact 1-indexed line numbers.
 */
export function parseCodexMcpToml(raw: string): ParsedCodexMcpConfig {
  const text = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
  const servers: Record<string, Record<string, unknown>> = {};
  const lines = new Map<string, number>();
  let pos = 0;
  let line = 1;

  function fail(msg: string): never {
    throw new TomlParseError(`line ${line}: ${msg}`);
  }
  const setSafeProp = (obj: Record<string, unknown>, key: string, value: unknown): void => {
    if (UNSAFE_TOML_KEYS.has(key)) fail(`unsafe TOML key "${key}"`);
    Object.defineProperty(obj, key, {
      value,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  };
  const getSafeOwn = (obj: Record<string, unknown>, key: string): unknown => {
    if (UNSAFE_TOML_KEYS.has(key)) fail(`unsafe TOML key "${key}"`);
    return Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : undefined;
  };
  const ch = (offset = 0) => text[pos + offset];
  const advance = (count = 1) => {
    for (let i = 0; i < count; i++) {
      if (text[pos] === '\n') line++;
      pos++;
    }
  };
  const skipInlineWs = () => {
    while (pos < text.length && (text[pos] === ' ' || text[pos] === '\t')) pos++;
  };
  const skipComment = () => {
    if (text[pos] === '#') {
      while (pos < text.length && text[pos] !== '\n' && text[pos] !== '\r') pos++;
    }
  };
  const skipWsCommentsNewlines = () => {
    while (pos < text.length) {
      const c = text[pos];
      if (c === ' ' || c === '\t' || c === '\r') pos++;
      else if (c === '\n') {
        line++;
        pos++;
      } else if (c === '#') skipComment();
      else break;
    }
  };
  const skipToLineEnd = () => {
    skipInlineWs();
    skipComment();
    if (pos >= text.length) return;
    if (text[pos] === '\r') pos++;
    if (text[pos] === '\n') {
      line++;
      pos++;
      return;
    }
    fail(`unexpected trailing character "${text[pos]}"`);
  };

  const readEscape = (): string => {
    const esc = text[pos];
    if (esc === undefined) fail('unterminated escape sequence');
    advance();
    switch (esc) {
      case 'b': return '\b';
      case 't': return '\t';
      case 'n': return '\n';
      case 'f': return '\f';
      case 'r': return '\r';
      case '"': return '"';
      case '\\': return '\\';
      case 'u':
      case 'U': {
        const len = esc === 'u' ? 4 : 8;
        const hex = text.slice(pos, pos + len);
        if (hex.length < len || !/^[0-9a-fA-F]+$/.test(hex)) fail(`invalid unicode escape \\${esc}${hex}`);
        const cp = parseInt(hex, 16);
        if (cp > 0x10ffff) fail(`unicode code point out of range: \\${esc}${hex}`);
        advance(len);
        return String.fromCodePoint(cp);
      }
      default:
        fail(`unsupported escape sequence \\${esc}`);
    }
  };

  const readQuotedString = (quote: '"' | "'", multiline: boolean): string => {
    const allowEscapes = quote === '"';
    const delim = multiline ? quote.repeat(3) : quote;
    let out = '';
    advance(delim.length);
    if (multiline) {
      if (text[pos] === '\r' && text[pos + 1] === '\n') advance(2);
      else if (text[pos] === '\n') advance(1);
    }
    while (pos < text.length) {
      if (text.startsWith(delim, pos)) {
        advance(delim.length);
        return out;
      }
      const c = text[pos];
      if (!multiline && (c === '\n' || c === '\r')) {
        fail(allowEscapes ? 'unterminated basic string' : 'unterminated literal string');
      }
      if (allowEscapes && c === '\\') {
        advance(1);
        if (multiline && (text[pos] === ' ' || text[pos] === '\t' || text[pos] === '\r' || text[pos] === '\n')) {
          let sawNl = false;
          while (pos < text.length && (text[pos] === ' ' || text[pos] === '\t' || text[pos] === '\r' || text[pos] === '\n')) {
            if (text[pos] === '\n') sawNl = true;
            advance(1);
          }
          if (!sawNl) fail('invalid line-ending backslash in multiline string');
          continue;
        }
        out += readEscape();
        continue;
      }
      out += c;
      advance(1);
    }
    fail(`unterminated ${multiline ? 'multiline ' : ''}${allowEscapes ? 'basic' : 'literal'} string`);
  };

  const readKeySegment = (): string => {
    skipInlineWs();
    if (text[pos] === '"') return readQuotedString('"', false);
    if (text[pos] === "'") return readQuotedString("'", false);
    const start = pos;
    while (pos < text.length && /[A-Za-z0-9_-]/.test(text[pos])) pos++;
    if (pos === start) fail(`expected TOML key, got "${text[pos] ?? 'EOF'}"`);
    return text.slice(start, pos);
  };

  const readDottedKey = (): string[] => {
    const parts = [readKeySegment()];
    while (true) {
      skipInlineWs();
      if (text[pos] !== '.') break;
      pos++;
      parts.push(readKeySegment());
    }
    return parts;
  };

  const readValue = (inlineLineMap?: Map<string, number>, prefix?: string[]): unknown => {
    skipInlineWs();
    const c = ch();
    if (c === undefined) fail('expected TOML value');
    if (c === '"' || c === "'") return readQuotedString(c, text.startsWith(c.repeat(3), pos));
    if (c === '[') {
      advance(1);
      const arr: unknown[] = [];
      skipWsCommentsNewlines();
      while (pos < text.length && text[pos] !== ']') {
        arr.push(readValue());
        skipWsCommentsNewlines();
        if (text[pos] === ',') {
          advance(1);
          skipWsCommentsNewlines();
        } else if (text[pos] !== ']') {
          fail('expected "," or "]" in array');
        }
      }
      if (text[pos] !== ']') fail('unterminated array');
      advance(1);
      return arr;
    }
    if (c === '{') {
      advance(1);
      const obj: Record<string, unknown> = {};
      skipInlineWs();
      while (pos < text.length && text[pos] !== '}') {
        const keyLine = line;
        const kParts = readDottedKey();
        skipInlineWs();
        if (text[pos] !== '=') fail('expected "=" in inline table');
        advance(1);
        const childPrefix = prefix ? [...prefix, ...kParts] : undefined;
        const val = readValue(inlineLineMap, childPrefix);
        let cur = obj;
        for (let i = 0; i < kParts.length - 1; i++) {
          const seg = kParts[i];
          const existing = getSafeOwn(cur, seg);
          if (!isPlainObject(existing)) {
            const nextObj: Record<string, unknown> = {};
            setSafeProp(cur, seg, nextObj);
            cur = nextObj;
          } else {
            cur = existing;
          }
        }
        setSafeProp(cur, kParts[kParts.length - 1], val);
        if (inlineLineMap && childPrefix) {
          inlineLineMap.set(segKey(childPrefix), keyLine);
        }
        skipInlineWs();
        if (text[pos] === ',') {
          advance(1);
          skipInlineWs();
        } else if (text[pos] !== '}') {
          fail('expected "," or "}" in inline table');
        }
      }
      if (text[pos] !== '}') fail('unterminated inline table');
      advance(1);
      return obj;
    }
    const start = pos;
    while (pos < text.length && !/[\r\n#,\]{}]/.test(text[pos])) pos++;
    const token = text.slice(start, pos).trim();
    if (!token) fail('empty TOML value');
    if (token === 'true') return true;
    if (token === 'false') return false;
    if (/^[+-]?(?:\d[\d_]*)(?:\.\d[\d_]*)?(?:[eE][+-]?\d[\d_]*)?$/.test(token)) {
      return Number(token.replace(/_/g, ''));
    }
    return token;
  };

  let activeTable: string[] = [];
  const seenKeysByTable = new Map<string, Set<string>>();

  const ensureServerEntry = (serverName: string, headerLine: number): Record<string, unknown> => {
    const srvKey = segKey(['mcp_servers', serverName]);
    const existing = getSafeOwn(servers, serverName);
    if (!isPlainObject(existing)) {
      const created: Record<string, unknown> = {};
      setSafeProp(servers, serverName, created);
      if (!lines.has(srvKey)) lines.set(srvKey, headerLine);
      return created;
    }
    if (!lines.has(srvKey)) lines.set(srvKey, headerLine);
    return existing;
  };

  try {
    while (pos < text.length) {
      skipWsCommentsNewlines();
      if (pos >= text.length) break;
      const startLine = line;
      if (text[pos] === '[') {
        const isArrayTable = text[pos + 1] === '[';
        advance(isArrayTable ? 2 : 1);
        const header = readDottedKey();
        skipInlineWs();
        if (isArrayTable) {
          if (!text.startsWith(']]', pos)) fail('unterminated array table header');
          advance(2);
          activeTable = [];
        } else {
          if (text[pos] !== ']') fail('unterminated table header');
          advance(1);
          activeTable = header;
          if (activeTable[0] === 'mcp_servers' && activeTable.length >= 2) {
            ensureServerEntry(activeTable[1], startLine);
          }
        }
        skipToLineEnd();
        continue;
      }

      const keyParts = readDottedKey();
      skipInlineWs();
      if (text[pos] !== '=') fail('expected "=" after key');
      advance(1);

      const fullPath = [...activeTable, ...keyParts];
      const inMcpServers = fullPath[0] === 'mcp_servers' && fullPath.length >= 3;
      const value = readValue(inMcpServers ? lines : undefined, inMcpServers ? fullPath : undefined);
      skipToLineEnd();

      if (!inMcpServers) continue;

      const tableKey = segKey(activeTable);
      let seenInTable = seenKeysByTable.get(tableKey);
      if (!seenInTable) {
        seenInTable = new Set<string>();
        seenKeysByTable.set(tableKey, seenInTable);
      }
      const keyId = segKey(keyParts);
      if (seenInTable.has(keyId)) fail(`duplicate key "${keyParts.join('.')}"`);
      seenInTable.add(keyId);

      const serverName = fullPath[1];
      const entry = ensureServerEntry(serverName, startLine);
      let target: Record<string, unknown> = entry;
      for (let i = 2; i < fullPath.length - 1; i++) {
        const seg = fullPath[i];
        const existing = getSafeOwn(target, seg);
        if (existing === undefined) {
          const nextObj: Record<string, unknown> = {};
          setSafeProp(target, seg, nextObj);
          target = nextObj;
        } else if (!isPlainObject(existing)) {
          fail(`cannot redefine scalar "${seg}" as a table`);
        } else {
          target = existing;
        }
      }
      const leaf = fullPath[fullPath.length - 1];
      const existingLeaf = getSafeOwn(target, leaf);
      if (isPlainObject(value) && isPlainObject(existingLeaf)) {
        for (const [k, v] of Object.entries(value)) setSafeProp(existingLeaf, k, v);
      } else {
        setSafeProp(target, leaf, value);
      }
      lines.set(segKey(fullPath), startLine);
    }
  } catch (err) {
    if (err instanceof TomlParseError) {
      return { servers, lines, error: err.message };
    }
    throw err;
  }

  return { servers, lines };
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
  if (
    base === '.vscode' ||
    base === '.cursor' ||
    base === '.windsurf' ||
    base === '.gemini' ||
    base === '.codex'
  ) {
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

function locateEntryLine(
  raw: string,
  segments: string[],
  tomlLines?: Map<string, number>,
): { line: number; col?: number } {
  if (tomlLines) {
    const exact = tomlLines.get(segKey(segments));
    if (exact !== undefined) return { line: exact };
    for (let len = segments.length - 1; len >= 1; len--) {
      const parent = tomlLines.get(segKey(segments.slice(0, len)));
      if (parent !== undefined) return { line: parent };
    }
    return { line: 1 };
  }
  return locateKey(raw, segments);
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

    let maps: ExtractedServerMap[];
    let tomlLines: Map<string, number> | undefined;

    if (cand.tomlAllowed) {
      const parsedToml = parseCodexMcpToml(clean);
      if (parsedToml.error) {
        recordConfigError(
          cand,
          true,
          `malformed TOML in ${cand.displayPath}: ${parsedToml.error}`,
        );
        continue;
      }
      tomlLines = parsedToml.lines;
      maps = [{ segments: ['mcp_servers'], servers: parsedToml.servers }];
    } else {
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
      maps = extractServerMaps(doc);
    }

    auditedConfigAbsPaths.push(cand.absPath);
    const lines = clean.split(/\r?\n/);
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
        const directHeadersRec = toStringRecord(rawEntry.headers);
        const httpHeadersRec = toStringRecord(rawEntry.http_headers);
        const envHttpHeadersRec = toStringRecord(rawEntry.env_http_headers);
        const mergedHeaders: Record<string, string> = {};
        if (directHeadersRec) Object.assign(mergedHeaders, directHeadersRec);
        if (httpHeadersRec) Object.assign(mergedHeaders, httpHeadersRec);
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

        const recordPendingSecrets = (
          section: 'env' | 'headers' | 'args' | 'url',
          key: string,
          segments: string[],
          det: { confidence: 'high' | 'medium'; reason: string; secrets: string[] },
        ) => {
          for (const s of det.secrets) {
            configSecrets.add(s);
            knownSecrets.add(s);
          }
          pendingSecrets.push({ serverName, section, key, segments, detection: det });
        };

        for (const [section, segName, rec] of [
          ['env', 'env', envRec],
          ['headers', 'headers', directHeadersRec],
          ['headers', 'http_headers', httpHeadersRec],
        ] as const) {
          if (!rec) continue;
          for (const [k, v] of Object.entries(rec)) {
            const det = detectConfigSecretLiteral(k, v);
            if (det) recordPendingSecrets(section, k, [...entrySegments, segName, k], det);
          }
        }
        if (envHttpHeadersRec) {
          for (const [k, v] of Object.entries(envHttpHeadersRec)) {
            const trimmed = v.trim();
            // Detect recognized token formats (e.g. ghp_..., AKIA...) even when they match ENV_IDENTIFIER_RE.
            const pastedToken = detectConfigSecretLiteral('env_ref', trimmed);
            if (pastedToken) {
              recordPendingSecrets('headers', k, [...entrySegments, 'env_http_headers', k], pastedToken);
            } else if (ENV_IDENTIFIER_RE.test(trimmed)) {
              mergedHeaders[k] = `env:${trimmed}`;
            } else {
              const det = detectConfigSecretLiteral(k, v);
              if (det) recordPendingSecrets('headers', k, [...entrySegments, 'env_http_headers', k], det);
            }
          }
        }
        if (typeof rawEntry.bearer_token_env_var === 'string' && rawEntry.bearer_token_env_var.trim()) {
          const bearerVar = rawEntry.bearer_token_env_var.trim();
          const pastedToken = detectConfigSecretLiteral('env_ref', bearerVar);
          if (pastedToken) {
            recordPendingSecrets(
              'headers',
              'bearer_token_env_var',
              [...entrySegments, 'bearer_token_env_var'],
              pastedToken,
            );
          } else if (ENV_IDENTIFIER_RE.test(bearerVar)) {
            const hasAuth = Object.keys(mergedHeaders).some((k) => k.toLowerCase() === 'authorization');
            if (!hasAuth) mergedHeaders.Authorization = `Bearer env:${bearerVar}`;
          } else {
            const det = detectConfigSecretLiteral('bearer_token_env_var', rawEntry.bearer_token_env_var);
            if (det) {
              recordPendingSecrets(
                'headers',
                'bearer_token_env_var',
                [...entrySegments, 'bearer_token_env_var'],
                det,
              );
            }
          }
        }
        const headersRec = Object.keys(mergedHeaders).length > 0 ? mergedHeaders : undefined;
        if (args.length > 0) {
          for (const argDet of detectArgsSecretLiterals(args)) {
            recordPendingSecrets('args', argDet.key, [...entrySegments, 'args'], argDet);
          }
        }
        if (rawUrl && urlField) {
          for (const urlDet of detectUrlSecretLiterals(rawUrl)) {
            recordPendingSecrets('url', urlDet.key, [...entrySegments, urlField], urlDet);
          }
        }

        if (!command && !rawUrl) {
          notes.push(`server "${serverName}" in ${cand.displayPath}: missing "command" or "url"`);
          continue;
        }

        const loc = locateEntryLine(clean, entrySegments, tomlLines);
        const disabled = rawEntry.disabled === true || rawEntry.enabled === false;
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
              const urlLoc = locateEntryLine(clean, [...entrySegments, urlField], tomlLines);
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
          const loc = locateEntryLine(clean, item.segments, tomlLines);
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
        prompts: [],
        resources: [],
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
        promptCount: probeRes.promptCount,
        resourceCount: probeRes.resourceCount,
        ok: true,
      });
      const extraNoteParts: string[] = [];
      if (probeRes.promptCount > 0) extraNoteParts.push(`${probeRes.promptCount} prompt(s)`);
      if (probeRes.resourceCount > 0) extraNoteParts.push(`${probeRes.resourceCount} resource(s)`);
      notes.push(
        redactSecretsInText(
          `probed "${s.serverName}" (${s.configFile}): ${probeRes.toolCount} tool(s) listed${extraNoteParts.length > 0 ? `, ${extraNoteParts.join(', ')}` : ''}`,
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
        prompts: probeRes.prompts,
        resources: probeRes.resources,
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
        promptCount: 0,
        resourceCount: 0,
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
        prompts: [],
        resources: [],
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
        pinnedPrompts: saved.pinnedPrompts,
        pinnedResources: saved.pinnedResources,
      };
      const pinCounts = [
        `${saved.pinnedTools} tool(s)`,
        ...(saved.pinnedPrompts > 0 ? [`${saved.pinnedPrompts} prompt(s)`] : []),
        ...(saved.pinnedResources > 0 ? [`${saved.pinnedResources} resource(s)`] : []),
      ];
      notes.push(
        `wrote pin lockfile ${saved.path} (${saved.updatedServers} server(s), ${pinCounts.join(', ')})`,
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
