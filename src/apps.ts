/**
 * Shared deterministic MCP Apps (`@modelcontextprotocol/ext-apps`) validator:
 * zero Chromium, zero LLM calls.
 *
 * Used by both static source/HTML scanning (`src/scanner.ts`) and live wire
 * probing (`src/probe.ts`) so validation rules, severity mapping, and evidence
 * formatting never duplicate across analyzers.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  AppRuleId,
  ALL_APP_RULE_IDS,
  Confidence,
  Finding,
  RuntimeRuleId,
  Token,
} from './types';
import { APP_RULES, RUNTIME_RULES } from './rules';
import { isLoopbackHost, sanitizeExcerpt, snippet as rawSnippet } from './config-utils';
import { isPlainObject } from './schema-dialect';

export type AppSeverityMode = 'scan' | 'probe';

const ALL_APP_SET = new Set<AppRuleId>(ALL_APP_RULE_IDS);

const APP_TO_RUNTIME: Record<AppRuleId, RuntimeRuleId> = {
  MCP_APP_INVALID_RESOURCE_URI: 'app-invalid-resource-uri',
  MCP_APP_MISSING_MIME_PROFILE: 'app-missing-mime-profile',
  MCP_APP_UNSAFE_CSP: 'app-unsafe-csp',
  MCP_APP_INVALID_DOMAIN: 'app-invalid-domain',
  MCP_APP_FRAME_ANCESTORS: 'app-frame-ancestors',
  MCP_APP_FRAME_NAV_ESCAPE: 'app-frame-nav-escape',
  MCP_APP_TOOL_RESOURCE_META: 'app-tool-resource-meta',
  MCP_APP_INVALID_DISPLAY_MODE: 'app-invalid-display-mode',
  MCP_APP_DEPRECATED_CAP_DISPLAY_MODES: 'app-deprecated-cap-display-modes',
  MCP_APP_INVALID_PERMISSIONS: 'app-invalid-permissions',
  MCP_APP_INVALID_VISIBILITY: 'app-invalid-visibility',
  MCP_APP_DEPRECATED_FLAT_URI: 'app-deprecated-flat-uri',
  MCP_APP_INVALID_ENTRYPOINT: 'app-invalid-entrypoint',
};

const WARN_APP_RULES = new Set<AppRuleId>([
  'MCP_APP_FRAME_NAV_ESCAPE',
  'MCP_APP_DEPRECATED_CAP_DISPLAY_MODES',
  'MCP_APP_DEPRECATED_FLAT_URI',
]);

export const RESOURCE_ONLY_UI_KEYS = [
  'csp',
  'permissions',
  'domain',
  'prefersBorder',
  'availableDisplayModes',
  'preferredDisplayMode',
] as const;

const RESOURCE_ONLY_UI_KEY_CANONICAL: Record<string, (typeof RESOURCE_ONLY_UI_KEYS)[number]> = {
  csp: 'csp',
  permissions: 'permissions',
  domain: 'domain',
  prefersBorder: 'prefersBorder',
  prefers_border: 'prefersBorder',
  availableDisplayModes: 'availableDisplayModes',
  available_display_modes: 'availableDisplayModes',
  preferredDisplayMode: 'preferredDisplayMode',
  preferred_display_mode: 'preferredDisplayMode',
};

const VALID_DISPLAY_MODES = new Set(['inline', 'fullscreen', 'pip']);
const VALID_PERMISSION_KEYS = new Set(['camera', 'microphone', 'geolocation', 'clipboardWrite']);
const VALID_TOOL_VISIBILITY = new Set(['model', 'app']);
const BUILTIN_ENTRYPOINT_TYPES = new Set(['global', 'thread']);
const ENTRYPOINT_SUFFIX_RE = /^[a-z0-9][a-z0-9._-]*$/i;

function isReverseDomainEntrypoint(value: string): boolean {
  const slash = value.indexOf('/');
  if (slash <= 0 || slash !== value.lastIndexOf('/')) return false;
  const domainPart = value.slice(0, slash);
  const namePart = value.slice(slash + 1);
  if (!namePart || !ENTRYPOINT_SUFFIX_RE.test(namePart)) return false;
  const labels = domainPart.split('.');
  return labels.length >= 2 && labels.every((l) => DNS_LABEL_RE.test(l));
}

const CSP_ARRAY_FIELDS = new Set([
  'connectDomains',
  'resourceDomains',
  'frameDomains',
  'baseUriDomains',
  'connect_domains',
  'resource_domains',
  'frame_domains',
  'base_uri_domains',
]);

const HTML_HINT_RE = /<(?:!doctype\s+html|html|head|meta|script|body)\b/i;
const META_TAG_RE = /<meta\b([^>]*)>/gi;
const SCRIPT_OPEN_RE = /<script\b([^>]*)>/gi;
const EXT_APPS_HTML_RE =
  /@modelcontextprotocol\/ext-apps|\bui:\/\/[^\s"'`<>]+|io\.modelcontextprotocol\/ui|\bui\/initialize\b/i;
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const SHA256_PREFIX_RE = /^[0-9a-f]{32}$/i;

const extAppsProjectCache = new Map<string, boolean>();

function cleanSnippet(lines: string[], line: number): string {
  return sanitizeExcerpt(rawSnippet(lines, line));
}

function buildLineIndex(text: string): { lines: string[]; starts: number[] } {
  const lines: string[] = [];
  const starts: number[] = [0];
  let i = 0;
  while (i < text.length) {
    const nl = text.indexOf('\n', i);
    if (nl === -1) break;
    const rawLine = text.slice(i, nl);
    lines.push(rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine);
    i = nl + 1;
    starts.push(i);
  }
  const tail = text.slice(i);
  lines.push(tail.endsWith('\r') ? tail.slice(0, -1) : tail);
  return { lines, starts };
}

function offsetToLineIdx(starts: number[], offset: number): number {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= offset) lo = mid;
    else hi = mid - 1;
  }
  return lo;
}

interface BuildFindingOptions {
  mode: AppSeverityMode;
  file: string;
  line: number;
  column?: number;
  endColumn?: number;
  detail: string;
  tier?: 'error' | 'warn';
  confidence?: Confidence;
  before: string;
  absPath?: string;
  source?: Finding['source'];
}

function buildAppFinding(ruleId: AppRuleId, opts: BuildFindingOptions): Finding {
  const tier = opts.tier ?? (WARN_APP_RULES.has(ruleId) ? 'warn' : 'error');
  const meta =
    opts.mode === 'probe' ? RUNTIME_RULES[APP_TO_RUNTIME[ruleId]] : APP_RULES[ruleId];
  return {
    file: opts.file,
    line: opts.line,
    ...(opts.column !== undefined ? { column: opts.column } : {}),
    ...(opts.endColumn !== undefined ? { endColumn: opts.endColumn } : {}),
    patternId: meta.id,
    patternLabel: meta.label,
    severity:
      opts.mode === 'probe'
        ? tier === 'error'
          ? 'ERROR'
          : 'WARN'
        : tier === 'error'
          ? 'BREAKING'
          : 'DEPRECATED',
    confidence: opts.confidence ?? 'high',
    explanation: `${opts.detail}: ${meta.explanation}`,
    docUrl: meta.docUrl,
    before: opts.before,
    after: meta.after,
    ...(opts.mode === 'scan' && opts.absPath ? { absPath: opts.absPath } : {}),
    ...(opts.mode === 'scan' && opts.source ? { source: opts.source } : {}),
  };
}

// ---------------------------------------------------------------------------
// Shared pure validators (used by static source, HTML, and live probe)
// ---------------------------------------------------------------------------

/** True when `uri` uses the `ui://` scheme with a non-empty host/path segment. */
export function isValidUiResourceUri(uri: string): boolean {
  if (typeof uri !== 'string') return false;
  const trimmed = uri.trim();
  return trimmed.startsWith('ui://') && /^ui:\/\/[^\s/]+(?:\/[^\s]*)?$/.test(trimmed);
}

/** True when `mimeType` is `text/html` with parameter `profile=mcp-app`. */
export function isValidMcpAppMimeType(mimeType: string): boolean {
  if (typeof mimeType !== 'string') return false;
  const parts = mimeType
    .split(';')
    .map((p) => p.trim().toLowerCase())
    .filter(Boolean);
  return parts[0] === 'text/html' && parts.slice(1).some((p) => p === 'profile=mcp-app' || p === 'profile="mcp-app"');
}

export interface CspOriginIssue {
  tier: 'error' | 'warn';
  reason: string;
}

/**
 * Inspect a single `_meta.ui.csp` origin entry. Wildcards (`*`, `https://*`)
 * fail at error tier (`BREAKING`/`ERROR`); non-loopback plaintext `http://` or
 * `ws://` origins warn (`DEPRECATED`/`WARN`), while loopback `localhost` /
 * `127.0.0.0/8` / `[::1]` stays clean for local dev.
 */
export function classifyCspOrigin(raw: string): CspOriginIssue | null {
  if (typeof raw !== 'string') return null;
  const v = raw.trim();
  if (!v) return null;

  if (
    v === '*' ||
    v === '*:*' ||
    /^(?:https?|wss?):\/\/\*(?::(?:\d+|\*))?\/?$/i.test(v) ||
    /^(?:https?|wss?):\*?$/i.test(v)
  ) {
    return { tier: 'error', reason: `wildcard CSP origin "${v}"` };
  }

  if (/^(?:http|ws):\/\//i.test(v)) {
    let u: URL;
    try {
      u = new URL(v);
    } catch {
      return { tier: 'warn', reason: `malformed plaintext origin "${v}"` };
    }
    if (!isLoopbackHost(u.hostname)) {
      return {
        tier: 'warn',
        reason: `non-loopback plaintext ${u.protocol.replace(':', '')}:// origin "${v}"`,
      };
    }
  }
  return null;
}

export interface CspIssue {
  field: string;
  origin: string;
  tier: 'error' | 'warn';
  reason: string;
}

/** Validate a `_meta.ui.csp` object across its four domain-list fields. */
export function validateCspConfig(csp: unknown): CspIssue[] {
  if (!isPlainObject(csp)) return [];
  const issues: CspIssue[] = [];
  for (const field of CSP_ARRAY_FIELDS) {
    const val = csp[field];
    if (!Array.isArray(val)) continue;
    for (const entry of val) {
      if (typeof entry !== 'string') continue;
      const issue = classifyCspOrigin(entry);
      if (issue) issues.push({ field, origin: entry, tier: issue.tier, reason: issue.reason });
    }
  }
  return issues;
}

/**
 * Validate `_meta.ui.domain`. Accepts a bare hostname (e.g. `widget.example.com`)
 * or a `<sha256[:32]>.claudemcpcontent.com` sandbox origin. Returns null when
 * valid, or an explanation string when invalid.
 */
export function validateAppDomain(domain: unknown): string | null {
  if (typeof domain !== 'string') return 'domain must be a non-empty hostname string';
  const d = domain.trim();
  if (!d || d !== domain) return 'domain must be a non-empty hostname without surrounding whitespace';
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(d)) {
    return `domain "${d}" includes a URL scheme; provide a bare hostname without http:// or https://`;
  }
  if (d.includes('/') || d.includes('?') || d.includes('#')) {
    return `domain "${d}" contains a path, trailing slash, query, or fragment; provide only the hostname`;
  }
  if (d.includes('*')) return `domain "${d}" must not contain wildcards`;
  if (d.includes(':')) return `domain "${d}" must not include a port number`;
  if (/\s/.test(d)) return `domain "${d}" must not contain whitespace`;
  if (d.length > 253) return `domain "${d}" exceeds 253 characters`;

  const labels = d.split('.');
  if (labels.some((l) => !DNS_LABEL_RE.test(l))) {
    return `domain "${d}" is not a valid DNS hostname`;
  }
  if (d.toLowerCase().endsWith('.claudemcpcontent.com')) {
    if (labels.length !== 3 || !SHA256_PREFIX_RE.test(labels[0])) {
      return `sandbox domain "${d}" must match <sha256[:32]>.claudemcpcontent.com (32 hex characters)`;
    }
  }
  return null;
}

/**
 * Return any resource-only `_meta.ui` keys (camelCase or snake_case) mistakenly
 * declared on a tool definition, where MCP App hosts silently ignore them.
 */
export function validateToolResourceMetaPlacement(uiMeta: unknown): string[] {
  if (!isPlainObject(uiMeta)) return [];
  const found: string[] = [];
  for (const [key, val] of Object.entries(uiMeta)) {
    if (val === undefined) continue;
    const canonical = RESOURCE_ONLY_UI_KEY_CANONICAL[key];
    if (canonical && !found.includes(canonical)) found.push(canonical);
  }
  return found;
}

export interface DisplayModesInput {
  hasAvailable?: boolean;
  availableDisplayModes?: unknown;
  hasPreferred?: boolean;
  preferredDisplayMode?: unknown;
}

/**
 * Validate `_meta.ui.availableDisplayModes` and `_meta.ui.preferredDisplayMode`
 * against `McpUiDisplayMode` (`"inline" | "fullscreen" | "pip"`).
 */
export function validateDisplayModes(input: DisplayModesInput): string[] {
  const issues: string[] = [];
  const checkAvail = input.hasAvailable ?? ('availableDisplayModes' in input && input.availableDisplayModes !== undefined);
  const checkPref = input.hasPreferred ?? ('preferredDisplayMode' in input && input.preferredDisplayMode !== undefined);
  let validModes: Set<string> | null = null;

  if (checkAvail) {
    const avail = input.availableDisplayModes;
    if (!Array.isArray(avail)) {
      const kind = avail === null ? 'null' : typeof avail;
      issues.push(`availableDisplayModes must be a non-empty array of "inline" | "fullscreen" | "pip" (got ${kind})`);
    } else if (avail.length === 0) {
      issues.push('availableDisplayModes must not be empty');
    } else {
      validModes = new Set<string>();
      for (const item of avail) {
        if (typeof item !== 'string' || !VALID_DISPLAY_MODES.has(item)) {
          issues.push(
            `unknown display mode ${JSON.stringify(item)} in availableDisplayModes (expected "inline", "fullscreen", or "pip")`,
          );
        } else {
          validModes.add(item);
        }
      }
    }
  }

  if (checkPref) {
    const pref = input.preferredDisplayMode;
    if (typeof pref !== 'string' || !VALID_DISPLAY_MODES.has(pref)) {
      issues.push(
        `preferredDisplayMode ${JSON.stringify(pref)} must be one of "inline", "fullscreen", or "pip"`,
      );
    } else if (validModes && validModes.size > 0 && !validModes.has(pref)) {
      issues.push(
        `preferredDisplayMode "${pref}" is not listed in sibling availableDisplayModes [${[...validModes].join(', ')}]`,
      );
    }
  }

  return issues;
}

/**
 * Validate `_meta.ui.permissions` against `McpUiResourcePermissions`
 * (`camera`, `microphone`, `geolocation`, `clipboardWrite` as plain `{}` objects).
 */
export function validateAppPermissions(permissions: unknown): string[] {
  if (!isPlainObject(permissions)) {
    const kind = Array.isArray(permissions) ? 'array' : permissions === null ? 'null' : typeof permissions;
    return [`_meta.ui.permissions must be a plain object mapping permission keys to {} (got ${kind})`];
  }
  const issues: string[] = [];
  for (const [key, val] of Object.entries(permissions)) {
    if (val === undefined) continue;
    if (key === 'clipboard-write') {
      issues.push('permission key "clipboard-write" must use camelCase "clipboardWrite"');
    } else if (!VALID_PERMISSION_KEYS.has(key)) {
      issues.push(
        `unknown permission key "${key}" (expected camera, microphone, geolocation, or clipboardWrite)`,
      );
    } else if (!isPlainObject(val)) {
      const valKind = Array.isArray(val) ? 'array' : val === null ? 'null' : typeof val;
      issues.push(`permission "${key}" must be a plain object {} (got ${valKind}: ${JSON.stringify(val)})`);
    }
  }
  return issues;
}

/**
 * Validate tool `_meta.ui.visibility` against `McpUiToolVisibility` (`"model" | "app"`).
 */
export function validateToolVisibility(visibility: unknown): string[] {
  if (!Array.isArray(visibility)) {
    const kind = visibility === null ? 'null' : typeof visibility;
    return [`_meta.ui.visibility must be a non-empty array of "model" | "app" (got ${kind})`];
  }
  if (visibility.length === 0) {
    return ['_meta.ui.visibility must not be empty'];
  }
  const issues: string[] = [];
  for (const item of visibility) {
    if (typeof item !== 'string' || !VALID_TOOL_VISIBILITY.has(item)) {
      issues.push(`unknown visibility scope ${JSON.stringify(item)} (expected "model" or "app")`);
    }
  }
  return issues;
}

export interface EntrypointValidationOptions {
  /** Set to false when the tool omits or provides a non-`ui://` resourceUri. */
  hasValidResourceUri?: boolean;
}

/**
 * Validate ext-apps v2.2.0 tool `_meta.ui.entrypoints` against `McpUiEntrypoint[]`:
 * each entry must be a plain object `{ type: string, ... }` where `type` is
 * `"global"`, `"thread"`, or a reverse-domain custom type (e.g. `com.example/custom`).
 */
export function validateToolEntrypoints(
  entrypoints: unknown,
  opts?: EntrypointValidationOptions,
): string[] {
  const issues: string[] = [];
  if (opts?.hasValidResourceUri === false) {
    issues.push('tool declares _meta.ui.entrypoints without a valid ui:// resourceUri');
  }
  if (!Array.isArray(entrypoints)) {
    const kind = entrypoints === null ? 'null' : typeof entrypoints;
    issues.push(`_meta.ui.entrypoints must be a non-empty array of McpUiEntrypoint objects (got ${kind})`);
    return issues;
  }
  if (entrypoints.length === 0) {
    issues.push('_meta.ui.entrypoints must not be empty');
    return issues;
  }
  for (let i = 0; i < entrypoints.length; i++) {
    const entry = entrypoints[i];
    if (!isPlainObject(entry)) {
      const kind = Array.isArray(entry) ? 'array' : entry === null ? 'null' : typeof entry;
      issues.push(`entrypoints[${i}] must be a plain object { type: string } (got ${kind})`);
      continue;
    }
    const typeVal = entry.type;
    if (typeof typeVal !== 'string' || !typeVal.trim() || typeVal !== typeVal.trim()) {
      issues.push(`entrypoints[${i}].type must be a non-empty string`);
      continue;
    }
    if (!BUILTIN_ENTRYPOINT_TYPES.has(typeVal) && !isReverseDomainEntrypoint(typeVal)) {
      issues.push(
        `entrypoints[${i}].type "${typeVal}" must be "global", "thread", or a reverse-domain identifier (e.g. "com.example/custom")`,
      );
    }
  }
  return issues;
}

// ---------------------------------------------------------------------------
// Context gating helpers (precision guards so non-MCP projects stay clean)
// ---------------------------------------------------------------------------

/** Check if the nearest package.json or pyproject.toml declares `@modelcontextprotocol/ext-apps`. */
export function projectDeclaresExtApps(startDir: string): boolean {
  let dir = path.resolve(startDir);
  const visited: string[] = [];
  while (true) {
    const cached = extAppsProjectCache.get(dir);
    if (cached !== undefined) {
      for (const v of visited) extAppsProjectCache.set(v, cached);
      return cached;
    }
    visited.push(dir);
    for (const [fileName, testFn] of [
      [
        'package.json',
        (raw: string) => {
          const pkg = JSON.parse(raw);
          return [pkg.dependencies, pkg.devDependencies, pkg.peerDependencies].some(
            (deps) => deps && typeof deps === 'object' && '@modelcontextprotocol/ext-apps' in deps,
          );
        },
      ],
      [
        'pyproject.toml',
        (raw: string) => /["'](?:mcp[-_]ext[-_]apps|ext[-_]apps)["']/i.test(raw),
      ],
    ] as const) {
      try {
        const candidate = path.join(dir, fileName);
        if (fs.statSync(candidate).isFile()) {
          const hit = testFn(fs.readFileSync(candidate, 'utf8'));
          for (const v of visited) extAppsProjectCache.set(v, hit);
          return hit;
        }
      } catch {
        /* ignore */
      }
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  for (const v of visited) extAppsProjectCache.set(v, false);
  return false;
}

export function hasAppContext(
  tokens: Token[],
  mode: 'server' | 'ext-apps' | 'pairing',
  absPath?: string,
): boolean {
  const matched = tokens.some((t) => {
    if (t.importModule) {
      return mode === 'server'
        ? t.value.startsWith('@modelcontextprotocol/') || /^(?:mcp|fastmcp)(?:\.|$)/.test(t.value)
        : t.value.startsWith('@modelcontextprotocol/ext-apps');
    }
    if (t.kind !== 'string') return false;
    return (
      t.value.startsWith('ui://') ||
      t.value === 'io.modelcontextprotocol/ui' ||
      (mode !== 'pairing' && t.value.includes('text/html;profile=mcp-app'))
    );
  });
  if (matched) return true;
  return mode === 'ext-apps' && Boolean(absPath && projectDeclaresExtApps(path.dirname(absPath)));
}

export function isAppHtmlPaired(
  htmlText: string,
  absPath: string,
  hasSiblingPairing: boolean,
  forceHtml: boolean,
): boolean {
  return (
    forceHtml ||
    hasSiblingPairing ||
    projectDeclaresExtApps(path.dirname(absPath)) ||
    EXT_APPS_HTML_RE.test(htmlText)
  );
}

// ---------------------------------------------------------------------------
// Shared HTML & inline-script validator (static HTML, inline strings, probe)
// ---------------------------------------------------------------------------

/**
 * Replace JS `//` and `/* * /` comments with spaces while preserving string/
 * template literals (so `https://...` in strings is untouched) and newlines.
 */
function stripJsCommentsPreservingOffsets(code: string): string {
  const out: string[] = [];
  let i = 0;
  let state: 'code' | 'sq' | 'dq' | 'bt' | 'line' | 'block' = 'code';

  while (i < code.length) {
    const ch = code[i];
    const next = code[i + 1];
    if (state === 'line') {
      if (ch === '\n' || ch === '\r') {
        state = 'code';
        out.push(ch);
      } else {
        out.push(' ');
      }
      i++;
    } else if (state === 'block') {
      if (ch === '*' && next === '/') {
        out.push('  ');
        i += 2;
        state = 'code';
      } else {
        out.push(ch === '\n' || ch === '\r' ? ch : ' ');
        i++;
      }
    } else if (state === 'sq' || state === 'dq' || state === 'bt') {
      out.push(ch);
      if (ch === '\\' && i + 1 < code.length) {
        out.push(next);
        i += 2;
        continue;
      }
      if ((state === 'sq' && ch === "'") || (state === 'dq' && ch === '"') || (state === 'bt' && ch === '`')) {
        state = 'code';
      }
      i++;
    } else if (ch === '/' && next === '/') {
      out.push('  ');
      i += 2;
      state = 'line';
    } else if (ch === '/' && next === '*') {
      out.push('  ');
      i += 2;
      state = 'block';
    } else {
      if (ch === "'") state = 'sq';
      else if (ch === '"') state = 'dq';
      else if (ch === '`') state = 'bt';
      out.push(ch);
      i++;
    }
  }
  return out.join('');
}

function parseHtmlAttr(attrs: string, name: string): string | null {
  const re = new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i');
  const m = re.exec(attrs);
  return m ? (m[1] ?? m[2] ?? m[3] ?? '') : null;
}

function splitCallArgs(rawArgs: string): string[] {
  const args: string[] = [];
  let cur = '';
  let paren = 0;
  let brace = 0;
  let bracket = 0;
  let quote: "'" | '"' | '`' | null = null;

  for (let i = 0; i < rawArgs.length; i++) {
    const ch = rawArgs[i];
    if (quote) {
      cur += ch;
      if (ch === '\\' && i + 1 < rawArgs.length) {
        cur += rawArgs[++i];
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') quote = ch;
    else if (ch === '(') paren++;
    else if (ch === ')') paren = Math.max(0, paren - 1);
    else if (ch === '{') brace++;
    else if (ch === '}') brace = Math.max(0, brace - 1);
    else if (ch === '[') bracket++;
    else if (ch === ']') bracket = Math.max(0, bracket - 1);
    else if (ch === ',' && paren === 0 && brace === 0 && bracket === 0) {
      args.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  if (cur.trim().length > 0) args.push(cur.trim());
  return args;
}

function extractBalancedParenArgs(code: string, openParenIdx: number): string | null {
  let depth = 0;
  let quote: "'" | '"' | '`' | null = null;
  for (let i = openParenIdx; i < code.length; i++) {
    const ch = code[i];
    if (quote) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') quote = ch;
    else if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) return code.slice(openParenIdx + 1, i);
    }
  }
  return null;
}

function isHashOrEmptyTargetExpr(expr: string): boolean {
  const s = expr.trim();
  if (!s || s === 'undefined' || s === 'null') return true;
  if (
    (s.startsWith("'") && s.endsWith("'")) ||
    (s.startsWith('"') && s.endsWith('"')) ||
    (s.startsWith('`') && s.endsWith('`'))
  ) {
    const inner = s.slice(1, -1);
    return inner === '' || inner.startsWith('#');
  }
  return false;
}

function findScriptNavEscapes(code: string): { offset: number; length: number; sink: string }[] {
  const matches: { offset: number; length: number; sink: string }[] = [];
  const isMemberPrefixed = (idx: number) => code.slice(0, idx).trimEnd().endsWith('.');

  const assignRe =
    /\b(?:(?:window|self|globalThis|document|top|parent)\s*\.\s*location|(?:\b(?:window|self|globalThis|document|top|parent)\s*\.\s*)?location\s*\.\s*(?:href|pathname|search))\s*=(?!=)/g;
  let m: RegExpExecArray | null;
  while ((m = assignRe.exec(code)) !== null) {
    if (!isMemberPrefixed(m.index)) {
      matches.push({ offset: m.index, length: m[0].length, sink: m[0].replace(/\s+/g, ' ').trim() });
    }
  }

  const locCallRe =
    /\b(?:(?:window|self|globalThis|document|top|parent)\s*\.\s*)?location\s*\.\s*(?:replace|assign)\s*\(/g;
  while ((m = locCallRe.exec(code)) !== null) {
    if (!isMemberPrefixed(m.index)) {
      matches.push({ offset: m.index, length: m[0].length, sink: `${m[0].replace(/\s+/g, '').slice(0, -1)}(...)` });
    }
  }

  const histCallRe =
    /\b(?:(?:window|self|globalThis)\s*\.\s*)?history\s*\.\s*(?:pushState|replaceState)\s*\(/g;
  while ((m = histCallRe.exec(code)) !== null) {
    if (isMemberPrefixed(m.index)) continue;
    const rawArgs = extractBalancedParenArgs(code, m.index + m[0].length - 1);
    if (rawArgs === null) continue;
    const args = splitCallArgs(rawArgs);
    if (args.length < 3 || isHashOrEmptyTargetExpr(args[2])) continue;
    matches.push({
      offset: m.index,
      length: m[0].length,
      sink: `${m[0].replace(/\s+/g, '').slice(0, -1)}(..., ${args[2]})`,
    });
  }

  return matches.sort((a, b) => a.offset - b.offset);
}

/**
 * Locate a top-level property name inside an object literal starting at
 * `braceStart`, skipping strings and nested `{...}` / `[...]` / `(...)` blocks.
 * Matches both `key: val`, `"key": val`, and ES6 shorthand `{ key }`.
 */
function findTopLevelObjectKey(
  code: string,
  braceStart: number,
  targetKey: string,
): { offset: number; length: number } | null {
  if (code[braceStart] !== '{') return null;
  let depth = 1;
  let bracket = 0;
  let paren = 0;
  let expectKey = true;
  let i = braceStart + 1;

  while (i < code.length && depth > 0) {
    const ch = code[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      const start = i;
      const quote = ch;
      i++;
      while (i < code.length) {
        if (code[i] === '\\') {
          i += 2;
          continue;
        }
        if (code[i] === quote) {
          i++;
          break;
        }
        i++;
      }
      if (depth === 1 && bracket === 0 && paren === 0 && expectKey && quote !== '`') {
        const inner = code.slice(start + 1, i - 1);
        let j = i;
        while (j < code.length && /\s/.test(code[j])) j++;
        if (inner === targetKey && code[j] === ':') {
          return { offset: start, length: i - start };
        }
        expectKey = false;
      }
      continue;
    }
    if (depth === 1 && bracket === 0 && paren === 0 && expectKey && /[A-Za-z_$]/.test(ch)) {
      const start = i;
      while (i < code.length && /[\w$]/.test(code[i])) i++;
      const ident = code.slice(start, i);
      let j = i;
      while (j < code.length && /\s/.test(code[j])) j++;
      if (ident === targetKey && (code[j] === ':' || code[j] === ',' || code[j] === '}')) {
        return { offset: start, length: ident.length };
      }
      expectKey = false;
      continue;
    }
    if (ch === '{') depth++;
    else if (ch === '}') depth--;
    else if (ch === '[') bracket++;
    else if (ch === ']') bracket = Math.max(0, bracket - 1);
    else if (ch === '(') paren++;
    else if (ch === ')') paren = Math.max(0, paren - 1);
    else if (ch === ',' && depth === 1 && bracket === 0 && paren === 0) expectKey = true;
    else if (depth === 1 && bracket === 0 && paren === 0) expectKey = false;
    i++;
  }
  return null;
}

function findScriptDeprecatedCapDisplayModes(
  code: string,
): { offset: number; length: number; sink: string }[] {
  const matches: { offset: number; length: number; sink: string }[] = [];
  const seenOffsets = new Set<number>();
  const add = (offset: number, length: number, sink: string) => {
    if (seenOffsets.has(offset)) return;
    seenOffsets.add(offset);
    matches.push({ offset, length, sink });
  };

  // Property read/write: appCapabilities.availableDisplayModes (including optional chaining)
  const propRe = /\bappCapabilities\s*\??\.\s*availableDisplayModes\b/g;
  let m: RegExpExecArray | null;
  while ((m = propRe.exec(code)) !== null) {
    add(m.index, m[0].length, 'appCapabilities.availableDisplayModes');
  }

  // Object literal: appCapabilities: { ... availableDisplayModes ... }
  const objRe = /(?:\bappCapabilities|['"]appCapabilities['"])\s*:\s*\{/g;
  while ((m = objRe.exec(code)) !== null) {
    const braceStart = m.index + m[0].length - 1;
    const hit = findTopLevelObjectKey(code, braceStart, 'availableDisplayModes');
    if (hit) add(hit.offset, hit.length, 'appCapabilities.availableDisplayModes');
  }

  // Constructor: new App(info, { availableDisplayModes })
  const ctorRe = /\bnew\s+(?:[A-Za-z_$][\w$]*\s*\.\s*)?App\s*\(/g;
  while ((m = ctorRe.exec(code)) !== null) {
    const openParen = m.index + m[0].length - 1;
    const rawArgs = extractBalancedParenArgs(code, openParen);
    if (rawArgs === null) continue;
    const args = splitCallArgs(rawArgs);
    if (args.length < 2) continue;
    const secondArg = args[1];
    if (secondArg.startsWith('{') && findTopLevelObjectKey(secondArg, 0, 'availableDisplayModes')) {
      add(m.index, m[0].length, 'new App(info, { availableDisplayModes })');
    }
  }

  return matches.sort((a, b) => a.offset - b.offset);
}

export interface AppHtmlOptions {
  file: string;
  absPath?: string;
  mode: AppSeverityMode;
  startLine?: number;
  startColumn?: number;
  subject?: string;
  enabled?: Set<AppRuleId>;
  source?: Finding['source'];
  sourceLines?: string[];
}

function formatHtmlBefore(
  lines: string[],
  lineIdx: number,
  startLine: number,
  subject: string | undefined,
  rawExcerpt: string,
  sourceLines?: string[],
): string {
  if (subject) {
    const clean = sanitizeExcerpt(rawExcerpt).replace(/\s+/g, ' ').trim();
    const clipped = clean.length > 140 ? clean.slice(0, 137) + '...' : clean;
    return `${sanitizeExcerpt(subject)}: "${clipped}"`;
  }
  return cleanSnippet(sourceLines ?? lines, startLine + lineIdx);
}

function stripHtmlCommentsPreservingOffsets(html: string): string {
  if (!html.includes('<!--')) return html;
  const out = html.split('');
  let i = 0;
  while (i < html.length) {
    const start = html.indexOf('<!--', i);
    if (start === -1) break;
    const end = html.indexOf('-->', start + 4);
    const stop = end === -1 ? html.length : end + 3;
    for (let j = start; j < stop; j++) {
      if (out[j] !== '\r' && out[j] !== '\n') out[j] = ' ';
    }
    i = stop;
  }
  return out.join('');
}

function extractScriptTags(html: string): { attrs: string; body: string; bodyStartOffset: number }[] {
  const results: { attrs: string; body: string; bodyStartOffset: number }[] = [];
  const lower = html.toLowerCase();
  SCRIPT_OPEN_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = SCRIPT_OPEN_RE.exec(html)) !== null) {
    const bodyStart = m.index + m[0].length;
    let searchFrom = bodyStart;
    let closeIdx = -1;
    let afterClose = -1;
    while (searchFrom < lower.length) {
      const idx = lower.indexOf('</script', searchFrom);
      if (idx === -1) break;
      const next = lower[idx + 8];
      if (next === '>' || next === ' ' || next === '\t' || next === '\n' || next === '\r' || next === '/') {
        const gt = lower.indexOf('>', idx + 8);
        if (gt !== -1) {
          closeIdx = idx;
          afterClose = gt + 1;
          break;
        }
      }
      searchFrom = idx + 8;
    }
    if (closeIdx === -1) break;
    results.push({
      attrs: m[1] ?? '',
      body: html.slice(bodyStart, closeIdx),
      bodyStartOffset: bodyStart,
    });
    SCRIPT_OPEN_RE.lastIndex = afterClose;
  }
  return results;
}

/**
 * Inspect an HTML document (standalone `.html`, inline HTML string, or live
 * `resources/read` HTML) for `MCP_APP_FRAME_ANCESTORS`,
 * `MCP_APP_FRAME_NAV_ESCAPE`, and `MCP_APP_DEPRECATED_CAP_DISPLAY_MODES`.
 */
export function inspectAppHtml(html: string, opts: AppHtmlOptions): Finding[] {
  if (!html) return [];
  const enabled = opts.enabled ?? ALL_APP_SET;
  const startLine = opts.startLine ?? 1;
  const startColumn = opts.startColumn ?? 1;
  const { lines, starts } = buildLineIndex(html);
  const cleanedHtml = stripHtmlCommentsPreservingOffsets(html);
  const findings: Finding[] = [];

  if (enabled.has('MCP_APP_FRAME_ANCESTORS')) {
    META_TAG_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = META_TAG_RE.exec(cleanedHtml)) !== null) {
      const httpEquiv = parseHtmlAttr(m[1], 'http-equiv');
      const content = parseHtmlAttr(m[1], 'content');
      if (!httpEquiv || httpEquiv.trim().toLowerCase() !== 'content-security-policy') continue;
      if (!content || !/\bframe-ancestors\b/i.test(content)) continue;
      const lineIdx = offsetToLineIdx(starts, m.index);
      const col = (lineIdx === 0 ? startColumn - 1 : 0) + (m.index - starts[lineIdx]) + 1;
      findings.push(
        buildAppFinding('MCP_APP_FRAME_ANCESTORS', {
          mode: opts.mode,
          file: opts.file,
          line: startLine + lineIdx,
          column: col,
          endColumn: col + Math.min(m[0].length, Math.max(1, lines[lineIdx].length - (m.index - starts[lineIdx]))),
          detail: 'HTML <meta http-equiv="Content-Security-Policy"> sets frame-ancestors',
          tier: 'error',
          before: formatHtmlBefore(lines, lineIdx, startLine, opts.subject, m[0], opts.sourceLines),
          absPath: opts.absPath,
          source: opts.source,
        }),
      );
    }
  }

  if (enabled.has('MCP_APP_FRAME_NAV_ESCAPE') || enabled.has('MCP_APP_DEPRECATED_CAP_DISPLAY_MODES')) {
    for (const tag of extractScriptTags(cleanedHtml)) {
      const typeAttr = parseHtmlAttr(tag.attrs, 'type')?.trim().toLowerCase();
      if (typeAttr && typeAttr !== 'text/javascript' && typeAttr !== 'application/javascript' && typeAttr !== 'module') {
        continue;
      }
      if (!tag.body.trim()) continue;
      const bodyStartOffset = tag.bodyStartOffset;
      const strippedBody = stripJsCommentsPreservingOffsets(tag.body);
      const emitScriptHit = (
        ruleId: AppRuleId,
        hit: { offset: number; length: number; sink: string },
        detail: string,
      ) => {
        const absOffset = bodyStartOffset + hit.offset;
        const lineIdx = offsetToLineIdx(starts, absOffset);
        const col = (lineIdx === 0 ? startColumn - 1 : 0) + (absOffset - starts[lineIdx]) + 1;
        findings.push(
          buildAppFinding(ruleId, {
            mode: opts.mode,
            file: opts.file,
            line: startLine + lineIdx,
            column: col,
            endColumn: col + hit.length,
            detail,
            tier: 'warn',
            before: formatHtmlBefore(
              lines,
              lineIdx,
              startLine,
              opts.subject,
              lines[lineIdx]?.trim() || hit.sink,
              opts.sourceLines,
            ),
            absPath: opts.absPath,
            source: opts.source,
          }),
        );
      };
      if (enabled.has('MCP_APP_FRAME_NAV_ESCAPE')) {
        for (const hit of findScriptNavEscapes(strippedBody)) {
          emitScriptHit('MCP_APP_FRAME_NAV_ESCAPE', hit, `frame navigation escape sink "${hit.sink}"`);
        }
      }
      if (enabled.has('MCP_APP_DEPRECATED_CAP_DISPLAY_MODES')) {
        for (const hit of findScriptDeprecatedCapDisplayModes(strippedBody)) {
          emitScriptHit(
            'MCP_APP_DEPRECATED_CAP_DISPLAY_MODES',
            hit,
            `deprecated "${hit.sink}" (migrate to resource _meta.ui.availableDisplayModes)`,
          );
        }
      }
    }
  }

  return findings;
}

// ---------------------------------------------------------------------------
// Static source token consumer (TS/JS/TSX and Python)
// ---------------------------------------------------------------------------

export interface ApplyAppOptions {
  enabled: Set<AppRuleId>;
  absPath: string;
  source: NonNullable<Finding['source']>;
  force?: boolean;
}

export function applyAppRules(
  relPath: string,
  lines: string[],
  tokens: Token[],
  opts: ApplyAppOptions,
): Finding[] {
  if (opts.enabled.size === 0) return [];
  if (!opts.force && !hasAppContext(tokens, 'server')) return [];
  const hasExtApps = Boolean(opts.force) || hasAppContext(tokens, 'ext-apps', opts.absPath);

  const findings: Finding[] = [];
  const seen = new Set<string>();
  const push = (f: Finding) => {
    const key = `${f.line}|${f.column ?? 0}|${f.patternId}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push(f);
  };
  const emitToken = (ruleId: AppRuleId, t: Token, detail: string, tier?: 'error' | 'warn') => {
    if (!opts.enabled.has(ruleId)) return;
    push(
      buildAppFinding(ruleId, {
        mode: 'scan',
        file: relPath,
        line: t.line,
        column: t.col,
        endColumn: t.col !== undefined ? t.col + t.value.length : undefined,
        detail,
        tier,
        before: cleanSnippet(lines, t.line),
        absPath: opts.absPath,
        source: opts.source,
      }),
    );
  };

  for (const t of tokens) {
    if (t.appKind === 'resource-uri' && !isValidUiResourceUri(t.value)) {
      const uriField = t.appField === 'ui/resourceUri' ? '_meta["ui/resourceUri"]' : '_meta.ui.resourceUri';
      emitToken('MCP_APP_INVALID_RESOURCE_URI', t, `${uriField} "${t.value}" must start with ui://`, 'error');
    } else if (t.appKind === 'mime-type') {
      if (t.appField === 'missing-mimeType') {
        emitToken('MCP_APP_MISSING_MIME_PROFILE', t, 'ui:// resource response omits mimeType "text/html;profile=mcp-app"', 'error');
      } else if (!isValidMcpAppMimeType(t.value)) {
        emitToken('MCP_APP_MISSING_MIME_PROFILE', t, `ui:// resource mimeType "${t.value}" is missing ";profile=mcp-app"`, 'error');
      }
    } else if (t.appKind === 'csp-origin') {
      const issue = classifyCspOrigin(t.value);
      if (issue) emitToken('MCP_APP_UNSAFE_CSP', t, `${t.appField ?? 'csp'} contains ${issue.reason}`, issue.tier);
    } else if (t.appKind === 'domain') {
      const reason = validateAppDomain(t.value);
      if (reason) emitToken('MCP_APP_INVALID_DOMAIN', t, reason, 'error');
    } else if (t.appKind === 'nav-escape' && hasExtApps) {
      emitToken('MCP_APP_FRAME_NAV_ESCAPE', t, `frame navigation escape sink "${t.value}"`, 'warn');
    } else if (t.appKind === 'tool-resource-meta') {
      const field = t.appField ?? t.value;
      emitToken(
        'MCP_APP_TOOL_RESOURCE_META',
        t,
        `resource-only _meta.ui.${field} is declared on a tool instead of a ui:// resource (hosts ignore it on tools)`,
        'error',
      );
    } else if (t.appKind === 'display-modes' && isPlainObject(t.appData)) {
      const issues = validateDisplayModes(t.appData as DisplayModesInput);
      if (issues.length > 0) emitToken('MCP_APP_INVALID_DISPLAY_MODE', t, issues.join('; '), 'error');
    } else if (t.appKind === 'deprecated-cap-display-modes' && hasExtApps) {
      emitToken(
        'MCP_APP_DEPRECATED_CAP_DISPLAY_MODES',
        t,
        `deprecated "${t.appField ?? t.value}" (migrate to resource _meta.ui.availableDisplayModes)`,
        'warn',
      );
    } else if (t.appKind === 'permissions') {
      const issues = validateAppPermissions(t.appData);
      if (issues.length > 0) emitToken('MCP_APP_INVALID_PERMISSIONS', t, issues.join('; '), 'error');
    } else if (t.appKind === 'visibility') {
      const issues = validateToolVisibility(t.appData);
      if (issues.length > 0) emitToken('MCP_APP_INVALID_VISIBILITY', t, issues.join('; '), 'error');
    } else if (t.appKind === 'flat-resource-uri') {
      emitToken(
        'MCP_APP_DEPRECATED_FLAT_URI',
        t,
        'deprecated flat _meta["ui/resourceUri"] key (migrate to nested _meta.ui.resourceUri)',
        'warn',
      );
    } else if (t.appKind === 'entrypoint' && isPlainObject(t.appData)) {
      const payload = t.appData as { entrypoints?: unknown; hasValidResourceUri?: boolean; skipValueCheck?: boolean };
      if (payload.skipValueCheck) {
        if (payload.hasValidResourceUri === false) {
          emitToken(
            'MCP_APP_INVALID_ENTRYPOINT',
            t,
            'tool declares _meta.ui.entrypoints without a valid ui:// resourceUri',
            'error',
          );
        }
      } else {
        const issues = validateToolEntrypoints(payload.entrypoints, {
          hasValidResourceUri: payload.hasValidResourceUri,
        });
        if (issues.length > 0) emitToken('MCP_APP_INVALID_ENTRYPOINT', t, issues.join('; '), 'error');
      }
    }

    if ((t.appHtml || (t.kind === 'string' && !t.importModule)) && HTML_HINT_RE.test(t.value)) {
      const htmlEnabled = hasExtApps
        ? opts.enabled
        : new Set([...opts.enabled].filter((id) => id !== 'MCP_APP_DEPRECATED_CAP_DISPLAY_MODES'));
      for (const htmlFinding of inspectAppHtml(t.value, {
        file: relPath,
        absPath: opts.absPath,
        mode: 'scan',
        startLine: t.line,
        startColumn: t.col ?? 1,
        enabled: htmlEnabled,
        source: opts.source,
        sourceLines: lines,
      })) {
        push(htmlFinding);
      }
    }
  }

  return findings;
}

// ---------------------------------------------------------------------------
// Live probe integration (`mcp-vet probe`)
// ---------------------------------------------------------------------------

export interface ProbeAppsOptions {
  targetLabel: string;
  tools: unknown[];
  serverCapabilities?: Record<string, unknown> | null;
  readResource: (uri: string) => Promise<{ result?: any; error?: { code?: number; message?: string } }>;
  listResources?: () => Promise<{ result?: any; error?: { code?: number; message?: string } }>;
}

interface ExtractedUiMeta {
  hasUiResourceRef: boolean;
  hasNestedUri: boolean;
  hasFlatUri: boolean;
  flatResourceUri: unknown;
  resourceUri: unknown;
  cspCandidates: unknown[];
  domainCandidates: unknown[];
  permissionsCandidates: unknown[];
  displayModeCandidates: DisplayModesInput[];
  visibilityCandidates: unknown[];
  entrypointCandidates: unknown[];
  toolResourceMetaKeys: string[];
}

function extractUiMeta(meta: unknown): ExtractedUiMeta | null {
  if (!isPlainObject(meta)) return null;
  const uiCandidates: Record<string, unknown>[] = [];
  if (isPlainObject(meta.ui)) uiCandidates.push(meta.ui);
  if (isPlainObject(meta['io.modelcontextprotocol/ui'])) {
    uiCandidates.push(meta['io.modelcontextprotocol/ui'] as Record<string, unknown>);
  }
  const hasFlatUri = 'ui/resourceUri' in meta && meta['ui/resourceUri'] !== undefined;
  const flatResourceUri = hasFlatUri ? meta['ui/resourceUri'] : undefined;
  if (uiCandidates.length === 0 && !hasFlatUri) return null;

  let hasUiResourceRef = false;
  let hasNestedUri = false;
  let resourceUri: unknown = undefined;
  const cspCandidates: unknown[] = [];
  const domainCandidates: unknown[] = [];
  const permissionsCandidates: unknown[] = [];
  const displayModeCandidates: DisplayModesInput[] = [];
  const visibilityCandidates: unknown[] = [];
  const entrypointCandidates: unknown[] = [];
  const toolResourceMetaKeys: string[] = [];

  for (const ui of uiCandidates) {
    if ('resourceUri' in ui && ui.resourceUri !== undefined) {
      hasUiResourceRef = true;
      hasNestedUri = true;
      if (resourceUri === undefined) resourceUri = ui.resourceUri;
    }
    if ('csp' in ui && ui.csp !== undefined) cspCandidates.push(ui.csp);
    if ('domain' in ui && ui.domain !== undefined) domainCandidates.push(ui.domain);
    if ('permissions' in ui && ui.permissions !== undefined) permissionsCandidates.push(ui.permissions);
    const hasAvail = 'availableDisplayModes' in ui && ui.availableDisplayModes !== undefined;
    const hasPref = 'preferredDisplayMode' in ui && ui.preferredDisplayMode !== undefined;
    if (hasAvail || hasPref) {
      displayModeCandidates.push({
        hasAvailable: hasAvail,
        availableDisplayModes: ui.availableDisplayModes,
        hasPreferred: hasPref,
        preferredDisplayMode: ui.preferredDisplayMode,
      });
    }
    if ('visibility' in ui && ui.visibility !== undefined) visibilityCandidates.push(ui.visibility);
    if ('entrypoints' in ui && ui.entrypoints !== undefined) entrypointCandidates.push(ui.entrypoints);
    for (const key of validateToolResourceMetaPlacement(ui)) {
      if (!toolResourceMetaKeys.includes(key)) toolResourceMetaKeys.push(key);
    }
  }
  if (hasFlatUri) {
    hasUiResourceRef = true;
    if (resourceUri === undefined) resourceUri = flatResourceUri;
  }
  return {
    hasUiResourceRef,
    hasNestedUri,
    hasFlatUri,
    flatResourceUri,
    resourceUri,
    cspCandidates,
    domainCandidates,
    permissionsCandidates,
    displayModeCandidates,
    visibilityCandidates,
    entrypointCandidates,
    toolResourceMetaKeys,
  };
}

function decodeResourceHtml(item: Record<string, unknown>): string | null {
  if (typeof item.text === 'string') return item.text;
  if (typeof item.blob === 'string' && typeof item.mimeType === 'string' && /html/i.test(item.mimeType)) {
    try {
      return Buffer.from(item.blob, 'base64').toString('utf8');
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Validate MCP App tools, server `io.modelcontextprotocol/ui` extension
 * capability, best-effort `resources/list` metadata, and de-duplicated
 * `resources/read` HTML/metadata payloads during `probe`.
 */
export async function inspectProbeApps(
  opts: ProbeAppsOptions,
): Promise<{ findings: Finding[]; notes: string[] }> {
  const findings: Finding[] = [];
  const notes: string[] = [];
  const uniqueUris = new Set<string>();
  let sawUiTool = false;

  const pushProbe = (ruleId: AppRuleId, detail: string, before: string, tier?: 'error' | 'warn') => {
    findings.push(buildAppFinding(ruleId, { mode: 'probe', file: opts.targetLabel, line: 1, detail, before, tier }));
  };

  const pushResourceUiMeta = (subject: string, uiMeta: ExtractedUiMeta, includeV220Fields: boolean) => {
    for (const csp of uiMeta.cspCandidates) {
      for (const issue of validateCspConfig(csp)) {
        pushProbe(
          'MCP_APP_UNSAFE_CSP',
          `${subject} _meta.ui.csp.${issue.field} contains ${issue.reason}`,
          `${subject} _meta.ui.csp.${issue.field}: ${JSON.stringify(issue.origin)}`,
          issue.tier,
        );
      }
    }
    for (const domain of uiMeta.domainCandidates) {
      const reason = validateAppDomain(domain);
      if (reason) {
        pushProbe(
          'MCP_APP_INVALID_DOMAIN',
          `${subject} _meta.ui.domain: ${reason}`,
          `${subject} _meta.ui.domain: ${JSON.stringify(domain)}`,
          'error',
        );
      }
    }
    if (!includeV220Fields) return;
    for (const perm of uiMeta.permissionsCandidates) {
      for (const reason of validateAppPermissions(perm)) {
        pushProbe(
          'MCP_APP_INVALID_PERMISSIONS',
          `${subject} ${reason}`,
          `${subject} _meta.ui.permissions: ${JSON.stringify(perm)}`,
          'error',
        );
      }
    }
    for (const dm of uiMeta.displayModeCandidates) {
      for (const reason of validateDisplayModes(dm)) {
        pushProbe(
          'MCP_APP_INVALID_DISPLAY_MODE',
          `${subject} _meta.ui: ${reason}`,
          `${subject} _meta.ui display modes: ${JSON.stringify({
            ...(dm.hasAvailable ? { availableDisplayModes: dm.availableDisplayModes } : {}),
            ...(dm.hasPreferred ? { preferredDisplayMode: dm.preferredDisplayMode } : {}),
          })}`,
          'error',
        );
      }
    }
  };

  for (const rawTool of opts.tools) {
    if (!isPlainObject(rawTool)) continue;
    const toolName = typeof rawTool.name === 'string' ? rawTool.name : '(unnamed tool)';
    const uiMeta = extractUiMeta(rawTool._meta);
    if (!uiMeta) continue;
    const hasRelevantMeta =
      uiMeta.hasUiResourceRef ||
      uiMeta.entrypointCandidates.length > 0 ||
      uiMeta.visibilityCandidates.length > 0 ||
      uiMeta.toolResourceMetaKeys.length > 0;
    if (!hasRelevantMeta) continue;
    if (uiMeta.hasUiResourceRef || uiMeta.entrypointCandidates.length > 0) {
      sawUiTool = true;
    }

    if (uiMeta.hasFlatUri) {
      pushProbe(
        'MCP_APP_DEPRECATED_FLAT_URI',
        `tool "${toolName}" uses deprecated flat _meta["ui/resourceUri"] (migrate to _meta.ui.resourceUri)`,
        `tool "${toolName}" _meta["ui/resourceUri"]: ${JSON.stringify(uiMeta.flatResourceUri)}`,
        'warn',
      );
    }

    let hasValidUri = false;
    if (uiMeta.hasUiResourceRef) {
      const checkToolUri = (uriField: string, candidate: unknown) => {
        if (typeof candidate !== 'string' || !isValidUiResourceUri(candidate)) {
          pushProbe(
            'MCP_APP_INVALID_RESOURCE_URI',
            `tool "${toolName}" ${uriField} (${JSON.stringify(candidate)}) must start with ui://`,
            `tool "${toolName}" ${uriField}: ${JSON.stringify(candidate)}`,
            'error',
          );
        } else {
          hasValidUri = true;
          uniqueUris.add(candidate);
        }
      };
      checkToolUri(uiMeta.hasNestedUri ? '_meta.ui.resourceUri' : '_meta["ui/resourceUri"]', uiMeta.resourceUri);
      if (uiMeta.hasNestedUri && uiMeta.hasFlatUri && uiMeta.flatResourceUri !== uiMeta.resourceUri) {
        checkToolUri('_meta["ui/resourceUri"]', uiMeta.flatResourceUri);
      }
    }

    if (uiMeta.toolResourceMetaKeys.length > 0) {
      pushProbe(
        'MCP_APP_TOOL_RESOURCE_META',
        `tool "${toolName}" declares resource-only _meta.ui keys (${uiMeta.toolResourceMetaKeys.join(', ')}) on the tool instead of a ui:// resource`,
        `tool "${toolName}" _meta.ui keys: ${JSON.stringify(uiMeta.toolResourceMetaKeys)}`,
        'error',
      );
    }

    for (const vis of uiMeta.visibilityCandidates) {
      for (const reason of validateToolVisibility(vis)) {
        pushProbe(
          'MCP_APP_INVALID_VISIBILITY',
          `tool "${toolName}" ${reason}`,
          `tool "${toolName}" _meta.ui.visibility: ${JSON.stringify(vis)}`,
          'error',
        );
      }
    }

    for (const ep of uiMeta.entrypointCandidates) {
      for (const reason of validateToolEntrypoints(ep, { hasValidResourceUri: hasValidUri })) {
        pushProbe(
          'MCP_APP_INVALID_ENTRYPOINT',
          `tool "${toolName}" ${reason}`,
          `tool "${toolName}" _meta.ui.entrypoints: ${JSON.stringify(ep)}`,
          'error',
        );
      }
    }

    pushResourceUiMeta(`tool "${toolName}"`, uiMeta, false);
  }

  if (!sawUiTool) return { findings, notes };

  if (isPlainObject(opts.serverCapabilities)) {
    const ext = opts.serverCapabilities.extensions;
    if (!isPlainObject(ext) || !isPlainObject(ext['io.modelcontextprotocol/ui'])) {
      const rt = RUNTIME_RULES['app-missing-ui-extension'];
      findings.push({
        file: opts.targetLabel,
        line: 1,
        patternId: rt.id,
        patternLabel: rt.label,
        severity: rt.severity,
        confidence: 'high',
        explanation: rt.explanation,
        docUrl: rt.docUrl,
        before: `capabilities.extensions = ${JSON.stringify(ext ?? null)}`,
        after: rt.after,
      });
    }
  }

  if (opts.listResources) {
    try {
      const listResp = await opts.listResources();
      if (listResp.error) {
        if (listResp.error.code === -32601) {
          notes.push('ext-apps: resources/list not implemented (-32601), skipped connection-time resource metadata check');
        } else {
          notes.push(
            `ext-apps: resources/list returned error ${listResp.error.code ?? '?'} ${listResp.error.message ?? ''}`.trim(),
          );
        }
      } else if (Array.isArray(listResp.result?.resources)) {
        let listedUiCount = 0;
        for (const res of listResp.result.resources) {
          if (!isPlainObject(res) || typeof res.uri !== 'string' || !res.uri.startsWith('ui://')) continue;
          listedUiCount++;
          if (res.mimeType !== undefined && (typeof res.mimeType !== 'string' || !isValidMcpAppMimeType(res.mimeType))) {
            pushProbe(
              'MCP_APP_MISSING_MIME_PROFILE',
              `resources/list entry "${res.uri}" declares mimeType ${JSON.stringify(res.mimeType)} instead of "text/html;profile=mcp-app"`,
              `resources/list("${res.uri}").mimeType: ${JSON.stringify(res.mimeType)}`,
              'error',
            );
          }
          const resUiMeta = extractUiMeta(res._meta);
          if (resUiMeta) pushResourceUiMeta(`resources/list entry "${res.uri}"`, resUiMeta, true);
        }
        notes.push(`ext-apps: inspected ${listedUiCount} ui:// entry(ies) from resources/list`);
      }
    } catch (err) {
      notes.push(`ext-apps: resources/list failed: ${(err as Error).message}`);
    }
  }

  for (const uri of uniqueUris) {
    let resp: { result?: any; error?: { code?: number; message?: string } };
    try {
      resp = await opts.readResource(uri);
    } catch (err) {
      notes.push(`ext-apps: resources/read(${uri}) failed: ${(err as Error).message}`);
      continue;
    }
    if (resp.error) {
      notes.push(
        `ext-apps: resources/read(${uri}) returned error ${resp.error.code ?? '?'} ${resp.error.message ?? ''}`.trim(),
      );
      continue;
    }
    const contents = resp.result?.contents;
    if (!Array.isArray(contents) || contents.length === 0) {
      notes.push(`ext-apps: resources/read(${uri}) returned empty contents`);
      continue;
    }

    for (const item of contents) {
      if (!isPlainObject(item)) continue;
      const itemUri = typeof item.uri === 'string' ? item.uri : uri;
      const mimeType = item.mimeType;
      if (typeof mimeType !== 'string' || !isValidMcpAppMimeType(mimeType)) {
        pushProbe(
          'MCP_APP_MISSING_MIME_PROFILE',
          `resource "${itemUri}" returned mimeType ${JSON.stringify(mimeType ?? null)} instead of "text/html;profile=mcp-app"`,
          `resources/read("${itemUri}") contents[].mimeType: ${JSON.stringify(mimeType ?? null)}`,
          'error',
        );
      }
      const itemUiMeta = extractUiMeta(item._meta);
      if (itemUiMeta) pushResourceUiMeta(`resource "${itemUri}"`, itemUiMeta, true);
      const html = decodeResourceHtml(item);
      if (html) {
        findings.push(
          ...inspectAppHtml(html, {
            file: opts.targetLabel,
            mode: 'probe',
            subject: `resource "${itemUri}"`,
          }),
        );
      }
    }
  }

  notes.push(`ext-apps: inspected ${uniqueUris.size} unique ui:// resource(s)`);
  return { findings, notes };
}
