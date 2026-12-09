/**
 * Shared deterministic MCP Apps (`@modelcontextprotocol/ext-apps`) validator —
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
  Severity,
  Token,
} from './types';
import { APP_RULES, RUNTIME_RULES } from './rules';
import { isLoopbackHost, sanitizeExcerpt } from './config-utils';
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
};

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
const SCRIPT_TAG_RE = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
const EXT_APPS_HTML_RE = /@modelcontextprotocol\/ext-apps|\bui:\/\/[^\s"'`<>]+|io\.modelcontextprotocol\/ui|\bui\/initialize\b/i;
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const SHA256_PREFIX_RE = /^[0-9a-f]{32}$/i;

const extAppsProjectCache = new Map<string, boolean>();

function snippet(lines: string[], line: number): string {
  const idx = line - 1;
  const out: string[] = [];
  if (lines[idx] !== undefined) out.push(`${line}: ${sanitizeExcerpt(lines[idx]).trim()}`);
  if (lines[idx + 1] !== undefined) out.push(`${line + 1}: ${sanitizeExcerpt(lines[idx + 1]).trim()}`);
  return out.join('\n');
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

function mapSeverity(tier: 'error' | 'warn', mode: AppSeverityMode): Severity {
  if (mode === 'probe') return tier === 'error' ? 'ERROR' : 'WARN';
  return tier === 'error' ? 'BREAKING' : 'DEPRECATED';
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
  const tier = opts.tier ?? (ruleId === 'MCP_APP_FRAME_NAV_ESCAPE' ? 'warn' : 'error');
  const confidence = opts.confidence ?? 'high';
  if (opts.mode === 'probe') {
    const rt = RUNTIME_RULES[APP_TO_RUNTIME[ruleId]];
    return {
      file: opts.file,
      line: opts.line,
      ...(opts.column !== undefined ? { column: opts.column } : {}),
      ...(opts.endColumn !== undefined ? { endColumn: opts.endColumn } : {}),
      patternId: rt.id,
      patternLabel: rt.label,
      severity: mapSeverity(tier, 'probe'),
      confidence,
      explanation: `${opts.detail} — ${rt.explanation}`,
      docUrl: rt.docUrl,
      before: opts.before,
      after: rt.after,
    };
  }
  const rule = APP_RULES[ruleId];
  return {
    file: opts.file,
    line: opts.line,
    ...(opts.column !== undefined ? { column: opts.column } : {}),
    ...(opts.endColumn !== undefined ? { endColumn: opts.endColumn } : {}),
    patternId: rule.id,
    patternLabel: rule.label,
    severity: mapSeverity(tier, 'scan'),
    confidence,
    explanation: `${opts.detail} — ${rule.explanation}`,
    docUrl: rule.docUrl,
    before: opts.before,
    after: rule.after,
    ...(opts.absPath ? { absPath: opts.absPath } : {}),
    ...(opts.source ? { source: opts.source } : {}),
  };
}

// ---------------------------------------------------------------------------
// Shared pure validators (used by static source, HTML, and live probe)
// ---------------------------------------------------------------------------

/** True when `uri` uses the `ui://` scheme with a non-empty host/path segment. */
export function isValidUiResourceUri(uri: string): boolean {
  if (typeof uri !== 'string') return false;
  const trimmed = uri.trim();
  if (!trimmed.startsWith('ui://')) return false;
  return /^ui:\/\/[^\s/]+(?:\/[^\s]*)?$/.test(trimmed);
}

/** True when `mimeType` is `text/html` with parameter `profile=mcp-app`. */
export function isValidMcpAppMimeType(mimeType: string): boolean {
  if (typeof mimeType !== 'string') return false;
  const parts = mimeType
    .split(';')
    .map((p) => p.trim().toLowerCase())
    .filter(Boolean);
  if (parts[0] !== 'text/html') return false;
  return parts.slice(1).some((p) => p === 'profile=mcp-app' || p === 'profile="mcp-app"');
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
      if (issue) {
        issues.push({ field, origin: entry, tier: issue.tier, reason: issue.reason });
      }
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
    const pkgPath = path.join(dir, 'package.json');
    try {
      if (fs.statSync(pkgPath).isFile()) {
        const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
        const hit = [pkg.dependencies, pkg.devDependencies, pkg.peerDependencies].some(
          (deps) => deps && typeof deps === 'object' && '@modelcontextprotocol/ext-apps' in deps,
        );
        for (const v of visited) extAppsProjectCache.set(v, hit);
        return hit;
      }
    } catch {
      /* ignore */
    }
    const pyPath = path.join(dir, 'pyproject.toml');
    try {
      if (fs.statSync(pyPath).isFile()) {
        const text = fs.readFileSync(pyPath, 'utf8');
        const hit = /["'](?:mcp[-_]ext[-_]apps|ext[-_]apps)["']/i.test(text);
        for (const v of visited) extAppsProjectCache.set(v, hit);
        return hit;
      }
    } catch {
      /* ignore */
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  for (const v of visited) extAppsProjectCache.set(v, false);
  return false;
}

export function hasMcpAppServerContext(tokens: Token[]): boolean {
  for (const t of tokens) {
    if (
      t.importModule &&
      (t.value.startsWith('@modelcontextprotocol/') || /^(?:mcp|fastmcp)(?:\.|$)/.test(t.value))
    ) {
      return true;
    }
    if (
      t.kind === 'string' &&
      !t.importModule &&
      (t.value.startsWith('ui://') ||
        t.value === 'io.modelcontextprotocol/ui' ||
        t.value.includes('text/html;profile=mcp-app'))
    ) {
      return true;
    }
  }
  return false;
}

export function hasExtAppsContext(tokens: Token[], absPath?: string): boolean {
  for (const t of tokens) {
    if (t.importModule && t.value.startsWith('@modelcontextprotocol/ext-apps')) return true;
    if (
      t.kind === 'string' &&
      !t.importModule &&
      (t.value.startsWith('ui://') ||
        t.value === 'io.modelcontextprotocol/ui' ||
        t.value.includes('text/html;profile=mcp-app'))
    ) {
      return true;
    }
  }
  return absPath ? projectDeclaresExtApps(path.dirname(absPath)) : false;
}

export function hasAppPairingTokens(tokens: Token[]): boolean {
  return tokens.some(
    (t) =>
      (t.importModule && t.value.startsWith('@modelcontextprotocol/ext-apps')) ||
      (t.kind === 'string' &&
        !t.importModule &&
        (t.value.startsWith('ui://') || t.value === 'io.modelcontextprotocol/ui')),
  );
}

export function isAppHtmlPaired(
  htmlText: string,
  absPath: string,
  hasSiblingPairing: boolean,
  forceHtml: boolean,
): boolean {
  if (forceHtml || hasSiblingPairing) return true;
  if (projectDeclaresExtApps(path.dirname(absPath))) return true;
  return EXT_APPS_HTML_RE.test(htmlText);
}

// ---------------------------------------------------------------------------
// Shared HTML & inline-script validator (static HTML, inline strings, probe)
// ---------------------------------------------------------------------------

function blankPreservingNewlines(slice: string): string {
  return slice.replace(/[^\r\n]/g, ' ');
}

function stripHtmlCommentsPreservingOffsets(html: string): string {
  return html.replace(/<!--[\s\S]*?-->/g, (m) => blankPreservingNewlines(m));
}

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
      continue;
    }

    if (state === 'block') {
      if (ch === '*' && next === '/') {
        out.push('  ');
        i += 2;
        state = 'code';
      } else {
        out.push(ch === '\n' || ch === '\r' ? ch : ' ');
        i++;
      }
      continue;
    }

    if (state === 'sq' || state === 'dq' || state === 'bt') {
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
      continue;
    }

    if (ch === '/' && next === '/') {
      out.push('  ');
      i += 2;
      state = 'line';
      continue;
    }
    if (ch === '/' && next === '*') {
      out.push('  ');
      i += 2;
      state = 'block';
      continue;
    }
    if (ch === "'") state = 'sq';
    else if (ch === '"') state = 'dq';
    else if (ch === '`') state = 'bt';
    out.push(ch);
    i++;
  }

  return out.join('');
}

function parseHtmlAttr(attrs: string, name: string): string | null {
  const re = new RegExp(
    `(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`,
    'i',
  );
  const m = re.exec(attrs);
  if (!m) return null;
  return m[1] ?? m[2] ?? m[3] ?? '';
}

function splitCallArgs(rawArgs: string): string[] {
  const args: string[] = [];
  let cur = '';
  let depthParen = 0;
  let depthBrace = 0;
  let depthBracket = 0;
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
    if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === '(') depthParen++;
    else if (ch === ')') depthParen = Math.max(0, depthParen - 1);
    else if (ch === '{') depthBrace++;
    else if (ch === '}') depthBrace = Math.max(0, depthBrace - 1);
    else if (ch === '[') depthBracket++;
    else if (ch === ']') depthBracket = Math.max(0, depthBracket - 1);
    else if (ch === ',' && depthParen === 0 && depthBrace === 0 && depthBracket === 0) {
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
    if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '(') depth++;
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

interface NavEscapeMatch {
  offset: number;
  length: number;
  sink: string;
}

function findScriptNavEscapes(code: string): NavEscapeMatch[] {
  const matches: NavEscapeMatch[] = [];
  const isMemberPrefixed = (idx: number) => code.slice(0, idx).trimEnd().endsWith('.');

  const assignRe =
    /\b(?:(?:window|self|globalThis|document|top|parent)\s*\.\s*location|(?:\b(?:window|self|globalThis|document|top|parent)\s*\.\s*)?location\s*\.\s*(?:href|pathname|search))\s*=(?!=)/g;
  let m: RegExpExecArray | null;
  while ((m = assignRe.exec(code)) !== null) {
    if (isMemberPrefixed(m.index)) continue;
    matches.push({ offset: m.index, length: m[0].length, sink: m[0].replace(/\s+/g, ' ').trim() });
  }

  const locCallRe =
    /\b(?:(?:window|self|globalThis|document|top|parent)\s*\.\s*)?location\s*\.\s*(?:replace|assign)\s*\(/g;
  while ((m = locCallRe.exec(code)) !== null) {
    if (isMemberPrefixed(m.index)) continue;
    matches.push({ offset: m.index, length: m[0].length, sink: `${m[0].replace(/\s+/g, '').slice(0, -1)}(...)` });
  }

  const histCallRe =
    /\b(?:(?:window|self|globalThis)\s*\.\s*)?history\s*\.\s*(?:pushState|replaceState)\s*\(/g;
  while ((m = histCallRe.exec(code)) !== null) {
    if (isMemberPrefixed(m.index)) continue;
    const openIdx = m.index + m[0].length - 1;
    const rawArgs = extractBalancedParenArgs(code, openIdx);
    if (rawArgs === null) continue;
    const args = splitCallArgs(rawArgs);
    if (args.length < 3 || isHashOrEmptyTargetExpr(args[2])) continue;
    matches.push({
      offset: m.index,
      length: m[0].length,
      sink: `${m[0].replace(/\s+/g, '').slice(0, -1)}(..., ${args[2]})`,
    });
  }

  matches.sort((a, b) => a.offset - b.offset);
  return matches;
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
  return snippet(sourceLines ?? lines, startLine + lineIdx);
}

/**
 * Inspect an HTML document (standalone `.html`, inline HTML string, or live
 * `resources/read` HTML) for `MCP_APP_FRAME_ANCESTORS` and `MCP_APP_FRAME_NAV_ESCAPE`.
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
      const attrs = m[1];
      const httpEquiv = parseHtmlAttr(attrs, 'http-equiv');
      const content = parseHtmlAttr(attrs, 'content');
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
          confidence: 'high',
          before: formatHtmlBefore(lines, lineIdx, startLine, opts.subject, m[0], opts.sourceLines),
          absPath: opts.absPath,
          source: opts.source,
        }),
      );
    }
  }

  if (enabled.has('MCP_APP_FRAME_NAV_ESCAPE')) {
    SCRIPT_TAG_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = SCRIPT_TAG_RE.exec(cleanedHtml)) !== null) {
      const attrs = m[1];
      const body = m[2];
      const typeAttr = parseHtmlAttr(attrs, 'type')?.trim().toLowerCase();
      if (
        typeAttr &&
        typeAttr !== 'text/javascript' &&
        typeAttr !== 'application/javascript' &&
        typeAttr !== 'module'
      ) {
        continue;
      }
      if (!body || !body.trim()) continue;
      const bodyStartOffset = m.index + m[0].indexOf('>') + 1;
      const cleanedBody = stripJsCommentsPreservingOffsets(body);
      for (const hit of findScriptNavEscapes(cleanedBody)) {
        const absOffset = bodyStartOffset + hit.offset;
        const lineIdx = offsetToLineIdx(starts, absOffset);
        const col = (lineIdx === 0 ? startColumn - 1 : 0) + (absOffset - starts[lineIdx]) + 1;
        findings.push(
          buildAppFinding('MCP_APP_FRAME_NAV_ESCAPE', {
            mode: opts.mode,
            file: opts.file,
            line: startLine + lineIdx,
            column: col,
            endColumn: col + hit.length,
            detail: `frame navigation escape sink "${hit.sink}"`,
            tier: 'warn',
            confidence: 'high',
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
  const hasMcp = opts.force || hasMcpAppServerContext(tokens);
  if (!hasMcp) return [];
  const hasExtApps = opts.force || hasExtAppsContext(tokens, opts.absPath);

  const findings: Finding[] = [];
  const seen = new Set<string>();
  const add = (f: Finding) => {
    const key = `${f.line}|${f.column ?? 0}|${f.patternId}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push(f);
  };

  for (const t of tokens) {
    if (t.appKind === 'resource-uri' && opts.enabled.has('MCP_APP_INVALID_RESOURCE_URI')) {
      if (!isValidUiResourceUri(t.value)) {
        add(
          buildAppFinding('MCP_APP_INVALID_RESOURCE_URI', {
            mode: 'scan',
            file: relPath,
            line: t.line,
            column: t.col,
            endColumn: t.col !== undefined ? t.col + t.value.length : undefined,
            detail: `_meta.ui.resourceUri "${t.value}" must start with ui://`,
            tier: 'error',
            confidence: 'high',
            before: snippet(lines, t.line),
            absPath: opts.absPath,
            source: opts.source,
          }),
        );
      }
    } else if (t.appKind === 'mime-type' && opts.enabled.has('MCP_APP_MISSING_MIME_PROFILE')) {
      if (t.appField === 'missing-mimeType') {
        add(
          buildAppFinding('MCP_APP_MISSING_MIME_PROFILE', {
            mode: 'scan',
            file: relPath,
            line: t.line,
            column: t.col,
            endColumn: t.col !== undefined ? t.col + t.value.length : undefined,
            detail: 'ui:// resource response omits mimeType "text/html;profile=mcp-app"',
            tier: 'error',
            confidence: 'high',
            before: snippet(lines, t.line),
            absPath: opts.absPath,
            source: opts.source,
          }),
        );
      } else if (!isValidMcpAppMimeType(t.value)) {
        add(
          buildAppFinding('MCP_APP_MISSING_MIME_PROFILE', {
            mode: 'scan',
            file: relPath,
            line: t.line,
            column: t.col,
            endColumn: t.col !== undefined ? t.col + t.value.length : undefined,
            detail: `ui:// resource mimeType "${t.value}" is missing ";profile=mcp-app"`,
            tier: 'error',
            confidence: 'high',
            before: snippet(lines, t.line),
            absPath: opts.absPath,
            source: opts.source,
          }),
        );
      }
    } else if (t.appKind === 'csp-origin' && opts.enabled.has('MCP_APP_UNSAFE_CSP')) {
      const issue = classifyCspOrigin(t.value);
      if (issue) {
        add(
          buildAppFinding('MCP_APP_UNSAFE_CSP', {
            mode: 'scan',
            file: relPath,
            line: t.line,
            column: t.col,
            endColumn: t.col !== undefined ? t.col + t.value.length : undefined,
            detail: `${t.appField ?? 'csp'} contains ${issue.reason}`,
            tier: issue.tier,
            confidence: 'high',
            before: snippet(lines, t.line),
            absPath: opts.absPath,
            source: opts.source,
          }),
        );
      }
    } else if (t.appKind === 'domain' && opts.enabled.has('MCP_APP_INVALID_DOMAIN')) {
      const reason = validateAppDomain(t.value);
      if (reason) {
        add(
          buildAppFinding('MCP_APP_INVALID_DOMAIN', {
            mode: 'scan',
            file: relPath,
            line: t.line,
            column: t.col,
            endColumn: t.col !== undefined ? t.col + t.value.length : undefined,
            detail: reason,
            tier: 'error',
            confidence: 'high',
            before: snippet(lines, t.line),
            absPath: opts.absPath,
            source: opts.source,
          }),
        );
      }
    } else if (
      t.appKind === 'nav-escape' &&
      hasExtApps &&
      opts.enabled.has('MCP_APP_FRAME_NAV_ESCAPE')
    ) {
      add(
        buildAppFinding('MCP_APP_FRAME_NAV_ESCAPE', {
          mode: 'scan',
          file: relPath,
          line: t.line,
          column: t.col,
          endColumn: t.col !== undefined ? t.col + t.value.length : undefined,
          detail: `frame navigation escape sink "${t.value}"`,
          tier: 'warn',
          confidence: 'high',
          before: snippet(lines, t.line),
          absPath: opts.absPath,
          source: opts.source,
        }),
      );
    }

    if (
      (t.appHtml || (t.kind === 'string' && !t.importModule)) &&
      HTML_HINT_RE.test(t.value)
    ) {
      for (const htmlFinding of inspectAppHtml(t.value, {
        file: relPath,
        absPath: opts.absPath,
        mode: 'scan',
        startLine: t.line,
        startColumn: t.col ?? 1,
        enabled: opts.enabled,
        source: opts.source,
        sourceLines: lines,
      })) {
        add(htmlFinding);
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
}

interface ExtractedUiMeta {
  hasUiResourceRef: boolean;
  resourceUri: unknown;
  cspCandidates: unknown[];
  domainCandidates: unknown[];
}

function extractUiMeta(meta: unknown): ExtractedUiMeta | null {
  if (!isPlainObject(meta)) return null;
  const uiCandidates: Record<string, unknown>[] = [];
  if (isPlainObject(meta.ui)) uiCandidates.push(meta.ui);
  if (isPlainObject(meta['io.modelcontextprotocol/ui'])) {
    uiCandidates.push(meta['io.modelcontextprotocol/ui'] as Record<string, unknown>);
  }
  const hasFlatUri = 'ui/resourceUri' in meta && meta['ui/resourceUri'] !== undefined;
  if (uiCandidates.length === 0 && !hasFlatUri) return null;

  let hasUiResourceRef = false;
  let resourceUri: unknown = undefined;
  const cspCandidates: unknown[] = [];
  const domainCandidates: unknown[] = [];

  for (const ui of uiCandidates) {
    if ('resourceUri' in ui && ui.resourceUri !== undefined) {
      hasUiResourceRef = true;
      if (resourceUri === undefined) resourceUri = ui.resourceUri;
    }
    if ('csp' in ui && ui.csp !== undefined) cspCandidates.push(ui.csp);
    if ('domain' in ui && ui.domain !== undefined) domainCandidates.push(ui.domain);
  }
  if (hasFlatUri) {
    hasUiResourceRef = true;
    if (resourceUri === undefined) resourceUri = meta['ui/resourceUri'];
  }
  return { hasUiResourceRef, resourceUri, cspCandidates, domainCandidates };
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
 * capability, and de-duplicated `resources/read` HTML payloads during `probe`.
 */
export async function inspectProbeApps(
  opts: ProbeAppsOptions,
): Promise<{ findings: Finding[]; notes: string[] }> {
  const findings: Finding[] = [];
  const notes: string[] = [];
  const uniqueUris = new Set<string>();
  let sawUiTool = false;

  const pushCspAndDomain = (subject: string, uiMeta: ExtractedUiMeta) => {
    for (const csp of uiMeta.cspCandidates) {
      for (const issue of validateCspConfig(csp)) {
        findings.push(
          buildAppFinding('MCP_APP_UNSAFE_CSP', {
            mode: 'probe',
            file: opts.targetLabel,
            line: 1,
            detail: `${subject} _meta.ui.csp.${issue.field} contains ${issue.reason}`,
            tier: issue.tier,
            confidence: 'high',
            before: `${subject} _meta.ui.csp.${issue.field}: ${JSON.stringify(issue.origin)}`,
          }),
        );
      }
    }
    for (const domain of uiMeta.domainCandidates) {
      const reason = validateAppDomain(domain);
      if (reason) {
        findings.push(
          buildAppFinding('MCP_APP_INVALID_DOMAIN', {
            mode: 'probe',
            file: opts.targetLabel,
            line: 1,
            detail: `${subject} _meta.ui.domain: ${reason}`,
            tier: 'error',
            confidence: 'high',
            before: `${subject} _meta.ui.domain: ${JSON.stringify(domain)}`,
          }),
        );
      }
    }
  };

  for (const rawTool of opts.tools) {
    if (!isPlainObject(rawTool)) continue;
    const toolName = typeof rawTool.name === 'string' ? rawTool.name : '(unnamed tool)';
    const uiMeta = extractUiMeta(rawTool._meta);
    if (!uiMeta || !uiMeta.hasUiResourceRef) continue;
    sawUiTool = true;

    const uri = uiMeta.resourceUri;
    if (typeof uri !== 'string' || !isValidUiResourceUri(uri)) {
      findings.push(
        buildAppFinding('MCP_APP_INVALID_RESOURCE_URI', {
          mode: 'probe',
          file: opts.targetLabel,
          line: 1,
          detail: `tool "${toolName}" _meta.ui.resourceUri (${JSON.stringify(uri)}) must start with ui://`,
          tier: 'error',
          confidence: 'high',
          before: `tool "${toolName}" _meta.ui.resourceUri: ${JSON.stringify(uri)}`,
        }),
      );
    } else {
      uniqueUris.add(uri);
    }
    pushCspAndDomain(`tool "${toolName}"`, uiMeta);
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

  for (const uri of uniqueUris) {
    let resp: { result?: any; error?: { code?: number; message?: string } };
    try {
      resp = await opts.readResource(uri);
    } catch (err) {
      notes.push(`ext-apps: resources/read(${uri}) failed — ${(err as Error).message}`);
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
        findings.push(
          buildAppFinding('MCP_APP_MISSING_MIME_PROFILE', {
            mode: 'probe',
            file: opts.targetLabel,
            line: 1,
            detail: `resource "${itemUri}" returned mimeType ${JSON.stringify(mimeType ?? null)} instead of "text/html;profile=mcp-app"`,
            tier: 'error',
            confidence: 'high',
            before: `resources/read("${itemUri}") contents[].mimeType: ${JSON.stringify(mimeType ?? null)}`,
          }),
        );
      }
      const itemUiMeta = extractUiMeta(item._meta);
      if (itemUiMeta) {
        pushCspAndDomain(`resource "${itemUri}"`, itemUiMeta);
      }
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
