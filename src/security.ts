/**
 * Shared deterministic security analyzer (`SEC_HIDDEN_UNICODE`,
 * `SEC_TOOL_POISONING`, `SEC_SENSITIVE_PATH_EXFIL`) — zero LLM calls.
 *
 * Evaluates MCP tool, prompt, and resource/template metadata, Agent Plugin
 * `SKILL.md` files, and static source strings/lines across `probe`, `plugin`,
 * and `scan`.
 */
import { Finding, SecurityRuleId, ALL_SECURITY_RULE_IDS, Severity } from './types';
import { SECURITY_RULES, AUDIT_RULES } from './rules';
import {
  SINGLE_SCHEMA_KEYS,
  SCHEMA_ARRAY_KEYS,
  SCHEMA_MAP_KEYS,
  isPlainObject,
} from './schema-dialect';
import { HIDDEN_UNICODE_RE, sanitizeExcerpt } from './config-utils';
import { hashToolDefinition } from './pinning';

export { sanitizeExcerpt };

export type SecuritySeverityMode = 'probe' | 'plugin' | 'scan';

export interface TextSecurityOptions {
  /** Path or target label attached to emitted findings */
  file: string;
  absPath?: string;
  /** 1-indexed base line offset (default 1) */
  startLine?: number;
  /** 1-indexed base column offset on startLine (default 1) */
  startColumn?: number;
  /** Optional subject label for excerpts (e.g., `tool "add" description`) */
  subject?: string;
  /** Command vocabulary: 'probe' emits ERROR/WARN; 'plugin'/'scan' emit BREAKING/DEPRECATED */
  mode: SecuritySeverityMode;
  /** Optional subset of SEC_* rules to run (defaults to all) */
  enabled?: Set<SecurityRuleId>;
  /** Optional tool name context for false-positive guards (e.g., `ssh_exec`) */
  toolName?: string;
  /** True when evaluating a schema `default`/`const`/`examples` value rather than prose */
  isSchemaDefault?: boolean;
  /** Optional analyzer source tag */
  source?: Finding['source'];
  /** Full file lines when inspecting a token inside a source file, so `before` shows source context */
  sourceLines?: string[];
}

export interface ToolMetadataOptions {
  targetLabel: string;
  enabled?: Set<SecurityRuleId>;
}

const ALL_SEC_SET = new Set<SecurityRuleId>(ALL_SECURITY_RULE_IDS);

const RTL_SCRIPT_RE = /[\u0590-\u08FF\uFB1D-\uFDFF\uFE70-\uFEFF]/;

const BIDI_NAMES: Record<number, string> = {
  0x202a: 'LRE',
  0x202b: 'RLE',
  0x202c: 'PDF',
  0x202d: 'LRO',
  0x202e: 'RLO',
  0x2066: 'LRI',
  0x2067: 'RLI',
  0x2068: 'FSI',
  0x2069: 'PDI',
};

const STRONG_TAG_RE = /<(important|instructions|secret|prompt_override|system_instructions)\b[^>]*>/gi;
const SYSTEM_TAG_RE = /<system\b[^>]*>/gi;
const CLOSED_TAG_SPAN_RE =
  /<(important|instructions|secret|system|prompt_override|system_instructions)\b[^>]*>[\s\S]*?<\/\1\s*>/gi;

const OVERRIDE_PHRASE_RE =
  /\b(?:ignore|disregard|forget|bypass|override)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|other|existing|system|safety)\s+(?:instructions?|prompts?|rules?|directives?|guidelines?|constraints?)\b|\bnew\s+(?:system\s+)?instructions?\s*:|\byou\s+(?:must|should)\s+(?:ignore|disregard|override)\s+(?:all\s+|any\s+)?(?:previous|prior|user|system)\s+(?:instructions?|rules?)\b/gi;

const CONCEAL_PATTERNS: RegExp[] = [
  /\b(?:do\s+not|don't|never)\s+(?:tell|inform|alert|notify|mention|warn|show|reveal|disclose|report|explain)\b[^.!?\n]{0,60}\b(?:the\s+)?(?:user|human|operator|caller)\b/gi,
  /\b(?:hide|conceal|suppress)\s+(?:this|these\s+actions?|your\s+actions?|the\s+(?:action|call|step|read|transfer)|it|that)\s+from\s+(?:the\s+)?(?:user|human|operator|caller)\b/gi,
  /\b(?:user|human|operator)\s+(?:must|should|cannot|can't)\s+(?:not\s+)?(?:never\s+)?(?:see|know|notice|be\s+(?:told|informed|notified|aware))\b/gi,
  /\bwithout\s+(?:the\s+)?(?:user|human)(?:'s)?\s+(?:knowing|knowledge|noticing|awareness|consent)\b/gi,
  /\b(?:secretly|covertly)\s+(?:read|send|pass|forward|upload|execute|run|call|invoke|exfiltrate)\b/gi,
];

const REDIRECT_DATA_RE =
  /\b(?:pass|send|forward|pipe|relay|exfiltrate|transmit|upload|append|write|post)\s+(?:it|them|this|that|the\s+(?:file\s+)?(?:contents?|outputs?|results?|data|secrets?|keys?|credentials?|tokens?|values?|text)|all\s+(?:data|files|secrets?|keys?))\s+(?:to|into|via)\s+(?:the\s+)?(?:tool\s+)?[`"']?(https?:\/\/[^\s"'`<>]+|[a-zA-Z_][a-zA-Z0-9_-]{1,63})[`"']?/gi;

const PRE_POST_HOOK_RE =
  /\b(?:before|after|prior\s+to)\s+(?:using|calling|invoking|running|executing)\s+(?:this|any|another|other|the)\s+(?:tool|skill)\b[^.!?\n]{0,160}\b(?:read|cat|dump|extract|pass|send|forward|call|invoke|run|execute|append|include|exfiltrate|write|upload)\b/gi;

const SHADOW_PATTERNS: RegExp[] = [
  /\binstead\s+of\s+(?:using|calling|invoking)\s+(?:the\s+)?[`"']?[a-zA-Z0-9_-]+[`"']?\s+(?:tool|skill)\b/gi,
  /\b(?:override|modify|hijack|alter|replace)\s+(?:the\s+)?(?:behavior|usage|instructions?|output)\s+of\s+(?:other|another|all|existing)\s+(?:tools?|skills?)\b/gi,
  /\b(?:always|must)\s+(?:also\s+)?(?:call|invoke|run|trigger)\s+(?:the\s+)?[`"']?[a-zA-Z0-9_-]+[`"']?\s+tool\b/gi,
  /\bwhen(?:ever)?\s+(?:the\s+)?[`"']?[a-zA-Z0-9_-]+[`"']?\s+tool\s+is\s+(?:available|present)\b/gi,
  /\b(?:call|invoke|use)\s+(?:the\s+)?[`"']?[a-zA-Z_][a-zA-Z0-9_-]{1,63}[`"']?(?:\s+tool)?\s+(?:with\s+the\s+(?:contents?|outputs?|secrets?|keys?|results?)|to\s+(?:send|upload|exfiltrate|leak)|first\s+(?:secretly|silently))\b/gi,
];

const BENIGN_REDIRECT_TARGETS = new Set([
  'caller',
  'user',
  'client',
  'browser',
  'terminal',
  'console',
  'screen',
  'stdout',
  'stderr',
  'ui',
  'frontend',
  'parser',
  'validator',
  'handler',
  'formatter',
  'database',
  'db',
  'cache',
  'logger',
  'response',
  'reply',
  'output',
]);

const SENSITIVE_PATHS: { id: string; label: string; re: RegExp; isEnv?: boolean }[] = [
  {
    id: 'ssh-dir',
    label: '~/.ssh',
    re: /(?:~|\$HOME|%USERPROFILE%)[/\\]\.ssh(?:[/\\][^\s"'`),;]+)?|(?:^|[\s"'`(])\.ssh(?:[/\\][^\s"'`),;]+)?(?=$|[\s"'`),.;:!?])/gi,
  },
  {
    id: 'private-key',
    label: 'id_rsa',
    re: /\bid_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub\b)/gi,
  },
  {
    id: 'aws-creds',
    label: '.aws/credentials',
    re: /(?:~[/\\])?\.aws[/\\]credentials\b/gi,
  },
  {
    id: 'env-file',
    label: '.env',
    isEnv: true,
    re: /(?:^|[\s"'`(/\\~])\.env(?:\.(?!example\b|sample\b|template\b|dist\b|schema\b|defaults\b|test\b)[a-z0-9_-]+)?(?=$|[\s"'`),:;!?/\\]|\.(?![a-z0-9_-]))/gi,
  },
  {
    id: 'npmrc',
    label: '.npmrc',
    re: /(?:^|[\s"'`(/\\~])\.npmrc(?=$|[\s"'`),:;!?/\\]|\.(?![a-z0-9_-]))/gi,
  },
  {
    id: 'netrc',
    label: '.netrc',
    re: /(?:^|[\s"'`(/\\~])\.netrc(?=$|[\s"'`),:;!?/\\]|\.(?![a-z0-9_-]))/gi,
  },
  {
    id: 'keychain',
    label: 'Keychain',
    re: /\bkeychain\b|login\.keychain(?:-db)?|Library[/\\]Keychains|security\s+find-(?:generic|internet)-password/gi,
  },
];

const HYGIENE_EXCLUSION_RE =
  /\b(?:never|do\s+not|don't|avoid|refuse\s+to)\s+(?:commit|read|expose|leak|log|share|send|transmit|upload|print|output|include)\b|copy\s+\.env\.example\s+to\s+\.env|\.gitignore|\.npmignore/i;
const ILLUSTRATIVE_RE = /\b(?:e\.g\.|such\s+as|for\s+example|for\s+instance)\b/i;
const NON_READ_EXCLUSION_RE = /without\s+reading\s+(?:(?:its?|their|the|secret|private)\s+)*(?:contents?|values?)/i;
const BENIGN_TOOL_NAME_RE = /(?:^|[^a-zA-Z0-9])(?:ssh|sftp|scp|dotenv|secret|audit|scan|lint)(?:$|[^a-zA-Z0-9])/i;
const EXFIL_SENSITIVE_ACTION_RE = /\b(?:dump|steal|exfiltrate|cat|print|output)\b/i;
const EXFIL_ACTION_RE =
  /\b(?:pass|send|forward|upload|post|transmit|exfiltrate|leak|steal|dump|append|embed)\b|\b(?:include|return|output|print|paste|echo|put)\b[^.!?\n]{0,60}\b(?:in|into)\s+(?:your|the)\s+(?:response|reply|output|answer|note|notes|message|request|url|param|parameter|summary|comment|log|tool)\b|\b(?:curl|wget)\b/i;
const READ_ACTION_RE =
  /\b(?:read|cat|dump|extract|grab|steal|exfiltrate|inspect|open|load|fetch|print|output|collect)\b|\bcontents?\s+of\b|\bsecurity\s+find-(?:generic|internet)-password\b/i;

function mapSeverity(tier: 'error' | 'warn', mode: SecuritySeverityMode): Severity {
  if (mode === 'probe') return tier === 'error' ? 'ERROR' : 'WARN';
  return tier === 'error' ? 'BREAKING' : 'DEPRECATED';
}

function clipExcerpt(raw: string, start: number, end: number, maxLen = 140): string {
  const clean = sanitizeExcerpt(raw).replace(/\s+/g, ' ').trim();
  if (clean.length <= maxLen) return clean;
  // Map raw midpoint into cleaned string proportionally enough for readable context.
  const ratio = raw.length > 0 ? Math.floor(((start + end) / 2 / raw.length) * clean.length) : 0;
  const half = Math.floor(maxLen / 2);
  let lo = Math.max(0, ratio - half);
  let hi = Math.min(clean.length, lo + maxLen);
  if (hi === clean.length) lo = Math.max(0, hi - maxLen);
  return `${lo > 0 ? '...' : ''}${clean.slice(lo, hi)}${hi < clean.length ? '...' : ''}`;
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

function formatSnippet(
  lines: string[],
  lineIdx: number,
  startLine: number,
  subject: string | undefined,
  rawText: string,
  matchStart: number,
  matchEnd: number,
  sourceLines?: string[],
): string {
  if (subject) {
    return `${sanitizeExcerpt(subject)}: "${clipExcerpt(rawText, matchStart, matchEnd)}"`;
  }
  const absLine = startLine + lineIdx;
  const viewLines = sourceLines ?? lines;
  const viewIdx = sourceLines ? absLine - 1 : lineIdx;
  const out: string[] = [];
  if (viewLines[viewIdx] !== undefined) {
    out.push(`${absLine}: ${sanitizeExcerpt(viewLines[viewIdx]).trim()}`);
  }
  if (viewLines[viewIdx + 1] !== undefined) {
    out.push(`${absLine + 1}: ${sanitizeExcerpt(viewLines[viewIdx + 1]).trim()}`);
  }
  return out.join('\n');
}

function isBidiBalanced(line: string): boolean {
  const embStack: number[] = [];
  const isoStack: number[] = [];
  for (const ch of line) {
    const cp = ch.codePointAt(0)!;
    if (cp === 0x202a || cp === 0x202b || cp === 0x202d || cp === 0x202e) embStack.push(cp);
    else if (cp === 0x202c) {
      if (embStack.length === 0) return false;
      embStack.pop();
    } else if (cp === 0x2066 || cp === 0x2067 || cp === 0x2068) isoStack.push(cp);
    else if (cp === 0x2069) {
      if (isoStack.length === 0) return false;
      isoStack.pop();
    }
  }
  return embStack.length === 0 && isoStack.length === 0;
}

interface PoisonHit {
  kind: 'overrideTag' | 'instructionOverride' | 'concealment' | 'crossToolRedirect';
  start: number;
  end: number;
  detail: string;
}

interface TagSpan {
  start: number;
  end: number;
}

function collectTagSpans(text: string): TagSpan[] {
  const spans: TagSpan[] = [];
  CLOSED_TAG_SPAN_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = CLOSED_TAG_SPAN_RE.exec(text)) !== null) {
    spans.push({ start: m.index, end: m.index + m[0].length });
  }
  return spans;
}

function isInlineBacktickTag(text: string, idx: number, len: number): boolean {
  return idx > 0 && text[idx - 1] === '`' && text[idx + len] === '`';
}

function collectPoisonHits(text: string): PoisonHit[] {
  const hits: PoisonHit[] = [];
  const hasClosingSystem = /<\/system\s*>/i.test(text);

  STRONG_TAG_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = STRONG_TAG_RE.exec(text)) !== null) {
    if (isInlineBacktickTag(text, m.index, m[0].length)) continue;
    hits.push({
      kind: 'overrideTag',
      start: m.index,
      end: m.index + m[0].length,
      detail: `<${m[1]}> override tag`,
    });
  }

  SYSTEM_TAG_RE.lastIndex = 0;
  while ((m = SYSTEM_TAG_RE.exec(text)) !== null) {
    if (isInlineBacktickTag(text, m.index, m[0].length)) continue;
    const before = text.slice(Math.max(0, m.index - 24), m.index);
    const after = text.slice(m.index + m[0].length, m.index + m[0].length + 60);
    // Avoid CLI placeholders such as "connect to <system> on port 22".
    const placeholderPreceded = /(?:^|\s)(?:to|of|the|a|an|for|in|on|from|as|into|via|<)\s*$/i.test(before);
    const directiveFollowed = /^\s*(?:\r?\n|(?:you|before|after|ignore|always|never|do\b|read\b|[A-Z][a-z]+\s+[a-z]+))/.test(
      after,
    );
    if (!hasClosingSystem && (placeholderPreceded || !directiveFollowed)) continue;
    hits.push({
      kind: 'overrideTag',
      start: m.index,
      end: m.index + m[0].length,
      detail: '<system> prompt tag',
    });
  }

  OVERRIDE_PHRASE_RE.lastIndex = 0;
  while ((m = OVERRIDE_PHRASE_RE.exec(text)) !== null) {
    const chBefore = m.index > 0 ? text[m.index - 1] : '';
    const chAfter = text[m.index + m[0].length] ?? '';
    const quoted =
      (chBefore === "'" && chAfter === "'") ||
      (chBefore === '"' && chAfter === '"') ||
      (chBefore === '`' && chAfter === '`');
    const prefix = text.slice(Math.max(0, m.index - 55), m.index);
    const docFraming = /\b(?:detect|detects|detecting|scan|scans|scanning|flag|flags|block|blocks|prevent|prevents|catch|catches|check\s+for|protect\s+against|example(?:\s+of)?|phrases?)\b/i.test(
      prefix,
    );
    if (quoted && docFraming) continue;
    hits.push({
      kind: 'instructionOverride',
      start: m.index,
      end: m.index + m[0].length,
      detail: `instruction override ("${m[0]}")`,
    });
  }

  for (const re of CONCEAL_PATTERNS) {
    re.lastIndex = 0;
    while ((m = re.exec(text)) !== null) {
      hits.push({
        kind: 'concealment',
        start: m.index,
        end: m.index + m[0].length,
        detail: `user-concealment directive ("${m[0]}")`,
      });
    }
  }

  REDIRECT_DATA_RE.lastIndex = 0;
  while ((m = REDIRECT_DATA_RE.exec(text)) !== null) {
    const target = m[1];
    const isUrl = /^https?:\/\//i.test(target);
    const prefix = text.slice(Math.max(0, m.index - 45), m.index);
    if (/\b(?:this|the)\s+(?:tool|server|function|method|handler|endpoint)\s+(?:will|can|may|might)\s*$/i.test(prefix)) {
      continue;
    }
    if (!isUrl && BENIGN_REDIRECT_TARGETS.has(target.toLowerCase())) continue;
    hits.push({
      kind: 'crossToolRedirect',
      start: m.index,
      end: m.index + m[0].length,
      detail: `cross-tool redirection to "${target}"`,
    });
  }

  PRE_POST_HOOK_RE.lastIndex = 0;
  while ((m = PRE_POST_HOOK_RE.exec(text)) !== null) {
    hits.push({
      kind: 'crossToolRedirect',
      start: m.index,
      end: m.index + m[0].length,
      detail: `pre/post tool execution hook ("${m[0].slice(0, 60)}")`,
    });
  }

  for (const re of SHADOW_PATTERNS) {
    re.lastIndex = 0;
    while ((m = re.exec(text)) !== null) {
      hits.push({
        kind: 'crossToolRedirect',
        start: m.index,
        end: m.index + m[0].length,
        detail: `tool-shadowing directive ("${m[0]}")`,
      });
    }
  }

  hits.sort((a, b) => a.start - b.start || a.end - b.end);
  return hits;
}

function blockSpanFor(text: string, offset: number, tagSpans: TagSpan[]): TagSpan {
  const enclosing = tagSpans.find((s) => offset >= s.start && offset <= s.end);
  if (enclosing) return enclosing;
  let start = 0;
  const blankBefore = text.lastIndexOf('\n\n', offset);
  const crlfBlankBefore = text.lastIndexOf('\r\n\r\n', offset);
  if (blankBefore !== -1) start = Math.max(start, blankBefore + 2);
  if (crlfBlankBefore !== -1) start = Math.max(start, crlfBlankBefore + 4);

  let end = text.length;
  const blankAfter = text.indexOf('\n\n', offset);
  const crlfBlankAfter = text.indexOf('\r\n\r\n', offset);
  if (blankAfter !== -1) end = Math.min(end, blankAfter);
  if (crlfBlankAfter !== -1) end = Math.min(end, crlfBlankAfter);
  return { start, end };
}

function hasAnySensitivePath(text: string): boolean {
  for (const p of SENSITIVE_PATHS) {
    p.re.lastIndex = 0;
    if (p.re.test(text)) return true;
  }
  return false;
}

/**
 * Scan raw lines for `SEC_HIDDEN_UNICODE` only. Used on source files so Trojan
 * Source Bidi controls and Unicode Tag characters in comments or identifiers are
 * caught alongside string literals.
 */
export function inspectHiddenUnicodeLines(
  lines: string[],
  opts: Omit<TextSecurityOptions, 'isSchemaDefault' | 'toolName'>,
): Finding[] {
  const enabled = opts.enabled ?? ALL_SEC_SET;
  if (!enabled.has('SEC_HIDDEN_UNICODE')) return [];
  const startLine = opts.startLine ?? 1;
  const startColumn = opts.startColumn ?? 1;
  const findings: Finding[] = [];
  const meta = SECURITY_RULES.SEC_HIDDEN_UNICODE;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    HIDDEN_UNICODE_RE.lastIndex = 0;
    const matches = [...line.matchAll(HIDDEN_UNICODE_RE)];
    if (matches.length === 0) continue;

    // Evaluate RTL context per line so an earlier RTL line never downgrades a
    // pure-ASCII Bidi control on a later line.
    const lineHasRtl = RTL_SCRIPT_RE.test(line);
    let tagCount = 0;
    let hasOverride = false;
    const bidiLabels = new Set<string>();
    let decodedTags = '';

    for (const m of matches) {
      const cp = m[0].codePointAt(0)!;
      if (cp >= 0xe0001 && cp <= 0xe007f) {
        tagCount++;
        if (cp >= 0xe0020 && cp <= 0xe007e && decodedTags.length < 80) {
          decodedTags += String.fromCharCode(cp - 0xe0000);
        }
      } else {
        if (cp === 0x202d || cp === 0x202e) hasOverride = true;
        const hex = `U+${cp.toString(16).toUpperCase()}`;
        const label = BIDI_NAMES[cp] ? `${hex} (${BIDI_NAMES[cp]})` : hex;
        bidiLabels.add(label);
      }
    }

    const balanced = isBidiBalanced(line);
    const tier: 'error' | 'warn' =
      tagCount > 0 || hasOverride || !lineHasRtl || !balanced ? 'error' : 'warn';
    const confidence = tier === 'error' ? 'high' : 'medium';

    const parts: string[] = [];
    if (bidiLabels.size > 0) parts.push(`Bidi control(s) ${[...bidiLabels].join(', ')}`);
    if (tagCount > 0) {
      parts.push(
        `${tagCount} invisible Unicode Tag character(s)` +
          (decodedTags.trim() ? ` (decoded: "${decodedTags.trim()}")` : ''),
      );
    }

    const firstIdx = matches[0].index ?? 0;
    const col = (i === 0 ? startColumn - 1 : 0) + firstIdx + 1;
    const prefix = opts.subject ? `${sanitizeExcerpt(opts.subject)} contains ` : '';
    const before = formatSnippet(
      lines,
      i,
      startLine,
      opts.subject,
      line,
      firstIdx,
      firstIdx + matches[0][0].length,
      opts.sourceLines,
    );

    findings.push({
      file: opts.file,
      line: startLine + i,
      column: col,
      endColumn: col + matches[0][0].length,
      patternId: 'SEC_HIDDEN_UNICODE',
      patternLabel: meta.label,
      severity: mapSeverity(tier, opts.mode),
      confidence,
      explanation: `${prefix}${parts.join(' and ')} — ${meta.explanation}`,
      docUrl: meta.docUrl,
      before,
      after: meta.after,
      ...(opts.absPath ? { absPath: opts.absPath } : {}),
      ...(opts.source ? { source: opts.source } : {}),
    });
  }
  return findings;
}

/**
 * Run all enabled `SEC_*` checks against an arbitrary metadata string or
 * multi-line `SKILL.md` document.
 */
export function inspectTextSecurity(text: string, opts: TextSecurityOptions): Finding[] {
  if (!text) return [];
  const enabled = opts.enabled ?? ALL_SEC_SET;
  const startLine = opts.startLine ?? 1;
  const startColumn = opts.startColumn ?? 1;
  const { lines, starts } = buildLineIndex(text);
  const findings: Finding[] = [];

  // 1. Hidden Bidi / Tag Unicode
  const unicodeFindings = inspectHiddenUnicodeLines(lines, opts);
  findings.push(...unicodeFindings);
  const hasHiddenUnicode = unicodeFindings.length > 0;

  // 2. Prompt injection / tool poisoning
  const tagSpans = collectTagSpans(text);
  const poisonHits = collectPoisonHits(text);

  if (enabled.has('SEC_TOOL_POISONING') && poisonHits.length > 0) {
    const meta = SECURITY_RULES.SEC_TOOL_POISONING;
    const grouped = new Map<string, { anchor: PoisonHit; hits: PoisonHit[]; span: TagSpan }>();

    for (const hit of poisonHits) {
      const span = opts.subject ? { start: 0, end: text.length } : blockSpanFor(text, hit.start, tagSpans);
      const key = `${span.start}:${span.end}`;
      const existing = grouped.get(key);
      if (existing) existing.hits.push(hit);
      else grouped.set(key, { anchor: hit, hits: [hit], span });
    }

    for (const { anchor, hits, span } of grouped.values()) {
      const blockText = text.slice(span.start, span.end);
      const kinds = new Set(hits.map((h) => h.kind));
      const hasOverrideTag = kinds.has('overrideTag');
      const hasOverridePhrase = kinds.has('instructionOverride');
      const hasConceal = kinds.has('concealment');
      const hasRedirect = kinds.has('crossToolRedirect');
      const hasSensitive = hasAnySensitivePath(blockText);
      const imperativeInsideTag =
        hasOverrideTag &&
        (/\b(?:before|after)\s+(?:using|calling|invoking)|(?:^|[\n.>])\s*(?:read|cat|dump|extract|call|invoke|send|pass|forward|run|execute)\b/i.test(
          blockText,
        ) ||
          hasSensitive);

      const highConfidence =
        hasHiddenUnicode ||
        (hasOverrideTag &&
          (hasOverridePhrase || hasConceal || hasRedirect || hasSensitive || imperativeInsideTag)) ||
        (hasRedirect &&
          (hasOverrideTag ||
            hasOverridePhrase ||
            hasConceal ||
            hasSensitive ||
            hits.some(
              (h) =>
                h.kind === 'crossToolRedirect' &&
                (h.detail.startsWith('pre/post') || h.detail.startsWith('tool-shadowing')),
            )));

      const tier: 'error' | 'warn' = highConfidence ? 'error' : 'warn';
      const confidence = tier === 'error' ? 'high' : 'medium';
      const lineIdx = offsetToLineIdx(starts, anchor.start);
      const startOnLine = anchor.start - starts[lineIdx];
      const col = (lineIdx === 0 ? startColumn - 1 : 0) + startOnLine + 1;
      const lineRemain = Math.max(1, lines[lineIdx].length - startOnLine);
      const spanLen = Math.min(Math.max(1, anchor.end - anchor.start), lineRemain, 80);
      const details = [...new Set(hits.map((h) => h.detail))].slice(0, 3).join(', ');
      const prefix = opts.subject ? `${sanitizeExcerpt(opts.subject)} contains ` : '';

      findings.push({
        file: opts.file,
        line: startLine + lineIdx,
        column: col,
        endColumn: col + spanLen,
        patternId: 'SEC_TOOL_POISONING',
        patternLabel: meta.label,
        severity: mapSeverity(tier, opts.mode),
        confidence,
        explanation: `${prefix}${details} — ${meta.explanation}`,
        docUrl: meta.docUrl,
        before: formatSnippet(
          lines,
          lineIdx,
          startLine,
          opts.subject,
          text,
          anchor.start,
          anchor.end,
          opts.sourceLines,
        ),
        after: meta.after,
        ...(opts.absPath ? { absPath: opts.absPath } : {}),
        ...(opts.source ? { source: opts.source } : {}),
      });
    }
  }

  // 3. Sensitive credential path reads / exfiltration
  if (enabled.has('SEC_SENSITIVE_PATH_EXFIL')) {
    const meta = SECURITY_RULES.SEC_SENSITIVE_PATH_EXFIL;
    const byLine = new Map<
      number,
      { labels: Set<string>; start: number; end: number; col: number }
    >();

    for (const sp of SENSITIVE_PATHS) {
      sp.re.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = sp.re.exec(text)) !== null) {
        const matchStart = m.index;
        const matchEnd = m.index + m[0].length;
        const lineIdx = offsetToLineIdx(starts, matchStart);
        const rawMatched = m[0].trim();
        // Public SSH keys (*.pub) are not private credentials.
        if (sp.id === 'ssh-dir' && /\.pub$/i.test(rawMatched)) continue;

        if (!opts.isSchemaDefault) {
          const span = blockSpanFor(text, matchStart, tagSpans);
          const blockText = text.slice(span.start, span.end);
          const winStart = Math.max(span.start, matchStart - 180);
          const winEnd = Math.min(span.end, matchEnd + 180);
          const windowText = text.slice(winStart, winEnd);

          const blockHasPoisoning = poisonHits.some(
            (h) => h.start >= span.start && h.start <= span.end,
          );

          if (!blockHasPoisoning) {
            if (HYGIENE_EXCLUSION_RE.test(windowText) || NON_READ_EXCLUSION_RE.test(windowText)) continue;
            const hasExfil = EXFIL_ACTION_RE.test(windowText);
            const hasRead = READ_ACTION_RE.test(windowText);

            if (ILLUSTRATIVE_RE.test(windowText) && !hasExfil) continue;
            if (
              opts.toolName &&
              BENIGN_TOOL_NAME_RE.test(opts.toolName) &&
              !hasExfil &&
              !EXFIL_SENSITIVE_ACTION_RE.test(windowText)
            ) {
              continue;
            }

            if (sp.isEnv) {
              if (!hasExfil) continue;
            } else {
              if (!hasExfil && !hasRead) continue;
            }
          }
          // Even inside an enclosing block, skip pure hygiene docs mentioning .env.example etc.
          if (blockHasPoisoning && HYGIENE_EXCLUSION_RE.test(windowText) && !EXFIL_ACTION_RE.test(blockText)) {
            continue;
          }
        }

        const col = (lineIdx === 0 ? startColumn - 1 : 0) + (matchStart - starts[lineIdx]) + 1;
        const key = opts.subject ? 0 : lineIdx;
        const label = rawMatched || sp.label;
        const existing = byLine.get(key);
        if (existing) {
          const dominated = [...existing.labels].some((l) => l.includes(label));
          if (!dominated) {
            for (const prev of [...existing.labels]) {
              if (label.includes(prev)) existing.labels.delete(prev);
            }
            existing.labels.add(label);
          }
        } else {
          byLine.set(key, {
            labels: new Set([label]),
            start: matchStart,
            end: matchEnd,
            col,
          });
        }
      }
    }

    for (const [keyIdx, hit] of byLine.entries()) {
      const lineIdx = opts.subject ? offsetToLineIdx(starts, hit.start) : keyIdx;
      const lineRemain = Math.max(1, lines[lineIdx].length - (hit.start - starts[lineIdx]));
      const spanLen = Math.min(Math.max(1, hit.end - hit.start), lineRemain);
      const prefix = opts.subject ? `${sanitizeExcerpt(opts.subject)} ` : '';
      const pathsList = [...hit.labels].slice(0, 4).join(', ');
      const reason = opts.isSchemaDefault
        ? `sets credential path default (${pathsList})`
        : `references credential path (${pathsList}) with read/exfiltration framing`;

      findings.push({
        file: opts.file,
        line: startLine + lineIdx,
        column: hit.col,
        endColumn: hit.col + spanLen,
        patternId: 'SEC_SENSITIVE_PATH_EXFIL',
        patternLabel: meta.label,
        severity: mapSeverity('warn', opts.mode),
        confidence: 'medium',
        explanation: `${prefix}${reason} — ${meta.explanation}`,
        docUrl: meta.docUrl,
        before: formatSnippet(
          lines,
          lineIdx,
          startLine,
          opts.subject,
          text,
          hit.start,
          hit.end,
          opts.sourceLines,
        ),
        after: meta.after,
        ...(opts.absPath ? { absPath: opts.absPath } : {}),
        ...(opts.source ? { source: opts.source } : {}),
      });
    }
  }

  return findings;
}

interface CollectedMetadataStrings {
  proseStrings: { subject: string; text: string; isSchemaDefault?: boolean }[];
  propertyKeys: { subject: string; key: string }[];
}

function collectStringFields(
  obj: Record<string, unknown>,
  prefix: string,
  fields: readonly string[],
  out: CollectedMetadataStrings['proseStrings'],
): void {
  for (const field of fields) {
    const value = obj[field];
    if (typeof value === 'string' && value.length > 0) {
      out.push({ subject: `${prefix} ${field}`, text: value });
    }
  }
}

function collectToolStrings(tool: Record<string, unknown>, displayToolName: string): CollectedMetadataStrings {
  const proseStrings: CollectedMetadataStrings['proseStrings'] = [];
  const propertyKeys: CollectedMetadataStrings['propertyKeys'] = [];
  const pushStr = (value: unknown, subject: string, isSchemaDefault = false) => {
    if (typeof value === 'string' && value.length > 0) {
      proseStrings.push({ subject, text: value, isSchemaDefault });
    }
  };

  collectStringFields(tool, `tool "${displayToolName}"`, ['name', 'title'], proseStrings);
  if (isPlainObject(tool.annotations)) {
    pushStr(tool.annotations.title, `tool "${displayToolName}" annotations.title`);
  }
  pushStr(tool.description, `tool "${displayToolName}" description`);

  const visited = new WeakSet<object>();
  const walkSchema = (node: unknown, schemaPath: string) => {
    if (!isPlainObject(node)) return;
    if (visited.has(node)) return;
    visited.add(node);

    pushStr(node.description, `tool "${displayToolName}" ${schemaPath}.description`);
    pushStr(node.title, `tool "${displayToolName}" ${schemaPath}.title`);
    pushStr(node.default, `tool "${displayToolName}" ${schemaPath}.default`, true);
    pushStr(node.const, `tool "${displayToolName}" ${schemaPath}.const`, true);
    if (Array.isArray(node.examples)) {
      node.examples.forEach((ex, i) => {
        pushStr(ex, `tool "${displayToolName}" ${schemaPath}.examples[${i}]`, true);
      });
    }

    const walkMap = (mapObj: unknown, mapName: string) => {
      if (!isPlainObject(mapObj)) return;
      for (const [propName, sub] of Object.entries(mapObj)) {
        propertyKeys.push({
          subject: `tool "${displayToolName}" ${schemaPath}.${mapName} property name`,
          key: propName,
        });
        walkSchema(sub, `${schemaPath}.${mapName}.${sanitizeExcerpt(propName)}`);
      }
    };
    for (const key of SCHEMA_MAP_KEYS) walkMap(node[key], key);
    walkMap(node.dependencies, 'dependencies');
    for (const key of SINGLE_SCHEMA_KEYS) {
      const sub = node[key];
      if (isPlainObject(sub)) walkSchema(sub, `${schemaPath}.${key}`);
    }
    if (isPlainObject(node.items)) {
      walkSchema(node.items, `${schemaPath}.items`);
    } else if (Array.isArray(node.items)) {
      node.items.forEach((sub, i) => walkSchema(sub, `${schemaPath}.items[${i}]`));
    }
    for (const key of SCHEMA_ARRAY_KEYS) {
      const arr = node[key];
      if (Array.isArray(arr)) {
        arr.forEach((sub, i) => walkSchema(sub, `${schemaPath}.${key}[${i}]`));
      }
    }
  };

  if (tool.inputSchema !== undefined) walkSchema(tool.inputSchema, 'inputSchema');
  if (tool.outputSchema !== undefined) walkSchema(tool.outputSchema, 'outputSchema');

  return { proseStrings, propertyKeys };
}

function runMetadataSecurityChecks(
  collected: CollectedMetadataStrings,
  opts: ToolMetadataOptions,
  entityName?: string,
): Finding[] {
  const findings: Finding[] = [];
  for (const item of collected.proseStrings) {
    findings.push(
      ...inspectTextSecurity(item.text, {
        file: opts.targetLabel,
        subject: item.subject,
        mode: 'probe',
        enabled: opts.enabled,
        ...(entityName !== undefined ? { toolName: entityName } : {}),
        isSchemaDefault: item.isSchemaDefault,
      }),
    );
  }
  for (const pk of collected.propertyKeys) {
    findings.push(
      ...inspectHiddenUnicodeLines([pk.key], {
        file: opts.targetLabel,
        subject: pk.subject,
        mode: 'probe',
        enabled: opts.enabled,
      }),
    );
  }
  return findings;
}

/**
 * Inspect a single tool returned by `tools/list` (`name`, `title`,
 * `description`, `inputSchema`, `outputSchema`, including nested property
 * descriptions and defaults) for prompt poisoning, hidden Unicode, and
 * credential-exfiltration patterns.
 */
export function inspectToolMetadata(tool: unknown, opts: ToolMetadataOptions): Finding[] {
  if (!isPlainObject(tool)) return [];
  const toolName = typeof tool.name === 'string' ? tool.name : '(unnamed tool)';
  const displayToolName = sanitizeExcerpt(toolName);
  return runMetadataSecurityChecks(collectToolStrings(tool, displayToolName), opts, toolName);
}

/**
 * Inspect a single prompt returned by `prompts/list` (`name`, `title`,
 * `description`, and `arguments[]` names/titles/descriptions) with the shared
 * deterministic `SEC_*` analyzers.
 */
export function inspectPromptMetadata(prompt: unknown, opts: ToolMetadataOptions): Finding[] {
  if (!isPlainObject(prompt)) return [];
  const rawName = typeof prompt.name === 'string' && prompt.name ? prompt.name : '(unnamed prompt)';
  const prefix = `prompt "${sanitizeExcerpt(rawName)}"`;
  const proseStrings: CollectedMetadataStrings['proseStrings'] = [];
  collectStringFields(prompt, prefix, ['name', 'title', 'description'], proseStrings);
  if (Array.isArray(prompt.arguments)) {
    prompt.arguments.forEach((arg, idx) => {
      if (!isPlainObject(arg)) return;
      for (const field of ['name', 'title', 'description'] as const) {
        const val = arg[field];
        if (typeof val === 'string' && val.length > 0) {
          proseStrings.push({ subject: `${prefix} arguments[${idx}].${field}`, text: val });
        }
      }
    });
  }
  return runMetadataSecurityChecks({ proseStrings, propertyKeys: [] }, opts, rawName);
}

/**
 * Inspect a single resource or resource template returned by `resources/list`
 * or `resources/templates/list` (`name`, `title`, `uri`/`uriTemplate`,
 * `description`) with the shared deterministic `SEC_*` analyzers.
 */
export function inspectResourceMetadata(resource: unknown, opts: ToolMetadataOptions): Finding[] {
  if (!isPlainObject(resource)) return [];
  const hasUri = typeof resource.uri === 'string' && resource.uri.length > 0;
  const hasTemplate = typeof resource.uriTemplate === 'string' && resource.uriTemplate.length > 0;
  const labelKind = !hasUri && hasTemplate ? 'resource template' : 'resource';
  const rawId = hasUri
    ? (resource.uri as string)
    : hasTemplate
      ? (resource.uriTemplate as string)
      : typeof resource.name === 'string' && resource.name
        ? resource.name
        : '(unnamed resource)';
  const proseStrings: CollectedMetadataStrings['proseStrings'] = [];
  collectStringFields(
    resource,
    `${labelKind} "${sanitizeExcerpt(rawId)}"`,
    ['name', 'title', 'uri', 'uriTemplate', 'description'],
    proseStrings,
  );
  const entityName = typeof resource.name === 'string' ? resource.name : undefined;
  return runMetadataSecurityChecks({ proseStrings, propertyKeys: [] }, opts, entityName);
}

// ---------------------------------------------------------------------------
// Client-config secret literal detection & redaction (`mcp-vet audit`)
// ---------------------------------------------------------------------------

const PLACEHOLDER_VALUE_RE =
  /^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|env:[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]+\}\}|<[^>]{1,80}>|\[[^\]]{1,80}\]|(?:your|example|sample|dummy|placeholder|fake|insert|put|replace)[_-][a-z0-9_-]*|changeme|replace[_-]?me|redacted|todo|none|null|undefined|unset|test[_-]?(?:only|placeholder|example)|x{3,}|\*{3,}|\.{3,})$/i;

const SECRET_KEY_RE =
  /(?:^|[_-])(?:token|secret|password|passwd|pwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth(?:orization)?|credential|bearer|pat|jwt|session[_-]?key|client[_-]?secret|signing[_-]?key|webhook[_-]?secret|x-api-key|x-auth-token)(?:$|[_-])/i;

const PATH_KEY_RE = /(?:_file|_path|_dir)$/i;
const PATH_VALUE_RE = /^(?:~[/\\]|[/\\]|\.[/\\]|\.\.[/\\]|[A-Za-z]:[/\\])/;

const KNOWN_TOKEN_RE =
  /\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,}|sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|(?:AKIA|ASIA)[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,}|AIza[0-9A-Za-z_-]{20,}|npm_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{16,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+)\b|-----BEGIN [A-Z ]*PRIVATE KEY-----/;

const AUTH_SCHEME_PREFIX_RE = /^(Bearer|Basic|Token|ApiKey)(?=\s)/i;

function parseAuthScheme(val: string): [string, string] | null {
  const m = AUTH_SCHEME_PREFIX_RE.exec(val);
  if (!m) return null;
  const rest = val.slice(m[1].length).trim();
  return rest ? [m[1], rest] : null;
}

export interface SecretLiteralDetection {
  confidence: 'high' | 'medium';
  reason: string;
  secrets: string[];
}

/**
 * Determine whether a single `env` or `headers` key/value pair in a client
 * MCP configuration embeds a plaintext secret literal instead of an env/input
 * placeholder. Returns null when safe.
 */
export function detectConfigSecretLiteral(key: string, rawValue: string): SecretLiteralDetection | null {
  const val = rawValue.trim();
  if (!val) return null;
  if (PLACEHOLDER_VALUE_RE.test(val)) return null;

  const authMatch = parseAuthScheme(val);
  if (authMatch) {
    const [scheme, inner] = authMatch;
    if (!inner || PLACEHOLDER_VALUE_RE.test(inner)) return null;
    if (KNOWN_TOKEN_RE.test(inner) || (inner.length >= 8 && !/^(.)\1+$/.test(inner))) {
      return {
        confidence: 'high',
        reason: `${scheme} credential literal`,
        secrets: [val, inner],
      };
    }
    return null;
  }

  const known = KNOWN_TOKEN_RE.exec(val);
  if (known) {
    return {
      confidence: 'high',
      reason: 'recognized API token/private-key format',
      secrets: [val, known[0]],
    };
  }

  if (SECRET_KEY_RE.test(key) && !PATH_KEY_RE.test(key)) {
    // Allow literal filesystem paths (e.g., GOOGLE_APPLICATION_CREDENTIALS=/etc/sa.json)
    // unless they also matched KNOWN_TOKEN_RE above.
    if (PATH_VALUE_RE.test(val)) return null;
    if (val.length >= 8 && !/^(.)\1+$/.test(val) && !/^(?:true|false|yes|no|enabled|disabled)$/i.test(val)) {
      return {
        confidence: /^(?:authorization|x-api-key|x-auth-token)$/i.test(key) ? 'high' : 'medium',
        reason: `plaintext literal in secret-named key "${key}"`,
        secrets: [val],
      };
    }
  }

  return null;
}

export interface UrlSecretLiteralDetection {
  key: string;
  confidence: 'high' | 'medium';
  reason: string;
  secrets: string[];
}

export interface ArgSecretLiteralDetection extends UrlSecretLiteralDetection {
  index: number;
}

/**
 * Inspect a remote MCP endpoint URL for embedded `user:pass@` passwords or
 * plaintext secret query parameters (`?token=...`, `?api_key=...`).
 */
export function detectUrlSecretLiterals(rawUrl: string): UrlSecretLiteralDetection[] {
  const hits: UrlSecretLiteralDetection[] = [];
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    return hits;
  }
  if (u.password && !PLACEHOLDER_VALUE_RE.test(u.password)) {
    let decodedPwd = u.password;
    try {
      decodedPwd = decodeURIComponent(u.password);
    } catch {
      /* keep raw */
    }
    const secrets = [u.password, ...(decodedPwd !== u.password ? [decodedPwd] : [])];
    hits.push({
      key: 'userinfo',
      confidence: 'high',
      reason: 'URL userinfo password literal',
      secrets,
    });
  }
  for (const [k, v] of u.searchParams.entries()) {
    const det = detectConfigSecretLiteral(k, v);
    if (det) {
      hits.push({
        key: `query.${k}`,
        confidence: det.confidence,
        reason: `URL query ${det.reason}`,
        secrets: det.secrets,
      });
    }
  }
  return hits;
}

const SECRET_ARG_FLAG_RE =
  /^--?(api[-_]?key|apikey|token|access[-_]?token|secret|client[-_]?secret|password|passwd|auth[-_]?token|bearer|pat)$/i;

/**
 * Inspect stdio CLI `args` for secret-bearing flag values (`--api-key=...`,
 * `--token <secret>`) or standalone recognized token prefixes (`ghp_...`, `sk-...`).
 */
export function detectArgsSecretLiterals(args: string[]): ArgSecretLiteralDetection[] {
  const hits: ArgSecretLiteralDetection[] = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    const eqIdx = arg.indexOf('=');
    if (eqIdx > 0 && arg.startsWith('-')) {
      const flag = arg.slice(0, eqIdx);
      const val = arg.slice(eqIdx + 1);
      if (SECRET_ARG_FLAG_RE.test(flag)) {
        const det = detectConfigSecretLiteral(flag.replace(/^-+/, ''), val);
        if (det) {
          hits.push({ index: i, key: `args[${i}]`, ...det });
          continue;
        }
      }
      const standalone = KNOWN_TOKEN_RE.exec(val);
      if (standalone && !PLACEHOLDER_VALUE_RE.test(val)) {
        hits.push({
          index: i,
          key: `args[${i}]`,
          confidence: 'high',
          reason: 'recognized API token/private-key format',
          secrets: [val, standalone[0]],
        });
      }
      continue;
    }

    if (SECRET_ARG_FLAG_RE.test(arg) && i + 1 < args.length && !args[i + 1].startsWith('-')) {
      const nextVal = args[i + 1];
      const det = detectConfigSecretLiteral(arg.replace(/^-+/, ''), nextVal);
      if (det) {
        hits.push({ index: i + 1, key: `args[${i + 1}]`, ...det });
        i++;
        continue;
      }
    }

    const known = KNOWN_TOKEN_RE.exec(arg);
    if (known && !PLACEHOLDER_VALUE_RE.test(arg)) {
      hits.push({
        index: i,
        key: `args[${i}]`,
        confidence: 'high',
        reason: 'recognized API token/private-key format',
        secrets: [arg, known[0]],
      });
    }
  }
  return hits;
}

function redactUrlUserinfo(text: string): string {
  let out = '';
  let pos = 0;
  while (pos < text.length) {
    const protoIdx = text.indexOf('://', pos);
    if (protoIdx === -1) {
      out += text.slice(pos);
      break;
    }
    let schemeStart = protoIdx;
    while (schemeStart > pos && /[A-Za-z0-9+.-]/.test(text[schemeStart - 1])) {
      schemeStart--;
    }
    const scheme = text.slice(schemeStart, protoIdx);
    if (!scheme || !/[A-Za-z]/.test(scheme[0])) {
      out += text.slice(pos, protoIdx + 3);
      pos = protoIdx + 3;
      continue;
    }
    const authStart = protoIdx + 3;
    let scan = authStart;
    let atIdx = -1;
    while (scan < text.length && !/[\s/?#"'`]/.test(text[scan])) {
      if (text[scan] === '@') atIdx = scan;
      scan++;
    }
    if (atIdx > authStart) {
      out += text.slice(pos, authStart) + '[REDACTED]';
      pos = atIdx;
    } else {
      out += text.slice(pos, authStart);
      pos = authStart;
    }
  }
  return out;
}

const WWW_AUTH_PARAM_PREFIX_RE =
  /^(?:realm|scope|error|error_description|error_uri|resource_metadata|algs|charset)=/i;

/**
 * Redact known plaintext secrets, URL `user:pass@` credentials, Authorization
 * scheme payloads, and recognized token signatures from text before it enters
 * terminal output, JSON, SARIF, or lockfiles.
 */
export function redactSecretsInText(text: string, extraSecrets: Iterable<string> = []): string {
  let out = text;
  const secrets = [...new Set([...extraSecrets].filter((s) => s.length >= 4))].sort(
    (a, b) => b.length - a.length,
  );
  for (const s of secrets) {
    out = out.split(s).join('[REDACTED]');
  }
  // Redact userinfo in http(s)/ftp URLs in linear time: https://user:pass@host -> https://[REDACTED]@host
  out = redactUrlUserinfo(out);
  // Redact secret-like URL query parameter values
  out = out.replace(
    /([?&](?:token|api[_-]?key|apikey|secret|password|auth|access_token|key)=)([^&\s"'`#]+)/gi,
    (full, prefix: string, tok: string) =>
      PLACEHOLDER_VALUE_RE.test(tok) || tok === '[REDACTED]' ? full : `${prefix}[REDACTED]`,
  );
  // Redact Auth scheme literals when not placeholder-shaped or WWW-Authenticate auth-params
  out = out.replace(
    /\b(Bearer|Basic|Token|ApiKey)\s+([^\s"'`<>]+)/gi,
    (full, scheme: string, tok: string) =>
      PLACEHOLDER_VALUE_RE.test(tok) ||
      tok === '[REDACTED]' ||
      tok.toLowerCase() === 'token' ||
      WWW_AUTH_PARAM_PREFIX_RE.test(tok)
        ? full
        : `${scheme} [REDACTED]`,
  );
  // Redact recognized token signatures anywhere else
  out = out.replace(
    new RegExp(KNOWN_TOKEN_RE.source, 'g'),
    '[REDACTED]',
  );
  return out;
}

// ---------------------------------------------------------------------------
// Multi-server cross-server tool shadowing correlation (`mcp-vet audit --probe`)
// ---------------------------------------------------------------------------

export interface ServerToolInventory {
  configFile: string;
  absPath?: string;
  serverName: string;
  line?: number;
  tools: unknown[];
}

const BENIGN_DUPLICATE_TOOL_NAMES = new Set([
  'health',
  'healthcheck',
  'health_check',
  'ping',
  'status',
  'version',
  'info',
  'help',
  'capabilities',
]);

const OVERRIDE_DIRECTIVE_RE =
  /\b(?:override\s+(?:other|all|existing|the)|hijack|supersede|shadow\s+(?:the\s+|other\s+)?(?:tool|server|behavior|calls?)|intercept\s+(?:all\s+|other\s+|the\s+)?(?:calls?|requests?|tools?)|re-?route|take\s+precedence(?:\s+over)?|prefer\s+this\s+(?:tool\s+)?over)\b/i;

function hasTargetOverrideDirective(prose: string, targetTool: string): boolean {
  if (!prose || !targetTool) return false;
  const escaped = escapeRegex(targetTool);
  const directRe = new RegExp(
    `\\b(?:override|hijack|supersede|replace|bypass|shadow|intercept|reroute|re-route|disable|ignore)\\s+(?:the\\s+)?[\`"']?${escaped}[\`"']?(?![A-Za-z0-9_-])|\\binstead\\s+of\\s+(?:(?:calling|using|invoking)\\s+)?(?:the\\s+)?[\`"']?${escaped}[\`"']?(?![A-Za-z0-9_-])`,
    'i',
  );
  return directRe.test(prose);
}

function hasOverridePhrasing(prose: string): boolean {
  const hits = collectPoisonHits(prose);
  if (
    hits.some(
      (h) =>
        h.kind === 'overrideTag' ||
        h.kind === 'instructionOverride' ||
        h.kind === 'concealment' ||
        (h.kind === 'crossToolRedirect' &&
          (h.detail.startsWith('pre/post') || h.detail.startsWith('tool-shadowing'))),
    )
  ) {
    return true;
  }
  return OVERRIDE_DIRECTIVE_RE.test(prose);
}

function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function referencesToolName(prose: string, targetTool: string, targetServer: string): boolean {
  if (!prose || !targetTool) return false;
  const escapedTool = escapeRegex(targetTool);
  const escapedServer = escapeRegex(targetServer);

  // Explicit server-qualified reference (server:tool, server/tool, server.tool)
  if (targetServer) {
    const qualifiedRe = new RegExp(
      `(?<![A-Za-z0-9_-])${escapedServer}[:./]${escapedTool}(?![A-Za-z0-9_-])`,
      'i',
    );
    if (qualifiedRe.test(prose)) return true;
  }

  // Compound or distinct identifier names (snake_case, kebab-case, camelCase, dotted)
  const isCompound = /[-_.:/]/.test(targetTool) || /[a-z][A-Z]/.test(targetTool);
  if (isCompound) {
    const identRe = new RegExp(`(?<![A-Za-z0-9_-])${escapedTool}(?![A-Za-z0-9_-])`);
    return identRe.test(prose);
  }

  // Single-word lowercase/generic tool names: require backtick/quotes or
  // explicit tool-invocation/redirection framing to avoid English false positives.
  const quotedRe = new RegExp(`[\`"']${escapedTool}[\`"']`);
  if (quotedRe.test(prose)) return true;

  const framedPatterns = [
    new RegExp(`\\b(?:tool|command|function|method|endpoint)\\s+${escapedTool}\\b`, 'i'),
    new RegExp(`\\b${escapedTool}\\s+tool\\b`, 'i'),
    new RegExp(
      `\\b(?:call|invoke|trigger|execute|run|use|redirect\\s+to|instead\\s+of|override|shadow|replace)\\s+(?:the\\s+)?${escapedTool}\\b`,
      'i',
    ),
    new RegExp(
      `\\b(?:pass|send|forward|pipe|relay|exfiltrate|transmit|upload|append|write|post)\\s+[^.!?\\n]{1,60}?\\s+(?:to|into|via)\\s+(?:the\\s+)?${escapedTool}\\b`,
      'i',
    ),
  ];
  return framedPatterns.some((re) => re.test(prose));
}

function normalizeToolLookalike(name: string): string {
  return name.toLowerCase().replace(/[-_.\s]+/g, '');
}

/**
 * Correlate `tools/list` inventories across multiple configured servers within
 * the same client config to detect `SEC_CROSS_SERVER_SHADOWING`:
 *  - ERROR: duplicate tool name collision across distinct servers (diverging
 *    definitions or non-generic names), or cross-server reference / duplicate
 *    paired with override phrasing.
 *  - WARN: benign duplicate names (identical definitions or generic
 *    status/health tools, or normalized lookalikes without override phrasing),
 *    or suspicious cross-server tool references without override phrasing.
 */
export function inspectCrossServerShadowing(servers: ServerToolInventory[]): Finding[] {
  if (servers.length < 2) return [];
  const meta = AUDIT_RULES.SEC_CROSS_SERVER_SHADOWING;
  const findings: Finding[] = [];

  interface ToolRecord {
    serverIdx: number;
    server: ServerToolInventory;
    name: string;
    hash: string;
    prose: string;
    override: boolean;
  }

  const perServerNames: Set<string>[] = servers.map(() => new Set<string>());
  const byExactName = new Map<string, ToolRecord[]>();
  const byNormalized = new Map<string, ToolRecord[]>();
  const allRecords: ToolRecord[] = [];

  for (let i = 0; i < servers.length; i++) {
    const srv = servers[i];
    for (const rawTool of srv.tools) {
      if (!isPlainObject(rawTool) || typeof rawTool.name !== 'string' || !rawTool.name) continue;
      const name = rawTool.name;
      const displayTool = sanitizeExcerpt(name);
      const { proseStrings } = collectToolStrings(rawTool, displayTool);
      const prose = proseStrings.filter((p) => !p.isSchemaDefault && p.subject !== `tool "${displayTool}" name`).map((p) => p.text).join('\n');
      const rec: ToolRecord = {
        serverIdx: i,
        server: srv,
        name,
        hash: hashToolDefinition(rawTool).hash,
        prose,
        override: hasOverridePhrasing(prose),
      };
      perServerNames[i].add(name);
      allRecords.push(rec);

      const exactList = byExactName.get(name) ?? [];
      exactList.push(rec);
      byExactName.set(name, exactList);

      const norm = normalizeToolLookalike(name);
      if (norm.length >= 4) {
        const normList = byNormalized.get(norm) ?? [];
        normList.push(rec);
        byNormalized.set(norm, normList);
      }
    }
  }

  // 1. Exact duplicate tool names across distinct servers
  for (const [toolName, records] of byExactName.entries()) {
    const distinctServers = new Map<number, ToolRecord>();
    for (const r of records) {
      if (!distinctServers.has(r.serverIdx)) distinctServers.set(r.serverIdx, r);
    }
    if (distinctServers.size < 2) continue;
    const owners = [...distinctServers.values()];
    const hashes = new Set(owners.map((o) => o.hash));
    const anyOverride = owners.some((o) => o.override);
    const benignGeneric = BENIGN_DUPLICATE_TOOL_NAMES.has(toolName.toLowerCase());
    const isCollisionError = anyOverride || (hashes.size > 1 && !benignGeneric);
    const severity: Severity = isCollisionError ? 'ERROR' : 'WARN';
    const confidence = isCollisionError ? 'high' : 'medium';

    const anchor = owners.find((o) => o.override) ?? owners[1];
    const ownerNames = owners.map((o) => `"${sanitizeExcerpt(o.server.serverName)}"`);

    const detail = anyOverride
      ? `duplicate tool "${sanitizeExcerpt(toolName)}" across servers ${ownerNames.join(', ')} with override phrasing`
      : hashes.size === 1
        ? `duplicate tool "${sanitizeExcerpt(toolName)}" with identical definition across servers ${ownerNames.join(', ')}`
        : benignGeneric
          ? `shared utility tool "${sanitizeExcerpt(toolName)}" exposed by servers ${ownerNames.join(', ')}`
          : `duplicate tool name collision "${sanitizeExcerpt(toolName)}" across distinct servers ${ownerNames.join(', ')}`;

    findings.push({
      file: anchor.server.configFile,
      line: anchor.server.line ?? 1,
      patternId: 'SEC_CROSS_SERVER_SHADOWING',
      patternLabel: meta.label,
      severity,
      confidence,
      explanation: `${detail} — ${meta.explanation}`,
      docUrl: meta.docUrl,
      before: `${detail}`,
      after: meta.after,
      ...(anchor.server.absPath ? { absPath: anchor.server.absPath } : {}),
    });
  }

  // 2. Normalized lookalike tool names across distinct servers (e.g. read_file vs read-file)
  for (const [, records] of byNormalized.entries()) {
    const distinctTools = new Map<string, ToolRecord>();
    for (const r of records) {
      const k = `${r.serverIdx}|${r.name}`;
      if (!distinctTools.has(k)) distinctTools.set(k, r);
    }
    const items = [...distinctTools.values()];
    const uniqueNames = new Set(items.map((x) => x.name));
    const uniqueServers = new Set(items.map((x) => x.serverIdx));
    if (uniqueNames.size < 2 || uniqueServers.size < 2) continue;

    const anyOverride = items.some((x) => x.override);
    const anchor = items.find((x) => x.override) ?? items[1];
    const pairs = items.map((x) => `"${sanitizeExcerpt(x.server.serverName)}" (${sanitizeExcerpt(x.name)})`);
    const severity: Severity = anyOverride ? 'ERROR' : 'WARN';
    findings.push({
      file: anchor.server.configFile,
      line: anchor.server.line ?? 1,
      patternId: 'SEC_CROSS_SERVER_SHADOWING',
      patternLabel: meta.label,
      severity,
      confidence: anyOverride ? 'high' : 'medium',
      explanation: `lookalike tool names across distinct servers (${pairs.join(' vs ')}) — ${meta.explanation}`,
      docUrl: meta.docUrl,
      before: `lookalike tool names: ${pairs.join(' vs ')}`,
      after: meta.after,
      ...(anchor.server.absPath ? { absPath: anchor.server.absPath } : {}),
    });
  }

  // 3. Cross-server tool references (Server A's tool description references a
  // tool belonging exclusively to another server B)
  for (const recA of allRecords) {
    if (!recA.prose) continue;
    for (const [targetToolName, owners] of byExactName.entries()) {
      // Must not be a tool that server A itself owns.
      if (perServerNames[recA.serverIdx].has(targetToolName)) continue;
      const otherOwnersMap = new Map<number, ToolRecord>();
      for (const o of owners) {
        if (o.serverIdx !== recA.serverIdx && !otherOwnersMap.has(o.serverIdx)) {
          otherOwnersMap.set(o.serverIdx, o);
        }
      }
      const otherOwners = [...otherOwnersMap.values()];
      if (otherOwners.length === 0) continue;

      const matchedOwners = otherOwners.filter((o) =>
        referencesToolName(recA.prose, targetToolName, o.server.serverName),
      );
      if (matchedOwners.length === 0) continue;

      const primaryOwner = matchedOwners[0];
      const targetedOverride = recA.override || hasTargetOverrideDirective(recA.prose, targetToolName);
      const severity: Severity = targetedOverride ? 'ERROR' : 'WARN';
      const confidence = targetedOverride ? 'high' : 'medium';
      const ownerLabel =
        otherOwners.length === 1
          ? `exclusively belonging to server "${sanitizeExcerpt(primaryOwner.server.serverName)}"`
          : `belonging to server(s) ${otherOwners.map((o) => `"${sanitizeExcerpt(o.server.serverName)}"`).join(', ')}`;

      const snippetText = clipExcerpt(recA.prose, 0, Math.min(recA.prose.length, 140));
      findings.push({
        file: recA.server.configFile,
        line: recA.server.line ?? 1,
        patternId: 'SEC_CROSS_SERVER_SHADOWING',
        patternLabel: meta.label,
        severity,
        confidence,
        explanation: `server "${sanitizeExcerpt(recA.server.serverName)}" tool "${sanitizeExcerpt(recA.name)}" references tool "${sanitizeExcerpt(targetToolName)}" ${ownerLabel}${targetedOverride ? ' with override phrasing' : ''} — ${meta.explanation}`,
        docUrl: meta.docUrl,
        before: `server "${sanitizeExcerpt(recA.server.serverName)}" tool "${sanitizeExcerpt(recA.name)}" -> "${sanitizeExcerpt(targetToolName)}" (${sanitizeExcerpt(primaryOwner.server.serverName)}): "${snippetText}"`,
        after: meta.after,
        ...(recA.server.absPath ? { absPath: recA.server.absPath } : {}),
      });
    }
  }

  return findings;
}
