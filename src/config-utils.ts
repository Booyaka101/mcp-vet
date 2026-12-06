/**
 * Shared JSON-location, snippet, and remote-URL security helpers used across
 * `src/inputs/plugin.ts` and `src/client-audit.ts`.
 */

// Bidi explicit embeddings/overrides (U+202A..U+202E), Bidi isolates
// (U+2066..U+2069), and invisible Unicode Tag characters (U+E0001..U+E007F).
export const HIDDEN_UNICODE_RE = /[\u202A-\u202E\u2066-\u2069\u{E0001}-\u{E007F}]/gu;

/**
 * Replace hidden Bidi and Unicode Tag controls with explicit `[U+XXXX]` markers
 * so terminal output and reports cannot be visually spoofed or rendered blank.
 */
export function sanitizeExcerpt(text: string): string {
  return text.replace(HIDDEN_UNICODE_RE, (ch) => {
    const cp = ch.codePointAt(0)!;
    return `[U+${cp.toString(16).toUpperCase().padStart(4, '0')}]`;
  });
}

export interface SchemaError {
  /** dotted instance path relative to the validated value, '' for the root */
  path: string;
  keyword: string;
  message: string;
  /** for additionalProperties errors: the path of the object that rejected the key */
  parent?: string;
}

export function snippet(lines: string[], line: number): string {
  const idx = line - 1;
  const out: string[] = [];
  if (lines[idx] !== undefined) out.push(`${line}: ${lines[idx].trim()}`);
  if (lines[idx + 1] !== undefined) out.push(`${line + 1}: ${lines[idx + 1].trim()}`);
  return out.join('\n');
}

export function posOf(raw: string, index: number): { line: number; col: number } {
  const upto = raw.slice(0, index);
  const line = upto.split('\n').length;
  const nl = upto.lastIndexOf('\n');
  return { line, col: index - nl };
}

/**
 * Best-effort line/column of a key in raw JSON text, walking key segments in
 * document order (`["mcpServers", "legacy", "url"]`). Array indices in
 * validator paths are stripped before lookup. Falls back to line 1.
 */
export function locateKey(raw: string, segments: string[]): { line: number; col?: number } {
  let idx = 0;
  let found = -1;
  for (const seg of segments) {
    const esc = seg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const re = new RegExp(`"${esc}"\\s*:`, 'g');
    re.lastIndex = idx;
    const m = re.exec(raw);
    if (!m) return found >= 0 ? posOf(raw, found) : { line: 1 };
    found = m.index;
    idx = m.index + m[0].length;
  }
  return found >= 0 ? posOf(raw, found) : { line: 1 };
}

/** Splits a validator path into locator segments, dropping array indices. */
export function pathSegments(p: string): string[] {
  return p
    .split('.')
    .map((s) => s.replace(/\[\d+\]$/, ''))
    .filter(Boolean);
}

export function isLoopbackHost(hostname: string): boolean {
  if (hostname === 'localhost') return true; // exactly localhost — subdomains are NOT loopback
  if (hostname === '[::1]' || hostname === '::1') return true;
  const m = /^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(hostname);
  return m !== null && m.slice(1).every((o) => Number(o) <= 255);
}

/** Spec URL rules for remote MCP HTTP/SSE endpoints; null when compliant. */
export function remoteUrlIssue(raw: string): string | null {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return `"${raw}" is not an absolute URL`;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    return `scheme "${u.protocol.replace(/:$/, '')}" is not HTTP or HTTPS`;
  }
  if (u.username || u.password) {
    return 'the URL carries user information (user:pass@), which the spec forbids';
  }
  if (raw.includes('#')) {
    return 'the URL carries a fragment (#...), which the spec forbids';
  }
  if (u.protocol === 'http:' && !isLoopbackHost(u.hostname)) {
    return `non-loopback host "${u.hostname}" over plain HTTP — non-loopback endpoints MUST use HTTPS (loopback means localhost, 127.0.0.0/8 or [::1], not just the literal "localhost")`;
  }
  return null;
}
