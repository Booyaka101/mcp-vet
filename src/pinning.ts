/**
 * Deterministic canonical JSON + SHA-256 tool-definition pinning for
 * `mcp-vet audit` (`--pin` and `--verify-pins`).
 *
 * Hashes `{ name, title, description, inputSchema, outputSchema }` using sorted
 * object keys so equivalent tool schemas produce identical digests across
 * platforms, plus per-field hashes to report added/removed/changed fields on
 * rug-pull drift.
 */
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { Finding } from './types';
import { AUDIT_RULES } from './rules';
import { isPlainObject } from './schema-dialect';
import { sanitizeExcerpt } from './config-utils';

export const DEFAULT_PIN_FILE = '.mcp-vet-pins.json';

export const PIN_MUTABLE_FIELDS = ['title', 'description', 'inputSchema', 'outputSchema'] as const;
export type PinMutableField = (typeof PIN_MUTABLE_FIELDS)[number];

export interface CanonicalToolPayload {
  name: string;
  title: string | null;
  description: string | null;
  inputSchema: unknown;
  outputSchema: unknown;
}

export interface PinnedToolEntry {
  hash: string;
  fields?: Partial<Record<PinMutableField, string>>;
}

export interface PinnedServerEntry {
  client: string;
  configFile: string;
  serverName: string;
  transport: 'stdio' | 'http' | 'sse';
  target: string;
  pinnedAt: string;
  tools: Record<string, PinnedToolEntry>;
}

export interface PinLockfile {
  schemaVersion: 1;
  generatedAt: string;
  servers: Record<string, PinnedServerEntry>;
}

export interface ToolHashSummary {
  name: string;
  hash: string;
  fields: Record<PinMutableField, string>;
}

export interface LiveServerTools {
  client: string;
  configAbsPath: string;
  configDisplay: string;
  line: number;
  serverName: string;
  transport: 'stdio' | 'http' | 'sse';
  target: string;
  tools: unknown[];
  probeFailed?: boolean;
}

export class PinFileError extends Error {}

function toPosix(p: string): string {
  return p.split(path.sep).join('/');
}

function normalizeDrive(p: string): string {
  return process.platform === 'win32'
    ? p.replace(/^([a-z]):/, (_, d: string) => `${d.toUpperCase()}:`)
    : p;
}

/**
 * Deterministic JSON serialization with lexicographically sorted object keys
 * and cycle protection. Matches `JSON.stringify` semantics for `undefined`
 * (omitted on object properties, `null` inside arrays).
 */
export function canonicalJson(value: unknown, seen = new WeakSet<object>()): string {
  if (value === null || typeof value !== 'object') {
    const prim = JSON.stringify(value);
    return prim === undefined ? 'null' : prim;
  }
  if (seen.has(value)) return '"[Circular]"';
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      const items = value.map((item) => (item === undefined ? 'null' : canonicalJson(item, seen)));
      return `[${items.join(',')}]`;
    }
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const parts: string[] = [];
    for (const k of keys) {
      const v = obj[k];
      if (v === undefined) continue;
      parts.push(`${JSON.stringify(k)}:${canonicalJson(v, seen)}`);
    }
    return `{${parts.join(',')}}`;
  } finally {
    seen.delete(value);
  }
}

export function extractCanonicalTool(tool: unknown): CanonicalToolPayload {
  const t = isPlainObject(tool) ? tool : {};
  return {
    name: typeof t.name === 'string' && t.name.length > 0 ? t.name : '(unnamed)',
    title: typeof t.title === 'string' ? t.title : null,
    description: typeof t.description === 'string' ? t.description : null,
    inputSchema: t.inputSchema !== undefined ? t.inputSchema : null,
    outputSchema: t.outputSchema !== undefined ? t.outputSchema : null,
  };
}

export function sha256Canonical(value: unknown): string {
  const hex = crypto.createHash('sha256').update(canonicalJson(value), 'utf8').digest('hex');
  return `sha256:${hex}`;
}

export function hashToolDefinition(tool: unknown): ToolHashSummary {
  const payload = extractCanonicalTool(tool);
  return {
    name: payload.name,
    hash: sha256Canonical(payload),
    fields: {
      title: sha256Canonical(payload.title),
      description: sha256Canonical(payload.description),
      inputSchema: sha256Canonical(payload.inputSchema),
      outputSchema: sha256Canonical(payload.outputSchema),
    },
  };
}

/**
 * Stable key for a server inside a lockfile. Uses a pinfile-relative POSIX
 * path when the config sits under the pinfile's directory so lockfiles remain
 * portable across checkouts, falling back to normalized absolute POSIX path.
 */
export function makeServerKey(configAbsPath: string, serverName: string, pinFileAbs: string): string {
  return `${makeConfigKey(configAbsPath, pinFileAbs)}#${serverName}`;
}

export function makeConfigKey(configAbsPath: string, pinFileAbs: string): string {
  const pinDir = normalizeDrive(path.dirname(path.resolve(pinFileAbs)));
  const cfgAbs = normalizeDrive(path.resolve(configAbsPath));
  const rel = path.relative(pinDir, cfgAbs);
  if (rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel)) {
    return toPosix(rel);
  }
  return toPosix(cfgAbs);
}

export function loadPinFile(pinFilePath: string): PinLockfile {
  const abs = path.resolve(pinFilePath);
  let raw: string;
  try {
    raw = fs.readFileSync(abs, 'utf8');
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      throw new PinFileError(
        `pin lockfile not found: ${pinFilePath} (create it first with \`mcp-vet audit --probe --pin ${pinFilePath}\`)`,
      );
    }
    throw new PinFileError(`cannot read pin lockfile ${pinFilePath}: ${(err as Error).message}`);
  }
  const clean = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
  let parsed: unknown;
  try {
    parsed = JSON.parse(clean);
  } catch (err) {
    throw new PinFileError(`invalid JSON in pin lockfile ${pinFilePath}: ${(err as Error).message}`);
  }
  if (!isPlainObject(parsed) || parsed.schemaVersion !== 1 || !isPlainObject(parsed.servers)) {
    throw new PinFileError(
      `unsupported pin lockfile format in ${pinFilePath} (expected { schemaVersion: 1, servers: {...} })`,
    );
  }
  return parsed as unknown as PinLockfile;
}

/**
 * Write or update a pin lockfile for all successfully probed servers. Existing
 * entries for other configs/servers in the lockfile are preserved.
 */
export function savePinFile(
  pinFilePath: string,
  servers: LiveServerTools[],
  now = new Date().toISOString(),
): { path: string; lockfile: PinLockfile; updatedServers: number; pinnedTools: number } {
  const abs = path.resolve(pinFilePath);
  let existing: PinLockfile | null = null;
  if (fs.existsSync(abs)) {
    existing = loadPinFile(abs);
  }
  const mergedServers: Record<string, PinnedServerEntry> = existing ? { ...existing.servers } : {};
  let updatedServers = 0;
  let pinnedTools = 0;

  for (const s of servers) {
    if (s.probeFailed) continue;
    const key = makeServerKey(s.configAbsPath, s.serverName, abs);
    const toolsMap: Record<string, PinnedToolEntry> = {};
    for (const rawTool of s.tools) {
      const hashed = hashToolDefinition(rawTool);
      toolsMap[hashed.name] = {
        hash: hashed.hash,
        fields: hashed.fields,
      };
      pinnedTools++;
    }
    const sortedTools: Record<string, PinnedToolEntry> = {};
    for (const name of Object.keys(toolsMap).sort()) {
      sortedTools[name] = toolsMap[name];
    }
    mergedServers[key] = {
      client: s.client,
      configFile: makeConfigKey(s.configAbsPath, abs),
      serverName: s.serverName,
      transport: s.transport,
      target: s.target,
      pinnedAt: now,
      tools: sortedTools,
    };
    updatedServers++;
  }

  const orderedServers: Record<string, PinnedServerEntry> = {};
  for (const k of Object.keys(mergedServers).sort()) {
    orderedServers[k] = mergedServers[k];
  }

  const lockfile: PinLockfile = {
    schemaVersion: 1,
    generatedAt: now,
    servers: orderedServers,
  };
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, JSON.stringify(lockfile, null, 2) + '\n', 'utf8');
  return { path: abs, lockfile, updatedServers, pinnedTools };
}

export function verifyToolPins(
  pinFilePath: string,
  servers: LiveServerTools[],
  auditedConfigAbsPaths: string[],
): { findings: Finding[]; verifiedServers: number; driftedServers: number } {
  const abs = path.resolve(pinFilePath);
  const lockfile = loadPinFile(abs);
  const meta = AUDIT_RULES.SEC_TOOL_PIN_MISMATCH;
  const findings: Finding[] = [];
  let verifiedServers = 0;
  let driftedServers = 0;

  const auditedConfigKeys = new Set(auditedConfigAbsPaths.map((p) => makeConfigKey(p, abs)));
  const findPinnedEntry = (key: string): { key: string; entry: PinnedServerEntry } | undefined => {
    if (lockfile.servers[key]) return { key, entry: lockfile.servers[key] };
    if (process.platform === 'win32') {
      const lower = key.toLowerCase();
      for (const [k, v] of Object.entries(lockfile.servers)) {
        if (k.toLowerCase() === lower) return { key: k, entry: v };
      }
    }
    return undefined;
  };
  const auditedConfigMatchSet = new Set(
    [...auditedConfigKeys].map((k) => (process.platform === 'win32' ? k.toLowerCase() : k)),
  );
  const seenServerKeys = new Set<string>();

  for (const s of servers) {
    const key = makeServerKey(s.configAbsPath, s.serverName, abs);
    const matchedPin = findPinnedEntry(key);
    seenServerKeys.add(
      process.platform === 'win32' ? (matchedPin?.key ?? key).toLowerCase() : matchedPin?.key ?? key,
    );
    if (s.probeFailed) continue;

    const pinned = matchedPin?.entry;
    const currentByName = new Map<string, ToolHashSummary>();
    for (const t of s.tools) {
      const h = hashToolDefinition(t);
      currentByName.set(h.name, h);
    }

    if (!pinned) {
      driftedServers++;
      const names = [...currentByName.keys()].sort().map((n) => sanitizeExcerpt(n));
      const toolSummary = names.length ? names.join(', ') : '(no tools)';
      findings.push({
        file: s.configDisplay,
        line: s.line,
        patternId: 'SEC_TOOL_PIN_MISMATCH',
        patternLabel: meta.label,
        severity: meta.severity,
        confidence: 'high',
        explanation: `server "${sanitizeExcerpt(s.serverName)}" is not pinned in ${path.basename(abs)} (added: ${toolSummary}) — ${meta.explanation}`,
        docUrl: meta.docUrl,
        before: `added server "${sanitizeExcerpt(s.serverName)}" with ${currentByName.size} unpinned tool(s): ${toolSummary}`,
        after: meta.after,
        absPath: s.configAbsPath,
      });
      continue;
    }

    verifiedServers++;
    const pinnedTools = isPlainObject(pinned.tools) ? pinned.tools : {};
    const added: string[] = [];
    const removed: string[] = [];
    const changed: { name: string; fields: string[]; fromHash: string; toHash: string }[] = [];

    for (const [name, cur] of [...currentByName.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
      const pin = pinnedTools[name];
      if (!pin) {
        added.push(name);
      } else if (cur.hash !== pin.hash) {
        const changedFields: string[] = [];
        for (const f of PIN_MUTABLE_FIELDS) {
          if (pin.fields && pin.fields[f] !== undefined && cur.fields[f] !== pin.fields[f]) {
            changedFields.push(f);
          }
        }
        changed.push({
          name,
          fields: changedFields.length > 0 ? changedFields : ['definition'],
          fromHash: pin.hash,
          toHash: cur.hash,
        });
      }
    }

    for (const name of Object.keys(pinnedTools).sort()) {
      if (!currentByName.has(name)) removed.push(name);
    }

    if (added.length === 0 && removed.length === 0 && changed.length === 0) continue;

    driftedServers++;
    const summaryParts: string[] = [];
    const detailParts: string[] = [];
    if (added.length > 0) {
      const list = added.map((n) => sanitizeExcerpt(n)).join(', ');
      summaryParts.push(`added: ${list}`);
      detailParts.push(`added: ${added.map((n) => `${sanitizeExcerpt(n)} (${currentByName.get(n)!.hash.slice(0, 19)}...)`).join(', ')}`);
    }
    if (removed.length > 0) {
      const list = removed.map((n) => sanitizeExcerpt(n)).join(', ');
      summaryParts.push(`removed: ${list}`);
      detailParts.push(`removed: ${removed.map((n) => `${sanitizeExcerpt(n)} (was ${pinnedTools[n].hash.slice(0, 19)}...)`).join(', ')}`);
    }
    if (changed.length > 0) {
      const list = changed.map((c) => `${sanitizeExcerpt(c.name)} (${c.fields.join(', ')})`).join('; ');
      summaryParts.push(`changed: ${list}`);
      detailParts.push(
        `changed: ${changed
          .map(
            (c) =>
              `${sanitizeExcerpt(c.name)} [${c.fields.join(', ')}] (${c.fromHash.slice(0, 19)}... -> ${c.toHash.slice(0, 19)}...)`,
          )
          .join('; ')}`,
      );
    }

    findings.push({
      file: s.configDisplay,
      line: s.line,
      patternId: 'SEC_TOOL_PIN_MISMATCH',
      patternLabel: meta.label,
      severity: meta.severity,
      confidence: 'high',
      explanation: `server "${sanitizeExcerpt(s.serverName)}" tool pin drift (${summaryParts.join('; ')}) — ${meta.explanation}`,
      docUrl: meta.docUrl,
      before: detailParts.join(' | '),
      after: meta.after,
      absPath: s.configAbsPath,
    });
  }

  for (const [key, entry] of Object.entries(lockfile.servers)) {
    const lookupKey = process.platform === 'win32' ? key.toLowerCase() : key;
    if (seenServerKeys.has(lookupKey)) continue;
    const idx = key.lastIndexOf('#');
    const entryCfgKey = entry.configFile || (idx >= 0 ? key.slice(0, idx) : key);
    const cfgCheck = process.platform === 'win32' ? entryCfgKey.toLowerCase() : entryCfgKey;
    if (!auditedConfigMatchSet.has(cfgCheck)) continue;
    const removedTools = Object.keys(entry.tools ?? {}).sort();
    driftedServers++;
    findings.push({
      file: entryCfgKey,
      line: 1,
      patternId: 'SEC_TOOL_PIN_MISMATCH',
      patternLabel: meta.label,
      severity: meta.severity,
      confidence: 'high',
      explanation: `pinned server "${sanitizeExcerpt(entry.serverName)}" is missing from config (removed: ${removedTools.join(', ') || 'none'}) — ${meta.explanation}`,
      docUrl: meta.docUrl,
      before: `removed server "${sanitizeExcerpt(entry.serverName)}" (${removedTools.length} pinned tool(s))`,
      after: meta.after,
    });
  }

  return { findings, verifiedServers, driftedServers };
}
