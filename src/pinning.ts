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
export const DEFAULT_SIGNED_PIN_FILE = '.mcp-vet-pins.dsse.json';

export const DSSE_IN_TOTO_PAYLOAD_TYPE = 'application/vnd.in-toto+json';
export const IN_TOTO_STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
export const MCP_TOOL_CONTRACT_PREDICATE_TYPE =
  'https://booyaka101.github.io/mcp-vet/tool-contract/v1';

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

export interface DsseSignature {
  keyid: string;
  sig: string;
}

export interface DsseEnvelope {
  payloadType: string;
  payload: string;
  signatures: DsseSignature[];
}

export interface InTotoSubject {
  name: string;
  digest: { sha256: string };
}

export interface InTotoToolContractStatement {
  _type: typeof IN_TOTO_STATEMENT_TYPE;
  subject: InTotoSubject[];
  predicateType: typeof MCP_TOOL_CONTRACT_PREDICATE_TYPE;
  predicate: PinLockfile;
}

export interface Ed25519KeyPair {
  privateKeyPem: string;
  publicKeyPem: string;
  keyId: string;
}

export type DsseVerifyErrorCode =
  | 'INVALID_ENVELOPE'
  | 'INVALID_KEY'
  | 'KEY_MISMATCH'
  | 'SIGNATURE_INVALID'
  | 'SUBJECT_MISMATCH';

export type DsseVerificationResult =
  | {
      ok: true;
      keyId: string;
      statement: InTotoToolContractStatement;
      lockfile: PinLockfile;
    }
  | {
      ok: false;
      code: DsseVerifyErrorCode;
      message: string;
      expectedKeyId?: string;
      envelopeKeyIds?: string[];
    };

export interface PinLockfileDiffItem {
  serverKey: string;
  kind: 'server-added' | 'server-removed' | 'tool-added' | 'tool-removed' | 'tool-changed';
  toolName?: string;
  changedFields?: string[];
  detail: string;
}

export interface VerifyToolPinsOptions {
  /** Optional Ed25519 SPKI PEM public key; requires a valid DSSE-signed pin envelope. */
  publicKeyPem?: string;
}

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

function readJsonFileClean(filePath: string, missingHint: string): unknown {
  const abs = path.resolve(filePath);
  let raw: string;
  try {
    raw = fs.readFileSync(abs, 'utf8');
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      throw new PinFileError(`pin lockfile not found: ${filePath}${missingHint ? ` (${missingHint})` : ''}`);
    }
    throw new PinFileError(`cannot read pin lockfile ${filePath}: ${(err as Error).message}`);
  }
  const clean = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
  try {
    return JSON.parse(clean);
  } catch (err) {
    throw new PinFileError(`invalid JSON in pin lockfile ${filePath}: ${(err as Error).message}`);
  }
}

export function isDsseEnvelope(parsed: unknown): parsed is DsseEnvelope {
  return (
    isPlainObject(parsed) &&
    typeof parsed.payloadType === 'string' &&
    typeof parsed.payload === 'string' &&
    Array.isArray(parsed.signatures)
  );
}

function isPinLockfile(parsed: unknown): parsed is PinLockfile {
  return isPlainObject(parsed) && parsed.schemaVersion === 1 && isPlainObject(parsed.servers);
}

export function loadPinFile(pinFilePath: string): PinLockfile {
  const parsed = readJsonFileClean(
    pinFilePath,
    `create it first with \`mcp-vet audit --probe --pin ${pinFilePath}\``,
  );
  if (isDsseEnvelope(parsed)) {
    throw new PinFileError(
      `${pinFilePath} is a DSSE-signed pin envelope; pass --verify-key <public-key.pem> (or use \`mcp-vet pin verify\`) to verify its Ed25519 signature`,
    );
  }
  if (!isPinLockfile(parsed)) {
    throw new PinFileError(
      `unsupported pin lockfile format in ${pinFilePath} (expected { schemaVersion: 1, servers: {...} })`,
    );
  }
  return parsed;
}

// ---------------------------------------------------------------------------
// DSSE v1.0 + in-toto Statement v1 Ed25519 signing & offline verification
// (Node 22 built-in node:crypto, zero external crypto dependencies)
// ---------------------------------------------------------------------------

function parseEd25519Key(pem: string, kind: 'private' | 'public'): crypto.KeyObject {
  let key: crypto.KeyObject;
  try {
    key = kind === 'private' ? crypto.createPrivateKey(pem) : crypto.createPublicKey(pem);
  } catch (err) {
    throw new PinFileError(`invalid ${kind} key PEM: ${(err as Error).message}`);
  }
  if (key.type !== kind || key.asymmetricKeyType !== 'ed25519') {
    throw new PinFileError(
      `unsupported ${kind} key type "${key.asymmetricKeyType ?? key.type}" (expected Ed25519 ${kind} key)`,
    );
  }
  return key;
}

/**
 * Deterministic `sha256:<hex>` key identifier over the Ed25519 SPKI DER bytes.
 * Accepts either an Ed25519 public or private KeyObject / PEM string.
 */
export function computePublicKeyId(keyOrPem: crypto.KeyObject | string): string {
  let pub: crypto.KeyObject;
  if (typeof keyOrPem === 'string') {
    try {
      pub = crypto.createPublicKey(keyOrPem);
    } catch (err) {
      throw new PinFileError(`invalid Ed25519 key PEM: ${(err as Error).message}`);
    }
  } else {
    pub = keyOrPem.type === 'private' ? crypto.createPublicKey(keyOrPem) : keyOrPem;
  }
  if (pub.asymmetricKeyType !== 'ed25519') {
    throw new PinFileError(
      `unsupported key algorithm "${pub.asymmetricKeyType ?? pub.type}" (expected Ed25519)`,
    );
  }
  const spkiDer = pub.export({ type: 'spki', format: 'der' });
  const hex = crypto.createHash('sha256').update(spkiDer).digest('hex');
  return `sha256:${hex}`;
}

/** Generate a fresh Ed25519 keypair (PKCS8 private PEM, SPKI public PEM, and SPKI SHA-256 keyId). */
export function generateEd25519KeyPair(): Ed25519KeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  return {
    privateKeyPem: privateKey,
    publicKeyPem: publicKey,
    keyId: computePublicKeyId(publicKey),
  };
}

/**
 * DSSE v1.0 Pre-Authentication Encoding (PAE):
 *   "DSSEv1 " + len(type) + " " + type + " " + len(body) + " " + body
 */
export function dssePae(payloadType: string, payloadBytes: Buffer): Buffer {
  const typeBytes = Buffer.from(payloadType, 'utf8');
  return Buffer.concat([
    Buffer.from(`DSSEv1 ${typeBytes.length} `, 'utf8'),
    typeBytes,
    Buffer.from(` ${payloadBytes.length} `, 'utf8'),
    payloadBytes,
  ]);
}

function stripSha256Prefix(digest: string): string {
  return digest.startsWith('sha256:') ? digest.slice(7) : digest;
}

/** Build a deterministic in-toto Statement v1 binding every pinned tool hash to the lockfile predicate. */
export function buildInTotoStatement(lockfile: PinLockfile): InTotoToolContractStatement {
  const subjects: InTotoSubject[] = [
    {
      name: 'mcp-vet-pins',
      digest: {
        sha256: crypto.createHash('sha256').update(canonicalJson(lockfile), 'utf8').digest('hex'),
      },
    },
  ];
  for (const serverKey of Object.keys(lockfile.servers).sort()) {
    const entry = lockfile.servers[serverKey];
    if (!entry || !isPlainObject(entry.tools)) continue;
    for (const toolName of Object.keys(entry.tools).sort()) {
      const toolEntry = entry.tools[toolName];
      if (!toolEntry || typeof toolEntry.hash !== 'string') continue;
      subjects.push({
        name: `${serverKey}/${toolName}`,
        digest: { sha256: stripSha256Prefix(toolEntry.hash) },
      });
    }
  }
  return {
    _type: IN_TOTO_STATEMENT_TYPE,
    subject: subjects,
    predicateType: MCP_TOOL_CONTRACT_PREDICATE_TYPE,
    predicate: lockfile,
  };
}

/** Sign an in-memory `PinLockfile` into a DSSE v1.0 / in-toto v1 Ed25519 envelope. */
export function signPinLockfile(lockfile: PinLockfile, privateKeyPem: string): DsseEnvelope {
  if (!isPinLockfile(lockfile)) {
    throw new PinFileError('cannot sign invalid pin lockfile (expected schemaVersion: 1)');
  }
  const privKey = parseEd25519Key(privateKeyPem, 'private');
  const keyid = computePublicKeyId(privKey);
  const statement = buildInTotoStatement(lockfile);
  const payloadBytes = Buffer.from(canonicalJson(statement), 'utf8');
  const pae = dssePae(DSSE_IN_TOTO_PAYLOAD_TYPE, payloadBytes);
  const sigBytes = crypto.sign(null, pae, privKey);
  return {
    payloadType: DSSE_IN_TOTO_PAYLOAD_TYPE,
    payload: payloadBytes.toString('base64'),
    signatures: [{ keyid, sig: sigBytes.toString('base64') }],
  };
}

/** Sign an existing `.mcp-vet-pins.json` lockfile on disk and write its DSSE envelope. */
export function signPinFile(
  pinFilePath: string,
  privateKeyPem: string,
  outPath?: string,
): {
  path: string;
  envelope: DsseEnvelope;
  keyId: string;
  serverCount: number;
  toolCount: number;
} {
  const lockfile = loadPinFile(pinFilePath);
  const envelope = signPinLockfile(lockfile, privateKeyPem);
  const targetPath = path.resolve(
    outPath ??
      (pinFilePath.endsWith('.json')
        ? `${pinFilePath.slice(0, -5)}.dsse.json`
        : `${pinFilePath}.dsse.json`),
  );
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  fs.writeFileSync(targetPath, JSON.stringify(envelope, null, 2) + '\n', 'utf8');
  let toolCount = 0;
  for (const s of Object.values(lockfile.servers)) {
    toolCount += Object.keys(s.tools ?? {}).length;
  }
  return {
    path: targetPath,
    envelope,
    keyId: envelope.signatures[0].keyid,
    serverCount: Object.keys(lockfile.servers).length,
    toolCount,
  };
}

function decodeStrictBase64(raw: string): Buffer | null {
  const cleaned = raw.replace(/\s+/g, '');
  if (cleaned.length === 0 || cleaned.length % 4 !== 0) return null;
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(cleaned)) return null;
  return Buffer.from(cleaned, 'base64');
}

/**
 * Offline verification of a DSSE v1.0 / in-toto v1 Ed25519 tool-contract envelope
 * using Node 22 built-in `node:crypto`.
 */
export function verifyDsseEnvelope(
  rawEnvelope: unknown,
  publicKeyPem: string,
): DsseVerificationResult {
  let pubKey: crypto.KeyObject;
  let expectedKeyId: string;
  try {
    pubKey = parseEd25519Key(publicKeyPem, 'public');
    expectedKeyId = computePublicKeyId(pubKey);
  } catch (err) {
    return { ok: false, code: 'INVALID_KEY', message: (err as Error).message };
  }

  if (!isDsseEnvelope(rawEnvelope)) {
    return {
      ok: false,
      code: 'INVALID_ENVELOPE',
      message:
        'not a valid DSSE envelope (expected { payloadType, payload, signatures: [...] })',
    };
  }
  if (rawEnvelope.payloadType !== DSSE_IN_TOTO_PAYLOAD_TYPE) {
    return {
      ok: false,
      code: 'INVALID_ENVELOPE',
      message: `unexpected DSSE payloadType "${rawEnvelope.payloadType}" (expected "${DSSE_IN_TOTO_PAYLOAD_TYPE}")`,
    };
  }
  if (rawEnvelope.signatures.length === 0) {
    return {
      ok: false,
      code: 'INVALID_ENVELOPE',
      message: 'DSSE envelope contains no signatures',
    };
  }

  const payloadBytes = decodeStrictBase64(rawEnvelope.payload);
  if (!payloadBytes) {
    return {
      ok: false,
      code: 'INVALID_ENVELOPE',
      message: 'DSSE envelope payload is not valid base64',
    };
  }

  const pae = dssePae(rawEnvelope.payloadType, payloadBytes);
  const envelopeKeyIds: string[] = [];
  let matchedKeyIdEntry = false;
  let verified = false;

  for (const entry of rawEnvelope.signatures) {
    if (!isPlainObject(entry) || typeof entry.sig !== 'string') {
      return {
        ok: false,
        code: 'INVALID_ENVELOPE',
        message: 'DSSE envelope contains a malformed signature entry',
      };
    }
    const kid = typeof entry.keyid === 'string' ? entry.keyid.trim() : '';
    if (kid) envelopeKeyIds.push(kid);
    if (!kid || kid === expectedKeyId) matchedKeyIdEntry = true;

    const sigBuf = decodeStrictBase64(entry.sig);
    if (!sigBuf || sigBuf.length !== 64) continue;
    if (crypto.verify(null, pae, pubKey, sigBuf)) {
      verified = true;
      break;
    }
  }

  if (!verified) {
    if (envelopeKeyIds.length > 0 && !matchedKeyIdEntry) {
      return {
        ok: false,
        code: 'KEY_MISMATCH',
        expectedKeyId,
        envelopeKeyIds,
        message: `public key mismatch: supplied key (${expectedKeyId}) does not match envelope signer keyId (${envelopeKeyIds.join(', ')})`,
      };
    }
    return {
      ok: false,
      code: 'SIGNATURE_INVALID',
      expectedKeyId,
      envelopeKeyIds,
      message: `Ed25519 signature verification failed for key ${expectedKeyId} (envelope payload, payloadType, or signature was tampered with)`,
    };
  }

  let stmt: unknown;
  try {
    stmt = JSON.parse(payloadBytes.toString('utf8'));
  } catch (err) {
    return {
      ok: false,
      code: 'INVALID_ENVELOPE',
      message: `decoded DSSE payload is not valid JSON: ${(err as Error).message}`,
    };
  }

  if (
    !isPlainObject(stmt) ||
    stmt._type !== IN_TOTO_STATEMENT_TYPE ||
    stmt.predicateType !== MCP_TOOL_CONTRACT_PREDICATE_TYPE ||
    !Array.isArray(stmt.subject) ||
    !isPinLockfile(stmt.predicate)
  ) {
    return {
      ok: false,
      code: 'INVALID_ENVELOPE',
      message: `decoded DSSE payload is not a valid mcp-vet in-toto Statement v1 (${MCP_TOOL_CONTRACT_PREDICATE_TYPE})`,
    };
  }

  const expectedStatement = buildInTotoStatement(stmt.predicate);
  if (canonicalJson(stmt.subject) !== canonicalJson(expectedStatement.subject)) {
    return {
      ok: false,
      code: 'SUBJECT_MISMATCH',
      expectedKeyId,
      message:
        'in-toto statement subjects do not match the canonical tool digests in predicate (inconsistent signed statement)',
    };
  }

  return {
    ok: true,
    keyId: expectedKeyId,
    statement: stmt as unknown as InTotoToolContractStatement,
    lockfile: stmt.predicate,
  };
}

/** Load and offline-verify a DSSE-signed pin envelope file from disk. */
export function verifySignedPinFile(
  envelopePath: string,
  publicKeyPem: string,
): DsseVerificationResult {
  const parsed = readJsonFileClean(envelopePath, '');
  return verifyDsseEnvelope(parsed, publicKeyPem);
}

/**
 * Compare two `PinLockfile`s (e.g. a verified DSSE baseline against a local
 * pin snapshot) and return structured drift items for added/removed/changed tools.
 */
export function diffPinLockfiles(
  expected: PinLockfile,
  actual: PinLockfile,
): PinLockfileDiffItem[] {
  const diffs: PinLockfileDiffItem[] = [];
  const allServerKeys = [...new Set([...Object.keys(expected.servers), ...Object.keys(actual.servers)])].sort();

  for (const serverKey of allServerKeys) {
    const expSrv = expected.servers[serverKey];
    const actSrv = actual.servers[serverKey];
    if (!expSrv && actSrv) {
      diffs.push({
        serverKey,
        kind: 'server-added',
        detail: `unpinned server "${actSrv.serverName}" (${Object.keys(actSrv.tools ?? {}).length} tool(s))`,
      });
      continue;
    }
    if (expSrv && !actSrv) {
      diffs.push({
        serverKey,
        kind: 'server-removed',
        detail: `missing pinned server "${expSrv.serverName}" (${Object.keys(expSrv.tools ?? {}).length} tool(s))`,
      });
      continue;
    }
    const expTools = isPlainObject(expSrv.tools) ? expSrv.tools : {};
    const actTools = isPlainObject(actSrv.tools) ? actSrv.tools : {};
    const allTools = [...new Set([...Object.keys(expTools), ...Object.keys(actTools)])].sort();
    for (const toolName of allTools) {
      const expT = expTools[toolName];
      const actT = actTools[toolName];
      if (!expT && actT) {
        diffs.push({
          serverKey,
          kind: 'tool-added',
          toolName,
          detail: `added tool "${toolName}" (${actT.hash.slice(0, 19)}...)`,
        });
      } else if (expT && !actT) {
        diffs.push({
          serverKey,
          kind: 'tool-removed',
          toolName,
          detail: `removed tool "${toolName}" (was ${expT.hash.slice(0, 19)}...)`,
        });
      } else if (expT && actT && expT.hash !== actT.hash) {
        const changedFields: string[] = [];
        for (const f of PIN_MUTABLE_FIELDS) {
          if (expT.fields?.[f] !== undefined && actT.fields?.[f] !== undefined && expT.fields[f] !== actT.fields[f]) {
            changedFields.push(f);
          }
        }
        const fieldsList = changedFields.length > 0 ? changedFields : ['definition'];
        diffs.push({
          serverKey,
          kind: 'tool-changed',
          toolName,
          changedFields: fieldsList,
          detail: `drifted tool "${toolName}" [${fieldsList.join(', ')}] (${expT.hash.slice(0, 19)}... -> ${actT.hash.slice(0, 19)}...)`,
        });
      }
    }
  }
  return diffs;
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

export function loadVerifiedPinLockfile(
  pinFilePath: string,
  publicKeyPem?: string,
): { lockfile: PinLockfile; signed: boolean; keyId?: string } {
  if (!publicKeyPem) {
    return { lockfile: loadPinFile(pinFilePath), signed: false };
  }
  const parsed = readJsonFileClean(pinFilePath, '');
  if (!isDsseEnvelope(parsed)) {
    throw new PinFileError(
      `${pinFilePath} is an unsigned pin lockfile, not a DSSE envelope (refusing to bypass signature verification when a public key is specified)`,
    );
  }
  const verified = verifyDsseEnvelope(parsed, publicKeyPem);
  if (!verified.ok) {
    throw new PinFileError(`${verified.code}: ${verified.message}`);
  }
  return { lockfile: verified.lockfile, signed: true, keyId: verified.keyId };
}

export function verifyToolPins(
  pinFilePath: string,
  servers: LiveServerTools[],
  auditedConfigAbsPaths: string[],
  opts?: VerifyToolPinsOptions,
): { findings: Finding[]; verifiedServers: number; driftedServers: number; signedKeyId?: string } {
  const abs = path.resolve(pinFilePath);
  const loaded = loadVerifiedPinLockfile(abs, opts?.publicKeyPem);
  const lockfile = loaded.lockfile;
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

  return {
    findings,
    verifiedServers,
    driftedServers,
    ...(loaded.keyId ? { signedKeyId: loaded.keyId } : {}),
  };
}
