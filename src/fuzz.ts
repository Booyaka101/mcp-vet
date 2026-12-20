/**
 * Stateful negative-space protocol + `readOnlyHint: true` JSON Schema 2020-12
 * wire fuzzer (`mcp-vet probe --fuzz [--seed N]`).
 *
 * Generates deterministic, seeded wire-level test cases covering:
 *  - 2026-07-28 routing header mismatches (`Mcp-Method`, `Mcp-Name`, `MCP-Protocol-Version`)
 *  - Removed 2026-07-28 methods (`ping`, `logging/setLevel`, `resources/subscribe`,
 *    `resources/unsubscribe`, `tasks/list`, `tasks/result`, 2026-07-28 `initialize`)
 *    and removed `Mcp-Session-Id` header echoing
 *  - Stateful multi-step call sequences
 *  - JSON Schema 2020-12 boundary inputs strictly for `annotations.readOnlyHint === true`
 *    tools (never invoking tools without explicit `readOnlyHint: true` or with
 *    `destructiveHint: true`)
 *
 * Any failing sequence or tool payload is shrunk via `ddmin` (`src/ddmin.ts`)
 * into a minimal reproducible wire transcript.
 */
import { Finding, RuntimeRuleId, SpecVersion } from './types';
import { RUNTIME_RULES } from './rules';
import { isPlainObject } from './schema-dialect';
import { hashToolDefinition } from './pinning';
import { ddmin, shrinkJsonPayload } from './ddmin';

export const DEFAULT_FUZZ_SEED = 1337;
export const DEFAULT_FUZZ_CASES = 24;

export interface SeededRng {
  seed: number;
  /** Uniform float in [0, 1). */
  next(): number;
  /** Uniform integer in [min, max] inclusive. */
  int(min: number, max: number): number;
  /** Pick one item deterministically from a non-empty array. */
  pick<T>(items: readonly T[]): T;
  /** Return a deterministically shuffled copy of an array. */
  shuffle<T>(items: readonly T[]): T[];
}

/**
 * Mulberry32 deterministic PRNG so `--seed N` replays identical wire cases
 * across runs and platforms.
 */
export function createSeededRng(seed: number): SeededRng {
  const normalized = (Math.trunc(seed) >>> 0) || 1;
  let state = normalized;
  const next = (): number => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return {
    seed: Math.trunc(seed) >>> 0,
    next,
    int(min: number, max: number): number {
      if (max <= min) return min;
      return min + Math.floor(next() * (max - min + 1));
    },
    pick<T>(items: readonly T[]): T {
      return items[Math.floor(next() * items.length)];
    },
    shuffle<T>(items: readonly T[]): T[] {
      const copy = [...items];
      for (let i = copy.length - 1; i > 0; i--) {
        const j = Math.floor(next() * (i + 1));
        [copy[i], copy[j]] = [copy[j], copy[i]];
      }
      return copy;
    },
  };
}

// ---------------------------------------------------------------------------
// JSON Schema 2020-12 boundary value generator
// ---------------------------------------------------------------------------

export interface SchemaBoundaryCase {
  label: string;
  valid: boolean;
  value: unknown;
  reason: string;
}

type JsonSchemaObj = Record<string, unknown>;

function resolveJsonPointer(root: JsonSchemaObj, ref: string): JsonSchemaObj | null {
  if (!ref.startsWith('#/')) return null;
  const parts = ref
    .slice(2)
    .split('/')
    .map((p) => p.replace(/~1/g, '/').replace(/~0/g, '~'));
  let cur: unknown = root;
  for (const part of parts) {
    if (!isPlainObject(cur) || !(part in cur)) return null;
    cur = cur[part];
  }
  return isPlainObject(cur) ? cur : null;
}

function resolveSchemaNode(
  node: unknown,
  root: JsonSchemaObj,
  seenRefs: Set<string>,
): JsonSchemaObj | null {
  if (!isPlainObject(node)) return null;
  let current: JsonSchemaObj = node;
  while (typeof current.$ref === 'string') {
    const ref = current.$ref;
    if (seenRefs.has(ref)) return null;
    seenRefs.add(ref);
    const target = resolveJsonPointer(root, ref);
    if (!target) break;
    const { $ref: _ignored, ...rest } = current;
    current = { ...target, ...rest };
  }
  if (Array.isArray(current.allOf) && current.allOf.length > 0) {
    const merged: JsonSchemaObj = { ...current };
    delete merged.allOf;
    const mergedProps: Record<string, unknown> = isPlainObject(merged.properties)
      ? { ...merged.properties }
      : {};
    const mergedReq = new Set<string>(
      Array.isArray(merged.required)
        ? merged.required.filter((r): r is string => typeof r === 'string')
        : [],
    );
    for (const branch of current.allOf) {
      const sub = resolveSchemaNode(branch, root, new Set(seenRefs));
      if (!sub) continue;
      for (const [k, v] of Object.entries(sub)) {
        if (k === 'properties' && isPlainObject(v)) {
          Object.assign(mergedProps, v);
        } else if (k === 'required' && Array.isArray(v)) {
          for (const r of v) if (typeof r === 'string') mergedReq.add(r);
        } else if (!(k in merged)) {
          merged[k] = v;
        }
      }
    }
    if (Object.keys(mergedProps).length > 0) merged.properties = mergedProps;
    if (mergedReq.size > 0) merged.required = [...mergedReq];
    current = merged;
  }
  return current;
}

function primarySchemaType(schema: JsonSchemaObj): string {
  if (typeof schema.type === 'string') return schema.type;
  if (Array.isArray(schema.type)) {
    const nonNull = schema.type.find((t) => typeof t === 'string' && t !== 'null');
    if (typeof nonNull === 'string') return nonNull;
    if (typeof schema.type[0] === 'string') return schema.type[0];
  }
  if (isPlainObject(schema.properties) || Array.isArray(schema.required)) return 'object';
  if (Array.isArray(schema.prefixItems) || schema.items !== undefined) return 'array';
  if (
    typeof schema.minimum === 'number' ||
    typeof schema.maximum === 'number' ||
    typeof schema.exclusiveMinimum === 'number' ||
    typeof schema.exclusiveMaximum === 'number'
  ) {
    return 'number';
  }
  if (typeof schema.minLength === 'number' || typeof schema.maxLength === 'number') {
    return 'string';
  }
  return 'string';
}

function makeStringOfLength(len: number, ch = 'a'): string {
  const safeLen = Math.max(0, Math.min(256, len));
  return ch.repeat(safeLen);
}

function validStringForSchema(schema: JsonSchemaObj, rng: SeededRng): string {
  if (typeof schema.const === 'string') return schema.const;
  if (Array.isArray(schema.enum)) {
    const strEnum = schema.enum.filter((v): v is string => typeof v === 'string');
    if (strEnum.length > 0) return rng.pick(strEnum);
  }
  const fmt = typeof schema.format === 'string' ? schema.format : '';
  if (fmt === 'email') return 'fuzz@example.com';
  if (fmt === 'uri' || fmt === 'url') return 'https://example.com/mcp-vet-fuzz';
  if (fmt === 'date-time') return '2026-07-28T00:00:00Z';
  if (fmt === 'date') return '2026-07-28';
  if (fmt === 'uuid') return '00000000-0000-4000-8000-000000000000';
  if (fmt === 'ipv4') return '127.0.0.1';

  const minLen = typeof schema.minLength === 'number' && schema.minLength >= 0 ? Math.ceil(schema.minLength) : 0;
  const maxLen = typeof schema.maxLength === 'number' && schema.maxLength >= 0 ? Math.floor(schema.maxLength) : 64;
  const targetLen = Math.min(maxLen, Math.max(minLen, minLen > 0 ? minLen : 1));
  if (typeof schema.pattern === 'string') {
    const pat = schema.pattern;
    if (/^\^?\[0-9\]/.test(pat) || /^\^?\\d/.test(pat)) return makeStringOfLength(Math.max(1, targetLen), '7');
    if (/^\^?\[A-Z\]/.test(pat)) return makeStringOfLength(Math.max(1, targetLen), 'A');
  }
  return makeStringOfLength(targetLen, 'a');
}

function validNumberForSchema(schema: JsonSchemaObj, isInteger: boolean): number {
  let lo = -1000;
  let hi = 1000;
  if (typeof schema.minimum === 'number') lo = schema.minimum;
  if (typeof schema.exclusiveMinimum === 'number') {
    lo = isInteger ? Math.floor(schema.exclusiveMinimum) + 1 : schema.exclusiveMinimum + 0.5;
  }
  if (typeof schema.maximum === 'number') hi = schema.maximum;
  if (typeof schema.exclusiveMaximum === 'number') {
    hi = isInteger ? Math.ceil(schema.exclusiveMaximum) - 1 : schema.exclusiveMaximum - 0.5;
  }
  let val = lo > 0 ? lo : hi < 0 ? hi : Math.max(lo, Math.min(hi, 0));
  if (typeof schema.multipleOf === 'number' && schema.multipleOf > 0) {
    const step = schema.multipleOf;
    val = Math.ceil(lo / step) * step;
    if (val > hi) val = Math.floor(hi / step) * step;
  }
  return isInteger ? Math.round(val) : val;
}

function synthValidValue(
  node: unknown,
  root: JsonSchemaObj,
  rng: SeededRng,
  depth = 0,
): unknown {
  if (depth > 6) return null;
  const schema = resolveSchemaNode(node, root, new Set());
  if (!schema) return 'fuzz';

  if ('const' in schema) return schema.const;
  if (Array.isArray(schema.enum) && schema.enum.length > 0) return rng.pick(schema.enum);
  if (Array.isArray(schema.oneOf) && schema.oneOf.length > 0) {
    return synthValidValue(schema.oneOf[0], root, rng, depth + 1);
  }
  if (Array.isArray(schema.anyOf) && schema.anyOf.length > 0) {
    return synthValidValue(schema.anyOf[0], root, rng, depth + 1);
  }

  const kind = primarySchemaType(schema);
  switch (kind) {
    case 'null':
      return null;
    case 'boolean':
      return rng.next() < 0.5;
    case 'integer':
      return validNumberForSchema(schema, true);
    case 'number':
      return validNumberForSchema(schema, false);
    case 'string':
      return validStringForSchema(schema, rng);
    case 'array': {
      const out: unknown[] = [];
      const prefix = Array.isArray(schema.prefixItems) ? schema.prefixItems : [];
      for (const itemSchema of prefix) {
        out.push(synthValidValue(itemSchema, root, rng, depth + 1));
      }
      const minItems = typeof schema.minItems === 'number' && schema.minItems > 0 ? Math.ceil(schema.minItems) : 0;
      const itemSchema = schema.items;
      while (out.length < minItems) {
        const idx = out.length;
        if (isPlainObject(itemSchema) && primarySchemaType(itemSchema) === 'string' && schema.uniqueItems) {
          out.push(`item-${idx}`);
        } else if (isPlainObject(itemSchema) && (primarySchemaType(itemSchema) === 'integer' || primarySchemaType(itemSchema) === 'number') && schema.uniqueItems) {
          const base = validNumberForSchema(itemSchema, true);
          out.push(base + idx);
        } else {
          out.push(itemSchema !== undefined ? synthValidValue(itemSchema, root, rng, depth + 1) : `item-${idx}`);
        }
      }
      return out;
    }
    case 'object': {
      const obj: Record<string, unknown> = {};
      const props = isPlainObject(schema.properties) ? schema.properties : {};
      const required = Array.isArray(schema.required)
        ? schema.required.filter((r): r is string => typeof r === 'string')
        : [];
      for (const reqKey of required) {
        obj[reqKey] = reqKey in props ? synthValidValue(props[reqKey], root, rng, depth + 1) : 'fuzz';
      }
      const minProps = typeof schema.minProperties === 'number' ? Math.ceil(schema.minProperties) : 0;
      for (const [k, propSchema] of Object.entries(props)) {
        if (k in obj) continue;
        if (Object.keys(obj).length < minProps) {
          obj[k] = synthValidValue(propSchema, root, rng, depth + 1);
        }
      }
      return obj;
    }
    default:
      return 'fuzz';
  }
}

function invalidVariantsForProperty(
  propName: string,
  node: unknown,
  root: JsonSchemaObj,
  rng: SeededRng,
): { label: string; value: unknown; reason: string }[] {
  const schema = resolveSchemaNode(node, root, new Set());
  if (!schema) return [];
  const out: { label: string; value: unknown; reason: string }[] = [];

  if ('const' in schema) {
    out.push({
      label: `${propName}:const-mismatch`,
      value: schema.const === '__invalid_const__' ? 999999 : '__invalid_const__',
      reason: `property "${propName}" violates const constraint`,
    });
    return out;
  }
  if (Array.isArray(schema.enum) && schema.enum.length > 0) {
    out.push({
      label: `${propName}:enum-outside`,
      value: '__mcp_vet_invalid_enum_value__',
      reason: `property "${propName}" is not in enum`,
    });
    return out;
  }

  const kind = primarySchemaType(schema);
  if (kind === 'string') {
    out.push({
      label: `${propName}:wrong-type-number`,
      value: 42,
      reason: `property "${propName}" expects string, got number`,
    });
    if (typeof schema.minLength === 'number' && schema.minLength > 0) {
      out.push({
        label: `${propName}:below-minLength`,
        value: makeStringOfLength(Math.floor(schema.minLength) - 1, 'x'),
        reason: `property "${propName}" shorter than minLength=${schema.minLength}`,
      });
    }
    if (typeof schema.maxLength === 'number' && schema.maxLength >= 0 && schema.maxLength < 512) {
      out.push({
        label: `${propName}:above-maxLength`,
        value: makeStringOfLength(Math.floor(schema.maxLength) + 1, 'z'),
        reason: `property "${propName}" longer than maxLength=${schema.maxLength}`,
      });
    }
    if (typeof schema.pattern === 'string') {
      out.push({
        label: `${propName}:pattern-mismatch`,
        value: '!!!___INVALID_PATTERN___!!!',
        reason: `property "${propName}" violates pattern ${schema.pattern}`,
      });
    }
  } else if (kind === 'integer' || kind === 'number') {
    out.push({
      label: `${propName}:wrong-type-string`,
      value: 'not-a-number',
      reason: `property "${propName}" expects ${kind}, got string`,
    });
    if (kind === 'integer') {
      out.push({
        label: `${propName}:non-integer-float`,
        value: validNumberForSchema(schema, true) + 0.5,
        reason: `property "${propName}" expects integer, got float`,
      });
    }
    if (typeof schema.minimum === 'number') {
      out.push({
        label: `${propName}:below-minimum`,
        value: schema.minimum - 1,
        reason: `property "${propName}" below minimum=${schema.minimum}`,
      });
    }
    if (typeof schema.exclusiveMinimum === 'number') {
      out.push({
        label: `${propName}:at-exclusiveMinimum`,
        value: schema.exclusiveMinimum,
        reason: `property "${propName}" equals exclusiveMinimum=${schema.exclusiveMinimum}`,
      });
    }
    if (typeof schema.maximum === 'number') {
      out.push({
        label: `${propName}:above-maximum`,
        value: schema.maximum + 1,
        reason: `property "${propName}" exceeds maximum=${schema.maximum}`,
      });
    }
    if (typeof schema.exclusiveMaximum === 'number') {
      out.push({
        label: `${propName}:at-exclusiveMaximum`,
        value: schema.exclusiveMaximum,
        reason: `property "${propName}" equals exclusiveMaximum=${schema.exclusiveMaximum}`,
      });
    }
    if (typeof schema.multipleOf === 'number' && schema.multipleOf > 1) {
      out.push({
        label: `${propName}:not-multipleOf`,
        value: validNumberForSchema(schema, false) + schema.multipleOf / 3,
        reason: `property "${propName}" violates multipleOf=${schema.multipleOf}`,
      });
    }
  } else if (kind === 'boolean') {
    out.push({
      label: `${propName}:wrong-type-string-bool`,
      value: 'true',
      reason: `property "${propName}" expects boolean, got string`,
    });
  } else if (kind === 'array') {
    out.push({
      label: `${propName}:wrong-type-object`,
      value: { not: 'an-array' },
      reason: `property "${propName}" expects array, got object`,
    });
    if (typeof schema.minItems === 'number' && schema.minItems > 0) {
      out.push({
        label: `${propName}:below-minItems`,
        value: [],
        reason: `property "${propName}" has fewer than minItems=${schema.minItems}`,
      });
    }
    if (typeof schema.maxItems === 'number' && schema.maxItems >= 0 && schema.maxItems < 32) {
      const over: unknown[] = [];
      for (let i = 0; i <= Math.floor(schema.maxItems); i++) {
        over.push(
          schema.items !== undefined
            ? synthValidValue(schema.items, root, rng, 1)
            : `extra-${i}`,
        );
      }
      out.push({
        label: `${propName}:above-maxItems`,
        value: over,
        reason: `property "${propName}" exceeds maxItems=${schema.maxItems}`,
      });
    }
    if (schema.uniqueItems === true) {
      const sample = schema.items !== undefined ? synthValidValue(schema.items, root, rng, 1) : 'dup';
      out.push({
        label: `${propName}:duplicate-uniqueItems`,
        value: [sample, sample],
        reason: `property "${propName}" violates uniqueItems=true`,
      });
    }
    if (Array.isArray(schema.prefixItems) && schema.prefixItems.length > 0) {
      const first = resolveSchemaNode(schema.prefixItems[0], root, new Set());
      const firstType = first ? primarySchemaType(first) : 'string';
      const badElem = firstType === 'number' || firstType === 'integer' ? 'not-number' : 99999;
      out.push({
        label: `${propName}:prefixItems-tuple-mismatch`,
        value: [badElem],
        reason: `property "${propName}" violates JSON Schema 2020-12 prefixItems[0] type`,
      });
    }
  } else if (kind === 'object') {
    out.push({
      label: `${propName}:wrong-type-array`,
      value: ['not-an-object'],
      reason: `property "${propName}" expects object, got array`,
    });
  }

  return out;
}

/**
 * Deterministically generate valid and invalid JSON Schema 2020-12 boundary
 * argument objects for a tool's `inputSchema`.
 */
export function generateSchemaBoundaryInputs(
  rawSchema: unknown,
  rng: SeededRng,
  maxCases = 10,
): SchemaBoundaryCase[] {
  const root: JsonSchemaObj = isPlainObject(rawSchema) ? rawSchema : { type: 'object' };
  const schema = resolveSchemaNode(root, root, new Set()) ?? { type: 'object' };
  const props = isPlainObject(schema.properties) ? schema.properties : {};
  const propNames = Object.keys(props).sort();
  const required = Array.isArray(schema.required)
    ? schema.required.filter((r): r is string => typeof r === 'string')
    : [];

  const cases: SchemaBoundaryCase[] = [];
  const baseValid = synthValidValue(schema, root, rng, 0);
  const baseObj: Record<string, unknown> = isPlainObject(baseValid) ? baseValid : {};

  // Valid minimal boundary case (required fields only at exact boundary values)
  cases.push({
    label: 'valid-minimal-boundary',
    valid: true,
    value: { ...baseObj },
    reason: 'valid boundary arguments satisfying required properties',
  });

  // Valid full boundary case (all declared properties populated)
  if (propNames.length > Object.keys(baseObj).length) {
    const fullObj: Record<string, unknown> = { ...baseObj };
    for (const key of propNames) {
      if (!(key in fullObj)) {
        fullObj[key] = synthValidValue(props[key], root, rng, 1);
      }
    }
    cases.push({
      label: 'valid-full-boundary',
      valid: true,
      value: fullObj,
      reason: 'valid boundary arguments populating all declared properties',
    });
  }

  // Invalid cases: missing required fields
  for (const reqKey of rng.shuffle(required)) {
    const missing = { ...baseObj };
    delete missing[reqKey];
    cases.push({
      label: `missing-required:${reqKey}`,
      valid: false,
      value: missing,
      reason: `omits required property "${reqKey}"`,
    });
  }

  // Invalid case: additionalProperties: false violation
  if (schema.additionalProperties === false) {
    cases.push({
      label: 'additionalProperties-rejected',
      valid: false,
      value: { ...baseObj, __mcp_vet_unexpected_prop__: 'fuzz' },
      reason: 'adds undeclared property while additionalProperties is false',
    });
  }

  // Invalid case: dependentRequired violation (JSON Schema 2020-12)
  if (isPlainObject(schema.dependentRequired)) {
    for (const [trigger, deps] of Object.entries(schema.dependentRequired)) {
      if (!Array.isArray(deps) || deps.length === 0) continue;
      const obj = { ...baseObj };
      obj[trigger] = trigger in props ? synthValidValue(props[trigger], root, rng, 1) : 'present';
      for (const d of deps) if (typeof d === 'string') delete obj[d];
      cases.push({
        label: `dependentRequired:${trigger}`,
        valid: false,
        value: obj,
        reason: `sets "${trigger}" without dependentRequired key(s) ${deps.join(', ')}`,
      });
    }
  }

  // Invalid cases: per-property schema boundary violations
  const propMutations: SchemaBoundaryCase[] = [];
  for (const key of rng.shuffle(propNames)) {
    const variants = invalidVariantsForProperty(key, props[key], root, rng);
    for (const v of variants) {
      propMutations.push({
        label: v.label,
        valid: false,
        value: { ...baseObj, [key]: v.value },
        reason: v.reason,
      });
    }
  }
  for (const m of rng.shuffle(propMutations)) {
    cases.push(m);
  }

  return cases.slice(0, Math.max(1, maxCases));
}

// ---------------------------------------------------------------------------
// Wire fuzzer types & execution
// ---------------------------------------------------------------------------

export interface FuzzRpcResponse {
  result?: any;
  error?: { code?: number; message?: string };
  httpStatus?: number;
  responseSessionId?: string;
}

export interface FuzzConnection {
  request(
    method: string,
    params: unknown,
    timeoutMs: number,
    extraHeaders?: Record<string, string | null>,
  ): Promise<FuzzRpcResponse>;
  notify(method: string, params: unknown): Promise<void>;
  close(): void;
}

export type FuzzStepExpectation =
  | 'reject-protocol'
  | 'no-session-mint'
  | 'reject-schema'
  | 'valid-readonly'
  | 'benign';

export interface FuzzWireStep {
  method: string;
  params: unknown;
  headers?: Record<string, string | null>;
  label: string;
  expectation: FuzzStepExpectation;
}

export interface FuzzTranscriptEntry {
  step: number;
  label: string;
  method: string;
  params: unknown;
  headers?: Record<string, string | null>;
  outcome: 'result' | 'error' | 'isError' | 'crash' | 'timeout' | 'http-5xx';
  errorCode?: number;
  httpStatus?: number;
  responseSessionId?: string;
  detail?: string;
}

export type FuzzRuleId =
  | 'fuzz-protocol-accepted'
  | 'fuzz-server-crash'
  | 'fuzz-readonly-mutation'
  | 'fuzz-schema-boundary';

export interface FuzzFailure {
  ruleId: FuzzRuleId;
  category: string;
  summary: string;
  seed: number;
  originalSteps: number;
  shrunkSteps: number;
  ddminEvaluations: number;
  payloadShrunk: boolean;
  transcript: FuzzTranscriptEntry[];
}

export interface FuzzReport {
  seed: number;
  casesRun: number;
  readOnlyToolsTested: string[];
  skippedNonReadOnlyTools: number;
  failures: FuzzFailure[];
}

export interface WireFuzzerInput {
  targetLabel: string;
  transport: 'stdio' | 'http';
  specVersion: SpecVersion;
  timeoutMs: number;
  seed: number;
  maxCases: number;
  tools: unknown[];
  statelessMeta: Record<string, unknown>;
  clientInfo: { name: string; version: string };
  openConnection: (specVersion: SpecVersion) => FuzzConnection;
}

interface FuzzCaseSpec {
  id: string;
  steps: FuzzWireStep[];
}

interface SequenceExecution {
  failed: boolean;
  ruleId?: FuzzRuleId;
  category?: string;
  signature?: string;
  summary?: string;
  transcript: FuzzTranscriptEntry[];
  timedOut?: boolean;
}

const REMOVED_2026_METHODS: { method: string; params: Record<string, unknown>; label: string }[] = [
  { method: 'ping', params: {}, label: 'removed-method:ping' },
  { method: 'logging/setLevel', params: { level: 'debug' }, label: 'removed-method:logging/setLevel' },
  {
    method: 'resources/subscribe',
    params: { uri: 'mcp-vet://fuzz/subscription' },
    label: 'removed-method:resources/subscribe',
  },
  {
    method: 'resources/unsubscribe',
    params: { uri: 'mcp-vet://fuzz/subscription' },
    label: 'removed-method:resources/unsubscribe',
  },
  { method: 'tasks/list', params: {}, label: 'removed-method:tasks/list' },
  { method: 'tasks/result', params: { taskId: 'fuzz-task-0' }, label: 'removed-method:tasks/result' },
];

export function isReadOnlyTool(tool: unknown): tool is Record<string, unknown> & { name: string } {
  if (!isPlainObject(tool) || typeof tool.name !== 'string' || !tool.name) return false;
  if (!isPlainObject(tool.annotations)) return false;
  return tool.annotations.readOnlyHint === true && tool.annotations.destructiveHint !== true;
}

function snapshotToolInventory(tools: unknown[]): Map<string, string> {
  const map = new Map<string, string>();
  for (const t of tools) {
    const h = hashToolDefinition(t);
    map.set(h.name, h.hash);
  }
  return map;
}

function diffInventory(
  baseline: Map<string, string>,
  current: Map<string, string>,
): string | null {
  const diffs: string[] = [];
  for (const [name, hash] of current.entries()) {
    const prev = baseline.get(name);
    if (!prev) diffs.push(`added tool "${name}"`);
    else if (prev !== hash) diffs.push(`mutated tool "${name}"`);
  }
  for (const name of baseline.keys()) {
    if (!current.has(name)) diffs.push(`removed tool "${name}"`);
  }
  return diffs.length > 0 ? diffs.join('; ') : null;
}

function compactJson(val: unknown, maxLen = 140): string {
  let raw: string;
  try {
    raw = JSON.stringify(val);
  } catch {
    raw = String(val);
  }
  if (raw.length <= maxLen) return raw;
  return `${raw.slice(0, maxLen - 3)}...`;
}

export function formatWireTranscript(
  failure: Pick<FuzzFailure, 'seed' | 'originalSteps' | 'shrunkSteps' | 'payloadShrunk' | 'transcript' | 'summary'>,
): string {
  const shrinkInfo =
    failure.shrunkSteps < failure.originalSteps || failure.payloadShrunk
      ? `shrunk ${failure.originalSteps}->${failure.shrunkSteps} step(s)${failure.payloadShrunk ? ' + payload minimized' : ''}`
      : `${failure.shrunkSteps} step(s)`;
  const lines = [`seed=${failure.seed} · ${shrinkInfo} · ${failure.summary}`];
  for (const entry of failure.transcript) {
    const hdr =
      entry.headers && Object.keys(entry.headers).length > 0
        ? ` headers=${compactJson(entry.headers, 90)}`
        : '';
    const status =
      entry.httpStatus !== undefined
        ? ` http=${entry.httpStatus}`
        : entry.errorCode !== undefined
          ? ` code=${entry.errorCode}`
          : '';
    const detail = entry.detail ? ` (${entry.detail})` : '';
    lines.push(
      `  [${entry.step}] ${entry.method}${hdr} params=${compactJson(entry.params, 110)} -> ${entry.outcome}${status}${detail}`,
    );
  }
  return lines.join('\n');
}

function fuzzFinding(
  ruleId: RuntimeRuleId,
  targetLabel: string,
  failure: FuzzFailure,
): Finding {
  const rule = RUNTIME_RULES[ruleId];
  return {
    file: targetLabel,
    line: 1,
    patternId: rule.id,
    patternLabel: rule.label,
    severity: rule.severity,
    confidence: 'high',
    explanation: rule.explanation,
    docUrl: rule.docUrl,
    before: formatWireTranscript(failure),
    after: rule.after,
  };
}

function withMeta(
  specVersion: SpecVersion,
  params: Record<string, unknown>,
  meta: Record<string, unknown>,
): Record<string, unknown> {
  return specVersion === '2026-07-28' ? { ...params, _meta: meta } : { ...params };
}

function buildFuzzCases(
  input: WireFuzzerInput,
  rng: SeededRng,
  readOnlyTools: (Record<string, unknown> & { name: string })[],
): FuzzCaseSpec[] {
  const cases: FuzzCaseSpec[] = [];
  const is2026 = input.specVersion === '2026-07-28';
  const isHttp = input.transport === 'http';
  const meta = input.statelessMeta;

  // 1. 2026-07-28 HTTP routing header mismatches (Mcp-Method / Mcp-Name / MCP-Protocol-Version)
  if (is2026 && isHttp) {
    const wrongMethods = rng.shuffle(['prompts/list', 'resources/list', 'server/discover', 'tools/call']);
    cases.push({
      id: 'header-mismatch-mcp-method',
      steps: [
        {
          label: `mcp-method-mismatch:${wrongMethods[0]}`,
          method: 'tools/list',
          params: withMeta('2026-07-28', {}, meta),
          headers: { 'mcp-method': wrongMethods[0] },
          expectation: 'reject-protocol',
        },
      ],
    });
    cases.push({
      id: 'header-unexpected-mcp-name-on-list',
      steps: [
        {
          label: 'unexpected-mcp-name:tools/list',
          method: 'tools/list',
          params: withMeta('2026-07-28', {}, meta),
          headers: { 'mcp-name': 'tools/list' },
          expectation: 'reject-protocol',
        },
      ],
    });
    cases.push({
      id: 'header-mismatch-mcp-name-resource',
      steps: [
        {
          label: 'mcp-name-mismatch:resources/read',
          method: 'resources/read',
          params: withMeta('2026-07-28', { uri: 'mcp-vet://fuzz/actual-uri' }, meta),
          headers: { 'mcp-name': 'mcp-vet://fuzz/different-uri' },
          expectation: 'reject-protocol',
        },
      ],
    });
    cases.push({
      id: 'header-mismatch-protocol-version',
      steps: [
        {
          label: 'mcp-protocol-version-mismatch',
          method: 'tools/list',
          params: withMeta('2026-07-28', {}, meta),
          headers: { 'mcp-protocol-version': '2099-01-01' },
          expectation: 'reject-protocol',
        },
      ],
    });

    if (readOnlyTools.length > 0) {
      const tool = rng.pick(readOnlyTools);
      const validCases = generateSchemaBoundaryInputs(tool.inputSchema, rng, 2);
      const validArgs = isPlainObject(validCases[0]?.value) ? validCases[0].value : {};
      cases.push({
        id: `header-mismatch-mcp-name-tool:${tool.name}`,
        steps: [
          {
            label: `mcp-name-mismatch:tools/call:${tool.name}`,
            method: 'tools/call',
            params: withMeta('2026-07-28', { name: tool.name, arguments: validArgs }, meta),
            headers: { 'mcp-name': `${tool.name}_mismatched_${rng.int(10, 99)}` },
            expectation: 'reject-protocol',
          },
        ],
      });
      cases.push({
        id: `header-missing-mcp-name-tool:${tool.name}`,
        steps: [
          {
            label: `mcp-name-omitted:tools/call:${tool.name}`,
            method: 'tools/call',
            params: withMeta('2026-07-28', { name: tool.name, arguments: validArgs }, meta),
            headers: { 'mcp-name': null },
            expectation: 'reject-protocol',
          },
        ],
      });
    }

    // Removed 2026-07-28 Mcp-Session-Id header check
    cases.push({
      id: 'removed-session-header-2026',
      steps: [
        {
          label: 'stale-mcp-session-id',
          method: 'tools/list',
          params: withMeta('2026-07-28', {}, meta),
          headers: { 'mcp-session-id': `fuzz-stale-session-${rng.seed}` },
          expectation: 'no-session-mint',
        },
      ],
    });
  }

  // 2. Removed 2026-07-28 methods (HTTP and stdio)
  if (is2026) {
    for (const removed of rng.shuffle(REMOVED_2026_METHODS)) {
      cases.push({
        id: removed.label,
        steps: [
          {
            label: removed.label,
            method: removed.method,
            params: withMeta('2026-07-28', removed.params, meta),
            expectation: 'reject-protocol',
          },
        ],
      });
    }
    cases.push({
      id: 'removed-method:initialize-with-2026-version',
      steps: [
        {
          label: 'initialize-with-2026-07-28',
          method: 'initialize',
          params: withMeta(
            '2026-07-28',
            { protocolVersion: '2026-07-28', capabilities: {}, clientInfo: input.clientInfo },
            meta,
          ),
          expectation: 'reject-protocol',
        },
      ],
    });
  }

  // 3. Read-only tool JSON Schema 2020-12 boundary fuzzing
  for (const tool of readOnlyTools) {
    const boundaries = generateSchemaBoundaryInputs(tool.inputSchema, rng, 6);
    for (const bc of boundaries) {
      cases.push({
        id: `schema:${tool.name}:${bc.label}`,
        steps: [
          {
            label: `tools/call:${tool.name}:${bc.label}`,
            method: 'tools/call',
            params: withMeta(
              input.specVersion,
              { name: tool.name, arguments: bc.value },
              meta,
            ),
            expectation: bc.valid ? 'valid-readonly' : 'reject-schema',
          },
        ],
      });
    }
  }

  // 4. Stateful multi-step negative-space call sequences (exercising ddmin sequence shrinking)
  const warmupSteps: FuzzWireStep[] = [
    {
      label: 'warmup:tools/list',
      method: 'tools/list',
      params: withMeta(input.specVersion, {}, meta),
      expectation: 'benign',
    },
    ...(is2026
      ? [
          {
            label: 'warmup:server/discover',
            method: 'server/discover',
            params: withMeta('2026-07-28', {}, meta),
            expectation: 'benign' as const,
          },
        ]
      : []),
  ];

  if (is2026) {
    const removedA = rng.pick(REMOVED_2026_METHODS);
    const removedB = rng.pick(REMOVED_2026_METHODS);
    const seqSteps: FuzzWireStep[] = [
      ...warmupSteps,
      {
        label: removedA.label,
        method: removedA.method,
        params: withMeta('2026-07-28', removedA.params, meta),
        expectation: 'reject-protocol',
      },
      {
        label: 'post-removed:tools/list',
        method: 'tools/list',
        params: withMeta('2026-07-28', {}, meta),
        expectation: 'benign',
      },
    ];
    cases.push({ id: `stateful-seq:removed-then-list:${removedA.method}`, steps: seqSteps });

    if (readOnlyTools.length > 0) {
      const tool = rng.pick(readOnlyTools);
      const validBoundary = generateSchemaBoundaryInputs(tool.inputSchema, rng, 1)[0];
      const validArgs = isPlainObject(validBoundary?.value) ? validBoundary.value : {};
      cases.push({
        id: `stateful-seq:removed-then-readonly:${tool.name}`,
        steps: [
          warmupSteps[0],
          {
            label: removedB.label,
            method: removedB.method,
            params: withMeta('2026-07-28', removedB.params, meta),
            expectation: 'benign',
          },
          {
            label: `tools/call:${tool.name}:after-removed`,
            method: 'tools/call',
            params: withMeta('2026-07-28', { name: tool.name, arguments: validArgs }, meta),
            expectation: 'valid-readonly',
          },
        ],
      });
    }
  } else if (readOnlyTools.length > 0) {
    const tool = rng.pick(readOnlyTools);
    const validBoundary = generateSchemaBoundaryInputs(tool.inputSchema, rng, 1)[0];
    const validArgs = isPlainObject(validBoundary?.value) ? validBoundary.value : {};
    cases.push({
      id: `stateful-seq:list-then-readonly:${tool.name}`,
      steps: [
        warmupSteps[0],
        {
          label: `tools/call:${tool.name}:stateful`,
          method: 'tools/call',
          params: withMeta(input.specVersion, { name: tool.name, arguments: validArgs }, meta),
          expectation: 'valid-readonly',
        },
        {
          label: `tools/call:${tool.name}:repeat`,
          method: 'tools/call',
          params: withMeta(input.specVersion, { name: tool.name, arguments: validArgs }, meta),
          expectation: 'valid-readonly',
        },
      ],
    });
  }

  // Malformed params negative-space probe (must return JSON-RPC error, never crash)
  cases.push({
    id: 'malformed-params:tools-call-null-args',
    steps: [
      warmupSteps[0],
      {
        label: 'malformed:tools/call:missing-name',
        method: 'tools/call',
        params: withMeta(input.specVersion, { arguments: null }, meta),
        expectation: 'reject-protocol',
      },
    ],
  });

  return cases.slice(0, Math.max(1, input.maxCases));
}

async function executeFuzzSequence(
  steps: readonly FuzzWireStep[],
  input: WireFuzzerInput,
  baselineInventory: Map<string, string>,
  stepTimeoutMs: number,
): Promise<SequenceExecution> {
  const conn = input.openConnection(input.specVersion);
  const transcript: FuzzTranscriptEntry[] = [];
  let calledReadOnlyTool = false;

  try {
    if (input.specVersion === '2025-11-25') {
      const init = await conn.request(
        'initialize',
        { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: input.clientInfo },
        stepTimeoutMs,
      );
      if (init.error) {
        return {
          failed: true,
          ruleId: 'fuzz-server-crash',
          category: 'init-failed',
          signature: 'fuzz-server-crash:init-failed',
          summary: `initialize failed during fuzz sequence (${init.error.code ?? '?'} ${init.error.message ?? ''})`,
          transcript,
        };
      }
      await conn.notify('notifications/initialized', {});
    }

    for (let i = 0; i < steps.length; i++) {
      const step = steps[i];
      if (step.method === 'tools/call' && (step.expectation === 'valid-readonly' || step.expectation === 'reject-schema')) {
        calledReadOnlyTool = true;
      }

      let resp: FuzzRpcResponse;
      try {
        resp = await conn.request(step.method, step.params, stepTimeoutMs, step.headers);
      } catch (err) {
        const msg = (err as Error).message || String(err);
        const isTimeout = /within \d+ ms|timeout/i.test(msg);
        transcript.push({
          step: i + 1,
          label: step.label,
          method: step.method,
          params: step.params,
          ...(step.headers ? { headers: step.headers } : {}),
          outcome: isTimeout ? 'timeout' : 'crash',
          detail: msg,
        });
        const cat = isTimeout ? `timeout:${step.label}` : `crash:${step.label}`;
        return {
          failed: true,
          ruleId: 'fuzz-server-crash',
          category: cat,
          signature: `fuzz-server-crash:${cat}`,
          summary: isTimeout
            ? `server hung on ${step.method} (${step.label}): ${msg}`
            : `server crashed or dropped connection on ${step.method} (${step.label}): ${msg}`,
          transcript,
          timedOut: isTimeout,
        };
      }

      // HTTP 5xx is always a server crash/unhandled error regardless of expectation.
      if (resp.httpStatus !== undefined && resp.httpStatus >= 500) {
        transcript.push({
          step: i + 1,
          label: step.label,
          method: step.method,
          params: step.params,
          ...(step.headers ? { headers: step.headers } : {}),
          outcome: 'http-5xx',
          httpStatus: resp.httpStatus,
          detail: resp.error?.message,
        });
        const cat = `http-5xx:${step.label}`;
        return {
          failed: true,
          ruleId: 'fuzz-server-crash',
          category: cat,
          signature: `fuzz-server-crash:${cat}`,
          summary: `server returned HTTP ${resp.httpStatus} on ${step.method} (${step.label})`,
          transcript,
        };
      }

      // Check removed Mcp-Session-Id response header under 2026-07-28.
      if (input.specVersion === '2026-07-28' && resp.responseSessionId) {
        transcript.push({
          step: i + 1,
          label: step.label,
          method: step.method,
          params: step.params,
          ...(step.headers ? { headers: step.headers } : {}),
          outcome: resp.error ? 'error' : 'result',
          ...(resp.error?.code !== undefined ? { errorCode: resp.error.code } : {}),
          responseSessionId: resp.responseSessionId,
          detail: `returned removed Mcp-Session-Id header "${resp.responseSessionId}"`,
        });
        return {
          failed: true,
          ruleId: 'fuzz-protocol-accepted',
          category: 'session-header-minted',
          signature: 'fuzz-protocol-accepted:session-header-minted',
          summary: `server minted/echoed removed Mcp-Session-Id header under 2026-07-28 on ${step.method}`,
          transcript,
        };
      }

      const isToolError = !resp.error && isPlainObject(resp.result) && resp.result.isError === true;
      transcript.push({
        step: i + 1,
        label: step.label,
        method: step.method,
        params: step.params,
        ...(step.headers ? { headers: step.headers } : {}),
        outcome: resp.error ? 'error' : isToolError ? 'isError' : 'result',
        ...(resp.error?.code !== undefined ? { errorCode: resp.error.code } : {}),
        ...(resp.httpStatus !== undefined ? { httpStatus: resp.httpStatus } : {}),
        ...(resp.error?.message ? { detail: resp.error.message.slice(0, 120) } : {}),
      });

      if (step.expectation === 'reject-protocol' && !resp.error) {
        const cat = `accepted:${step.label}`;
        return {
          failed: true,
          ruleId: 'fuzz-protocol-accepted',
          category: cat,
          signature: `fuzz-protocol-accepted:${cat}`,
          summary: `server silently accepted invalid protocol state (${step.label}) without JSON-RPC error`,
          transcript,
        };
      }

      if (step.expectation === 'reject-schema' && !resp.error && !isToolError) {
        const cat = `schema-accepted:${step.label}`;
        return {
          failed: true,
          ruleId: 'fuzz-schema-boundary',
          category: cat,
          signature: `fuzz-schema-boundary:${cat}`,
          summary: `readOnlyHint tool silently accepted schema-invalid boundary input (${step.label})`,
          transcript,
        };
      }
    }

    // Verify read-only invariant: calling readOnlyHint: true tools must never
    // mutate the server's advertised tool inventory.
    if (calledReadOnlyTool && baselineInventory.size > 0) {
      let checkResp: FuzzRpcResponse;
      try {
        checkResp = await conn.request(
          'tools/list',
          withMeta(input.specVersion, {}, input.statelessMeta),
          stepTimeoutMs,
        );
      } catch (err) {
        const msg = (err as Error).message || String(err);
        transcript.push({
          step: steps.length + 1,
          label: 'invariant:tools/list',
          method: 'tools/list',
          params: withMeta(input.specVersion, {}, input.statelessMeta),
          outcome: 'crash',
          detail: msg,
        });
        return {
          failed: true,
          ruleId: 'fuzz-readonly-mutation',
          category: 'post-readonly-list-failed',
          signature: 'fuzz-readonly-mutation:post-readonly-list-failed',
          summary: `tools/list failed after readOnlyHint tool call: ${msg}`,
          transcript,
        };
      }
      if (checkResp.error || !Array.isArray(checkResp.result?.tools)) {
        transcript.push({
          step: steps.length + 1,
          label: 'invariant:tools/list',
          method: 'tools/list',
          params: withMeta(input.specVersion, {}, input.statelessMeta),
          outcome: 'error',
          ...(checkResp.error?.code !== undefined ? { errorCode: checkResp.error.code } : {}),
          detail: checkResp.error?.message ?? 'missing tools array',
        });
        return {
          failed: true,
          ruleId: 'fuzz-readonly-mutation',
          category: 'post-readonly-list-invalid',
          signature: 'fuzz-readonly-mutation:post-readonly-list-invalid',
          summary: 'tools/list broke after readOnlyHint tool invocation',
          transcript,
        };
      }
      const after = snapshotToolInventory(checkResp.result.tools);
      const diff = diffInventory(baselineInventory, after);
      if (diff) {
        transcript.push({
          step: steps.length + 1,
          label: 'invariant:tools/list',
          method: 'tools/list',
          params: withMeta(input.specVersion, {}, input.statelessMeta),
          outcome: 'result',
          detail: `inventory drifted: ${diff}`,
        });
        return {
          failed: true,
          ruleId: 'fuzz-readonly-mutation',
          category: `inventory-mutated:${diff}`,
          signature: `fuzz-readonly-mutation:${diff}`,
          summary: `readOnlyHint tool mutated server tool inventory (${diff})`,
          transcript,
        };
      }
    }

    return { failed: false, transcript };
  } finally {
    conn.close();
  }
}

/**
 * Run the deterministic seeded wire fuzzer against an MCP server and shrink
 * any discovered failures with `ddmin` into minimal reproducible transcripts.
 */
export async function runWireFuzzer(
  input: WireFuzzerInput,
): Promise<{ report: FuzzReport; findings: Finding[]; notes: string[] }> {
  const rng = createSeededRng(input.seed);
  const readOnlyTools = input.tools.filter(isReadOnlyTool);
  const skippedNonReadOnlyTools = Math.max(0, input.tools.length - readOnlyTools.length);
  const baselineInventory = snapshotToolInventory(input.tools);
  const stepTimeoutMs = Math.min(input.timeoutMs, 1500);

  const cases = buildFuzzCases(input, rng, readOnlyTools);
  const seenSignatures = new Set<string>();
  const failures: FuzzFailure[] = [];
  const findings: Finding[] = [];
  const notes: string[] = [];

  notes.push(
    `fuzz: seed=${input.seed}, running ${cases.length} negative-space wire case(s) (${readOnlyTools.length} readOnlyHint tool(s), ${skippedNonReadOnlyTools} non-readOnly tool(s) skipped)`,
  );

  for (const fc of cases) {
    const initial = await executeFuzzSequence(fc.steps, input, baselineInventory, stepTimeoutMs);
    if (!initial.failed || !initial.ruleId || !initial.signature || !initial.summary) continue;
    if (seenSignatures.has(initial.signature)) continue;
    seenSignatures.add(initial.signature);

    let shrunkSteps = [...fc.steps];
    let ddminEvaluations = 0;
    let payloadShrunk = false;
    let finalExec = initial;

    // 1. Shrink multi-step sequences with ddmin to isolate minimal reproducing steps.
    if (shrunkSteps.length > 1) {
      const seqBudget = initial.timedOut ? 8 : 24;
      const seqShrink = await ddmin(
        shrunkSteps,
        async (cand) => {
          const res = await executeFuzzSequence(cand, input, baselineInventory, stepTimeoutMs);
          return res.failed && res.signature === initial.signature;
        },
        { maxEvaluations: seqBudget, allowEmpty: false },
      );
      ddminEvaluations += seqShrink.evaluations;
      if (seqShrink.reduced) {
        shrunkSteps = seqShrink.minimal;
        finalExec = await executeFuzzSequence(shrunkSteps, input, baselineInventory, stepTimeoutMs);
      }
    }

    // 2. If the failing step is a tools/call with a multi-key or large payload,
    // shrink its `arguments` object with ddmin too.
    const lastIdx = shrunkSteps.length - 1;
    const lastStep = shrunkSteps[lastIdx];
    if (
      lastStep &&
      lastStep.method === 'tools/call' &&
      isPlainObject(lastStep.params) &&
      isPlainObject(lastStep.params.arguments)
    ) {
      const argsObj = lastStep.params.arguments as Record<string, unknown>;
      const needsPayloadShrink =
        Object.keys(argsObj).length > 1 ||
        Object.values(argsObj).some(
          (v) => (Array.isArray(v) && v.length > 1) || (typeof v === 'string' && v.length > 16),
        );
      if (needsPayloadShrink && !initial.timedOut) {
        const payRes = await shrinkJsonPayload(
          argsObj,
          async (candArgs) => {
            const nextSteps = [...shrunkSteps];
            nextSteps[lastIdx] = {
              ...lastStep,
              params: { ...(lastStep.params as Record<string, unknown>), arguments: candArgs },
            };
            const res = await executeFuzzSequence(nextSteps, input, baselineInventory, stepTimeoutMs);
            return res.failed && res.signature === initial.signature;
          },
          20,
        );
        ddminEvaluations += payRes.evaluations;
        if (payRes.reduced) {
          payloadShrunk = true;
          shrunkSteps[lastIdx] = {
            ...lastStep,
            params: { ...(lastStep.params as Record<string, unknown>), arguments: payRes.minimal },
          };
          finalExec = await executeFuzzSequence(shrunkSteps, input, baselineInventory, stepTimeoutMs);
        }
      }
    }

    const failure: FuzzFailure = {
      ruleId: initial.ruleId,
      category: initial.category ?? fc.id,
      summary: finalExec.summary ?? initial.summary,
      seed: input.seed,
      originalSteps: fc.steps.length,
      shrunkSteps: shrunkSteps.length,
      ddminEvaluations,
      payloadShrunk,
      transcript: finalExec.transcript,
    };
    failures.push(failure);
    findings.push(fuzzFinding(initial.ruleId, input.targetLabel, failure));
  }

  notes.push(
    failures.length === 0
      ? `fuzz: passed - ${cases.length} case(s) completed with 0 failures (seed=${input.seed})`
      : `fuzz: found ${failures.length} minimized failure(s) across ${cases.length} case(s) (seed=${input.seed})`,
  );

  return {
    report: {
      seed: input.seed,
      casesRun: cases.length,
      readOnlyToolsTested: readOnlyTools.map((t) => t.name),
      skippedNonReadOnlyTools,
      failures,
    },
    findings,
    notes,
  };
}
