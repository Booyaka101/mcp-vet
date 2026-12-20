/**
 * Reusable Zeller delta-debugging (`ddmin`) shrinker.
 *
 * Reduces a failing sequence of items (e.g., wire RPC calls) or a failing JSON
 * payload (object keys, array elements, or long strings) to a 1-minimal subset
 * that still satisfies a failure predicate, bounded by `maxEvaluations`.
 */

export interface DdminOptions<T> {
  /** Maximum number of predicate evaluations before returning the best subset found (default 128). */
  maxEvaluations?: number;
  /** Allow reducing all the way to an empty array `[]` (default false). */
  allowEmpty?: boolean;
  /** Optional cache key serializer to avoid re-evaluating identical candidate subsets. */
  keyFn?: (candidate: readonly T[]) => string;
}

export interface DdminResult<T> {
  minimal: T[];
  originalLength: number;
  minimalLength: number;
  evaluations: number;
  reduced: boolean;
}

function defaultKey<T>(candidate: readonly T[]): string {
  try {
    return JSON.stringify(candidate);
  } catch {
    return candidate.map((_, idx) => String(idx)).join(',');
  }
}

/**
 * Partition `items` into `n` contiguous chunks whose lengths differ by at most 1.
 */
function partition<T>(items: readonly T[], n: number): T[][] {
  const chunks: T[][] = [];
  const base = Math.floor(items.length / n);
  const rem = items.length % n;
  let offset = 0;
  for (let i = 0; i < n; i++) {
    const size = base + (i < rem ? 1 : 0);
    chunks.push(items.slice(offset, offset + size));
    offset += size;
  }
  return chunks;
}

/**
 * Classic Zeller & Hildebrandt `ddmin` algorithm (async-capable).
 *
 * Assumes the full `items` input already satisfies `predicate(items) === true`.
 * Never mutates `items`.
 */
export async function ddmin<T>(
  items: readonly T[],
  predicate: (candidate: T[]) => boolean | Promise<boolean>,
  options: DdminOptions<T> = {},
): Promise<DdminResult<T>> {
  const maxEvaluations = Math.max(1, options.maxEvaluations ?? 128);
  const allowEmpty = options.allowEmpty ?? false;
  const keyFn = options.keyFn ?? defaultKey;

  let current = [...items];
  const originalLength = current.length;
  let evaluations = 0;
  const memo = new Map<string, boolean>();
  memo.set(keyFn(current), true);

  const testCandidate = async (candidate: T[]): Promise<boolean> => {
    if (!allowEmpty && candidate.length === 0) return false;
    const key = keyFn(candidate);
    const cached = memo.get(key);
    if (cached !== undefined) return cached;
    if (evaluations >= maxEvaluations) return false;
    evaluations++;
    let ok = false;
    try {
      ok = Boolean(await predicate(candidate));
    } catch {
      ok = false;
    }
    memo.set(key, ok);
    return ok;
  };

  if (current.length === 0) {
    return { minimal: current, originalLength: 0, minimalLength: 0, evaluations: 0, reduced: false };
  }

  if (current.length === 1) {
    if (allowEmpty && (await testCandidate([]))) {
      current = [];
    }
    return {
      minimal: current,
      originalLength,
      minimalLength: current.length,
      evaluations,
      reduced: current.length < originalLength,
    };
  }

  let n = 2;
  while (current.length >= 2 && evaluations < maxEvaluations) {
    const chunks = partition(current, n);
    let reduced = false;

    // 1. Reduce to a single failing chunk.
    for (let i = 0; i < chunks.length && evaluations < maxEvaluations; i++) {
      const subset = chunks[i];
      if (subset.length === 0 || subset.length === current.length) continue;
      if (await testCandidate(subset)) {
        current = subset;
        n = 2;
        reduced = true;
        break;
      }
    }
    if (reduced) continue;

    // 2. Reduce to a failing complement (removing one chunk).
    if (n > 2) {
      for (let i = 0; i < chunks.length && evaluations < maxEvaluations; i++) {
        const complement: T[] = [];
        for (let j = 0; j < chunks.length; j++) {
          if (j !== i) complement.push(...chunks[j]);
        }
        if (complement.length === 0 || complement.length === current.length) continue;
        if (await testCandidate(complement)) {
          current = complement;
          n = Math.max(n - 1, 2);
          reduced = true;
          break;
        }
      }
      if (reduced) continue;
    }

    // 3. Increase granularity up to element-level, or finish.
    if (n < current.length) {
      n = Math.min(current.length, n * 2);
    } else {
      break;
    }
  }

  if (allowEmpty && current.length === 1 && evaluations < maxEvaluations) {
    if (await testCandidate([])) {
      current = [];
    }
  }

  return {
    minimal: current,
    originalLength,
    minimalLength: current.length,
    evaluations,
    reduced: current.length < originalLength,
  };
}

export interface ShrinkPayloadResult {
  minimal: Record<string, unknown>;
  evaluations: number;
  reduced: boolean;
}

/**
 * Shrink a failing JSON object payload using `ddmin`:
 *  1. Drop irrelevant top-level keys.
 *  2. Shrink remaining array values with `ddmin`.
 *  3. Shrink long string values by halving / character-chunk `ddmin` when > 16 chars.
 */
export async function shrinkJsonPayload(
  payload: Record<string, unknown>,
  predicate: (candidate: Record<string, unknown>) => boolean | Promise<boolean>,
  maxEvaluations = 64,
): Promise<ShrinkPayloadResult> {
  const entries = Object.entries(payload);
  if (entries.length === 0) {
    return { minimal: {}, evaluations: 0, reduced: false };
  }

  let budget = Math.max(1, maxEvaluations);
  let totalEvaluations = 0;
  let reduced = false;

  const keyRes = await ddmin(
    entries,
    async (subset) => predicate(Object.fromEntries(subset)),
    { maxEvaluations: budget, allowEmpty: true },
  );
  totalEvaluations += keyRes.evaluations;
  budget = Math.max(0, budget - keyRes.evaluations);
  if (keyRes.reduced) reduced = true;

  const current: Record<string, unknown> = Object.fromEntries(keyRes.minimal);

  for (const key of Object.keys(current)) {
    if (budget <= 0) break;
    const val = current[key];

    if (Array.isArray(val) && val.length > 1) {
      const arrRes = await ddmin(
        val,
        async (sub) => predicate({ ...current, [key]: sub }),
        { maxEvaluations: budget, allowEmpty: true },
      );
      totalEvaluations += arrRes.evaluations;
      budget = Math.max(0, budget - arrRes.evaluations);
      if (arrRes.reduced) {
        current[key] = arrRes.minimal;
        reduced = true;
      }
    } else if (typeof val === 'string' && val.length > 16) {
      // Binary-shrink long strings in chunks so huge fuzz strings collapse fast.
      const chars = Array.from(val);
      const chunkSize = Math.max(1, Math.ceil(chars.length / 16));
      const chunks: string[] = [];
      for (let i = 0; i < chars.length; i += chunkSize) {
        chunks.push(chars.slice(i, i + chunkSize).join(''));
      }
      const strRes = await ddmin(
        chunks,
        async (sub) => predicate({ ...current, [key]: sub.join('') }),
        { maxEvaluations: budget, allowEmpty: true },
      );
      totalEvaluations += strRes.evaluations;
      budget = Math.max(0, budget - strRes.evaluations);
      if (strRes.reduced) {
        current[key] = strRes.minimal.join('');
        reduced = true;
      }
    }
  }

  return { minimal: current, evaluations: totalEvaluations, reduced };
}
