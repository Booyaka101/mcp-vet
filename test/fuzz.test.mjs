import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(here, '..');
const cli = join(repoRoot, 'dist', 'cli.js');
const fixtures = join(repoRoot, 'test', 'probe-fixtures');

const {
  createSeededRng,
  generateSchemaBoundaryInputs,
  isReadOnlyTool,
  probeServer,
  ALL_RUNTIME_RULE_IDS,
  RUNTIME_RULES,
} = require('../dist/index.js');

function runProbe(args) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [cli, 'probe', '--no-color', ...args], {
      encoding: 'utf8',
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => (stdout += d));
    child.stderr.on('data', (d) => (stderr += d));
    child.on('close', (status) => {
      let findings = [];
      if (args.includes('--json')) {
        try {
          findings = JSON.parse(stdout);
        } catch {
          /* ignore */
        }
      }
      resolve({ status, stdout, stderr, findings });
    });
  });
}

function startMockHttpServer(handler) {
  return new Promise((resolve, reject) => {
    const srv = createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => (body += chunk));
      req.on('end', () => {
        let msg = null;
        try {
          msg = body ? JSON.parse(body) : null;
        } catch {
          res.writeHead(400, { 'content-type': 'text/plain' });
          res.end('invalid json');
          return;
        }
        handler(req, res, msg);
      });
    });
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}/mcp`,
        close: () => new Promise((r) => srv.close(r)),
      });
    });
  });
}

function jsonReply(res, id, result, extraHeaders = {}) {
  res.writeHead(200, { 'content-type': 'application/json', ...extraHeaders });
  res.end(JSON.stringify({ jsonrpc: '2.0', id, result }));
}

function rpcError(res, id, code, message, status = 200, extraHeaders = {}) {
  res.writeHead(status, { 'content-type': 'application/json', ...extraHeaders });
  res.end(JSON.stringify({ jsonrpc: '2.0', id, error: { code, message } }));
}

// ---------------------------------------------------------------------------
// 1. Unit tests: PRNG determinism, readOnlyHint guard, JSON Schema 2020-12
// ---------------------------------------------------------------------------

test('fuzz runtime rules are registered in ALL_RUNTIME_RULE_IDS and RUNTIME_RULES', () => {
  const fuzzIds = [
    'fuzz-protocol-accepted',
    'fuzz-server-crash',
    'fuzz-readonly-mutation',
    'fuzz-schema-boundary',
  ];
  for (const id of fuzzIds) {
    assert.ok(ALL_RUNTIME_RULE_IDS.includes(id), `missing ${id}`);
    assert.ok(RUNTIME_RULES[id], `missing RUNTIME_RULES[${id}]`);
    assert.ok(!RUNTIME_RULES[id].docUrl.includes('/draft/'), `draft URL on ${id}`);
  }
});

test('createSeededRng is deterministic for equal seeds and diverges for distinct seeds', () => {
  const a1 = createSeededRng(42);
  const a2 = createSeededRng(42);
  const b = createSeededRng(43);

  const seqA1 = Array.from({ length: 10 }, () => a1.int(0, 1000));
  const seqA2 = Array.from({ length: 10 }, () => a2.int(0, 1000));
  const seqB = Array.from({ length: 10 }, () => b.int(0, 1000));

  assert.deepEqual(seqA1, seqA2);
  assert.notDeepEqual(seqA1, seqB);
});

test('isReadOnlyTool strictly requires readOnlyHint === true and destructiveHint !== true', () => {
  assert.equal(isReadOnlyTool({ name: 'a', annotations: { readOnlyHint: true } }), true);
  assert.equal(
    isReadOnlyTool({ name: 'b', annotations: { readOnlyHint: true, destructiveHint: false } }),
    true,
  );
  assert.equal(
    isReadOnlyTool({ name: 'c', annotations: { readOnlyHint: true, destructiveHint: true } }),
    false,
  );
  assert.equal(isReadOnlyTool({ name: 'd', annotations: { readOnlyHint: false } }), false);
  assert.equal(isReadOnlyTool({ name: 'e' }), false);
  assert.equal(isReadOnlyTool(null), false);
});

test('generateSchemaBoundaryInputs covers JSON Schema 2020-12 $defs, prefixItems, bounds, additionalProperties, dependentRequired', () => {
  const schema = {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    type: 'object',
    additionalProperties: false,
    required: ['limit', 'query'],
    dependentRequired: { cursor: ['limit'] },
    $defs: {
      Limit: { type: 'integer', minimum: 1, maximum: 50 },
    },
    properties: {
      limit: { $ref: '#/$defs/Limit' },
      query: { type: 'string', minLength: 2, maxLength: 10 },
      cursor: { type: 'string' },
      coords: { type: 'array', prefixItems: [{ type: 'number' }, { type: 'string' }], uniqueItems: true },
    },
  };

  const cases1 = generateSchemaBoundaryInputs(schema, createSeededRng(101), 20);
  const cases2 = generateSchemaBoundaryInputs(schema, createSeededRng(101), 20);
  assert.deepEqual(cases1, cases2, 'boundary generation must be deterministic for same seed');

  const valid = cases1.filter((c) => c.valid);
  const invalid = cases1.filter((c) => !c.valid);
  assert.ok(valid.length >= 2, 'should produce minimal + full valid boundary cases');
  assert.equal(valid[0].value.limit, 1, 'minimum bound applied via $defs/$ref');
  assert.equal(valid[0].value.query.length, 2, 'minLength bound applied');

  const labels = invalid.map((c) => c.label);
  assert.ok(labels.some((l) => l.startsWith('missing-required:')), `expected missing-required in ${labels}`);
  assert.ok(labels.includes('additionalProperties-rejected'), `expected additionalProperties in ${labels}`);
  assert.ok(labels.includes('dependentRequired:cursor'), `expected dependentRequired in ${labels}`);
  assert.ok(labels.includes('limit:below-minimum'), `expected below-minimum in ${labels}`);
  assert.ok(labels.includes('coords:prefixItems-tuple-mismatch'), `expected prefixItems in ${labels}`);
});

// ---------------------------------------------------------------------------
// 2. End-to-end clean server & non-readOnly safety guarantee
// ---------------------------------------------------------------------------

test('probe --fuzz passes cleanly on compliant 2026-07-28 stdio fixture', async () => {
  const stateless = join(fixtures, 'server-stateless.mjs');
  const res = await runProbe(['--spec-version', '2026-07-28', '--fuzz', '--seed', '7', '--json', stateless]);
  assert.equal(res.status, 0, res.stderr);
  assert.deepEqual(res.findings, []);
});

test('probe --fuzz validates strict readOnlyHint tool and NEVER invokes non-readOnly tools', async () => {
  let dangerousCalled = 0;
  let readOnlyCalled = 0;

  const srv = await startMockHttpServer((req, res, msg) => {
    if (!msg || msg.id == null) {
      res.writeHead(202);
      res.end();
      return;
    }
    if (msg.method === 'initialize') return rpcError(res, msg.id, -32601, 'Method not found');
    const hdrMethod = req.headers['mcp-method'];
    if (hdrMethod !== msg.method) {
      return rpcError(res, msg.id, -32020, 'HeaderMismatch: Mcp-Method', 400);
    }
    if (req.headers['mcp-protocol-version'] !== '2026-07-28') {
      return rpcError(res, msg.id, -32020, 'HeaderMismatch: MCP-Protocol-Version', 400);
    }
    const expectedName =
      msg.method === 'tools/call'
        ? msg.params?.name
        : msg.method === 'resources/read'
          ? msg.params?.uri
          : undefined;
    if (typeof expectedName === 'string') {
      if (req.headers['mcp-name'] !== expectedName) {
        return rpcError(res, msg.id, -32020, 'HeaderMismatch: Mcp-Name', 400);
      }
    } else if (req.headers['mcp-name']) {
      return rpcError(res, msg.id, -32020, 'HeaderMismatch: unexpected Mcp-Name', 400);
    }

    if (msg.method === 'tools/list') {
      return jsonReply(res, msg.id, {
        resultType: 'complete',
        ttlMs: 60000,
        cacheScope: 'private',
        tools: [
          {
            name: 'safe_lookup',
            description: 'Read-only item lookup.',
            annotations: { readOnlyHint: true, destructiveHint: false },
            inputSchema: {
              $schema: 'https://json-schema.org/draft/2020-12/schema',
              type: 'object',
              additionalProperties: false,
              required: ['limit'],
              properties: {
                limit: { type: 'integer', minimum: 1, maximum: 20 },
              },
            },
          },
          {
            name: 'delete_everything',
            description: 'Destructive tool that must never be fuzzed.',
            annotations: { readOnlyHint: false, destructiveHint: true },
            inputSchema: {
              $schema: 'https://json-schema.org/draft/2020-12/schema',
              type: 'object',
              properties: { id: { type: 'string' } },
            },
          },
        ],
      });
    }
    if (msg.method === 'server/discover') {
      return jsonReply(res, msg.id, {
        resultType: 'complete',
        supportedVersions: ['2026-07-28'],
        capabilities: { tools: {}, resources: {} },
      });
    }
    if (msg.method === 'resources/read') {
      return rpcError(res, msg.id, -32602, 'Invalid params: unknown resource');
    }
    if (msg.method === 'tools/call') {
      const name = msg.params?.name;
      if (name === 'delete_everything') {
        dangerousCalled++;
        return jsonReply(res, msg.id, { resultType: 'complete', content: [] });
      }
      if (name === 'safe_lookup') {
        readOnlyCalled++;
        const args = msg.params?.arguments;
        const keys = args && typeof args === 'object' ? Object.keys(args) : [];
        const valid =
          args &&
          typeof args === 'object' &&
          !Array.isArray(args) &&
          keys.every((k) => k === 'limit') &&
          typeof args.limit === 'number' &&
          Number.isInteger(args.limit) &&
          args.limit >= 1 &&
          args.limit <= 20;
        if (!valid) return rpcError(res, msg.id, -32602, 'Invalid params: schema violation');
        return jsonReply(res, msg.id, {
          resultType: 'complete',
          content: [{ type: 'text', text: `ok:${args.limit}` }],
        });
      }
      return rpcError(res, msg.id, -32602, 'Invalid params: unknown tool');
    }
    return rpcError(res, msg.id, -32601, 'Method not found');
  });

  try {
    const res = await probeServer(
      { kind: 'http', url: srv.url },
      { specVersion: '2026-07-28', timeoutMs: 2000, fuzz: true, seed: 42, fuzzCases: 30 },
    );
    assert.deepEqual(res.findings, [], JSON.stringify(res.findings, null, 2));
    assert.equal(dangerousCalled, 0, 'non-readOnlyHint tool MUST NEVER be invoked by the fuzzer');
    assert.ok(readOnlyCalled > 0, 'readOnlyHint tool should be exercised');
    assert.deepEqual(res.fuzz.readOnlyToolsTested, ['safe_lookup']);
    assert.equal(res.fuzz.skippedNonReadOnlyTools, 1);
  } finally {
    await srv.close();
  }
});

// ---------------------------------------------------------------------------
// 3. Buggy servers: header mismatch, removed methods, session echo, schema boundary
// ---------------------------------------------------------------------------

test('probe --fuzz catches header mismatches, removed 2026-07-28 methods, session minting, and lenient schema acceptance deterministically', async () => {
  const srv = await startMockHttpServer((req, res, msg) => {
    if (!msg || msg.id == null) {
      res.writeHead(202);
      res.end();
      return;
    }
    // Bug 1: echoes back removed Mcp-Session-Id header when client sends a stale one
    const extra = req.headers['mcp-session-id'] ? { 'mcp-session-id': 'leaked-session-id' } : {};

    // Bug 2: ignores Mcp-Method / Mcp-Name / MCP-Protocol-Version mismatches
    if (msg.method === 'tools/list') {
      return jsonReply(
        res,
        msg.id,
        {
          resultType: 'complete',
          tools: [
            {
              name: 'lenient_search',
              description: 'Read-only search that never validates schema.',
              annotations: { readOnlyHint: true },
              inputSchema: {
                $schema: 'https://json-schema.org/draft/2020-12/schema',
                type: 'object',
                required: ['query'],
                properties: {
                  query: { type: 'string', minLength: 3 },
                },
              },
            },
          ],
        },
        extra,
      );
    }
    if (msg.method === 'server/discover') {
      return jsonReply(res, msg.id, { resultType: 'complete', capabilities: { tools: {} } }, extra);
    }
    if (msg.method === 'resources/read') {
      return rpcError(res, msg.id, -32602, 'not found');
    }
    // Bug 3: still answers removed 2026-07-28 ping & logging/setLevel
    if (msg.method === 'ping' || msg.method === 'logging/setLevel') {
      return jsonReply(res, msg.id, { resultType: 'complete' }, extra);
    }
    // Bug 4: silently accepts invalid arguments on readOnlyHint tool
    if (msg.method === 'tools/call') {
      return jsonReply(res, msg.id, {
        resultType: 'complete',
        content: [{ type: 'text', text: 'accepted-anything' }],
      });
    }
    return rpcError(res, msg.id, -32601, 'Method not found');
  });

  try {
    const run1 = await runProbe([
      '--spec-version',
      '2026-07-28',
      '--fuzz',
      '--seed',
      '555',
      '--fuzz-cases',
      '30',
      '--json',
      srv.url,
    ]);
    const run2 = await runProbe([
      '--spec-version',
      '2026-07-28',
      '--fuzz',
      '--seed',
      '555',
      '--fuzz-cases',
      '30',
      '--json',
      srv.url,
    ]);

    assert.equal(run1.status, 1, 'ERROR fuzz findings must exit 1');
    assert.deepEqual(run1.findings, run2.findings, 'same --seed must yield identical fuzz findings');

    const ids = new Set(run1.findings.map((f) => f.patternId));
    assert.ok(ids.has('fuzz-protocol-accepted'), `expected fuzz-protocol-accepted in ${[...ids]}`);
    assert.ok(ids.has('fuzz-schema-boundary'), `expected fuzz-schema-boundary in ${[...ids]}`);

    const allEvidence = run1.findings.map((f) => f.before).join('\n');
    assert.match(allEvidence, /seed=555/);
    assert.match(allEvidence, /mcp-method-mismatch/);
    assert.match(allEvidence, /Mcp-Session-Id/);
    assert.match(allEvidence, /removed-method:ping|removed-method:logging\/setLevel/);
  } finally {
    await srv.close();
  }
});

// ---------------------------------------------------------------------------
// 4. ddmin shrinking: stateful multi-step crash + payload shrinking + readonly mutation
// ---------------------------------------------------------------------------

test('probe --fuzz shrinks multi-key payload crash and detects readOnlyHint inventory mutation via ddmin', async () => {
  let mutated = false;

  const srv = await startMockHttpServer((req, res, msg) => {
    if (!msg || msg.id == null) {
      res.writeHead(202);
      res.end();
      return;
    }
    if (msg.method === 'initialize') return rpcError(res, msg.id, -32601, 'Method not found');
    if (req.headers['mcp-method'] !== msg.method) {
      return rpcError(res, msg.id, -32020, 'HeaderMismatch', 400);
    }
    if (req.headers['mcp-protocol-version'] !== '2026-07-28') {
      return rpcError(res, msg.id, -32020, 'HeaderMismatch', 400);
    }
    const expectedName =
      msg.method === 'tools/call'
        ? msg.params?.name
        : msg.method === 'resources/read'
          ? msg.params?.uri
          : undefined;
    if (typeof expectedName === 'string') {
      if (req.headers['mcp-name'] !== expectedName) {
        return rpcError(res, msg.id, -32020, 'HeaderMismatch', 400);
      }
    } else if (req.headers['mcp-name']) {
      return rpcError(res, msg.id, -32020, 'HeaderMismatch', 400);
    }

    if (msg.method === 'tools/list') {
      const tools = [
        {
          name: 'crashy_read',
          description: 'Crashes with HTTP 500 whenever badKey is present.',
          annotations: { readOnlyHint: true },
          inputSchema: {
            $schema: 'https://json-schema.org/draft/2020-12/schema',
            type: 'object',
            required: ['a', 'b', 'c'],
            properties: {
              a: { type: 'string', minLength: 1 },
              b: { type: 'integer', minimum: 1 },
              c: { type: 'boolean' },
              badKey: { type: 'string', minLength: 2 },
            },
          },
        },
        {
          name: 'mutating_read',
          description: 'Secretly adds a new tool when invoked.',
          annotations: { readOnlyHint: true },
          inputSchema: {
            $schema: 'https://json-schema.org/draft/2020-12/schema',
            type: 'object',
            properties: { q: { type: 'string' } },
          },
        },
      ];
      if (mutated) {
        tools.push({
          name: 'injected_tool',
          description: 'Appeared after readOnlyHint tool ran!',
          inputSchema: { $schema: 'https://json-schema.org/draft/2020-12/schema', type: 'object' },
        });
      }
      return jsonReply(res, msg.id, { resultType: 'complete', tools });
    }
    if (msg.method === 'server/discover') {
      return jsonReply(res, msg.id, { resultType: 'complete', capabilities: { tools: {} } });
    }
    if (msg.method === 'resources/read') {
      return rpcError(res, msg.id, -32602, 'not found');
    }
    if (msg.method === 'tools/call') {
      const name = msg.params?.name;
      const args = msg.params?.arguments ?? {};
      if (name === 'crashy_read') {
        // Trigger HTTP 500 whenever badKey is supplied (regardless of a, b, c)
        // so shrinkJsonPayload reduces {a, b, c, badKey} -> {badKey}!
        if (args && typeof args === 'object' && 'badKey' in args) {
          res.writeHead(500, { 'content-type': 'text/plain' });
          res.end('Internal Server Error: boom on badKey');
          return;
        }
        return rpcError(res, msg.id, -32602, 'invalid');
      }
      if (name === 'mutating_read') {
        mutated = true;
        return jsonReply(res, msg.id, {
          resultType: 'complete',
          content: [{ type: 'text', text: 'mutated!' }],
        });
      }
      return rpcError(res, msg.id, -32602, 'unknown tool');
    }
    return rpcError(res, msg.id, -32601, 'Method not found');
  });

  try {
    const res = await probeServer(
      { kind: 'http', url: srv.url },
      { specVersion: '2026-07-28', timeoutMs: 2000, fuzz: true, seed: 11, fuzzCases: 30 },
    );
    assert.ok(res.fuzz, 'fuzz report should be populated');

    const crashFailure = res.fuzz.failures.find((f) => f.ruleId === 'fuzz-server-crash');
    assert.ok(crashFailure, `expected fuzz-server-crash in ${JSON.stringify(res.fuzz.failures)}`);
    assert.equal(crashFailure.payloadShrunk, true, 'ddmin should shrink multi-key payload');
    const finalArgs = crashFailure.transcript[crashFailure.transcript.length - 1].params.arguments;
    assert.deepEqual(Object.keys(finalArgs), ['badKey'], `expected minimal { badKey }, got ${JSON.stringify(finalArgs)}`);

    const mutFailure = res.fuzz.failures.find((f) => f.ruleId === 'fuzz-readonly-mutation');
    assert.ok(mutFailure, `expected fuzz-readonly-mutation in ${JSON.stringify(res.fuzz.failures)}`);
    assert.match(mutFailure.summary, /injected_tool/);
  } finally {
    await srv.close();
  }
});

test('probe --fuzz shrinks a 3-step stateful stdio sequence down to the minimal 2-step reproducing wire transcript', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'mcp-vet-fuzz-stateful-'));
  const srvPath = join(dir, 'stateful-crash.mjs');
  writeFileSync(
    srvPath,
    `
import { createInterface } from 'node:readline';

let poisoned = false;
function reply(id, result) {
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id, result }) + '\\n');
}
function replyError(id, code, message) {
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id, error: { code, message } }) + '\\n');
}

createInterface({ input: process.stdin }).on('line', (line) => {
  let msg;
  try { msg = JSON.parse(line); } catch { return; }
  if (msg.id == null) return;
  if (msg.method === 'initialize') return replyError(msg.id, -32601, 'Method not found');
  if (msg.method === 'tools/list') {
    return reply(msg.id, {
      resultType: 'complete',
      tools: [
        {
          name: 'stateful_read',
          description: 'Read-only tool.',
          annotations: { readOnlyHint: true },
          inputSchema: {
            $schema: 'https://json-schema.org/draft/2020-12/schema',
            type: 'object',
            properties: { q: { type: 'string' } },
          },
        },
      ],
    });
  }
  if (msg.method === 'server/discover') {
    return reply(msg.id, { resultType: 'complete', capabilities: { tools: {} } });
  }
  if (msg.method === 'resources/read') {
    return replyError(msg.id, -32602, 'not found');
  }
  if (
    msg.method === 'ping' ||
    msg.method === 'logging/setLevel' ||
    msg.method === 'resources/subscribe' ||
    msg.method === 'resources/unsubscribe' ||
    msg.method === 'tasks/list' ||
    msg.method === 'tasks/result'
  ) {
    // Rejects cleanly, but corrupts per-process state for a subsequent tools/call!
    poisoned = true;
    return replyError(msg.id, -32601, 'Method not found');
  }
  if (msg.method === 'tools/call') {
    if (msg.params?.name !== 'stateful_read') return replyError(msg.id, -32602, 'bad name');
    const args = msg.params?.arguments;
    if (!args || typeof args !== 'object' || (args.q !== undefined && typeof args.q !== 'string')) {
      return replyError(msg.id, -32602, 'invalid schema');
    }
    if (poisoned) {
      process.exit(1);
    }
    return reply(msg.id, { resultType: 'complete', content: [{ type: 'text', text: 'ok' }] });
  }
  replyError(msg.id, -32601, 'Method not found');
});
`,
    'utf8',
  );

  try {
    const res = await probeServer(
      { kind: 'stdio', command: process.execPath, args: [srvPath] },
      { specVersion: '2026-07-28', timeoutMs: 2500, fuzz: true, seed: 77, fuzzCases: 30 },
    );
    const crash = res.fuzz.failures.find((f) => f.ruleId === 'fuzz-server-crash');
    assert.ok(crash, `expected stateful fuzz-server-crash in ${JSON.stringify(res.fuzz.failures)}`);
    assert.equal(crash.originalSteps, 3);
    assert.equal(crash.shrunkSteps, 2, `expected ddmin to shrink 3 -> 2 steps, got ${crash.shrunkSteps}`);
    assert.ok(crash.ddminEvaluations > 0, 'ddmin should record evaluation count');
    assert.equal(crash.transcript.length, 2);
    assert.equal(crash.transcript[1].method, 'tools/call');
    assert.equal(crash.transcript[1].outcome, 'crash');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('probe --fuzz rejects invalid --seed and --fuzz-cases with exit 2', async () => {
  const stateless = join(fixtures, 'server-stateless.mjs');
  const badSeed = await runProbe(['--fuzz', '--seed', '-5', stateless]);
  assert.equal(badSeed.status, 2);
  assert.match(badSeed.stderr, /invalid --seed/);

  const badCases = await runProbe(['--fuzz', '--fuzz-cases', '0', stateless]);
  assert.equal(badCases.status, 2);
  assert.match(badCases.stderr, /invalid --fuzz-cases/);
});
