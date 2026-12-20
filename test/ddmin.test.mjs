import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { ddmin, shrinkJsonPayload } = require('../dist/index.js');

test('ddmin shrinks a 12-step sequence to the exact 2 interacting failure steps', async () => {
  const input = ['s0', 's1', 'TRIGGER_A', 's3', 's4', 's5', 's6', 'TRIGGER_B', 's8', 's9', 's10', 's11'];
  const res = await ddmin(input, (cand) => {
    const a = cand.indexOf('TRIGGER_A');
    const b = cand.indexOf('TRIGGER_B');
    return a >= 0 && b > a;
  });
  assert.deepEqual(res.minimal, ['TRIGGER_A', 'TRIGGER_B']);
  assert.equal(res.originalLength, 12);
  assert.equal(res.minimalLength, 2);
  assert.equal(res.reduced, true);
  assert.ok(res.evaluations > 0 && res.evaluations <= 40, `unexpected evaluations: ${res.evaluations}`);
});

test('ddmin shrinks single-element fault from 20 items and memoizes identical subsets', async () => {
  const input = Array.from({ length: 20 }, (_, i) => i);
  const seen = new Set();
  let duplicates = 0;
  const res = await ddmin(input, async (cand) => {
    const k = JSON.stringify(cand);
    if (seen.has(k)) duplicates++;
    seen.add(k);
    return cand.includes(13);
  });
  assert.deepEqual(res.minimal, [13]);
  assert.equal(res.reduced, true);
  assert.equal(duplicates, 0, 'ddmin should memoize and never re-evaluate identical subsets');
});

test('ddmin handles empty, length-1 allowEmpty, and maxEvaluations budget', async () => {
  const emptyRes = await ddmin([], () => true);
  assert.deepEqual(emptyRes.minimal, []);
  assert.equal(emptyRes.reduced, false);

  const keepOne = await ddmin(['only'], () => true, { allowEmpty: false });
  assert.deepEqual(keepOne.minimal, ['only']);
  assert.equal(keepOne.reduced, false);

  const dropToEmpty = await ddmin(['only'], () => true, { allowEmpty: true });
  assert.deepEqual(dropToEmpty.minimal, []);
  assert.equal(dropToEmpty.reduced, true);

  const budgeted = await ddmin([1, 2, 3, 4, 5, 6, 7, 8], () => false, { maxEvaluations: 3 });
  assert.equal(budgeted.evaluations, 3);
  assert.equal(budgeted.minimal.length, 8);
});

test('shrinkJsonPayload drops irrelevant keys, shrinks arrays, and shrinks long strings', async () => {
  const payload = {
    irrelevantA: 'foo',
    irrelevantB: 123,
    items: ['ok1', 'ok2', 'BOOM', 'ok3', 'ok4'],
    note: 'aaaaabbbbbcccccdddddBOOMeeeeefffffggggg',
  };
  const res = await shrinkJsonPayload(payload, (cand) => {
    return (
      Array.isArray(cand.items) &&
      cand.items.includes('BOOM') &&
      typeof cand.note === 'string' &&
      cand.note.includes('BOOM')
    );
  });
  assert.equal(res.reduced, true);
  assert.deepEqual(Object.keys(res.minimal).sort(), ['items', 'note']);
  assert.deepEqual(res.minimal.items, ['BOOM']);
  assert.ok(
    typeof res.minimal.note === 'string' && res.minimal.note.includes('BOOM') && res.minimal.note.length < payload.note.length,
    `expected shrunk string containing BOOM, got ${JSON.stringify(res.minimal.note)}`,
  );
});
