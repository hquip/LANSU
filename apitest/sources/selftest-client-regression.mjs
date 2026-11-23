import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { validateClientRegression } from './client-regression-tools.mjs';

const run = evidenceRef => ({ evidenceRef, fixtureId: 'owned-fixture', complete: true, expectedEffectObserved: true, unexpectedEffectObserved: false });
const trace = () => ({ kind: 'dom-render', sourceReviewRef: 'source:12', observerEvidenceRef: 'observer:1', observerControlObserved: true,
  baseline: run('before'), variant: run('variant'), recovery: run('after') });
test('browser controls, capture scope and references must all be present', () => {
  for (const change of [a => { a.observerControlObserved = false; }, a => { a.baseline.unexpectedEffectObserved = true; },
    a => { a.recovery.fixtureId = 'another'; }, a => { a.variant.complete = false; }, a => { a.variant.evidenceRef = a.baseline.evidenceRef; },
    a => { a.variant = { status: 200, body: 'reflected marker' }; }]) {
    const input = trace(); change(input); assert.equal(validateClientRegression(input).verdict, 'UNTESTED');
  }
});
test('negative fixture execution is candidate only; stored regression needs fresh document', () => {
  const input = trace(); input.variant.unexpectedEffectObserved = true;
  assert.equal(validateClientRegression(input).verdict, 'CANDIDATE');
  assert.equal(validateClientRegression(input).confirmed, false);
  input.kind = 'stored-render';
  assert.equal(validateClientRegression(input).verdict, 'UNTESTED');
  input.variant.freshDocument = true;
  assert.equal(validateClientRegression(input).verdict, 'UNTESTED');
  input.recovery.freshDocument = true;
  assert.equal(validateClientRegression(input).verdict, 'CANDIDATE');
});
test('Chrome executes fixed owned regression fixture with isolated synthetic data', { skip: !process.env.LANSU_TEST_CHROME }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'lansu-client-fixture-'));
  try {
    const dump = execFileSync(process.env.LANSU_TEST_CHROME, ['--headless', '--dump-dom', '--no-first-run', '--disable-background-networking',
      '--disable-component-update', '--disable-extensions', '--disable-sync', '--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND',
      `--user-data-dir=${dir}`, new URL('./client-regression-fixture.html', import.meta.url).href], { timeout: 20000, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    const output = dump.match(/<pre id="trace">([^<]+)<\/pre>/)?.[1];
    const browserTrace = JSON.parse(output);
    assert.deepEqual(browserTrace.map(r => r.kind), ['dom-render', 'stored-render', 'postmessage', 'prototype-isolation']);
    for (const r of browserTrace) assert.equal(validateClientRegression(r).verdict, 'NO_SIGNAL', r.kind);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
