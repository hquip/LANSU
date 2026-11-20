import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { normalizeLegacyToolResultMetadata as normalize } from './legacy-tool-metadata.mjs';

function dispatcherFixture() {
  const source = fs.readFileSync(new URL('./server.js', import.meta.url), 'utf8');
  const wrapper = source.match(/async function executeTool\(name, args(?:, extra = \{\})?\) \{([\s\S]*?)\n\}/);
  const batch = source.match(/async function batchExecuteTools\(args(?:,\s*extra\s*=\s*\{\})?\) \{([\s\S]*?)\n\}/);
  assert.ok(wrapper && batch);
  const calls = [];
  const context = vm.createContext({ process:{env:{}}, normalizeLegacyToolResultMetadata: normalize,
    executeRawTool: async (name, args) => {
      calls.push([name, args]);
      return name === 'authMatrixTest' ? { identitiesWith2xx: ['fixture'], results: [] }
        : name === 'idorProbe' ? { accessible2xx: [7], distinctBodyCount: 1, results: [] }
        : { fixture: true };
    } });
  const execute = vm.runInContext('(async function(name,args,extra = {}) {' + wrapper[1] + '\n})', context);
  context.executeTool = execute;
  const runBatch = vm.runInContext('(async function(args,extra = {}) {' + batch[1] + '\n})', context);
  return { execute, runBatch, calls };
}

test('actual dispatcher corrects only output metadata and invokes the supplied executor once', async () => {
  const f = dispatcherFixture(), args = Object.freeze({ fixtureOnly: true });
  const result = await f.execute('authMatrixTest', args);
  assert.equal(f.calls.length, 1);
  assert.equal(f.calls[0][1], args);
  assert.deepEqual(result.identitiesWithTransport2xx, ['fixture']);
  assert.equal(Object.hasOwn(result, 'identitiesWith2xx'), false);
});

test('actual local batch bookkeeping uses the same metadata correction without extra executions', async () => {
  const f = dispatcherFixture();
  const result = await f.runBatch({ calls: [{ name: 'authMatrixTest', args: {} },
    { name: 'idorProbe', args: {} }], concurrency: 1 });
  assert.equal(f.calls.length, 2);
  assert.equal(result.total, 2);
  assert.deepEqual(result.results[0].identitiesWithTransport2xx, ['fixture']);
  assert.deepEqual(result.results[1].transport2xxValues, [7]);
  assert.equal(Object.hasOwn(result.results[1], 'accessible2xx'), false);
});

test('unknown tools retain exact objects even with legacy-looking business fields', () => {
  const value = { accessible2xx: [1], summary: { injectable: 2 }, results: [{ verdict: 'INJECTABLE' }] };
  for (const tool of ['sendConcurrentRequests', 'executeWorkflow', 'batchExecuteTools', 'unknown', 'idorProbeExtra'])
    assert.equal(normalize(tool, value), value);
});

test('non-record values pass through without fabricated result envelopes', () => {
  for (const value of [null, undefined, false, 0, '', 'INJECTABLE', ['accessible2xx']])
    assert.equal(normalize('sqliAutoProbe', value), value);
});

test('legacy SQL counts retain exact values and explicitly unverified attempt accounting', () => {
  const value = Object.freeze({ summary: Object.freeze({ requests: 2, deferredRequests: 1,
    positionsTested: 7, injectable: 3, suspect: 2 }), results: [] });
  const result = normalize('sqliAutoProbe', value);
  assert.deepEqual(result.summary, { requests: 2, deferredRequests: 1,
    legacyPositionsAttempted: 7, positionAccounting: 'legacy-declared-attempts-unverified', candidate: 3, signal: 2 });
  assert.equal(Object.hasOwn(result.summary, 'positionsTested'), false);
  assert.equal(Object.hasOwn(result.summary, 'positionsAttempted'), false);
  assert.equal(Object.hasOwn(result.summary, 'positionsWithUsableBaseline'), false);
  assert.equal(value.summary.injectable, 3);
  assert.match(result.note, /not confirmed vulnerabilities/);
});

test('only the known SQL finding verdict is relabeled; observed artifacts retain identity', () => {
  const probes = Object.freeze([{ status: 400, len: 17, ms: 9, err: null }]);
  const response = Object.freeze({ data: { verdict: 'INJECTABLE', injectable: 1, positionsTested: 4 } });
  const signals = Object.freeze(['original-synthetic-label']);
  const findings = Object.freeze([
    Object.freeze({ position: 'query:fixture', verdict: 'INJECTABLE', signals, probes, response }),
    Object.freeze({ verdict: 'SUSPECT', probes }),
    Object.freeze({ verdict: 'other-observation', response }),
  ]);
  const value = Object.freeze({ summary: Object.freeze({ injectable: 1, suspect: 1, positionsTested: 2 }),
    results: Object.freeze([Object.freeze({ request: 'local-fixture', positionsFound: 4,
      positionsTested: 2, findings, response })]), evidence: response });
  const result = normalize('sqliAutoProbe', value);
  assert.deepEqual(result.results[0].findings.map(finding => finding.verdict), ['CANDIDATE', 'SIGNAL', 'other-observation']);
  assert.equal(result.results[0].legacyPositionsAttempted, 2);
  assert.equal(result.results[0].positionAccounting, 'legacy-declared-attempts-unverified');
  assert.equal(Object.hasOwn(result.results[0], 'positionsTested'), false);
  assert.equal(result.results[0].findings[0].signals, signals);
  assert.equal(result.results[0].findings[0].probes, probes);
  assert.equal(result.results[0].findings[0].response, response);
  assert.equal(result.results[0].findings[2], findings[2]);
  assert.equal(result.results[0].response, response);
  assert.equal(result.evidence, response);
  assert.equal(value.results[0].findings[0].verdict, 'INJECTABLE');
});

test('deferred, partial and error metadata stay present rather than becoming validated work', () => {
  const skipped = Object.freeze({ status: 'deferred', error: 'fixture refusal', positionsTested: 0 });
  const partial = Object.freeze({ status: 'partial', error: 'fixture interruption', positionsTested: 8, findings: [] });
  const value = { summary: { injectable: 0, suspect: 0, positionsTested: 8 }, results: [skipped, partial] };
  const result = normalize('sqliAutoProbe', value);
  assert.equal(result.summary.candidate, 0);
  assert.equal(result.summary.signal, 0);
  assert.equal(result.results[0].status, 'deferred');
  assert.equal(result.results[0].error, 'fixture refusal');
  assert.equal(result.results[0].legacyPositionsAttempted, 0);
  assert.equal(result.results[1].error, 'fixture interruption');
  assert.equal(result.results[1].legacyPositionsAttempted, 8);
  assert.equal(Object.hasOwn(result, 'success'), false);
});

test('missing legacy counts stay missing and are never reconstructed from findings', () => {
  const value = { results: [{ findings: [{ verdict: 'INJECTABLE' }] }] };
  const result = normalize('sqliAutoProbe', value);
  assert.equal(Object.hasOwn(result, 'summary'), false);
  assert.equal(Object.hasOwn(result.results[0], 'legacyPositionsAttempted'), false);
  assert.equal(Object.hasOwn(result.results[0], 'positionsTested'), false);
  assert.equal(result.results[0].findings[0].verdict, 'CANDIDATE');
});

test('modern SQL counts, verdicts and notes pass through without reinterpretation', () => {
  const value = { summary: { candidate: 1, signal: 2, positionsTested: 3, positionsAttempted: 4 },
    results: [{ positionsTested: 3, positionResults: [{ stage: 'probes-completed' }],
      findings: [{ verdict: 'CANDIDATE' }, { verdict: 'SIGNAL' }] }], note: 'current note' };
  assert.equal(normalize('sqliAutoProbe', value), value);
  const noLegacyMarkers = { summary: { positionsTested: 6 }, results: [] };
  assert.equal(normalize('sqliAutoProbe', noLegacyMarkers), noLegacyMarkers);
});

test('legacy auth metadata becomes transport-only without classifying any response body', () => {
  const identities = Object.freeze(['anonymous', 'controlled-fixture']);
  const bodies = Object.freeze([{ identity: 'anonymous', status: 200, sha256: 'fixture-hash',
    response: { data: { accessible2xx: [1], note: 'likely IDOR', injectionConfirmedBy: 'business value' } } }]);
  const groups = Object.freeze([['anonymous', 'controlled-fixture']]);
  const value = Object.freeze({ results: bodies, identicalResponses: groups, identitiesWith2xx: identities,
    note: 'If a low-privilege/anonymous identity returns 2xx or an identical body to a privileged one, suspect broken auth (BFLA/BOLA).' });
  const result = normalize('authMatrixTest', value);
  assert.equal(result.identitiesWithTransport2xx, identities);
  assert.equal(result.results, bodies);
  assert.equal(result.identicalResponses, groups);
  assert.equal(Object.hasOwn(result, 'identitiesWith2xx'), false);
  assert.match(result.note, /transport\/body observations only/);
  assert.match(result.note, /Business access remains unverified/);
  assert.equal(Object.hasOwn(result, 'identitiesWithBusinessDenialSignals'), false);
  assert.equal(Object.hasOwn(result, 'identitiesWithUnknownAccess'), false);
  assert.equal(bodies[0].response.data.note, 'likely IDOR');
});

test('legacy object metadata preserves all IDs and exact distinct-body observations', () => {
  const values = Object.freeze([0, null, 'fixture-id', { value: 4 }]);
  const results = Object.freeze([{ value: 'fixture-id', status: 200, response: { data: { verdict: 'INJECTABLE' } } }]);
  const value = Object.freeze({ total: 4, results, accessible2xx: values, distinctBodyCount: 3,
    note: 'Many distinct 2xx bodies across sequential IDs => likely IDOR (you can read other objects).' });
  const result = normalize('idorProbe', value);
  assert.equal(result.transport2xxValues, values);
  assert.equal(result.distinctTransport2xxBodyCount, 3);
  assert.equal(result.total, 4);
  assert.equal(result.results, results);
  assert.equal(Object.hasOwn(result, 'accessible2xx'), false);
  assert.equal(Object.hasOwn(result, 'distinctBodyCount'), false);
  assert.equal(Object.hasOwn(result, 'accessUnknownValues'), false);
  assert.equal(Object.hasOwn(result, 'businessDeniedValues'), false);
  assert.match(result.note, /Business access remains unverified/);
});

test('legacy proof metadata renames the channel without touching evidence or actual values', () => {
  const evidence = Object.freeze({ value: 0, sample: { note: 'original artifact text', rows: [] },
    raw: { injectionConfirmedBy: 'business value' } });
  const channels = Object.freeze({ error: true, union: false, blind: false });
  const value = Object.freeze({ status: 'partial', summary: Object.freeze({ injectionConfirmedBy: 'error',
    channelsAvailable: channels, requests: 4, budgetHit: true }), evidence, waf: { label: 'original' } });
  const result = normalize('sqliProvePoc', value);
  assert.equal(result.summary.comparisonChannel, 'error');
  assert.equal(result.summary.channelsAvailable, channels);
  assert.equal(result.summary.requests, 4);
  assert.equal(result.summary.budgetHit, true);
  assert.equal(Object.hasOwn(result.summary, 'injectionConfirmedBy'), false);
  assert.equal(result.status, 'partial');
  assert.equal(result.evidence, evidence);
  assert.equal(result.waf, value.waf);
  assert.match(result.note, /not confirmation/);
});

test('modern transport/proof records preserve their complete current contract and note', () => {
  const records = [
    ['authMatrixTest', { identitiesWithTransport2xx: [], results: [], note: 'current' }],
    ['idorProbe', { transport2xxValues: [], distinctTransport2xxBodyCount: 0, note: 'current' }],
    ['sqliProvePoc', { summary: { comparisonChannel: 'none' }, evidence: {}, note: 'current' }],
  ];
  for (const [tool, value] of records) assert.equal(normalize(tool, value), value);
});

test('same-named fields under unrelated metadata or business data are not traversed', () => {
  const body = { accessible2xx: [1], identitiesWith2xx: ['fixture'], summary: { injectable: 2, injectionConfirmedBy: 'none' } };
  for (const tool of ['sqliAutoProbe', 'sqliProvePoc', 'authMatrixTest', 'idorProbe']) {
    const value = { response: { body }, data: body, results: [{ response: body }] };
    assert.equal(normalize(tool, value), value);
  }
});

test('mixed aliases retain the current value plus explicitly unverified legacy conflicts', () => {
  const old = Object.freeze(['legacy-fixture']);
  const current = Object.freeze(['current-fixture']);
  const result = normalize('idorProbe', { accessible2xx: old, transport2xxValues: current,
    distinctBodyCount: 3, distinctTransport2xxBodyCount: 2 });
  assert.equal(result.transport2xxValues, current);
  assert.equal(result.distinctTransport2xxBodyCount, 2);
  assert.deepEqual(result.legacyMetadataConflicts, [
    { field: 'transport2xxValues', legacyValue: old, currentValue: current, validation: 'unverified' },
    { field: 'distinctTransport2xxBodyCount', legacyValue: 3, currentValue: 2, validation: 'unverified' },
  ]);
  const summary = normalize('sqliAutoProbe', { summary: { injectable: 2, candidate: 1 }, results: [] }).summary;
  assert.equal(summary.candidate, 1);
  assert.equal(summary.legacyMetadataConflicts[0].legacyValue, 2);
});

test('normalization is idempotent and never mutates original metadata', () => {
  const values = [
    ['sqliAutoProbe', { summary: { injectable: 1, suspect: 0, positionsTested: 4 },
      results: [{ positionsTested: 4, findings: [{ verdict: 'INJECTABLE' }] }] }],
    ['sqliProvePoc', { summary: { injectionConfirmedBy: 'none' }, evidence: { value: null } }],
    ['authMatrixTest', { identitiesWith2xx: [], note: 'old' }],
    ['idorProbe', { accessible2xx: [], distinctBodyCount: 0, note: 'old' }],
  ];
  for (const [tool, value] of values) {
    const before = structuredClone(value);
    const first = normalize(tool, value);
    assert.deepEqual(value, before);
    assert.equal(normalize(tool, first), first);
  }
});

test('legacy markers are exact and no unobserved signal is inferred', () => {
  const value = { results: [{ findings: [{ verdict: 'injectable' }, { verdict: 'INJECTABLE?' },
    { verdict: 'SUSPECTED' }, { verdict: null }] }] };
  assert.equal(normalize('sqliAutoProbe', value), value);
  assert.equal(normalize('idorProbe', { results: [{ status: 200 }], distinctBodyCount: 1 }).distinctBodyCount, 1);
});
