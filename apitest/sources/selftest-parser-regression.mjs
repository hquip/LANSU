import test from 'node:test';
import assert from 'node:assert/strict';
import { auditParserControls, validateParserRegression } from './parser-regression-tools.mjs';

const obs = (evidenceRef, normal = true) => ({ evidenceRef, fixtureId: 'owned-local-parser', complete: true, accepted: normal, consumerObserved: normal, effectCount: normal ? 1 : 0 });
const cases = () => ({ surface: 'xml', baseline: obs('normal-before'), rejectedInput: obs('rejected', false), recovery: obs('normal-after') });

test('distinguishes missing and unrecorded controls for every surface', () => {
  for (const surface of ['upload', 'file-path', 'template', 'xml', 'deserialization', 'command', 'http-framing', 'cache']) {
    const initial = auditParserControls({ surface, controls: {} });
    assert.ok(initial.notRecorded.length >= 2);
    assert.equal(initial.verdict, 'UNTESTED');
    const controls = Object.fromEntries(initial.notRecorded.map(k => [k, true]));
    assert.equal(auditParserControls({ surface, controls }).verdict, 'NO_SIGNAL');
    controls[initial.notRecorded[0]] = false;
    assert.equal(auditParserControls({ surface, controls }).verdict, 'SIGNAL');
    assert.equal(initial.network_requests_sent, 0);
  }
  assert.throws(() => auditParserControls({ surface: '__proto__', controls: {} }));
  assert.throws(() => auditParserControls({ surface: 'xml', controls: { dtdDisabled: 'true' } }));
  assert.throws(() => auditParserControls({ surface: 'xml', controls: { networkFetchingDisabled: true } }), /networkResolutionDisabled/);
  assert.equal(auditParserControls({ surface: 'upload', controls: { uploadAuthorized: false } }).verdict, 'SIGNAL');
});

test('differential needs instrumented consumer or effect; never confirms', () => {
  const input = cases();
  assert.equal(validateParserRegression(input).verdict, 'NO_SIGNAL');
  input.rejectedInput.accepted = true;
  assert.equal(validateParserRegression(input).verdict, 'SIGNAL');
  input.rejectedInput.effectCount = 1;
  const result = validateParserRegression(input);
  assert.equal(result.verdict, 'CANDIDATE');
  assert.equal(result.confirmed, false);
});

test('missing, truncated, mismatched or duplicate observations are untested', () => {
  for (const change of [x => { x.recovery.fixtureId = 'other'; }, x => { x.recovery.consumerObserved = false; },
    x => { x.rejectedInput.complete = false; }, x => { x.rejectedInput = { status: 200, body: 'reflected' }; },
    x => { x.recovery.evidenceRef = x.baseline.evidenceRef; }, x => { x.recovery.effectCount = 2; }]) {
    const input = cases(); change(input); assert.equal(validateParserRegression(input).verdict, 'UNTESTED');
  }
});
