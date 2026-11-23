import test from 'node:test';
import assert from 'node:assert/strict';
import { businessStateModel, validateBusinessTransition } from './business-state-tools.mjs';
const model = { states: ['draft', 'approved', 'paid', 'orphan'], initialState: 'draft', transitions: [
  { from: 'draft', to: 'approved', action: 'approve', roles: ['approver'] },
  { from: 'approved', to: 'paid', action: 'pay', roles: ['payer'] }
], boundaries: [{ field: 'amountMinor', min: 1, max: 100 }] };
const observation = (state, objectRef, evidenceRef) => ({ state, objectRef, evidenceRef, identityRef: 'owned-user', complete: true });
const evidence = () => ({ model, from: 'draft', to: 'paid', action: 'pay', role: 'payer', controlRole: 'payer', attemptRef: 'write-1', controlAttemptRef: 'write-2',
  before: observation('draft', 'order-1', 'read-1'), after: observation('paid', 'order-1', 'read-2'),
  controlBefore: observation('approved', 'order-2', 'read-3'), controlAfter: observation('paid', 'order-2', 'read-4') });
test('graph, unreachable nodes, deterministic skip/replay/reverse/role and exact money boundaries', () => {
  const result = businessStateModel(model);
  assert.deepEqual(result.paths.paid, ['approve', 'pay']);
  assert.deepEqual(result.unreachable, ['orphan']);
  for (const kind of ['skip', 'replay', 'reverse', 'approval-role', 'boundary']) assert.ok(result.cases.some(c => c.kind === kind));
  assert.equal(result.network_requests_sent, 0);
  assert.deepEqual(businessStateModel(model), result);
});
test('forbidden persisted transition is candidate, never confirmation', () => {
  assert.equal(validateBusinessTransition(evidence()).verdict, 'CANDIDATE');
  assert.equal(validateBusinessTransition(evidence()).confirmed, false);
});
test('2xx, reused evidence, wrong objects, and failed controls cannot confirm', () => {
  for (const mutate of [e => { delete e.after.state; e.after.status = 200; }, e => { e.after.evidenceRef = e.before.evidenceRef; },
    e => { e.after.objectRef = 'another'; }, e => { e.controlAfter.state = 'draft'; }, e => { e.after.complete = false; }]) {
    const e = evidence(); mutate(e); assert.equal(validateBusinessTransition(e).verdict, 'UNTESTED');
  }
  const blocked = evidence(); blocked.after.state = 'draft'; assert.equal(validateBusinessTransition(blocked).verdict, 'NO_SIGNAL');
});
test('approval bypass and legal transitions are distinct', () => {
  const e = evidence(); Object.assign(e, { from: 'approved', role: 'viewer' }); e.before.state = 'approved';
  assert.equal(validateBusinessTransition(e).verdict, 'CANDIDATE');
  e.role = 'payer'; assert.equal(validateBusinessTransition(e).verdict, 'NO_SIGNAL');
});
test('unsafe bounds, duplicate states and unknown edges fail closed', () => {
  assert.throws(() => businessStateModel({ ...model, states: ['draft', 'draft'] }));
  assert.throws(() => businessStateModel({ ...model, boundaries: [{ field: 'x', min: 0, max: Number.MAX_SAFE_INTEGER }] }));
  assert.throws(() => businessStateModel({ ...model, transitions: [{ ...model.transitions[0], to: 'unknown' }] }));
});
