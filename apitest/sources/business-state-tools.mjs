// Offline model/evidence checks. Requests must go through the owned-task broker.
const modelSchema = {
  type: 'object', additionalProperties: false,
  properties: {
    states: { type: 'array', minItems: 2, maxItems: 64, items: { type: 'string', minLength: 1 } },
    initialState: { type: 'string' },
    transitions: { type: 'array', minItems: 1, maxItems: 128, items: { type: 'object', properties: {
      from: { type: 'string' }, to: { type: 'string' }, action: { type: 'string' },
      roles: { type: 'array', minItems: 1, items: { type: 'string' } },
      repeatable: { type: 'boolean' }
    }, required: ['from', 'to', 'action', 'roles'] } },
    boundaries: { type: 'array', maxItems: 16, items: { type: 'object', properties: {
      field: { type: 'string' }, min: { type: 'integer' }, max: { type: 'integer' }
    }, required: ['field', 'min', 'max'] } }
  }, required: ['states', 'initialState', 'transitions']
};
const observationSchema = { type: 'object', description: 'Sanitized fresh server-side observation, not a success flag or HTTP status.', properties: {
  state: { type: 'string' }, objectRef: { type: 'string' }, identityRef: { type: 'string' },
  evidenceRef: { type: 'string' }, complete: { type: 'boolean' }
}, required: ['state', 'objectRef', 'identityRef', 'evidenceRef', 'complete'] };
export const businessStateTools = [
  { name: 'businessStateModel', description: 'Offline state graph and bounded skip/reverse/replay/approval/boundary test plan. No HTTP or state changes; unreachable states remain explicit, never coverage.', inputSchema: modelSchema },
  { name: 'validateBusinessTransition', description: 'Offline comparison of a declared forbidden transition against fresh before/after server observations and an independent normal-flow control. At most CANDIDATE, never confirms a vulnerability or trusts HTTP 2xx.', inputSchema: {
    type: 'object', properties: { model: modelSchema, from: { type: 'string' }, to: { type: 'string' }, action: { type: 'string' }, role: { type: 'string' },
      before: observationSchema, after: observationSchema, controlBefore: observationSchema, controlAfter: observationSchema,
      attemptRef: { type: 'string' }, controlAttemptRef: { type: 'string' }, controlRole: { type: 'string' }
    }, required: ['model', 'from', 'to', 'action', 'role', 'before', 'after', 'controlBefore', 'controlAfter', 'attemptRef', 'controlAttemptRef', 'controlRole']
  } }
];

function nonempty(value) { return typeof value === 'string' && value.trim().length > 0 && value.length <= 256; }
function checkedModel(model) {
  if (!model || !Array.isArray(model.states) || model.states.length < 2 || model.states.length > 64 ||
      !model.states.every(nonempty) || new Set(model.states).size !== model.states.length || !model.states.includes(model.initialState) ||
      !Array.isArray(model.transitions) || !model.transitions.length || model.transitions.length > 128) throw new Error('Invalid bounded state model');
  const seen = new Set();
  for (const t of model.transitions) {
    if (!t || !model.states.includes(t.from) || !model.states.includes(t.to) || !nonempty(t.action) ||
        !Array.isArray(t.roles) || !t.roles.length || t.roles.length > 32 || !t.roles.every(nonempty) ||
        (t.repeatable !== undefined && typeof t.repeatable !== 'boolean')) throw new Error('Invalid transition');
    const key = JSON.stringify([t.from, t.action, t.to]);
    if (seen.has(key)) throw new Error('Duplicate transition; combine allowed roles');
    seen.add(key);
  }
  if (model.boundaries !== undefined && (!Array.isArray(model.boundaries) || model.boundaries.length > 16)) throw new Error('Invalid boundaries');
  for (const b of model.boundaries || []) {
    if (!b || !nonempty(b.field) || !Number.isSafeInteger(b.min) || !Number.isSafeInteger(b.max) || b.min > b.max ||
        !Number.isSafeInteger(b.min - 1) || !Number.isSafeInteger(b.max + 1)) throw new Error('Boundaries require safe integer units (money in minor units)');
  }
  return model;
}

export function businessStateModel(model) {
  checkedModel(model);
  const paths = new Map([[model.initialState, []]]);
  for (const state of paths.keys()) for (const t of model.transitions.filter(t => t.from === state)) {
    if (!paths.has(t.to)) paths.set(t.to, [...paths.get(state), t.action]);
  }
  const cases = [], add = value => { if (cases.length < 512) cases.push(value); };
  for (const t of model.transitions) {
    if (!paths.has(t.from)) continue;
    add({ kind: 'normal-control', ...t, setup: paths.get(t.from) });
    if (!t.repeatable) add({ kind: 'replay', from: t.to, action: t.action, to: t.to, requires: 'Fresh object read and side-effect count; same state alone cannot prove replay.' });
    if (!model.transitions.some(r => r.from === t.to && r.to === t.from)) add({ kind: 'reverse', from: t.to, to: t.from, action: t.action, requires: 'Map the real reverse request before sending; do not invent an endpoint.' });
    add({ kind: 'approval-role', from: t.from, to: t.to, action: t.action, excludedRoles: t.roles, requires: 'Separate verified lower-role identity and owned object.' });
    for (const state of model.states) {
      if (!paths.has(state) || state === t.from || state === t.to) continue;
      if (!model.transitions.some(r => r.from === state && r.action === t.action)) add({ kind: 'skip', from: state, to: t.to, action: t.action, setup: paths.get(state) });
    }
  }
  for (const b of model.boundaries || []) add({ kind: 'boundary', field: b.field, values: [...new Set([b.min - 1, b.min, b.min + 1, 0, -1, b.max - 1, b.max, b.max + 1])], requires: 'Use integer minor units; verify server ledger/quantity and restore disposable object.' });
  return { mode: 'analysis-only', network_requests_sent: 0, graph: model.transitions, paths: Object.fromEntries(paths), unreachable: model.states.filter(s => !paths.has(s)), cases, casesTruncated: cases.length === 512, verdict: 'UNTESTED', note: '计划不是覆盖率；每个用例需单独授权、预算、对照、恢复和独立复核。' };
}

export function validateBusinessTransition(args) {
  const { model, from, to, action, role, before, after, controlBefore, controlAfter, attemptRef, controlAttemptRef, controlRole } = args;
  checkedModel(model);
  const result = (verdict, reason) => ({ mode: 'supplied-evidence-only', verdict, reason, network_requests_sent: 0, confirmed: false,
    evidenceRefs: [before, after, controlBefore, controlAfter].map(o => o?.evidenceRef).filter(nonempty), note: '仅验证调用方证据的一致性；须由宿主独立复核，不能据此确认漏洞。' });
  if (![from, to].every(s => model.states.includes(s)) || !nonempty(action) || !nonempty(role)) throw new Error('Unknown transition or role');
  const observations = [before, after, controlBefore, controlAfter];
  if (!observations.every(o => o && o.complete === true && ['state', 'objectRef', 'identityRef', 'evidenceRef'].every(k => nonempty(o[k])))) return result('UNTESTED', 'missing-complete-server-observations');
  if (!nonempty(attemptRef) || !nonempty(controlAttemptRef) || new Set([attemptRef, controlAttemptRef, ...observations.map(o => o.evidenceRef)]).size !== 6) return result('UNTESTED', 'independent-evidence-required');
  if (before.objectRef !== after.objectRef || before.identityRef !== after.identityRef || before.state !== from ||
      controlBefore.objectRef !== controlAfter.objectRef || controlBefore.identityRef !== controlAfter.identityRef || before.objectRef === controlBefore.objectRef) return result('UNTESTED', 'object-identity-or-precondition-mismatch');
  const controls = model.transitions.filter(t => t.from === controlBefore.state && t.to === controlAfter.state && t.to === to && t.action === action && t.roles.includes(controlRole));
  if (!controls.length || from === to || controlBefore.state === controlAfter.state) return result('UNTESTED', 'normal-flow-control-or-observable-state-change-required');
  if (!model.transitions.some(t => t.action === action && t.to === to)) return result('UNTESTED', 'unknown-action-destination');
  const allowed = model.transitions.some(t => t.from === from && t.to === to && t.action === action && t.roles.includes(role));
  if (allowed) return result('NO_SIGNAL', 'declared-allowed-transition');
  return after.state === to ? result('CANDIDATE', 'forbidden-transition-persisted-in-supplied-evidence') : result('NO_SIGNAL', 'forbidden-destination-not-observed');
}
