const controls = {
  upload: ['contentTypeValidated', 'sizeBounded', 'uploadAuthorized', 'storedOutsideExecutableRoot', 'downloadIsolated'],
  'file-path': ['canonicalRootEnforced', 'symlinkEscapeBlocked', 'readWriteAuthorized'],
  template: ['untrustedInputPassedAsData', 'dynamicTemplateSourceDisabled'],
  xml: ['dtdDisabled', 'externalEntitiesDisabled', 'networkResolutionDisabled'],
  deserialization: ['schemaBoundDataOnly', 'runtimeTypeConstructionDisabled', 'remoteLookupDisabled'],
  command: ['fixedExecutable', 'shellDisabled', 'argumentsValidated'],
  'http-framing': ['ambiguousFramingRejected', 'edgeAndOriginAgree', 'invalidConnectionClosed'],
  cache: ['privateResponsesNotShared', 'cacheKeyMatchesRepresentation', 'untrustedInputsNotCachedAcrossUsers']
};
const surfaces = Object.keys(controls);
const ref = { type: 'string', minLength: 1, maxLength: 256 };
const observation = { type: 'object', properties: { evidenceRef: ref, complete: { type: 'boolean' },
  fixtureId: ref, accepted: { type: 'boolean' }, consumerObserved: { type: 'boolean' }, effectCount: { type: 'integer', minimum: 0 }
}, required: ['evidenceRef', 'complete', 'fixtureId', 'accepted', 'consumerObserved', 'effectCount'] };
export const parserRegressionTools = [
  { name: 'auditParserControls', description: 'Offline defensive policy coverage for uploads, file paths, template, XML, deserialization/JNDI, command, HTTP framing and cache. Accepts declared control observations, never generates payloads or performs requests.', inputSchema: { type: 'object', properties: {
    surface: { type: 'string', enum: surfaces }, controls: { type: 'object', description: 'Exact control keys depend on surface; see oneOf.', properties: Object.fromEntries([...new Set(Object.values(controls).flat())].map(key => [key, { type: ['boolean', 'null'] }])), additionalProperties: false }
  }, required: ['surface', 'controls'], oneOf: surfaces.map(surface => ({ properties: {
    surface: { const: surface }, controls: { type: 'object', properties: Object.fromEntries(controls[surface].map(key => [key, { type: ['boolean', 'null'] }])), additionalProperties: false }
  } })) } },
  { name: 'validateParserRegression', description: 'Offline defensive parser regression comparing a normal fixture with an expected-rejected synthetic input and an independent recovery read. Uses instrumented consumer/effect evidence, not HTTP status, reflection or error strings.', inputSchema: { type: 'object', properties: {
    surface: { type: 'string', enum: surfaces }, baseline: observation, rejectedInput: observation, recovery: observation
  }, required: ['surface', 'baseline', 'rejectedInput', 'recovery'] } }
];
const validRef = s => typeof s === 'string' && s.trim().length && s.length <= 256;
const mode = { mode: 'supplied-evidence-only', network_requests_sent: 0, confirmed: false };
function keys(surface) {
  if (!surfaces.includes(surface)) throw new Error('Unknown parser control surface');
  return controls[surface];
}
export function auditParserControls({ surface, controls: evidence }) {
  const applicable = keys(surface);
  if (!evidence || typeof evidence !== 'object' || Array.isArray(evidence)) throw new Error('Control observations must be an object');
  for (const [key, value] of Object.entries(evidence)) if (!applicable.includes(key) || ![true, false, null].includes(value)) throw new Error(`Invalid control observation; valid keys for ${surface}: ${applicable.join(', ')}`);
  const missing = [], notRecorded = [], observed = [];
  for (const key of applicable) {
    if (evidence[key] === true) observed.push(key);
    else if (evidence[key] === false) missing.push(key);
    else notRecorded.push(key);
  }
  return { ...mode, surface, verdict: missing.length ? 'SIGNAL' : notRecorded.length ? 'UNTESTED' : 'NO_SIGNAL', observed, missing, notRecorded };
}
export function validateParserRegression({ surface, baseline, rejectedInput, recovery }) {
  keys(surface);
  const samples = [baseline, rejectedInput, recovery];
  const evidenceRefs = samples.map(o => o?.evidenceRef).filter(validRef);
  const result = (verdict, reason) => ({ ...mode, surface, verdict, reason, evidenceRefs });
  if (new Set(evidenceRefs).size !== 3 || !samples.every(o => o && o.complete === true && validRef(o.fixtureId) &&
      typeof o.accepted === 'boolean' && typeof o.consumerObserved === 'boolean' && Number.isSafeInteger(o.effectCount) && o.effectCount >= 0)) {
    return result('UNTESTED', 'distinct-complete-fixture-observations-required');
  }
  if (!samples.every(o => o.fixtureId === baseline.fixtureId) || !baseline.accepted || !baseline.consumerObserved ||
      !recovery.accepted || !recovery.consumerObserved || baseline.effectCount !== recovery.effectCount) {
    return result('UNTESTED', 'normal-or-recovery-control-not-comparable');
  }
  if (rejectedInput.consumerObserved || rejectedInput.effectCount > 0) return result('CANDIDATE', 'rejected-fixture-reached-protected-consumer-or-recorded-effect');
  if (rejectedInput.accepted) return result('SIGNAL', 'accepted-without-observed-consumer-or-effect');
  return result('NO_SIGNAL', 'rejected-without-observed-consumer-or-effect');
}
