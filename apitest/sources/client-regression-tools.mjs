const kinds = ['dom-render', 'stored-render', 'postmessage', 'prototype-isolation'];
const ref = { type: 'string', minLength: 1, maxLength: 256 };
const run = { type: 'object', properties: {
  evidenceRef: ref, fixtureId: ref, complete: { type: 'boolean' },
  expectedEffectObserved: { type: 'boolean' }, unexpectedEffectObserved: { type: 'boolean' },
  freshDocument: { type: 'boolean' }
}, required: ['evidenceRef', 'fixtureId', 'complete', 'expectedEffectObserved', 'unexpectedEffectObserved'] };
export const clientRegressionTools = [
  { name: 'validateClientRegression', description: 'Offline defensive validation of a developer-owned browser fixture trace for DOM/stored rendering, PostMessage or prototype isolation. Requires an exercised browser observer and independent baseline/variant/recovery; HTTP reflection is not execution evidence.', inputSchema: { type: 'object', properties: {
    kind: { type: 'string', enum: kinds }, sourceReviewRef: ref, observerEvidenceRef: ref,
    observerControlObserved: { type: 'boolean' }, baseline: run, variant: run, recovery: run
  }, required: ['kind', 'sourceReviewRef', 'observerEvidenceRef', 'observerControlObserved', 'baseline', 'variant', 'recovery'] } }
];

const validRef = s => typeof s === 'string' && s.trim().length > 0 && s.length <= 256;
export function validateClientRegression({ kind, sourceReviewRef, observerEvidenceRef, observerControlObserved, baseline, variant, recovery }) {
  if (!kinds.includes(kind)) throw new Error('Unknown client regression kind');
  const runs = [baseline, variant, recovery];
  const evidenceRefs = [sourceReviewRef, observerEvidenceRef, ...runs.map(r => r?.evidenceRef)].filter(validRef);
  const result = (verdict, reason) => ({ mode: 'supplied-browser-evidence-only', kind, verdict, reason, confirmed: false, network_requests_sent: 0, evidenceRefs });
  if (new Set(evidenceRefs).size !== 5 || observerControlObserved !== true || !runs.every(r => r && r.complete === true && validRef(r.fixtureId) &&
      typeof r.expectedEffectObserved === 'boolean' && typeof r.unexpectedEffectObserved === 'boolean')) return result('UNTESTED', 'distinct-complete-observations-and-exercised-browser-observer-required');
  if (!runs.every(r => r.fixtureId === baseline.fixtureId) || !baseline.expectedEffectObserved || !recovery.expectedEffectObserved ||
      baseline.unexpectedEffectObserved || recovery.unexpectedEffectObserved) return result('UNTESTED', 'normal-or-recovery-control-not-comparable');
  if (kind === 'stored-render' && (variant.freshDocument !== true || recovery.freshDocument !== true)) return result('UNTESTED', 'stored-render-needs-fresh-document-readback');
  if (variant.unexpectedEffectObserved) return result('CANDIDATE', 'instrumented-browser-fixture-observed-unexpected-effect');
  if (!variant.expectedEffectObserved) return result('UNTESTED', 'negative-variant-never-exercised-expected-path');
  return result('NO_SIGNAL', 'browser-fixture-observed-expected-effect-only');
}
