const text = { type: 'string', minLength: 1, maxLength: 2048 };
const path = { type: 'array', minItems: 1, maxItems: 12, items: { type: 'string', minLength: 1 } };
const observation = { type: 'object', properties: {
  evidenceRef: text, complete: { type: 'boolean' }, status: { type: 'integer' }, body: { type: 'object' }
}, required: ['evidenceRef', 'complete', 'status', 'body'] };
export const authBoundaryTools = [
  { name: 'auditAuthFlowPolicy', description: 'Offline OAuth/OIDC callback and CORS policy checks from supplied URLs/headers. Does not call targets or echo codes/tokens/cookies; header/URL signals are not authentication bypass or browser exploit proof.', inputSchema: { type: 'object', properties: {
    callbackUrl: text, allowedCallbacks: { type: 'array', maxItems: 32, items: text },
    authorizationUrl: text, expectedState: text, expectedNonce: text,
    cors: { type: 'object', properties: { requestOrigin: text, allowOrigin: text, allowCredentials: text }, required: ['requestOrigin', 'allowOrigin'] }
  } } },
  { name: 'validateAuthBoundary', description: 'Offline semantic comparison of supplied normal, boundary and anonymous/denied regression evidence for reset, OTP, MFA, fixation or revocation. Requires lifecycle evidence and a subject-bound protected resource, never accepts status alone. CANDIDATE only, not live verification.', inputSchema: { type: 'object', properties: {
    kind: { type: 'string', enum: ['password-reset', 'otp', 'mfa', 'session-fixation', 'revocation'] },
    expectedSubject: text, subjectPath: path, protectedPath: path, protectedValue: {},
    baseline: observation, probe: observation, negative: observation,
    lifecycleRef: text, lifecycleDescription: text, sameObjectRef: text
  }, required: ['kind', 'expectedSubject', 'subjectPath', 'protectedPath', 'protectedValue', 'baseline', 'probe', 'negative', 'lifecycleRef', 'lifecycleDescription', 'sameObjectRef'] } }
];
const nonempty = value => typeof value === 'string' && value.trim().length > 0 && value.length <= 2048;
const httpUrl = value => {
  const u = new URL(value);
  if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password) throw new Error('Expected credential-free HTTP(S) URL');
  return u;
};
export function auditAuthFlowPolicy(args) {
  const signals = [], notes = [];
  if (args.callbackUrl !== undefined) {
    const callback = httpUrl(args.callbackUrl), allowed = args.allowedCallbacks;
    if (!Array.isArray(allowed) || !allowed.length || allowed.length > 32) throw new Error('Exact registered callback URLs required');
    const exact = value => { httpUrl(value); if (value.includes('#')) throw new Error('Registered callback cannot contain fragment'); return value; };
    // Compare the requested redirect_uri, not the eventual callback carrying code/state.
    if (!allowed.map(exact).includes(exact(args.callbackUrl))) signals.push('redirect-uri-not-exactly-registered');
    if (callback.protocol !== 'https:' && !['localhost', '127.0.0.1', '[::1]'].includes(callback.hostname)) signals.push('non-tls-callback');
    if (callback.searchParams.has('code') || callback.searchParams.has('access_token')) notes.push('supply-redirect-uri-before-provider-added-response-parameters');
  }
  if (args.authorizationUrl !== undefined) {
    const u = httpUrl(args.authorizationUrl), p = u.searchParams;
    for (const key of ['state', 'nonce', 'redirect_uri', 'code_challenge', 'code_challenge_method', 'response_type']) if (p.getAll(key).length > 1) signals.push(`duplicate-${key}`);
    if (!nonempty(args.expectedState)) notes.push('state-binding-untested-without-session-expectation');
    else if (p.get('state') !== args.expectedState) signals.push('state-missing-or-session-mismatch');
    if (nonempty(args.expectedNonce) && p.get('nonce') !== args.expectedNonce) signals.push('oidc-nonce-missing-or-session-mismatch');
    if (p.get('response_type')?.split(' ').includes('code') && (!p.get('code_challenge') || p.get('code_challenge_method') !== 'S256')) signals.push('pkce-s256-not-observed');
    if (p.get('redirect_uri') && args.callbackUrl && p.get('redirect_uri') !== args.callbackUrl) signals.push('authorization-redirect-uri-differs-from-reviewed-callback');
    if (p.get('response_type')?.split(' ').includes('token')) signals.push('implicit-token-flow-observed');
    notes.push('callback-state-nonce-pkce-and-code-replay-must-be-checked-at-server-not-only-in-authorization-url');
  }
  if (args.cors !== undefined) {
    const c = args.cors;
    if (!c || !nonempty(c.requestOrigin) || !nonempty(c.allowOrigin)) throw new Error('CORS origin and response header required');
    const stripOWS = value => typeof value === 'string' ? value.replace(/^[ \t]+|[ \t]+$/g, '') : value;
    const allowOrigin = stripOWS(c.allowOrigin), allowCredentials = stripOWS(c.allowCredentials);
    if (allowOrigin === '*' && allowCredentials === 'true') notes.push('wildcard-with-credentials-is-browser-blocked-not-exploitable-proof');
    else if (allowOrigin === stripOWS(c.requestOrigin) && allowCredentials === 'true') signals.push('credentialed-request-origin-allowed-requires-untrusted-origin-browser-read');
    if (allowOrigin === 'null') signals.push('null-origin-allowed-review-sandboxed-origin');
    notes.push('cors-headers-do-not-prove-csrf-or-readable-sensitive-data');
  }
  return { mode: 'analysis-only', verdict: signals.length ? 'SIGNAL' : 'UNTESTED', signals, notes, network_requests_sent: 0, confirmed: false };
}
function ownValue(body, segments) {
  if (!Array.isArray(segments) || !segments.length || segments.length > 12 || !segments.every(nonempty)) throw new Error('Explicit nonempty JSON path required');
  let value = body;
  for (const key of segments) { if (!value || typeof value !== 'object' || !Object.hasOwn(value, key)) return { exists: false }; value = value[key]; }
  return { exists: true, value };
}
export function validateAuthBoundary(args) {
  const { kind, baseline, probe, negative, expectedSubject, lifecycleRef, lifecycleDescription, sameObjectRef } = args;
  if (!['password-reset', 'otp', 'mfa', 'session-fixation', 'revocation'].includes(kind)) throw new Error('Unknown authentication boundary');
  const evidenceRefs = [baseline?.evidenceRef, probe?.evidenceRef, negative?.evidenceRef, lifecycleRef].filter(nonempty);
  const result = (verdict, reason) => ({ mode: 'supplied-evidence-only', verdict, reason, evidenceRefs, network_requests_sent: 0, confirmed: false, note: '调用方提供的证据只能形成候选；不鉴真登录/注销/重置动作，须独立复核。' });
  if (![expectedSubject, lifecycleRef, lifecycleDescription, sameObjectRef].every(nonempty) || !Object.hasOwn(args, 'protectedValue') ||
      !['string', 'number', 'boolean'].includes(typeof args.protectedValue) || args.protectedValue === '' || args.protectedValue === false) return result('UNTESTED', 'explicit-subject-resource-and-lifecycle-evidence-required');
  const observations = [baseline, probe, negative];
  if (!observations.every(o => o && o.complete === true && nonempty(o.evidenceRef) && Number.isInteger(o.status) && o.status >= 200 && o.status < 600 && o.body && typeof o.body === 'object') ||
      new Set(evidenceRefs).size !== 4) return result('UNTESTED', 'three-complete-independent-responses-and-lifecycle-required');
  const subjectResourceMatch = o => {
    const subject = ownValue(o.body, args.subjectPath), resource = ownValue(o.body, args.protectedPath);
    return subject.exists && subject.value === expectedSubject && resource.exists && resource.value === args.protectedValue;
  };
  const access = o => o.status >= 200 && o.status < 300 && subjectResourceMatch(o);
  if (!access(baseline)) return result('UNTESTED', 'normal-subject-bound-resource-control-failed');
  if (subjectResourceMatch(negative)) return result('UNTESTED', 'negative-control-also-has-resource-may-be-public');
  // An unrelated/empty negative response is not a meaningful denied control.
  if (![401, 403].includes(negative.status) && ownValue(negative.body, args.protectedPath).value !== false) return result('UNTESTED', 'explicit-denied-negative-control-required');
  return access(probe) ? result('CANDIDATE', 'subject-bound-resource-survives-declared-authentication-boundary') : result('NO_SIGNAL', 'protected-resource-not-observed-after-boundary');
}
