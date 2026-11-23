import test from 'node:test';
import assert from 'node:assert/strict';
import { auditAuthFlowPolicy, validateAuthBoundary } from './auth-boundary-tools.mjs';
const obs = (evidenceRef, status = 200, body = { subject: 'owned-user', private: { accessible: true } }) => ({ evidenceRef, status, body, complete: true });
const args = () => ({ kind: 'revocation', expectedSubject: 'owned-user', subjectPath: ['subject'], protectedPath: ['private', 'accessible'], protectedValue: true,
  baseline: obs('normal'), probe: obs('after-revoke'), negative: obs('anonymous', 401, {}), lifecycleRef: 'logout-write', lifecycleDescription: 'Revoke own second session, then query protected resource using old session.', sameObjectRef: 'own-private-record' });
test('OAuth exact redirects, duplicate state, session binding, nonce and PKCE', () => {
  const r = auditAuthFlowPolicy({ callbackUrl: 'https://owned.test/cb.evil', allowedCallbacks: ['https://owned.test/cb'], authorizationUrl: 'https://idp.test/auth?response_type=code&state=x&state=y&nonce=z', expectedState: 's', expectedNonce: 'n' });
  for (const s of ['redirect-uri-not-exactly-registered', 'duplicate-state', 'state-missing-or-session-mismatch', 'oidc-nonce-missing-or-session-mismatch', 'pkce-s256-not-observed']) assert.ok(r.signals.includes(s));
  assert.ok(!JSON.stringify(r).includes('idp.test')); assert.equal(r.network_requests_sent, 0);
  assert.equal(auditAuthFlowPolicy({ callbackUrl: 'https://OWNED.test/cb', allowedCallbacks: ['https://owned.test/cb'] }).verdict, 'SIGNAL');
  assert.throws(() => auditAuthFlowPolicy({ callbackUrl: 'https://u:password@owned.test/cb', allowedCallbacks: ['https://owned.test/cb'] }));
});
test('CORS wildcard plus credentials is blocked, reflected origin remains only signal', () => {
  const r = auditAuthFlowPolicy({ cors: { requestOrigin: 'https://untrusted.test', allowOrigin: '*', allowCredentials: 'true' } });
  assert.equal(r.verdict, 'UNTESTED'); assert.match(r.notes.join(' '), /browser-blocked/);
  assert.equal(auditAuthFlowPolicy({ cors: { requestOrigin: 'https://untrusted.test', allowOrigin: 'https://untrusted.test', allowCredentials: 'true' } }).verdict, 'SIGNAL');
  assert.equal(auditAuthFlowPolicy({ cors: { requestOrigin: 'https://untrusted.test', allowOrigin: '\t https://untrusted.test ', allowCredentials: ' true\t' } }).verdict, 'SIGNAL');
});
test('all auth boundary kinds use subject-bound resource plus normal and denied controls', () => {
  for (const kind of ['password-reset', 'otp', 'mfa', 'session-fixation', 'revocation']) {
    const r = validateAuthBoundary({ ...args(), kind }); assert.equal(r.verdict, 'CANDIDATE'); assert.equal(r.confirmed, false);
  }
});
test('status-only, public resource, wrong subject, reused evidence, expired baseline fail closed', () => {
  for (const mutate of [a => { a.probe.body = {}; }, a => { a.probe.body.subject = 'other'; }]) {
    const a = args(); mutate(a); assert.equal(validateAuthBoundary(a).verdict, 'NO_SIGNAL');
  }
  for (const mutate of [a => { a.negative = obs('anonymous'); }, a => { a.negative.status = 403; a.negative.body = a.baseline.body; }, a => { a.probe.evidenceRef = 'normal'; }, a => { a.baseline.status = 401; }, a => { a.negative = obs('bad-control', 200, {}); }]) {
    const a = args(); mutate(a); assert.equal(validateAuthBoundary(a).verdict, 'UNTESTED');
  }
});
test('CSRF requires separate state-change evidence; own JSON keys only', () => {
  assert.throws(() => validateAuthBoundary({ ...args(), kind: 'csrf' }));
  const a = args(); a.probe.body = Object.create({ subject: 'owned-user', private: { accessible: true } });
  assert.equal(validateAuthBoundary(a).verdict, 'NO_SIGNAL');
});
