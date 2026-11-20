#!/usr/bin/env node
/** Business-safety/evidence regressions through a real stdio MCP and loopback HTTP only. */
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const seen = [];
let ownedOrders = 0;
const normal = JSON.stringify({ rows: [{ id: 'owned-123', detail: 'Controlled fixture record. '.repeat(12) }] });
const fixture = http.createServer(async (req, res) => {
  let body = '';
  for await (const chunk of req) body += chunk;
  const url = new URL(req.url, 'http://localhost');
  seen.push({ method: req.method, path: url.pathname, cookie: req.headers.cookie, body });
  res.setHeader('content-type', 'application/json');
  if (url.pathname === '/write-redirect') { ownedOrders++; res.statusCode = 307; res.setHeader('location', '/orders'); return res.end('{"redirect":true}'); }
  if (url.pathname === '/orders') { ownedOrders++; return res.end(normal); }
  if (url.pathname === '/fixture/reset') { ownedOrders = 0; return res.end('{"restored":true}'); }
  if (url.pathname.startsWith('/deny/')) return res.end(JSON.stringify({ code: 403, message: 'Forbidden', path: req.url }));
  if (url.pathname === '/deny-identities') return res.end('{"code":401,"message":"NotLogin"}');
  if (url.pathname.startsWith('/public/')) return res.end('{"shared":true,"title":"Public document"}');
  if (url.pathname.startsWith('/echo/')) return res.end(JSON.stringify({ reflectedPath: req.url }));
  if (url.pathname === '/cookies' && req.headers.cookie !== 'sid=fixture; nonce=fixed') return res.end('{"code":401,"message":"NotLogin"}');
  if (url.pathname === '/bad-baseline') return res.end('{"code":403,"message":"Forbidden"}');
  if (url.pathname === '/type-validation') {
    if (!/^\d+$/.test(url.searchParams.get('q') || '')) {
      res.statusCode = 422;
      return res.end('{"message":"invalid input syntax for type integer"}');
    }
    return res.end(normal);
  }
  if (url.pathname === '/proof-sample') {
    const q = url.searchParams.get('q') || '';
    if (q.includes('extractvalue')) {
      const value = q.includes('COUNT(*)') ? '1' : q.includes('SELECT column_name') ? 'secret_value' : q.includes('SELECT secret_value FROM fixture_table') ? 'sensitive-test-value' : 'synthetic-version';
      return res.end(JSON.stringify({ error: `~${value}~` }));
    }
    return res.end(q.includes('(1=2)') ? '{"rows":[]}' : normal);
  }
  if (url.pathname === '/search') {
    const q = JSON.parse(body).q;
    // A synthetic paired signal: no database or actual SQL execution exists in this fixture.
    return res.end(String(q).includes('AND 1=2') ? '{"rows":[]}' : normal);
  }
  if (url.pathname === '/delays' && (url.searchParams.get('q') || '').includes('SLEEP')) await new Promise(resolve => setTimeout(resolve, 500));
  return res.end(normal);
});
await new Promise(resolve => fixture.listen(0, '127.0.0.1', resolve));
const base = `http://127.0.0.1:${fixture.address().port}`;
const child = spawn(process.execPath, [join(here, 'server.js')], { cwd: here, windowsHide: true });
const closed = new Promise(resolve => child.once('close', resolve));
const pending = new Map();
let buffer = '', stderr = '', nextId = 0, checks = 0;
const fail = error => { for (const item of pending.values()) item.reject(error); pending.clear(); };
child.on('error', fail);
child.on('exit', code => fail(new Error(`MCP exited ${code}: ${stderr.slice(0, 300)}`)));
child.stderr.on('data', chunk => { stderr += chunk.toString(); });
child.stdout.setEncoding('utf8');
child.stdout.on('data', chunk => {
  buffer += chunk;
  const lines = buffer.split('\n'); buffer = lines.pop() || '';
  for (const line of lines) {
    if (!line.trim()) continue;
    let message;
    try { message = JSON.parse(line); } catch (error) { fail(error); continue; }
    const item = pending.get(message.id);
    if (!item) continue;
    pending.delete(message.id);
    if (message.error) item.reject(new Error(JSON.stringify(message.error)));
    else item.resolve(message.result);
  }
});
function request(method, params) {
  return new Promise((resolve, reject) => {
    const id = ++nextId; pending.set(id, { resolve, reject });
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
  });
}
async function call(name, args, expectedMcpError = false) {
  const result = await request('tools/call', { name, arguments: args });
  const output = JSON.parse(result.content[0].text);
  // Negative cases explicitly require the wire error flag; ordinary calls require success.
  assert.equal(Boolean(result.isError), expectedMcpError, JSON.stringify(result));
  return output;
}
const probe = (req, extra = {}) => call('sqliAutoProbe', {
  requests: [req], includeHeaders: false, includePathNumeric: false, ...extra,
});
const check = (label, verify) => { verify(); checks++; console.log(`PASS ${label}`); };
const timer = setTimeout(() => { fail(new Error('Loopback regression timed out')); child.kill(); }, 30000);
try {
  await request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'business-evidence-fixture', version: '1' } });
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
  const list = await request('tools/list', {});
  check('SQLi tools and execution schema remain discoverable without duplicate names', () => {
    const names = new Set(list.tools.map(tool => tool.name));
    assert.equal(names.size, list.tools.length);
    for (const name of ['sqliAutoProbe', 'sqliProvePoc']) assert.ok(names.has(name), `Missing required tool: ${name}`);
    assert.deepEqual(list.tools.find(t => t.name === 'sqliAutoProbe').inputSchema.properties.requests.items.properties.execution.properties.effect.enum, ['query', 'controlled-write', 'unknown']);
  });
  const create = { method: 'POST', url: `${base}/orders`, contentType: 'application/json', body: '{"q":"123"}' };
  for (const extra of [{}, { allowDestructive: true }]) {
    const output = await probe(create, extra);
    check('unknown POST deferred before baseline including deprecated bypass', () => {
      assert.equal(output.summary.deferredRequests, 1); assert.equal(output.summary.requestAttempts, 0); assert.equal(ownedOrders, 0);
    });
  }
  const unknownGet = await probe({ method: 'GET', url: `${base}/orders?q=123`, execution: { effect: 'unknown', basis: 'Unverified effect.' } });
  check('explicit unknown GET deferred', () => { assert.equal(unknownGet.summary.deferredRequests, 1); assert.equal(ownedOrders, 0); });
  const incomplete = await probe({ ...create, execution: { effect: 'controlled-write', basis: 'Isolated own test account.', maxRequests: 3 } });
  check('controlled write requires test object and recovery', () => { assert.equal(incomplete.summary.deferredRequests, 1); assert.equal(ownedOrders, 0); });
  const zero = await probe({ ...create, execution: { effect: 'controlled-write', basis: 'Isolated own test account.', testObject: 'fixture-owned account/order collection', recovery: 'Reset fixture order count and read it back.', maxRequests: 0 } });
  check('zero budget cannot count as completed/clean', () => { assert.equal(zero.summary.positionsTested, 0); assert.equal(zero.summary.requestAttempts, 0); assert.equal(ownedOrders, 0); });
  const controlled = await probe({ ...create, execution: { effect: 'controlled-write', basis: 'Owned in-memory fixture supports repeated creates.', testObject: 'fixture-owned account/order collection', recovery: 'POST /fixture/reset then verify in-memory count is zero.', maxRequests: 3 } });
  check('controlled write budget includes baseline/probes and retains partial evidence', () => {
    assert.equal(ownedOrders, 3); assert.equal(controlled.summary.requestAttempts, 3);
    assert.equal(controlled.summary.positionsAttempted, 1); assert.equal(controlled.summary.positionsWithUsableBaseline, 1);
    assert.equal(controlled.summary.positionsTested, 0); assert.equal(controlled.results[0].positionResults[0].stage, 'partial-budget');
    assert.equal(controlled.results[0].positionResults[0].probes.length, 2); assert.equal(controlled.results[0].positionResults[0].verdict, 'SIGNAL');
    assert.equal(controlled.results[0].positionResults[0].baseline.response.data, normal);
  });
  await fetch(`${base}/fixture/reset`, { method: 'POST' });
  check('caller executes and verifies restoration', () => assert.equal(ownedOrders, 0));
  const queried = await probe({ method: 'POST', url: `${base}/search`, contentType: 'application/json', body: '{"q":"123"}', execution: { effect: 'query', basis: 'Loopback handler only reads the supplied filter and returns fixture rows.' } });
  check('query POST runs normally and retains paired candidate signal', () => {
    assert.equal(queried.summary.deferredRequests, 0); assert.equal(queried.summary.positionsTested, 1); assert.equal(queried.summary.requestAttempts, 8);
    assert.equal(queried.summary.candidate, 1); assert.equal(queried.results[0].findings[0].verdict, 'CANDIDATE');
    assert.match(queried.note, /不是已确认可利用漏洞/); assert.ok(!('injectable' in queried.summary));
  });
  const noBasis = await probe({ method: 'POST', url: `${base}/search`, body: '{"q":"123"}', execution: { effect: 'query', basis: '' } });
  check('query POST must supply repeatability basis', () => { assert.equal(noBasis.summary.requestAttempts, 0); assert.equal(noBasis.summary.deferredRequests, 1); });
  const redirectWrite = await probe({ ...create, url: `${base}/write-redirect`, execution: { effect: 'controlled-write', basis: 'Owned fixture count only.', testObject: 'fixture counter', recovery: 'Reset fixture counter.', maxRequests: 1 } });
  check('307 controlled write baseline cannot repeat outside request budget', () => {
    assert.equal(ownedOrders, 1); assert.equal(redirectWrite.summary.requestAttempts, 1);
    assert.equal(redirectWrite.summary.positionsWithUsableBaseline, 0); assert.equal(redirectWrite.results[0].positionResults[0].baseline.response.status, 307);
  });
  await fetch(`${base}/fixture/reset`, { method: 'POST' });
  const timingLimited = await probe({ method: 'GET', url: `${base}/delays?q=123`, execution: { effect: 'query', basis: 'Fixture handler returns static rows and synthetic delays only.', maxRequests: 8 } }, { timeBlindMs: 500 });
  check('timing confirmation consumes budget and cannot claim completed verification', () => {
    assert.equal(timingLimited.summary.requestAttempts, 8); assert.equal(timingLimited.summary.positionsTested, 0); assert.equal(timingLimited.summary.candidate, 0);
    assert.equal(timingLimited.results[0].positionResults[0].stage, 'partial-budget');
    assert.match(timingLimited.results[0].positionResults[0].reason, /confirmation-budget/);
  });
  const timingConfirmed = await probe({ method: 'GET', url: `${base}/delays?q=123`, execution: { effect: 'query', basis: 'Fixture-only synthetic delays.', maxRequests: 9 } }, { timeBlindMs: 500 });
  check('confirmed timing candidate retains ninth request and response evidence', () => {
    assert.equal(timingConfirmed.summary.requestAttempts, 9); assert.equal(timingConfirmed.summary.positionsTested, 1); assert.equal(timingConfirmed.summary.candidate, 1);
    assert.equal(timingConfirmed.results[0].positionResults[0].confirmation.response.status, 200);
  });
  const multiLimited = await probe({ method: 'POST', url: `${base}/special`, contentType: 'application/json', body: '{"q":"123","next":"1"}', execution: { effect: 'query', basis: 'Static fixture response only.', maxRequests: 2 } });
  check('exhausted budget keeps later positions unexecuted', () => {
    assert.equal(multiLimited.results[0].positionsPlanned, 2); assert.equal(multiLimited.summary.positionsAttempted, 1); assert.equal(multiLimited.summary.positionsTested, 0);
    assert.equal(multiLimited.results[0].positionResults[1].stage, 'not-executed'); assert.equal(multiLimited.results[0].positionResults[1].verdict, 'UNTESTED');
  });
  const proofRequest = { method: 'POST', url: `${base}/orders`, contentType: 'application/json', body: '{"q":"x9INJx9"}' };
  const proofDeferred = await call('sqliProvePoc', { request: proofRequest, origValue: '123' });
  check('minimal proof cannot repeat unknown business writes', () => { assert.equal(proofDeferred.status, 'deferred'); assert.equal(proofDeferred.summary.requestAttempts, 0); assert.equal(ownedOrders, 0); });
  const proofControlled = await call('sqliProvePoc', { request: { ...proofRequest, execution: { effect: 'controlled-write', basis: 'Owned fixture counter and bounded repeated writes.', testObject: 'fixture counter', recovery: 'POST fixture/reset and verify counter.', maxRequests: 2 } }, origValue: '123', requestBudget: 20, wafBypass: false, technique: 'boolean', intents: [] }, true);
  check('minimal proof obeys tighter controlled-write budget during calibration', () => {
    assert.equal(ownedOrders, 2); assert.equal(proofControlled.summary.requestAttempts, 2); assert.equal(proofControlled.summary.requestBudget, 2);
    assert.equal(proofControlled.status, 'partial-budget'); assert.equal(proofControlled.requestEvidence.length, 2);
  });
  await fetch(`${base}/fixture/reset`, { method: 'POST' });
  const proofRedirect = await call('sqliProvePoc', { request: { ...proofRequest, url: `${base}/write-redirect`, execution: { effect: 'controlled-write', basis: 'Owned fixture counter.', testObject: 'fixture counter', recovery: 'Reset fixture count.', maxRequests: 1 } }, origValue: '123', wafBypass: false });
  check('minimal proof preserves 307 response and cannot resend POST', () => {
    assert.equal(ownedOrders, 1); assert.equal(proofRedirect.status, 'baseline-rejected'); assert.equal(proofRedirect.summary.requestAttempts, 1);
    assert.equal(proofRedirect.requestEvidence[0].response.status, 307);
  });
  await fetch(`${base}/fixture/reset`, { method: 'POST' });
  const proofQuery = await call('sqliProvePoc', { request: { ...proofRequest, url: `${base}/special`, execution: { effect: 'query', basis: 'Returns a constant synthetic response without side effects.' } }, origValue: '123', requestBudget: 3, technique: 'boolean', wafBypass: false, intents: [] });
  check('minimal proof keeps query POST capability and channel uncertainty', () => {
    assert.equal(proofQuery.status, 'completed'); assert.equal(proofQuery.summary.requestAttempts, 3); assert.equal(proofQuery.summary.comparisonChannel, 'none');
    assert.ok(!('injectionConfirmedBy' in proofQuery.summary));
  });
  const proofZero = await call('sqliProvePoc', { request: { url: `${base}/special?q=x9INJx9` }, origValue: '123', requestBudget: 0 }, true);
  check('minimal proof rejects zero budget without requests', () => assert.equal(proofZero.summary.requests, 0));
  const sampleStart = seen.length;
  const sample = await call('sqliProvePoc', { request: { url: `${base}/proof-sample?q=x9INJx9`, execution: { effect: 'query', basis: 'Synthetic metadata fixture; no database or business writes.' } }, origValue: '123', technique: 'error', context: 'numeric', intents: ['sample-proof'], allowSampleProof: true, targetTable: 'fixture_table', maxRows: 5, maxCols: 4, wafBypass: false, requestBudget: 20 });
  check('sample proof enforces one row and does not leak unmasked response traces', () => {
    assert.equal(sample.evidence.sample.rows.length, 1);
    assert.equal(seen.slice(sampleStart).filter(r => r.path === '/proof-sample' && r.method === 'GET').length, 7);
    assert.equal(sample.evidence.sample.rows[0].secret_value, 'se***ue');
    assert.ok(!JSON.stringify(sample).includes('sensitive-test-value'));
    assert.ok(sample.requestEvidence.every(r => r.response.bodyEvidenceOmitted));
  });
  const startCookies = seen.length;
  const cookies = await probe({ method: 'GET', url: `${base}/cookies`, headers: { cookie: 'sid=fixture; nonce=fixed' } }, { includeCookies: true });
  check('cookie baseline preserves original values and mutations replace once', () => {
    const received = seen.slice(startCookies);
    assert.equal(received[0].cookie, 'sid=fixture; nonce=fixed'); assert.equal(received[1].cookie, "sid=fixture'; nonce=fixed");
    assert.ok(received.every(r => !r.cookie.includes('fixturefixture'))); assert.equal(cookies.summary.positionsWithUsableBaseline, 1);
  });
  const deniedCookie = await probe({ method: 'GET', url: `${base}/cookies`, headers: { Cookie: 'sid=invalid; nonce=fixed' } }, { includeCookies: true });
  check('invalid cookie baseline is attempted but not usable or tested', () => {
    assert.equal(deniedCookie.summary.requestAttempts, 1); assert.equal(deniedCookie.summary.positionsAttempted, 1);
    assert.equal(deniedCookie.summary.positionsWithUsableBaseline, 0); assert.equal(deniedCookie.summary.positionsTested, 0);
    assert.equal(deniedCookie.results[0].positionResults[0].stage, 'baseline-rejected');
  });
  const specialBody = '{"filters":{"order.id":"123","items[0]":"456","__proto__":"789"},"rows":[{"key.with[bracket]":"12"}]}';
  const special = await probe({ method: 'POST', url: `${base}/special`, contentType: 'application/json', body: specialBody, execution: { effect: 'query', basis: 'Fixture echoes a fixed response without state changes.' } });
  check('dot/bracket/prototype JSON keys and nested array positions remain exact', () => {
    assert.equal(special.summary.positionsTested, 4); assert.equal(special.summary.requestAttempts, 32);
    const first = special.results[0].positionResults[0];
    assert.deepEqual(first.pathSegments, ['filters', 'order.id']); assert.equal(first.baseline.request.body, specialBody);
    const obj = JSON.parse(first.probes[0].request.body);
    assert.equal(obj.filters['order.id'], '(123+1)-1'); assert.equal(obj.filters['items[0]'], '456'); assert.equal(obj.filters.__proto__, '789');
    assert.equal(special.results[0].positionResults[2].probes[0].response.status, 200);
    assert.deepEqual(special.results[0].positionResults[3].pathSegments, ['rows', 0, 'key.with[bracket]']);
  });
  const validation = await probe({ method: 'GET', url: `${base}/type-validation?q=123` });
  check('type validation SQL-like errors remain unconfirmed SIGNAL with evidence', () => {
    assert.equal(validation.summary.candidate, 0); assert.equal(validation.summary.signal, 1);
    assert.equal(validation.results[0].findings[0].verdict, 'SIGNAL');
    assert.match(validation.results[0].positionResults[0].probes[0].response.data, /invalid input syntax/);
    assert.ok(!JSON.stringify(validation).includes('INJECTABLE'));
  });
  const badBaseline = await probe({ method: 'GET', url: `${base}/bad-baseline?q=123` });
  check('HTTP 200 business refusal stops variants and completed count', () => {
    assert.equal(badBaseline.summary.requestAttempts, 1); assert.equal(badBaseline.summary.positionsWithUsableBaseline, 0); assert.equal(badBaseline.summary.positionsTested, 0);
  });
  const idorDenied = await call('idorProbe', { urlTemplate: `${base}/deny/FUZZ`, values: [1, 2, 3] });
  check('distinct HTTP 200 business refusals are not described as accessible', () => {
    assert.deepEqual(idorDenied.transport2xxValues, [1, 2, 3]); assert.equal(idorDenied.distinctTransport2xxBodyCount, 3);
    assert.deepEqual(idorDenied.businessDeniedValues, [1, 2, 3]); assert.deepEqual(idorDenied.accessUnknownValues, []);
    assert.ok(!('accessible2xx' in idorDenied)); assert.match(idorDenied.results[0].response.data, /Forbidden/);
    assert.ok(!/likely IDOR|you can read other objects/i.test(idorDenied.note));
  });
  const authDenied = await call('authMatrixTest', { url: `${base}/deny-identities`, identities: [{ name: 'anonymous' }, { name: 'test-A' }] });
  check('same unauthenticated bodies retain fingerprints without auth conclusion', () => {
    assert.deepEqual(authDenied.identicalResponses, [['anonymous', 'test-A']]); assert.deepEqual(authDenied.identitiesWithBusinessDenialSignals, ['anonymous', 'test-A']);
    assert.deepEqual(authDenied.identitiesWithUnknownAccess, []); assert.ok(!/suspect broken auth/i.test(authDenied.note));
  });
  for (const route of ['public', 'echo']) {
    const output = await call('idorProbe', { urlTemplate: `${base}/${route}/FUZZ`, values: [1, 2] });
    check(`${route} responses remain unknown access`, () => { assert.deepEqual(output.accessUnknownValues, [1, 2]); assert.deepEqual(output.businessDeniedValues, []); assert.ok(output.results.every(r => r.businessAccess === 'unknown')); });
  }
  const malformed = await probe({ url: 'bad absolute url', execution: { effect: 'unknown', basis: 'Unverified.' } });
  check('invalid URL is local skipped evidence without crashing', () => { assert.equal(malformed.results[0].status, 'skipped'); assert.equal(malformed.summary.requestAttempts, 0); });
  // 禁令回归:生成的 payload 不得含 `||` 拼接 / OR 系 / DDL-DML 写语句(用户明令,见 sql-injection 技能)。
  const banned = /(\|\|)|(\bOR\b)|(\bDROP\b)|(\bTRUNCATE\b)|(\bDELETE\s+FROM\b)|(\bUPDATE\s+\S+\s+SET\b)|(\bALTER\b)/i;
  const shapes = [];
  for (const value of ['1', 'abc']) for (const dbHint of ['mysql', 'postgres', 'oracle', 'mssql', 'sqlite']) {
    const out = await probe({ url: `${base}/type-validation?q=${encodeURIComponent(value)}`, dbHint, includeHeaders: false, maxRequests: 40 });
    for (const pos of (out.results?.[0]?.positionResults || [])) for (const p of (pos.probes || [])) shapes.push(String(p.payload));
  }
  check('generated SQL probes never contain OR / || / DDL-DML write statements', () => {
    assert.ok(shapes.length > 0, 'expected to observe generated payloads');
    const hit = shapes.find((s) => banned.test(s));
    assert.equal(hit, undefined, `banned SQLi shape generated: ${hit}`);
  });
  console.log(`SQLI_BUSINESS_EVIDENCE_REGRESSIONS=PASS (${checks} scenarios)`);
} finally {
  clearTimeout(timer);
  child.stdin.end();
  let closeTimer;
  await Promise.race([closed, new Promise(resolve => { closeTimer = setTimeout(resolve, 3000); })]);
  clearTimeout(closeTimer);
  if (child.exitCode === null) child.kill();
  fixture.closeAllConnections();
  await new Promise(resolve => fixture.close(resolve));
}
