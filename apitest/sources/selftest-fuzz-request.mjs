#!/usr/bin/env node
/** Fuzz transport/evidence regressions: loopback HTTP + real stdio MCP, no live targets. */
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { readFile, mkdtemp } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const here = dirname(fileURLToPath(import.meta.url));
const serverPath = resolve(process.argv[2] || join(here, 'server.js'));
const runtime = await mkdtemp(join(tmpdir(), 'apitest-fuzz-fixture-'));
const seen = [];
let writes = 0, checks = 0;
const fixture = http.createServer(async (req, res) => {
  let body = ''; for await (const chunk of req) body += chunk;
  const url = new URL(req.url, 'http://localhost');
  seen.push({ method: req.method, url: req.url, path: url.pathname, headers: { ...req.headers }, body });
  res.setHeader('content-type', 'application/json');
  if (url.pathname === '/denied') return res.end('{"code":403,"message":"Forbidden"}');
  if (url.pathname === '/bad-signature') return res.end('{"code":"InvalidSignature","message":"Invalid signature"}');
  if (url.pathname === '/internal-error') return res.end('{"code":"InternalError","message":"Internal error"}');
  if (url.pathname === '/bad-business') return res.end('{"code":1001,"success":false,"message":"InvalidParameter"}');
  if (url.pathname === '/redirect') { res.statusCode = 307; res.setHeader('location', '/write'); return res.end('{"redirect":true}'); }
  if (url.pathname === '/write') { writes++; return res.end('{"code":0,"result":"fixture-write"}'); }
  if (url.pathname === '/delete/item' || url.pathname === '/new-operation/item') { writes++; return res.end('{"code":0,"result":"fixture-action"}'); }
  if (url.pathname === '/truncated') return res.end(JSON.stringify({ code: 0, text: 'x'.repeat(4096) }));
  if (url.pathname === '/truncated-probe' && url.searchParams.get('q') !== '123') return res.end(JSON.stringify({ code: 0, text: 'x'.repeat(4096) }));
  if (url.pathname === '/probe-denied' && url.searchParams.get('q') !== '123') return res.end('{"code":403,"message":"Forbidden"}');
  if (url.pathname === '/same-length') return res.end(JSON.stringify({ code: 0, item: url.searchParams.get('q') === 'new' ? 'BBB' : 'AAA' }));
  if (url.pathname === '/json') return res.end(JSON.stringify({ code: 0, body: JSON.parse(body) }));
  if (url.pathname === '/form') return res.end(JSON.stringify({ code: 0, body }));
  if (url.pathname === '/timeout') { await new Promise(r => setTimeout(r, 100)); return res.end('{"code":0}'); }
  if (req.headers.cookie !== 'sid=fixture; csrf=fixed') return res.end('{"code":401,"message":"NotLogin"}');
  return res.end(JSON.stringify({ code: 0, query: [...url.searchParams], marker: req.headers['x-marker'] || '', body }));
});
await new Promise(resolve => fixture.listen(0, '127.0.0.1', resolve));
const base = `http://127.0.0.1:${fixture.address().port}`;
const child = spawn(process.execPath, [serverPath], { cwd: dirname(serverPath), windowsHide: true, env: { ...process.env, HTTP_PROXY: '', HTTPS_PROXY: '', ALL_PROXY: '', NO_PROXY: '127.0.0.1,localhost', APITEST_SESSION_DIR: runtime } });
const closed = new Promise(resolve => child.once('close', resolve));
const pending = new Map(); let buffer = '', stderr = '', id = 0;
const fail = error => { for (const value of pending.values()) value.reject(error); pending.clear(); };
child.on('error', fail); child.on('exit', code => fail(new Error(`MCP exited ${code}: ${stderr.slice(0, 300)}`)));
child.stderr.on('data', chunk => { stderr = (stderr + chunk.toString()).slice(-2000); });
child.stdout.setEncoding('utf8');
child.stdout.on('data', chunk => {
  buffer += chunk; const lines = buffer.split('\n'); buffer = lines.pop() || '';
  for (const line of lines) {
    if (!line.trim()) continue;
    let message; try { message = JSON.parse(line); } catch (error) { fail(error); continue; }
    const value = pending.get(message.id); if (!value) continue; pending.delete(message.id);
    if (message.error) value.reject(new Error(JSON.stringify(message.error))); else value.resolve(message.result);
  }
});
const request = (method, params) => new Promise((resolve, reject) => {
  const next = ++id; pending.set(next, { resolve, reject });
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: next, method, params }) + '\n');
});
const call = async args => {
  const result = await request('tools/call', { name: 'fuzzApiEndpoints', arguments: { baseUrl: base, rateLimit: 0, payloads: ['probe-value'], ...args } });
  assert.ok(!result.isError, JSON.stringify(result)); return JSON.parse(result.content[0].text);
};
const check = (label, verify) => { verify(); checks++; console.log(`PASS ${label}`); };
const sessionHeaders = { Cookie: 'sid=fixture; csrf=fixed', Authorization: 'Bearer synthetic-fixture', 'X-Marker': 'original' };
const expected = { jsonPath: ['code'], equals: 0 };
const queryExecution = { effect: 'query', basis: 'Loopback fixture only reads supplied inputs and returns synthetic JSON.' };
const timer = setTimeout(() => { fail(new Error('Fuzz fixture timed out')); child.kill(); }, 30000);
try {
  await request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'fuzz-request-fixture', version: '1' } });
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');

  let start = seen.length;
  const session = await call({ endpoints: [{ path: '/query?q=123&other=fixed', params: ['q'], headers: sessionHeaders, baselineExpectation: expected }] });
  check('unchanged real baseline preserves cookie, authorization and other query fields', () => {
    assert.equal(seen.length - start, 2); assert.equal(seen[start].url, '/query?q=123&other=fixed');
    assert.equal(seen[start + 1].url, '/query?q=probe-value&other=fixed');
    assert.ok(seen.slice(start).every(r => r.headers.cookie === sessionHeaders.Cookie && r.headers.authorization === sessionHeaders.Authorization));
    assert.equal(session.summary.effectiveCoverage, 1); assert.equal(session.summary.requestAttempts, 2);
  });
  const list = await request('tools/list', {});
  check('original tool name and expanded request/execution schema remain discoverable', () => {
    const schema = list.tools.find(t => t.name === 'fuzzApiEndpoints').inputSchema;
    assert.ok(schema.properties.endpoints.items.properties.request);
    assert.deepEqual(schema.properties.endpoints.items.properties.execution.properties.effect.enum, ['query', 'controlled-write', 'unknown']);
  });
  start = seen.length;
  const separate = await call({ endpoints: [{ path: '/query?q=123&other=fixed', params: ['q', 'other'], headers: sessionHeaders, baselineExpectation: expected }] });
  check('each selected query input is mutated separately', () => {
    assert.deepEqual(seen.slice(start).map(r => r.url), ['/query?q=123&other=fixed', '/query?q=probe-value&other=fixed', '/query?q=123&other=fixed', '/query?q=123&other=probe-value']);
    assert.equal(separate.summary.positionsTested, 2); assert.equal(separate.totalTests, 2);
  });
  start = seen.length;
  const duplicate = await call({ endpoints: [{ path: '/query?q=a&q=b&encoded=keep%2fraw', params: ['q'], headers: sessionHeaders }] });
  check('duplicate query occurrences and untouched encoded bytes remain exact', () => {
    assert.deepEqual(seen.slice(start).map(r => r.url), ['/query?q=a&q=b&encoded=keep%2fraw', '/query?q=probe-value&q=b&encoded=keep%2fraw', '/query?q=a&q=b&encoded=keep%2fraw', '/query?q=a&q=probe-value&encoded=keep%2fraw']);
    assert.equal(duplicate.summary.positionsCompared, 2); assert.equal(duplicate.summary.effectiveCoverage, 0);
  });
  start = seen.length;
  await call({ endpoints: [{ path: '/query?q=a&q=b', params: [{ name: 'q', occurrence: 1 }], headers: sessionHeaders }] });
  check('explicit duplicate occurrence selects only the requested value', () => assert.deepEqual(seen.slice(start).map(r => r.url), ['/query?q=a&q=b', '/query?q=a&q=probe-value']));
  start = seen.length;
  const missing = await call({ endpoints: [{ path: '/query', params: ['q'], headers: sessionHeaders }] });
  check('missing original input never invents a benign baseline or counts coverage', () => {
    assert.equal(seen.length, start); assert.equal(missing.totalTests, 0); assert.equal(missing.summary.requestAttempts, 0);
    assert.equal(missing.endpointResults[0].status, 'not-executed'); assert.equal(missing.summary.positionsTested, 0);
  });
  start = seen.length;
  await call({ endpoints: [{ path: '/query', params: [{ name: 'q', value: '123' }], headers: sessionHeaders }] });
  check('legacy selectors accept an explicit original value', () => assert.equal(seen[start].url, '/query?q=123'));
  const partlyMissing = await call({ endpoints: [{ path: '/query?q=123', params: ['q', 'absent'], headers: sessionHeaders, baselineExpectation: expected }] });
  check('missing selected fields stay unexecuted while independent existing fields continue', () => {
    assert.equal(partlyMissing.endpointResults[0].status, 'partial'); assert.equal(partlyMissing.summary.positionsCompared, 1);
    assert.equal(partlyMissing.endpointResults[0].positionResults[1].stage, 'not-executed');
  });

  const sameLength = await call({ payloads: ['new'], endpoints: [{ path: '/same-length?q=old', params: ['q'], baselineExpectation: expected }] });
  check('same-length JSON content changes are visible and retained as signals', () => {
    assert.ok(sameLength.results[0].signals.includes('body-changed')); assert.ok(!sameLength.results[0].signals.includes('length-anomaly'));
    assert.equal(sameLength.results[0].response.data, '{"code":0,"item":"BBB"}');
  });
  start = seen.length;
  const exactBody = '{ "filters" : {"a.b":"123", "number":9223372036854775807}, "rows":[{"q":"keep"}], "__proto__":"fixed" }';
  const json = await call({ fuzzType: 'body', endpoints: [{ request: { method: 'POST', url: `${base}/json`, headers: { ...sessionHeaders, 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(exactBody) }, body: exactBody, execution: queryExecution }, bodyPath: ['filters', 'a.b'], baselineExpectation: expected }] });
  check('nested JSON mutation preserves every unrelated original byte including large integers', () => {
    assert.equal(seen[start].body, exactBody); assert.equal(seen[start + 1].body, exactBody.replace('"123"', '"probe-value"'));
    assert.equal(json.summary.positionsTested, 1); assert.equal(seen[start + 1].headers.cookie, sessionHeaders.Cookie);
    assert.equal(Number(seen[start + 1].headers['content-length']), Buffer.byteLength(seen[start + 1].body));
  });
  start = seen.length;
  await call({ endpoints: [{ params: ['q'], request: { method: 'POST', url: `${base}/json?q=123`, headers: { ...sessionHeaders, 'Content-Type': 'application/json' }, body: exactBody, execution: queryExecution }, baselineExpectation: expected }] });
  check('query mutations of a reviewed POST retain its complete original body and session', () => {
    assert.equal(seen.length - start, 2); assert.ok(seen.slice(start).every(r => r.body === exactBody && r.headers.cookie === sessionHeaders.Cookie));
    assert.equal(seen[start + 1].url, '/json?q=probe-value');
  });
  start = seen.length;
  await call({ endpoints: [{ params: ['q'], request: { url: `${base}/query?fixed=keep%2fraw`, query: { q: '123', duplicate: ['a', 'b'] }, headers: sessionHeaders }, baselineExpectation: expected }] });
  check('original request query values are appended without losing existing encoded fields', () => assert.deepEqual(seen.slice(start).map(r => r.url), ['/query?fixed=keep%2fraw&q=123&duplicate=a&duplicate=b', '/query?fixed=keep%2fraw&q=probe-value&duplicate=a&duplicate=b']));
  start = seen.length;
  const nulls = await call({ fuzzType: 'body', endpoints: [{ path: '/json', method: 'POST', body: '{"a":null,"b":[false,0,"x\\\"y"]}', contentType: 'application/json', execution: queryExecution, baselineExpectation: expected }] });
  check('null, boolean, numeric and escaped-string JSON leaves are selectable', () => {
    assert.equal(nulls.summary.positionsTested, 4); assert.equal(seen.length - start, 8);
    assert.ok(nulls.results.every(r => r.request.body.includes('probe-value')));
  });
  start = seen.length;
  await call({ fuzzType: 'body', endpoints: [{ path: '/form', method: 'POST', body: 'q=a&q=b&fixed=keep%2fraw', bodyField: 'q', contentType: 'application/x-www-form-urlencoded', execution: queryExecution, baselineExpectation: expected }] });
  check('form duplicate mutations preserve unselected fields and session', () => assert.deepEqual(seen.slice(start).map(r => r.body), ['q=a&q=b&fixed=keep%2fraw', 'q=probe-value&q=b&fixed=keep%2fraw', 'q=a&q=b&fixed=keep%2fraw', 'q=a&q=probe-value&fixed=keep%2fraw']));
  start = seen.length;
  await call({ fuzzType: 'headers', headers: { cookie: 'sid=wrong', 'X-Marker': 'shared' }, endpoints: [{ path: '/query?q=123', headers: sessionHeaders, headerName: 'x-marker', baselineExpectation: expected }] });
  check('header mutations preserve session and avoid duplicate casing', () => {
    assert.equal(seen[start].headers['x-marker'], 'original'); assert.equal(seen[start + 1].headers['x-marker'], 'probe-value');
    assert.ok(seen.slice(start).every(r => r.headers.cookie === sessionHeaders.Cookie && r.headers.authorization === sessionHeaders.Authorization));
  });
  start = seen.length;
  await call({ fuzzType: 'path', endpoints: [{ path: '/query/item?q=123', pathSegment: 2, headers: sessionHeaders, execution: queryExecution, pathReview: { objectId: { segment: 2, basis: 'The loopback fixture routes this segment as an item identifier within the same read-only query operation.' } }, baselineExpectation: expected }] });
  check('path selection replaces one segment while query and session remain intact', () => assert.deepEqual(seen.slice(start).map(r => r.url), ['/query/item?q=123', '/query/probe-value?q=123']));
  for (const payload of ['..', '.', '/', '\\', '%2f', '%5c', '%2e%2e', '%252f']) {
    start = seen.length;
    const escapedObjectScope = await call({ fuzzType: 'path', payloads: [payload], endpoints: [{ path: '/query/item?q=123', pathSegment: 2, headers: sessionHeaders, execution: queryExecution, pathReview: { objectId: { segment: 2, basis: 'This exact segment is the known object-ID slot within the read-only query route.' } }, baselineExpectation: expected }] });
    check(`object-ID scope does not transfer through point/path-separator variant ${JSON.stringify(payload)}`, () => {
      assert.equal(seen.length - start, 1); assert.equal(seen[start].url, '/query/item?q=123');
      assert.equal(escapedObjectScope.totalTests, 0); assert.equal(escapedObjectScope.summary.positionsTested, 0);
      assert.equal(escapedObjectScope.endpointResults[0].positionResults[0].stage, 'probe-deferred');
    });
  }
  start = seen.length;
  const reviewedPointRoute = await call({ fuzzType: 'path', payloads: ['..'], endpoints: [{ path: '/query/item?q=123', pathSegment: 2, headers: sessionHeaders, execution: queryExecution, pathReview: { variants: [{ pathname: '/', execution: { effect: 'query', basis: 'The precise normalized root route is a read-only loopback fixture handler; review is independent of the item route.' } }] }, baselineExpectation: expected }] });
  check('point-segment routing tests can proceed with a separate exact normalized pathname review', () => {
    assert.deepEqual(seen.slice(start).map(r => r.url), ['/query/item?q=123', '/?q=123']);
    assert.equal(reviewedPointRoute.summary.positionsTested, 1); assert.match(reviewedPointRoute.results[0].execution.basis, /precise normalized root/);
  });
  start = seen.length;
  const destructivePath = await call({ fuzzType: 'path', payloads: ['delete'], endpoints: [{ path: '/query/item?q=123', pathSegment: 1, headers: sessionHeaders, baselineExpectation: expected }] });
  check('path variants are reviewed again before sending a newly state-changing GET route', () => {
    assert.equal(seen.length - start, 1); assert.equal(seen[start].url, '/query/item?q=123');
    assert.equal(destructivePath.summary.positionsTested, 0); assert.equal(destructivePath.totalTests, 0);
    assert.equal(destructivePath.endpointResults[0].positionResults[0].stage, 'probe-deferred');
  });
  start = seen.length;
  const declaredQueryPath = await call({ fuzzType: 'path', payloads: ['delete'], endpoints: [{ path: '/query/item?q=123', pathSegment: 1, headers: sessionHeaders, execution: queryExecution, baselineExpectation: expected }] });
  check('original explicit query basis does not transfer to a new GET action route', () => {
    assert.equal(seen.length - start, 1); assert.equal(writes, 0); assert.equal(declaredQueryPath.totalTests, 0);
    assert.equal(declaredQueryPath.endpointResults[0].positionResults[0].stage, 'probe-deferred');
    assert.equal(declaredQueryPath.endpointResults[0].positionResults[0].deferredProbe.execution.effect, 'unknown');
  });
  start = seen.length;
  const neutralAction = await call({ fuzzType: 'path', payloads: ['new-operation'], endpoints: [{ path: '/query/item?q=123', pathSegment: 1, headers: sessionHeaders, execution: queryExecution, baselineExpectation: expected }] });
  check('new-route scope checking does not depend on a destructive-verb vocabulary', () => {
    assert.equal(seen.length - start, 1); assert.equal(writes, 0); assert.equal(neutralAction.summary.positionsTested, 0);
    assert.equal(neutralAction.endpointResults[0].positionResults[0].stage, 'probe-deferred');
  });
  start = seen.length;
  const reviewedAlias = await call({ fuzzType: 'path', payloads: ['lookup'], endpoints: [{ path: '/query/item?q=123', pathSegment: 1, headers: sessionHeaders, execution: queryExecution, pathReview: { variants: [{ pathname: '/lookup/item', execution: { effect: 'query', basis: 'This precise loopback alias handler only returns static query fixture data; it never changes the counter.' } }] }, baselineExpectation: expected }] });
  check('a precise new pathname can proceed with its own query effect and basis', () => {
    assert.deepEqual(seen.slice(start).map(r => r.url), ['/query/item?q=123', '/lookup/item?q=123']);
    assert.equal(reviewedAlias.summary.positionsTested, 1); assert.match(reviewedAlias.results[0].execution.basis, /precise loopback alias/);
  });
  start = seen.length;
  const independentVariants = await call({ fuzzType: 'path', payloads: ['delete', 'lookup'], endpoints: [{ path: '/query/item?q=123', pathSegment: 1, headers: sessionHeaders, execution: queryExecution, pathReview: { variants: [{ pathname: '/lookup/item', execution: { effect: 'query', basis: 'Only this precise alias route is reviewed as a static query handler.' } }] }, baselineExpectation: expected }] });
  check('a deferred path variant leaves later independently reviewed variants available', () => {
    assert.deepEqual(seen.slice(start).map(r => r.url), ['/query/item?q=123', '/lookup/item?q=123']);
    assert.equal(writes, 0); assert.equal(independentVariants.totalTests, 1); assert.equal(independentVariants.summary.positionsTested, 0);
    assert.equal(independentVariants.endpointResults[0].positionResults[0].deferredProbes.length, 1);
    assert.equal(independentVariants.endpointResults[0].positionResults[0].stage, 'probe-deferred');
  });
  const variantWritePlan = { effect: 'controlled-write', basis: 'Only this exact loopback action increments an owned disposable counter.', testObject: 'Isolated in-memory fixture counter.', recovery: 'Reset the counter after the call and verify zero.', maxRequests: 2 };
  start = seen.length;
  const reviewedAction = await call({ fuzzType: 'path', payloads: ['delete', 'delete'], endpoints: [{ path: '/query/item?q=123', pathSegment: 1, headers: sessionHeaders, execution: queryExecution, pathReview: { variants: [{ pathname: '/delete/item', execution: variantWritePlan }] }, baselineExpectation: expected }] });
  check('new-route controlled-write scope includes the original baseline in its total budget', () => {
    assert.equal(seen.length - start, 2); assert.equal(writes, 1); assert.equal(reviewedAction.summary.requestAttempts, 2);
    assert.equal(reviewedAction.results[0].execution.effect, 'controlled-write'); assert.equal(reviewedAction.summary.positionsTested, 0);
    assert.equal(reviewedAction.endpointResults[0].positionResults[0].stage, 'partial-budget');
  });
  writes = 0;
  check('caller restores and verifies the isolated new-route action counter', () => assert.equal(writes, 0));
  start = seen.length;
  const baselineUsesBudget = await call({ fuzzType: 'path', payloads: ['delete'], endpoints: [{ path: '/query/item?q=123', pathSegment: 1, headers: sessionHeaders, execution: queryExecution, pathReview: { variants: [{ pathname: '/delete/item', execution: { ...variantWritePlan, maxRequests: 1 } }] }, baselineExpectation: expected }] });
  check('variant execution cannot ignore a baseline that already exhausted its budget', () => {
    assert.equal(seen.length - start, 1); assert.equal(writes, 0); assert.equal(baselineUsesBudget.totalTests, 0);
    assert.equal(baselineUsesBudget.endpointResults[0].positionResults[0].stage, 'partial-budget');
  });
  start = seen.length;
  const originalWriteScope = await call({ fuzzType: 'path', payloads: ['delete'], endpoints: [{ path: '/query/item?q=123', pathSegment: 1, headers: sessionHeaders, execution: variantWritePlan, baselineExpectation: expected }] });
  check('original controlled-write object and recovery plan do not imply new-route scope', () => {
    assert.equal(seen.length - start, 1); assert.equal(writes, 0); assert.equal(originalWriteScope.totalTests, 0);
    assert.equal(originalWriteScope.endpointResults[0].positionResults[0].stage, 'probe-deferred');
  });
  start = seen.length;
  const wrongScope = await call({ fuzzType: 'path', payloads: ['delete'], endpoints: [{ path: '/query/item?q=123', pathSegment: 1, headers: sessionHeaders, execution: queryExecution, pathReview: { variants: [{ pathname: '/delete/other', execution: variantWritePlan }] }, baselineExpectation: expected }] });
  check('a different pathname review cannot authorize the planned path mutation', () => {
    assert.equal(seen.length - start, 1); assert.equal(writes, 0); assert.equal(wrongScope.totalTests, 0);
    assert.equal(wrongScope.endpointResults[0].positionResults[0].stage, 'probe-deferred');
  });

  for (const path of ['/denied', '/bad-signature', '/internal-error', '/bad-business']) {
    start = seen.length;
    const denied = await call({ endpoints: [{ path: `${path}?q=123`, params: ['q'], baselineExpectation: expected }] });
    check(`${path} baseline cannot create clean coverage or probes`, () => {
      assert.equal(seen.length - start, 1); assert.equal(denied.summary.positionsTested, 0); assert.equal(denied.totalTests, 0);
      assert.equal(denied.endpointResults[0].status, 'baseline-rejected');
    });
  }
  const noBusiness = await call({ endpoints: [{ path: '/same-length?q=old', params: ['q'], baselineExpectation: { jsonPath: ['code'], equals: 1 } }] });
  check('explicit normal-business assertion must actually match', () => assert.equal(noBusiness.endpointResults[0].positionResults[0].stage, 'baseline-rejected'));
  start = seen.length;
  const partial = await call({ payloads: ['first', 'second'], endpoints: [{ path: '/same-length?q=old&next=original', params: ['q', 'next'], execution: { ...queryExecution, maxRequests: 2 }, baselineExpectation: expected }] });
  check('partial budget retains evidence and later positions remain unexecuted', () => {
    assert.equal(seen.length - start, 2); assert.equal(partial.summary.requestAttempts, 2); assert.equal(partial.summary.positionsTested, 0);
    assert.equal(partial.endpointResults[0].positionResults[0].stage, 'partial-budget'); assert.equal(partial.endpointResults[0].positionResults[1].stage, 'not-executed');
  });
  start = seen.length;
  const truncated = await call({ maxBytes: 64, endpoints: [{ path: '/truncated?q=123', params: ['q'], baselineExpectation: expected }] });
  check('truncated baseline is rejected before probing', () => { assert.equal(seen.length - start, 1); assert.equal(truncated.summary.positionsTested, 0); assert.equal(truncated.endpointResults[0].status, 'baseline-rejected'); });
  const cutProbe = await call({ maxBytes: 64, endpoints: [{ path: '/truncated-probe?q=123', params: ['q'], headers: sessionHeaders, baselineExpectation: expected }] });
  check('truncated probe retains partial evidence without completed coverage', () => { assert.equal(cutProbe.summary.positionsTested, 0); assert.equal(cutProbe.endpointResults[0].positionResults[0].stage, 'probe-response-incomplete'); });
  const deniedProbe = await call({ endpoints: [{ path: '/probe-denied?q=123', params: ['q'], headers: sessionHeaders, baselineExpectation: expected }] });
  check('HTTP 200 business refusal during a probe is incomplete coverage', () => { assert.equal(deniedProbe.summary.effectiveCoverage, 0); assert.ok(deniedProbe.results[0].responseQuality.issues.includes('business-refusal')); });

  for (const execution of [undefined, { effect: 'unknown', basis: 'Unestablished effect.' }, { effect: 'query', basis: '' }, { effect: 'controlled-write', basis: 'Fixture.', maxRequests: 2 }]) {
    start = seen.length;
    const deferred = await call({ fuzzType: 'body', endpoints: [{ path: '/write', method: 'POST', body: '{"q":"123"}', contentType: 'application/json', execution }] });
    check('unknown/unreviewed/incomplete execution never sends a baseline', () => { assert.equal(seen.length, start); assert.equal(writes, 0); assert.equal(deferred.summary.requestAttempts, 0); assert.equal(deferred.summary.deferredEndpoints, 1); });
  }
  start = seen.length;
  const unknownGet = await call({ endpoints: [{ path: '/write?q=123', params: ['q'], execution: { effect: 'unknown', basis: 'Fixture GET also changes the counter.' } }] });
  check('GET does not override an explicit unknown business effect', () => { assert.equal(seen.length, start); assert.equal(writes, 0); assert.equal(unknownGet.summary.deferredEndpoints, 1); });
  const writePlan = { effect: 'controlled-write', basis: 'Owned loopback-only counter, safe to increment twice.', testObject: 'Isolated in-memory fixture counter.', recovery: 'Reset fixture counter after call and verify zero.', maxRequests: 2 };
  const controlled = await call({ fuzzType: 'body', payloads: ['first', 'second'], endpoints: [{ path: '/write', method: 'POST', body: '{"q":"123"}', contentType: 'application/json', execution: writePlan, baselineExpectation: expected }] });
  check('controlled write attempt budget includes unchanged baseline and retains partial state', () => { assert.equal(writes, 2); assert.equal(controlled.summary.requestAttempts, 2); assert.equal(controlled.summary.positionsTested, 0); });
  writes = 0;
  check('fixture caller performs and verifies recovery', () => assert.equal(writes, 0));
  const redirect = await call({ fuzzType: 'body', endpoints: [{ path: '/redirect', method: 'POST', body: '{"q":"123"}', contentType: 'application/json', execution: writePlan }] });
  check('automatic 307 redirects cannot repeat writes outside the attempt budget', () => { assert.equal(writes, 0); assert.equal(redirect.summary.requestAttempts, 1); assert.equal(redirect.endpointResults[0].status, 'baseline-rejected'); });
  const timeout = await call({ timeout: 20, endpoints: [{ path: '/timeout?q=123', params: ['q'], baselineExpectation: expected }] });
  check('transport timeout cannot create completed coverage', () => { assert.equal(timeout.summary.positionsTested, 0); assert.equal(timeout.endpointResults[0].status, 'baseline-rejected'); });

  // Some transports/adapters return parsed JSON. Exercise the actual fuzz function
  // with that transport shape so [object Object] comparisons cannot recur.
  const source = (await readFile(serverPath, 'utf8')).replace(/\r\n/g, '\n');
  const begin = source.indexOf('async function fuzzApiEndpoints(');
  const helper = source.indexOf('function prepareFuzzRequest(', begin) >= 0 ? 'function prepareFuzzRequest(' : 'function buildFuzzArgs(';
  const end = source.indexOf('\n}\n', source.indexOf(helper, begin)) + 3;
  const sandbox = { URL, URLSearchParams, setTimeout, console, sleep: async () => {}, sendHttpRequest: async req => {
    const q = req.params?.q ?? new URL(req.url).searchParams.get('q');
    return { status: 200, data: { code: 0, q, details: q === '123' ? 'a' : 'detail'.repeat(30) } };
  } };
  vm.createContext(sandbox); vm.runInContext(source.slice(begin, end), sandbox);
  const objectResponse = await sandbox.fuzzApiEndpoints({ baseUrl: base, rateLimit: 0, payloads: ['json-reflection'], endpoints: [{ path: '/query?q=123', params: ['q'], baselineExpectation: expected }] });
  check('parsed JSON response objects retain real content, reflection and length changes', () => {
    assert.ok(objectResponse.results[0].signals.includes('reflected')); assert.ok(objectResponse.results[0].signals.includes('length-anomaly'));
    assert.ok(objectResponse.results[0].length > 15); assert.equal(objectResponse.summary.effectiveCoverage, 1);
  });
  console.log(JSON.stringify({ ok: true, checks, transport: 'real stdio MCP + loopback HTTP + parsed-JSON adapter fixture', server: serverPath }));
} finally {
  clearTimeout(timer); child.stdin.end(); child.kill();
  await Promise.race([closed, new Promise(resolve => setTimeout(resolve, 1000))]);
  fixture.closeAllConnections?.(); await new Promise(resolve => fixture.close(resolve));
}
