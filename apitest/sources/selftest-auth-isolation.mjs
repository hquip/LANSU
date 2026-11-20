// Real MCP + owned loopback HTTP fixtures; no external targets or credentials.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

test('authorization comparisons isolate identities and bound real requests', { timeout: 25000 }, async t => {
  const seen = [];
  let writes = 0;
  const server = http.createServer(async (req, res) => {
    let body = '';
    for await (const chunk of req) body += chunk;
    const url = new URL(req.url, 'http://fixture.invalid');
    const record = {
      path: url.pathname, method: req.method, cookie: req.headers.cookie ?? null,
      auth: req.headers.authorization ?? null, actor: req.headers['x-actor'] ?? null,
      customToken: req.headers['x-token'] ?? null, app: req.headers['x-app'] ?? null,
      id: url.searchParams.get('id'), role: url.searchParams.get('role'), body,
      authHeaderCount: req.rawHeaders.filter((value, index) => index % 2 === 0 && value.toLowerCase() === 'authorization').length
    };
    seen.push(record);
    if (url.pathname === '/redirect') {
      res.writeHead(302, { location: '/who' }); res.end(); return;
    }
    if (url.pathname === '/write') writes++;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(record));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve, reject) => server.close(err => err ? reject(err) : resolve())));
  const base = 'http://127.0.0.1:' + server.address().port;
  const client = new Client({ name: 'authorization-isolation-selftest', version: '1' });
  const transport = new StdioClientTransport({
    command: process.execPath, args: [fileURLToPath(new URL('./server.js', import.meta.url))],
    cwd: dirname(fileURLToPath(import.meta.url)), stderr: 'pipe'
  });
  transport.stderr.on('data', () => {});
  t.after(() => client.close());
  await client.connect(transport, { timeout: 12000 });
  const call = async (name, args) => {
    const response = await client.callTool({ name, arguments: args }, undefined, { timeout: 12000 });
    return JSON.parse(response.content.find(item => item.type === 'text').text);
  };
  const response = value => value.results.map(item => {
    assert.equal(item.response.status, 200);
    return typeof item.response.data === 'string' ? JSON.parse(item.response.data) : item.response.data;
  });

  await t.test('shared credentials cannot contaminate anonymous, cookie or token comparisons', async () => {
    const out = await call('authMatrixTest', {
      url: base + '/who',
      headers: { Authorization: 'Bearer SHARED', COOKIE: 'session=SHARED', 'X-Actor': 'SHARED', 'X-Token': 'SHARED', 'X-App': 'keep' },
      credentialHeaders: ['x-actor'],
      identities: [
        { name: 'anonymous' },
        { name: 'B', headers: { cookie: 'session=B' } },
        { name: 'C', token: 'C', tokenHeader: 'X-Token', tokenPrefix: '', headers: { authorization: 'Bearer C' } }
      ]
    });
    const [anon, b, c] = response(out);
    assert.equal(anon.auth, null); assert.equal(anon.cookie, null);
    assert.equal(anon.actor, null); assert.equal(anon.customToken, null);
    assert.equal(anon.app, 'keep');
    assert.equal(b.cookie, 'session=B'); assert.equal(b.auth, null);
    assert.equal(c.auth, 'Bearer C'); assert.equal(c.customToken, 'C');
    assert.ok(out.results.every(item => item.identityAuthentication === 'unverified'));
    assert.equal(out.requestAttempts, 3);
  });

  await t.test('identity-specific header replacement is case-insensitive', async () => {
    const out = await call('authMatrixTest', {
      url: base + '/who',
      identities: [{ name: 'A', headers: { authorization: 'Bearer OLD' }, token: 'NEW' }]
    });
    const [actual] = response(out);
    assert.equal(actual.auth, 'Bearer NEW');
    assert.equal(actual.authHeaderCount, 1);
  });

  await t.test('a malformed later identity cannot leave an earlier comparison already sent', async () => {
    const before = seen.length;
    const out = await call('authMatrixTest', {
      url: base + '/who', identities: [{ name: 'valid' }, { name: 'invalid', headers: null }]
    });
    assert.ok(out.error); assert.equal(out.network_requests_sent, 0);
    assert.equal(seen.length, before);
  });

  await t.test('unreviewed business writes in both comparison tools send no requests', async () => {
    const before = seen.length;
    const matrix = await call('authMatrixTest', { method: 'POST', url: base + '/write', identities: [{ name: 'A' }] });
    const idor = await call('idorProbe', { method: 'POST', urlTemplate: base + '/write?id=FUZZ', values: [1, 2] });
    assert.equal(matrix.status, 'deferred'); assert.equal(idor.status, 'deferred');
    assert.equal(matrix.requestAttempts, 0); assert.equal(idor.requestAttempts, 0);
    assert.equal(seen.length, before); assert.equal(writes, 0);
  });

  await t.test('declared query POST honors the total identity budget and reports partial coverage', async () => {
    const out = await call('authMatrixTest', {
      method: 'POST', url: base + '/who', body: '{}', contentType: 'application/json',
      identities: [{ name: 'A' }, { name: 'B' }],
      execution: { effect: 'query', basis: 'Owned echo-only loopback endpoint', maxRequests: 1 }
    });
    assert.equal(out.requestAttempts, 1); assert.equal(out.identitiesPlanned, 2);
    assert.equal(out.status, 'partial-budget');
    assert.equal(response(out)[0].method, 'POST');
  });

  await t.test('controlled writes honor their budget and do not replay redirects', async () => {
    const out = await call('authMatrixTest', {
      method: 'POST', url: base + '/write', identities: [{ name: 'A' }, { name: 'B' }], followRedirects: true,
      execution: { effect: 'controlled-write', basis: 'Disposable in-process fixture',
        testObject: 'Only this test fixture counter', recovery: 'Reset fixture counter and dispose server', maxRequests: 1 }
    });
    assert.equal(writes, 1); assert.equal(out.requestAttempts, 1);
    assert.equal(out.followRedirects, false); assert.equal(out.status, 'partial-budget');
    writes = 0; // Fixture restoration is performed by this caller, never by the tool.
  });

  await t.test('invalid, zero, wrong-direction or oversized ranges fail before any request', async () => {
    const before = seen.length;
    for (const range of [
      { start: 1, end: 3, step: -1 }, { start: 3, end: 1, step: 1 },
      { start: 1, end: 3, step: 0 }, { start: 1, end: 3, step: 0.5 },
      { start: 1, end: 1000000000 }, { start: 1.5, end: 3 }
    ]) {
      const out = await call('idorProbe', { urlTemplate: base + '/who?id=FUZZ', range });
      assert.ok(out.error); assert.equal(out.network_requests_sent, 0);
    }
    assert.equal(seen.length, before);
  });

  await t.test('descending ranges terminate and raw IDs cannot introduce a new query field', async () => {
    const descending = await call('idorProbe', { urlTemplate: base + '/who?id=FUZZ', range: { start: 3, end: 1 } });
    assert.deepEqual(response(descending).map(item => item.id), ['3', '2', '1']);
    const encoded = await call('idorProbe', { urlTemplate: base + '/who?id=FUZZ', values: ['own&role=admin'] });
    assert.equal(response(encoded)[0].id, 'own&role=admin');
    assert.equal(response(encoded)[0].role, null);
  });

  await t.test('range arithmetic is exact at safe-integer boundaries', async () => {
    const max = Number.MAX_SAFE_INTEGER;
    const out = await call('idorProbe', {
      urlTemplate: base + '/who?id=FUZZ', range: { start: -max, end: max, step: max - 1 }
    });
    assert.deepEqual(response(out).map(item => item.id), [String(-max), '-1', String(max - 2)]);
  });

  await t.test('IDOR token override is case-insensitive and budget leaves unsent IDs visible', async () => {
    const out = await call('idorProbe', {
      urlTemplate: base + '/who?id=FUZZ', headers: { authorization: 'Bearer OLD' }, token: 'NEW', values: [1, 2],
      execution: { effect: 'query', basis: 'Owned loopback echo', maxRequests: 1 }
    });
    assert.equal(response(out)[0].auth, 'Bearer NEW');
    assert.equal(response(out)[0].authHeaderCount, 1);
    assert.equal(out.status, 'partial-budget'); assert.equal(out.valuesPlanned, 2);
  });

  await t.test('bad templates and empty placeholders fail before any target or DNS use', async () => {
    const before = seen.length;
    for (const args of [
      { urlTemplate: base + '/who?id=FUZZ', placeholder: '', values: [1] },
      { urlTemplate: 'http://FUZZ.invalid/who', values: ['other'] },
      { method: 'POST', urlTemplate: base + '/who', bodyTemplate: '{"id":"FUZZ"}', contentType: 'application/json', values: ['broken"quote'] }
    ]) {
      const out = await call('idorProbe', args);
      assert.ok(out.error); assert.equal(out.network_requests_sent, 0);
    }
    assert.equal(seen.length, before);
  });

  await t.test('authorization redirects stay visible by default and finite budgets prevent hidden hops', async () => {
    const before = seen.length;
    const plain = await call('authMatrixTest', { url: base + '/redirect', identities: [{ name: 'anonymous' }] });
    const bounded = await call('authMatrixTest', {
      url: base + '/redirect', identities: [{ name: 'anonymous' }], followRedirects: true,
      execution: { effect: 'query', basis: 'Owned loopback redirect', maxRequests: 1 }
    });
    assert.equal(plain.results[0].status, 302);
    assert.equal(bounded.results[0].status, 302);
    assert.equal(seen.length - before, 2);
    assert.equal(seen.at(-1).path, '/redirect');
  });
});

