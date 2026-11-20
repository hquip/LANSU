#!/usr/bin/env node
// Random loopback ports and synthetic bodies only; no external requests.
import assert from 'node:assert/strict';
import http from 'node:http';
import { gzipSync, deflateSync, brotliCompressSync } from 'node:zlib';
import { setTimeout as delay } from 'node:timers/promises';
import { Readable } from 'node:stream';
import { before, after, test } from 'node:test';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import axios from 'axios';
import { responseByteLimit, readBoundedResponse, requestBoundedResponse, safeHttpError } from './bounded-http-response.mjs';

const fixtureState = new Map();
const timers = new Set();
const json = JSON.stringify({ rows: Array.from({ length: 25 }, (_, id) => ({ id, name: '中文记录' })) });
const chinese = Buffer.from('中文😃字abc', 'utf8');
const expanded = Buffer.from('中文😃abcdef'.repeat(100000), 'utf8');
const encodings = { gzip: gzipSync, deflate: deflateSync, br: brotliCompressSync };
const fixture = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://127.0.0.1');
  const state = { sent: 0, closed: false };
  fixtureState.set(url.pathname, state);
  res.on('close', () => { state.closed = true; });
  if (url.pathname === '/redirect') { res.writeHead(302, { location: '/json' }); res.end('redirect fixture'); return; }
  if (url.pathname === '/echo') {
    let data = ''; req.setEncoding('utf8');
    req.on('data', chunk => { data += chunk; });
    req.on('end', () => {
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ method: req.method, query: url.searchParams.get('q'),
        body: data, authorization: req.headers.authorization, contentType: req.headers['content-type'] }));
    });
    return;
  }
  if (url.pathname === '/json') { res.setHeader('content-type', 'application/json'); res.end(json); return; }
  if (url.pathname === '/exact') { res.end('0123456789'); return; }
  if (url.pathname.startsWith('/encoded-')) {
    const encoding = url.pathname.slice('/encoded-'.length);
    const compressed = encodings[encoding](expanded);
    state.sent = compressed.length;
    res.writeHead(200, { 'content-encoding': encoding, 'content-length': compressed.length });
    res.end(compressed); return;
  }
  if (url.pathname === '/reset') {
    res.writeHead(200, { 'content-length': '999999999' });
    res.write('partial response');
    const timer = setTimeout(() => { timers.delete(timer); res.destroy(); }, 15);
    timers.add(timer); return;
  }
  if (url.pathname === '/chinese') {
    let offset = 0;
    const timer = setInterval(() => {
      if (offset >= chinese.length) { clearInterval(timer); timers.delete(timer); res.end(); return; }
      res.write(chinese.subarray(offset, ++offset));
    }, 2);
    timers.add(timer);
    res.on('close', () => { clearInterval(timer); timers.delete(timer); });
    return;
  }
  if (['/large', '/drip', '/abort', '/length-lie'].includes(url.pathname)) {
    const piece = url.pathname === '/large' ? Buffer.alloc(16384, 0x61) : Buffer.from('x');
    if (url.pathname === '/length-lie') res.setHeader('content-length', '2000000000');
    else res.setHeader('content-type', 'text/plain');
    res.flushHeaders();
    const timer = setInterval(() => {
      state.sent += piece.length;
      res.write(piece);
      if (state.sent >= 128 * 1024 * 1024) { clearInterval(timer); timers.delete(timer); res.end(); }
    }, url.pathname === '/large' ? 2 : 10);
    timers.add(timer);
    res.on('close', () => { clearInterval(timer); timers.delete(timer); });
    return;
  }
  res.end('synthetic fixture');
});
let base;
before(async () => {
  await new Promise(resolve => fixture.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${fixture.address().port}`;
});
after(async () => {
  for (const timer of timers) { clearInterval(timer); clearTimeout(timer); }
  fixture.closeAllConnections();
  await new Promise(resolve => fixture.close(resolve));
});

const request = (route, maxBytes = 1024, extra = {}) => requestBoundedResponse(axios, {
  url: base + route, proxy: false, validateStatus: () => true,
  timeout: 2000, signal: AbortSignal.timeout(2000), ...extra
}, maxBytes);

test('limits use finite integer byte budgets and the existing 512KB/2MB bounds', () => {
  for (const value of [undefined, 0, -1, NaN, Infinity, 'bad']) assert.equal(responseByteLimit(value), 524288);
  assert.equal(responseByteLimit(3.9), 3);
  assert.equal(responseByteLimit('100'), 100);
  assert.equal(responseByteLimit(1e9), 2097152);
});

test('large streamed body is stopped early, not completely buffered', async () => {
  const start = Date.now();
  const result = await request('/large', 32768);
  assert.equal(result.response.status, 200);
  assert.equal(result.data, 'a'.repeat(32768));
  assert.equal(result.truncated, true);
  assert.equal(result.bodyBytes, 32768);
  await delay(30);
  assert.equal(fixtureState.get('/large').closed, true);
  assert.ok(fixtureState.get('/large').sent < 1024 * 1024, 'server must stop well before its 128MB body');
  assert.ok(Date.now() - start < 1500);
});

test('exact-limit EOF is complete and is not labeled truncated', async () => {
  const result = await request('/exact', 10);
  assert.equal(result.data, '0123456789');
  assert.equal(result.truncated, false);
});

test('JSON remains the exact string without parsing or pretty-print expansion', async () => {
  const result = await request('/json', Buffer.byteLength(json));
  assert.equal(typeof result.data, 'string');
  assert.equal(result.data, json);
  assert.equal(result.truncated, false);
  assert.equal(result.bodyBytes, Buffer.byteLength(json));
});

test('request body, headers, auth and query serialization remain unchanged', async () => {
  const result = await request('/echo', 1024, { method: 'POST', params: { q: '中文' },
    headers: { authorization: 'Bearer synthetic-fixture' }, data: { fixture: '中文' } });
  assert.deepEqual(JSON.parse(result.data), { method: 'POST', query: '中文',
    body: JSON.stringify({ fixture: '中文' }), authorization: 'Bearer synthetic-fixture', contentType: 'application/json' });
});

test('Axios redirect configuration is preserved by streamed reception', async () => {
  const blocked = await request('/redirect', 1024, { maxRedirects: 0 });
  assert.equal(blocked.response.status, 302);
  assert.equal(blocked.data, 'redirect fixture');
  const followed = await request('/redirect', 2048, { maxRedirects: 1 });
  assert.equal(followed.response.status, 200);
  assert.equal(followed.data, json);
});

test('explicit local proxy behavior remains unchanged', async () => {
  const result = await requestBoundedResponse(axios, {
    url: 'http://synthetic-fixture.invalid/json', timeout: 1000, signal: AbortSignal.timeout(1000),
    proxy: { host: '127.0.0.1', port: fixture.address().port, protocol: 'http' }
  }, 2048);
  assert.equal(result.data, json);
});

test('UTF-8 split across transport chunks decodes correctly', async () => {
  const result = await request('/chinese', 100);
  assert.equal(result.data, chinese.toString('utf8'));
  assert.equal(result.truncated, false);
  assert.ok(!result.data.includes('\uFFFD'));
});

test('UTF-8 limit drops unfinished multibyte character without replacement', async () => {
  const result = await request('/chinese', 8);
  assert.equal(result.data, '中文');
  assert.equal(result.truncated, true);
  assert.equal(result.bodyBytes, 6);
  assert.ok(!result.data.includes('\uFFFD'));
});

test('malformed source bytes cannot expand the emitted UTF-8 preview past the limit', async () => {
  const result = await readBoundedResponse(Readable.from([Buffer.from([0xff, 0xff, 0xff])]), { maxBytes: 4 });
  assert.equal(result.data, '\uFFFD');
  assert.equal(result.bodyBytes, 3);
  assert.equal(result.truncated, true);
});

for (const encoding of Object.keys(encodings)) {
  test(`${encoding} is bounded after decompression, despite a small compressed Content-Length`, async () => {
    const result = await request('/encoded-' + encoding, 16384);
    assert.equal(result.truncated, true);
    assert.ok(result.bodyBytes <= 16384);
    assert.ok(result.data.startsWith('中文😃abcdef'));
    assert.ok(!result.data.includes('\uFFFD'));
    assert.ok(fixtureState.get('/encoded-' + encoding).sent < 16384);
  });
}

test('an advertised huge Content-Length never triggers false preview truncation', async () => {
  await assert.rejects(request('/length-lie', 1024, { signal: AbortSignal.timeout(80) }), error => {
    assert.equal(safeHttpError(error).code, 'ERR_CANCELED'); return true;
  });
  await delay(20);
  assert.equal(fixtureState.get('/length-lie').closed, true);
});

test('slow continuous bytes are stopped by the absolute deadline', async () => {
  const start = Date.now();
  await assert.rejects(request('/drip', 1024, { signal: AbortSignal.timeout(80) }), error => {
    assert.equal(safeHttpError(error).code, 'ERR_CANCELED'); return true;
  });
  assert.ok(Date.now() - start < 1000);
  await delay(20);
  assert.equal(fixtureState.get('/drip').closed, true);
});

test('caller abort after headers closes the underlying HTTP stream', async () => {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 60);
  try {
    await assert.rejects(request('/abort', 1024, { signal: controller.signal }), error => {
      assert.equal(safeHttpError(error).code, 'ERR_CANCELED'); return true;
    });
  } finally { clearTimeout(timer); }
  await delay(20);
  assert.equal(fixtureState.get('/abort').closed, true);
});

test('premature peer close is an error, never a successful partial response', async () => {
  await assert.rejects(request('/reset'), error => {
    const result = safeHttpError(error);
    assert.ok(['ERR_BAD_RESPONSE', 'ECONNRESET'].includes(result.code));
    assert.ok(!result.truncated); return true;
  });
});

test('error diagnostics never echo URL credentials, headers, or arbitrary messages/codes', () => {
  const secret = 'synthetic-password-cookie';
  for (const code of ['ERR_INVALID_URL', 'ENOTFOUND', secret, undefined]) {
    const result = safeHttpError({ code, message: `https://user:${secret}@invalid/`, config: { headers: { authorization: secret } } });
    assert.ok(!JSON.stringify(result).includes(secret));
    assert.ok(!JSON.stringify(result).includes('https://'));
  }
});

test('actual MCP structured HTTP call uses bounded reception and preserves response shape', async t => {
  const here = fileURLToPath(new URL('.', import.meta.url));
  const child = spawn(process.execPath, [fileURLToPath(new URL('server.js', import.meta.url))], { cwd: here, windowsHide: true });
  let buffer = '', stderr = '', nextId = 0;
  const pending = new Map();
  const closed = new Promise(resolve => child.once('close', resolve));
  const failAll = error => { for (const item of pending.values()) item.reject(error); pending.clear(); };
  child.once('error', failAll);
  child.once('close', code => failAll(new Error(`MCP exited ${code}: ${stderr.slice(-500)}`)));
  child.stderr.setEncoding('utf8'); child.stdout.setEncoding('utf8');
  child.stderr.on('data', text => { stderr += text; });
  child.stdout.on('data', text => {
    buffer += text;
    const lines = buffer.split('\n'); buffer = lines.pop();
    for (const line of lines) {
      if (!line.trim()) continue;
      try {
        const message = JSON.parse(line), item = pending.get(message.id);
        if (item) { pending.delete(message.id); message.error ? item.reject(new Error(JSON.stringify(message.error))) : item.resolve(message.result); }
      } catch (error) { failAll(error); }
    }
  });
  const deadline = setTimeout(() => { failAll(new Error('local MCP fixture timeout')); child.kill(); }, 10000);
  t.after(async () => {
    clearTimeout(deadline);
    if (child.exitCode === null) child.stdin.end();
    let timer;
    await Promise.race([closed, new Promise(resolve => { timer = setTimeout(() => { child.kill(); resolve(); }, 2000); })]);
    clearTimeout(timer);
  });
  const rpc = (method, params) => new Promise((resolve, reject) => {
    const id = ++nextId; pending.set(id, { resolve, reject });
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
  });
  await rpc('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'bounded-http-fixture', version: '1' } });
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
  const output = await rpc('tools/call', { name: 'httpRaw', arguments: { url: base + '/encoded-gzip', maxBytes: 19, timeout: 1000 } });
  const response = JSON.parse(output.content[0].text);
  if (output.isError) {
    assert.equal(response.complete, false, 'an incomplete preview must not be labeled a complete result');
    assert.equal(response.success, false);
  }
  assert.equal(response.status, 200);
  assert.equal(typeof response.statusText, 'string');
  assert.equal(typeof response.headers, 'object');
  assert.equal(typeof response.data, 'string');
  assert.equal(response.truncated, true);
  assert.ok(Buffer.byteLength(response.data, 'utf8') <= 19);
  assert.equal(response.bodyBytes, Buffer.byteLength(response.data, 'utf8'));
  assert.ok(!response.data.includes('\uFFFD'));
  const jsonOutput = await rpc('tools/call', { name: 'httpRaw', arguments: { url: base + '/json', timeout: 1000 } });
  assert.equal(JSON.parse(jsonOutput.content[0].text).data, json);
});
