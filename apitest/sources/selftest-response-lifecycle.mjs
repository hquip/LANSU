#!/usr/bin/env node
// Synthetic loopback responses only. No database, credentials or external target.
import assert from 'node:assert/strict';
import http from 'node:http';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const here = path.dirname(fileURLToPath(import.meta.url));
const normal = JSON.stringify({ rows: [{ fixture: 'controlled record '.repeat(40) }] });

async function start(t) {
  let timeCalls = 0;
  const seen = [];
  const fixture = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost'), q = url.searchParams.get('q') || '';
    seen.push(url.pathname);
    if (url.pathname === '/timing' && q.includes('SLEEP')) {
      if (++timeCalls === 2) { req.socket.destroy(); return; }
      await new Promise(resolve => setTimeout(resolve, 250));
    }
    if (url.pathname.startsWith('/proof-')) {
      const extracting = q !== '123' && !q.includes('(1=1)') && !q.includes('(1=2)');
      if (extracting) {
        if (url.pathname === '/proof-reset') { req.socket.destroy(); return; }
        if (url.pathname === '/proof-truncated') {
          res.writeHead(200, { 'content-length': '99999' }); res.write('{"fixture":');
          setTimeout(() => res.destroy(), 10); return;
        }
        if (url.pathname === '/proof-denied') { res.end('{"code":403,"message":"Forbidden"}'); return; }
        if (url.pathname === '/proof-unavailable') { res.statusCode = 503; res.end('fixture unavailable'); return; }
        if (url.pathname === '/proof-ok' && q.includes('extractvalue')) { res.end('{"error":"~3~"}'); return; }
      }
    }
    if (url.pathname === '/slow') await new Promise(resolve => setTimeout(resolve, 100));
    if (url.pathname === '/chinese') { res.end('中文最终回包'.repeat(12000)); return; }
    res.setHeader('content-type', 'application/json');
    res.end(q.includes('(1=2)') ? '{"rows":[]}' : normal);
  });
  await new Promise(resolve => fixture.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${fixture.address().port}`;
  const child = spawn(process.execPath, [path.join(here, 'server.js')], { cwd: here, windowsHide: true });
  let buffer = '', stderr = '', nextId = 0;
  const replies = [], pending = new Map();
  const closed = new Promise(resolve => child.once('close', resolve));
  const rejectAll = error => { for (const p of pending.values()) p.reject(error); pending.clear(); };
  child.once('error', rejectAll);
  child.once('close', code => rejectAll(new Error(`MCP closed ${code}: ${stderr.slice(-500)}`)));
  child.stdout.setEncoding('utf8'); child.stderr.setEncoding('utf8');
  child.stderr.on('data', chunk => { stderr += chunk; });
  child.stdout.on('data', chunk => {
    buffer += chunk;
    const lines = buffer.split('\n'); buffer = lines.pop();
    for (const line of lines) {
      if (!line.trim()) continue;
      try {
        const message = JSON.parse(line); replies.push(message);
        const p = pending.get(message.id);
        if (p) { pending.delete(message.id); message.error ? p.reject(new Error(JSON.stringify(message.error))) : p.resolve(message.result); }
      } catch (error) { rejectAll(error); }
    }
  });
  const deadline = setTimeout(() => { rejectAll(new Error('fixture deadline')); child.kill(); }, 15000);
  t.after(async () => {
    clearTimeout(deadline);
    if (child.exitCode === null) child.stdin.end();
    let timer;
    await Promise.race([closed, new Promise(resolve => { timer = setTimeout(() => { child.kill(); resolve(); }, 3000); })]);
    clearTimeout(timer); fixture.closeAllConnections(); await new Promise(resolve => fixture.close(resolve));
  });
  const request = (method, params) => new Promise((resolve, reject) => {
    const id = ++nextId; pending.set(id, { resolve, reject });
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
  });
  const call = async (name, args, { allowIncomplete = false } = {}) => {
    const result = await request('tools/call', { name, arguments: args });
    const value = JSON.parse(result.content[0].text);
    if (allowIncomplete) {
      assert.equal(result.isError, true);
      assert.equal(value.type, 'ToolOutputIncomplete');
      assert.equal(value.complete, false);
      assert.equal(value.success, false);
    } else assert.notEqual(result.isError, true, JSON.stringify(result));
    return value;
  };
  await request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'response-fixture', version: '1' } });
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
  return { base, call, child, closed, replies, seen };
}

test('extraction errors remain unknown; a complete synthetic comparison is still supported', async t => {
  const f = await start(t);
  for (const mode of ['reset', 'truncated', 'denied', 'unavailable']) {
    const result = await f.call('sqliProvePoc', { request: { url: `${f.base}/proof-${mode}?q=x9INJx9`,
      execution: { effect: 'query', basis: 'Synthetic fixture returns controlled comparison responses only.' } },
      origValue: '123', context: 'numeric', technique: 'boolean', wafBypass: false,
      intents: ['count-tables'], maxCountBits: 3, requestBudget: 20 }, { allowIncomplete: true });
    assert.equal(result.status, 'partial-response', mode);
    assert.equal(result.evidence.tableCount.value, null, mode);
    assert.equal(result.evidence.tableCount.status, 'unknown', mode);
    assert.ok(result.requestEvidence.some(item => !item.responseQuality.usable), mode);
  }
  const good = await f.call('sqliProvePoc', { request: { url: `${f.base}/proof-ok?q=x9INJx9`,
    execution: { effect: 'query', basis: 'Synthetic error marker fixture, not a database.' } },
    origValue: '123', context: 'numeric', technique: 'error', wafBypass: false,
    intents: ['count-tables'], requestBudget: 20 });
  assert.equal(good.status, 'completed');
  assert.equal(good.evidence.tableCount.value, 3);
});

test('a failed delay confirmation does not count a completed position', async t => {
  const f = await start(t);
  const result = await f.call('sqliAutoProbe', { requests: [{ url: `${f.base}/timing?q=123`,
    execution: { effect: 'query', basis: 'Controlled artificial delay only.' } }],
    includeHeaders: false, includePathNumeric: false, timeBlindMs: 250, timeConfirm: true, timeout: 1000 });
  const position = result.results[0].positionResults[0];
  assert.equal(result.summary.positionsTested, 0);
  assert.equal(position.stage, 'confirmation-incomplete');
  assert.equal(position.confirmation.reproduced, null);
  assert.ok(position.confirmation.response.error);
});

test('EOF drains accepted tools, including a large UTF-8 final response', async t => {
  const f = await start(t);
  const messages = [
    { jsonrpc: '2.0', id: 20, method: 'tools/call', params: { name: 'sendConcurrentRequests', arguments: { requests: [{ url: `${f.base}/slow`, timeout: 1000 }], concurrency: 1 } } },
    { jsonrpc: '2.0', id: 21, method: 'tools/call', params: { name: 'sendConcurrentRequests', arguments: { requests: [{ url: `${f.base}/chinese`, timeout: 1000, maxBytes: 400000 }], concurrency: 1 } } },
    { jsonrpc: '2.0', id: 22, method: 'ping', params: {} },
  ];
  f.child.stdin.end(messages.map(message => JSON.stringify(message)).join('\n') + '\n');
  assert.equal(await f.closed, 0);
  assert.deepEqual(f.replies.map(message => message.id).sort((a, b) => a - b), [1, 20, 21, 22]);
  const response = f.replies.find(message => message.id === 21);
  assert.ok(JSON.stringify(response).includes('中文最终回包'));
  assert.ok(!JSON.stringify(response).includes('\uFFFD'));
  assert.deepEqual(f.seen.sort(), ['/chinese', '/slow']);
});
