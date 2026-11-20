// Real MCP -> record-first dispatcher -> local Python. No external service action.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

test('MCP records before execution and never replays a submitted service operation', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-service-journal-'));
  const ledgerPath = path.join(root, 'feature-ledger.json');
  const taskId = 'local-fixture', now = new Date().toISOString();
  const client = new Client({ name: 'local-service-fixture', version: '1' });
  const transport = new StdioClientTransport({ command: process.execPath,
    args: [fileURLToPath(new URL('./server.js', import.meta.url))],
    cwd: path.dirname(fileURLToPath(import.meta.url)), stderr: 'pipe',
    env: { ...process.env, APITEST_SESSION_DIR: path.join(root, 'session-store') } });
  transport.stderr.on('data', () => {});
  t.after(async () => { await client.close(); fs.rmSync(root, { recursive: true, force: true }); });
  await client.connect(transport);
  const names = new Set((await client.listTools()).tools.map(item => item.name));
  for (const name of ['recordServiceChange', 'executeServiceChange', 'updateServiceChange']) assert.ok(names.has(name));
  const location = { ledgerPath, taskRoot: root, taskId };
  const change = { change_id: 'local-plan', task_id: taskId, service: '本机假服务', account: 'fixture A',
    resource: 'local-only', action: '合成操作', initiated_by: 'ai', before_state: '未执行',
    entrypoint: '本机夹具，不开通平台', operation_status: 'planned', requested_at: now, updated_at: now,
    result_refs: [], billing: { mode: 'free', description: '本机合成夹具', auto_renew: 'off' },
    cleanup: { status: 'pending', steps: ['仅记录夹具'], verification: '查本机夹具', evidence_refs: [], remaining_billing: 'no' } };
  const call = (name, args) => client.callTool({ name, arguments: args }, undefined, { timeout: 15000 });
  const planned = await call('recordServiceChange', { ...location, change });
  assert.equal(Boolean(planned.isError), false, JSON.stringify(planned));
  assert.equal(JSON.parse(fs.readFileSync(ledgerPath, 'utf8')).service_changes[0].operation_status, 'planned');
  const code = 'return {"fixture": True, "text": "中文本机记录"}';
  const result = await call('executeServiceChange', { ...location, changeId: change.change_id, code, sessionId: 'local-fixture' });
  assert.equal(Boolean(result.isError), false, JSON.stringify(result));
  assert.equal(JSON.parse(fs.readFileSync(ledgerPath, 'utf8')).service_changes[0].operation_status, 'unknown');
  const rejected = await call('executeServiceChange', { ...location, changeId: change.change_id, code });
  assert.equal(Boolean(rejected.isError), true);
  assert.equal(JSON.parse(fs.readFileSync(ledgerPath, 'utf8')).service_changes.length, 1);
  const closeEvidence = path.join(root, 'fixture-closed.json');
  fs.writeFileSync(closeEvidence, '{"fixture":true,"increment_restored":true}');
  const updated = await call('updateServiceChange', { ...location, changeId: change.change_id,
    patch: { operation_status: 'active', result_refs: ['fixture-closed.json'], cleanup: { status: 'closed', outcome: 'restored',
      verified_at: new Date().toISOString(), evidence_refs: ['fixture-closed.json'], remaining_billing: 'no' } } });
  assert.equal(Boolean(updated.isError), false, JSON.stringify(updated));
  const final = JSON.parse(fs.readFileSync(ledgerPath, 'utf8')).service_changes[0];
  assert.equal(final.cleanup.status, 'closed');
  assert.ok(final.events.length >= 4);
});
