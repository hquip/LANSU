// Actual MCP dispatch, including nested batches. Uses temporary local artifacts
// and synthetic claims only; no database, model or target connection is used.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, access, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

test('managed interpreter cannot run directly or through batch dispatch', async () => {
  const root = await mkdtemp(join(tmpdir(), 'lansu-host-boundary-'));
  const marker = join(root, 'must-not-exist.txt');
  const client = new Client({ name: 'offline-boundary-test', version: '1' });
  const transport = new StdioClientTransport({
    command: process.execPath, args: [fileURLToPath(new URL('./server.js', import.meta.url))], cwd: root, stderr: 'pipe',
    env: { ...process.env, APITEST_SESSION_DIR: root, LANSU_APITEST_EMBEDDED: '1', LANSU_APITEST_TASK_ID: '1', LANSU_APITEST_TASK_ROOT: root,
      LANSU_APITEST_HOST_EXECUTION: 'disabled', LANSU_APITEST_ALLOWED_TOOLS: JSON.stringify(['executeWorkflow', 'executeServiceChange', 'batchExecuteTools', 'jwtDecode']) },
  });
  transport.stderr.on('data', () => {});
  try {
    await client.connect(transport);
    const args = { code: `open(${JSON.stringify(marker)}, 'w').write('unexpected-host-effect')` };
    for (const call of [
      { name: 'executeWorkflow', arguments: args },
      { name: 'executeServiceChange', arguments: { ...args, changeId: 'offline-fixture' } },
      { name: 'batchExecuteTools', arguments: { calls: [{ name: 'executeWorkflow', args }] } },
    ]) {
      const result = await client.callTool(call);
      assert.match(JSON.stringify(result), /Host Python execution is disabled/);
      await assert.rejects(access(marker));
    }
    const token = Buffer.from('{"alg":"none"}').toString('base64url') + '.' + Buffer.from('{"sub":"offline-fixture"}').toString('base64url') + '.';
    const analysis = await client.callTool({ name: 'jwtDecode', arguments: { token } });
    assert.match(JSON.stringify(analysis), /offline-fixture/);
  } finally {
    await client.close();
    await rm(root, { recursive: true, force: true });
  }
});
