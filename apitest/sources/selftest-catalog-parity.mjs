// Run from an extracted APITest tree with its locked runtime dependencies.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

test('cached catalog equals actual MCP registration and new tools obey the agent allowlist', async () => {
  const client = new Client({ name: 'catalog-parity-fixture', version: '1' });
  const transport = new StdioClientTransport({ command: process.execPath,
    args: [fileURLToPath(new URL('./server.js', import.meta.url))], stderr: 'pipe',
    env: { ...process.env, LANSU_APITEST_EMBEDDED: '1', LANSU_APITEST_TASK_ID: '1', LANSU_APITEST_ALLOWED_TOOLS: '["jwtDecode"]' }
  });
  transport.stderr.on('data', () => {});
  try {
    await client.connect(transport);
    const { tools } = await client.listTools();
    const cached = JSON.parse(await readFile(new URL('../catalog.json', import.meta.url), 'utf8'));
    const byName = values => Object.fromEntries(values.map(({ name, description, inputSchema }) => [name, { description, inputSchema }]));
    assert.equal(new Set(tools.map(t => t.name)).size, tools.length);
    assert.deepEqual(byName(tools), byName(cached));
    for (const name of ['businessStateModel', 'validateBusinessTransition', 'auditAuthFlowPolicy', 'validateAuthBoundary', 'safeParserProbePlan', 'validateParserDifferential', 'clientSinkInventory', 'validateClientExecution']) {
      if (!tools.some(t => t.name === name)) continue;
      const denied = await client.callTool({ name, arguments: {} });
      assert.match(JSON.stringify(denied), /disabled for the current agent/);
    }
  } finally { await client.close(); }
});
