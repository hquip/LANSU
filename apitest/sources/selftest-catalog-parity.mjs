// Run from an extracted APITest tree with its locked runtime dependencies.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const samples = {
  businessStateModel: { states: ['a', 'b'], initialState: 'a', transitions: [{ from: 'a', to: 'b', action: 'test', roles: ['fixture'] }] },
  validateBusinessTransition: { model: { states: ['a', 'b'], initialState: 'a', transitions: [{ from: 'a', to: 'b', action: 'test', roles: ['fixture'] }] }, from: 'a', to: 'b', action: 'test', role: 'fixture' },
  auditAuthFlowPolicy: {}, validateAuthBoundary: { kind: 'mfa' },
  auditParserControls: { surface: 'xml', controls: {} }, validateParserRegression: { surface: 'xml' },
  validateClientRegression: { kind: 'dom-render' }
};
async function connect(allowed) {
  const client = new Client({ name: 'catalog-parity-fixture', version: '1' });
  const transport = new StdioClientTransport({ command: process.execPath,
    args: [fileURLToPath(new URL('./server.js', import.meta.url))], stderr: 'pipe',
    env: { ...process.env, LANSU_APITEST_EMBEDDED: '1', LANSU_APITEST_TASK_ID: '1', LANSU_APITEST_ALLOWED_TOOLS: JSON.stringify(allowed) }
  });
  transport.stderr.on('data', () => {});
  await client.connect(transport);
  return client;
}
test('cached catalog equals actual MCP registration; domain tools need explicit agent opt-in', async () => {
  const client = await connect(Object.keys(samples));
  let names;
  try {
    const { tools } = await client.listTools();
    const cached = JSON.parse(await readFile(new URL('../catalog.json', import.meta.url), 'utf8'));
    const byName = values => Object.fromEntries(values.map(({ name, description, inputSchema }) => [name, { description, inputSchema }]));
    assert.equal(new Set(tools.map(t => t.name)).size, tools.length);
    assert.deepEqual(byName(tools), byName(cached));
    names = Object.keys(samples).filter(name => tools.some(t => t.name === name));
    assert.ok(names.length);
    for (const name of names) {
      const response = await client.callTool({ name, arguments: samples[name] });
      assert.notEqual(response.isError, true, JSON.stringify(response));
      const result = JSON.parse(response.content[0].text);
      assert.equal(result.network_requests_sent, 0, name);
      assert.equal(result.verdict, 'UNTESTED', name);
    }
  } finally { await client.close(); }
  const denied = await connect(['jwtDecode']);
  try {
    for (const name of names) {
      const response = await denied.callTool({ name, arguments: samples[name] });
      assert.equal(response.isError, true);
      assert.match(JSON.stringify(response), /disabled for the current agent/);
    }
  } finally { await denied.close(); }
});
