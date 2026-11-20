// Actual SDK -> MCP -> Python; synthetic credentials and unique temp roots only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, readFile, stat, rm } from 'node:fs/promises';
import { dirname, join, relative, resolve, isAbsolute } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const sleep = ms => new Promise(done => setTimeout(done, ms));
async function exists(path) { try { await stat(path); return true; } catch (error) { if (error.code === 'ENOENT') return false; throw error; } }
async function waitFile(path) {
  const until = Date.now() + 5000;
  while (!await exists(path) && Date.now() < until) await sleep(20);
  assert.equal(await exists(path), true, 'synthetic Python marker was not written');
}
async function setup(t) {
  const root = await mkdtemp(join(tmpdir(), 'apitest-mcp-session-'));
  const taskRoot = join(root, '中文受控任务'); await mkdir(taskRoot);
  const connections = [];
  const connect = async () => {
    const client = new Client({ name: 'offline-session-fixture', version: '1' });
    const transport = new StdioClientTransport({ command: process.execPath, args: [join(HERE, 'server.js')],
      cwd: root, stderr: 'pipe', env: { ...process.env, APITEST_SESSION_DIR: join(root, '中文私有会话') } });
    transport.stderr.on('data', () => {}); await client.connect(transport); connections.push(client);
    const raw = (args, options = {}) => client.callTool({ name: 'executeWorkflow', arguments: args }, undefined,
      { timeout: 15000, ...options });
    const call = async args => {
      const response = await raw(args); const output = JSON.parse(response.content[0].text);
      assert.equal(Boolean(response.isError), !output.success); return output;
    };
    return { client, call, raw };
  };
  t.after(async () => {
    await Promise.all(connections.map(client => client.close()));
    const rel = relative(resolve(tmpdir()), resolve(root));
    assert.ok(rel !== '..' && !rel.startsWith('..\\') && !rel.startsWith('../') && !isAbsolute(rel));
    await rm(root, { recursive: true, force: true });
  });
  return { connect, taskRoot };
}

test('real MCP keeps two explicit identities on the same target isolated and restores matching identity after reconnect', async t => {
  const { connect } = await setup(t); const a = await connect();
  assert.equal((await a.call({ sessionId: '受控甲', code: 'return saveSession("same-target", {"tokens":{"token":"synthetic-甲"},"note":"保存中文"})' })).success, true);
  assert.deepEqual((await a.call({ sessionId: '受控乙', code: 'return loadSession("same-target")' })).result.result, {});
  await a.client.close(); const b = await connect();
  const restored = (await b.call({ sessionId: '受控甲', code: 'return loadSession("same-target")' })).result.result;
  assert.equal(restored.tokens.token, 'synthetic-甲'); assert.equal(restored.note, '保存中文');
  assert.deepEqual((await b.call({ sessionId: '受控乙', code: 'return loadSession("same-target")' })).result.result, {});
});

test('real MCP default and omitted IDs are one local session but do not inherit another connection login', async t => {
  const { connect } = await setup(t); const a = await connect(), b = await connect();
  assert.equal((await a.call({ code: 'return setCookies("same-target", {"sid":"default-synthetic"})' })).success, true);
  assert.equal((await a.call({ sessionId: 'default', code: 'return getCookies("same-target")' })).result.result.sid, 'default-synthetic');
  assert.deepEqual((await b.call({ code: 'return getCookies("same-target")' })).result.result, {});
});

for (const mode of ['cancel', 'client-timeout']) {
  test(`real MCP ${mode} after Python dispatch retires that session without replay or rollback claims`, async t => {
    const { connect, taskRoot } = await setup(t); const a = await connect();
    const sessionId = `retire-${mode}`;
    assert.equal((await a.call({ sessionId, code: 'return True' })).success, true);
    const marker = join(taskRoot, `started-${mode}.txt`), complete = join(taskRoot, `finished-${mode}.txt`);
    const abort = new AbortController();
    const options = mode === 'cancel' ? { signal: abort.signal } : { timeout: 600 };
    const call = a.raw({ sessionId, context: { taskRoot, marker, complete },
      code: 'writeFile(get("marker"), "started")\nsleep(1000)\nwriteFile(get("complete"), "completed")\nreturn "original-result"' }, options);
    const rejected = assert.rejects(call);
    await waitFile(marker); if (mode === 'cancel') abort.abort(); await rejected;
    // Let the local cancellation notification reach the server; no new workflow
    // is submitted until the original dispatch has been classified unknown.
    await sleep(80);
    const next = await a.call({ sessionId, code: 'return "must-not-dispatch"' });
    assert.equal(next.success, false); assert.equal(next.outcome, 'not_executed'); assert.equal(next.executed, false);
    assert.match(next.error, /unknown/);
    await waitFile(complete); assert.equal(await readFile(complete, 'utf8'), 'completed');
    const afterLate = await a.call({ sessionId, code: 'return "must-not-consume-late-result"' });
    assert.equal(afterLate.executed, false);
    assert.equal((await a.call({ sessionId: `unaffected-${mode}`, code: 'return "independent"' })).result.result, 'independent');
  });
}
