// Real SDK -> MCP server -> Python file helper regressions on synthetic paths.
// No target requests, browsers, credentials, existing task records or UNC I/O.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, readFile, writeFile, stat, rm } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join, dirname, resolve, relative, isAbsolute } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const WORKSPACE = resolve(HERE, '..', '..', 'work-space');
const inside = (root, candidate) => {
  const rel = relative(resolve(root), resolve(candidate));
  return rel !== '..' && !rel.startsWith('..\\') && !rel.startsWith('../') && !isAbsolute(rel);
};
async function missing(path) {
  try { await stat(path); return false; }
  catch (error) { if (error.code === 'ENOENT') return true; throw error; }
}
async function connect(t) {
  const temporary = await mkdtemp(join(tmpdir(), 'workflow-paths-mcp-'));
  assert.ok(inside(tmpdir(), temporary));
  const profile = join(temporary, 'synthetic-profile');
  const desktop = join(profile, 'Desktop');
  const taskRoot = join(temporary, '中文显式任务');
  await mkdir(desktop, { recursive: true });
  await mkdir(taskRoot);
  const client = new Client({ name: 'local-path-regression', version: '1.0.0' });
  const transport = new StdioClientTransport({ command: process.execPath,
    args: [join(HERE, 'server.js')], cwd: temporary, stderr: 'pipe',
    env: { ...process.env, USERPROFILE: profile, APITEST_SESSION_DIR: join(temporary, 'synthetic-sessions') } });
  transport.stderr.on('data', () => {});
  t.after(async () => { await client.close(); assert.ok(inside(tmpdir(), temporary));
    await rm(temporary, { recursive: true, force: true }); });
  await client.connect(transport);
  const call = async args => {
    const response = await client.callTool({ name: 'executeWorkflow', arguments: args }, undefined, { timeout: 15000 });
    return { response, output: JSON.parse(response.content[0].text) };
  };
  return { call, temporary, desktop, taskRoot };
}
function successful(call) {
  assert.equal(Boolean(call.response.isError), false);
  assert.equal(call.output.success, true, JSON.stringify(call.output));
  assert.equal(call.output.result.success, true);
  return call.output.result.result;
}
function denied(call) {
  assert.equal(call.response.isError, true);
  assert.equal(call.output.success, false);
  assert.equal(call.output.type, 'ValueError');
}

test('actual executeWorkflow preserves default Desktop and explicit taskRoot file destinations', async t => {
  const { call, desktop, taskRoot, temporary } = await connect(t);
  await t.test('absolute Desktop writes reach the requested Chinese file', async () => {
    const target = join(desktop, '中文_SRC', 'evidence', '结果.json');
    const value = successful(await call({ code: 'return writeFile(get("target"), {"marker":"常量"})', context: { target } }));
    assert.equal(resolve(value.path), resolve(target));
    assert.deepEqual(JSON.parse(await readFile(target, 'utf8')), { marker: '常量' });
  });
  await t.test('existing Desktop records are read from the real location', async () => {
    const target = join(desktop, '已有.txt');
    await writeFile(target, '已有常量', 'utf8');
    const value = successful(await call({ code: 'return {"text":readFile(get("target")),"exists":exists(get("target")),"files":ls(get("folder"))}', context: { target, folder: desktop } }));
    assert.equal(value.text, '已有常量'); assert.equal(value.exists, true); assert.ok(value.files.includes('已有.txt'));
  });
  await t.test('explicit taskRoot is passed through the real MCP runner', async () => {
    const target = join(taskRoot, 'evidence', '证据.txt');
    const value = successful(await call({ code: 'writeFile(get("target"), "A")\nappendFile(get("target"), "B")\nreturn readFile(get("target"))', context: { taskRoot, target } }));
    assert.equal(value, 'AB'); assert.equal(await readFile(target, 'utf8'), 'AB');
  });
  await t.test('an omitted taskRoot never inherits access from the prior call', async () => {
    const target = join(taskRoot, 'evidence', '证据.txt');
    denied(await call({ code: 'return writeFile(get("target"), "must not overwrite")', context: { target } }));
    assert.equal(await readFile(target, 'utf8'), 'AB');
  });
  await t.test('a denied absolute path fails and is not mapped to a shadow directory', async () => {
    const target = join(temporary, 'outside', 'escape.txt');
    denied(await call({ code: 'return writeFile(get("target"), "must not write")', context: { target } }));
    assert.equal(await missing(target), true);
  });
  await t.test('relative workflow files remain inside this client workspace', async () => {
    const label = `path-regression-${randomUUID()}`;
    const localRoot = join(WORKSPACE, label);
    assert.ok(inside(WORKSPACE, localRoot));
    try {
      const value = successful(await call({ code: 'return writeFile(get("target"), "relative-marker")', context: { taskRoot, target: `${label}/relative.txt` } }));
      const target = join(localRoot, 'relative.txt');
      assert.equal(resolve(value.path), resolve(target)); assert.equal(await readFile(target, 'utf8'), 'relative-marker');
      assert.equal(await missing(join(taskRoot, label)), true);
    } finally { assert.ok(inside(WORKSPACE, localRoot)); await rm(localRoot, { recursive: true, force: true }); }
  });
  await t.test('invalid taskRoot is a tool failure before the file operation', async () => {
    const target = join(desktop, 'must-not-exist.txt');
    denied(await call({ code: 'return writeFile(get("target"), "must not write")', context: { taskRoot: 'relative-root', target } }));
    assert.equal(await missing(target), true);
  });
  await t.test('exists and ls propagate invalid paths as errors instead of false or empty results', async () => {
    const target = join(temporary, 'outside');
    for (const helper of ['exists', 'ls']) {
      denied(await call({ code: `return ${helper}(get("target"))`, context: { target } }));
    }
  });
});
