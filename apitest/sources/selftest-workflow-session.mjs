// Synthetic streams and local Python only; no targets or existing session files.
import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { mkdtemp, mkdir, readFile, writeFile, rm } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { WorkflowRunner, WorkflowKernelManager } from './workflow-runner.mjs';
import { interpretWorkflowResult } from './workflow-result.mjs';

const tick = () => new Promise(resolve => setImmediate(resolve));
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
// 并发跑全量 selftest 时进程调度会延迟 dispatch 的 await 循环；固定 sleep 会在
// 负载下先于条件成立而超时。轮询条件直到成立，避免把调度抖动当成行为差异。
const until = async (predicate, timeoutMs = 2000) => {
  const deadline = Date.now() + timeoutMs;
  while (!predicate() && Date.now() < deadline) await sleep(5);
  return predicate();
};
const response = (id, value) => JSON.stringify({ requestId: id, output: { success: true, result: value } }) + '\n';
function fake({ ready = true, ...options } = {}) {
  const child = new EventEmitter();
  child.stdout = new PassThrough(); child.stderr = new PassThrough(); child.stdin = new PassThrough();
  child.pid = 123; child.exitCode = null; child.signalCode = null;
  const sent = []; let kills = 0, spawnArgs;
  child.stdin.on('data', data => sent.push(JSON.parse(data.toString('utf8'))));
  child.kill = () => { kills++; child.exitCode = 0; child.emit('close', 0); return true; };
  const runner = new WorkflowRunner({ startupTimeoutMs: 50, executionTimeoutMs: 100,
    env: { APITEST_SESSION_DIR: join(tmpdir(), 'unused-session-namespace-fixture') },
    spawnProcess: (...args) => { spawnArgs = args; return child; }, ...options });
  if (ready) setImmediate(() => child.emit('spawn'));
  return { runner, child, sent, get kills() { return kills; }, get spawnArgs() { return spawnArgs; } };
}

test('only tagged original request IDs settle callers; reverse order and duplicates cannot consume another slot', async t => {
  const f = fake(); t.after(() => f.runner.close());
  const a = f.runner.exec('a'), b = f.runner.exec('b');
  assert.ok(await until(() => f.sent.length === 2), 'both requests must be dispatched');
  assert.equal(f.sent.length, 2);
  f.child.stdout.write('{"success":true,"result":"untagged log"}\n');
  f.child.stdout.write(response(9999, 'foreign'));
  f.child.stdout.write(response(f.sent[1].requestId, 'second'));
  assert.equal((await b).result, 'second'); assert.equal(f.runner.pendingQueue.length, 1);
  f.child.stdout.write(response(f.sent[1].requestId, 'duplicate'));
  assert.equal(f.runner.pendingQueue.length, 1);
  f.child.stdout.write(response(f.sent[0].requestId, 'first')); assert.equal((await a).result, 'first');
});

test('Windows UTF-8 stream decoding preserves Chinese across byte chunks and context is snapshotted before dispatch', async t => {
  const f = fake(); t.after(() => f.runner.close());
  const context = { taskRoot: 'D:\\synthetic\\中文任务', label: '原值' };
  const call = f.runner.exec('return get("label")', context); context.label = '改变';
  assert.ok(await until(() => f.sent.length === 1), 'one request must be dispatched');
  assert.equal(f.sent[0].context.label, '原值'); assert.equal(f.sent[0].context.taskRoot, 'D:\\synthetic\\中文任务');
  for (const byte of Buffer.from(response(f.sent[0].requestId, '中文证据'))) f.child.stdout.write(Buffer.from([byte]));
  assert.equal((await call).result, '中文证据');
});

test('session namespaces are separate and hashed; default uses connection identity, explicit IDs do not', async t => {
  const fixtures = [fake({ sessionId: 'default', connectionId: 'connection-A' }),
    fake({ sessionId: 'default', connectionId: 'connection-B' }),
    fake({ sessionId: '身份甲', connectionId: 'connection-A' }),
    fake({ sessionId: '身份甲', connectionId: 'connection-B' }),
    fake({ sessionId: '身份乙', connectionId: 'connection-A' })];
  t.after(() => Promise.all(fixtures.map(f => f.runner.close())));
  const paths = fixtures.map(f => f.spawnArgs[2].env.APITEST_SESSION_DIR);
  assert.notEqual(paths[0], paths[1]); assert.equal(paths[2], paths[3]); assert.notEqual(paths[2], paths[4]);
  assert.ok(paths.every(path => !path.includes('身份') && !path.includes('connection-A')));
  assert.equal(fixtures[0].spawnArgs[2].windowsHide, true);
});

test('timeout retires the runner, classifies submitted work unknown and ignores late responses without replay', async t => {
  const f = fake({ executionTimeoutMs: 30 }); t.after(() => f.runner.close());
  const calls = [f.runner.exec('a'), f.runner.exec('b')];
  for (const output of await Promise.all(calls)) {
    assert.equal(output.outcome, 'unknown'); assert.equal(output.type, 'WorkflowOutcomeUnknown');
    assert.equal(Object.hasOwn(output, 'executed'), false);
  }
  assert.equal(f.sent.length, 2); assert.equal(f.kills, 0);
  f.child.stdout.write(response(f.sent[0].requestId, 'late A'));
  const later = await f.runner.exec('must not dispatch');
  assert.equal(later.outcome, 'not_executed'); assert.equal(later.executed, false); assert.equal(f.sent.length, 2);
});

test('cancellation before dispatch prevents a delayed spawn from sending the canceled request', async t => {
  const f = fake({ ready: false }); t.after(() => f.runner.close());
  const abort = new AbortController(); const call = f.runner.exec('must not send', {}, abort.signal); abort.abort();
  assert.equal((await call).executed, false); f.child.emit('spawn'); await sleep(20); assert.equal(f.sent.length, 0);
});

test('cancellation after dispatch retires all outstanding work and rejects further dispatch', async t => {
  const f = fake(); t.after(() => f.runner.close());
  const abort = new AbortController(); const a = f.runner.exec('a', {}, abort.signal), b = f.runner.exec('b');
  assert.ok(await until(() => f.sent.length === 2), 'both requests must be dispatched before abort');
  abort.abort();
  assert.equal((await a).outcome, 'unknown'); assert.equal((await b).outcome, 'unknown'); assert.equal(f.kills, 0);
  assert.equal((await f.runner.exec('later')).executed, false); assert.equal(f.sent.length, 2);
});

test('manager cannot silently recreate a quarantined session and separate managers have separate default namespaces', async t => {
  const f = fake(); t.after(() => f.runner.close());
  const a = new WorkflowKernelManager(), b = new WorkflowKernelManager();
  assert.notEqual(a.options.connectionId, b.options.connectionId);
  a.sessions.set('fixture', f.runner);
  f.runner._quarantine('synthetic unknown outcome');
  assert.equal(a.createSession('fixture'), f.runner);
  assert.equal(interpretWorkflowResult(await a.exec('fixture', 'later')).executed, false);
});

test('close requests termination only of its owned child and settles submitted results as unknown', async t => {
  const f = fake(); const g = fake(); t.after(() => g.runner.close());
  const call = f.runner.exec('a');
  assert.ok(await until(() => f.sent.length === 1), 'request must be dispatched before close');
  await f.runner.close();
  assert.equal((await call).outcome, 'unknown'); assert.equal(f.kills, 1); assert.equal(g.kills, 0);
  await f.runner.close(); assert.equal(f.kills, 1);
});

async function real(t, options = {}) {
  const root = await mkdtemp(join(tmpdir(), 'apitest-session-scope-'));
  const env = { ...process.env, APITEST_SESSION_DIR: join(root, '中文会话保存根') };
  const managers = [new WorkflowKernelManager({ env, ...options }), new WorkflowKernelManager({ env, ...options })];
  t.after(async () => { await Promise.all(managers.map(manager => manager.close())); await rm(root, { recursive: true, force: true }); });
  const call = async (manager, sessionId, code) => {
    await manager.initSession(sessionId); return interpretWorkflowResult(await manager.exec(sessionId, code));
  };
  return { managers, call, base: env.APITEST_SESSION_DIR };
}

test('existing target-only records stay unchanged and are not implicitly inherited by a new session', async t => {
  const { managers: [a], call, base } = await real(t);
  await mkdir(base);
  const legacy = join(base, createHash('sha256').update('same-target').digest('hex') + '.json');
  const content = JSON.stringify({ version: 1, target: 'same-target', updated_at_ms: Date.now(),
    data: { tokens: { token: 'legacy-synthetic' } } });
  await writeFile(legacy, content, 'utf8');
  assert.deepEqual((await call(a, 'default', 'return loadSession("same-target")')).result.result, {});
  assert.equal((await call(a, 'explicit-new', 'return saveSession("same-target", {"tokens":{"token":"new-synthetic"}})')).success, true);
  assert.equal(await readFile(legacy, 'utf8'), content);
});

test('real Python sessions using one target cannot read another identity and restart restores their own synthetic data', async t => {
  const { managers: [a], call } = await real(t);
  assert.equal((await call(a, '身份甲', 'return saveSession("同一目标", {"tokens":{"token":"synthetic-only"},"note":"中文保存"})')).success, true);
  assert.deepEqual((await call(a, '身份乙', 'return loadSession("同一目标")')).result.result, {});
  await a.closeSession('身份甲');
  const restored = (await call(a, '身份甲', 'return loadSession("同一目标")')).result.result;
  assert.equal(restored.tokens.token, 'synthetic-only'); assert.equal(restored.note, '中文保存');
});

test('real default sessions across independent MCP connections do not share one-target credentials', async t => {
  const { managers: [a, b], call } = await real(t);
  assert.equal((await call(a, 'default', 'return setCookies("同一目标", {"sid":"default-fixture"})')).success, true);
  assert.deepEqual((await call(b, 'default', 'return getCookies("同一目标")')).result.result, {});
});

test('real explicit continuation keys restore only matching identity across separate connections', async t => {
  const { managers: [a, b], call } = await real(t);
  assert.equal((await call(a, '任务-账号', 'return saveSession("同一目标", {"tokens":{"token":"explicit-fixture"},"note":"续接"})')).success, true);
  assert.equal((await call(b, '任务-账号', 'return loadSession("同一目标")')).result.result.tokens.token, 'explicit-fixture');
  assert.deepEqual((await call(b, '另一账号', 'return loadSession("同一目标")')).result.result, {});
});

test('real timeout retains unknown outcome and cannot cause the next call to consume a late Python reply', async t => {
  const { managers: [a], call } = await real(t, { executionTimeoutMs: 30 });
  const output = await call(a, 'timeout-fixture', 'sleep(120)\nreturn "late"');
  assert.equal(output.outcome, 'unknown'); await sleep(150);
  const later = await call(a, 'timeout-fixture', 'return "must not dispatch"');
  assert.equal(later.executed, false); assert.equal(later.outcome, 'not_executed');
});
