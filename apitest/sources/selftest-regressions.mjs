#!/usr/bin/env node
/** Offline regression checks: Python serialization/paths and loopback HTTP only. */
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn, spawnSync } from 'node:child_process';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '..', '..');
const pythonCode = `
import asyncio, importlib.util, json, os, sys, tempfile
s = importlib.util.spec_from_file_location('workflow', sys.argv[1])
w = importlib.util.module_from_spec(s)
s.loader.exec_module(w)
assert w._serialize([200, 200, 'ok', 'ok', None, None]) == [200, 200, 'ok', 'ok', None, None]
shared = {'status': 200}
assert w._serialize([shared, shared]) == [shared, shared]
cycle = []; cycle.append(cycle)
assert w._serialize(cycle) == ['<circular: list>']
cycle_dict = {}; cycle_dict['self'] = cycle_dict
assert w._serialize(cycle_dict) == {'self': '<circular: dict>'}
large = asyncio.run(w.execute_code('return list(range(101))'))
assert large['success'] is True, large
assert large['result'] == '[0, 1, 2, 3, 4...] (length: 101)', large
assert w._PROJECT_ROOT == os.path.abspath(sys.argv[2]), w._PROJECT_ROOT
assert w._resolve_safe_path('demo.txt') == os.path.join(sys.argv[2], 'work-space', 'demo.txt')
with tempfile.TemporaryDirectory(prefix='apitest-regression-') as temp:
    os.environ['APITEST_SESSION_DIR'] = os.path.join(temp, 'sessions')
    assert w.set_session_cookies('local-fixture', {'fixture': 'value'})['saved'] is True
    assert w.get_session_cookies('local-fixture') == {'fixture': 'value'}
    assert w.get_session_cookies('other-fixture') == {}
    blocked = os.path.join(temp, 'not-a-directory')
    with open(blocked, 'w') as stream: stream.write('fixture')
    os.environ['APITEST_SESSION_DIR'] = blocked
    for helper in ('setCookies', 'setTokens', 'saveSession'):
        failed = asyncio.run(w.execute_code(helper + "('local-fixture', {})"))
        assert failed['success'] is False and failed['type'] == 'SessionStoreError', failed
    for helper in ('getCookies', 'getTokens', 'loadSession', 'buildHeaders', 'sessionStatus', 'isSessionValid'):
        failed = asyncio.run(w.execute_code(helper + "('local-fixture')"))
        assert failed['success'] is False and failed['type'] == 'SessionStoreError', failed
print('PYTHON_REGRESSIONS=PASS')
`;
const py = spawnSync('python', ['-B', '-c', pythonCode, join(here, 'workflow_engine.py'), root], {
  encoding: 'utf8', timeout: 10000, windowsHide: true,
});
assert.equal(py.status, 0, py.error?.message || py.stderr || py.stdout);
console.log(py.stdout.trim());

const seen = [];
const NORMAL = 'Static safe response. '.repeat(10);
const fixture = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  seen.push(url.pathname);
  if (url.pathname === '/private') {
    res.writeHead(302, { Location: '/login' });
    return res.end('');
  }
  if (url.pathname === '/login') return res.end('Please log in.');
  const value = url.searchParams.get('q') || '';
  if (url.pathname === '/validation' && value.endsWith("'") && !value.endsWith("''")) {
    res.writeHead(400);
    return res.end('Invalid character');
  }
  if (url.pathname === '/reflection') return res.end(value);
  // Synthetic database-error signal; this is not a database or an exploit.
  if (url.pathname === '/db-signal' && value.endsWith("'") && !value.endsWith("''")) {
    res.writeHead(500);
    return res.end('You have an error in your SQL syntax');
  }
  return res.end(NORMAL);
});
await new Promise(resolveListen => fixture.listen(0, '127.0.0.1', resolveListen));
const base = `http://127.0.0.1:${fixture.address().port}`;
const child = spawn(process.execPath, [join(here, 'server.js')], { cwd: here, windowsHide: true });
const childClosed = new Promise(resolveClosed => child.once('close', resolveClosed));
const pending = new Map();
let buffer = '', stderr = '', nextId = 0;
const failPending = error => {
  for (const { reject } of pending.values()) reject(error);
  pending.clear();
};
child.on('error', failPending);
child.on('exit', code => failPending(new Error(`Server exited (${code}): ${stderr.slice(0, 500)}`)));
child.stderr.on('data', data => { stderr += data.toString(); });
child.stdout.setEncoding('utf8');
child.stdout.on('data', data => {
  buffer += data;
  const lines = buffer.split('\n');
  buffer = lines.pop() || '';
  for (const line of lines) {
    if (!line.trim()) continue;
    let message;
    try { message = JSON.parse(line); } catch (error) { failPending(error); continue; }
    const entry = pending.get(message.id);
    if (!entry) continue;
    pending.delete(message.id);
    if (message.error) entry.reject(new Error(JSON.stringify(message.error)));
    else entry.resolve(message.result);
  }
});
function request(method, params) {
  const id = ++nextId;
  return new Promise((resolveRequest, reject) => {
    pending.set(id, { resolve: resolveRequest, reject });
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
  });
}
async function call(name, args, { expectError = false } = {}) {
  const result = await request('tools/call', { name, arguments: args });
  const value = JSON.parse(result.content[0].text);
  if (expectError) {
    assert.equal(result.isError, true);
    assert.equal(value.success, false);
    assert.equal(typeof value.error, 'string');
    assert.ok(value.error.length > 0);
  } else assert.ok(!result.isError, JSON.stringify(result));
  return value;
}
const slowTimeout = process.argv.includes('--slow-timeout');
const timer = setTimeout(() => {
  failPending(new Error('Regression test timed out'));
  child.kill();
}, slowTimeout ? 75000 : 15000);
try {
  await request('initialize', {
    protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'offline-regressions', version: '1' },
  });
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
  const blocked = await call('authMatrixTest', {
    url: `${base}/private`, followRedirects: false, identities: [{ name: 'anonymous' }],
  });
  assert.equal(blocked.results[0].status, 302);
  assert.deepEqual(blocked.identitiesWithTransport2xx, []);
  assert.ok(!seen.includes('/login'), 'followRedirects:false must not send the redirected request');
  const followed = await call('authMatrixTest', {
    url: `${base}/private`, followRedirects: true, identities: [{ name: 'anonymous' }],
  });
  assert.equal(followed.results[0].status, 200);
  assert.ok(seen.includes('/login'));
  for (const [route, expectedCandidate, expectedSignal] of [
    ['validation', 0, 0], ['reflection', 0, 0], ['db-signal', 0, 1],
  ]) {
    const output = await call('sqliAutoProbe', {
      requests: [{ method: 'GET', url: `${base}/${route}?q=hello` }],
      includeHeaders: false, includePathNumeric: false,
    });
    assert.equal(output.summary.candidate, expectedCandidate, route);
    assert.equal(output.summary.signal, expectedSignal, route);
    if (route === 'validation') {
      assert.equal(output.summary.positionsTested, 0, 'validation refusal cannot count as a complete comparison');
      assert.equal(output.results[0].positionResults[0].stage, 'probe-response-incomplete');
      assert.ok(output.results[0].positionResults[0].probes.some(probe => probe.response.status === 400),
        'ordinary validation failures must remain in the retained evidence');
    }
    if (route === 'db-signal') {
      assert.ok(output.results[0].findings[0].signals.some(s => s.startsWith('error-signature')));
      assert.match(output.note, /不是已确认可利用漏洞/);
    }
  }
  console.log('HTTP_REGRESSIONS=PASS (redirect control, validation/reflection negatives, database signal retained)');
  let sessionId = 'local-regression';
  const workflow = (code, expectError = false) => call('executeWorkflow', { sessionId, code }, { expectError });
  const failed = await workflow('return 1/0', true);
  assert.equal(failed.success, false);
  assert.equal(failed.type, 'ZeroDivisionError');
  const values = await workflow("return [200, 200, '中文结果']");
  assert.equal(values.success, true);
  assert.deepEqual(values.result.result, [200, 200, '中文结果']);
  const supplied = await call('executeWorkflow', {
    sessionId, code: "return get('endpoint')", context: { endpoint: 'controlled fixture' },
  });
  assert.equal(supplied.result.result, 'controlled fixture');
  const retained = await workflow("return get('endpoint')");
  assert.equal(retained.result.result, 'controlled fixture');
  const logged = await workflow("import builtins; builtins.print('{\"success\": true, \"result\": \"library-log\"}'); return 'actual result'");
  assert.equal(logged.result.result, 'actual result', 'library JSON logs must not satisfy a workflow request');
  const rawLogged = await workflow("import sys; sys.__stdout__.write('{\"success\": true, \"result\": \"raw-log\"}\\n'); sys.__stdout__.flush(); return 'tagged result'");
  assert.equal(rawLogged.result.result, 'tagged result', 'untagged raw stdout must not satisfy a workflow request');
  const nonfinite = await workflow("return float('nan')", true);
  assert.equal(nonfinite.success, false);
  assert.match(nonfinite.error, /Out of range float/);
  const afterNonfinite = await workflow("return 'after nonfinite'");
  assert.equal(afterNonfinite.result.result, 'after nonfinite');
  if (slowTimeout) {
    let markStarted;
    const started = new Promise(resolveStarted => { markStarted = resolveStarted; });
    const onStart = data => {
      if (data.toString().includes('WORKFLOW_TIMEOUT_A_STARTED')) markStarted();
    };
    child.stderr.on('data', onStart);
    const first = workflow("log('WORKFLOW_TIMEOUT_A_STARTED'); sleep(61000); return 'late A'", true);
    await started;
    child.stderr.off('data', onStart);
    await new Promise(resolveDelay => setTimeout(resolveDelay, 2000));
    const second = workflow("return 'request B'", true);
    const resultA = await first;
    assert.equal(resultA.success, false);
    assert.match(resultA.error, /timeout/);
    const resultB = await second;
    assert.equal(resultA.outcome, 'unknown');
    assert.equal(resultB.outcome, 'unknown');
    const later = await workflow("return 'must not dispatch'", true);
    assert.equal(later.executed, false);
    console.log('WORKFLOW_TIMEOUT_REGRESSION=PASS (real 60s timeout, retired kernel rejects later dispatch)');
    sessionId = 'local-regression-after-timeout';
  }
  await workflow("set('before-exit', 'lost'); return True");
  const [exited, interrupted] = await Promise.all([
    workflow('sleep(100); import os; os._exit(7)', true),
    workflow("return 'must not arrive'", true),
  ]);
  for (const result of [exited, interrupted]) {
    assert.equal(result.success, false);
    assert.match(result.error, /Python process exited/);
  }
  const restarted = await workflow("return get('before-exit')");
  assert.equal(restarted.success, true);
  assert.equal(restarted.result.result, null, 'restarted process must not claim retained context');
  console.log('WORKFLOW_REGRESSIONS=PASS (failure semantics, context inputs, stdout ownership, JSON validity, Chinese text, pending exit errors, restart)');
} finally {
  clearTimeout(timer);
  // Closing the MCP input must release its owned Python kernels and exit.
  let closedCleanly = child.exitCode !== null;
  let closeTimer;
  if (child.exitCode === null) {
    child.stdin.end();
    await Promise.race([
      childClosed.then(() => { closedCleanly = true; }),
      new Promise(resolveTimeout => { closeTimer = setTimeout(resolveTimeout, 3000); }),
    ]);
    clearTimeout(closeTimer);
    if (!closedCleanly) {
      // Failure cleanup terminates only this fixture's process tree.
      if (process.platform === 'win32') {
        spawnSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' });
      } else {
        child.kill();
      }
    }
  }
  fixture.closeAllConnections();
  await new Promise(resolveClose => fixture.close(resolveClose));
  assert.ok(closedCleanly, 'MCP EOF must shut down its owned workflow kernels and exit');
  console.log('WORKFLOW_LIFECYCLE_REGRESSION=PASS (MCP stdin EOF releases owned Python kernel)');
}
