// Real stdio MCP calls against offline RCE helpers. The only HTTP listener is an
// owned loopback canary: no planner/inventory call is allowed to contact it.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

test('RCE discovery and planning preserve evidence boundaries', { timeout: 25000 }, async t => {
  let received = 0;
  const canary = http.createServer((req, res) => { received++; res.end('owned-canary'); });
  await new Promise(resolve => canary.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve, reject) => canary.close(err => err ? reject(err) : resolve())));
  const url = 'http://127.0.0.1:' + canary.address().port + '/preview';
  const client = new Client({ name: 'rce-evidence-selftest', version: '1' });
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [fileURLToPath(new URL('./server.js', import.meta.url))],
    cwd: dirname(fileURLToPath(import.meta.url)),
    stderr: 'pipe'
  });
  transport.stderr.on('data', () => {});
  t.after(() => client.close());
  await client.connect(transport, { timeout: 12000 });
  const call = async (name, args) => {
    const response = await client.callTool({ name, arguments: args }, undefined, { timeout: 12000 });
    const payload = response.content.find(item => item.type === 'text')?.text;
    assert.equal(typeof payload, 'string');
    return JSON.parse(payload);
  };

  await t.test('many keywords in a comment never become high semantic confidence', async () => {
    const secret = 'not-for-output-91a2';
    const out = await call('executionSurfaceInventory', {
      artifacts: [{ label: 'one-comment', text: 'template render preview expression formula; secret=' + secret }]
    });
    const candidate = out.candidates.find(c => c.surface === 'template-expression');
    assert.ok(candidate);
    assert.ok(candidate.evidence.length >= 3);
    assert.equal(candidate.confidence, 'low');
    assert.equal(candidate.matched_source_count, 1);
    assert.equal(candidate.requires_semantic_review, true);
    assert.equal(out.coverage_status, 'pending');
    assert.equal(JSON.stringify(out).includes(secret), false);
  });

  await t.test('distinct artifacts are not merged by a repeated display label', async () => {
    const out = await call('executionSurfaceInventory', {
      artifacts: [{ label: 'same', text: 'template' }, { label: 'same', text: 'template' }]
    });
    const candidate = out.candidates.find(c => c.surface === 'template-expression');
    assert.equal(candidate.matched_source_count, 2);
    assert.equal(new Set(candidate.evidence.map(e => e.source_id)).size, 2);
    assert.equal(candidate.confidence, 'low');
  });

  await t.test('empty observations do not become tested or not applicable', async () => {
    const out = await call('executionSurfaceInventory', {});
    assert.equal(out.candidate_count, 0);
    assert.equal(out.coverage_status, 'pending');
    assert.ok(out.missing_inputs.length > 0);
  });

  const aliases = {
    template: 'template-expression', connector: 'data-connector',
    archive: 'archive-package-install', workflow: 'workflow-scheduler-ci',
    agent: 'agent-remote-execution', 'ssrf-management': 'ssrf-management-chain'
  };
  await t.test('documented aliases produce exactly their canonical plans', async () => {
    for (const [alias, canonical] of Object.entries(aliases)) {
      const args = { channel: 'reflection', context: 'Owned fixture at ' + url };
      assert.deepEqual(
        await call('safeExecProbePlan', { ...args, surface: alias }),
        await call('safeExecProbePlan', { ...args, surface: canonical })
      );
    }
  });

  await t.test('unknown surface/channel fail rather than returning a plausible generic plan', async () => {
    const unknown = await call('safeExecProbePlan', { surface: 'invented-execution' });
    assert.ok(unknown.error);
    assert.equal(unknown.network_requests_sent, 0);
    assert.equal(unknown.steps, undefined);
    for (const surface of unknown.supported_surfaces) {
      const plan = await call('safeExecProbePlan', { surface });
      assert.equal(plan.error, undefined, surface);
      assert.ok(Array.isArray(plan.steps), surface);
      assert.equal(plan.execution_performed, false, surface);
    }
    const invalid = await call('safeExecProbePlan', { surface: 'template', channel: 'invented-channel' });
    assert.ok(invalid.error);
    assert.equal(invalid.steps, undefined);
  });

  await t.test('channel selection changes the evidence contract without claiming execution', async () => {
    const observations = [];
    for (const channel of ['auto', 'reflection', 'oast', 'timing', 'version']) {
      const out = await call('safeExecProbePlan', {
        surface: 'agent', channel, context: 'Owned fixture URL ' + url
      });
      assert.equal(out.channel, channel);
      assert.equal(out.mode, 'plan-only');
      assert.equal(out.execution_performed, false);
      assert.equal(out.authorization_checked, false);
      assert.equal(out.coverage_status, 'pending');
      assert.equal(out.network_requests_sent, 0);
      assert.ok(out.observation_contract.requires.length);
      assert.ok(out.observation_contract.insufficient_for.length);
      observations.push(out.observation_contract.establishes);
    }
    assert.equal(new Set(observations).size, observations.length);
  });

  await t.test('a negated action in audit text is a hint, not an attempted blocked request', async () => {
    const out = await call('safeExecProbePlan', {
      surface: 'command-process',
      context: 'Review only; do not write file. The word is quoted, not an action.'
    });
    assert.equal(out.blocked_request, null);
    assert.ok(out.context_action_signals.length);
    assert.equal(out.authorization_checked, false);
    assert.equal(out.execution_performed, false);
  });

  await t.test('offline helpers never contact the supplied loopback target', async () => {
    await call('executionSurfaceInventory', {
      requests: [{ method: 'POST', url, body: 'workflow template agent' }]
    });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(received, 0);
  });
});

