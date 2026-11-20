// Real stdio MCP metadata and offline plans only; no HTTP, fuzz, workflow or DB calls.
import test from 'node:test';
import assert from 'node:assert/strict';
import { basename, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const here = dirname(fileURLToPath(import.meta.url));
const clientName = basename(dirname(dirname(here)));
const knownClients = new Set(['claude', 'codex', 'k3', 'clown-src-6k-skill', 'pi', 'apitest']);

function assertEnglishPolicy(text) {
  assert.match(text, /current SRC official website/i);
  assert.match(text, /complete.*(?:SSRF URL|dedicated URL)|dedicated complete SSRF URL/i);
  assert.match(text, /usage requirements/i);
  for (const status of ['found', 'confirmed_absent', 'unresolved']) assert.ok(text.includes(status), status);
  assert.match(text, /found.*official URL first|found uses the verified official URL first/i);
  assert.match(text, /evidence-backed confirmed_absent.*self-controlled target/i);
  assert.match(text, /inaccessible.*missing login/i);
  assert.match(text, /no localhost\/127\.0\.0\.1.*fallback|never falls back to localhost\/127\.0\.0\.1/i);
  assert.match(text, /cloud.metadata/i);
  assert.ok(text.includes('rules/ssrf-proof-target.md'));
}

function assertChinesePolicy(text) {
  assert.match(text, /主动核查当前SRC官网/);
  assert.match(text, /专用完整URL/);
  assert.match(text, /使用要求/);
  for (const status of ['found', 'confirmed_absent', 'unresolved']) assert.ok(text.includes(status), status);
  assert.match(text, /found(?:：首探使用核实的官方SSRF专用完整URL|先用官方地址)/);
  assert.match(text, /confirmed_absent.*(?:有依据才自控|有未提供专用地址的依据才使用自控canary)/);
  assert.match(text, /官网不可达.*未登录.*未核查/);
  assert.match(text, /(?:不回退|不能回退)localhost\/127\.0\.0\.1/);
  assert.match(text, /云元数据/);
  assert.ok(text.includes('rules/ssrf-proof-target.md'));
}

test('SRC official SSRF policy survives actual MCP discovery and offline planning', { timeout: 25000 }, async t => {
  assert.ok(knownClients.has(clientName), `Run from a supported framework copy: ${clientName}`);
  const client = new Client({ name: 'synthetic-ssrf-policy-test', version: '1' });
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [fileURLToPath(new URL('./server.js', import.meta.url))],
    cwd: here,
    stderr: 'pipe'
  });
  transport.stderr.on('data', () => {});
  t.after(() => client.close());
  await client.connect(transport, { timeout: 12000 });
  const { tools } = await client.listTools({}, { timeout: 12000 });
  const byName = new Map(tools.map(tool => [tool.name, tool]));
  const hasPlanner = clientName !== 'clown-src-6k-skill';
  assert.equal(byName.has('safeExecProbePlan'), hasPlanner, 'Preserve the existing client tool set');
  assert.equal(byName.has('executionSurfaceInventory'), hasPlanner);

  await t.test('caller-supplied fuzz payloads carry the official-site check and unresolved behavior', () => {
    const fuzz = byName.get('fuzzApiEndpoints');
    assert.ok(fuzz);
    assertEnglishPolicy(fuzz.description);
    assert.match(fuzz.description, /consumer resource contract.*suffix.*MIME.*decoding/i);
    assert.match(fuzz.description, /do not append .png/i);
    assert.match(fuzz.description, /rules\/ssrf-resource-scenarios\.md/);
    assert.match(fuzz.description, /internal file references or manifests/i);
    assert.match(fuzz.description, /retain observed HTTP requests even if rendering fails/i);
    assert.match(fuzz.description, /server\/worker attribution/i);
    assertEnglishPolicy(fuzz.inputSchema.properties.payloads.description);
    assert.match(fuzz.inputSchema.properties.payloads.description, /suffix.*MIME.*decoding/i);
    assert.match(fuzz.inputSchema.properties.payloads.description, /carrier acquisition URL separate.*internal destination/i);
    assert.equal(fuzz.inputSchema.properties.payloads.default, undefined, 'No default SSRF payloads');
    assert.ok(fuzz.inputSchema.required.includes('payloads'));
    const probe = byName.get('probeEndpoints');
    assert.ok(probe.inputSchema.required.includes('baseUrl'));
    assert.ok(probe.inputSchema.required.includes('paths'));
  });

  if (hasPlanner) {
    const call = async (name, args) => {
      const response = await client.callTool({ name, arguments: args }, undefined, { timeout: 12000 });
      assert.equal(Boolean(response.isError), false);
      const text = response.content.find(item => item.type === 'text')?.text;
      assert.equal(typeof text, 'string');
      return JSON.parse(text);
    };
    await t.test('canonical SSRF plan and legacy alias return the same zero-network plan', async () => {
      const schemaText = byName.get('safeExecProbePlan').inputSchema.properties.surface.description;
      assert.match(schemaText, /ssrf-management-chain/);
      assert.match(schemaText, /ssrf-management.*alias/);
      const args = { channel: 'oast', context: 'Synthetic owned fixture; no target requests.' };
      const canonical = await call('safeExecProbePlan', { ...args, surface: 'ssrf-management-chain' });
      const alias = await call('safeExecProbePlan', { ...args, surface: 'ssrf-management' });
      assert.deepEqual(alias, canonical);
      assert.equal(canonical.surface, 'ssrf-management-chain');
      assert.equal(canonical.mode, 'plan-only');
      assert.equal(canonical.network_requests_sent, 0);
      assertChinesePolicy(canonical.steps.join('\n'));
      assert.ok(canonical.steps.some(step => step.includes('后缀') && step.includes('MIME') && step.includes('.png')));
      assert.ok(canonical.steps.some(step => step.includes('PPT/PPTX') && step.includes('MP4') && step.includes('HLS')));
      assert.ok(canonical.steps.some(step => step.includes('产物映射') && step.includes('渲染失败保留') && step.includes('server/worker')));
      assert.equal(canonical.payloads, undefined);
    });
    await t.test('connector plan follows the same official target decision', async () => {
      const plan = await call('safeExecProbePlan', { surface: 'data-connector', context: 'Synthetic JDBC input.' });
      assert.equal(plan.mode, 'plan-only');
      assert.equal(plan.network_requests_sent, 0);
      assertChinesePolicy(plan.steps.join('\n'));
      const unrelated = await call('safeExecProbePlan', { surface: 'template-expression' });
      assert.equal(unrelated.network_requests_sent, 0);
      assert.ok(unrelated.steps.some(step => step.includes('固定算术/字符串反射')));
    });
    await t.test('synthetic inventory carries the official decision into both candidate surfaces', async () => {
      const inventory = await call('executionSurfaceInventory', {
        artifacts: [{ kind: 'source', label: 'synthetic fixture', text: 'jdbc connector webhook url fetch' }]
      });
      assert.equal(inventory.mode, 'analysis-only');
      for (const surface of ['data-connector', 'ssrf-management-chain']) {
        const candidate = inventory.candidates.find(item => item.surface === surface);
        assert.ok(candidate, surface);
        assert.equal(candidate.network_requests_sent, 0);
        assertChinesePolicy(candidate.next);
      }
    });
  }
  console.log(`SSRF_OFFICIAL_MCP=PASS client=${clientName} tools=${tools.length} planner=${hasPlanner} external_requests=0`);
});
