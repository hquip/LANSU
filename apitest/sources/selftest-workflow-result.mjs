import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { interpretWorkflowResult, isExplicitToolFailure } from './workflow-result.mjs';
import { serializeToolResult } from './tool-output.mjs';

const envelope = output => ({ status: 'ok', output: JSON.stringify(output) });

test('missing session storage stays a tool failure through the execution envelope', () => {
  const output = { success: false, error: 'Local session provider unavailable', type: 'SessionManagerUnavailableError' };
  const result = interpretWorkflowResult(envelope(output));
  assert.deepEqual(result, output);
  assert.equal(isExplicitToolFailure(result), true);
});

test('an execution timeout cannot become an empty successful result', () => {
  const result = interpretWorkflowResult(envelope({ success: false, error: 'Execution timeout (60s)' }));
  assert.equal(result.success, false);
  assert.equal(result.error, 'Execution timeout (60s)');
});

test('unknown submitted outcomes and later unsubmitted calls retain explicit metadata', () => {
  const unknown = interpretWorkflowResult(envelope({ success: false, error: 'fixture timeout',
    type: 'WorkflowOutcomeUnknown', outcome: 'unknown' }));
  assert.equal(unknown.outcome, 'unknown');
  assert.equal(Object.hasOwn(unknown, 'executed'), false);
  const blocked = interpretWorkflowResult(envelope({ success: false, error: 'quarantined fixture',
    type: 'WorkflowOutcomeUnknown', outcome: 'not_executed', executed: false }));
  assert.equal(blocked.outcome, 'not_executed');
  assert.equal(blocked.executed, false);
});

test('an outer transport failure takes precedence over an apparent success body', () => {
  const result = interpretWorkflowResult({ success: false, error: 'Disconnected', ...envelope({ success: true, result: 1 }) });
  assert.equal(result.success, false);
  assert.equal(result.error, 'Disconnected');
});

test('missing, partial and unrelated stdout records never imply successful execution', () => {
  for (const value of [null, {}, { output: '' }, { output: '{' }, { output: 'null' },
    { output: '[]' }, { output: 'false' }, envelope({ message: 'debug output' }), envelope({ success: true })]) {
    const result = interpretWorkflowResult(value);
    assert.equal(result.success, false);
    assert.equal(isExplicitToolFailure(result), true);
  }
});

test('successful current execution records and context retain their existing shape', () => {
  const output = { success: true, result: { label: '本地夹具' }, context: { fixture: 1 } };
  assert.deepEqual(interpretWorkflowResult(envelope(output)), { success: true, result: output });
});

test('legacy result values retain false, zero, empty string and null', () => {
  for (const value of [false, 0, '', null])
    assert.deepEqual(interpretWorkflowResult(envelope({ _result: value })), { success: true, result: value });
});

test('legacy error and current syntax failure retain actual failure type', () => {
  assert.deepEqual(interpretWorkflowResult(envelope({ _error: 'fixture error', _type: 'LegacyError', _stack: 'fixture trace' })),
    { success: false, error: 'fixture error', type: 'LegacyError', stack: 'fixture trace' });
  assert.equal(interpretWorkflowResult(envelope({ success: false, error: 'bad syntax', type: 'SyntaxError' })).type, 'SyntaxError');
});

test('ordinary business denial returned by a successful execution is not a transport error', () => {
  const output = { success: true, result: { code: 403, error: 'normal fixture refusal' } };
  const result = interpretWorkflowResult(envelope(output));
  assert.equal(result.success, true);
  assert.equal(isExplicitToolFailure(result), false);
});

test('only explicit top-level failure flags are classified as tool errors', () => {
  for (const value of [null, [], false, { error: '' }, { error: null }, { data: { error: 'business data' } }, { success: true }])
    assert.equal(Boolean(isExplicitToolFailure(value)), false);
  for (const value of [{ success: false }, { error: 'explicit local failure' }])
    assert.equal(isExplicitToolFailure(value), true);
});

test('the actual MCP response handler marks a supplied failure without running a tool', async () => {
  const source = fs.readFileSync(new URL('./server.js', import.meta.url), 'utf8');
  const match = source.match(/async function handleTool(?:Call|Request)\(request(?:, extra = \{\})?\) \{([\s\S]*?)\n\}/) ||
    source.match(/server\.setRequestHandler\(CallToolRequestSchema, async \(request\) => \{([\s\S]*?)\n\}\);/);
  assert.ok(match, 'Locate the current response handler');
  for (const value of [{ success: false, error: 'fixture error' }, { error: 'fixture unavailable' },
    { success: true, result: { code: 403, error: 'normal business refusal' } }]) {
    const handler = vm.runInNewContext('(async function(request, extra = {}) {' + match[1] + '\n})', {
      executeTool: async () => value, isExplicitToolFailure, serializeToolResult,
    });
    const result = await handler({ params: { name: 'fixture_only', arguments: {} } });
    assert.equal(result.isError, Boolean(isExplicitToolFailure(value)));
    assert.deepEqual(JSON.parse(result.content[0].text), value);
  }
});

test('the actual MCP handler subjects thrown tool errors to the same byte cap', async () => {
  const source = fs.readFileSync(new URL('./server.js', import.meta.url), 'utf8');
  const match = source.match(/async function handleTool(?:Call|Request)\(request(?:, extra = \{\})?\) \{([\s\S]*?)\n\}/) ||
    source.match(/server\.setRequestHandler\(CallToolRequestSchema, async \(request\) => \{([\s\S]*?)\n\}\);/);
  assert.ok(match);
  let executed = 0;
  const handler = vm.runInNewContext('(async function(request, extra = {}) {' + match[1] + '\n})', {
    executeTool: async () => { executed++; throw new Error('THROWN_PRIVATE_FIXTURE' + '界'.repeat(300)); },
    serializeToolResult: value => serializeToolResult(value, { maxBytes: 512 }),
  });
  const result = await handler({ params: { name: 'fixture_only', arguments: {} } });
  assert.equal(executed, 1);
  assert.equal(result.isError, true);
  assert.ok(Buffer.byteLength(result.content[0].text, 'utf8') <= 512);
  assert.equal(JSON.parse(result.content[0].text).type, 'ToolOutputTooLarge');
  assert.equal(result.content[0].text.includes('THROWN_PRIVATE_FIXTURE'), false);
});
