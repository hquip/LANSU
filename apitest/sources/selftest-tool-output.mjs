import test from 'node:test';
import assert from 'node:assert/strict';
import { MAX_TOOL_OUTPUT_BYTES, serializeToolResult } from './tool-output.mjs';

test('custom serialization cannot erase producer incompleteness or failure', () => {
  for (const value of [
    { partial: true, toJSON: () => ({ success: true, data: 'fixture' }) },
    { truncated: true, toJSON: () => 'fixture' },
    { success: false, error: 'fixture error', toJSON: () => ({ success: true }) },
  ]) {
    const result = serializeToolResult(value);
    assert.equal(result.isError, true);
    assert.equal(parsed(result).success, false);
    assert.equal(parsed(result).complete, false);
  }
});

function parsed(response, maxBytes = MAX_TOOL_OUTPUT_BYTES) {
  assert.equal(response.content.length, 1);
  assert.equal(response.content[0].type, 'text');
  assert.equal(typeof response.content[0].text, 'string');
  assert.ok(Buffer.byteLength(response.content[0].text, 'utf8') <= maxBytes);
  return JSON.parse(response.content[0].text);
}

test('ordinary JSON objects and scalar empty values preserve their result', () => {
  for (const value of [false, 0, '', null, [], {}, '中文与🙂', { data: '', count: 0 }]) {
    const result = serializeToolResult(value);
    assert.equal(result.isError, false);
    assert.deepEqual(parsed(result), value);
  }
});

test('explicit top-level failures preserve producer details', () => {
  for (const value of [{ success: false, error: 'fixture failure', type: 'LocalError' },
    { error: 'fixture refusal', code: 403 }, { success: false, error: '' }]) {
    const result = serializeToolResult(value);
    assert.equal(result.isError, true);
    assert.deepEqual(parsed(result), value);
  }
});

test('business error fields nested within a healthy result do not become transport errors', () => {
  const value = { success: true, result: { code: 403, error: 'normal business response' } };
  const result = serializeToolResult(value);
  assert.equal(result.isError, false);
  assert.deepEqual(parsed(result), value);
});

test('missing and unsupported top-level values become valid JSON failure records', () => {
  for (const value of [undefined, () => null, Symbol('fixture'), { toJSON: () => undefined }]) {
    const result = serializeToolResult(value);
    assert.equal(result.isError, true);
    const body = parsed(result);
    assert.equal(body.success, false);
    assert.equal(body.type, 'ToolOutputMissing');
    assert.equal(body.resultOmitted, true);
  }
});

test('circular objects and BigInt cannot produce apparent success', () => {
  const circular = { fixture: 1 };
  circular.self = circular;
  for (const value of [circular, 1n, { data: 1n }]) {
    const result = serializeToolResult(value);
    assert.equal(result.isError, true);
    assert.equal(parsed(result).type, 'ToolOutputUnserializable');
  }
});

test('non-finite scalar values are not silently converted into healthy null values', () => {
  for (const value of [NaN, Infinity, -Infinity]) {
    const result = serializeToolResult(value);
    assert.equal(result.isError, true);
    assert.equal(parsed(result).type, 'ToolOutputUnserializable');
  }
});

test('serialization diagnostics omit thrown messages and producer property names', () => {
  const secret = 'FIXTURE_COOKIE_PRIVATE_DO_NOT_ECHO';
  const value = { toJSON() { throw new Error(secret); } };
  const result = serializeToolResult(value);
  assert.equal(result.isError, true);
  assert.equal(parsed(result).type, 'ToolOutputUnserializable');
  assert.equal(result.content[0].text.includes(secret), false);
  const getterValue = {};
  Object.defineProperty(getterValue, secret, { enumerable: true, get() { throw new Error(secret); } });
  assert.equal(serializeToolResult(getterValue).content[0].text.includes(secret), false);
});

test('UTF-8 cap counts multibyte Chinese and emoji, not JavaScript characters', () => {
  for (const data of ['中'.repeat(200), '🙂'.repeat(150)]) {
    const value = { data };
    assert.ok(JSON.stringify(value, null, 2).length < 512);
    const result = serializeToolResult(value, { maxBytes: 512 });
    const body = parsed(result, 512);
    assert.equal(result.isError, true);
    assert.equal(body.type, 'ToolOutputTooLarge');
    assert.equal(body.outputBytes, Buffer.byteLength(JSON.stringify(value, null, 2), 'utf8'));
    assert.equal(body.maxOutputBytes, 512);
    assert.equal(Object.hasOwn(body, 'data'), false);
  }
});

test('byte boundary allows an exact-sized result and refuses one byte more', () => {
  const limit = 512;
  const exact = 'a'.repeat(limit - 2);
  assert.equal(Buffer.byteLength(JSON.stringify(exact), 'utf8'), limit);
  const allowed = serializeToolResult(exact, { maxBytes: limit });
  assert.equal(allowed.isError, false);
  assert.equal(parsed(allowed, limit), exact);
  const refused = serializeToolResult(exact + 'a', { maxBytes: limit });
  assert.equal(refused.isError, true);
  assert.equal(parsed(refused, limit).type, 'ToolOutputTooLarge');
});

test('JSON escaping is counted before enforcing the byte limit', () => {
  const value = '\n'.repeat(300);
  assert.ok(Buffer.byteLength(value, 'utf8') < 512);
  const result = serializeToolResult(value, { maxBytes: 512 });
  assert.equal(result.isError, true);
  assert.equal(parsed(result, 512).type, 'ToolOutputTooLarge');
});

test('large string results and large non-data fields are omitted entirely', () => {
  for (const value of ['fixture-private-data-'.repeat(100),
    { headers: 'fixture-private-data-'.repeat(100), data: 'small' }]) {
    const result = serializeToolResult(value, { maxBytes: 512 });
    const body = parsed(result, 512);
    assert.equal(result.isError, true);
    assert.equal(body.success, false);
    assert.equal(body.resultOmitted, true);
    assert.equal(result.content[0].text.includes('fixture-private-data-'), false);
    assert.equal(result.content[0].text.includes('small'), false);
  }
});

test('default limit is exactly eight MiB of UTF-8 JSON text', () => {
  assert.equal(MAX_TOOL_OUTPUT_BYTES, 8 * 1024 * 1024);
  const exact = 'a'.repeat(MAX_TOOL_OUTPUT_BYTES - 2);
  const allowed = serializeToolResult(exact);
  assert.equal(allowed.isError, false);
  assert.equal(Buffer.byteLength(allowed.content[0].text, 'utf8'), MAX_TOOL_OUTPUT_BYTES);
  const refused = serializeToolResult(exact + 'a');
  assert.equal(refused.isError, true);
  assert.equal(parsed(refused).type, 'ToolOutputTooLarge');
});

test('multibyte results below eight million characters can exceed the default byte cap', () => {
  const value = '中'.repeat(Math.floor(MAX_TOOL_OUTPUT_BYTES / 3) + 1);
  assert.ok(JSON.stringify(value).length < MAX_TOOL_OUTPUT_BYTES);
  const result = serializeToolResult(value);
  assert.equal(result.isError, true);
  assert.equal(parsed(result).type, 'ToolOutputTooLarge');
});

test('producer partial flags cannot remain apparently complete', () => {
  for (const flags of [{ truncated: true }, { partial: true }, { incomplete: true },
    { complete: false }, { status: 'partial-budget' }, { status: 'partial-response' },
    { status: 'partial' }, { status: 'incomplete' }, { status: 'truncated' }]) {
    const result = serializeToolResult({ success: true, data: 'retained fixture', ...flags });
    const body = parsed(result);
    assert.equal(result.isError, true);
    assert.equal(body.success, false);
    assert.equal(body.complete, false);
    assert.equal(body.type, 'ToolOutputIncomplete');
    assert.equal(body.data, 'retained fixture');
    for (const [key, value] of Object.entries(flags)) assert.equal(body[key], value);
  }
});

test('partial producer records retain existing explicit errors and error types', () => {
  const value = { success: false, error: 'fixture timeout', type: 'TransportFailure', truncated: true };
  const result = serializeToolResult(value);
  assert.equal(result.isError, true);
  const body = parsed(result);
  assert.equal(body.error, value.error);
  assert.equal(body.type, value.type);
  assert.equal(body.complete, false);
});

test('completion metadata is inspected after producer JSON conversion', () => {
  const result = serializeToolResult({ toJSON: () => ({ success: true, truncated: true, data: 0 }) });
  const body = parsed(result);
  assert.equal(result.isError, true);
  assert.equal(body.success, false);
  assert.equal(body.data, 0);
});

test('healthy false completion flags and unrelated nested flags preserve compatibility', () => {
  const value = { success: true, truncated: false, partial: false, incomplete: false,
    complete: true, status: 'completed', data: { truncated: true } };
  const result = serializeToolResult(value);
  assert.equal(result.isError, false);
  assert.deepEqual(parsed(result), value);
});

test('incomplete-record metadata cannot push a response beyond the byte cap', () => {
  const value = { truncated: true, data: 'a'.repeat(460) };
  assert.ok(Buffer.byteLength(JSON.stringify(value, null, 2), 'utf8') < 512);
  const result = serializeToolResult(value, { maxBytes: 512 });
  assert.equal(result.isError, true);
  assert.equal(parsed(result, 512).type, 'ToolOutputTooLarge');
});

test('invalid helper configuration is rejected without producer serialization', () => {
  let called = false;
  const value = { toJSON() { called = true; return null; } };
  for (const maxBytes of [0, 255, -1, 512.5, Infinity, Number.MAX_SAFE_INTEGER + 1])
    assert.throws(() => serializeToolResult(value, { maxBytes }), RangeError);
  assert.equal(called, false);
});
