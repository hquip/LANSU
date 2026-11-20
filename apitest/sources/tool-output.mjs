import { isExplicitToolFailure } from './workflow-result.mjs';

export const MAX_TOOL_OUTPUT_BYTES = 8 * 1024 * 1024;

const incompleteStatuses = new Set([
  'partial', 'incomplete', 'truncated', 'partial-budget', 'partial-response',
]);
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const response = (text, isError) => ({ content: [{ type: 'text', text }], isError });

function outputFailure(type, error, details = {}) {
  // Diagnostics contain fixed messages and sizes only, never producer data,
  // serialization exception messages, request bodies, credentials or previews.
  return response(JSON.stringify({ success: false, error, type, complete: false,
    resultOmitted: true, ...details }), true);
}

function incomplete(value) {
  return record(value) && (value.truncated === true || value.partial === true ||
    value.incomplete === true || value.complete === false || incompleteStatuses.has(value.status));
}

/**
 * Serialize a received tool result without executing or retrying it.
 * maxBytes limits the UTF-8 bytes in the returned JSON text, not JS characters.
 * A minimum of 256 bytes reserves enough room for a fixed failure record.
 * Ordinary JSON values retain their existing shape, including null and false.
 */
export function serializeToolResult(result, { maxBytes = MAX_TOOL_OUTPUT_BYTES } = {}) {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 256)
    throw new RangeError('Tool output byte limit must be a safe integer of at least 256');

  let text;
  let value;
  try {
    const producerIncomplete = incomplete(result);
    const producerFailure = Boolean(isExplicitToolFailure(result));
    // An absent return value must not produce a text block with undefined text.
    // Non-finite scalar results would silently become null, losing their value.
    if (result === undefined || typeof result === 'function' || typeof result === 'symbol')
      return outputFailure('ToolOutputMissing', 'Tool returned no JSON result');
    if (typeof result === 'number' && !Number.isFinite(result))
      return outputFailure('ToolOutputUnserializable', 'Tool result cannot be represented as JSON');
    text = JSON.stringify(result, null, 2);
    if (typeof text !== 'string')
      return outputFailure('ToolOutputMissing', 'Tool returned no JSON result');
    const outputBytes = Buffer.byteLength(text, 'utf8');
    if (outputBytes > maxBytes)
      return outputFailure('ToolOutputTooLarge', 'Tool result exceeds the UTF-8 output limit',
        { outputBytes, maxOutputBytes: maxBytes });

    // Inspect what the client will receive, including any producer toJSON output.
    value = JSON.parse(text);
    const explicitFailure = Boolean(producerFailure || isExplicitToolFailure(value));
    if (producerFailure && !isExplicitToolFailure(value))
      return outputFailure('ToolOutputContradictory', 'Tool serialization omitted an explicit failure marker');
    if (producerIncomplete || incomplete(value)) {
      if (!record(value))
        return outputFailure('ToolOutputIncomplete', 'Tool result is incomplete; serialized data is not a result record');
      value = { ...value, success: false, complete: false };
      if (!(typeof value.error === 'string' && value.error.trim()))
        value.error = 'Tool result is incomplete; retained data is partial';
      if (!Object.hasOwn(value, 'type')) value.type = 'ToolOutputIncomplete';
      text = JSON.stringify(value, null, 2);
      const outputBytes = Buffer.byteLength(text, 'utf8');
      if (outputBytes > maxBytes)
        return outputFailure('ToolOutputTooLarge', 'Tool result exceeds the UTF-8 output limit',
          { outputBytes, maxOutputBytes: maxBytes });
      return response(text, true);
    }
    return response(text, explicitFailure);
  } catch {
    return outputFailure('ToolOutputUnserializable', 'Tool result cannot be represented as JSON');
  }
}
