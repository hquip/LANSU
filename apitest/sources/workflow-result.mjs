// Classify an already received execution result. No execution, retries or I/O.
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const own = (value, key) => Object.hasOwn(value, key);
const failure = (error, type = 'WorkflowResponseError', stack, metadata) => ({
  success: false,
  error: typeof error === 'string' && error.trim() ? error : 'Workflow execution failed',
  type,
  ...(typeof stack === 'string' ? { stack } : {}),
  ...(['unknown', 'not_executed'].includes(metadata?.outcome) ? { outcome: metadata.outcome } : {}),
  ...(metadata?.executed === false ? { executed: false } : {}),
});

export function isWorkflowExecutionRecord(value) {
  return record(value) && ((value.success === true && (own(value, 'result') || own(value, '_result'))) ||
    value.success === false && typeof value.error === 'string' || own(value, '_result') ||
    typeof value._error === 'string');
}

export function isExplicitToolFailure(result) {
  return record(result) && (result.success === false ||
    typeof result.error === 'string' && result.error.trim().length > 0);
}

// Retire an ambiguous legacy kernel. Every submitted call has an unknown
// outcome; none is replayed or described as rolled back/canceled.
export function quarantineWorkflowRunner(runner, reason, { cancelTimer = clearTimeout } = {}) {
  runner.invalidReason = reason;
  for (const entry of runner.pendingQueue.splice(0)) {
    cancelTimer(entry.timer);
    if (entry.settled) continue;
    entry.settled = true;
    entry.resolve({ success: false, error: reason, type: 'WorkflowOutcomeUnknown', outcome: 'unknown' });
  }
}

export function interpretWorkflowResult(response) {
  if (!record(response)) return failure('Missing workflow response');
  if (response.success === false)
    return failure(response.error, response.type, response.stack, response);
  if (typeof response.output !== 'string' || !response.output.trim())
    return failure('Workflow response contains no execution output');
  let output;
  try { output = JSON.parse(response.output); }
  catch { return failure('Workflow execution output is not valid JSON'); }
  if (!record(output)) return failure('Workflow execution output is not a result record');
  if (output.success === false || output._error)
    return failure(output.error || output._error, output.type || output._type, output.stack || output._stack, output);
  if (output.success !== true && !own(output, '_result'))
    return failure('Workflow result does not declare success or a legacy result');
  if (output.success === true && !own(output, 'result') && !own(output, '_result'))
    return failure('Workflow success record contains no result');
  return { success: true, result: own(output, '_result') ? output._result : output };
}
