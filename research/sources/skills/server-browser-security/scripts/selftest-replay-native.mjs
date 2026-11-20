#!/usr/bin/env node
// Synthetic Node processes only: no browser, native crash, network or fuzzing.
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, readdirSync, existsSync, rmSync, truncateSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';

const cli = fileURLToPath(new URL('./replay-native.mjs', import.meta.url));
const temporary = mkdtempSync(path.join(tmpdir(), 'native-replay-selftest-'));
const harnessPath = path.join(temporary, 'synthetic-harness.mjs');
const MIB = 1024 * 1024;
let checks = 0;
const trackedPids = new Set();
writeFileSync(harnessPath, `
import { readFileSync, writeFileSync } from 'node:fs';
import { spawn } from 'node:child_process';
const input = JSON.parse(readFileSync(process.argv[2], 'utf8'));
if (input.marker) writeFileSync(input.marker, 'executed');
if (input.mode === 'flood') { process.stdout.write('x'.repeat(32768)); setInterval(() => {}, 1000); }
else if (input.mode === 'tree') {
  const child = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore', windowsHide: true, shell: false });
  console.log(JSON.stringify({ descendant_pid: child.pid }));
  setInterval(() => {}, 1000);
} else if (input.mode === 'hang') { setInterval(() => {}, 1000); }
else if (input.mode === 'mutate') { writeFileSync(process.argv[2], 'changed'); }
else {
  console.log(JSON.stringify({ args: process.argv.slice(3), cwd: process.cwd(), temp: process.env.TEMP, inherited_secret: process.env.NATIVE_REPLAY_PRIVATE ?? null, explicit: process.env.REPLAY_EXPLICIT ?? null }));
  console.error('synthetic stderr');
  process.exitCode = input.mode === 'nonzero' ? 7 : 0;
}
`);
function fixture(name, value) {
  const filename = path.join(temporary, name);
  writeFileSync(filename, JSON.stringify(value));
  return filename;
}
function manifest(name, inputs = [{ mode: 'normal' }], changes = {}) {
  const data = {
    schema_version: 1, id: name, executable: process.execPath,
    args: ['{artifact:harness}', '{input}'],
    artifacts: [{ id: 'harness', path: harnessPath }],
    inputs: inputs.map((input, index) => ({ id: `sample${index}`, purpose: index === 0 ? 'baseline' : 'candidate', path: fixture(`${name}-sample${index}.json`, input) })),
    build: { engine: 'synthetic-node-process', build_id: 'test-only' },
    execution: { repeat: 1, timeout_ms: 3000, total_timeout_ms: 15000, max_log_bytes: 4096, continue_on_nonzero: false, environment: {} },
  };
  for (const [key, value] of Object.entries(changes)) data[key] = key === 'execution' ? { ...data.execution, ...value } : value;
  return { data, filename: fixture(`${name}.json`, data) };
}
function invoke(mode, filename, output, expected = 0) {
  const args = [cli, mode, '--manifest', filename, ...(output ? ['--output-dir', output] : [])];
  const result = spawnSync(process.execPath, args, { cwd: temporary, encoding: 'utf8', windowsHide: true, shell: false, timeout: 25000, maxBuffer: 4 * 1024 * 1024, env: { ...process.env, NATIVE_REPLAY_PRIVATE: 'must-not-be-inherited' } });
  assert.equal(result.error, undefined, result.error?.message);
  assert.equal(result.status, expected, result.stderr || result.stdout);
  if (expected === 1) { assert.equal(result.stdout, ''); return JSON.parse(result.stderr); }
  assert.equal(result.stderr, '');
  return JSON.parse(result.stdout);
}
function readResult(summary, index = 0) { return JSON.parse(readFileSync(path.join(summary.output_directory, summary.attempts[index].result_ref), 'utf8')); }
function digest(filename) { return createHash('sha256').update(readFileSync(filename)).digest('hex'); }
function check(name, operation) {
  operation();
  checks += 1;
  process.stdout.write(`ok ${checks} - ${name}\n`);
}
function output(name) { return path.join(temporary, `${name}-evidence`); }
try {
  check('plan hashes files without launching a process or creating evidence', () => {
    const marker = path.join(temporary, 'plan-must-not-launch');
    const source = manifest('plan', [{ mode: 'normal', marker }]);
    const before = readdirSync(temporary).sort();
    const result = invoke('plan', source.filename);
    assert.equal(result.starts_processes, false);
    assert.equal(result.executable.sha256, digest(process.execPath));
    assert.equal(result.inputs[0].sha256, digest(source.data.inputs[0].path));
    assert.equal(result.artifacts[0].sha256, digest(harnessPath));
    assert.ok(result.recorder_budget.planned_bytes <= result.recorder_budget.effective_limit_bytes);
    assert.equal(result.recorder_budget.hard_limit_bytes, 512 * MIB);
    assert.equal(result.recorder_budget.global_metadata_allowance_bytes, 8 * MIB);
    assert.equal(result.recorder_budget.expanded_argv_limit_bytes, MIB);
    assert.equal(existsSync(marker), false);
    assert.deepEqual(readdirSync(temporary).sort(), before);
  });
  check('literal argv, input hashes, environment and evidence are recorded without shell expansion', () => {
    const literal = '& echo NOT_A_COMMAND; $(anything) `literal` *';
    const source = manifest('normal', [{ mode: 'normal' }], { args: ['{artifact:harness}', '{input}', literal], execution: { repeat: 2, environment: { REPLAY_EXPLICIT: 'test-value' } } });
    const original = readFileSync(source.data.inputs[0].path);
    const summary = invoke('run', source.filename, output('normal'));
    assert.equal(summary.completed_attempts, 2);
    assert.equal(summary.security_conclusion, 'not_evaluated');
    assert.equal(summary.executable_hash_unchanged_after_run, true);
    const result = readResult(summary);
    const captured = JSON.parse(readFileSync(path.join(summary.output_directory, summary.attempts[0].attempt_id, 'stdout.log'), 'utf8'));
    assert.deepEqual(captured.args, [literal]);
    assert.equal(captured.inherited_secret, null);
    assert.equal(captured.explicit, 'test-value');
    assert.equal(captured.cwd, result.command.cwd);
    assert.equal(captured.temp, result.command.cwd);
    assert.equal(result.command.shell, false);
    assert.equal(result.input_sha256, digest(source.data.inputs[0].path));
    assert.equal(result.exit_code, 0);
    assert.equal(result.logs.stdout.sha256, digest(path.join(summary.output_directory, summary.attempts[0].attempt_id, 'stdout.log')));
    assert.notEqual(readResult(summary, 1).command.cwd, result.command.cwd);
    assert.deepEqual(readFileSync(source.data.inputs[0].path), original);
  });
  check('existing output directories and evidence are preserved', () => {
    const source = manifest('overwrite');
    const target = output('normal');
    const before = readFileSync(path.join(target, 'summary.json'));
    assert.equal(invoke('run', source.filename, target, 1).error.code, 'output_exists');
    assert.deepEqual(readFileSync(path.join(target, 'summary.json')), before);
  });
  check('an expected hash mismatch fails before creating output or executing', () => {
    const marker = path.join(temporary, 'hash-must-not-launch');
    const source = manifest('mismatch', [{ mode: 'normal', marker }]);
    source.data.inputs[0].sha256 = '0'.repeat(64);
    const filename = fixture('mismatch-updated.json', source.data);
    assert.equal(invoke('run', filename, output('mismatch'), 1).error.code, 'hash_mismatch');
    assert.equal(existsSync(output('mismatch')), false);
    assert.equal(existsSync(marker), false);
  });
  check('nonzero exit is recorded without labelling a vulnerability and stops by default', () => {
    const source = manifest('nonzero', [{ mode: 'nonzero' }, { mode: 'normal' }]);
    const summary = invoke('run', source.filename, output('nonzero'), 2);
    assert.equal(summary.status, 'nonzero_exit');
    assert.equal(summary.completed_attempts, 1);
    assert.equal(summary.not_started_attempts, 1);
    const result = readResult(summary);
    assert.equal(result.status, 'exited_nonzero');
    assert.equal(result.exit_code, 7);
    assert.equal(result.security_conclusion, 'not_evaluated');
  });
  check('explicit continuation preserves both nonzero and normal outcomes', () => {
    const source = manifest('continue', [{ mode: 'nonzero' }, { mode: 'normal' }], { execution: { continue_on_nonzero: true } });
    const summary = invoke('run', source.filename, output('continue'));
    assert.deepEqual(summary.attempts.map(item => item.status), ['exited_nonzero', 'exited_zero']);
  });
  check('log overflow saves only the bounded prefix and stops further attempts', () => {
    const source = manifest('flood', [{ mode: 'flood' }], { execution: { repeat: 2, max_log_bytes: 1024 } });
    const summary = invoke('run', source.filename, output('flood'), 2);
    assert.equal(summary.status, 'output_limit');
    const result = readResult(summary);
    assert.equal(result.logs.stdout.saved_bytes, 1024);
    assert.equal(result.logs.stdout.truncated, true);
    assert.equal(readFileSync(path.join(summary.output_directory, summary.attempts[0].attempt_id, 'stdout.log')).length, 1024);
    assert.equal(summary.not_started_attempts, 1);
    assert.equal(result.process_close_observed, true);
  });
  check('timeout requests process-tree cleanup and the synthetic descendant is no longer alive', () => {
    const source = manifest('tree', [{ mode: 'tree' }], { execution: { timeout_ms: 1200 } });
    const summary = invoke('run', source.filename, output('tree'), 2);
    const result = readResult(summary);
    const log = JSON.parse(readFileSync(path.join(summary.output_directory, summary.attempts[0].attempt_id, 'stdout.log'), 'utf8'));
    trackedPids.add(log.descendant_pid);
    assert.equal(summary.status, 'timeout');
    assert.equal(result.status, 'timeout');
    assert.equal(result.process_close_observed, true);
    assert.equal(result.cleanup.method, process.platform === 'win32' ? 'taskkill' : 'process_group');
    assert.throws(() => process.kill(log.descendant_pid, 0), error => error.code === 'ESRCH');
    trackedPids.delete(log.descendant_pid);
  });
  check('the total runtime budget prevents later attempts and records skipped coverage', () => {
    const source = manifest('budget', [{ mode: 'hang' }, { mode: 'normal' }], { execution: { total_timeout_ms: 300, timeout_ms: 3000 } });
    const summary = invoke('run', source.filename, output('budget'), 2);
    assert.equal(summary.status, 'budget_exhausted');
    assert.equal(summary.completed_attempts, 1);
    assert.equal(summary.not_started_attempts, 1);
    assert.ok(readResult(summary).effective_timeout_ms <= 300);
  });
  check('a harness changing its copied input is detected and the original remains intact', () => {
    const source = manifest('mutation', [{ mode: 'mutate' }]);
    const before = readFileSync(source.data.inputs[0].path);
    const summary = invoke('run', source.filename, output('mutation'), 2);
    assert.equal(summary.status, 'copied_files_changed');
    assert.deepEqual(readResult(summary).copied_files_changed, ['input']);
    assert.deepEqual(readFileSync(source.data.inputs[0].path), before);
  });
  check('schema rejects implicit binaries, unknown artifacts, unsupported fields and unmanaged budgets', () => {
    for (const [name, changes] of [
      ['implicit', { executable: 'node' }],
      ['unknown-artifact', { args: ['{artifact:missing}', '{input}'] }],
      ['no-sample', { args: ['--version'] }],
      ['shell', { shell: true }],
      ['no-budget', { execution: { total_timeout_ms: 0 } }],
      ['temp-env', { execution: { environment: { TEMP: 'override' } } }],
    ]) {
      const source = manifest(name, [{ mode: 'normal' }], changes);
      assert.equal(invoke('plan', source.filename, undefined, 1).error.code, 'schema');
    }
  });
  check('a legal small plan reports the complete aggregate recorder formula', () => {
    const source = manifest('small-recorder-plan', [{ mode: 'normal' }], { execution: { repeat: 2, max_log_bytes: 2048 } });
    const result = invoke('plan', source.filename);
    const attempts = 2;
    const inputBytes = readFileSync(source.data.inputs[0].path).length * 2;
    const artifactBytes = readFileSync(harnessPath).length * attempts;
    const logBytes = attempts * 2 * 2048;
    assert.equal(result.recorder_budget.input_copy_bytes, inputBytes);
    assert.equal(result.recorder_budget.artifact_copy_bytes, artifactBytes);
    assert.equal(result.recorder_budget.log_bytes, logBytes);
    assert.equal(result.recorder_budget.metadata_bytes, result.recorder_budget.manifest_bytes + result.recorder_budget.global_metadata_allowance_bytes + result.recorder_budget.attempt_metadata_bytes);
    assert.equal(result.recorder_budget.planned_bytes, inputBytes + artifactBytes + logBytes + result.recorder_budget.metadata_bytes);
    assert.ok(result.recorder_budget.attempt_metadata_bytes > 2 * result.recorder_budget.result_metadata_allowance_per_attempt_bytes);
  });
  check('a formerly multi-gigabyte aggregate plan is rejected before output creation or execution', () => {
    const large = path.join(temporary, 'large-shared-fixture.bin');
    writeFileSync(large, '');
    truncateSync(large, 32 * MIB);
    const marker = path.join(temporary, 'aggregate-must-not-launch');
    const source = manifest('aggregate-limit', [{ mode: 'normal', marker }]);
    source.data.inputs = Array.from({ length: 5 }, (_, index) => ({ id: `sample${index}`, purpose: index ? 'candidate' : 'baseline', path: large }));
    source.data.artifacts = Array.from({ length: 16 }, (_, index) => ({ id: `artifact${index}`, path: large }));
    source.data.args = ['{artifact:artifact0}', '{input}'];
    source.data.execution = { ...source.data.execution, repeat: 10, max_log_bytes: 16 * MIB };
    const filename = fixture('aggregate-limit-updated.json', source.data);
    assert.equal(invoke('plan', filename, undefined, 1).error.code, 'recorder_budget');
    const target = output('aggregate-limit');
    const rejected = invoke('run', filename, target, 1);
    assert.equal(rejected.error.code, 'recorder_budget');
    assert.match(rejected.error.message, /Planned recorder output is \d+ bytes/u);
    assert.equal(existsSync(target), false);
    assert.equal(existsSync(marker), false);
  });
  check('a caller-supplied smaller recorder budget is enforced before output creation', () => {
    const marker = path.join(temporary, 'small-budget-must-not-launch');
    const source = manifest('small-budget', [{ mode: 'normal', marker }], { execution: { max_recorder_bytes: 8 * MIB } });
    const target = output('small-budget');
    assert.equal(invoke('run', source.filename, target, 1).error.code, 'recorder_budget');
    assert.equal(existsSync(target), false);
    assert.equal(existsSync(marker), false);
  });
  check('large repeated identity metadata and excessive placeholders cannot escape the recorder budget', () => {
    const marker = path.join(temporary, 'metadata-must-not-launch');
    const environment = Object.fromEntries(Array.from({ length: 32 }, (_, index) => [`REPLAY_META_${index}`, 'v'.repeat(8192)]));
    const source = manifest('metadata-limit', [{ mode: 'normal', marker }], { args: ['{artifact:harness}', '{input}', 'a'.repeat(8192)], execution: { repeat: 10, max_log_bytes: 1, max_recorder_bytes: 10 * MIB, environment } });
    const target = output('metadata-limit');
    assert.equal(invoke('run', source.filename, target, 1).error.code, 'recorder_budget');
    assert.equal(existsSync(target), false);
    assert.equal(existsSync(marker), false);
    const repeated = manifest('placeholder-limit', [{ mode: 'normal' }], { args: ['{artifact:harness}', '{input}'.repeat(257)] });
    const repeatedTarget = output('placeholder-limit');
    assert.equal(invoke('run', repeated.filename, repeatedTarget, 1).error.code, 'schema');
    assert.equal(existsSync(repeatedTarget), false);
  });
  check('manifest and output paths reject UNC syntax and validate an existing local output parent', () => {
    const source = manifest('path-preflight');
    const uncManifest = process.platform === 'win32' ? '\\\\invalid-replay-host\\share\\manifest.json' : '//invalid-replay-host/share/manifest.json';
    const uncOutput = process.platform === 'win32' ? '\\\\invalid-replay-host\\share\\evidence' : '//invalid-replay-host/share/evidence';
    assert.equal(invoke('plan', uncManifest, undefined, 1).error.code, 'path');
    assert.equal(invoke('run', source.filename, uncOutput, 1).error.code, 'path');
    const missingParentTarget = path.join(temporary, 'missing-parent', 'evidence');
    assert.equal(invoke('run', source.filename, missingParentTarget, 1).error.code, 'ENOENT');
    assert.equal(existsSync(missingParentTarget), false);
    if (process.platform === 'win32') {
      const ads = manifest('ads-path');
      ads.data.inputs[0].path += ':stream';
      assert.equal(invoke('plan', fixture('ads-path-updated.json', ads.data), undefined, 1).error.code, 'path');
      assert.equal(invoke('run', source.filename, path.join(temporary, 'parent:stream', 'evidence'), 1).error.code, 'path');
    }
  });
  check('a binary that cannot start still produces a per-attempt failure record', () => {
    const invalid = path.join(temporary, 'invalid-binary.exe');
    writeFileSync(invalid, 'synthetic file, not an executable');
    const source = manifest('spawn-error', [{ mode: 'normal' }], { executable: invalid });
    const summary = invoke('run', source.filename, output('spawn-error'), 2);
    assert.equal(summary.status, 'spawn_error');
    assert.equal(readResult(summary).status, 'spawn_error');
    assert.ok(readResult(summary).spawn_error);
  });
  process.stdout.write(`${checks} synthetic replay checks passed on ${process.platform}; no browser or network used.\n`);
} finally {
  for (const pid of trackedPids) { try { process.kill(pid, 'SIGKILL'); } catch { /* already stopped */ } }
  // mkdtemp's resolved directory is checked before recursive removal.
  const resolved = path.resolve(temporary);
  const tempParent = path.resolve(tmpdir());
  assert.equal(path.dirname(resolved).toLowerCase(), tempParent.toLowerCase());
  assert.ok(path.basename(resolved).startsWith('native-replay-selftest-'));
  rmSync(resolved, { recursive: true, force: true });
}
