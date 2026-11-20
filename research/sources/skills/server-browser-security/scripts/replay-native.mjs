#!/usr/bin/env node
// Explicit local replay only. This is an evidence recorder, not a process sandbox.
import { createReadStream } from 'node:fs';
import { mkdir, open, realpath, stat, writeFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { performance } from 'node:perf_hooks';

const MIB = 1024 * 1024;
const CLEANUP_MS = 5000;
const HARD_RECORDER_BYTES = 512 * MIB;
const GLOBAL_METADATA_ALLOWANCE_BYTES = 8 * MIB;
const RESULT_METADATA_ALLOWANCE_BYTES = 64 * 1024;
const MAX_PLACEHOLDERS = 256;
const MAX_EXPANDED_ARGV_BYTES = MIB;
const MAX_PATH_TEXT = 4096;
const MAX_GENERATED_PATH_TEXT = MAX_PATH_TEXT + 256;
const HELP = `Usage:
  node replay-native.mjs plan --manifest replay.json
  node replay-native.mjs run --manifest replay.json --output-dir NEW_DIRECTORY

plan hashes and validates explicit local files; it starts no processes.
run executes the manifest's binary directly (shell: false), with bounded logs,
time limits, copied inputs/artifacts and a new directory for every attempt.
No default browser, download, network request, build, fuzzing or symbolization.
The specified binary is trusted code and can access the host/network; isolate it
externally. See ../references/native-validation.md for the schema and limits.
`;

class ReplayError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}
function fail(code, message) { throw new ReplayError(code, message); }
function object(value, label, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).some(key => !keys.includes(key))) fail('schema', `${label}: unsupported object or field.`);
}
function text(value, label, max = 4096, empty = false) {
  if (typeof value !== 'string' || value.length > max || (!empty && !value.trim()) || /[\x00-\x1f\x7f]/u.test(value)) fail('schema', `${label}: expected bounded text without control characters.`);
}
function id(value, label) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/u.test(value)) fail('schema', `${label}: expected a short alphanumeric ID.`);
}
function integer(value, label, min, max) {
  if (!Number.isSafeInteger(value) || value < min || value > max) fail('schema', `${label}: expected integer ${min}..${max}.`);
}
function hash(value) { return createHash('sha256').update(value).digest('hex'); }
function boundedErrorCode(error) { return typeof error?.code === 'string' && error.code.length <= 128 ? error.code : 'unknown'; }
function rejectNonLocalPath(value, label) {
  const windowsForm = value.replace(/\//gu, '\\');
  if (/^[a-z][a-z0-9+.-]*:\/\//iu.test(value) || /^\\\\/u.test(windowsForm)) fail('path', `${label}: UNC, network and URL paths are unsupported.`);
  if (process.platform === 'win32') {
    const withoutDrive = /^[A-Za-z]:/u.test(windowsForm) ? windowsForm.slice(2) : windowsForm;
    if (withoutDrive.includes(':')) fail('path', `${label}: Windows alternate data streams are unsupported.`);
  }
}
function localPath(value, base, label) {
  text(value, label);
  rejectNonLocalPath(value, label);
  const resolved = path.resolve(base, value);
  rejectNonLocalPath(resolved, label);
  return resolved;
}
async function canonicalPath(filename, label) {
  const canonical = await realpath(filename);
  text(canonical, `${label} canonical path`, MAX_PATH_TEXT);
  rejectNonLocalPath(canonical, `${label} canonical path`);
  return canonical;
}
async function readBytes(filename, limit) {
  const handle = await open(filename, 'r');
  try {
    const info = await handle.stat();
    if (!info.isFile() || info.size > limit) fail('file_limit', 'Expected a regular file within the documented size limit.');
    const buffer = Buffer.alloc(limit + 1);
    let used = 0;
    while (used < buffer.length) {
      const { bytesRead } = await handle.read(buffer, used, buffer.length - used, null);
      if (!bytesRead) break;
      used += bytesRead;
    }
    if (used > limit) fail('file_limit', 'File grew past the documented size limit.');
    return buffer.subarray(0, used);
  } finally { await handle.close(); }
}
async function fingerprint(filename, max = 2 * 1024 * MIB, label = 'file') {
  const canonical = await canonicalPath(filename, label);
  const before = await stat(canonical);
  if (!before.isFile() || before.size > max) fail('file_limit', 'Expected a regular local file within the documented size limit.');
  const digest = createHash('sha256');
  let bytes = 0;
  for await (const chunk of createReadStream(canonical)) {
    bytes += chunk.length;
    if (bytes > max) fail('file_limit', 'File grew past the documented size limit.');
    digest.update(chunk);
  }
  const after = await stat(canonical);
  if (before.size !== after.size || before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs || bytes !== after.size) fail('file_changed', 'A file changed while it was being hashed.');
  return { path: canonical, size: bytes, sha256: digest.digest('hex'), mtime_ms: after.mtimeMs, ctime_ms: after.ctimeMs };
}
function checkExpected(expected, actual, label) {
  if (expected !== undefined && (typeof expected !== 'string' || !/^[a-fA-F0-9]{64}$/u.test(expected))) fail('schema', `${label}.sha256: expected 64 hexadecimal characters.`);
  if (expected !== undefined && expected.toLowerCase() !== actual) fail('hash_mismatch', `${label}: SHA-256 does not match the manifest.`);
}
async function loadManifest(filename) {
  const canonical = await canonicalPath(localPath(filename, process.cwd(), 'manifest'), 'manifest');
  const raw = await readBytes(canonical, MIB);
  let data;
  try { data = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw).replace(/^\uFEFF/u, '')); }
  catch { fail('manifest_json', 'Manifest must be valid UTF-8 JSON; content is not echoed.'); }
  object(data, 'manifest', ['schema_version', 'id', 'executable', 'executable_sha256', 'args', 'artifacts', 'inputs', 'build', 'execution']);
  if (data.schema_version !== 1) fail('schema', 'schema_version must be 1.');
  id(data.id, 'id');
  if (!path.isAbsolute(data.executable ?? '')) fail('schema', 'executable must be an explicit absolute local binary path.');
  const base = path.dirname(canonical);
  const executable = await fingerprint(localPath(data.executable, base, 'executable'), 2 * 1024 * MIB, 'executable');
  if (/\.(?:cmd|bat|ps1|sh)$/iu.test(executable.path)) fail('schema', 'Use a direct binary or a binary interpreter with explicit arguments; shell scripts are unsupported.');
  checkExpected(data.executable_sha256, executable.sha256, 'executable');
  if (!Array.isArray(data.args) || data.args.length > 128) fail('schema', 'args must be an array with at most 128 entries.');
  data.args.forEach((arg, index) => text(arg, `args[${index}]`, 8192, true));
  if (!data.args.some(arg => arg.includes('{input}'))) fail('schema', 'args must explicitly pass the copied sample using {input}.');
  if (!Array.isArray(data.inputs) || data.inputs.length < 1 || data.inputs.length > 16) fail('schema', 'inputs must contain 1..16 files.');
  if (!Array.isArray(data.artifacts ?? []) || (data.artifacts ?? []).length > 16) fail('schema', 'artifacts must contain at most 16 files.');
  const fingerprintCache = new Map();
  const records = async (items, kind) => {
    const seen = new Set();
    const result = [];
    for (const item of items) {
      object(item, kind, ['id', 'path', 'sha256', ...(kind === 'input' ? ['purpose'] : [])]);
      id(item.id, `${kind}.id`);
      if (seen.has(item.id.toLowerCase())) fail('schema', `Duplicate ${kind} ID.`);
      seen.add(item.id.toLowerCase());
      if (kind === 'input' && !['baseline', 'candidate', 'regression'].includes(item.purpose)) fail('schema', 'input.purpose must be baseline, candidate or regression.');
      const resolved = localPath(item.path, base, `${kind}.path`);
      const cacheKey = process.platform === 'win32' ? resolved.toLowerCase() : resolved;
      let file = fingerprintCache.get(cacheKey);
      if (!file) {
        file = await fingerprint(resolved, 64 * MIB, `${kind}.path`);
        fingerprintCache.set(cacheKey, file);
      }
      checkExpected(item.sha256, file.sha256, kind);
      result.push({ id: item.id, ...(item.purpose ? { purpose: item.purpose } : {}), ...file });
    }
    return result;
  };
  const artifacts = await records(data.artifacts ?? [], 'artifact');
  const inputs = await records(data.inputs, 'input');
  let placeholder_count = 0;
  for (const arg of data.args) for (const match of arg.matchAll(/\{input\}|\{workdir\}|\{artifact:([^}]+)\}/gu)) {
    placeholder_count += 1;
    if (match[1] !== undefined && !artifacts.some(item => item.id === match[1])) fail('schema', 'args contains an unknown artifact placeholder.');
  }
  if (placeholder_count > MAX_PLACEHOLDERS) fail('schema', `args may contain at most ${MAX_PLACEHOLDERS} supported placeholders.`);
  const buildKeys = ['browser', 'engine', 'version', 'revision', 'build_id', 'configuration_ref', 'symbols_ref'];
  object(data.build ?? {}, 'build', buildKeys);
  Object.entries(data.build ?? {}).forEach(([key, value]) => text(value, `build.${key}`, 512));
  object(data.execution, 'execution', ['repeat', 'timeout_ms', 'total_timeout_ms', 'max_log_bytes', 'max_recorder_bytes', 'continue_on_nonzero', 'environment']);
  const execution = data.execution;
  integer(execution.repeat, 'execution.repeat', 1, 10);
  const plannedAttempts = execution.repeat * inputs.length;
  if (plannedAttempts > 50) fail('schema', 'At most 50 attempts are permitted.');
  integer(execution.timeout_ms, 'execution.timeout_ms', 100, 300000);
  integer(execution.total_timeout_ms, 'execution.total_timeout_ms', 100, 1800000);
  integer(execution.max_log_bytes, 'execution.max_log_bytes', 1, 16 * MIB);
  if (execution.max_recorder_bytes !== undefined) integer(execution.max_recorder_bytes, 'execution.max_recorder_bytes', 1, HARD_RECORDER_BYTES);
  if (typeof execution.continue_on_nonzero !== 'boolean') fail('schema', 'execution.continue_on_nonzero must be boolean.');
  const environment = execution.environment ?? {};
  if (!environment || typeof environment !== 'object' || Array.isArray(environment) || Object.keys(environment).length > 32) fail('schema', 'execution.environment must contain at most 32 explicit variables.');
  const envSeen = new Set();
  for (const [key, value] of Object.entries(environment)) {
    if (!/^[A-Za-z_][A-Za-z0-9_]{0,127}$/u.test(key) || /^(?:TMP|TEMP|TMPDIR|SYSTEMROOT|WINDIR)$/iu.test(key) || envSeen.has(key.toUpperCase())) fail('schema', 'Invalid, duplicate or recorder-managed environment variable.');
    text(value, 'environment value', 8192, true);
    envSeen.add(key.toUpperCase());
  }
  return { raw, canonical, data, executable, artifacts, inputs, placeholder_count };
}
function byteLength(data) { return Buffer.isBuffer(data) ? data.length : Buffer.byteLength(data, 'utf8'); }
function jsonBytes(data) { return Buffer.byteLength(`${JSON.stringify(data, null, 2)}\n`, 'utf8'); }
class Recorder {
  constructor(limit) { this.limit = limit; this.written = 0; }
  async writeNew(filename, data) {
    const size = byteLength(data);
    if (this.written + size > this.limit) fail('recorder_budget', 'Recorder output reached its preflight limit; the incomplete evidence directory is preserved.');
    await writeFile(filename, data, { flag: 'wx', mode: 0o600 });
    this.written += size;
  }
  async writeJson(filename, data) { await this.writeNew(filename, `${JSON.stringify(data, null, 2)}\n`); }
}
async function outputTarget(filename) {
  const resolved = localPath(filename, process.cwd(), 'output directory');
  const name = path.basename(resolved);
  if (!name || name === '.' || name === '..' || (process.platform === 'win32' && (/[. ]$/u.test(name) || /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/iu.test(name)))) fail('output_path', 'Output must name an unambiguous new directory.');
  const parentLexical = localPath(path.dirname(resolved), process.cwd(), 'output parent');
  const parent = await canonicalPath(parentLexical, 'output parent');
  const target = path.join(parent, name);
  text(target, 'output directory canonical target', MAX_PATH_TEXT);
  rejectNonLocalPath(target, 'output directory canonical target');
  return target;
}
async function newDirectory(target) {
  try { await mkdir(target, { mode: 0o700 }); }
  catch (error) { if (error.code === 'EEXIST') fail('output_exists', 'Output directory already exists; evidence is never overwritten.'); throw error; }
  return target;
}
async function snapshot(source, destination, recorder) {
  const bytes = await readBytes(source.path, 64 * MIB);
  if (hash(bytes) !== source.sha256) fail('file_changed', 'A sample or artifact changed after preflight.');
  await recorder.writeNew(destination, bytes);
  return destination;
}
function cleanEnvironment(manifestEnvironment, directory) {
  const env = { ...manifestEnvironment, TMP: directory, TEMP: directory, TMPDIR: directory };
  if (process.platform === 'win32') {
    if (process.env.SystemRoot) env.SystemRoot = process.env.SystemRoot;
    if (process.env.WINDIR) env.WINDIR = process.env.WINDIR;
  }
  return env;
}
function expandedArgs(templates, inputCopy, workDirectory, artifactCopies) {
  const args = templates.map(arg => arg.replace(/\{input\}|\{workdir\}|\{artifact:([^}]+)\}/gu, (match, artifactId) => match === '{input}' ? inputCopy : match === '{workdir}' ? workDirectory : artifactCopies[artifactId]));
  const bytes = Buffer.byteLength(JSON.stringify(args), 'utf8');
  if (bytes > MAX_EXPANDED_ARGV_BYTES) fail('schema', `Expanded argv exceeds the ${MAX_EXPANDED_ARGV_BYTES}-byte limit.`);
  return { args, bytes };
}
function attemptIdentity(manifest, directory, input, repetition, ordinal) {
  const { data, executable, artifacts } = manifest;
  const attemptId = `${String(ordinal).padStart(3, '0')}-${input.id}`;
  const attemptDirectory = path.join(directory, attemptId);
  const workDirectory = path.join(attemptDirectory, 'work');
  const copyDirectory = path.join(attemptDirectory, 'files');
  const inputCopy = path.join(copyDirectory, `input${path.extname(input.path)}`);
  const artifactCopies = Object.fromEntries(artifacts.map(artifact => [artifact.id, path.join(copyDirectory, `artifact-${artifact.id}${path.extname(artifact.path)}`)]));
  for (const [label, value] of [['attempt directory', attemptDirectory], ['work directory', workDirectory], ['input copy', inputCopy], ...Object.entries(artifactCopies).map(([artifactId, value]) => [`artifact ${artifactId} copy`, value])]) {
    text(value, label, MAX_GENERATED_PATH_TEXT);
    rejectNonLocalPath(value, label);
  }
  const expanded = expandedArgs(data.args, inputCopy, workDirectory, artifactCopies);
  const command = { executable: executable.path, args: expanded.args, cwd: workDirectory, shell: false };
  const environment = cleanEnvironment(data.execution.environment ?? {}, workDirectory);
  const identity = { schema_version: 1, attempt_id: attemptId, input_id: input.id, purpose: input.purpose, repetition, executable_sha256: executable.sha256, input_sha256: input.sha256, artifacts: artifacts.map(item => ({ id: item.id, sha256: item.sha256 })), command, environment, effective_timeout_ms: data.execution.timeout_ms };
  return { attemptId, attemptDirectory, workDirectory, copyDirectory, inputCopy, artifactCopies, command, environment, identity, argv_bytes: expanded.bytes };
}
function conservativeIdentityBytes(manifest, input, repetition, ordinal) {
  const { data, executable, artifacts } = manifest;
  const worstPath = '\u0800'.repeat(MAX_GENERATED_PATH_TEXT);
  const artifactCopies = Object.fromEntries(artifacts.map(item => [item.id, worstPath]));
  const worstArgs = data.args.map(arg => arg.replace(/\{input\}|\{workdir\}|\{artifact:([^}]+)\}/gu, (match, artifactId) => match === '{input}' ? worstPath : match === '{workdir}' ? worstPath : artifactCopies[artifactId]));
  const argvBytes = Math.min(Buffer.byteLength(JSON.stringify(worstArgs), 'utf8'), MAX_EXPANDED_ARGV_BYTES);
  const identityWithoutVariableObjects = { schema_version: 1, attempt_id: `${String(ordinal).padStart(3, '0')}-${input.id}`, input_id: input.id, purpose: input.purpose, repetition, executable_sha256: executable.sha256, input_sha256: input.sha256, artifacts: artifacts.map(item => ({ id: item.id, sha256: item.sha256 })), command: { executable: executable.path, args: [], cwd: worstPath, shell: false }, environment: {}, effective_timeout_ms: data.execution.timeout_ms };
  const environmentBytes = jsonBytes(cleanEnvironment(data.execution.environment ?? {}, worstPath));
  return { bytes: jsonBytes(identityWithoutVariableObjects) + argvBytes + environmentBytes + 8192, argv_bytes: argvBytes };
}
function recorderPreflight(manifest, directory = null) {
  const { data, raw, artifacts, inputs } = manifest;
  const plannedAttempts = inputs.length * data.execution.repeat;
  const input_copy_bytes = inputs.reduce((total, item) => total + item.size * data.execution.repeat, 0);
  const artifact_copy_bytes = artifacts.reduce((total, item) => total + item.size * plannedAttempts, 0);
  const log_bytes = plannedAttempts * 2 * data.execution.max_log_bytes;
  let attempt_metadata_bytes = 0;
  let largest_expanded_argv_bytes = 0;
  const layouts = [];
  let ordinal = 0;
  for (const input of inputs) {
    for (let repetition = 1; repetition <= data.execution.repeat; repetition += 1) {
      ordinal += 1;
      if (directory === null) {
        const conservative = conservativeIdentityBytes(manifest, input, repetition, ordinal);
        attempt_metadata_bytes += 2 * conservative.bytes + RESULT_METADATA_ALLOWANCE_BYTES;
        largest_expanded_argv_bytes = Math.max(largest_expanded_argv_bytes, conservative.argv_bytes);
      } else {
        const layout = attemptIdentity(manifest, directory, input, repetition, ordinal);
        const identityBytes = jsonBytes(layout.identity);
        attempt_metadata_bytes += 2 * identityBytes + RESULT_METADATA_ALLOWANCE_BYTES;
        largest_expanded_argv_bytes = Math.max(largest_expanded_argv_bytes, layout.argv_bytes);
        layouts.push(layout);
      }
    }
  }
  const manifest_bytes = raw.length;
  const metadata_bytes = manifest_bytes + GLOBAL_METADATA_ALLOWANCE_BYTES + attempt_metadata_bytes;
  const planned_bytes = input_copy_bytes + artifact_copy_bytes + log_bytes + metadata_bytes;
  const effective_limit_bytes = data.execution.max_recorder_bytes ?? HARD_RECORDER_BYTES;
  const budget = {
    calculation: directory === null ? 'conservative_without_output_path' : 'actual_output_path_preflight',
    hard_limit_bytes: HARD_RECORDER_BYTES,
    configured_limit_bytes: data.execution.max_recorder_bytes ?? null,
    effective_limit_bytes,
    planned_bytes,
    input_copy_bytes,
    artifact_copy_bytes,
    log_bytes,
    metadata_bytes,
    manifest_bytes,
    global_metadata_allowance_bytes: GLOBAL_METADATA_ALLOWANCE_BYTES,
    attempt_metadata_bytes,
    result_metadata_allowance_per_attempt_bytes: RESULT_METADATA_ALLOWANCE_BYTES,
    placeholder_count: manifest.placeholder_count,
    largest_expanded_argv_bytes,
    expanded_argv_limit_bytes: MAX_EXPANDED_ARGV_BYTES,
  };
  if (planned_bytes > effective_limit_bytes) fail('recorder_budget', `Planned recorder output is ${planned_bytes} bytes, exceeding the effective ${effective_limit_bytes}-byte limit.`);
  return { budget, layouts };
}
function killWindowsTree(pid) {
  return new Promise(resolve => {
    const root = process.env.SystemRoot;
    if (!root || !path.isAbsolute(root)) { resolve({ method: 'taskkill', status: 'unavailable' }); return; }
    const killer = spawn(path.join(root, 'System32', 'taskkill.exe'), ['/PID', String(pid), '/T', '/F'], { shell: false, windowsHide: true, stdio: 'ignore' });
    let settled = false;
    const finish = result => { if (settled) return; settled = true; clearTimeout(timer); resolve(result); };
    const timer = setTimeout(() => { killer.kill(); finish({ method: 'taskkill', status: 'helper_timeout' }); }, CLEANUP_MS - 1000);
    killer.once('error', error => finish({ method: 'taskkill', status: 'error', code: boundedErrorCode(error) }));
    killer.once('close', code => finish({ method: 'taskkill', status: code === 0 ? 'command_succeeded' : 'command_failed', exit_code: code }));
  });
}
async function execute(command, directory, environment, timeout, logLimit) {
  const started = performance.now();
  const startedAt = new Date().toISOString();
  return await new Promise(resolve => {
    const captures = Object.fromEntries(['stdout', 'stderr'].map(name => [name, { chunks: [], observed: 0, saved: 0, truncated: false }]));
    let child, reason = null, exitCode = null, signal = null, errorCode = null;
    let settled = false, exited = false, closed = false, cleanup = null, stopPromise = null, graceTimer;
    let deadlineTimer;
    const finish = async () => {
      if (settled) return;
      settled = true;
      clearTimeout(deadlineTimer); clearTimeout(graceTimer);
      process.removeListener('SIGINT', onInterrupt); process.removeListener('SIGTERM', onTerminate);
      if (stopPromise) await stopPromise;
      child?.stdout?.destroy(); child?.stderr?.destroy(); child?.unref();
      const status = reason ?? (errorCode ? 'spawn_error' : signal ? 'signal_exit' : exitCode === 0 ? 'exited_zero' : 'exited_nonzero');
      resolve({
        result: { status, started_at: startedAt, duration_ms: Math.round(performance.now() - started), pid: child?.pid ?? null, exit_code: exitCode, signal, spawn_error: errorCode, process_close_observed: closed, cleanup, security_conclusion: 'not_evaluated', logs: Object.fromEntries(Object.entries(captures).map(([name, item]) => [name, { path: `${name}.log`, observed_bytes: item.observed, saved_bytes: item.saved, truncated: item.truncated, sha256: hash(Buffer.concat(item.chunks)) }])) },
        buffers: Object.fromEntries(Object.entries(captures).map(([name, item]) => [name, Buffer.concat(item.chunks)])),
      });
    };
    const stop = requested => {
      if (settled || reason) return;
      reason = requested;
      clearTimeout(deadlineTimer);
      graceTimer = setTimeout(() => { cleanup = { ...cleanup, close_deadline_exceeded: true }; void finish(); }, CLEANUP_MS);
      stopPromise = (async () => {
        if (!child?.pid) { cleanup = { method: 'none', status: 'no_pid' }; return; }
        if (process.platform === 'win32') {
          cleanup = exited ? { method: 'taskkill', status: 'parent_already_exited_tree_unknown' } : await killWindowsTree(child.pid);
          if (!exited) { try { child.kill('SIGKILL'); } catch { /* recorded by close deadline */ } }
        } else {
          try { process.kill(-child.pid, 'SIGKILL'); cleanup = { method: 'process_group', status: 'signal_sent' }; }
          catch (error) { cleanup = { method: 'process_group', status: error.code === 'ESRCH' ? 'group_absent' : 'error', code: boundedErrorCode(error) }; }
        }
      })();
    };
    const onInterrupt = () => stop('interrupted');
    const onTerminate = () => stop('interrupted');
    process.once('SIGINT', onInterrupt); process.once('SIGTERM', onTerminate);
    try {
      child = spawn(command.executable, command.args, { cwd: directory, env: environment, shell: false, windowsHide: true, detached: process.platform !== 'win32', stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (error) { errorCode = boundedErrorCode(error); void finish(); return; }
    for (const name of ['stdout', 'stderr']) child[name].on('data', chunk => {
      if (settled) return;
      const capture = captures[name];
      capture.observed += chunk.length;
      const take = Math.min(logLimit - capture.saved, chunk.length);
      if (take > 0) { capture.chunks.push(Buffer.from(chunk.subarray(0, take))); capture.saved += take; }
      if (take < chunk.length) { capture.truncated = true; stop('output_limit'); }
    });
    child.once('error', error => { errorCode = boundedErrorCode(error); });
    child.once('exit', (code, receivedSignal) => { exited = true; exitCode = code; signal = receivedSignal; });
    child.once('close', (code, receivedSignal) => { closed = true; exitCode = code; signal = receivedSignal; void finish(); });
    deadlineTimer = setTimeout(() => stop('timeout'), timeout);
  });
}
async function run(manifest, output) {
  const { data, raw, executable, artifacts, inputs } = manifest;
  const target = await outputTarget(output);
  const { budget: recorder_budget, layouts } = recorderPreflight(manifest, target);
  const directory = await newDirectory(target);
  const recorder = new Recorder(recorder_budget.effective_limit_bytes);
  await recorder.writeNew(path.join(directory, 'manifest.json'), raw);
  const plan = { schema_version: 1, command: 'replay-native', id: data.id, manifest_sha256: hash(raw), executable, artifacts, inputs, build_assertions: data.build ?? {}, planned_attempts: inputs.length * data.execution.repeat, recorder_budget, execution: data.execution, host: { platform: process.platform, architecture: process.arch, node: process.version }, security_conclusion: 'not_evaluated' };
  await recorder.writeJson(path.join(directory, 'plan.json'), plan);
  const started = performance.now();
  const deadline = started + data.execution.total_timeout_ms;
  const attempts = [];
  let stopped = null;
  let layoutIndex = 0;
  for (const input of inputs) {
    for (let repetition = 1; repetition <= data.execution.repeat; repetition += 1) {
      if (stopped) break;
      if (performance.now() >= deadline) { stopped = 'budget_exhausted'; break; }
      const currentBinary = await stat(executable.path);
      if (currentBinary.size !== executable.size || currentBinary.mtimeMs !== executable.mtime_ms || currentBinary.ctimeMs !== executable.ctime_ms) { stopped = 'executable_changed'; break; }
      const layout = layouts[layoutIndex];
      layoutIndex += 1;
      const { attemptId, attemptDirectory, workDirectory, copyDirectory, inputCopy, artifactCopies, command, environment } = layout;
      await mkdir(attemptDirectory, { mode: 0o700 });
      await mkdir(workDirectory, { mode: 0o700 });
      await mkdir(copyDirectory, { mode: 0o700 });
      await snapshot(input, inputCopy, recorder);
      for (const artifact of artifacts) await snapshot(artifact, artifactCopies[artifact.id], recorder);
      const remaining = Math.floor(deadline - performance.now());
      if (remaining <= 0) { stopped = 'budget_exhausted'; break; }
      const timeout = Math.min(data.execution.timeout_ms, remaining);
      const identity = { ...layout.identity, effective_timeout_ms: timeout };
      await recorder.writeJson(path.join(attemptDirectory, 'started.json'), identity);
      const { result, buffers } = await execute(command, workDirectory, environment, timeout, data.execution.max_log_bytes);
      for (const [name, buffer] of Object.entries(buffers)) await recorder.writeNew(path.join(attemptDirectory, `${name}.log`), buffer);
      const mutation = [];
      for (const [label, source, copy] of [['input', input, inputCopy], ...artifacts.map(item => [`artifact:${item.id}`, item, artifactCopies[item.id]])]) {
        try { if ((await fingerprint(copy, 64 * MIB)).sha256 !== source.sha256) mutation.push(label); }
        catch { mutation.push(label); }
      }
      const complete = { ...identity, ...result, copied_files_changed: mutation };
      await recorder.writeJson(path.join(attemptDirectory, 'result.json'), complete);
      attempts.push({ attempt_id: attemptId, input_id: input.id, repetition, status: result.status, result_ref: `${attemptId}/result.json` });
      if (mutation.length) stopped = 'copied_files_changed';
      else if ((!result.process_close_observed && result.pid !== null) || (result.cleanup && !['command_succeeded', 'signal_sent', 'group_absent'].includes(result.cleanup.status))) stopped = 'cleanup_incomplete';
      else if (performance.now() >= deadline) stopped = 'budget_exhausted';
      else if (['timeout', 'output_limit', 'spawn_error', 'interrupted'].includes(result.status)) stopped = result.status;
      else if (result.status !== 'exited_zero' && !data.execution.continue_on_nonzero) stopped = 'nonzero_exit';
    }
    if (stopped) break;
  }
  let binaryAfter;
  try { binaryAfter = await fingerprint(executable.path); }
  catch { binaryAfter = null; }
  const binaryUnchanged = binaryAfter?.sha256 === executable.sha256;
  if (!binaryUnchanged) stopped = 'executable_changed';
  const summary = { schema_version: 1, id: data.id, status: stopped ?? 'completed', output_directory: directory, planned_attempts: plan.planned_attempts, completed_attempts: attempts.length, not_started_attempts: plan.planned_attempts - attempts.length, duration_ms: Math.round(performance.now() - started), executable_hash_unchanged_after_run: binaryUnchanged, recorder_budget, attempts, security_conclusion: 'not_evaluated', limits: ['trusted_local_binary_and_manifest_only', 'recorder_budget_excludes_harness_files_core_and_minidumps', 'no_network_memory_cpu_or_child_file_quota', 'cleanup_is_best_effort_not_a_job_object_or_container', 'escaped_or_daemonized_descendants_are_not_contained', 'hashes_do_not_prove_build_provenance_or_prevent_concurrent_mutation', 'logs_are_capped_prefixes_not_complete_after_truncation', 'no_build_symbolization_fuzz_minimization_or_vulnerability_classification'] };
  await recorder.writeJson(path.join(directory, 'summary.json'), summary);
  return summary;
}
async function main(args) {
  if (!args.length || (args.length === 1 && ['--help', '-h'].includes(args[0]))) { process.stdout.write(HELP); return; }
  const [mode, ...options] = args;
  if (!['plan', 'run'].includes(mode)) fail('usage', 'Choose plan or run; use --help for usage.');
  const parsed = {};
  for (let index = 0; index < options.length; index += 2) {
    const key = options[index], value = options[index + 1];
    if (!['--manifest', '--output-dir'].includes(key) || parsed[key] !== undefined || !value || value.startsWith('--')) fail('usage', 'Expected --manifest and, for run only, --output-dir.');
    parsed[key] = value;
  }
  if (!parsed['--manifest'] || (mode === 'run') !== Boolean(parsed['--output-dir'])) fail('usage', 'plan requires --manifest; run also requires a new --output-dir.');
  const manifest = await loadManifest(parsed['--manifest']);
  let result;
  if (mode === 'run') result = await run(manifest, parsed['--output-dir']);
  else {
    const { budget: recorder_budget } = recorderPreflight(manifest);
    result = { schema_version: 1, status: 'plan_only', starts_processes: false, id: manifest.data.id, manifest_sha256: hash(manifest.raw), executable: manifest.executable, artifacts: manifest.artifacts, inputs: manifest.inputs, args_template: manifest.data.args, planned_attempts: manifest.inputs.length * manifest.data.execution.repeat, recorder_budget, execution: { ...manifest.data.execution, environment: Object.keys(manifest.data.execution.environment ?? {}) }, build_assertions: manifest.data.build ?? {}, security_conclusion: 'not_evaluated' };
  }
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  if (mode === 'run' && result.status !== 'completed') process.exitCode = 2;
}
main(process.argv.slice(2)).catch(error => {
  process.stderr.write(`${JSON.stringify({ error: { code: error instanceof ReplayError ? error.code : (error.code ?? 'local_error'), message: error instanceof ReplayError ? error.message : 'Local file/process operation failed; any new incomplete evidence directory is preserved.' } })}\n`);
  process.exitCode = 1;
});
