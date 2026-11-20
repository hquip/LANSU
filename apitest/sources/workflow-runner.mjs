// Owned Python kernels using the existing requestId/output protocol. No retries.
import { spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const PROCESS_CONNECTION_ID = randomUUID();
const failure = (error, dispatched, type = 'WorkflowTransportError') => ({
  success: false, error, type: dispatched ? 'WorkflowOutcomeUnknown' : type,
  outcome: dispatched ? 'unknown' : 'not_executed',
  ...(dispatched ? {} : { executed: false }),
});
const validSessionId = value => typeof value === 'string' && value.trim().length > 0;

export class WorkflowRunner {
  constructor({ sessionId = 'default', connectionId = PROCESS_CONNECTION_ID,
    env = process.env, spawnProcess = spawn, python = 'python',
    enginePath = join(HERE, 'workflow_engine.py'),
    startupTimeoutMs = 5000, executionTimeoutMs = 60000 } = {}) {
    if (!validSessionId(sessionId)) throw new TypeError('sessionId must be a nonempty string');
    this.context = {};
    this.process = null;
    this.pendingQueue = [];
    this.nextRequestId = 0;
    this.buffer = '';
    this.ready = false;
    this.terminated = false;
    this.invalidReason = null;
    this.closed = false;
    this.startupTimeoutMs = startupTimeoutMs;
    this.executionTimeoutMs = executionTimeoutMs;
    // Old target-only files remain untouched. Default sessions are private to
    // this MCP connection; only explicit nondefault IDs are continuation keys.
    const base = resolve(env.APITEST_SESSION_DIR || join(HERE, '..', '..', '.runtime', 'apitest-sessions'));
    const storageKey = sessionId === 'default'
      ? JSON.stringify(['connection', connectionId, sessionId]) : sessionId;
    this.sessionDir = join(base, 'sessions', createHash('sha256').update(storageKey).digest('hex'));
    const childEnv = { ...env, APITEST_SESSION_DIR: this.sessionDir,
      PYTHONIOENCODING: 'utf-8', PYTHONUTF8: '1', PYTHONUNBUFFERED: '1', PYTHONDONTWRITEBYTECODE: '1' };
    this.initializing = this._initPythonProcess(spawnProcess, python, enginePath, childEnv);
  }

  _settle(entry, output) {
    if (entry.settled) return;
    entry.settled = true;
    clearTimeout(entry.timer);
    entry.signal?.removeEventListener('abort', entry.onAbort);
    const index = this.pendingQueue.indexOf(entry);
    if (index >= 0) this.pendingQueue.splice(index, 1);
    entry.resolve(output);
  }

  _failPending(message) {
    this.ready = false;
    this.terminated = true;
    for (const entry of [...this.pendingQueue]) this._settle(entry, failure(message, entry.dispatched));
  }

  _quarantine(message) {
    if (this.invalidReason) return;
    this.invalidReason = message;
    this._failPending(message);
    this.buffer = '';
  }

  async _initPythonProcess(spawnProcess, python, enginePath, env) {
    try {
      this.process = spawnProcess(python, ['-u', '-B', enginePath], {
        stdio: ['pipe', 'pipe', 'pipe'], env, windowsHide: true,
      });
      this.process.stdout.setEncoding('utf8');
      this.process.stdout.on('data', data => {
        if (this.invalidReason || this.terminated) return;
        this.buffer += data;
        const lines = this.buffer.split('\n');
        this.buffer = lines.pop() || '';
        for (const line of lines) {
          if (!line.trim()) continue;
          try {
            const response = JSON.parse(line);
            // Keep the existing tagged protocol. Diagnostic JSON cannot consume
            // a request, and unknown/duplicate IDs cannot consume another slot.
            if (!response || !Object.hasOwn(response, 'requestId') || !Object.hasOwn(response, 'output')) continue;
            const entry = this.pendingQueue.find(item => item.id === response.requestId && item.dispatched);
            if (entry) this._settle(entry, response.output);
          } catch { /* Untagged diagnostic output is not a workflow result. */ }
        }
      });
      this.process.stderr.on('data', data => console.error('[Python Engine]', data.toString()));
      this.process.on('error', () => this._failPending('Python process failed to start or communicate'));
      this.process.stdin.on('error', () => this._quarantine('Python input failed; submitted outcomes are unknown'));
      this.process.stdout.on('error', () => this._quarantine('Python output failed; submitted outcomes are unknown'));
      this.process.on('close', (code, signal) => {
        this._failPending(`Python process exited (${signal || code}); workflow context was lost`);
      });
      this.process.on('spawn', () => {
        if (!this.terminated && !this.closed && !this.invalidReason) this.ready = true;
      });
    } catch {
      this._failPending('Python process could not be initialized');
    }
  }

  async exec(code, context = {}, signal) {
    if (this.invalidReason) return failure(this.invalidReason, false);
    if (signal?.aborted) return failure('Workflow canceled before dispatch', false, 'WorkflowCanceled');
    let input;
    const id = ++this.nextRequestId;
    try {
      if (typeof code !== 'string') throw new TypeError('Workflow code must be a string');
      if (!context || typeof context !== 'object' || Array.isArray(context))
        throw new TypeError('Workflow context must be a JSON object');
      input = JSON.stringify({ requestId: id, code, context }) + '\n';
    } catch (error) {
      return failure(error.message, false, 'WorkflowInputError');
    }
    return new Promise(resolveResult => {
      const entry = { id, resolve: resolveResult, settled: false, dispatched: false,
        timer: null, signal, onAbort: null };
      entry.onAbort = () => {
        if (entry.dispatched) this._quarantine(
          'Workflow canceled after dispatch; submitted outcomes are unknown. Cancellation does not prove execution stopped; reconnect before further workflows.');
        else this._settle(entry, failure('Workflow canceled before dispatch', false, 'WorkflowCanceled'));
      };
      signal?.addEventListener('abort', entry.onAbort, { once: true });
      this.pendingQueue.push(entry);
      const dispatch = async () => {
        await this.initializing;
        const start = Date.now();
        while (!this.ready && !this.terminated && !entry.settled && Date.now() - start < this.startupTimeoutMs)
          await new Promise(done => setTimeout(done, 10));
        if (entry.settled) return;
        if (!this.process || !this.ready || this.invalidReason || this.closed) {
          this._settle(entry, failure(this.invalidReason || 'Python process not initialized', false));
          return;
        }
        entry.timer = setTimeout(() => this._quarantine(
          `Execution timeout (${this.executionTimeoutMs}ms); submitted outcomes are unknown. Execution may continue; reconnect before further workflows.`), this.executionTimeoutMs);
        // Once written to Python, neither timeout nor cancellation proves that
        // a queued request was skipped or that any side effect was rolled back.
        entry.dispatched = true;
        try {
          this.process.stdin.write(input, error => {
            if (error) this._quarantine('Python request write failed; submitted outcomes are unknown');
          });
        } catch { this._quarantine('Python request write failed; submitted outcomes are unknown'); }
      };
      dispatch().catch(() => this._quarantine('Python workflow dispatch failed; submitted outcomes are unknown'));
    });
  }

  async close() {
    if (this.closed) return;
    this.closed = true;
    this._failPending('Workflow kernel closed; interrupted operations may have unknown results');
    await this.initializing;
    const child = this.process;
    if (child?.pid && child.exitCode === null && child.signalCode === null) {
      const exited = new Promise(done => child.once('close', done));
      try { child.stdin.end(); } catch {}
      // Only this runner's owned child. Termination is not a rollback and does
      // not guarantee that descendants or external effects have stopped.
      try { child.kill(); } catch {}
      await exited;
    }
  }
}

export class WorkflowKernelManager {
  constructor(options = {}) {
    this.sessions = new Map();
    this.closed = false;
    this.options = { ...options, connectionId: options.connectionId ?? randomUUID() };
  }
  createSession(sessionId) {
    if (this.closed) throw new Error('Workflow manager is closed');
    if (!validSessionId(sessionId)) throw new TypeError('sessionId must be a nonempty string');
    const current = this.sessions.get(sessionId);
    // A quarantined kernel must not be silently replaced by the next request.
    if (!current || current.terminated && !current.invalidReason)
      this.sessions.set(sessionId, new WorkflowRunner({ ...this.options, sessionId }));
    return this.sessions.get(sessionId);
  }
  getSession(sessionId) { return this.sessions.get(sessionId); }
  async initSession(sessionId, context = {}) {
    this.createSession(sessionId);
    return { status: 'ok', action: 'init' };
  }
  async exec(sessionId, code, context = {}, signal) {
    const runner = this.getSession(sessionId);
    if (!runner) throw new Error('Session not found');
    const result = await runner.exec(code, context, signal);
    return { status: 'ok', action: 'exec', output: JSON.stringify(result) };
  }
  async closeSession(sessionId) {
    const runner = this.sessions.get(sessionId);
    if (runner) await runner.close();
    this.sessions.delete(sessionId);
  }
  async close() {
    this.closed = true;
    await Promise.all([...this.sessions.keys()].map(id => this.closeSession(id)));
  }
}
