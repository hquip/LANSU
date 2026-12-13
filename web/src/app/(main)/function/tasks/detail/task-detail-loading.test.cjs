const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");
const ts = require("typescript");

// Run the actual loading effect with deferred API responses. No production
// server, browser session or task data is used.
const source = fs.readFileSync(path.join(__dirname, "page.tsx"), "utf8");
const ast = ts.createSourceFile("page.tsx", source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
let effect;
function visit(node) {
  if (ts.isCallExpression(node) && node.expression.getText(ast) === "React.useEffect" &&
      node.arguments[1]?.getText(ast) === "[id, loadRevision]") {
    effect = node.arguments[0].getText(ast);
  }
  ts.forEachChild(node, visit);
}
visit(ast);
assert.ok(effect, "task loading effect must exist");
const compiled = ts.transpileModule(`globalThis.runEffect = ${effect}`, {
  compilerOptions: { target: ts.ScriptTarget.ES2022 },
}).outputText;

function deferred() {
  let resolve, reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}
function start(id, state) {
  const pending = deferred();
  let calls = 0;
  let poll;
  let cleared = false;
  const listeners = new Map();
  const context = {
    id,
    Error,
    document: {
      visibilityState: "visible",
      hidden: false,
      addEventListener: (event, cb) => listeners.set(event, cb),
      removeEventListener: (event) => listeners.delete(event),
    },
    api: { task: () => { calls++; return pending.promise; }, stats: async () => null },
    setTask: (value) => { state.task = value; },
    setPaused: (value) => { state.paused = value; },
    setLoadError: (value) => { state.error = value; },
    setInterval: (callback) => { poll = callback; return 1; },
    clearInterval: () => { cleared = true; },
  };
  vm.runInNewContext(compiled, context);
  const cleanup = context.runEffect();
  return { pending, cleanup, poll: () => poll(), get calls() { return calls; }, get cleared() { return cleared; } };
}
const flush = () => new Promise((resolve) => setImmediate(resolve));

test("a temporary task load failure retains its real error for the retry view", async () => {
  const state = {};
  const request = start("A", state);
  request.pending.reject(new Error("connection temporarily unavailable"));
  await flush();
  assert.equal(state.error, "connection temporarily unavailable");
  assert.equal(state.task, undefined);
  request.cleanup();
});

test("returning to the same task cannot accept an earlier visit's delayed response", async () => {
  const state = {};
  const firstA = start("A", state);
  firstA.poll();
  assert.equal(firstA.calls, 1, "polls must not overlap while loading");
  firstA.cleanup();
  const b = start("B", state);
  b.cleanup();
  const secondA = start("A", state);
  secondA.pending.resolve({ id: "A", name: "current task state", paused: false });
  await flush();
  firstA.pending.resolve({ id: "A", name: "stale task state", paused: true });
  b.pending.reject(new Error("stale failure"));
  await flush();
  assert.equal(state.task.name, "current task state");
  assert.equal(state.paused, false);
  assert.equal(state.error, "");
  assert.equal(firstA.cleared, true);
  secondA.cleanup();
});
