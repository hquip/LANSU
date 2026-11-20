const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");
const ts = require("typescript");

const source = fs.readFileSync(path.join(__dirname, "transcript.tsx"), "utf8");
const ast = ts.createSourceFile("transcript.tsx", source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
const functions = ast.statements.filter((node) => ts.isFunctionDeclaration(node) &&
  ["groupSteps", "answerBodies"].includes(node.name?.text)).map((node) => node.getText(ast));
assert.equal(functions.length, 2);
const context = {};
vm.runInNewContext(ts.transpileModule(functions.join("\n"), {
  compilerOptions: { target: ts.ScriptTarget.ES2022 },
}).outputText, context);
const step = (seq, kind, extra = {}) => ({ seq, kind, worker: "auto", summary: "same preview", ...extra });

test("the same body emitted as text and result is shown once despite intervening thinking", () => {
  const groups = context.groupSteps([step(1, "user"), step(2, "text"), step(3, "usage"), step(4, "thinking"), step(5, "result")], true);
  const answers = groups.filter((g) => g.type === "answer");
  assert.equal(answers.length, 1);
  assert.equal(answers[0].step.seq, 5);
  assert.equal(answers[0].earlierText[0].seq, 2);
  assert.equal(context.answerBodies(["complete reply"], "complete reply"), "complete reply");
});

test("different full answers with identical preview text both remain visible", () => {
  assert.equal(context.answerBodies(["same preview\nfirst details"], "same preview\nother details"),
    "same preview\nfirst details\n\nsame preview\nother details");
});

test("a final answer that aggregates text blocks appears once", () => {
  assert.equal(context.answerBodies(["first", "second"], "first\n\nsecond"), "first\n\nsecond");
});

test("answers across users, tools, workers and failures are not merged", () => {
  for (const between of [step(3, "user"), step(3, "tool_use"), step(3, "text", { worker: "other" })]) {
    const groups = context.groupSteps([step(1, "text"), between, step(4, "result")], true);
    const result = groups.find((g) => g.type === "answer" && g.step.seq === 4);
    assert.equal(result.earlierText.length, 0);
  }
  const groups = context.groupSteps([step(1, "text"), step(2, "result", { is_error: true })], true);
  assert.equal(groups.filter((g) => g.type === "answer").length, 2);
});

test("a progress status is shown only until a later step arrives", () => {
  const waiting = context.groupSteps([step(1, "user"), step(2, "progress"), step(3, "usage")], true);
  assert.equal(waiting.filter((g) => g.type === "msg").length, 1);
  const answered = context.groupSteps([step(1, "user"), step(2, "progress"), step(3, "result")], true);
  assert.equal(answered.filter((g) => g.type === "msg").length, 0);
  assert.equal(answered.filter((g) => g.type === "answer").length, 1);
});
