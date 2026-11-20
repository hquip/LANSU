const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");
const ts = require("typescript");
const React = require("react");
const { renderToStaticMarkup } = require("react-dom/server");

const compiled = ts.transpileModule(fs.readFileSync(path.join(__dirname, "page.tsx"), "utf8"), {
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX },
}).outputText;

function page(reports, selected = null, action = "inspect") {
  const values = [[], "1", "uploads/app.apk", action, "", "a2dp.Vol.DeviceDB", "string", false, 0, [], reports, selected, "", 1, "", false];
  let index = 0;
  const changes = {};
  const exports = {};
  vm.runInNewContext(compiled, {
    exports,
    require: (id) => {
      if (id === "react") return {
        useState: () => { const key = index++; return [values[key], (value) => { changes[key] = value; }]; },
        useRef: () => ({ current: null }), useEffect: () => undefined, useCallback: (callback) => callback,
      };
      if (id === "lucide-react") return new Proxy({}, { get: () => () => null });
      if (id === "@/lib/api") return {};
      if (id === "@/components/ui/button") return { Button: ({ children }) => React.createElement("button", null, children) };
      return require(id);
    },
  });
  return { tree: exports.default(), changes };
}

function report(action, extra = {}) {
  return { id: "sample", status: "complete", input: "uploads/app.apk", request: { action, ...extra }, result: { total: 0 } };
}

test("class report shows Java source rather than a misleading zero count", () => {
  const value = report("class", { class: "a2dp.Vol.DeviceDB" });
  const html = renderToStaticMarkup(page([value], value).tree);
  assert.match(html, /Java 源码/);
  assert.doesNotMatch(html, /0 条结果/);
  assert.match(html, /title="a2dp.Vol.DeviceDB"/);
});

test("reference report card identifies both query and optional class filter", () => {
  const value = report("refs", { query: "bootstart", class: "a2dp.Vol.Starter" });
  assert.match(renderToStaticMarkup(page([value]).tree), /a2dp.Vol.Starter · bootstart/);
  assert.match(renderToStaticMarkup(page([report("refs", { query: "bootstart" })]).tree), /title="bootstart"/);
});

test("empty results retain their count and targetless reports need no target row", () => {
  const value = report("list");
  const html = renderToStaticMarkup(page([value], value).tree);
  assert.match(html, /0 条结果/);
  assert.doesNotMatch(html, /title=/);
});

test("failed class report retains its target and error", () => {
  const value = { ...report("class", { class: "missing.Class" }), status: "failed", error: "类不在输入里" };
  const html = renderToStaticMarkup(page([value], value).tree);
  assert.match(html, /title="missing.Class"/);
  assert.match(html, /类不在输入里/);
  assert.doesNotMatch(html, /0 条结果/);
});

test("switching class to references clears the carried class filter", () => {
  const fixture = page([], null, "class");
  function visit(element) {
    if (!React.isValidElement(element)) return;
    if (element.type === "select" && element.props.value === "class") element.props.onChange({ target: { value: "refs" } });
    React.Children.forEach(element.props.children, visit);
  }
  visit(fixture.tree);
  assert.equal(fixture.changes[3], "refs");
  assert.equal(fixture.changes[5], "");
});
