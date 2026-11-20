const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");
const ts = require("typescript");

const compiled = ts.transpileModule(fs.readFileSync(path.join(__dirname, "api.ts"), "utf8"), {
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
}).outputText;

function client(status, message) {
  const exports = {};
  const removed = [];
  const window = { location: { href: "/dashboard" } };
  const document = { cookie: "" };
  vm.runInNewContext(compiled, {
    exports, process: { env: {} }, URLSearchParams, window, document,
    localStorage: { getItem: () => "fixture-session", removeItem: (key) => removed.push(key) },
    require: (id) => {
      if (id === "@/lib/mock/enabled") return { MOCK: false };
      if (id === "@/lib/mock/handler") return { mockHandle: () => assert.fail("unexpected demo request") };
      throw new Error(`Unexpected runtime import: ${id}`);
    },
    fetch: async () => ({ ok: false, status, json: async () => ({ error: message }) }),
  });
  return { api: exports.api, removed, window, document };
}

test("a rejected current password preserves the session and displays the form error", async () => {
  const fixture = client(400, "当前密码错误");
  await assert.rejects(fixture.api.changePassword("incorrect", "fixture-next-password"), /当前密码错误/);
  assert.deepEqual(fixture.removed, []);
  assert.equal(fixture.window.location.href, "/dashboard");
  assert.equal(fixture.document.cookie, "");
});

test("an invalid session still signs out when changing the password", async () => {
  const fixture = client(401, "未授权");
  await assert.rejects(fixture.api.changePassword("current", "fixture-next-password"), /未授权/);
  assert.deepEqual(fixture.removed, ["lansu_token"]);
  assert.equal(fixture.window.location.href, "/login");
  assert.match(fixture.document.cookie, /max-age=0/);
});
