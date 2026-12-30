/**
 * ============================================================
 * OTLC GUARDIAN - Settings rules tests
 * // tests · onthelevelconcepts.com
 * Version: 1.5.0
 * ============================================================
 *
 * Holds the rules made from the published settings schema against what
 * Claude Code did with each file in tests/settings-shapes.js.
 *
 * Run: node tests/settings-rules.test.js
 * ============================================================
 */

import assert from "node:assert/strict";
import { checkSettings, loadSettingsRules } from "../staging/security/settings-rules.js";
import { SETTINGS_SHAPES, TRIED_WITH } from "./settings-shapes.js";

let passed = 0;
const failures = [];
function test(name, fn) {
  try {
    fn();
    passed++;
    console.log(`  ✅ ${name}`);
  } catch (err) {
    failures.push(name);
    console.error(`  ❌ ${name}\n     → ${err.message}`);
  }
}

const rules = loadSettingsRules();
const check = (settings) => checkSettings(settings, rules);

console.log("\n📋 the rules and Claude Code agree on every shape tried");
for (const [name, { settings, claude }] of SETTINGS_SHAPES) {
  test(`${name}: Claude Code ${claude} the file`, () => {
    const { drops } = check(settings);
    assert.equal(drops.length > 0 ? "drops" : "loads", claude, drops.join("; ") || "no problem found");
  });
}

console.log("\n📋 what is said about a value");
for (const [name, settings, kind, expected] of [
  ["a number out of range", { cleanupPeriodDays: 0 }, "drops", ['"cleanupPeriodDays" is 0 where Claude Code expects at least 1']],
  ["an unknown word", { tui: "zzz" }, "drops", ['"tui" is "zzz" where Claude Code expects "fullscreen" or "default"']],
  ["a missing field", SETTINGS_SHAPES.get("http-no-url").settings, "drops", ['"hooks.PreToolUse[1].hooks[0].url" is missing where Claude Code expects a string']],
  ["an unknown type of hook", { hooks: { PreToolUse: [{ hooks: [{ type: "comand", command: "x" }] }] } }, "drops",
    ['"hooks.PreToolUse[0].hooks[0].type" is "comand" where Claude Code expects "command" or "prompt" or "agent" or "http" or "mcp_tool"']],
  ["a missing type of hook", { hooks: { PreToolUse: [{ hooks: [{ command: "x" }] }] } }, "drops",
    ['"hooks.PreToolUse[0].hooks[0].type" is missing where Claude Code expects "command" or "prompt" or "agent" or "http" or "mcp_tool"']],
  ["a value of two possible types", { enabledPlugins: { "x@y": 5 } }, "drops", ['"enabledPlugins.x@y" is 5 where Claude Code expects an array or a boolean']],
  ["an entry Claude Code leaves out", SETTINGS_SHAPES.get("stop-timeout-str").settings, "ignored",
    ['"hooks.Stop[0].hooks[0].timeout" is "x" where Claude Code expects a number']],
  ["names the rules do not know", { zzz: 5, permissions: { yyy: 1 }, hooks: { Foo: [], Stop: [{ hooks: [{ type: "command", command: "x", www: 1 }] }] } }, "unknown",
    ["zzz", "permissions.yyy", "hooks.Foo", "hooks.Stop[0].hooks[0].www"]],
  ["markup in a name", { "<b>[x]</b>": 1 }, "unknown", ["bx/b"]],
]) {
  test(name, () => assert.deepEqual(check(settings)[kind], expected));
}
test("a file with only unknown names has nothing against it", () => {
  const { drops, ignored } = check({ zzz: 5, hooks: { Foo: "x" } });
  assert.deepEqual([drops, ignored], [[], []]);
});
test("Guardian's own settings, as init writes them, are known", () => {
  const entry = (fields) => [{ matcher: "Write", hooks: [{ type: "command", command: "node x.mjs", ...fields }] }];
  assert.deepEqual(check({ hooks: { PreToolUse: entry({ onFailure: "block" }), PostToolUse: entry({}), ConfigChange: entry({ timeout: 90 }),
    SessionStart: entry({}), UserPromptSubmit: entry({}) }, otlcGuardian: { extendDefaults: true, watchPaths: [], ignorePaths: [] } }),
  { drops: [], ignored: [], unknown: [] });
});

console.log("\n📋 the rules file");
test("it names its source, version, date, copyright and licence", () => {
  const { source, commit, date, copyright, licence, changes } = rules.about;
  assert.match(commit, /^[0-9a-f]{40}$/);
  assert.ok(source.includes(commit));
  assert.match(date, /^\d{4}-\d\d-\d\d$/);
  assert.match(copyright, /JSON Schema Store/);
  assert.match(licence, /Apache-2\.0/);
  assert.ok(changes);
});
test("every correction rests on shapes that were tried", () => {
  for (const [place, shapes] of Object.entries(rules.corrections)) {
    assert.ok(shapes.length > 0, place);
    for (const name of shapes) assert.ok(SETTINGS_SHAPES.has(name), `${place}: ${name}`);
  }
});

test("a setting that takes any value was tried with every JSON type", () => {
  const tried = new Set([...SETTINGS_SHAPES.values()].map(({ settings: { hooks, ...rest } }) => JSON.stringify(rest)));
  const free = Object.entries(rules.schema.properties).filter(([, rule]) => Object.keys(rule).length === 0).map(([name]) => name);
  assert.ok(free.length > 0);
  for (const name of free) {
    for (const value of [null, true, false, 5, "x", [], [5], {}, { zzz: 5 }]) {
      assert.ok(tried.has(JSON.stringify({ [name]: value })), `${name} = ${JSON.stringify(value)}`);
    }
  }
});
test("the sessions were run on the schema the rules come from", () => {
  assert.equal(TRIED_WITH.schema, rules.about.commit);
});

console.log(`\n🔍 [OTLC GUARDIAN] settings-rules.test.js RESULTS\n   Passed : ${passed}\n   Failed : ${failures.length}\n`);
process.exit(failures.length > 0 ? 1 : 0);
