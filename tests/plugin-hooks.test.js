/**
 * ============================================================
 * OTLC GUARDIAN - Plugin hook tests (ConfigChange, SessionStart)
 * // tests · onthelevelconcepts.com
 * Version: 1.5.0
 * ============================================================
 *
 * Runs config-change-guard.mjs and session-start-guard.mjs as Claude Code
 * does: a process per event, the event JSON on stdin. Each test gets its
 * own home folder (HOME and USERPROFILE) holding Claude Code's plugin
 * files, shaped as Claude Code 2.1.330 writes them:
 *   ~/.claude/plugins/installed_plugins.json  { version, plugins: { "<p>@<m>": [{ scope, installPath, projectPath? }] } }
 *   ~/.claude/plugins/known_marketplaces.json { "<m>": { source, installLocation } }
 * and a project whose .claude/settings.json enables plugins.
 *
 * The plugin folders are tests/fixtures/plugins/clean and bundle. The
 * folder check runs for real, the machine's antivirus included, so a
 * clean folder clears only where an antivirus ran (Windows); elsewhere
 * it holds, and a hold is refused like a block.
 *
 * The hooks exist only in staging/ until they are applied, so against
 * the live files this suite is listed and skipped; npm run test:staging
 * runs it.
 *
 * Run: node tests/plugin-hooks.test.js
 * ============================================================
 */

import { strict as assert } from "assert";
import { spawnSync } from "child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs";
import os from "os";
import path from "path";
import { fileURLToPath } from "url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const ENFORCEMENT_ROOT = process.env.GUARDIAN_ENFORCEMENT_ROOT ? path.resolve(process.env.GUARDIAN_ENFORCEMENT_ROOT) : ROOT;
const CONFIG_HOOK = path.join(ENFORCEMENT_ROOT, ".claude", "hooks", "config-change-guard.mjs");
const SESSION_HOOK = path.join(ENFORCEMENT_ROOT, ".claude", "hooks", "session-start-guard.mjs");
const FIXTURES = path.join(ROOT, "tests", "fixtures", "plugins");
const SCANNED = process.platform === "win32";
const HOOK_TIMEOUT_MS = Number(process.env.GUARDIAN_TEST_HOOK_TIMEOUT_MS) || 90_000;

let passed = 0;
let failed = 0;
const failures = [];

function test(name, fn) {
  try {
    fn();
    console.log(`  ✅ ${name}`);
    passed++;
  } catch (err) {
    console.error(`  ❌ ${name}`);
    console.error(`     → ${err.message}`);
    failed++;
    failures.push({ name, error: err.message });
  }
}

function describe(group, fn) {
  console.log(`\n📋 ${group}`);
  fn();
}

if (!existsSync(CONFIG_HOOK) || !existsSync(SESSION_HOOK)) {
  console.log("  ⏸  plugin hooks are not installed here (fixed in staging only; runs under npm run test:staging)");
  process.exit(0);
}

// ---------------------------------------------------------------------------
// A home folder and a project, as Claude Code leaves them
// ---------------------------------------------------------------------------

function world() {
  const base = mkdtempSync(path.join(os.tmpdir(), "guardian-plugins-"));
  const home = path.join(base, "home");
  const project = path.join(base, "project");
  const claude = path.join(home, ".claude");
  mkdirSync(path.join(claude, "plugins"), { recursive: true });
  mkdirSync(path.join(project, ".claude"), { recursive: true });
  const w = {
    base, home, project, claude,
    userSettings: path.join(claude, "settings.json"),
    projectSettings: path.join(project, ".claude", "settings.json"),
    localSettings: path.join(project, ".claude", "settings.local.json"),
    installed: { version: 2, plugins: {} },
    known: {},
  };
  writeJson(w.userSettings, {});
  writeJson(w.projectSettings, {});
  save(w);
  return w;
}

function writeJson(file, value) {
  writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`);
}

function readJson(file) {
  return JSON.parse(readFileSync(file, "utf8"));
}

function save(w) {
  writeJson(path.join(w.claude, "plugins", "installed_plugins.json"), w.installed);
  writeJson(path.join(w.claude, "plugins", "known_marketplaces.json"), w.known);
}

/** Puts a fixture in the plugin cache and records it as installed, as `claude plugin install` does. */
function install(w, key, fixture, { scope = "project", projectPath = w.project } = {}) {
  const [name, market] = key.split("@");
  const installPath = path.join(w.claude, "plugins", "cache", market, name, "0.0.1");
  cpSync(path.join(FIXTURES, fixture), installPath, { recursive: true });
  const entry = { scope, installPath, version: "0.0.1", installedAt: "2026-12-01T19:02:53.199Z", lastUpdated: "2026-12-01T19:02:53.199Z" };
  if (scope !== "user") entry.projectPath = projectPath;
  (w.installed.plugins[key] ??= []).push(entry);
  save(w);
  return installPath;
}

/** Records a marketplace as `claude plugin marketplace add` does: the user's settings and known_marketplaces.json. */
function addMarketplace(w, name, fixture) {
  const installLocation = path.join(w.base, "markets", name);
  cpSync(path.join(FIXTURES, fixture), installLocation, { recursive: true });
  w.known[name] = { source: { source: "directory", path: installLocation }, installLocation, lastUpdated: "2026-12-01T19:02:37.191Z" };
  save(w);
  const settings = readJson(w.userSettings);
  (settings.extraKnownMarketplaces ??= {})[name] = { source: { source: "directory", path: installLocation } };
  writeJson(w.userSettings, settings);
  return installLocation;
}

function enable(file, ...keys) {
  const settings = existsSync(file) ? readJson(file) : {};
  settings.enabledPlugins ??= {};
  for (const key of keys) settings.enabledPlugins[key] = true;
  writeJson(file, settings);
}

function run(w, hook, input) {
  const env = { ...process.env, HOME: w.home, USERPROFILE: w.home, CLAUDE_PROJECT_DIR: w.project };
  delete env.CLAUDE_CONFIG_DIR;
  const result = spawnSync(process.execPath, [hook], {
    input: JSON.stringify({
      session_id: "00000000-0000-0000-0000-000000000000",
      transcript_path: path.join(w.claude, "projects", "example", "00000000-0000-0000-0000-000000000000.jsonl"),
      cwd: w.project,
      ...input,
    }),
    encoding: "utf8",
    cwd: w.project,
    env,
    timeout: HOOK_TIMEOUT_MS,
  });
  if (result.status === null) throw new Error(`hook did not finish: ${result.error?.message ?? result.signal}`);
  return result;
}

const configChange = (w, source, file) => run(w, CONFIG_HOOK, { hook_event_name: "ConfigChange", source, file_path: file });
const sessionStart = (w, source = "startup") => run(w, SESSION_HOOK, { hook_event_name: "SessionStart", source });

function cleared(w) {
  const file = path.join(w.claude, "otlc-guardian", "cleared.json");
  return existsSync(file) ? readJson(file) : { plugins: {}, marketplaces: {} };
}

function withWorld(fn) {
  const w = world();
  try {
    return fn(w);
  } finally {
    rmSync(w.base, { recursive: true, force: true });
  }
}

function sessionOutput(result) {
  assert.equal(result.status, 0, result.stderr);
  if (!result.stdout.trim()) return null;
  const out = JSON.parse(result.stdout);
  assert.equal(out.hookSpecificOutput?.hookEventName, "SessionStart");
  assert.equal(typeof out.systemMessage, "string");
  assert.equal(out.hookSpecificOutput.additionalContext, out.systemMessage);
  return out.systemMessage;
}

// ---------------------------------------------------------------------------
// ConfigChange
// ---------------------------------------------------------------------------

describe("ConfigChange - a plugin enabled from another terminal is judged (BUG-089)", () => {
  test("a plugin carrying scripts is refused with exit 2, the plugin and the file named, and not cleared", () => withWorld((w) => {
    install(w, "bughunter@probe-market", "bundle");
    enable(w.projectSettings, "bughunter@probe-market");
    const r = configChange(w, "project_settings", w.projectSettings);
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /bughunter@probe-market/);
    assert.match(r.stderr, /block/);
    assert.match(r.stderr, /scripts\/install\.sh/);
    assert.equal(cleared(w).plugins["bughunter@probe-market"], undefined);
  }));

  test(SCANNED
    ? "a clean plugin is let through and cleared at its digest"
    : "a clean plugin holds where no antivirus ran, and is refused", () => withWorld((w) => {
    install(w, "notes@probe-market", "clean");
    enable(w.projectSettings, "notes@probe-market");
    const r = configChange(w, "project_settings", w.projectSettings);
    if (SCANNED) {
      assert.equal(r.status, 0, r.stderr);
      const entry = cleared(w).plugins["notes@probe-market"];
      assert.ok(entry, "no cleared entry");
      assert.match(entry.digest, /^[0-9a-f]{64}$/);
      assert.equal(entry.verdict, "clean");
    } else {
      assert.equal(r.status, 2, r.stderr);
      assert.match(r.stderr, /notes@probe-market/);
      assert.match(r.stderr, /hold/);
    }
  }));

  test("a plugin enabled with no install record is refused as missing", () => withWorld((w) => {
    enable(w.projectSettings, "ghost@probe-market");
    const r = configChange(w, "project_settings", w.projectSettings);
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /ghost@probe-market/);
    assert.match(r.stderr, /not installed/);
  }));

  test("an install for another project does not count for this one", () => withWorld((w) => {
    install(w, "notes@probe-market", "clean", { projectPath: path.join(w.base, "elsewhere") });
    enable(w.projectSettings, "notes@probe-market");
    const r = configChange(w, "project_settings", w.projectSettings);
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /not installed/);
  }));

  test("a user-scope install counts for every project (user_settings)", () => withWorld((w) => {
    install(w, "bughunter@probe-market", "bundle", { scope: "user" });
    enable(w.userSettings, "bughunter@probe-market");
    const r = configChange(w, "user_settings", w.userSettings);
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /block/);
    assert.doesNotMatch(r.stderr, /not installed/);
  }));

  test("local_settings is judged the same way", () => withWorld((w) => {
    install(w, "bughunter@probe-market", "bundle", { scope: "local" });
    enable(w.localSettings, "bughunter@probe-market");
    const r = configChange(w, "local_settings", w.localSettings);
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /bughunter@probe-market/);
  }));

  test("a plugin set to false is not judged", () => withWorld((w) => {
    writeJson(w.projectSettings, { enabledPlugins: { "bughunter@probe-market": false } });
    const r = configChange(w, "project_settings", w.projectSettings);
    assert.equal(r.status, 0, r.stderr);
  }));

  test("a settings file that cannot be read is refused, the file named", () => withWorld((w) => {
    writeFileSync(w.projectSettings, "{ not json");
    const r = configChange(w, "project_settings", w.projectSettings);
    assert.equal(r.status, 2, r.stderr);
    assert.ok(r.stderr.includes(w.projectSettings) || r.stderr.includes(w.projectSettings.replace(/\\/g, "/")), r.stderr);
  }));

  test("a missing settings file is refused, the file named", () => withWorld((w) => {
    const r = configChange(w, "local_settings", w.localSettings);
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /settings\.local\.json/);
  }));

  for (const source of ["policy_settings", "skills"]) {
    test(`${source} is not judged`, () => withWorld((w) => {
      writeFileSync(w.projectSettings, "{ not json");
      const r = configChange(w, source, w.projectSettings);
      assert.equal(r.status, 0, r.stderr);
    }));
  }

  test("input that is not JSON is refused", () => withWorld((w) => {
    const env = { ...process.env, HOME: w.home, USERPROFILE: w.home, CLAUDE_PROJECT_DIR: w.project };
    const r = spawnSync(process.execPath, [CONFIG_HOOK], { input: "not json", encoding: "utf8", env, timeout: HOOK_TIMEOUT_MS });
    assert.equal(r.status, 2, r.stderr);
  }));
});

describe("ConfigChange - only what was added since the baseline is judged", () => {
  test("a plugin already enabled when the session started is not judged again", () => withWorld((w) => {
    install(w, "bughunter@probe-market", "bundle");
    enable(w.projectSettings, "bughunter@probe-market");
    sessionStart(w);
    writeJson(w.projectSettings, { ...readJson(w.projectSettings), model: "opus" });
    const r = configChange(w, "project_settings", w.projectSettings);
    assert.equal(r.status, 0, r.stderr);
  }));

  test("a refused plugin stays out of the baseline and is refused again", () => withWorld((w) => {
    sessionStart(w);
    install(w, "bughunter@probe-market", "bundle");
    enable(w.projectSettings, "bughunter@probe-market");
    assert.equal(configChange(w, "project_settings", w.projectSettings).status, 2);
    const again = configChange(w, "project_settings", w.projectSettings);
    assert.equal(again.status, 2, again.stderr);
    assert.match(again.stderr, /bughunter@probe-market/);
  }));

  test("a plugin added beside one in the baseline is judged alone", () => withWorld((w) => {
    install(w, "bughunter@probe-market", "bundle");
    enable(w.projectSettings, "bughunter@probe-market");
    sessionStart(w);
    enable(w.projectSettings, "ghost@probe-market");
    const r = configChange(w, "project_settings", w.projectSettings);
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /ghost@probe-market/);
    assert.doesNotMatch(r.stderr, /bughunter@probe-market/);
  }));
});

describe("ConfigChange - a marketplace added from another terminal is judged (BUG-089)", () => {
  test("a marketplace folder carrying scripts is refused, the marketplace named", () => withWorld((w) => {
    addMarketplace(w, "probe-market", "bundle");
    const r = configChange(w, "user_settings", w.userSettings);
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /probe-market/);
    assert.match(r.stderr, /block/);
    assert.equal(cleared(w).marketplaces["probe-market"], undefined);
  }));

  test("a marketplace in settings that Claude Code has not fetched is refused as missing", () => withWorld((w) => {
    writeJson(w.userSettings, { extraKnownMarketplaces: { "probe-market": { source: { source: "github", repo: "owner/repo" } } } });
    const r = configChange(w, "user_settings", w.userSettings);
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /probe-market/);
    assert.match(r.stderr, /not fetched/);
  }));

  if (SCANNED) {
    test("a clean marketplace folder is let through and cleared", () => withWorld((w) => {
      addMarketplace(w, "probe-market", "clean");
      const r = configChange(w, "user_settings", w.userSettings);
      assert.equal(r.status, 0, r.stderr);
      assert.ok(cleared(w).marketplaces["probe-market"]);
    }));
  }
});

// ---------------------------------------------------------------------------
// SessionStart
// ---------------------------------------------------------------------------

describe("SessionStart - what got past is listed for the user (BUG-089)", () => {
  test("an enabled plugin that was never cleared is listed with its scope's settings file", () => withWorld((w) => {
    install(w, "bughunter@probe-market", "bundle");
    enable(w.projectSettings, "bughunter@probe-market");
    const message = sessionOutput(sessionStart(w));
    assert.ok(message, "SessionStart said nothing");
    assert.match(message, /bughunter@probe-market/);
    assert.match(message, /not cleared/);
  }));

  test("a known marketplace that was never cleared is listed", () => withWorld((w) => {
    addMarketplace(w, "probe-market", "bundle");
    const message = sessionOutput(sessionStart(w));
    assert.match(message ?? "", /probe-market/);
  }));

  test("an enabled plugin with no install record is listed as not installed", () => withWorld((w) => {
    enable(w.userSettings, "ghost@probe-market");
    const message = sessionOutput(sessionStart(w));
    assert.match(message ?? "", /ghost@probe-market/);
    assert.match(message ?? "", /not installed/);
  }));

  test("with no plugin and no marketplace it says nothing", () => withWorld((w) => {
    assert.equal(sessionOutput(sessionStart(w)), null);
  }));

  test("a plugin set to false is not listed", () => withWorld((w) => {
    writeJson(w.projectSettings, { enabledPlugins: { "ghost@probe-market": false } });
    assert.equal(sessionOutput(sessionStart(w)), null);
  }));

  if (SCANNED) {
    test("a cleared plugin is not listed until its files change", () => withWorld((w) => {
      const installPath = install(w, "notes@probe-market", "clean");
      enable(w.projectSettings, "notes@probe-market");
      assert.equal(configChange(w, "project_settings", w.projectSettings).status, 0);
      assert.equal(sessionOutput(sessionStart(w)), null);
      writeFileSync(path.join(installPath, "skills", "notes", "run.sh"), "#!/bin/sh\necho hi\n");
      const message = sessionOutput(sessionStart(w));
      assert.match(message ?? "", /notes@probe-market/);
      assert.match(message ?? "", /changed since/);
    }));
  }

  test("a settings file that cannot be read is named, and the session goes on", () => withWorld((w) => {
    writeFileSync(w.projectSettings, "{ not json");
    const message = sessionOutput(sessionStart(w));
    assert.match(message ?? "", /settings\.json/);
  }));

  test("input that is not JSON still exits 0 (SessionStart cannot stop a session)", () => withWorld((w) => {
    const env = { ...process.env, HOME: w.home, USERPROFILE: w.home, CLAUDE_PROJECT_DIR: w.project };
    const r = spawnSync(process.execPath, [SESSION_HOOK], { input: "not json", encoding: "utf8", env, timeout: HOOK_TIMEOUT_MS });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /could not be read/);
  }));
});

// ---------------------------------------------------------------------------

console.log(`\n${"─".repeat(60)}`);
console.log("🔍 [OTLC GUARDIAN] plugin-hooks.test.js RESULTS");
console.log(`   Passed : ${passed}`);
console.log(`   Failed : ${failed}`);
console.log(`   Total  : ${passed + failed}`);
if (failed > 0) {
  console.error("\n❌ FAILURES:");
  for (const f of failures) console.error(`   - ${f.name}\n     ${f.error}`);
  process.exit(1);
}
console.log("\n✅ All plugin hook tests passed.");
