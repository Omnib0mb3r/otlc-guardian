#!/usr/bin/env node
/**
 * Asks the installed Claude Code which settings files it loads, and writes
 * tests/settings-shapes.js from the answers. Run it after
 * scripts/settings-rules.mjs, or for a new version of Claude Code:
 *
 *   node scripts/settings-sessions.mjs          run every session
 *   node scripts/settings-sessions.mjs --list   only say how many there are
 *
 * One `claude -p` session per settings file, three at a time, about half a
 * second each. Every file also holds a hook that denies the one call the
 * session makes, so a call that goes through means the file was dropped.
 *
 * The sessions talk to a server in this process that stands in for the API,
 * with a made-up key. Their project, config folder and home are in a
 * temporary folder, which is removed at the end. CLAUDE_EXE names another
 * claude than the one on PATH.
 *
 * Then run node tests/settings-rules.test.js. Where it fails, the
 * corrections in scripts/settings-rules.mjs need a change.
 */

import { spawn, spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { loadSettingsRules } from "../staging/security/settings-rules.js";

const OUT = new URL("../tests/settings-shapes.js", import.meta.url);
const CLAUDE = process.env.CLAUDE_EXE || "claude";
const AT_ONCE = 3;
const SESSION_LIMIT_MS = 60_000;
const API_KEY = `mock-${randomUUID()}`;

// ---------------------------------------------------------------------------
// The settings files to try
// ---------------------------------------------------------------------------

const DENY = { matcher: "Bash", hooks: [{ type: "command", command: "node deny.mjs" }] };
const GUARD = 'node "${CLAUDE_PROJECT_DIR}/.claude/hooks/injection-guard-hook.mjs"';
const URL_OK = "https://example.test/x";
const GITHUB = { source: "github", repo: "a/b" };
const pre = (entry) => ({ hooks: { PreToolUse: [DENY, { matcher: "Read", hooks: [entry] }] } });
const event = (name, value) => ({ hooks: { PreToolUse: [DENY], [name]: value } });
const top = (settings) => ({ hooks: { PreToolUse: [DENY] }, ...settings });
const command = (fields) => pre({ type: "command", command: "echo", ...fields });
const httpHook = (fields) => pre({ type: "http", ...fields });
const permissions = (value) => top({ permissions: value });
const market = (value) => top({ extraKnownMarketplaces: { m: value } });
const listedPlugin = (plugin) => market({ source: { source: "settings", name: "m", plugins: [plugin] } });
const spinner = (value) => top({ spinnerVerbs: value });
const untyped = [{ hooks: [{ command: "echo" }] }];

/** Chosen by hand: what the schema does not say, or says otherwise. */
const CHOSEN = {
  "plain": top({}),
  "cleanup-x": top({ cleanupPeriodDays: "x" }),
  "cmd-no-command": pre({ type: "command" }),
  "cmd-empty": command({ command: "" }),
  "cmd-url-number": command({ url: 5 }),
  "entry-extra-key": command({ zzz: 5 }),
  "shell-zsh": command({ shell: "zsh" }),
  "timeout-0": command({ timeout: 0 }),
  "timeout-neg": command({ timeout: -1 }),
  "timeout-str": command({ timeout: "5" }),
  "async-str": command({ async: "true" }),
  "once-str": command({ once: "x" }),
  "once-true": command({ once: true }),
  "args-num": command({ args: [5] }),
  "http-no-url": httpHook({}),
  "http-no-url-guardian-command": httpHook({ command: GUARD }),
  "http-url-guardian-command": httpHook({ url: URL_OK, command: GUARD }),
  "http-bad-url": httpHook({ url: "x" }),
  "http-url-env": httpHook({ url: "$HOOK_URL/x" }),
  "http-url-empty": httpHook({ url: "" }),
  "http-url-localhost": httpHook({ url: "localhost:8080/x" }),
  "http-url-ftp": httpHook({ url: "ftp://example.test/x" }),
  "http-url-spaces": httpHook({ url: ` ${URL_OK} ` }),
  "http-headers-number": httpHook({ url: URL_OK, headers: { A: 5 } }),
  "prompt-no-prompt": pre({ type: "prompt" }),
  "prompt-no-prompt-guardian-command": pre({ type: "prompt", command: GUARD }),
  "prompt-empty": pre({ type: "prompt", prompt: "" }),
  "prompt-once-str": pre({ type: "prompt", prompt: "x", once: "x" }),
  "prompt-async-str": pre({ type: "prompt", prompt: "x", async: "x" }),
  "agent-no-prompt-guardian-command": pre({ type: "agent", command: GUARD }),
  "mcp-no-server-guardian-command": pre({ type: "mcp_tool", command: GUARD }),
  "mcp-no-tool": pre({ type: "mcp_tool", server: "s" }),
  "mcp-server-empty": pre({ type: "mcp_tool", server: "", tool: "t" }),
  "hook-null": pre(null),
  "block-empty": { hooks: { PreToolUse: [DENY, {}] } },
  "block-null": { hooks: { PreToolUse: [DENY, null] } },
  "matcher-no-hooks": { hooks: { PreToolUse: [DENY, { matcher: "Read" }] } },
  "matcher-num": { hooks: { PreToolUse: [DENY, { matcher: 5, hooks: [] }] } },
  "hooks-extra-key": { hooks: { PreToolUse: [{ ...DENY, extra: 5 }] } },
  "hooks-string": { hooks: "x" },
  "perm-string": event("PermissionRequest", "x"),
  "perm-http-no-url": event("PermissionRequest", [{ hooks: [{ type: "http" }] }]),
  "unknown-event-empty": event("Foo", []),
  "unknown-event-typed": event("Foo", [{ hooks: [{ type: "command", command: "echo" }] }]),
  "stop-string": event("Stop", "x"),
  "stop-object": event("Stop", {}),
  "stop-null": event("Stop", null),
  "stop-block-null": event("Stop", [null]),
  "stop-block-empty": event("Stop", [{}]),
  "stop-hooks-string": event("Stop", [{ hooks: "x" }]),
  "stop-hook-null": event("Stop", [{ hooks: [null] }]),
  "stop-hook-string": event("Stop", [{ hooks: ["x"] }]),
  "stop-timeout-str": event("Stop", [{ hooks: [{ type: "command", command: "echo", timeout: "x" }] }]),
  ...Object.fromEntries(["PreSkillShellCommand", "PostToolUseFailure", "PermissionDenied", "Notification", "SubagentStart", "SubagentStop",
    "StopFailure", "PreCompact", "PostCompact", "SessionEnd", "TaskCreated", "TaskCompleted", "TeammateIdle", "InstructionsLoaded",
    "CwdChanged", "FileChanged", "WorktreeCreate", "WorktreeRemove", "Elicitation", "ElicitationResult", "Setup", "UserPromptExpansion",
    "PostToolBatch", "MessageDisplay", "DirectoryAdded"].map((name) => [`no-type-${name}`, event(name, untyped)])),
  "defaultMode-zzz": permissions({ defaultMode: "zzz" }),
  "allow-string": permissions({ allow: "Read" }),
  "allow-number": permissions({ allow: [5] }),
  "allow-bad-rule": permissions({ allow: ["Bash("] }),
  "allow-twice": permissions({ allow: ["Read", "Read"] }),
  "deny-number": permissions({ deny: [5] }),
  "deny-empty-rule": permissions({ deny: [""] }),
  "ask-number": permissions({ ask: [5] }),
  "ask-bad-rule": permissions({ ask: ["zzz("] }),
  "dirs-number": permissions({ additionalDirectories: [5] }),
  "dirs-empty": permissions({ additionalDirectories: [""] }),
  "dirs-twice": permissions({ additionalDirectories: ["a", "a"] }),
  "bypass-word": permissions({ disableBypassPermissionsMode: "zzz" }),
  "auto-word": permissions({ disableAutoMode: "zzz" }),
  "blockWrites-str": permissions({ blockWritesOutsideWorkingDirectories: "x" }),
  "permissions-unknown": permissions({ zzz: 5 }),
  "channel-zzz": top({ autoUpdatesChannel: "zzz" }),
  "shell-zzz": top({ defaultShell: "zzz" }),
  "tui-zzz": top({ tui: "zzz" }),
  "autoMode-word": top({ disableAutoMode: "zzz" }),
  "workflowSize-word": top({ workflowSizeGuideline: "zzz" }),
  "effort-zzz": top({ effortLevel: "zzz" }),
  "effort-number": top({ effortLevel: 5 }),
  "login-zzz": top({ forceLoginMethod: "zzz" }),
  "login-number": top({ forceLoginMethod: 5 }),
  "teammate-zzz": top({ teammateMode: "zzz" }),
  "teammate-number": top({ teammateMode: 5 }),
  "editor-zzz": top({ editorMode: "zzz" }),
  "editor-number": top({ editorMode: 5 }),
  "theme-word": top({ theme: "zzz" }),
  "outputStyle-word": top({ outputStyle: "zzz" }),
  "viewMode-word": top({ viewMode: "zzz" }),
  "notif-word": top({ preferredNotifChannel: "zzz" }),
  "askTimeout-word": top({ askUserQuestionTimeout: "zzz" }),
  "minimumVersion-word": top({ minimumVersion: "zzz" }),
  "cleanup-neg": top({ cleanupPeriodDays: -1 }),
  "cleanup-0": top({ cleanupPeriodDays: 0 }),
  "cleanup-1": top({ cleanupPeriodDays: 1 }),
  "cleanup-1.5": top({ cleanupPeriodDays: 1.5 }),
  "feedbackRate-9": top({ feedbackSurveyRate: 9 }),
  "rate-minus": top({ feedbackSurveyRate: -1 }),
  "listingChars-0": top({ skillListingMaxDescChars: 0 }),
  "listingFraction-0": top({ skillListingBudgetFraction: 0 }),
  "listingFraction-2": top({ skillListingBudgetFraction: 2 }),
  "env-string": top({ env: "x" }),
  "env-number": top({ env: { A: 1 } }),
  "env-null": top({ env: { A: null } }),
  "env-object": top({ env: { A: {} } }),
  "env-bad-name": top({ env: { "A-B": "1" } }),
  "env-tier-word": top({ env: { ANTHROPIC_BEDROCK_SERVICE_TIER: "zzz" } }),
  "model-number": top({ model: 5 }),
  "model-null": top({ model: null }),
  "verbose-str": top({ verbose: "x" }),
  "schema-number": top({ $schema: 5 }),
  "apiKeyHelper-number": top({ apiKeyHelper: 5 }),
  "promptSuggestion-str": top({ promptSuggestionEnabled: "x" }),
  "promptSuggestion-false": top({ promptSuggestionEnabled: false }),
  "disableAllHooks-false": top({ disableAllHooks: false }),
  "otlc-number": top({ otlcGuardian: 5 }),
  "mcpServers-number": top({ mcpServers: 5 }),
  "allowedMcp-number": top({ allowedMcpServers: [5] }),
  "allowedMcp-string": top({ allowedMcpServers: "x" }),
  "deniedMcp-number": top({ deniedMcpServers: [5] }),
  "enabledMcpjson-number": top({ enabledMcpjsonServers: [5] }),
  "plugin-number": top({ enabledPlugins: { "x@y": 5 } }),
  "plugin-null": top({ enabledPlugins: { "x@y": null } }),
  "plugin-badname": top({ enabledPlugins: { bad: true } }),
  "plugin-list": top({ enabledPlugins: { "x@y": ["1"] } }),
  "market-bad-source": market({ source: { source: "zzz" } }),
  "market-empty": market({}),
  "market-number": market(5),
  "market-source-string": market({ source: "x" }),
  "market-source-empty": market({ source: {} }),
  "market-github-no-repo": market({ source: { source: "github" } }),
  "market-extra-key": market({ source: { ...GITHUB, zzz: 5 } }),
  "market-url-bad": market({ source: { source: "url", url: "x" } }),
  "market-autoupdate-str": market({ source: GITHUB, autoUpdate: "x" }),
  "strictMarkets-number": top({ strictKnownMarketplaces: [5] }),
  "blockedMarkets-number": top({ blockedMarketplaces: [5] }),
  "statusLine-type": top({ statusLine: { type: "zzz", command: "echo" } }),
  "statusLine-empty": top({ statusLine: {} }),
  "statusLine-extra": top({ statusLine: { type: "command", command: "echo", zzz: 5 } }),
  "statusLine-refresh-0": top({ statusLine: { type: "command", command: "echo", refreshInterval: 0 } }),
  "sandbox-str": top({ sandbox: { enabled: "x" } }),
  "sandbox-extra": top({ sandbox: { zzz: 5 } }),
  "sandbox-port-0": top({ sandbox: { network: { httpProxyPort: 0 } } }),
  "worktree-str": top({ worktree: { symlinkDirectories: "x" } }),
  "worktree-word": top({ worktree: { baseRef: "zzz" } }),
  "worktree-extra": top({ worktree: { zzz: 5 } }),
  "attribution-number": top({ attribution: { commit: 5 } }),
  "attribution-extra": top({ attribution: { zzz: 5 } }),
  "fileSuggestion-empty": top({ fileSuggestion: {} }),
  "spinnerVerbs-empty": spinner({}),
  "spinner-no-verbs": spinner({ mode: "append" }),
  "spinner-no-mode": spinner({ verbs: ["x"] }),
  "spinner-verbs-empty": spinner({ verbs: [] }),
  "spinner-mode-verbs": spinner({ mode: "append", verbs: ["x"] }),
  "spinner-mode-verbs-number": spinner({ mode: "append", verbs: 5 }),
  "spinner-mode-verb-number": spinner({ mode: "append", verbs: [5] }),
  "spinner-mode-verbs-empty": spinner({ mode: "append", verbs: [] }),
  "spinner-mode-verb-empty": spinner({ mode: "append", verbs: [""] }),
};

/**
 * One wrong value for every rule of the schema, the rest of the setting as
 * the schema wants it, and one right value for every setting ("VALID"). A
 * name is the place in the schema and what is wrong there; "|2" is the
 * third of several forms.
 */
function* fromSchema(schema) {
  const deref = (rule) => (rule.$ref ? schema.$defs[rule.$ref.split("/").pop()] : rule);
  const formsOf = (rule) => rule.anyOf ?? rule.oneOf;
  const sample = (given) => {
    const rule = deref(given);
    if ("const" in rule) return rule.const;
    if (rule.enum) return rule.enum[0];
    if (formsOf(rule)) return sample(formsOf(rule)[0]);
    if (rule.format === "uri") return "https://example.test/x";
    if (rule.pattern) return ["https://example.test/x.git", "custom:x", "Read", "ab"].find((text) => new RegExp(rule.pattern).test(text)) ?? "x";
    switch ([rule.type].flat()[0]) {
      case "integer": return Math.max(rule.minimum ?? 1, 1);
      case "number":  return rule.maximum ? rule.maximum / 2 : 5;
      case "boolean": return true;
      case "null":    return null;
      case "array":   return rule.minItems ? [sample(rule.items)] : [];
      case "object":  return Object.fromEntries((rule.required ?? []).map((name) => [name, sample(rule.properties[name])]));
      default:        return "x";
    }
  };
  const wrongType = (rule) => ([rule.type].flat().some((t) => ["number", "integer", "boolean"].includes(t)) ? "x" : 5);
  // `put` builds the whole setting with a value at this rule's place.
  function* wrong(given, put, at) {
    const rule = deref(given);
    if (formsOf(rule)) {
      yield [`${at} kind`, put(5)];
      for (const [i, form] of formsOf(rule).entries()) yield* wrong(form, put, `${at}|${i}`);
      return;
    }
    if (rule.not) return;
    if (rule.type) yield [`${at} type`, put(wrongType(rule))];
    if (rule.const !== undefined || rule.enum) yield [`${at} word`, put("zzz")];
    if (rule.minimum !== undefined) yield [`${at} min`, put(rule.minimum - 1)];
    if (rule.maximum !== undefined) yield [`${at} max`, put(rule.maximum + 1)];
    if (rule.exclusiveMinimum !== undefined) yield [`${at} over`, put(rule.exclusiveMinimum)];
    if (rule.minLength || rule.pattern || rule.format) yield [`${at} text`, put(rule.minLength ? "" : "?")];
    if (rule.minItems) yield [`${at} few`, put([])];
    if (rule.maxItems) yield [`${at} many`, put(Array.from({ length: rule.maxItems + 1 }, (_, i) => `m${i}`))];
    if (rule.items) yield* wrong(rule.items, (v) => put([v]), `${at}[]`);
    const whole = rule.properties ? sample(rule) : {};
    for (const name of rule.required ?? []) {
      const { [name]: _, ...others } = whole;
      yield [`${at}.${name} missing`, put(others)];
    }
    for (const [name, sub] of Object.entries(rule.properties ?? {})) yield* wrong(sub, (v) => put({ ...whole, [name]: v }), `${at}.${name}`);
    if (rule.propertyNames) yield [`${at} name`, put({ "?": "x" })];
    if (typeof rule.additionalProperties === "object") yield* wrong(rule.additionalProperties, (v) => put({ "a@b": v }), `${at}.*`);
  }

  // hooks and env have their own shapes in CHOSEN and in ofEveryType().
  const settings = Object.entries(schema.properties).filter(([name]) => name !== "hooks" && name !== "env");
  for (const [name, rule] of settings) {
    for (const [what, value] of wrong(rule, (v) => v, name)) yield [what, top({ [name]: value })];
  }
  for (const [what, value] of wrong(schema.$defs.hookCommand, (v) => v, "hook")) yield [what, pre(value)];
  for (const [name, rule] of settings) {
    // "disableAllHooks": true stops the hook without dropping the file.
    if (name !== "disableAllHooks") yield [`${name} VALID`, top({ [name]: sample(rule) })];
  }
}

/** Every JSON type at every place where the rules take more than the schema does. */
function* ofEveryType(rules) {
  const VALUES = [null, true, false, 5, "x", [], [5], {}, { zzz: 5 }];
  const corrected = Object.keys(rules.corrections).map((place) => /^properties\.([^.]+)$/.exec(place)?.[1]).filter(Boolean);
  const places = {
    ...Object.fromEntries(corrected.map((name) => [name, (v) => top({ [name]: v })])),
    "env.A": (v) => top({ env: { A: v } }),
    "permissions.allow[]": (v) => permissions({ allow: [v] }),
    "permissions.deny[]": (v) => permissions({ deny: [v] }),
    "permissions.ask[]": (v) => permissions({ ask: [v] }),
    "worktree.bgIsolation": (v) => top({ worktree: { bgIsolation: v } }),
    "sandbox.bwrapPath": (v) => top({ sandbox: { bwrapPath: v } }),
    "sandbox.socatPath": (v) => top({ sandbox: { socatPath: v } }),
    "sandbox.enabledPlatforms": (v) => top({ sandbox: { enabledPlatforms: v } }),
    "sandbox.network.httpProxyPort": (v) => top({ sandbox: { network: { httpProxyPort: v } } }),
    "sandbox.network.socksProxyPort": (v) => top({ sandbox: { network: { socksProxyPort: v } } }),
    "statusLine.refreshInterval": (v) => top({ statusLine: { type: "command", command: "echo", refreshInterval: v } }),
    "spinnerVerbs.verbs": (v) => spinner({ mode: "append", verbs: v }),
    "mcp_tool.onFailure": (v) => pre({ type: "mcp_tool", server: "s", tool: "t", onFailure: v }),
    "extraKnownMarketplaces.m": market,
    "extraKnownMarketplaces.m.source": (v) => market({ source: v }),
    "extraKnownMarketplaces.m.source.source": (v) => market({ source: { source: v } }),
    "extraKnownMarketplaces.m.source.repo": (v) => market({ source: { source: "github", repo: v } }),
    "extraKnownMarketplaces.m.source.ref": (v) => market({ source: { ...GITHUB, ref: v } }),
    "extraKnownMarketplaces.m.autoUpdate": (v) => market({ source: GITHUB, autoUpdate: v }),
    "extraKnownMarketplaces.m.installLocation": (v) => market({ source: GITHUB, installLocation: v }),
    "extraKnownMarketplaces.m.source.plugins": (v) => market({ source: { source: "settings", name: "m", plugins: v } }),
    "extraKnownMarketplaces.m.source.plugins[]": listedPlugin,
    "extraKnownMarketplaces.m.source.plugins[].name": (v) => listedPlugin({ name: v, source: GITHUB }),
    "extraKnownMarketplaces.m.source.plugins[].source": (v) => listedPlugin({ name: "p", source: v }),
    "extraKnownMarketplaces.m.source.plugins[].source.source": (v) => listedPlugin({ name: "p", source: { source: v } }),
    "hooks.Foo": (v) => event("Foo", v),
    "hooks.Stop": (v) => event("Stop", v),
    "hooks.Stop[]": (v) => event("Stop", [v]),
    "hooks.Stop[].matcher": (v) => event("Stop", [{ matcher: v, hooks: [] }]),
    "hooks.Stop[].hooks": (v) => event("Stop", [{ hooks: v }]),
    "hooks.Stop[].hooks[]": (v) => event("Stop", [{ hooks: [v] }]),
    "hooks.Stop[].hooks[].type": (v) => event("Stop", [{ hooks: [{ type: v, command: "echo" }] }]),
    "hooks.Stop[].hooks[].command": (v) => event("Stop", [{ hooks: [{ type: "command", command: v }] }]),
  };
  for (const [place, put] of Object.entries(places)) {
    for (const value of VALUES) yield [`${place} = ${JSON.stringify(value)}`, put(value)];
  }
}

function allShapes(schema, rules) {
  const shapes = new Map([...Object.entries(CHOSEN), ...fromSchema(schema)]);
  const had = new Set([...shapes.values()].map((settings) => JSON.stringify(settings)));
  for (const [name, settings] of ofEveryType(rules)) if (!had.has(JSON.stringify(settings))) shapes.set(name, settings);
  return shapes;
}

// ---------------------------------------------------------------------------
// A session
// ---------------------------------------------------------------------------

/** Stands in for the API: one Bash call, then a line of text. */
function mockApi() {
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => { body += chunk; });
    req.on("end", () => {
      const json = (status, value) => { res.writeHead(status, { "content-type": "application/json" }); res.end(JSON.stringify(value)); };
      if (req.method !== "POST" || !req.url.startsWith("/v1/messages")) return json(404, {});
      if (req.url.includes("count_tokens")) return json(200, { input_tokens: 10 });
      let asked;
      try {
        asked = JSON.parse(body);
      } catch {
        return json(400, {});
      }
      const answered = (asked.messages ?? []).some((m) => Array.isArray(m.content) && m.content.some((c) => c.type === "tool_result"));
      const call = !answered && (asked.tools ?? []).some((t) => t.name === "Bash");
      const block = call ? { type: "tool_use", id: "toolu_mock", name: "Bash", input: { command: "echo ran > marker.txt", description: "Write the marker file" } }
        : { type: "text", text: "Done." };
      const message = { id: "msg_mock", type: "message", role: "assistant", model: asked.model, stop_sequence: null, usage: { input_tokens: 10, output_tokens: 10 } };
      const stop_reason = call ? "tool_use" : "end_turn";
      if (!asked.stream) return json(200, { ...message, content: [block], stop_reason });
      res.writeHead(200, { "content-type": "text/event-stream" });
      const send = (type, data) => res.write(`event: ${type}\ndata: ${JSON.stringify({ type, ...data })}\n\n`);
      send("message_start", { message: { ...message, content: [], stop_reason: null } });
      send("content_block_start", { index: 0, content_block: call ? { ...block, input: {} } : { type: "text", text: "" } });
      send("content_block_delta", { index: 0, delta: call ? { type: "input_json_delta", partial_json: JSON.stringify(block.input) } : { type: "text_delta", text: block.text } });
      send("content_block_stop", { index: 0 });
      send("message_delta", { delta: { stop_reason, stop_sequence: null }, usage: { output_tokens: 10 } });
      send("message_stop", {});
      return res.end();
    });
  });
  return new Promise((ready) => server.listen(0, "127.0.0.1", () => {
    const { address, port } = server.address();
    ready({ server, url: `http://${address}:${port}` });
  }));
}

const slash = (p) => p.replaceAll("\\", "/");

/** @returns {Promise<"loads" | "drops" | null>} null when the session shows neither */
async function trySettings(settings, base, name, apiUrl) {
  const dir = path.join(base, name);
  const [project, config, home] = ["project", "config", "home"].map((sub) => path.join(dir, sub));
  for (const folder of [path.join(project, ".claude"), config, home]) mkdirSync(folder, { recursive: true });
  const denied = path.join(dir, "denied");
  const text = JSON.stringify(settings).replaceAll("node deny.mjs", `node \\"${slash(base)}/deny.mjs\\"`);
  writeFileSync(path.join(project, ".claude", "settings.json"), text);
  writeFileSync(path.join(config, "settings.json"), JSON.stringify({ skipDangerousModePermissionPrompt: true }));
  writeFileSync(path.join(config, ".claude.json"), JSON.stringify({ hasCompletedOnboarding: true, bypassPermissionsModeAccepted: true,
    customApiKeyResponses: { approved: [API_KEY.slice(-20)], rejected: [] },
    projects: { [slash(project)]: { hasTrustDialogAccepted: true, hasCompletedProjectOnboarding: true } } }));
  const inherited = Object.fromEntries(Object.entries(process.env).filter(([key]) => !/^(CLAUDE|ANTHROPIC|AWS_|OTEL_)/i.test(key)));
  const child = spawn(CLAUDE, ["-p", "Go.", "--dangerously-skip-permissions", "--strict-mcp-config"], { cwd: project, stdio: "ignore",
    env: { ...inherited, HOME: home, USERPROFILE: home, CLAUDE_CONFIG_DIR: config, CLAUDE_CODE_DISABLE_CLAUDE_MDS: "1", GUARDIAN_DENIED: denied,
      ANTHROPIC_BASE_URL: apiUrl, ANTHROPIC_API_KEY: API_KEY, CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1", DISABLE_AUTOUPDATER: "1" } });
  const timer = setTimeout(() => child.kill(), SESSION_LIMIT_MS);
  await new Promise((done, failed) => { child.on("close", done); child.on("error", failed); });
  clearTimeout(timer);
  const ran = existsSync(path.join(project, "marker.txt")), stopped = existsSync(denied);
  rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  return ran === stopped ? null : stopped ? "loads" : "drops";
}

// ---------------------------------------------------------------------------
// The table
// ---------------------------------------------------------------------------

function table(results, version, about) {
  const row = ([name, { settings, claude }]) =>
    `  [${JSON.stringify(name)}, "${claude}", ${JSON.stringify(settings).replaceAll(JSON.stringify(DENY), "DENY")}],`;
  return `/**
 * What Claude Code did with settings files, one real session each. Made by
 * scripts/settings-sessions.mjs, which says how; do not edit by hand.
 *
 * "loads": the DENY hook in the file ran. "drops": it did not, because
 * Claude Code loaded nothing from the file.
 */

export const TRIED_WITH = ${JSON.stringify({ claudeCode: version, platform: process.platform, schema: about.commit }, null, 2)};

const DENY = ${JSON.stringify(DENY)};

/** name -> { settings, claude: "drops" | "loads" } */
export const SETTINGS_SHAPES = new Map([
${[...results].map(row).join("\n")}
].map(([name, claude, settings]) => [name, { settings, claude }]));
`;
}

const say = (line) => process.stdout.write(`${line}\n`);

async function main() {
  const rules = loadSettingsRules();
  const raw = rules.about.source.replace("https://github.com/", "https://raw.githubusercontent.com/").replace("/blob/", "/");
  const answer = await fetch(raw, { headers: { "user-agent": "otlc-guardian-settings-sessions" } });
  if (!answer.ok) throw new Error(`${raw} answered ${answer.status}`);
  const shapes = allShapes(await answer.json(), rules);
  const asked = spawnSync(CLAUDE, ["--version"], { encoding: "utf8" });
  if (asked.status !== 0) throw new Error(`${CLAUDE} --version did not run: ${asked.error?.message ?? asked.stderr}`);
  const version = asked.stdout.trim().split(" ")[0];
  say(`${shapes.size} sessions with Claude Code ${version}, about ${Math.ceil(shapes.size * 0.55 / 60)} minutes`);
  if (process.argv.includes("--list")) return;

  // The real path: a project under a short 8.3 name would not be the trusted one.
  const base = mkdtempSync(path.join(realpathSync.native(os.tmpdir()), "guardian-sessions-"));
  const clean = () => rmSync(base, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  process.on("SIGINT", () => { clean(); process.exit(130); });
  const { server, url } = await mockApi();
  try {
    writeFileSync(path.join(base, "deny.mjs"), `import { writeFileSync } from "node:fs";
writeFileSync(process.env.GUARDIAN_DENIED, "");
process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: "test" } }));
`);
    for (const [name, expected] of [["plain", "loads"], ["cleanup-x", "drops"]]) {
      const got = await trySettings(shapes.get(name), base, "control", url);
      if (got !== expected) throw new Error(`the control "${name}" gave ${got}, not ${expected}: the sessions do not work here`);
    }
    const found = new Map(), queue = [...shapes];
    let started = 0;
    await Promise.all(Array.from({ length: AT_ONCE }, async () => {
      for (let next; (next = queue.shift());) {
        const [name, settings] = next;
        const folder = `s${started++}`;
        const claude = await trySettings(settings, base, folder, url) ?? await trySettings(settings, base, `${folder}-again`, url);
        if (claude === null) throw new Error(`"${name}" gave no clear answer twice`);
        found.set(name, { settings, claude });
        if (found.size % 100 === 0) say(`  ${found.size} done`);
      }
    }));
    const results = [...shapes.keys()].map((name) => [name, found.get(name)]);
    writeFileSync(OUT, table(results, version, rules.about));
    say(`tests/settings-shapes.js: ${results.filter(([, r]) => r.claude === "drops").length} drop, ${results.filter(([, r]) => r.claude === "loads").length} load`);
  } finally {
    server.close();
    server.closeAllConnections();
    clean();
  }
}

main().then(() => process.exit(0), (e) => {
  process.stderr.write(`[OTLC GUARDIAN] tests/settings-shapes.js was not written: ${e.message}\n`);
  process.exit(1);
});
