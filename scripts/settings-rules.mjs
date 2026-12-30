#!/usr/bin/env node
/**
 * Makes staging/security/settings-rules.json from the published Claude Code
 * settings schema (SchemaStore), so a refresh is one command and a diff:
 *
 *   node scripts/settings-rules.mjs            the schema's latest commit
 *   node scripts/settings-rules.mjs <commit>   that commit
 *
 * It keeps what decides whether a value is accepted, drops the prose, and
 * applies CORRECTIONS: the places where real sessions showed Claude Code to
 * differ from the schema.
 *
 * After a refresh, run node scripts/settings-sessions.mjs, which tries every
 * rule on the installed Claude Code and writes tests/settings-shapes.js,
 * then node tests/settings-rules.test.js. Where that fails, CORRECTIONS
 * need a change.
 */

import { writeFileSync } from "node:fs";
import { RULE_KEYWORDS } from "../staging/security/settings-rules.js";

const REPO = "SchemaStore/schemastore";
const FILE = "src/schemas/json/claude-code-settings.json";
const OUT = new URL("../staging/security/settings-rules.json", import.meta.url);

// Dropped without loss: prose, and two rules Claude Code does not apply,
// uniqueItems and minLength (one exception, in CORRECTIONS).
const PROSE = new Set(["description", "default", "examples", "title", "uniqueItems", "minLength", "$schema", "$id", "allowTrailingCommas"]);

// Events under which a wrong hook entry makes Claude Code drop the file.
// Under any other it leaves the entry out and loads the rest.
const STRICT_EVENTS = ["PreToolUse", "PermissionRequest", "PreSkillShellCommand"];

const ANY = {};
const TEXT = { type: "string" };
const YES_NO = { type: "boolean" };
const HOOK = "$defs.hookCommand.anyOf";
const KINDS = ["command", "prompt", "agent", "http", "mcp_tool"];

// Settings that load with a value of any type.
const UNCHECKED = ["askUserQuestionTimeout", "autoConnectIde", "autoInstallIdeExtension", "browserExternalPageTools", "deniedMcpServers",
  "diffTool", "disableBrowserExternalNavigation", "disableMobileSimulatorTools", "externalEditorContext", "footerLinksRegexes",
  "forceLoginGatewayUrl", "managedMcpServers", "permissionExplainerEnabled", "policyHelper", "preferredNotifChannel",
  "requireCoworkFullVmSandbox", "skippedMarketplaces", "skippedPlugins", "spinnerTipsOverride", "sshHostAllowlist", "subagentStatusLine",
  "teammateDefaultModel", "viewMode", "vimInsertModeRemaps"];

// [place in the schema, the rule there, the shapes in tests/settings-shapes.js that show it]
const CORRECTIONS = [
  // Claude Code knows these names and the schema does not.
  ["properties.promptSuggestionEnabled", YES_NO, ["promptSuggestion-str", "promptSuggestion-false"]],
  ...KINDS.map((_, i) => [`${HOOK}.${i}.properties.once`, YES_NO, ["once-str", "once-true", "prompt-once-str"]]),
  // Not Claude Code's settings, and no reason for a note.
  ["properties.mcpServers", ANY, ["mcpServers-number"]],
  ["properties.otlcGuardian", ANY, ["otlc-number"]],
  // Claude Code is stricter.
  [`${HOOK}.3.properties.url`, { type: "string", format: "uri" }, ["http-bad-url", "http-url-env", "http-url-empty", "http-url-localhost", "http-url-spaces"]],
  [`${HOOK}.3.properties.allowedEnvVars.items`, { type: "string", minLength: 1 }, ["hook|3.allowedEnvVars[] text", "hook|3.allowedEnvVars[] type"]],
  ["properties.spinnerVerbs.required", ["mode", "verbs"], ["spinner-no-mode", "spinner-mode-verbs", "spinner-no-verbs"]],
  // Claude Code is more lenient.
  ...UNCHECKED.map((name) => [`properties.${name}`, ANY, [`${name} type`]]),
  ["properties.theme", ANY, ["theme-word", "theme kind"]],
  ["properties.strictPluginOnlyCustomization", ANY, ["strictPluginOnlyCustomization kind", "strictPluginOnlyCustomization|0 type"]],
  [`${HOOK}.4.properties.onFailure`, ANY, ["hook|4.onFailure type", "hook|4.onFailure word"]],
  ["properties.spinnerVerbs.properties.verbs", { type: "array", items: TEXT }, ["spinner-mode-verbs-empty", "spinner-mode-verb-empty",
    "spinner-mode-verbs-number", "spinner-mode-verb-number"]],
  ["properties.fallbackModel", { type: "array", items: TEXT }, ["fallbackModel many", "fallbackModel type", "fallbackModel[] type"]],
  ["properties.blockedMarketplaces.items.anyOf.2.properties.url", TEXT, ["blockedMarketplaces[]|2.url text", "blockedMarketplaces[]|2.url type"]],
  ["properties.worktree.properties.bgIsolation", ANY, ["worktree.bgIsolation type", "worktree.bgIsolation word"]],
  ...["bwrapPath", "socatPath", "enabledPlatforms"].map((name) => [`properties.sandbox.properties.${name}`, ANY, [`sandbox.${name} type`]]),
  ["$defs.permissionRule", ANY, ["allow-number", "allow-bad-rule", "deny-number", "deny-empty-rule", "ask-number", "ask-bad-rule"]],
  ["properties.effortLevel", ANY, ["effort-zzz", "effort-number"]],
  ["properties.forceLoginMethod", ANY, ["login-zzz", "login-number"]],
  ["properties.teammateMode", ANY, ["teammate-zzz", "teammate-number"]],
  ["properties.editorMode", ANY, ["editor-zzz", "editor-number"]],
  ["properties.env", { type: "object" }, ["env-number", "env-null", "env-object", "env-bad-name", "env-tier-word", "env-string"]],
  ["properties.allowedMcpServers", ANY, ["allowedMcp-number", "allowedMcp-string"]],
  ["properties.statusLine.properties.refreshInterval", ANY, ["statusLine-refresh-0", "statusLine.refreshInterval type"]],
  ...["httpProxyPort", "socksProxyPort"].map((name) => [`properties.sandbox.properties.network.properties.${name}`, { type: "integer" },
    ["min", "max", "type"].map((what) => `sandbox.network.${name} ${what}`)]),
];

// In extraKnownMarketplaces only the words that name a kind of source count,
// the marketplace's own and that of a plugin it lists.
const MARKETPLACE = "properties.extraKnownMarketplaces";
const MARKETPLACE_SHAPES = ["market-bad-source", "market-empty", "market-number", "market-source-string", "market-source-empty",
  "market-github-no-repo", "market-extra-key", "market-url-bad", "market-autoupdate-str", "extraKnownMarketplaces type",
  "extraKnownMarketplaces.*.source|0.source type", "extraKnownMarketplaces.*.source|7.plugins[].source|0.source type",
  "extraKnownMarketplaces.*.source|7.plugins[].source|0.source word"];

/** The schema's rules in the checker's keywords. Under `names` the keys are settings names, not keywords. */
function reduce(node, at = "", names = false) {
  if (Array.isArray(node)) return node.map((n, i) => reduce(n, `${at}.${i}`));
  if (node === null || typeof node !== "object") return node;
  const out = {};
  for (const [key, value] of Object.entries(node)) {
    if (names) {
      out[key] = reduce(value, `${at}.${key}`);
      continue;
    }
    if (PROSE.has(key)) continue;
    const keyword = key === "oneOf" ? "anyOf" : key;
    if (keyword !== "$defs" && !RULE_KEYWORDS.includes(keyword)) throw new Error(`the checker does not know "${key}" (${at || "top"})`);
    if (keyword === "format" && value !== "uri") throw new Error(`the checker does not know the format "${value}" (${at})`);
    if (keyword === "anyOf") out.anyOf = value.filter((form) => !("not" in form)).map((form, i) => reduce(form, `${at}.anyOf.${i}`));
    else out[keyword] = ["enum", "required", "const", "type"].includes(keyword) ? value : reduce(value, `${at}.${key}`, ["properties", "$defs"].includes(keyword));
  }
  // A name the schema does not list loads, so it is reported as unknown.
  if (!names && out.properties && typeof out.additionalProperties !== "object") out.additionalProperties = false;
  return out;
}

function correct(schema, place, rule) {
  const steps = place.split(".");
  const last = steps.pop();
  const parent = steps.reduce((node, step) => node?.[step], schema);
  if (!parent || (!Object.hasOwn(parent, last) && steps.at(-1) !== "properties")) throw new Error(`no place ${place} in the schema`);
  parent[last] = structuredClone(rule);
}

async function fetchOk(url) {
  const res = await fetch(url, { headers: { "user-agent": "otlc-guardian-settings-rules" } });
  if (!res.ok) throw new Error(`${url} answered ${res.status}`);
  return res.json();
}

async function main(wanted) {
  const query = wanted ? `commits/${wanted}` : `commits?path=${FILE}&per_page=1`;
  const [commit] = [await fetchOk(`https://api.github.com/repos/${REPO}/${query}`)].flat();
  const source = await fetchOk(`https://raw.githubusercontent.com/${REPO}/${commit.sha}/${FILE}`);

  const kinds = source.$defs.hookCommand.anyOf.map((form) => form.properties.type.const);
  if (kinds.join() !== KINDS.join()) throw new Error(`the kinds of hook changed: ${kinds.join(", ")}`);
  const words = (...lists) => [...new Set(lists.flatMap((list) => list.anyOf.map((form) => form.properties.source.const)))];
  const known = source.properties.extraKnownMarketplaces.additionalProperties.properties.source;
  const listed = known.anyOf.find((form) => form.properties.source.const === "settings").properties.plugins.items.properties.source;
  const marketplace = { additionalProperties: { properties: { source: { properties: {
    source: { enum: words(known, source.properties.strictKnownMarketplaces.items, source.properties.blockedMarketplaces.items) },
    plugins: { items: { properties: { source: { properties: { source: { enum: words(listed) } } } } } },
  } } } } };

  const schema = reduce(source);
  const events = [...new Set([...Object.keys(schema.properties.hooks.properties), ...STRICT_EVENTS])];
  delete schema.properties.hooks;
  const corrections = [...CORRECTIONS, [MARKETPLACE, marketplace, MARKETPLACE_SHAPES]];
  for (const [place, rule] of corrections) correct(schema, place, rule);

  const rules = {
    about: {
      what: "Which settings values Claude Code accepts. Made by scripts/settings-rules.mjs; do not edit by hand.",
      source: `https://github.com/${REPO}/blob/${commit.sha}/${FILE}`,
      commit: commit.sha,
      date: commit.commit.committer.date.slice(0, 10),
      copyright: "JSON Schema Store, Copyright 2015-Current Mads Kristensen and Contributors",
      licence: "Apache-2.0, https://www.apache.org/licenses/LICENSE-2.0",
      changes: "Descriptions, defaults and examples removed, the hook events listed apart, and the places under corrections replaced.",
      claudeCode: "2.1.352, the version the corrections were seen in",
    },
    corrections: Object.fromEntries(corrections.map(([place, , shapes]) => [place, shapes])),
    strictEvents: STRICT_EVENTS,
    events,
    eventRule: { type: "array", items: { $ref: "#/$defs/hookMatcher" } },
    schema,
  };
  writeFileSync(OUT, `${JSON.stringify(rules, null, 1)}\n`);
  process.stdout.write(`settings-rules.json: ${Object.keys(schema.properties).length} settings, ${events.length} hook events, ` +
    `${corrections.length} corrections, schema of ${rules.about.date} (${commit.sha.slice(0, 9)})\n`);
}

main(process.argv[2]).catch((e) => {
  process.stderr.write(`[OTLC GUARDIAN] settings-rules.json was not written: ${e.message}\n`);
  process.exit(1);
});
