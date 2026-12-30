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
 * differ from the schema. Then run node tests/settings-rules.test.js.
 */

import { writeFileSync } from "node:fs";
import { RULE_KEYWORDS } from "../staging/security/settings-rules.js";

const REPO = "SchemaStore/schemastore";
const FILE = "src/schemas/json/claude-code-settings.json";
const OUT = new URL("../staging/security/settings-rules.json", import.meta.url);

// Dropped without loss: prose, and uniqueItems, which Claude Code does not check.
const PROSE = new Set(["description", "default", "examples", "title", "uniqueItems", "$schema", "$id", "allowTrailingCommas"]);

// Events under which a wrong hook entry makes Claude Code drop the file.
// Under any other it leaves the entry out and loads the rest.
const STRICT_EVENTS = ["PreToolUse", "PermissionRequest", "PreSkillShellCommand"];

const ANY = {};
const TEXT = { type: "string" };
const YES_NO = { type: "boolean" };
const HOOK = "$defs.hookCommand.anyOf";
const KINDS = ["command", "prompt", "agent", "http", "mcp_tool"];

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
  // Claude Code is more lenient.
  [`${HOOK}.0.properties.command`, TEXT, ["cmd-empty"]],
  [`${HOOK}.1.properties.prompt`, TEXT, ["prompt-empty"]],
  [`${HOOK}.4.properties.server`, TEXT, ["mcp-server-empty"]],
  ["$defs.permissionRule", ANY, ["allow-number", "allow-bad-rule", "deny-number", "deny-empty-rule", "ask-number", "ask-bad-rule"]],
  ["properties.permissions.properties.additionalDirectories.items", TEXT, ["dirs-empty", "dirs-number"]],
  ["properties.effortLevel", ANY, ["effort-zzz", "effort-number"]],
  ["properties.forceLoginMethod", ANY, ["login-zzz", "login-number"]],
  ["properties.teammateMode", ANY, ["teammate-zzz", "teammate-number"]],
  ["properties.editorMode", ANY, ["editor-zzz", "editor-number"]],
  ["properties.theme", TEXT, ["theme-word"]],
  ["properties.viewMode", TEXT, ["viewMode-word"]],
  ["properties.preferredNotifChannel", TEXT, ["notif-word"]],
  ["properties.askUserQuestionTimeout", TEXT, ["askTimeout-word"]],
  ["properties.minimumVersion", TEXT, ["minimumVersion-word"]],
  ["properties.env", { type: "object" }, ["env-number", "env-null", "env-object", "env-bad-name", "env-tier-word", "env-string"]],
  ["properties.allowedMcpServers", ANY, ["allowedMcp-number", "allowedMcp-string"]],
  ["properties.deniedMcpServers.items", ANY, ["deniedMcp-number"]],
  ["properties.statusLine.properties.refreshInterval", { type: "integer" }, ["statusLine-refresh-0"]],
  ["properties.sandbox.properties.network.properties.httpProxyPort", { type: "integer", maximum: 65535 }, ["sandbox-port-0"]],
];

// In extraKnownMarketplaces only the word that names the kind of source counts.
const MARKETPLACE = "properties.extraKnownMarketplaces.additionalProperties";
const MARKETPLACE_SHAPES = ["market-bad-source", "market-empty", "market-number", "market-source-string", "market-source-empty",
  "market-github-no-repo", "market-extra-key", "market-url-bad", "market-autoupdate-str"];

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
  const words = [source.properties.extraKnownMarketplaces.additionalProperties.properties.source, source.properties.strictKnownMarketplaces.items,
    source.properties.blockedMarketplaces.items].flatMap((list) => list.anyOf.map((form) => form.properties.source.const));

  const schema = reduce(source);
  const events = [...new Set([...Object.keys(schema.properties.hooks.properties), ...STRICT_EVENTS])];
  delete schema.properties.hooks;
  const corrections = [...CORRECTIONS,
    [MARKETPLACE, { properties: { source: { properties: { source: { enum: [...new Set(words)] } } } } }, MARKETPLACE_SHAPES]];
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
