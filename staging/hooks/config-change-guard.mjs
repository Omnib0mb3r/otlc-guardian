#!/usr/bin/env node
/**
 * ============================================================
 * OTLC GUARDIAN - ConfigChange hook: plugins and marketplaces
 * // claude hooks · onthelevelconcepts.com
 * Version: 1.5.0
 * ============================================================
 *
 * Claude Code fires ConfigChange when a settings file changes while a
 * session is open, for example when `claude plugin install` or `claude
 * plugin marketplace add` runs in another terminal. The file is already
 * written; exit 2 keeps the change out of the running session.
 *
 * A plugin enabled (enabledPlugins) or a marketplace added
 * (extraKnownMarketplaces) since the file was last judged is checked
 * with Guardian's folder check (security/inbound) on what Claude Code
 * put on disk for it. Only a clean verdict, or its owner's clearance at
 * the same digest (guardian plugin clear), lets the change through; a
 * clean verdict is recorded at the folder's digest. A block, a hold, a plugin that
 * is not installed for this project and a marketplace that was not
 * fetched all exit 2, naming it and why. A settings file that cannot be
 * read exits 2. Managed policy settings and skill changes are not
 * judged.
 *
 * Not seen: a `/plugin install` typed in the session fires no hook at
 * all. The SessionStart hook lists such a plugin at the next start.
 * ============================================================
 */

import path from "node:path";

const TAG = "[OTLC GUARDIAN]";
const JUDGED_SOURCES = new Set(["user_settings", "project_settings", "local_settings"]);

function refuse(text) {
  process.stderr.write(`${TAG} ${text}\n`);
  process.exit(2);
}

let clearance;
try {
  clearance = await import("../../security/plugin-clearance.js");
} catch (error) {
  refuse(`config-change-guard cannot load security/plugin-clearance.js (${error?.message ?? error}), so this settings ` +
    `change cannot be checked for plugins and is kept out of the session. Repair Guardian with "guardian update".`);
}
const { judge, marketplaceFolder, pluginFolders, printable, readBaseline, settingsEntries, writeBaseline } = clearance;

let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => (input += chunk));
process.stdin.on("end", () => {
  try {
    main(JSON.parse(input));
  } catch (error) {
    refuse(`config-change-guard could not judge this settings change (${printable(error?.message ?? error, 200)}), ` +
      `so it is kept out of the session.`);
  }
});

function main(data) {
  if (!JUDGED_SOURCES.has(data?.source)) process.exit(0);
  const file = typeof data.file_path === "string" && data.file_path ? data.file_path : null;
  if (!file) refuse(`a ${printable(data.source, 30)} change came with no file path, so it cannot be checked and is kept out of the session.`);
  const projectRoot = process.env.CLAUDE_PROJECT_DIR || (typeof data.cwd === "string" && data.cwd) || process.cwd();

  let now;
  try {
    now = settingsEntries(file);
  } catch (error) {
    refuse(`${printable(error.message, 300)}. Guardian cannot see which plugins it enables, so the change is kept out of the session.`);
  }

  const before = readBaseline(file);
  const added = (list, old) => (old ? list.filter((k) => !old.includes(k)) : list);
  const refused = [];
  const kept = { plugins: [...now.plugins], marketplaces: [...now.marketplaces] };

  for (const name of added(now.marketplaces, before?.marketplaces)) {
    const folder = marketplaceFolder(name);
    const result = judge("marketplace", name, folder ? [folder] : []);
    if (result.verdict === "clean") continue;
    refused.push({ what: `the marketplace ${printable(name)}`, key: name, result });
    kept.marketplaces = kept.marketplaces.filter((k) => k !== name);
  }
  for (const key of added(now.plugins, before?.plugins)) {
    const result = judge("plugin", key, pluginFolders(key, projectRoot));
    if (result.verdict === "clean") continue;
    refused.push({ what: `the plugin ${printable(key)}`, key, result });
    kept.plugins = kept.plugins.filter((k) => k !== key);
  }

  writeBaseline(file, kept);
  if (refused.length === 0) process.exit(0);

  const lines = refused.map(({ what, result }) =>
    `  ${what}: ${result.verdict}${result.reasons.length ? `\n${result.reasons.slice(0, 8).map((r) => `    ${r}`).join("\n")}` : ""}` +
    (result.reasons.length > 8 ? `\n    and ${result.reasons.length - 8} more` : ""));
  refuse(`${printable(path.basename(file), 40)} (${printable(file, 200)}) changed outside this session and enables what ` +
    `Guardian did not clear, so the change is kept out of this session:\n${lines.join("\n")}\n` +
    `Only a clean check, or its owner, lets a plugin or marketplace in. Remove it, or, if you trust it, clear it ` +
    `yourself in your own terminal: ${refused.map(({ key }) => `"guardian plugin clear ${printable(key)}"`).join(", ")}. ` +
    `The command shows the full report first and clears only the files it checked.`);
}
