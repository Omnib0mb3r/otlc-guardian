/**
 * ============================================================
 * OTLC GUARDIAN - Plugin clearance
 * // security · onthelevelconcepts.com
 * Version: 1.5.0
 * ============================================================
 *
 * What Claude Code has on disk for plugins, and what Guardian has
 * cleared. Read by the ConfigChange hook (which judges a plugin or
 * marketplace when a settings file enables or adds one) and the
 * SessionStart hook (which lists any enabled one that was never cleared
 * at its current files).
 *
 * Claude Code's files, under its config folder (CLAUDE_CONFIG_DIR, else
 * ~/.claude):
 *   settings.json, and the project's .claude/settings.json and
 *   .claude/settings.local.json: enabledPlugins { "<p>@<m>": true },
 *   extraKnownMarketplaces { "<m>": { source } }
 *   plugins/installed_plugins.json: { plugins: { "<p>@<m>": [{ scope,
 *   installPath, projectPath? }] } }; a user-scope entry counts for every
 *   project, any other only for its projectPath
 *   plugins/known_marketplaces.json: { "<m>": { source, installLocation } }
 *
 * Guardian's own, under <config>/otlc-guardian/:
 *   cleared.json: { plugins: { "<p>@<m>": { digest, verdict, at } },
 *   marketplaces: { "<m>": ... } }, the folder digest a clean verdict was
 *   given at
 *   baselines.json: { "<settings file>": { plugins, marketplaces } }, what
 *   each settings file held when it was last judged
 * Both are written whole to a temporary file and renamed into place.
 * ============================================================
 */

import { createHash, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";

import { checkInboundTree, treeDigest } from "./inbound/index.js";

const CASE_INSENSITIVE = process.platform === "win32" || process.platform === "darwin";

/** Claude Code's config folder. */
export function claudeConfigDir(env = process.env) {
  return env.CLAUDE_CONFIG_DIR ? path.resolve(env.CLAUDE_CONFIG_DIR) : path.join(os.homedir(), ".claude");
}

/** The folder Guardian keeps its plugin records in. */
export function clearanceDir(env = process.env) {
  return path.join(claudeConfigDir(env), "otlc-guardian");
}

/** The three settings files that can enable a plugin, by ConfigChange source. */
export function settingsFiles(projectRoot, env = process.env) {
  return {
    user_settings: path.join(claudeConfigDir(env), "settings.json"),
    project_settings: path.join(projectRoot, ".claude", "settings.json"),
    local_settings: path.join(projectRoot, ".claude", "settings.local.json"),
  };
}

/** A path as a key: resolved, forward slashes, folded where the file system folds names. */
export function pathKey(p) {
  const resolved = path.resolve(p).replace(/\\/g, "/");
  return CASE_INSENSITIVE ? resolved.toLowerCase() : resolved;
}

/**
 * Text from a settings file or a plugin folder is shown to the user and
 * to the model, so it is kept to printable characters, stripped of
 * anything that could act as markup, and cut short.
 */
export function printable(text, max = 80) {
  const s = String(text).replace(/[^\x20-\x7E]/g, "?").replace(/[<>[\]{}`]/g, "");
  return s.length > max ? `${s.slice(0, max - 3)}...` : s;
}

function readJson(file) {
  return JSON.parse(readFileSync(file, "utf8"));
}

function isObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function writeJsonAtomic(file, value) {
  mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.${randomUUID()}.tmp`;
  try {
    writeFileSync(tmp, `${JSON.stringify(value, null, 2)}\n`);
    renameSync(tmp, file);
  } catch (error) {
    rmSync(tmp, { force: true });
    throw error;
  }
}

/**
 * The plugins a settings file enables and the marketplaces it adds.
 * @throws {Error} when the file cannot be read or is not a JSON object
 */
export function settingsEntries(file) {
  let parsed;
  try {
    parsed = readJson(file);
  } catch (error) {
    throw new Error(`cannot read ${file}: ${error.code ?? error.message}`);
  }
  if (!isObject(parsed)) throw new Error(`cannot read ${file}: not a JSON object`);
  const enabled = isObject(parsed.enabledPlugins) ? parsed.enabledPlugins : {};
  const markets = isObject(parsed.extraKnownMarketplaces) ? parsed.extraKnownMarketplaces : {};
  return {
    plugins: Object.keys(enabled).filter((key) => enabled[key] !== false && enabled[key] !== null),
    marketplaces: Object.keys(markets),
  };
}

function installedPlugins(env) {
  const file = path.join(claudeConfigDir(env), "plugins", "installed_plugins.json");
  if (!existsSync(file)) return {};
  const parsed = readJson(file);
  return isObject(parsed?.plugins) ? parsed.plugins : {};
}

/** Claude Code's known marketplaces: name -> { installLocation }. */
export function knownMarketplaces(env = process.env) {
  const file = path.join(claudeConfigDir(env), "plugins", "known_marketplaces.json");
  if (!existsSync(file)) return {};
  const parsed = readJson(file);
  return isObject(parsed) ? parsed : {};
}

/** The folders a plugin is installed in for this project: user scope, or another scope for this project. */
export function pluginFolders(key, projectRoot, env = process.env) {
  const entries = installedPlugins(env)[key];
  if (!Array.isArray(entries)) return [];
  const here = pathKey(projectRoot);
  return [...new Set(entries
    .filter((e) => isObject(e) && typeof e.installPath === "string" &&
      (e.scope === "user" || (typeof e.projectPath === "string" && pathKey(e.projectPath) === here)))
    .map((e) => path.resolve(e.installPath)))];
}

/** The folder Claude Code fetched a marketplace into, or null. */
export function marketplaceFolder(name, env = process.env) {
  const entry = knownMarketplaces(env)[name];
  return isObject(entry) && typeof entry.installLocation === "string" ? path.resolve(entry.installLocation) : null;
}

/** One digest over a plugin's folders. */
export function foldersDigest(folders) {
  const digests = folders.map((f) => treeDigest(f));
  if (digests.length === 1) return digests[0];
  return createHash("sha256").update(digests.sort().join("\n")).digest("hex");
}

function clearedFile(env) {
  return path.join(clearanceDir(env), "cleared.json");
}

/** Guardian's record of what it cleared. A record that cannot be read counts as empty. */
export function readCleared(env = process.env) {
  try {
    const parsed = readJson(clearedFile(env));
    return {
      plugins: isObject(parsed?.plugins) ? parsed.plugins : {},
      marketplaces: isObject(parsed?.marketplaces) ? parsed.marketplaces : {},
    };
  } catch {
    return { plugins: {}, marketplaces: {} };
  }
}

/** Whether a plugin or marketplace was cleared at this digest. */
export function isCleared(store, kind, key, digest) {
  const entry = store[kind === "plugin" ? "plugins" : "marketplaces"][key];
  return isObject(entry) && entry.verdict === "clean" && entry.digest === digest;
}

export function recordCleared(kind, key, digest, env = process.env, now = new Date()) {
  const store = readCleared(env);
  store[kind === "plugin" ? "plugins" : "marketplaces"][key] = { digest, verdict: "clean", at: now.toISOString() };
  writeJsonAtomic(clearedFile(env), store);
}

function baselineFile(env) {
  return path.join(clearanceDir(env), "baselines.json");
}

function readBaselines(env) {
  try {
    const parsed = readJson(baselineFile(env));
    return isObject(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

/** What a settings file held when it was last judged, or null when it never was. */
export function readBaseline(file, env = process.env) {
  const entry = readBaselines(env)[pathKey(file)];
  if (!isObject(entry)) return null;
  const list = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === "string") : []);
  return { plugins: list(entry.plugins), marketplaces: list(entry.marketplaces) };
}

export function writeBaseline(file, entries, env = process.env) {
  const all = readBaselines(env);
  all[pathKey(file)] = { plugins: [...entries.plugins].sort(), marketplaces: [...entries.marketplaces].sort() };
  writeJsonAtomic(baselineFile(env), all);
}

/**
 * Judges a plugin or a marketplace by its folders on disk.
 * @param {"plugin"|"marketplace"} kind
 * @param {string} key - "<p>@<m>" or the marketplace name
 * @param {string[]} folders - empty when Claude Code has none on disk
 * @returns {{ verdict: "clean"|"hold"|"block"|"missing", digest: string|null, reasons: string[], cleared: boolean }}
 */
export function judge(kind, key, folders, env = process.env, options = {}) {
  if (folders.length === 0) {
    return { verdict: "missing", digest: null, cleared: false,
      reasons: [kind === "plugin" ? "not installed for this project, so there is nothing on disk to check"
        : "not fetched, so there is nothing on disk to check"] };
  }
  let digest;
  try {
    digest = foldersDigest(folders);
  } catch (error) {
    return { verdict: "hold", digest: null, cleared: false, reasons: [`cannot read its folder: ${printable(error.code ?? error.message)}`] };
  }
  if (isCleared(readCleared(env), kind, key, digest)) return { verdict: "clean", digest, reasons: [], cleared: true };

  let worst = "clean";
  const reasons = [];
  const rank = { clean: 0, hold: 1, block: 2 };
  for (const folder of folders) {
    let result;
    try {
      result = checkInboundTree(folder, {}, options);
    } catch (error) {
      result = { verdict: "hold", reasons: [{ severity: "hold", code: "tree-unreadable", message: error.message }] };
    }
    if (rank[result.verdict] > rank[worst]) worst = result.verdict;
    for (const r of result.reasons) {
      reasons.push(`${r.severity} ${printable(r.code, 30)}${r.path ? ` ${printable(r.path, 80)}` : ""}: ${printable(r.message, 160)}`);
    }
  }
  if (worst === "clean" && foldersDigest(folders) !== digest) {
    worst = "hold";
    reasons.push("hold tree-changed: the files changed while they were checked");
  }
  if (worst === "clean") recordCleared(kind, key, digest, env);
  return { verdict: worst, digest, reasons, cleared: false };
}
