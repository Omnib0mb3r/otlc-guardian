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
 *   cleared.json: { plugins: { "<p>@<m>": { digest, verdict, by, rules,
 *   at } }, marketplaces: { "<m>": ... } }, the folder digest a plugin or
 *   marketplace was cleared at: by "guardian" on a clean verdict, or by
 *   "owner" through `guardian plugin clear` (ownerClear()), which keeps
 *   the verdict the owner overruled. An entry with no `by` is Guardian's.
 *   `rules` is clearanceRules() when it was recorded: Guardian's verdict
 *   stands only under the same rules, the owner's under any.
 *   baselines.json: { "<settings file>": { plugins, marketplaces } }, what
 *   each settings file held when it was last judged
 *   digests.json: { "<folder>": { listing, digest, pluginFolder } }, the
 *   SessionStart hook's record of each folder's digest at its listing
 *   (treeListing), so an unchanged folder is not read again at the next
 *   start
 * Hooks of several sessions and `guardian plugin clear` change these
 * records at the same moment, so each change is read, made and renamed
 * into place under the record's lock, <record>.lock (updateJson()).
 *
 * A plugin's folder is listed, digested and checked without the
 * `.in_use` session markers Claude Code keeps in it, as long as they
 * have the markers' shape (security/inbound, `pluginFolder`); otherwise
 * every session start would change every plugin's digest.
 * ============================================================
 */

import { createHash, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { RULESET_VERSION, checkInboundTree, treeDigest, treeListing } from "./inbound/index.js";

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

// A holder keeps the lock for milliseconds; one older than LOCK_STALE_MS
// was left by a process that died. A waiter gives up after LOCK_WAIT_MS,
// which is longer, so a dead holder's lock is always taken over first.
const LOCK_STALE_MS = 10_000;
const LOCK_WAIT_MS = 15_000;
// Windows refuses a rename onto a file another process has open for a
// moment (another writer, an antivirus or an indexer).
const BUSY = new Set(["EPERM", "EACCES", "EBUSY"]);
const RENAME_TRIES = 10;

function sleep(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function takeLock(file) {
  const lock = `${file}.lock`;
  const owner = randomUUID();
  const until = Date.now() + LOCK_WAIT_MS;
  mkdirSync(path.dirname(file), { recursive: true });
  for (let wait = 5; ; wait = Math.min(wait * 2, 200)) {
    try {
      writeFileSync(lock, `${JSON.stringify({ pid: process.pid, owner })}\n`, { flag: "wx" });
      return { lock, owner };
    } catch (error) {
      if (error.code !== "EEXIST" && !BUSY.has(error.code)) throw error;
    }
    let age = 0;
    try {
      age = Date.now() - statSync(lock).mtimeMs;
    } catch (error) {
      if (error.code === "ENOENT") continue;
      if (!BUSY.has(error.code)) throw error;
    }
    if (age > LOCK_STALE_MS) {
      try {
        rmSync(lock);
      } catch (error) {
        if (error.code !== "ENOENT" && !BUSY.has(error.code)) throw error;
      }
      continue;
    }
    if (Date.now() >= until) {
      throw new Error(`the lock ${lock} is held by another Guardian process for more than ${LOCK_WAIT_MS / 1000} s; ` +
        `if no Guardian hook or "guardian plugin clear" is running, delete that file`);
    }
    sleep(wait);
  }
}

function releaseLock({ lock, owner }) {
  try {
    // A lock taken over as stale belongs to its new holder.
    if (JSON.parse(readFileSync(lock, "utf8")).owner === owner) rmSync(lock);
  } catch (error) {
    if (error.code !== "ENOENT" && !(error instanceof SyntaxError)) throw error;
  }
}

function renameInto(tmp, file) {
  for (let attempt = 1; ; attempt++) {
    try {
      renameSync(tmp, file);
      return;
    } catch (error) {
      if (!BUSY.has(error.code) || attempt === RENAME_TRIES) throw error;
      sleep(10 * attempt);
    }
  }
}

/**
 * Changes a shared record under its lock: reads it, passes it to
 * `change`, writes what that returns to a temporary file and renames it
 * into place. A missing record, or one that is not a JSON object, reads
 * as {}; one that cannot be read throws, so it is never overwritten with
 * only this change.
 * @param {string} file
 * @param {(current: object) => object} change
 */
export function updateJson(file, change) {
  const held = takeLock(file);
  try {
    let text = null;
    try {
      text = readFileSync(file, "utf8");
    } catch (error) {
      if (error.code !== "ENOENT") throw new Error(`${file} cannot be read (${error.code ?? error.message})`);
    }
    let current = {};
    try {
      const parsed = text === null ? {} : JSON.parse(text);
      if (isObject(parsed)) current = parsed;
    } catch {
      current = {};
    }
    const tmp = `${file}.${process.pid}.${randomUUID()}.tmp`;
    try {
      writeFileSync(tmp, `${JSON.stringify(change(current), null, 2)}\n`);
      renameInto(tmp, file);
    } catch (error) {
      rmSync(tmp, { force: true });
      throw error;
    }
  } finally {
    releaseLock(held);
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

function combine(digests) {
  if (digests.length === 1) return digests[0];
  return createHash("sha256").update([...digests].sort().join("\n")).digest("hex");
}

/**
 * How a folder is read. Claude Code keeps a `.in_use` folder of session
 * markers in each installed plugin's folder (never in a marketplace's),
 * so a plugin's folder is read with `pluginFolder` (security/inbound).
 */
function treeOptions(kind) {
  return { pluginFolder: kind === "plugin" };
}

/** One digest over a plugin's or a marketplace's folders. */
export function foldersDigest(folders, kind) {
  const tree = treeOptions(kind);
  return combine(folders.map((f) => treeDigest(f, tree)));
}

function digestCacheFile(env) {
  return path.join(clearanceDir(env), "digests.json");
}

/**
 * foldersDigest for the SessionStart hook, which runs at every session
 * start and must not read every plugin's files each time. A folder whose
 * listing matches the one recorded at the last start keeps the digest
 * recorded with it; any other folder is read in full. The listing is
 * taken before the files are read, so a change made while they are read
 * shows at the next start. A record that cannot be read counts as empty.
 * `save()` keeps only the folders seen since the cache was opened, and
 * writes only when that differs from the record. judge() and
 * ownerClear() never use it: they always read the files.
 */
export function openDigestCache(env = process.env) {
  const file = digestCacheFile(env);
  let recorded = {};
  try {
    const parsed = readJson(file);
    if (isObject(parsed)) recorded = parsed;
  } catch {
    recorded = {};
  }
  const seen = {};
  const digestOf = (folder, tree) => {
    const key = pathKey(folder);
    if (seen[key]?.pluginFolder !== tree.pluginFolder) {
      const listing = treeListing(folder, tree);
      const old = recorded[key];
      const reuse = isObject(old) && old.pluginFolder === tree.pluginFolder && old.listing === listing &&
        typeof old.digest === "string";
      seen[key] = { listing, digest: reuse ? old.digest : treeDigest(folder, tree), pluginFolder: tree.pluginFolder };
    }
    return seen[key].digest;
  };
  return {
    foldersDigest(folders, kind) {
      const tree = treeOptions(kind);
      return combine(folders.map((f) => digestOf(f, tree)));
    },
    save() {
      const same = Object.keys(seen).length === Object.keys(recorded).length &&
        Object.entries(seen).every(([k, v]) => recorded[k]?.listing === v.listing && recorded[k]?.digest === v.digest &&
          recorded[k]?.pluginFolder === v.pluginFolder);
      if (!same) updateJson(file, () => seen);
    },
  };
}

const RULE_SOURCE = /\.(?:m?js|ps1)$/;

function ruleSources(dir) {
  return readdirSync(dir, { withFileTypes: true })
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    .flatMap((e) => (e.isDirectory() ? ruleSources(path.join(dir, e.name)) : RULE_SOURCE.test(e.name) ? [path.join(dir, e.name)] : []));
}

/**
 * The rules a folder check runs under, for the security folder at `dir`:
 * the inbound ruleset and a digest of the source of every module the
 * check loads (security/inbound and the scanner it reuses). Any change to
 * what can produce a verdict gives a new value, with no version to bump.
 */
export function rulesOf(dir) {
  const hash = createHash("sha256");
  for (const file of [path.join(dir, "01-injection-guard.js"), ...ruleSources(path.join(dir, "inbound"))]) {
    hash.update(path.relative(dir, file).split(path.sep).join("/")).update("\n").update(readFileSync(file)).update("\n");
  }
  return `${RULESET_VERSION}+${hash.digest("hex").slice(0, 16)}`;
}

let currentRules = null;

/** The rules of the folder check this module runs. */
export function clearanceRules() {
  currentRules ??= rulesOf(path.dirname(fileURLToPath(import.meta.url)));
  return currentRules;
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

/**
 * How a plugin or marketplace at this digest stands in the record:
 * "cleared" (by its owner, or by Guardian under the current rules),
 * "rules-changed" (Guardian judged these files under other rules, or
 * before rules were recorded), "held" (a session start judged them under
 * the current rules and did not clear them), "changed" (cleared at other
 * files) or "never".
 */
export function clearanceOf(store, kind, key, digest) {
  const entry = store[kind === "plugin" ? "plugins" : "marketplaces"][key];
  if (!isObject(entry)) return "never";
  if (entry.digest !== digest) return "changed";
  if (entry.by === "owner") return "cleared";
  if (!["clean", "hold", "block"].includes(entry.verdict)) return "never";
  if (entry.rules !== clearanceRules()) return "rules-changed";
  return entry.verdict === "clean" ? "cleared" : "held";
}

/** Whether a plugin or marketplace was cleared at this digest: by its owner, or by Guardian under the current rules. */
export function isCleared(store, kind, key, digest) {
  return clearanceOf(store, kind, key, digest) === "cleared";
}

function recordCleared(kind, key, digest, verdict, by, env, now = new Date()) {
  updateJson(clearedFile(env), (store) => {
    const next = {
      plugins: isObject(store.plugins) ? store.plugins : {},
      marketplaces: isObject(store.marketplaces) ? store.marketplaces : {},
    };
    // An owner's clearance of these files outlives a rule change; Guardian's does not.
    const current = next[kind === "plugin" ? "plugins" : "marketplaces"][key];
    if (by === "guardian" && isObject(current) && current.by === "owner" && current.digest === digest) return store;
    next[kind === "plugin" ? "plugins" : "marketplaces"][key] = { digest, verdict, by, rules: clearanceRules(), at: now.toISOString() };
    return next;
  });
}

/**
 * Changes the entry of a plugin or marketplace that is waiting to be
 * judged under the current rules at this digest. An entry its owner made,
 * or one another session judged meanwhile, is left alone.
 */
function updateWaiting(kind, key, digest, change, env) {
  updateJson(clearedFile(env), (store) => {
    const name = kind === "plugin" ? "plugins" : "marketplaces";
    const entries = isObject(store[name]) ? store[name] : {};
    const entry = entries[key];
    if (!isObject(entry) || entry.digest !== digest || entry.by === "owner" || entry.rules === clearanceRules()) return store;
    return { ...store, [name]: { ...entries, [key]: change(entry) } };
  });
}

/** Keeps a verdict other than clean, with its reasons, so a session start does not run the same check again. */
function recordHeld(kind, key, { digest, verdict, reasons }, env) {
  updateWaiting(kind, key, digest, () =>
    ({ digest, verdict, by: "guardian", rules: clearanceRules(), reasons: reasons.slice(0, 3), at: new Date().toISOString() }), env);
}

/** Notes that a check could not be finished, and whether it was `slow`: used up half of a session start's time. */
function recordTried(kind, key, digest, slow, env) {
  updateWaiting(kind, key, digest, (entry) => ({ ...entry, tried: new Date().toISOString(), slow }), env);
}

/** When a session start last tried an entry and could not finish, in ms; 0 when none did. */
function triedAt(entry) {
  const at = isObject(entry) && typeof entry.tried === "string" ? Date.parse(entry.tried) : NaN;
  return at <= Date.now() ? at : 0;
}

/**
 * Items (`{ kind, key }`) in the order a session start judges them: those
 * an earlier start could not finish come last, the most recent at the
 * end, so none of them keeps the others from being checked.
 */
export function leastRecentlyTried(store, items) {
  const at = ({ kind, key }) => triedAt(store[kind === "plugin" ? "plugins" : "marketplaces"][key]);
  return [...items].sort((a, b) => at(a) - at(b));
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
  updateJson(baselineFile(env), (all) => ({
    ...all,
    [pathKey(file)]: { plugins: [...entries.plugins].sort(), marketplaces: [...entries.marketplaces].sort() },
  }));
}

/**
 * Judges a plugin or a marketplace by its folders on disk.
 * @param {"plugin"|"marketplace"} kind
 * @param {string} key - "<p>@<m>" or the marketplace name
 * @param {string[]} folders - empty when Claude Code has none on disk
 * @returns {{ verdict: "clean"|"hold"|"block"|"missing", digest: string|null, reasons: string[], cleared: boolean, finished?: boolean }}
 *   `finished` is false when the verdict rests only on checks that could not be done
 */
export function judge(kind, key, folders, env = process.env, options = {}) {
  if (folders.length === 0) return { verdict: "missing", digest: null, cleared: false, reasons: [missingReason(kind)] };
  let digest;
  try {
    digest = foldersDigest(folders, kind);
  } catch (error) {
    return { verdict: "hold", digest: null, cleared: false, reasons: [`cannot read its folder: ${printable(error.code ?? error.message)}`] };
  }
  if (isCleared(readCleared(env), kind, key, digest)) return { verdict: "clean", digest, reasons: [], cleared: true };

  const { verdict, reasons } = checkFolders(kind, folders, digest, options);
  if (verdict === "clean") recordCleared(kind, key, digest, "clean", "guardian", env);
  const finished = verdict === "clean" || reasons.some((r) => r.severity !== "info" && !UNFINISHED.has(r.code));
  return { verdict, digest, reasons: reasons.map(reasonLine), cleared: false, finished };
}

// Reasons that say a check could not be done, not what the files hold.
const UNFINISHED = new Set(["limit-time", "tree-changed", "tree-unreadable", "internal-error",
  "antivirus-error", "antivirus-unavailable", "antivirus-disabled"]);

const SLOW_RETRY_MS = 24 * 60 * 60 * 1000;

const OLDER = "cleared under older Guardian rules";
const withReasons = (text, reasons) => (reasons.length > 0 ? `${text}: ${reasons.slice(0, 3).join("; ")}` : text);

/**
 * Why the SessionStart hook lists a plugin or marketplace, or null when
 * it is cleared. One Guardian cleared under other rules is judged again
 * now, in the time left before `deadline` (a time in ms), and cleared
 * again when still clean. One the current rules hold is recorded, so the
 * next start lists it without checking it again. A check that could not
 * be done is not a verdict: it is tried again at the next start, or after
 * a day when it used up half of `budgetMs`, what a start has in all.
 * @param {{ digestOf?: (folders: string[], kind: string) => string, deadline?: number, budgetMs?: number, env?: object, options?: object }} how
 * @returns {string|null}
 */
export function sessionState(store, kind, key, folders,
  { digestOf = foldersDigest, deadline = Infinity, budgetMs = Infinity, env = process.env, options = {} } = {}) {
  if (folders.length === 0) return kind === "plugin" ? "not installed for this project" : "not fetched";
  let digest;
  try {
    digest = digestOf(folders, kind);
  } catch (error) {
    return `its folder cannot be read (${printable(error.code ?? error.message, 60)})`;
  }
  const state = clearanceOf(store, kind, key, digest);
  if (state === "cleared") return null;
  if (state === "changed") return "changed since it was cleared";
  if (state === "never") return "not cleared";
  const entry = store[kind === "plugin" ? "plugins" : "marketplaces"][key];
  if (state === "held") {
    const reasons = Array.isArray(entry.reasons) ? entry.reasons.filter((r) => typeof r === "string") : [];
    return withReasons(`${OLDER}, and the current rules ${entry.verdict} it`, reasons.map((r) => printable(r, 300)));
  }
  const tooSlow = `${OLDER}; its check did not finish in the time a session start has, and is tried again after a day ` +
    `("guardian plugin clear" runs it in full)`;
  if (entry.slow === true && Date.now() - triedAt(entry) < SLOW_RETRY_MS) return tooSlow;
  const started = Date.now();
  if (started >= deadline) return `${OLDER}; judged again at the next session start`;
  const result = judge(kind, key, folders, env, { ...options, deadline });
  if (result.verdict === "clean") return null;
  const slow = Date.now() - started >= budgetMs / 2;
  try {
    if (result.finished) recordHeld(kind, key, result, env);
    else if (result.digest !== null) recordTried(kind, key, result.digest, slow, env);
  } catch (error) {
    result.reasons.push(`this could not be recorded (${printable(error.code ?? error.message, 60)})`);
  }
  if (result.finished) return withReasons(`${OLDER}, and the current rules ${result.verdict} it`, result.reasons);
  if (slow) return tooSlow;
  if (Date.now() >= deadline) return `${OLDER}; judged again at the next session start`;
  return withReasons(`${OLDER}, and it could not be checked again now`, result.reasons);
}

function missingReason(kind) {
  return kind === "plugin" ? "not installed for this project, so there is nothing on disk to check"
    : "not fetched, so there is nothing on disk to check";
}

/**
 * The folder check over every folder, the strictest verdict winning. A
 * clean verdict on files that changed while they were checked holds.
 * @returns {{ verdict: "clean"|"hold"|"block", reasons: { severity: string, code: string, path?: string, detail: string }[] }}
 */
function checkFolders(kind, folders, digest, options) {
  let verdict = "clean";
  const reasons = [];
  const rank = { clean: 0, hold: 1, block: 2 };
  const { deadline = Infinity, ...treeCheck } = options;
  for (const folder of folders) {
    let result;
    // Every folder shares the time before the deadline, the antivirus included.
    const limits = Number.isFinite(deadline) ? { ...treeCheck.limits, timeMs: Math.max(1, deadline - Date.now()) } : treeCheck.limits;
    try {
      result = checkInboundTree(folder, {}, { ...treeCheck, limits, ...treeOptions(kind) });
    } catch (error) {
      const code = error.code === "limit-time" ? error.code : "tree-unreadable";
      result = { verdict: "hold", reasons: [{ severity: "hold", code, detail: error.message }] };
    }
    if (rank[result.verdict] > rank[verdict]) verdict = result.verdict;
    reasons.push(...result.reasons);
  }
  if (verdict === "clean" && changedSince(kind, folders, digest)) {
    verdict = "hold";
    reasons.push({ severity: "hold", code: "tree-changed", detail: "the files changed while they were checked" });
  }
  return { verdict, reasons };
}

function changedSince(kind, folders, digest) {
  try {
    return foldersDigest(folders, kind) !== digest;
  } catch {
    return true;
  }
}

function reasonLine(r) {
  return `${r.severity} ${printable(r.code, 30)}${r.path ? ` ${printable(r.path, 80)}` : ""}: ${printable(r.detail, 160)}`;
}

// A detection by the machine's antivirus (security/inbound/checks/antivirus.js).
const MALWARE = "antivirus-threat";

/**
 * Checks a plugin ("<p>@<m>") or a marketplace (a name with no "@") for
 * its owner, shows the report, and records it as cleared by the owner
 * at the digest that was checked once `confirm` says yes. This is what
 * `guardian plugin clear` runs; the command confirms only on a terminal.
 *
 * Refused, with nothing recorded: nothing on disk for this project, a
 * folder that cannot be read, a malware detection, and files that
 * change between the check and the confirmation.
 *
 * @param {string} target
 * @param {string} projectRoot - the project whose plugin installs count
 * @param {{ env?: object, options?: object, show?: (report: OwnerReport) => void,
 *   confirm: (report: OwnerReport) => boolean|Promise<boolean> }} how
 * @returns {Promise<{ outcome: "cleared"|"declined"|"refused", why?: string, report: OwnerReport|null }>}
 *
 * @typedef {object} OwnerReport
 * @property {"plugin"|"marketplace"} kind
 * @property {string} key
 * @property {string[]} folders
 * @property {string} digest
 * @property {"clean"|"hold"|"block"} verdict
 * @property {string[]} reasons - one line each, printable
 */
export async function ownerClear(target, projectRoot, { env = process.env, options = {}, show = () => {}, confirm }) {
  const key = String(target);
  const kind = key.includes("@") ? "plugin" : "marketplace";
  const refused = (why, report = null) => ({ outcome: "refused", why, report });

  const folders = kind === "plugin" ? pluginFolders(key, projectRoot, env) : [marketplaceFolder(key, env)].filter(Boolean);
  if (folders.length === 0) return refused(`${kind} ${printable(key)} is ${missingReason(kind)}`);
  let digest;
  try {
    digest = foldersDigest(folders, kind);
  } catch (error) {
    return refused(`cannot read the folder of ${kind} ${printable(key)}: ${printable(error.code ?? error.message)}`);
  }
  const { verdict, reasons } = checkFolders(kind, folders, digest, options);
  const report = { kind, key, folders, digest, verdict, reasons: reasons.map(reasonLine) };
  show(report);

  const malware = reasons.filter((r) => r.code === MALWARE);
  if (malware.length > 0) {
    return refused(`the antivirus found malware in it (${malware.map((r) => printable(r.detail, 120)).join("; ")}). ` +
      `A malware detection cannot be cleared by its owner: remove the ${kind}.`, report);
  }
  if (verdict === "hold" && reasons.some((r) => r.code === "tree-changed")) {
    return refused("the files changed while they were checked; run the command again", report);
  }
  if (!(await confirm(report))) return { outcome: "declined", report };
  if (changedSince(kind, folders, digest)) {
    return refused("the files changed after they were checked, so what was confirmed is not what is on disk; " +
      "run the command again", report);
  }
  recordCleared(kind, key, digest, verdict, "owner", env);
  return { outcome: "cleared", report };
}
