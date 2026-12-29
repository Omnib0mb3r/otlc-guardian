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
 * A plugin enabled (enabledPlugins), or a marketplace added or changed
 * (extraKnownMarketplaces), since the file was last judged is checked
 * with Guardian's folder check (security/inbound) on what Claude Code
 * put on disk for it, and so is one refused before that is still there.
 * All of them share JUDGE_BUDGET_MS, and one not finished in it is
 * refused. Only a clean verdict, or its owner's clearance at
 * the same digest (guardian plugin clear), lets the change through; a
 * clean verdict is recorded at the folder's digest. A block, a hold, a plugin that
 * is not installed for this project and a marketplace that was not
 * fetched all exit 2, naming it and why. A settings file that cannot be
 * read exits 2. Managed policy settings and skill changes are not
 * judged.
 *
 * Claude Code shows nothing of a blocked change in the session, so each
 * refusal is also written as a notice for the session's next prompt
 * (prompt-notice.mjs): one file per refusal under
 * <config>/otlc-guardian/notices/<session_id>/, written to a temporary
 * name and renamed into place, so refusals made at the same moment never
 * overwrite each other. Session folders untouched for 7 days are dropped
 * when a notice is written.
 *
 * Not seen: a `/plugin install` typed in the session fires no hook at
 * all. The SessionStart hook lists such a plugin at the next start.
 * ============================================================
 */

import { randomUUID } from "node:crypto";
import { mkdirSync, readdirSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { Worker, isMainThread, parentPort, workerData } from "node:worker_threads";

const TAG = "[OTLC GUARDIAN]";
const JUDGED_SOURCES = new Set(["user_settings", "project_settings", "local_settings"]);
const SESSION_ID = /^[A-Za-z0-9-]{1,128}$/;
const NOTICE_KEEP_MS = 7 * 24 * 60 * 60 * 1000;
// Time for everything one change is judged on. Claude Code kills the hook
// at its registered 90 s, and lets the change in when it does.
const JUDGE_BUDGET_MS = 60_000;
// A check looks at the time between steps, so one step that never ends
// would outlast the budget. The change is judged in a worker thread, and
// past this time the hook refuses it without waiting for the worker.
const HARD_LIMIT_MS = 75_000;

const FROM_ELSEWHERE = { verdict: "missing",
  reasons: ["what is on disk for it came from another source than the settings name now, so there is nothing to check until Claude Code " +
    "fetches it; clearing it does not help before that"] };

let sessionId = null;

function noticesDir() {
  const config = process.env.CLAUDE_CONFIG_DIR ? path.resolve(process.env.CLAUDE_CONFIG_DIR) : path.join(os.homedir(), ".claude");
  return path.join(config, "otlc-guardian", "notices");
}

/**
 * Leaves a notice of this refusal for the session's next prompt. A notice
 * that cannot be written is said on stderr with the refusal; the change
 * is kept out either way.
 * @param {{ file: string|null, refused?: { kind: string, key: string, verdict: string }[], problem?: string }} notice
 * @returns {string} what to add to the refusal when the notice failed, else ""
 */
function leaveNotice(notice) {
  if (!sessionId) return " The event named no session, so the session will not be told of this refusal.";
  const root = noticesDir();
  try {
    pruneNotices(root);
    const dir = path.join(root, sessionId);
    const name = `${Date.now()}-${randomUUID()}.json`;
    const tmp = path.join(dir, `${name}.tmp`);
    const text = `${JSON.stringify({ at: new Date().toISOString(), ...notice })}\n`;
    // The prompt hook removes the session folder once it is empty, so it
    // can vanish between the mkdir and the write: make it again.
    for (let attempt = 1; ; attempt++) {
      try {
        mkdirSync(dir, { recursive: true });
        writeFileSync(tmp, text, { flag: "wx" });
        break;
      } catch (error) {
        if (error.code !== "ENOENT" || attempt === 3) throw error;
      }
    }
    try {
      renameSync(tmp, path.join(dir, name));
    } catch (error) {
      rmSync(tmp, { force: true });
      throw error;
    }
    return "";
  } catch (error) {
    return ` The notice for the session could not be written (${String(error?.code ?? error?.message ?? error).slice(0, 60)}), ` +
      `so the session will not show this refusal.`;
  }
}

function pruneNotices(root) {
  let entries;
  try {
    entries = readdirSync(root, { withFileTypes: true });
  } catch (error) {
    if (error.code === "ENOENT") return;
    throw error;
  }
  const cutoff = Date.now() - NOTICE_KEEP_MS;
  for (const entry of entries) {
    if (!entry.isDirectory() || entry.name === sessionId) continue;
    const dir = path.join(root, entry.name);
    try {
      if (statSync(dir).mtimeMs < cutoff) rmSync(dir, { recursive: true, force: true });
    } catch (error) {
      // Another hook pruned it, or its session's prompt emptied it, first.
      if (error.code !== "ENOENT") throw error;
    }
  }
}

function refuse(text, notice) {
  const failed = notice ? leaveNotice(notice) : "";
  end(2, `${TAG} ${text}${failed}\n`);
}

/** Ends the hook, from the worker by way of the main thread. */
function end(code, stderr = "") {
  if (isMainThread) process.stderr.write(stderr);
  else parentPort.postMessage({ code, stderr });
  process.exit(code);
}

if (isMainThread) {
  let input = "";
  process.stdin.setEncoding("utf8");
  process.stdin.on("data", (chunk) => (input += chunk));
  process.stdin.on("end", () => supervise(input));
} else await judgeChange(workerData);

/** Judges the change in a worker and ends as it does, or refuses at HARD_LIMIT_MS. */
function supervise(input) {
  const worker = new Worker(new URL(import.meta.url), { workerData: input });
  let failure = "its check ended with no answer";
  worker.on("message", ({ code, stderr }) => end(code, stderr));
  worker.on("error", (error) => (failure = String(error?.message ?? error)));
  worker.on("exit", () => judgeChange(input, failure));
  setTimeout(() => {
    worker.removeAllListeners("exit");
    worker.terminate();
    judgeChange(input, `its check did not finish in ${HARD_LIMIT_MS / 1000} s`);
  }, HARD_LIMIT_MS);
}

/** Reads the event and judges it; with `failure`, refuses all it adds, for that reason. */
async function judgeChange(input, failure = null) {
  let data;
  try {
    data = JSON.parse(input);
  } catch (error) {
    refuse(`config-change-guard could not read the settings change event (${String(error?.message ?? error).slice(0, 200)}), ` +
      `so it is kept out of the session.`);
  }
  if (typeof data?.session_id === "string" && SESSION_ID.test(data.session_id)) sessionId = data.session_id;
  if (!JUDGED_SOURCES.has(data?.source)) end(0);
  const file = typeof data.file_path === "string" && data.file_path ? data.file_path : null;

  let clearance;
  try {
    clearance = await import("../../security/plugin-clearance.js");
  } catch (error) {
    refuse(`config-change-guard cannot load security/plugin-clearance.js (${error?.message ?? error}), so this settings ` +
      `change cannot be checked for plugins and is kept out of the session. Repair Guardian with "guardian update".`,
    { file, problem: "Guardian could not load its plugin check, so the change was not checked. Repair Guardian with \"guardian update\"." });
  }
  try {
    main(data, file, clearance, failure);
  } catch (error) {
    const why = clearance.printable(error?.message ?? error, 200);
    refuse(`config-change-guard could not judge this settings change (${why}), so it is kept out of the session.`,
      { file, problem: `Guardian could not judge the change (${why}).` });
  }
}

function main(data, file, clearance, failure) {
  const { fetchedFromSource, marketplaceEntryDigest, marketplaceFolder, pluginFolders, printable, readBaseline, settingsEntries,
    writeBaseline } = clearance;
  const deadline = Date.now() + JUDGE_BUDGET_MS;
  if (!file) {
    const what = `a ${printable(data.source, 30)} change came with no file path`;
    refuse(`${what}, so it cannot be checked and is kept out of the session.`, { file: null, problem: `${what}, so it could not be checked.` });
  }
  const projectRoot = process.env.CLAUDE_PROJECT_DIR || (typeof data.cwd === "string" && data.cwd) || process.cwd();

  let now;
  try {
    now = settingsEntries(file);
  } catch (error) {
    const why = printable(error.message, 300);
    refuse(`${why}. Guardian cannot see which plugins it enables, so the change is kept out of the session.`,
      { file, problem: `${why}; Guardian cannot see which plugins it enables.` });
  }

  const before = readBaseline(file);
  const refused = [];
  // One that cannot be judged is refused by name, so the baseline keeps it out too.
  const judge = (kind, key, foldersOf, elsewhere = () => false) => {
    let result;
    try {
      if (failure) throw new Error(failure);
      result = elsewhere() ? FROM_ELSEWHERE : clearance.judge(kind, key, foldersOf(), process.env, { deadline });
    } catch (error) {
      result = { verdict: "hold", reasons: [`it could not be judged (${printable(error?.message ?? error, 200)})`] };
    }
    if (result.verdict !== "clean") refused.push({ kind, key, result });
  };

  for (const [name, entry] of now.marketplaces) {
    if (before?.marketplaces.includes(name) && before.sources.get(name) === marketplaceEntryDigest(entry)) continue;
    judge("marketplace", name, () => [marketplaceFolder(name)].filter(Boolean),
      () => marketplaceFolder(name) !== null && !fetchedFromSource(name, entry, projectRoot));
  }
  for (const key of now.plugins) {
    if (!before?.plugins.includes(key)) judge("plugin", key, () => pluginFolders(key, projectRoot));
  }

  const keysOf = (kind) => refused.filter((r) => r.kind === kind).map((r) => r.key);
  writeBaseline(file, now, { plugins: keysOf("plugin"), marketplaces: keysOf("marketplace") });
  if (refused.length === 0) end(0);

  const lines = refused.map(({ kind, key, result }) =>
    `  the ${kind} ${printable(key)}: ${result.verdict}${result.reasons.length ? `\n${result.reasons.slice(0, 8).map((r) => `    ${r}`).join("\n")}` : ""}` +
    (result.reasons.length > 8 ? `\n    and ${result.reasons.length - 8} more` : ""));
  refuse(`${printable(path.basename(file), 40)} (${printable(file, 200)}) changed outside this session and enables what ` +
    `Guardian did not clear, so the change is kept out of this session:\n${lines.join("\n")}\n` +
    `Only a clean check, or its owner, lets a plugin or marketplace in. Remove it, or, if you trust it, clear it ` +
    `yourself in your own terminal: ${refused.map(({ key }) => `"guardian plugin clear ${printable(key)}"`).join(", ")}. ` +
    `The command shows the full report first and clears only the files it checked.`,
  { file, refused: refused.map(({ kind, key, result }) => ({ kind, key, verdict: result.verdict })) });
}
