#!/usr/bin/env node
/**
 * ============================================================
 * OTLC GUARDIAN - UserPromptSubmit hook: refusals the session missed
 * // claude hooks · onthelevelconcepts.com
 * Version: 1.5.0
 * ============================================================
 *
 * Claude Code shows nothing when the ConfigChange hook keeps a settings
 * change out of a session. That hook leaves a notice per refusal under
 * <config>/otlc-guardian/notices/<session_id>/; at the session's next
 * prompt this hook shows them, to the user (systemMessage) and the model
 * (additionalContext), and removes the notices it read. A notice still
 * in its temporary file is left for the prompt after.
 *
 * It runs on every prompt, so with no notice for the session it exits
 * after one folder check, having loaded only Node's built-in modules.
 * It never blocks a prompt.
 * ============================================================
 */

import { existsSync, readdirSync, readFileSync, rmdirSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";

const TAG = "[OTLC GUARDIAN]";
const SESSION_ID = /^[A-Za-z0-9-]{1,128}$/;
const MAX_ITEMS = 20;

let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => (input += chunk));
process.stdin.on("end", () => {
  let sessionId;
  try {
    sessionId = JSON.parse(input)?.session_id;
  } catch {
    // Without the event there is no session to show a notice to.
    process.exit(0);
  }
  if (typeof sessionId !== "string" || !SESSION_ID.test(sessionId)) process.exit(0);
  const config = process.env.CLAUDE_CONFIG_DIR ? path.resolve(process.env.CLAUDE_CONFIG_DIR) : path.join(os.homedir(), ".claude");
  const dir = path.join(config, "otlc-guardian", "notices", sessionId);
  if (!existsSync(dir)) process.exit(0);
  show(dir);
});

/** Kept to printable characters, with nothing that could act as markup, and cut short. */
function printable(value, max = 160) {
  const s = String(value ?? "").replace(/[^\x20-\x7E]/g, "?").replace(/[<>[\]{}`]/g, "");
  return s.length > max ? `${s.slice(0, max - 3)}...` : s;
}

function show(dir) {
  const items = [];
  const notes = [];
  let names = [];
  try {
    names = readdirSync(dir).filter((n) => n.endsWith(".json")).sort();
  } catch (error) {
    notes.push(`its notices could not be read (${printable(error.code ?? error.message, 60)})`);
  }
  for (const name of names) {
    const file = path.join(dir, name);
    try {
      items.push(...lines(JSON.parse(readFileSync(file, "utf8"))));
    } catch (error) {
      items.push(`a refusal whose notice could not be read (${printable(error.code ?? error.message, 60)})`);
    }
    try {
      rmSync(file, { force: true });
    } catch (error) {
      notes.push(`a notice could not be removed and may show again (${printable(error.code ?? error.message, 60)})`);
    }
  }
  try {
    rmdirSync(dir);
  } catch (error) {
    // A notice still being written, or written since the folder was read, keeps it.
    if (error.code !== "ENOTEMPTY" && error.code !== "EEXIST" && error.code !== "ENOENT") {
      notes.push(`the notice folder could not be removed (${printable(error.code ?? error.message, 60)})`);
    }
  }
  if (items.length === 0 && notes.length === 0) process.exit(0);

  const shown = items.slice(0, MAX_ITEMS);
  const parts = [];
  if (items.length > 0) {
    parts.push(`${TAG} Guardian kept ${items.length === 1 ? "a plugin settings change" : "plugin settings changes"} out of ` +
      `this session since your last prompt:\n${shown.map((i) => `  - ${i}`).join("\n")}` +
      (items.length > shown.length ? `\n  - and ${items.length - shown.length} more` : "") +
      `\nWhat was kept out is not loaded in this session. To let a plugin or marketplace in, its owner checks and clears ` +
      `it in their own terminal with the command named; an agent never runs it.`);
  }
  if (notes.length > 0) parts.push(`${TAG} For this session, ${notes.join("; ")}.`);
  const text = parts.join("\n");
  process.stdout.write(`${JSON.stringify({
    systemMessage: text,
    hookSpecificOutput: { hookEventName: "UserPromptSubmit", additionalContext: text },
  })}\n`);
  process.exit(0);
}

function lines(notice) {
  const where = notice?.file ? ` (${printable(notice.file, 200)})` : "";
  if (Array.isArray(notice?.refused)) {
    return notice.refused.map((r) =>
      `${r?.kind === "marketplace" ? "marketplace" : "plugin"} ${printable(r?.key, 80)}: ${printable(r?.verdict, 20)}, ` +
      `in a change to${where || " a settings file"}; to let it in: "guardian plugin clear ${printable(r?.key, 80)}"`);
  }
  return [`a change to${where || " a settings file"}: ${printable(notice?.problem, 300)}`];
}
