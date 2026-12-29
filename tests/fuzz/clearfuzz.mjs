// Random sequences on the clearance record, against a model of what must hold.
// Run by hand, not part of npm test:
//   node tests/fuzz/clearfuzz.mjs [rounds] [seed]
// It reads the staged clearance module and scanner, copied to a temporary folder, with a
// stand-in antivirus and a temporary config folder. "problems 0" is the expected result.
import { fileURLToPath, pathToFileURL } from "node:url";
import { cpSync, mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, existsSync } from "node:fs";
import os from "node:os";
import path from "node:path";
const [, , rounds = "150", seed = "1"] = process.argv;
const ROOT = fileURLToPath(new URL("../../", import.meta.url));
const lab = mkdtempSync(path.join(os.tmpdir(), "clearfuzz-lab-"));
process.on("exit", () => rmSync(lab, { recursive: true, force: true }));
for (const name of ["plugin-clearance.js", "01-injection-guard.js"]) cpSync(path.join(ROOT, "staging", "security", name), path.join(lab, name));
for (const name of ["package.json", "inbound"]) cpSync(path.join(ROOT, "security", name), path.join(lab, name), { recursive: true });
const c = await import(pathToFileURL(path.join(lab, "plugin-clearance.js")).href);
let x = Number(seed) * 7919 + 17;
const rnd = (n) => { x = (x * 1664525 + 1013904223) % 4294967296; return Math.floor((x / 4294967296) * n); };
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
const problems = [];
let steps = 0;
for (let r = 0; r < Number(rounds); r++) {
  const home = mkdtempSync(path.join(os.tmpdir(), "clearfuzz-"));
  const env = { ...process.env, HOME: home, USERPROFILE: home, CLAUDE_CONFIG_DIR: path.join(home, "cfg") };
  const file = path.join(home, "cfg", "otlc-guardian", "cleared.json");
  const dir = path.join(home, "plug");
  mkdirSync(path.join(dir, ".claude-plugin"), { recursive: true });
  writeFileSync(path.join(dir, ".claude-plugin", "plugin.json"), '{"name":"p"}');
  mkdirSync(path.dirname(file), { recursive: true });
  let bad = false; // whether the files on disk should be held
  let ownerDigest = null;
  const digest = () => c.foldersDigest([dir], "plugin");
  const read = () => (existsSync(file) ? JSON.parse(readFileSync(file, "utf8")) : { plugins: {}, marketplaces: {} });
  const write = (entry) => writeFileSync(file, JSON.stringify({ plugins: { "p@m": entry }, marketplaces: {} }));
  const scan = (status, wait = 0, during = () => {}) => ({ platform: "win32", antivirus: () => { during(); if (wait) sleep(wait); return { engine: "T", status, detail: "t" }; } });
  const start = (options, how = {}) => c.sessionState(c.readCleared(env), "plugin", "p@m", [dir], { env, options, ...how });
  const log = [];
  const setFiles = (makeBad) => {
    bad = makeBad;
    writeFileSync(path.join(dir, "note.md"), `text ${rnd(1e9)}\u200b\n`);
    if (makeBad) writeFileSync(path.join(dir, "run.ps1"), `echo ${rnd(1e9)}\n`); else rmSync(path.join(dir, "run.ps1"), { force: true });
  };
  setFiles(rnd(2) === 0);
  write({ digest: digest(), verdict: "clean", by: "guardian", rules: "older", at: "2026-12-01T00:00:00.000Z" });
  const own = () => { ownerDigest = digest(); write({ digest: ownerDigest, verdict: bad ? "block" : "clean", by: "owner", rules: c.clearanceRules(), at: new Date().toISOString() }); };
  for (let n = 0; n < 8; n++) {
    steps++;
    const op = rnd(9);
    let why;
    if (op <= 1) { log.push("start"); why = start(scan("clean")); }
    else if (op === 2) { const s = ["error", "unavailable", "disabled"][rnd(3)]; log.push(`start av ${s}`); why = start(scan(s)); }
    else if (op === 3) { log.push("start slow"); why = start(scan("error", 45), { deadline: Date.now() + 40, budgetMs: 40 }); }
    else if (op === 4) { log.push("start late"); why = start(scan("error", 25), { deadline: Date.now() + 20, budgetMs: 5000 }); }
    else if (op === 5) { const b = rnd(2) === 0; log.push(`files ${b ? "bad" : "good"}`); setFiles(b); }
    else if (op === 6) { log.push("rules change"); const s = read(); const e = s.plugins["p@m"]; if (e) { e.rules = "older"; writeFileSync(file, JSON.stringify(s)); } }
    else if (op === 7) { log.push("owner clears"); own(); }
    else { log.push("owner clears during a start"); if (c.clearanceOf(c.readCleared(env), "plugin", "p@m", digest()) === "rules-changed") why = start(scan(["clean", "error"][rnd(2)], 0, own)); }
    const now = digest();
    const isCleared = c.isCleared(c.readCleared(env), "plugin", "p@m", now);
    const byOwner = ownerDigest === now;
    if (isCleared && bad && !byOwner) problems.push(["held files count as cleared", log.join(" > ")]);
    if (byOwner && !isCleared) problems.push(["the owner's clearance was lost", log.join(" > ")]);
    if (why === null && !isCleared) problems.push(["silent and not cleared", log.join(" > ")]);
  }
  // A healthy start a day later: a clean plugin whose files were cleared before must get through.
  const s = read(); const e = s.plugins["p@m"];
  if (e && e.digest === digest() && !bad) {
    if (e.tried) { e.tried = new Date(Date.now() - 25 * 3600e3).toISOString(); writeFileSync(file, JSON.stringify(s)); }
    const why = start(scan("clean"));
    if (why !== null) problems.push([`clean plugin still listed: ${why}`, log.join(" > ")]);
  }
  rmSync(home, { recursive: true, force: true });
}
const kinds = {};
for (const [k, l] of problems) (kinds[k.slice(0, 90)] ??= []).push(l);
console.log("sequences", rounds, "steps", steps, "problems", problems.length);
for (const [k, l] of Object.entries(kinds)) console.log(" ", l.length, k, "\n     e.g.", l.sort((a, b) => a.length - b.length)[0]);
