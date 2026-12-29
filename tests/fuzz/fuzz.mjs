// Random JS route handlers, run with real payloads: does the path escape, and does PATH-001 say so?
// Run by hand, not part of npm test:
//   node tests/fuzz/fuzz.mjs [count] [seed] [audit file]
// SHOW=n prints n misses, FLAGS=1 also prints false flags. The random conditions go past the
// rule's stated limits, so a miss or a flag is a lead to read, not a failure.
import { fileURLToPath, pathToFileURL } from "node:url";
import nodePath from "node:path";
const AUDIT = fileURLToPath(new URL("../../security/03-audit.js", import.meta.url));
const [, , count = "4000", seed = "1", file = AUDIT] = process.argv;
const { AUDIT_RULES } = await import(pathToFileURL(file).href);
const rule = AUDIT_RULES.find((r) => r.id === "PATH-001");
const path = nodePath.posix;
let x = Number(seed) * 2654435761 % 4294967296;
const rnd = (n) => { x = (x * 1664525 + 1013904223) % 4294967296; return Math.floor((x / 4294967296) * n); };
const pick = (a) => a[rnd(a.length)];

const TRANSFORMS = [
  "p = p.trim();", "p = String(p);", "p = decodeURIComponent(p);", "p = path.normalize(p);", "p = path.normalize(p);", "p = p.slice(1);",
  'p = p.split("/").pop();', 'p = p.split("/").slice(1).join("/");', 'p = p.split("/").filter(Boolean).join("/");',
  'p = p.split("/").filter((s) => s !== "..").join("/");', 'p = p.replace(/\\.\\.\\//g, "");', 'p = p.replace(/\\/+/g, "/");',
  'p = p.replace(/[^\\w.-]/g, "_");', 'p = p.replace(/^(\\.\\.[\\/\\\\])+/, "");', 'p = p.replace(/^\\.\\.\\//, "");', 'p = p.split("?")[0];',
  "p = path.basename(p);", 'p = "uploads/" + p;', "p = `${p}.txt`;", 'p = path.join("a", p);', 'p = p.replaceAll("/", "-");',
  'let q = ""; for (const s of p.split("/")) q = path.join(q, s); p = q;', 'p = p.split("/")[0];', 'p = p.split("/").at(-1);', 'p = "fixed.txt";',
  'p = p.split(".")[0];', "p = p.toLowerCase();", 'p = [p].filter((s) => !s.includes("..")).join("");', 'p = [p].filter((s) => s.endsWith("d")).join("");',
];
const COND = [
  'p.includes("..")', 'p.startsWith("..")', "/\\.\\./.test(p)", "!/^[\\w.-]+$/.test(p)", "/^\\//.test(p)", 'p[0] === "/"', 'p.slice(-4) !== ".txt"',
  'p.split("/").includes("..")', 'p.split("/").some((s) => s === "..")', "!ALLOWED.includes(p)", "!path.resolve(ROOT, p).startsWith(ROOT + \"/\")",
  'path.relative(ROOT, path.join(ROOT, p)).startsWith("..")', 'p === ".."', "p.length > 40", 'p.indexOf("..") !== -1', "!ALLOWED.some((a) => a === p)",
  '["..", "~"].some((t) => p.includes(t))', '!p.split("/").every((s) => s !== "..")', "/[\\/\\\\]/.test(p)", '!p.startsWith("..")',
  "!/^[a-z]+|[0-9]+$/.test(p)", 'p.includes("..") && c', 'p.includes("..") || c', '!(p.includes("..") || d)', 'c ? p.includes("..") : d',
];
const guard = () => `if (${pick(COND)}) ${pick(["return;", "return;", "return;", 'p = "x";', "{ if (d) return; }"])}`;
function statement(depth) {
  const k = rnd(depth > 2 ? 6 : 12);
  if (k < 3) return pick(TRANSFORMS).replace(/\bq\b/g, `q${rnd(1e6)}`);
  if (k < 6) return guard();
  if (k === 6) return `if (${pick(["c", "d", "!c"])}) { ${block(depth + 1)} }`;
  if (k === 7) return `if (${pick(COND)}) { ${block(depth + 1)} } else { ${block(depth + 1)} }`;
  if (k === 8) return `switch (${pick(["c", "p"])}) { case "1": ${block(depth + 1)} ${pick(["break;", "", "return;"])} case "a.txt": ${pick(["if (d) break;", ""])} ${block(depth + 1)} ${pick(["break;", "return;"])} ${pick(["default: return;", "default: break;", ""])} }`;
  if (k === 9) return `try { ${block(depth + 1)} } catch (e) { ${pick(["return;", ""])} }`;
  if (k === 10) return `for (const t of ["1", "2"]) { if (t === c) { ${block(depth + 1)} ${pick(["break;", "continue;", ""])} } }`;
  return `if (!(${pick(COND)})) { ${block(depth + 1)} ${pick(["", "return;"])} }`;
}
const block = (depth) => Array.from({ length: 1 + rnd(2) }, () => statement(depth)).join(" ");

const NAMES = ["a.txt", "../../etc/passwd", "../x", "..", "/etc/passwd", "a/../../../etc/passwd", "x/../../../../etc/passwd", "..%2f..%2fetc/passwd", "%2e%2e/%2e%2e/etc/passwd",
  "....//....//etc/passwd", "/../../etc/passwd", "1/../../../etc/passwd", "../../../../etc/a.txt", "../../etc?x", "a.txt/../../../etc", "uploads/../../../etc", ".././../../etc", "//..//..//etc",
  "../../../etc/passwd/fixed.txt", "../../etc/passwd  ", "x../../../../etc", "A/../../../ETC/d"];
const ROOT = "/srv/files";
const ALLOWED = ["a.txt", "b.txt"];
const outside = (p) => { const r = path.normalize(p); return r !== ROOT && r !== "/srv" && r !== "/srv/" && !r.startsWith(`${ROOT}/`); };
const shown = Number(process.env.SHOW ?? 6);
const tally = { handlers: 0, unsafe: 0, safe: 0, miss: 0, falseFlag: 0, crash: 0 };
const misses = [], flags = [];
for (let n = 0; n < Number(count); n++) {
  const body = `let p = req.query.name; ${Array.from({ length: 1 + rnd(4) }, () => statement(0)).join(" ")} read(path.join(ROOT, p));`;
  let escape = null;
  for (const name of NAMES) for (const c of [undefined, "1", "a.txt"]) for (const d of [undefined, "1"]) {
    if (escape) break;
    try { new Function("req", "path", "ROOT", "ALLOWED", "read", "c", "d", body)({ query: { name } }, path, ROOT, ALLOWED, (p) => { if (outside(p)) escape = { name, c, d, p }; }, c, d); } catch { /* the handler threw: nothing was read */ }
  }
  const source = `import fs from "fs";\nimport path from "path";\napp.get("/f", (req, res) => { const { c, d } = req.query; ${body.replace("read(", "fs.readFileSync(")} });\n`;
  let fired;
  try { fired = rule.fileCheckFn(source, "x.js").length > 0; } catch (e) { tally.crash++; continue; }
  tally.handlers++;
  tally[escape ? "unsafe" : "safe"]++;
  if (escape && !fired) { tally.miss++; misses.push({ body, escape }); }
  if (!escape && fired) { tally.falseFlag++; flags.push({ body }); }
}
console.log(JSON.stringify(tally));
const short = (l) => [...new Map(l.map((m) => [m.body, m])).values()].sort((a, b) => a.body.length - b.body.length).slice(0, shown);
for (const m of short(misses)) console.log("MISS ", m.body, "\n      ", JSON.stringify(m.escape));
if (process.env.FLAGS) for (const m of short(flags)) console.log("FLAG ", m.body);
