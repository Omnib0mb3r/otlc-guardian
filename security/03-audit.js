#!/usr/bin/env node
/**
 * ============================================================
 * OTLC GUARDIAN - Safety Audit Tool
 * // security · onthelevelconcepts.com
 * Version: 1.5.0
 * ============================================================
 *
 * Scans an existing codebase for security and quality violations.
 * Run against any project before go-live or during code review.
 *
 * Usage:
 *   node security/03-audit.js                  # audit current directory
 *   node security/03-audit.js ./src            # audit specific path
 *   node security/03-audit.js --json           # output as JSON
 *   node security/03-audit.js --fail-on-error  # exit 1 on any CRITICAL or HIGH finding
 *
 * Note: this file is exempted from auditing via the central allowlist
 * at security/.audit-allowlist because its pattern definitions
 * (e.g. /eval\s*\(/) would otherwise match themselves when the audit
 * is run against the Guardian repo. End-user projects can use either
 * the allowlist or the per-file `otlc-guardian:audit-exempt` marker.
 *
 * ============================================================
 */

import fs   from "fs";
import path from "path";
import { spawnSync } from "child_process";
import { fileURLToPath } from "url";
// AGT-002 judges instruction files with the runtime scanner itself, so
// the audit and the hooks never disagree on what a pattern is.
import { scan as scanForInjection } from "./01-injection-guard.js";
// AGT-003 reads Claude Code settings with the same code as `guardian check`.
import { REQUIRED_HOOK_REGISTRATIONS, missingRegistrations, loadSettingsText } from "./claude-settings.js";

// ---------------------------------------------------------------------------
// TEST FILE RECOGNITION
// ---------------------------------------------------------------------------
//
// Rules whose intent is "production code only" (ERR-003 console.log,
// CFG-001 / CFG-002 / CFG-003 hardcoded URL/IP, INJ-002 innerHTML,
// TS-001 any-type, SEC-006 API-key assignment) should not fire on test
// code that legitimately uses these patterns. The pre-1.2.2 list only
// knew about *.test.* and *.spec.* and the substring "test/" - it
// missed pytest's test_*.py and *_test.py, custom test runners like
// test-site.js, the standard /tests/ directory on Windows where the
// path separator is backslash, etc. The expanded list below recognizes
// the full set of conventional test-file naming + directory locations
// across JS, TS, and Python ecosystems. The anchored character class
// [\/\\] is what makes the directory matchers work on Windows AND Unix.
//
// Defined at module top so AUDIT_RULES below can reference it. Hoisted
// `const` declarations are OK in modern V8 but a forward reference
// from a `const` initializer to another `const` declaration further
// down the same module trips the temporal dead zone - keep this above
// the rules array.
const TEST_FILE_EXCLUDES = [
  /\.test\./i,                       // *.test.{js,ts,...}  Jest / Vitest
  /\.spec\./i,                       // *.spec.{js,ts,...}  Mocha / Jasmine / Karma
  /[\/\\]__tests__[\/\\]/i,          // /__tests__/         Jest folder convention
  /[\/\\]tests?[\/\\]/i,             // /test/ or /tests/   most other frameworks
  /[\/\\]spec[\/\\]/i,               // /spec/              Rails / RSpec
  /[\/\\]test[_-][^\/\\]+$/i,        // /test_*.py /test-*.js  pytest + custom runners
  /[_-]test\.[a-z]+$/i,              // /*_test.py /*-test.js  alt pytest convention
];

// ---------------------------------------------------------------------------
// CENTRALIZED FILE EXTENSIONS (1.3.1)
// ---------------------------------------------------------------------------
//
// Pre-1.3.1 each rule hardcoded its own fileTypes list. Most rules
// said `[".js", ".ts", ".jsx", ".tsx"]` and silently missed
// `.mjs/.cjs/.mts/.cts` - modern ESM/CommonJS module extensions that
// any post-2020 Node project uses. The 1.3.0 release fixed this for
// INJ-005b only; this release applies the same fix consistently.
//
// JS_TS_EXTS - every JavaScript/TypeScript module extension we want
//               to scan. Use this for any rule whose pattern looks
//               for JS/TS source-level constructs (eval, console.log,
//               innerHTML, dangerouslySetInnerHTML, raw SQL, any-type).
// JS_TS_PY_EXTS - same plus Python. Use this for cross-language rules
//                 (secrets, credentials, hardcoded URLs/IPs).
// SECRET_FILE_EXTS - JS/TS/Python plus the data-format extensions
//                    where credentials commonly leak: .env, .json,
//                    .yaml, .yml. Use this for any SEC-* rule.
// TS_EXTS - TypeScript-only extensions for rules like TS-001
//           (`any` type detection) that are not relevant in plain JS.
//
// Defining these as `const` arrays at module top means a future rule
// addition only has to reference the constant; new file-extension
// support flows through the whole rule set automatically.

const JS_TS_EXTS    = [".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".mts", ".cts"];
const JS_TS_PY_EXTS = [...JS_TS_EXTS, ".py"];
const SECRET_FILE_EXTS = [...JS_TS_PY_EXTS, ".env", ".json", ".yaml", ".yml"];
const TS_EXTS       = [".ts", ".tsx", ".mts", ".cts"];

// ---------------------------------------------------------------------------
// PROJECT SHAPE DETECTION - "does this project look like an HTTP server?"
// ---------------------------------------------------------------------------
//
// Gate for DEP-001 (and any future deploy-shaped rules). Returns true only
// when the project clearly has an HTTP server framework or clearly calls
// a listen-style bootstrap in source.
//
// Pre-1.2.4 DEP-001 fired on every project that didn't contain the
// substring "health" anywhere. That's correct for real HTTP services but
// produces a spurious MEDIUM finding on every CLI tool, static site,
// library, npm package, code-generation skill, desktop app, and notebook
// - none of which should have a /health endpoint. Audit testing across 12
// real projects on the user's machine showed 9 of them hitting exactly
// this false positive.
//
// The detector runs in two stages so it's cheap on the common case:
//
//   1. MANIFEST CHECK - the fast path. Looks at package.json /
//      requirements.txt / pyproject.toml / Pipfile in the project root
//      for any known HTTP server framework dependency. 95% of real server
//      projects are detectable this way with a few tens of bytes of I/O.
//
//   2. SOURCE-PATTERN CHECK - the fallback. Only runs when the manifest
//      check comes back empty. Scans a capped sample of .js/.ts/.py
//      source files for `.listen(`, `createServer(`, `fastify(`, etc.
//      The source check exists because some projects (typically single-
//      file servers run via tsx / bun / deno) have no manifest but are
//      still clearly servers. The cap keeps the worst-case cost bounded
//      on massive repos that happen not to have a manifest.
//
// This helper is a `function` declaration (hoisted), not a `const`, so
// AUDIT_RULES below can reference it without tripping the temporal dead
// zone. Same pattern as the TEST_FILE_EXCLUDES hoisting note above.

// Known HTTP server frameworks. Conservative list - only frameworks whose
// presence in a manifest unambiguously means the project listens on a
// port. Client libraries (axios, got, undici) are deliberately NOT here.
const HTTP_SERVER_FRAMEWORKS_JS = [
  "express", "fastify", "koa", "@hapi/hapi", "hapi", "restify",
  "@nestjs/core", "nest", "polka", "tinyhttp", "@tinyhttp/app",
  "connect", "h3", "hono", "feathersjs", "@feathersjs/feathers",
  "micro", "sails", "loopback", "adonisjs", "@adonisjs/core",
];

const HTTP_SERVER_FRAMEWORKS_PY = [
  "fastapi", "flask", "django", "starlette", "tornado",
  "aiohttp", "bottle", "sanic", "quart", "falcon", "pyramid",
  "cherrypy", "masonite", "litestar",
];

// Source-file listen / createServer patterns. Anchored on a word boundary
// so substrings inside comments / identifiers don't trigger, and wrapped
// with `\s*\(` so we only match call sites. Kept tight so this is a
// SECOND-chance signal - if a project has one of these, it's a server.
const LISTEN_PATTERNS = [
  /\b(?:app|server|fastify|instance)\.listen\s*\(/,
  /\bhttp\.createServer\s*\(/,
  /\bhttps\.createServer\s*\(/,
  /\bnet\.createServer\s*\(/,
  /\bcreateServer\s*\(/,                                      // hono / polka
  /\bfastify\s*\(\s*[{)]/,                                    // const f = fastify({...})
  /\bserver\.bind\s*\(/,                                      // raw net servers
  /\buvicorn\.run\s*\(/,                                      // Python: uvicorn.run(app, ...)
  /\bapp\.run\s*\(/,                                          // Python Flask: app.run(...)
];

// Cap on how many source files we scan for listen patterns in the
// fallback check. 150 files is enough to catch any realistic "single-file
// server" while keeping worst-case cost bounded for repos with thousands
// of source files. We sort by filename length so shallow paths are
// examined first - the bootstrap is almost always at the project root or
// one level deep.
const LISTEN_SCAN_FILE_CAP = 150;

function looksLikeHttpServer(rootDir, files) {
  // Stage 1 - manifest check (fast path)

  // package.json: express, fastify, koa, etc. Check both `dependencies`
  // and `devDependencies` - some projects put their web framework under
  // devDependencies when it's only used during tests or tooling. Either
  // way, if express is in the manifest it's a server shape.
  const pkgPath = path.join(rootDir, "package.json");
  if (fs.existsSync(pkgPath)) {
    try {
      const pkg  = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
      const deps = {
        ...(pkg.dependencies ?? {}),
        ...(pkg.devDependencies ?? {}),
        ...(pkg.peerDependencies ?? {}),
      };
      for (const name of HTTP_SERVER_FRAMEWORKS_JS) {
        if (deps[name]) return true;
      }
    } catch {
      // Malformed package.json - fall through to source check. Not our
      // job to surface JSON parse errors here; other tooling will.
    }
  }

  // requirements.txt: fastapi, flask, django, etc. One package per line,
  // optional version pin, comment lines start with #. Stripped to the
  // bare package name then lowercased for comparison.
  const reqPath = path.join(rootDir, "requirements.txt");
  if (fs.existsSync(reqPath)) {
    try {
      const content = fs.readFileSync(reqPath, "utf8");
      for (const rawLine of content.split("\n")) {
        const line = rawLine.trim();
        if (!line || line.startsWith("#")) continue;
        // Strip version pins, extras, env markers: `fastapi[all]==0.104.0 ; python_version >= '3.8'`
        const name = line.split(/[=<>!~;\s[]/)[0].toLowerCase();
        if (HTTP_SERVER_FRAMEWORKS_PY.includes(name)) return true;
      }
    } catch {
      // ignore
    }
  }

  // pyproject.toml: substring-scan for each framework name. We don't pull
  // in a TOML parser for a dependency-free project - a substring match on
  // `"fastapi"` / `"flask"` etc. inside the dependencies table is reliable
  // enough in practice. False positives would require someone to mention
  // a framework name in a pure string context, which is rare.
  const pyprojectPath = path.join(rootDir, "pyproject.toml");
  if (fs.existsSync(pyprojectPath)) {
    try {
      const content = fs.readFileSync(pyprojectPath, "utf8").toLowerCase();
      for (const name of HTTP_SERVER_FRAMEWORKS_PY) {
        // Match `"fastapi"` or `fastapi =` (poetry and PEP 621 both used)
        if (new RegExp(`["']${name}["']|\\b${name}\\s*[=~]`).test(content)) return true;
      }
    } catch {
      // ignore
    }
  }

  // Pipfile: same substring approach as pyproject.toml.
  const pipfilePath = path.join(rootDir, "Pipfile");
  if (fs.existsSync(pipfilePath)) {
    try {
      const content = fs.readFileSync(pipfilePath, "utf8").toLowerCase();
      for (const name of HTTP_SERVER_FRAMEWORKS_PY) {
        if (new RegExp(`["']${name}["']|\\b${name}\\s*=`).test(content)) return true;
      }
    } catch {
      // ignore
    }
  }

  // Stage 2 - source-pattern fallback (slow path, capped)
  //
  // Only runs when the manifest check came back empty. Handles the single-
  // file-server / no-manifest case without paying for file I/O on every
  // run of a normal manifest-having project.
  const candidates = files
    .filter((f) => /\.(?:js|mjs|cjs|ts|mts|cts|py)$/i.test(f))
    .sort((a, b) => a.length - b.length) // shallow paths first
    .slice(0, LISTEN_SCAN_FILE_CAP);

  for (const file of candidates) {
    let content;
    try { content = fs.readFileSync(file, "utf8"); }
    catch { continue; }
    for (const re of LISTEN_PATTERNS) {
      if (re.test(content)) return true;
    }
  }

  return false;
}

// ---------------------------------------------------------------------------
// ROUTE HANDLER ANALYZER (1.4.0)
// ---------------------------------------------------------------------------
//
// Missing authentication and IDOR (missing object-level authorization) are
// the two highest-impact bugs AI coding assistants generate, and NEITHER can
// be expressed as a regex. Both are *absence* conditions scoped to a block:
//
//   AUTHZ-001  "this handler performs a side effect and nowhere inside it
//               is there an authentication check"
//   AUTHZ-003  "this handler authenticates, then reads/writes an object by
//               a caller-supplied ID without ever checking that the caller
//               may touch THAT object"
//
// A regex can see a handler, and a regex can see an auth call. It cannot
// see that the auth call is missing from within the handler's braces - 
// negative lookahead across an arbitrarily nested block is not something a
// regular language can do. Shipping a regex approximation would mean
// findings that fire on unrelated files, and a security tool that cries
// wolf gets switched off. So the engine grows a third rule kind.
//
// Rule kinds, after this change:
//   pattern - regex, line-by-line or wholeFile. Cheap, most rules.
//   checkFn - project-level predicate, one finding, no line number.
//   fileCheckFn - per-file analyzer, returns [{ line, content }]. This one.
//
// Detection is deliberately CONSERVATIVE. Every gate below narrows the
// candidate set, because a false positive on a security rule costs more
// trust than a false negative costs coverage:
//
//   * only files whose content contains a recognised handler signature
//   * AUTHZ-001 only fires when the handler contains a real SIDE EFFECT
//     (db write, email send, outbound fetch, payment call) - a read-only
//     or purely computational handler is not flagged
//   * AUTHZ-003 only fires when the handler DOES authenticate (so it is
//     clearly a protected route, not a public one) AND touches a
//     caller-supplied ID AND has no ownership signal anywhere in the block
//
// Handler bodies are extracted by brace matching from the handler's opening
// `{`. Brace matching is string- and comment-aware so a `}` inside a string
// literal, template literal, or comment cannot terminate the block early.

// Handler signatures across the stacks Guardian targets: Express/Fastify
// route registration, Next.js App Router route handlers, Next.js Pages
// Router / Vercel serverless default export, and Hono/Elysia style chains.
// `skipParams` says where the handler BODY starts relative to the `(` the
// signature ends on:
//
//   skipParams: true - the `(` opens a PARAMETER LIST, so the body is the
//                       first block after the matching `)`. Required for
//                       function declarations, because a destructured
//                       parameter (`function DELETE(req, { params })`) puts
//                       a `{` before the body. Scanning for the first `{`
//                       would capture `{ params }` as the entire handler,
//                       every content check would come back empty, and the
//                       rule would silently never fire.
//
//   skipParams: false - the `(` opens an ARGUMENT LIST and the body is a
//                       callback inside it (`app.post('/x', async (req, res) => {`),
//                       so the first block after the `(` is the right one.
const HANDLER_SIGNATURES = [
  // app.post('/x', ...) / router.delete('/x', ...) / server.patch(...)
  { re: /\b(?:app|router|server|api)\.(?:get|post|put|patch|delete|all)\s*\(/g, skipParams: false },
  // export async function POST(req) - Next.js App Router
  { re: /\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)\s*\(/g, skipParams: true },
  // export const POST = async (req) => - App Router, arrow form
  { re: /\bexport\s+const\s+(?:GET|POST|PUT|PATCH|DELETE)\s*=\s*(?:async\s*)?\(/g, skipParams: true },
  // export default async function handler(req, res) - Pages Router / Vercel
  { re: /\bexport\s+default\s+(?:async\s+)?function\s+\w*\s*\(/g, skipParams: true },
];

// HTTP method extracted from the handler signature, used to weight
// severity: DELETE and PATCH/PUT are the highest-impact IDOR shapes
// because they are destructive, not merely a read leak.
const DESTRUCTIVE_METHOD = /\b(?:DELETE|PATCH|PUT)\b|\.(?:delete|patch|put)\s*\(/;

// Evidence that the handler establishes WHO is calling. Broad on purpose:
// a false "auth is present" reading suppresses a finding, which is the
// safe direction for a rule whose failure mode is noise.
const AUTH_PATTERNS = [
  /\brequireAuth\b/, /\bverifyToken\b/, /\bverifyUser\b/, /\bverifyAuth\b/,
  /\bgetUser\s*\(/, /\bgetSession\s*\(/, /\bgetServerSession\s*\(/,
  /\bcurrentUser\s*\(/, /\bauthenticate\b/, /\bwithAuth\b/, /\bisAuthenticated\b/,
  /\bjwt\.verify\s*\(/, /\bverifyIdToken\s*\(/, /\bverifyInternalSecret\b/,
  /\bsupabase[\w.]*\.auth\b/, /\bauth\(\)/, /\bclerkClient\b/, /\bgetAuth\s*\(/,
  /\bpassport\./, /\breq\.user\b/, /\bctx\.session\b/, /\bauth\.uid\s*\(/,
  /\bheaders\[?["'`]?authorization/i, /\bx-internal-secret\b/i, /\bapi[_-]?key\b/i,
];

// Evidence the handler CHANGES something or spends money/reputation.
// AUTHZ-001 requires one of these - an unauthenticated handler that only
// computes or returns a constant is not a finding worth raising.
const SIDE_EFFECT_PATTERNS = [
  /\.(?:create|createMany|update|updateMany|upsert|delete|deleteMany|destroy|insert|save|remove)\s*\(/,
  /\bsendEmail\b/i, /\bsendMail\b/i, /\bnodemailer\b/, /\bresend\.emails\b/i,
  /\bsgMail\b/, /\bses\.send/i, /\bpostmark\b/i,
  /\bstripe\.[\w.]+\.(?:create|update|del)\b/,
  /\bfetch\s*\(/, /\baxios\.(?:post|put|patch|delete)\s*\(/,
  /\bexecute\s*\(/, /\bquery\s*\(/,
  /\bwriteFile(?:Sync)?\s*\(/,
];

// A caller-supplied object identifier reaching the handler. This is the
// IDOR surface: the value the attacker increments or swaps.
const OBJECT_ID_PATTERNS = [
  /\bparams\s*\.\s*id\b/, /\bparams\s*\[\s*["'`]id["'`]\s*\]/,
  /\breq\.params\.\w*[Ii]d\b/, /\bsearchParams\.get\s*\(\s*["'`]\w*[Ii]d["'`]/,
  /\breq\.query\.\w*[Ii]d\b/, /\bbody\s*\.\s*\w*[Ii]d\b/,
];

// Evidence that the handler checks whether THIS caller may touch THIS
// object: an owner or tenant column tied to the verified caller, an
// assignment/junction lookup, a role/permission gate, or a centralised
// access-control helper.
//
// An owner column on its own proves nothing: `userId: req.params.userId`
// or `const teamId = req.params.teamId; where: { teamId }` scopes by a
// value the caller chose. Those used to count (BUG-069, the JS twin of
// BUG-030), so the column must be compared with, or bound to, the caller
// (JS_PRINCIPAL) or a name taken from the caller earlier in the handler.
const JS_PRINCIPAL = String.raw`(?:(?:req|request|ctx|c|event|locals|context)\??\.(?:state\??\.user|user|session|auth)|session\??\.user|currentUser|viewer|user|me|auth(?:\(\))?|(?:token|claims|decoded|payload|jwt)\??\.sub)(?![\w$])`;
const JS_OWNER_FIELD = String.raw`(?:owner|user|author|creator|tenant|team|account|customer|org(?:anization)?|workspace|company|member)(?:Id|ID|_id|_uuid)?`;
const JS_COMPARE = String.raw`\s*(?::|===?|!==?)\s*`;

const OWNERSHIP_PATTERNS = [
  // userId: req.user.id / doc.ownerId !== session.user.id / "user_id": me.id
  new RegExp(String.raw`\b${JS_OWNER_FIELD}["'\x60]?${JS_COMPARE}(?:await\s+)?${JS_PRINCIPAL}`),
  // The caller on the left: req.user.id !== doc.authorId
  new RegExp(String.raw`(?<![\w$.])${JS_PRINCIPAL}(?:\??\.[\w$]+)+\s*[!=]==?`),
  // Query builders: .eq("user_id", req.user.id), .where("ownerId", user.id)
  new RegExp(String.raw`\.(?:eq|where|match)\s*\(\s*["'\x60]${JS_OWNER_FIELD}["'\x60]\s*,\s*${JS_PRINCIPAL}`),
  /\bassign(?:ment|ed|ee)\b/i, /\bmembership\b/i, /\bcollaborator\b/i,
  /\bassertObjectAccess\b/, /\bcanAccess\b/, /\bauthorize\w*\s*\(/, /\bability\b/,
  /\bpermission\b/i, /\bisOwner\b/i, /\bhasAccess\b/i, /\bforbidden\b/i,
  /\bstatus\s*:\s*403\b/, /\bstatus\s*\(\s*403\s*\)/, /\bsendStatus\s*\(\s*403\s*\)/, /\brole\b/i,
];

const JS_PRINCIPAL_BINDING = new RegExp(
  String.raw`\b(?:const|let|var)\s+(?:([\w$]+)|\{([^}]*)\})\s*=\s*(?:await\s+)?${JS_PRINCIPAL}`, "g"
);
const escapeRegExp = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Names bound from the caller in this body: `const userId = req.user.id`, `const { orgId } = auth()`. */
function principalBoundNames(body) {
  const names = new Set();
  for (const m of body.matchAll(JS_PRINCIPAL_BINDING)) {
    if (m[1]) names.add(m[1]);
    for (const part of (m[2] ?? "").split(",")) {
      // `{ id: userId = null }` binds userId; `...rest` is skipped.
      const name = part.split("=")[0].split(":").pop().trim();
      if (/^[\w$]+$/.test(name)) names.add(name);
    }
  }
  return names;
}

function hasJsOwnership(body) {
  if (matchesAny(OWNERSHIP_PATTERNS, body)) return true;
  const ownerField = new RegExp(String.raw`^${JS_OWNER_FIELD}$`);
  for (const name of principalBoundNames(body)) {
    const n = escapeRegExp(name);
    const uses = [
      new RegExp(String.raw`\b${JS_OWNER_FIELD}["'\x60]?${JS_COMPARE}${n}(?![\w$])`),
      new RegExp(String.raw`(?<![\w$.])${n}(?:\??\.[\w$]+)*\s*[!=]==?\s*[\w$.?]*${JS_OWNER_FIELD}(?![\w$])`),
      new RegExp(String.raw`\.(?:eq|where|match)\s*\(\s*["'\x60]${JS_OWNER_FIELD}["'\x60]\s*,\s*${n}(?![\w$])`),
    ];
    // Shorthand `where: { id, userId }` counts when the name is itself an owner field.
    if (ownerField.test(name)) uses.push(new RegExp(String.raw`[{,]\s*${n}\s*[,}]`));
    if (matchesAny(uses, body)) return true;
  }
  return false;
}

// A `/` starts a regex literal, not a division, where an operand is
// expected: at the start, after an operator or opening bracket, or after
// a keyword that is followed by an expression. Not after `<` and not
// before `>`: those are JSX and HTML tags (`</p>`, `<br />`).
const REGEX_AFTER_CHAR = new Set([..."(,=:[!&|?{};+-*%>~^"]);
const REGEX_AFTER_WORD = new Set(["return", "typeof", "case", "do", "else", "in", "of", "new", "delete", "void", "throw", "yield", "await"]);

function regexMayStart(content, slash) {
  let i = slash - 1;
  while (i >= 0 && /\s/.test(content[i])) i -= 1;
  if (i < 0 || REGEX_AFTER_CHAR.has(content[i])) return true;
  let start = i;
  while (start > 0 && /[\w$]/.test(content[start - 1])) start -= 1;
  return REGEX_AFTER_WORD.has(content.slice(start, i + 1));
}

/** Index just past the regex literal whose opening `/` is at `slash`, or -1 when it is no regex (a line ends first). */
function regexEnd(content, slash, limit) {
  let inClass = false;
  for (let i = slash + 1; i < limit; i++) {
    const ch = content[i];
    if (ch === "\n") return -1;
    if (ch === "\\") { i += 1; continue; }
    if (inClass) {
      if (ch === "]") inClass = false;
      continue;
    }
    if (ch === "[") {
      inClass = true;
    } else if (ch === "/") {
      let end = i + 1;
      while (end < limit && /[a-z]/i.test(content[end])) end += 1;
      return end;
    }
  }
  return -1;
}

/**
 * When a comment, string, template literal or regex literal starts at
 * `i`, the index just past it (at most `limit`); otherwise -1. The block
 * and argument readers skip these, so a brace, parenthesis, quote or `//`
 * inside one is not read as code.
 */
function skipNonCode(content, i, limit) {
  const ch = content[i];
  const next = content[i + 1];
  if (ch === "/" && next === "/") {
    const nl = content.indexOf("\n", i);
    return nl === -1 ? limit : nl + 1;
  }
  if (ch === "/" && next === "*") {
    const close = content.indexOf("*/", i + 2);
    return close === -1 ? limit : close + 2;
  }
  if (ch === '"' || ch === "'" || ch === "`") {
    let j = i + 1;
    while (j < limit) {
      if (content[j] === "\\") { j += 2; continue; }
      if (content[j] === ch) return j + 1;
      j += 1;
    }
    return limit;
  }
  if (ch === "/" && next !== ">" && regexMayStart(content, i)) return regexEnd(content, i, limit);
  return -1;
}

/**
 * The index just past the bracket that closes the `{` or `(` at `open`,
 * or -1 when it is not closed before `limit`. Comments, strings,
 * template literals and regex literals are skipped.
 */
function closingBracket(content, open, limit) {
  const opener = content[open];
  const closer = opener === "{" ? "}" : ")";
  let depth = 0;
  for (let i = open; i < limit;) {
    const skipped = skipNonCode(content, i, limit);
    if (skipped !== -1) {
      i = skipped;
      continue;
    }
    if (content[i] === opener) depth += 1;
    else if (content[i] === closer && --depth === 0) return i + 1;
    i += 1;
  }
  return -1;
}

/**
 * Extract the body of the block whose opening `{` is at or after `from`.
 * Returns { body, start, end } or null if no balanced block was found
 * (truncated file, syntax error, or a signature that is not followed by
 * a block at all).
 */
function extractBlock(content, from) {
  const open = content.indexOf("{", from);
  if (open === -1) return null;
  // Cap the scan so a pathological or minified file cannot dominate a run.
  const end = closingBracket(content, open, Math.min(content.length, open + 40000));
  return end === -1 ? null : { body: content.slice(open, end), start: open, end };
}

/**
 * Given the index of an opening `(`, return the index just past its
 * matching `)`, or -1 if unbalanced within maxSpan characters.
 */
function skipParenGroup(content, openParen, maxSpan = 4000) {
  if (content[openParen] !== "(") return -1;
  return closingBracket(content, openParen, Math.min(content.length, openParen + maxSpan));
}

// The opening `{` of an inline function: `=> {` or `function name(...) {`.
const INLINE_FUNCTION_OPEN = /=>\s*\{|\bfunction\b\s*\*?\s*[\w$]*\s*\([^)]*\)\s*\{/g;
const ROUTE_CALL_SPAN = 40000;

/**
 * For `router.delete(path, ...middleware, handler)` return the block of the
 * handler: the inline function whose body is the call's last argument.
 * Reading the first `{` after the call, as before BUG-070, took an
 * options object such as `passport.authenticate("jwt", { session: false })`
 * for the handler. A handler passed by name has no block here and is
 * skipped rather than misread.
 */
function lastInlineHandler(content, openParen) {
  const callEnd = skipParenGroup(content, openParen, ROUTE_CALL_SPAN);
  if (callEnd === -1) return null;
  const call = content.slice(0, callEnd);
  INLINE_FUNCTION_OPEN.lastIndex = openParen;
  let m;
  while ((m = INLINE_FUNCTION_OPEN.exec(call)) !== null) {
    const block = extractBlock(content, m.index + m[0].length - 1);
    if (!block || block.end > callEnd) return null;
    // The last argument: only whitespace, a trailing comma and `)` follow.
    if (/^[\s,]*\)$/.test(content.slice(block.end, callEnd))) return block;
    INLINE_FUNCTION_OPEN.lastIndex = block.end;
  }
  return null;
}

/**
 * Find every route handler in a file and return its body plus the line the
 * handler is declared on. Overlapping matches (a signature that lands
 * inside a block already captured) are dropped so a nested arrow function
 * is not reported as a second handler.
 */
function findRouteHandlers(content) {
  const handlers = [];

  for (const signature of HANDLER_SIGNATURES) {
    const re = new RegExp(signature.re.source, signature.re.flags);
    let match;
    while ((match = re.exec(content)) !== null) {
      // Every signature regex ends on the `(` it opened.
      const openParen = match.index + match[0].length - 1;

      let block;
      if (signature.skipParams) {
        const afterParams = skipParenGroup(content, openParen);
        if (afterParams === -1) continue; // unbalanced - not a handler we can read
        block = extractBlock(content, afterParams);
      } else {
        block = lastInlineHandler(content, openParen);
      }
      if (!block) continue;
      handlers.push({
        signature: match[0],
        // `router` in `router.delete(...)`; null for the export forms.
        object: /^(\w+)\./.exec(match[0])?.[1] ?? null,
        // The call text before the handler's block: for
        // `router.delete(path, requireAuth, async (req, res) => {` it holds
        // the route-level middleware (BUG-070).
        head: content.slice(match.index, block.start),
        line: content.slice(0, match.index).split("\n").length,
        body: block.body,
        start: match.index,
        end: block.end,
      });
      if (match.index === re.lastIndex) re.lastIndex += 1;
    }
  }

  // Sort by position, then drop any handler fully contained in an earlier
  // one - that is an inner callback, not a distinct route.
  handlers.sort((a, b) => a.start - b.start);
  const top = [];
  for (const h of handlers) {
    if (top.some((prev) => h.start >= prev.start && h.end <= prev.end && h.start !== prev.start)) continue;
    top.push(h);
  }
  return top;
}

const matchesAny = (patterns, text) => patterns.some((p) => p.test(text));

// `router.use(requireAuth)` / `app.use("/api", verifyToken)`: auth
// middleware mounted on an object covers the routes registered on that
// object after it, as in Express. Same model as pyAuthedRouters().
const JS_USE_CALL = /\b(\w+)\.use\s*\(/g;

function jsAuthMounts(content) {
  const mounts = [];
  for (const m of content.matchAll(JS_USE_CALL)) {
    const open = m.index + m[0].length - 1;
    const end = skipParenGroup(content, open);
    if (end !== -1 && matchesAny(AUTH_PATTERNS, content.slice(open, end))) mounts.push({ object: m[1], index: m.index });
  }
  return mounts;
}

/**
 * Auth evidence for one handler: its body, the route-level middleware in
 * its call (handler.head), or auth mounted earlier on the same object.
 * Before BUG-070 only the body was read, so the most common Express shape,
 * `router.delete(path, requireAuth, handler)`, was reported CRITICAL.
 */
function handlerIsAuthenticated(handler, mounts) {
  if (matchesAny(AUTH_PATTERNS, handler.body) || matchesAny(AUTH_PATTERNS, handler.head)) return true;
  return handler.object !== null && mounts.some((m) => m.object === handler.object && m.index < handler.start);
}

/**
 * AUTHZ-001 - handler performs a side effect with no authentication check
 * in its body, its route-level middleware, or an earlier auth mount.
 */
function checkMissingAuth(content) {
  const mounts = jsAuthMounts(content);
  const findings = [];
  for (const handler of findRouteHandlers(content)) {
    if (!matchesAny(SIDE_EFFECT_PATTERNS, handler.body)) continue;
    if (handlerIsAuthenticated(handler, mounts)) continue;
    findings.push({
      line: handler.line,
      content: handler.signature.replace(/\s+/g, " ").trim().slice(0, 120),
    });
  }
  return findings;
}

/**
 * AUTHZ-003 - handler authenticates, then acts on a caller-supplied object
 * ID with no ownership, assignment, or role check. Classic IDOR.
 */
function checkMissingObjectAuthz(content) {
  const mounts = jsAuthMounts(content);
  const findings = [];
  for (const handler of findRouteHandlers(content)) {
    // Must be a protected route - an unauthenticated route is AUTHZ-001's
    // problem, and reporting both on the same handler is just noise.
    if (!handlerIsAuthenticated(handler, mounts)) continue;
    // Must actually take an object ID from the caller.
    if (!matchesAny(OBJECT_ID_PATTERNS, handler.body)) continue;
    // Must do something with it beyond validating shape.
    if (!matchesAny(SIDE_EFFECT_PATTERNS, handler.body)) continue;
    // An ownership signal tied to the caller clears it (hasJsOwnership).
    if (hasJsOwnership(handler.body)) continue;
    const destructive = DESTRUCTIVE_METHOD.test(handler.signature) || DESTRUCTIVE_METHOD.test(handler.body);
    findings.push({
      line: handler.line,
      content: `${destructive ? "[destructive] " : ""}${handler.signature.replace(/\s+/g, " ").trim()}`.slice(0, 120),
    });
  }
  return findings;
}

/**
 * VAL-001 - handler reads the request body and passes it onward without
 * running it through a schema parser first. Guardian's standard is Zod
 * (Node) / Pydantic (Python); hand-rolled `if (!x) return 400` chains do
 * not count, and neither does client-side validation.
 */
const SCHEMA_PARSE_PATTERNS = [
  /\.safeParse\s*\(/, /\.parse\s*\(/, /\.parseAsync\s*\(/, /\.safeParseAsync\s*\(/,
  /\bvalidateRequest\b/, /\bzodResolver\b/, /\b\w*Schema\s*\.\s*\w*parse/i,
  /\bajv\b/, /\byup\b/, /\bjoi\./i, /\bvalibot\b/, /\bmodel_validate\b/,
];

const BODY_READ_PATTERNS = [
  /\breq\.body\b/, /\brequest\.body\b/, /\bawait\s+req(?:uest)?\.json\s*\(\)/,
  /\bctx\.request\.body\b/, /\bc\.req\.json\s*\(\)/,
];

function checkUnvalidatedBody(content) {
  const findings = [];
  for (const handler of findRouteHandlers(content)) {
    if (!matchesAny(BODY_READ_PATTERNS, handler.body)) continue;
    if (matchesAny(SCHEMA_PARSE_PATTERNS, handler.body)) continue;
    // Reading the body and only echoing it back is not a validation bug
    // worth raising - require the value to reach a side effect.
    if (!matchesAny(SIDE_EFFECT_PATTERNS, handler.body)) continue;
    findings.push({
      line: handler.line,
      content: handler.signature.replace(/\s+/g, " ").trim().slice(0, 120),
    });
  }
  return findings;
}

// ---------------------------------------------------------------------------
// AI AGENT RULES (BUG-002, 1.5.0)
// ---------------------------------------------------------------------------
//
// Files an AI agent loads as its instructions: CLAUDE.md in any folder,
// Claude Code subagents and slash commands, skill SKILL.md files, and the
// AGENTS.md and GEMINI.md other agents read. Tested against the path inside
// the project (includedByRule()), any case, as a case-insensitive file
// system loads "claude.md" too.
const INSTRUCTION_FILES = [
  /\/(?:CLAUDE|AGENTS|GEMINI)\.md$/i,
  /\/\.claude\/(?:agents|commands)\/(?:.+\/)?[^/]+\.md$/i,
  /\/SKILL\.md$/i,
];

const printable = (text) => String(text).replace(/[^\x20-\x7E]/g, "?");

/**
 * AGT-002: the CRITICAL injection findings scan() reports for one
 * instruction file. Only CRITICAL ones, the ones the PreToolUse hook
 * denies: a HIGH pattern ("you are now a", "act as a") is what a subagent
 * definition is made of. Each finding is placed on the first line that
 * carries it on its own, else on the line holding the matched text, else
 * on line 1 (a pattern split across lines).
 */
function checkInstructionInjection(content) {
  const critical = scanForInjection(content, "injection").violations.filter((v) => v.severity === "CRITICAL");
  if (critical.length === 0) return [];
  const lines = content.split("\n");
  let lineIds = null;
  const lineOf = (v) => {
    lineIds ??= lines.map((line) => new Set(scanForInjection(line, "injection").violations.map((x) => x.id)));
    const own = lineIds.findIndex((ids) => ids.has(v.id));
    if (own !== -1) return own + 1;
    const at = typeof v.matched === "string" ? content.indexOf(v.matched) : -1;
    return at === -1 ? 1 : content.slice(0, at).split("\n").length;
  };
  return critical.map((v) => ({ line: lineOf(v), content: `${v.id}: "${printable(v.matched)}"`.slice(0, 120) }));
}

// otlcGuardian.ignorePaths in .claude/settings.json: the paths the
// PreToolUse hook does not judge. AGT-002 honors them the same way
// (honorsIgnorePaths), so a security doc a project keeps out of the hook
// is not reported here either; every run lists the files skipped. An
// entry is a path from the project root and covers that file or folder;
// one that names the root or a folder above it covers nothing, as in the
// hook. A settings file that cannot be read adds no entry.
const CASE_INSENSITIVE_FS = process.platform === "win32" || process.platform === "darwin";
const ignorePathsByRoot = new Map();

function guardianIgnorePaths(projectRoot) {
  if (ignorePathsByRoot.has(projectRoot)) return ignorePathsByRoot.get(projectRoot);
  let entries = [];
  try {
    const settings = JSON.parse(fs.readFileSync(path.join(projectRoot, ".claude", "settings.json"), "utf8"));
    const list = settings?.otlcGuardian?.ignorePaths;
    if (Array.isArray(list)) entries = list.filter((p) => typeof p === "string" && p.trim() !== "");
  } catch {
    entries = []; // no settings, or unreadable: nothing is ignored
  }
  ignorePathsByRoot.set(projectRoot, entries);
  return entries;
}

function ignoredByGuardian(file, projectRoot) {
  const key = (p) => {
    const resolved = path.resolve(p).replace(/\\/g, "/");
    return CASE_INSENSITIVE_FS ? resolved.toLowerCase() : resolved;
  };
  const covers = (entry, p) => p === entry || p.startsWith(entry.endsWith("/") ? entry : `${entry}/`);
  const target = key(file);
  const root = key(projectRoot);
  return guardianIgnorePaths(projectRoot).some((p) => {
    const entry = key(path.resolve(projectRoot, p));
    return !covers(entry, root) && covers(entry, target);
  });
}

// AGT-001: Base44 agent configurations (base44/agents/<agent>.jsonc, one
// file per agent, pushed with `base44 agents push`). An entity tool is a
// tool_configs entry with entity_name and allowed_operations ("read",
// "create", "update", "delete"); Base44 documents no other write control
// and no approval field (docs.base44.com, agents config, checked
// 2026-11-10), so a write the config grants is a write the model can make.
// The rule reports writes to the entities where a wrong write costs money,
// identity or access: the list from HANDOFF-AUDIT-IMPROVEMENTS.md Item 2,
// with PurchaseOrder and SalesOrder named outright in place of an "Order"
// suffix, which would take in WorkOrder. Base44 entity names are
// PascalCase, so the match is case-sensitive.
const BASE44_AGENT_FILE = /\/base44\/agents\/[^/]+\.jsonc?$/i;
const AGENT_WRITE_OPERATIONS = ["create", "update", "delete"];
const HIGH_RISK_ENTITY = new RegExp(
  "^(?:Quote|Invoice|LineItem|Order|PurchaseOrder|SalesOrder|Payment|Transaction|Charge|Refund|Subscription|" +
  "Customer|User|Account|Credential|ApiKey|Token|Permission|Role|Inventory|Stock|Warehouse)$" +
  "|(?:LineItem|Quote|Invoice|Payment|Transaction)$"
);

/**
 * JSONC as JSON: comments and trailing commas become spaces, every other
 * character stays where it was, so an offset in the result is an offset
 * in the file. Strings are copied whole, so "//" inside one is text.
 */
function jsoncToJson(text) {
  const out = [];
  let comma = -1; // a comma not yet followed by anything but space and comments
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "/" && text[i + 1] === "/") {
      const end = text.indexOf("\n", i);
      const stop = end === -1 ? text.length : end;
      out.push(" ".repeat(stop - i));
      i = stop - 1;
      continue;
    }
    if (ch === "/" && text[i + 1] === "*") {
      const end = text.indexOf("*/", i + 2);
      const stop = end === -1 ? text.length : end + 2;
      out.push(text.slice(i, stop).replace(/[^\n]/g, " "));
      i = stop - 1;
      continue;
    }
    if (/\s/.test(ch)) {
      out.push(ch);
      continue;
    }
    // A comma whose next real character closes an object or array is a trailing one.
    if ((ch === "}" || ch === "]") && comma !== -1) out[comma] = " ";
    comma = ch === "," ? out.length : -1;
    if (ch === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      out.push(text.slice(i, j + 1));
      i = j;
    } else {
      out.push(ch);
    }
  }
  return out.join("");
}

/** AGT-001: one finding per high-risk entity a Base44 agent may write. */
function checkBase44AgentWrites(content) {
  const json = jsoncToJson(content);
  const config = JSON.parse(json); // a parse error is reported by the analyzer loop
  const entries = Array.isArray(config?.tool_configs) ? config.tool_configs : [];
  // Each entity tool's line: its entity_name key, in file order.
  const nameAt = [...json.matchAll(/"entity_name"\s*:/g)].map((m) => json.slice(0, m.index).split("\n").length);
  const findings = [];
  let k = 0;
  for (const entry of entries) {
    if (typeof entry?.entity_name !== "string") continue;
    const line = nameAt[k++] ?? 1;
    const ops = Array.isArray(entry.allowed_operations)
      ? entry.allowed_operations.filter((op) => typeof op === "string").map((op) => op.toLowerCase())
      : [];
    const writes = AGENT_WRITE_OPERATIONS.filter((op) => ops.includes(op));
    if (writes.length === 0 || !HIGH_RISK_ENTITY.test(entry.entity_name)) continue;
    findings.push({ line, content: `${printable(entry.entity_name).slice(0, 80)}: ${writes.join(", ")}` });
  }
  return findings;
}

// AGT-003: the Claude Code settings a project commits, judged as Claude
// Code loads them (security/claude-settings.js, shared with guardian
// check). settings.local.json is per person and Claude Code's own setup
// gitignores it, so it is judged only when git does not keep it out
// (keptOutOfGit()); a registration that lives only there is not the
// project's. Every .claude folder among the scanned files is judged on
// its own, as Claude Code started in that folder would load it.
const CLAUDE_SETTINGS_NAMES = ["settings.json", "settings.local.json"];
const CLAUDE_DIR_FILE = /^(.*[\\/]\.claude)[\\/](?:settings(?:\.local)?\.json|hooks[\\/](?:injection-guard-hook|web-content-guard|config-change-guard|session-start-guard|prompt-notice)\.mjs)$/i;

/** The line a settings problem points at: the line of the first key it quotes, else 1. */
function settingsLine(text, problem) {
  const key = /"([^".[\]]+)/.exec(problem)?.[1];
  const at = key ? text.split("\n").findIndex((line) => line.includes(`"${key}"`)) : -1;
  return at + 1 || 1;
}

/**
 * A plugin the settings enable (any value but false) is a MEDIUM finding:
 * its skills, commands, hooks and MCP servers load in every session. A
 * marketplace with a source is HIGH: Claude Code installs from it.
 */
function pluginSettingsFindings(settings, file, text, label) {
  const entries = (value) => (value && typeof value === "object" && !Array.isArray(value) ? Object.entries(value) : []);
  const findings = [];
  for (const [key, value] of entries(settings.enabledPlugins)) {
    if (value === false) continue;
    findings.push({ file, line: settingsLine(text, `"${key}"`), severity: "MEDIUM",
      content: `${label}: enabledPlugins turns on "${key}"; its skills, commands, hooks and MCP servers load in every session that reads this file` });
  }
  for (const [name, entry] of entries(settings.extraKnownMarketplaces)) {
    if (!entry || typeof entry !== "object" || entry.source === undefined) continue;
    const source = JSON.stringify(entry.source).slice(0, 160);
    findings.push({ file, line: settingsLine(text, `"${name}"`), severity: "HIGH",
      content: `${label}: extraKnownMarketplaces adds "${name}" from ${source}; Claude Code offers and installs plugins from it` });
  }
  return findings;
}

function committedSettingsProblems(files, projectRoot) {
  const scanned = new Set(files);
  const dirs = new Set();
  for (const f of files) {
    const m = CLAUDE_DIR_FILE.exec(f);
    if (m) dirs.add(m[1]);
  }
  const findings = [];
  for (const dir of dirs) {
    const layers = [];
    const read = [];
    for (const name of CLAUDE_SETTINGS_NAMES) {
      const file = path.join(dir, name);
      if (!scanned.has(file)) continue;
      // A local file git keeps out is not the project's, but Claude Code
      // loads it on this machine, so the plugins it enables still count.
      const committed = !(name === "settings.local.json" && keptOutOfGit(file));
      let text;
      try {
        text = fs.readFileSync(file, "utf8");
      } catch (err) {
        console.warn(`⚠️  [OTLC GUARDIAN] AGT-003 could not read ${path.relative(projectRoot, file).replace(/\\/g, "/")}: ${err.message}`);
        continue;
      }
      const label = path.relative(projectRoot, file).replace(/\\/g, "/");
      const { settings, problems } = loadSettingsText(text, label);
      if (settings) findings.push(...pluginSettingsFindings(settings, file, text, label));
      if (!committed) continue;
      read.push({ file, text });
      for (const p of problems) findings.push({ file, line: settingsLine(text, p), content: p });
      if (!settings) continue;
      if (settings.disableAllHooks === true) {
        findings.push({ file, line: settingsLine(text, '"disableAllHooks"'), content: `${label}: disableAllHooks is true, so no hook runs, Guardian's included` });
      }
      layers.push(settings);
    }
    // Guardian is installed where its hook files are; each one needs its
    // registration in the settings that load.
    const installed = REQUIRED_HOOK_REGISTRATIONS.filter((req) => fs.existsSync(path.join(dir, "hooks", req.file)));
    if (installed.length === 0) continue;
    const where = read.find((r) => r.file.endsWith("settings.json") && !r.file.endsWith("local.json")) ?? read[0];
    for (const p of missingRegistrations(layers, installed)) {
      findings.push({
        file: where?.file ?? path.join(dir, "hooks", installed[0].file),
        line: where ? settingsLine(where.text, '"hooks"') : null,
        content: `Guardian is installed but ${p} in the committed settings`,
      });
    }
  }
  return findings;
}

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

// ---------------------------------------------------------------------------
// AUDIT RULES
// Each rule is one of three kinds:
//   { id, category, severity, description, pattern, fileTypes }      regex
//   { id, ..., checkFn(files, projectRoot) -> boolean }              project
//       or -> [{ file, line, content, severity? }]: one finding per entry
//       (AGT-003); severity, one of SEVERITIES, overrides the rule's.
//       evidence: "project" when the check proves an absence across the
//       project; it then sees the project root's files on a partial scan.
//   { id, ..., fileCheckFn(content, filePath) -> [{line, content}] } per-file
// A rule with includePatterns reads only the files whose path inside the
// project matches one (fileTypes is then unused). Those files are
// collected by path, not by extension, and are never evidence for a
// project check.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// PYTHON ROUTE-HANDLER ANALYZER (1.5.0)
// ---------------------------------------------------------------------------
//
// AUTHZ-001 and AUTHZ-003 only read JS/TS, because the analyzer above
// walks brace-delimited blocks. Python backends (FastAPI, Flask,
// Starlette) got no authorization coverage at all. This is the same
// "absence inside a handler" analysis for indentation-delimited code.
//
// A handler is a function under a route decorator:
//
//     @router.post("/documents/{doc_id}")
//     async def replace(doc_id: int, user = Depends(current_user)):
//         ...
//
// In Python the auth check usually lives in the decorator stack or the
// signature (Depends(...), @login_required), not in the body. So auth and
// ownership are searched across the whole handler (decorators, signature,
// body) and side effects only in the body.
//
// Known limits, stated so nobody over-trusts a clean result:
//   - Auth applied in another file (app.include_router(..., dependencies=...),
//     middleware) is invisible here. A router-level `dependencies=[...]` in
//     the SAME file is honored and treated as auth for every handler in it.
//   - Django class-based views and URLconf routing are not recognized.
//   - This finds a handler that never mentions an owner or tenant. It does
//     not prove that a tenant check that IS present is correct.

const PY_ROUTE_DECORATOR = /^([ \t]*)@([\w.]+)\.(?:get|post|put|patch|delete|route|api_route)\s*\(/;
const PY_DEF_LINE        = /^[ \t]*(?:async\s+)?def\s+\w+/;
const PY_MAX_DECORATOR_SPAN = 40;

const PY_AUTH_PATTERNS = [
  /\bDepends\s*\(\s*[\w.]*(?:user|auth|token|session|principal|customer|staff|login|require|verify|permission|role|identity|account|tenant|api_?key)\w*/i,
  /\bSecurity\s*\(/, /\bHTTPBearer\b/, /\bOAuth2PasswordBearer\b/, /\boauth2_scheme\b/, /\bAPIKey(?:Header|Query|Cookie)\b/,
  /@[\w.]*(?:login_required|jwt_required|auth_required|requires_auth|permission_required|token_required|authenticated)\b/,
  /@[\w.]*require[sd]?_\w+/,
  /\bcurrent_user\b/, /\brequest\.user\b/, /\bg\.user\b/, /\bget_current_\w+/,
  /\bverify_(?:token|jwt|session|api_key|signature)\b/, /\bcheck_(?:auth|token|session|api_key)\w*/,
  /\bjwt\.decode\s*\(/, /\bauthenticate\w*\s*\(/,
  // An API key counts when it is read from the request or verified, not
  // on a bare mention: `ApiKey(api_key=secrets.token_hex())` creates one
  // (BUG-031).
  /\bheaders(?:\.get\s*\(\s*|\s*\[\s*)["']authorization/i, /\bx-api-key\b/i,
];

// Router-level auth: `name = APIRouter(..., dependencies=[...])` or
// `FastAPI(...)` in the same file. Only a dependency list that is itself
// auth counts (Depends(get_db) is not), and it covers only the handlers
// decorated with that router's name. A route decorator's own
// `dependencies=[...]` is part of that handler's head. Before BUG-031 any
// `dependencies=[Depends(` anywhere silenced the whole file.
const PY_ROUTER_CTOR = /^[ \t]*(\w+)\s*(?::\s*[\w.]+\s*)?=\s*(?:fastapi\.)?(?:APIRouter|FastAPI)\s*\(/gm;
const PY_DEPENDENCIES_LIST = /\bdependencies\s*=\s*\[/g;

/** Index just past the `]` that closes the `[` at `open`, quote-aware; -1 if unbalanced. */
function pyListEnd(text, open) {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"' || ch === "'") {
      const close = text.indexOf(ch, i + 1);
      if (close === -1) return -1;
      i = close;
    } else if (ch === "[" || ch === "(") {
      depth++;
    } else if (ch === "]" || ch === ")") {
      depth--;
      if (depth === 0) return i + 1;
    }
  }
  return -1;
}

/** Names of the routers in this file whose own dependencies are auth. */
function pyAuthedRouters(content) {
  const text = stripPyComments(content);
  const names = new Set();
  for (const ctor of text.matchAll(PY_ROUTER_CTOR)) {
    const open = ctor.index + ctor[0].length - 1;
    const end = skipParenGroup(text, open);
    if (end === -1) continue;
    const args = text.slice(open, end);
    for (const deps of args.matchAll(PY_DEPENDENCIES_LIST)) {
      const listOpen = deps.index + deps[0].length - 1;
      const listEnd = pyListEnd(args, listOpen);
      if (listEnd !== -1 && matchesAny(PY_AUTH_PATTERNS, args.slice(listOpen, listEnd))) names.add(ctor[1]);
    }
  }
  return names;
}

// `execute` is kept apart: it runs reads as often as writes (BUG-032).
const PY_SIDE_EFFECT_PATTERNS = [
  /\b(?:db|session|conn|connection|cursor|cur|tx|engine|database)\w*\.(?:add|add_all|delete|merge|commit|flush|bulk_\w+)\s*\(/i,
  /\.objects\.(?:create|update|delete|bulk_create|bulk_update|get_or_create|update_or_create)\s*\(/,
  /\.(?:save|insert_one|insert_many|update_one|update_many|delete_one|delete_many|replace_one)\s*\(/,
  /\b(?:send_mail|send_email|sendmail)\b/i, /\bsmtplib\b/,
  /\b(?:requests|httpx)\.(?:post|put|patch|delete)\s*\(/,
  /\bopen\s*\([^)]*["'][wax]b?\+?["']/, /\.write_(?:text|bytes)\s*\(/,
  /\bshutil\.(?:copy|move|rmtree)\w*\s*\(/, /\bos\.(?:remove|unlink|rename|replace)\s*\(/,
  /\bsubprocess\./,
];

// A database `execute` is a write unless the handler shows it is a read:
// a select is built in the body and nothing in it builds a write. An
// execute of a statement whose shape is not visible (`db.execute(stmt)`
// with stmt from elsewhere) still counts, as before.
const PY_EXECUTE = /\b(?:db|session|conn|connection|cursor|cur|tx|engine|database)\w*\.(?:execute|executemany)\s*\(/i;
const PY_SQL_READ = [
  /(?<![.\w])select\s*\(/, /\b(?:sa|sqlalchemy|sql)\.select\s*\(/,
  /["']\s*(?:WITH\b[^"']*?)?SELECT\b/i,
];
const PY_SQL_WRITE = [
  // Core constructors as calls, not methods (`params.update(...)` is a dict).
  /(?:(?<![.\w])|\b(?:sa|sqlalchemy|sql)\.)(?:insert|update|delete)\s*\(/,
  /\b(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|MERGE\s+INTO|REPLACE\s+INTO|UPSERT)\b/i,
  /\b(?:DROP|ALTER|TRUNCATE|CREATE)\s+(?:TABLE|INDEX|VIEW|SCHEMA|DATABASE)\b/i,
];

/** AUTHZ-011's side-effect test: a write, a send, a file or process action. */
function pyHasSideEffect(body) {
  if (matchesAny(PY_SIDE_EFFECT_PATTERNS, body)) return true;
  if (!PY_EXECUTE.test(body)) return false;
  return matchesAny(PY_SQL_WRITE, body) || !matchesAny(PY_SQL_READ, body);
}

// Routes that are public on purpose. Flagging a login endpoint for having
// no auth check is noise that teaches people to ignore the rule. Judged
// per path segment ("/auth/login", "/users/verify-email"), not as a
// substring, so "/api/tokens/{token_id}" is not public (BUG-031).
const PY_PUBLIC_SEGMENT = /^(?:[a-z0-9]+[-_])?(?:login|logout|signin|sign-in|signup|sign-up|register|health|healthz|healthcheck|ping|metrics|token|magic|otp|verify|reset|callback|webhooks?)(?:[-_][a-z0-9]+)*$/i;
const PY_ROUTE_PATH = /\(\s*[rbuf]*["']([^"']*)["']/i;

function isPublicPyRoute(decoratorLine) {
  const routePath = PY_ROUTE_PATH.exec(decoratorLine)?.[1];
  return routePath != null && routePath.split("/").some((segment) => PY_PUBLIC_SEGMENT.test(segment));
}

const PY_OBJECT_ID_PATTERNS = [
  /\{\w*id\w*\}/i,                     // FastAPI/Starlette path param: "/docs/{doc_id}"
  /<(?:\w+:)?\w*id\w*>/i,              // Flask path param: "/docs/<int:doc_id>"
  /\b\w+_id\s*[:,=)]/,                 // signature parameter: doc_id: int
  /\brequest\.(?:args|form|json|query_params|path_params)[\w.]*(?:\.get\s*\(|\[)\s*["']\w*id["']/i,
];

// Ownership evidence must tie the object to the authenticated caller.
// An owner or tenant column on its own proves nothing: `user_id` and
// `org_id` arrive as path or signature parameters, i.e. from the caller,
// and `filter(Document.user_id == user_id)` scopes by an attacker-chosen
// value. A 404 says the row is missing, not whose it is. Both used to
// count (BUG-030), so a textbook IDOR passed.
const PY_PRINCIPAL = String.raw`(?:current_user|request\.state\.user|request\.user|g\.user|user|principal|identity|caller)`;
const PY_OWNER_FIELD = String.raw`(?:owner|user|author|creator|tenant|team|account|customer|org(?:anization)?|workspace|company)(?:_id|Id|_uuid)?`;

const PY_OWNERSHIP_PATTERNS = [
  // A column compared with, or bound to, the caller:
  //   Document.customer_id == user.customer_id, filter_by(owner_id=current_user.id),
  //   get_object_or_404(Doc, pk=pk, owner=request.user)
  new RegExp(String.raw`\b${PY_OWNER_FIELD}\s*(?:==|!=|=)\s*${PY_PRINCIPAL}\b(?!_)`),
  // The caller on the left: `if user.id != doc.owner_id:`
  new RegExp(String.raw`\b${PY_PRINCIPAL}\.\w+\s*(?:==|!=)`),
  // Authorization helpers and policy objects.
  /\bauthorize\w*\s*\(/, /\b(?:can_access|has_access|check_access|ensure_owner|assert_owner|is_owner|require_owner)\w*\s*\(/i,
  /\bpermission\b/i, /\bmembership\b/i, /\bcollaborator\b/i, /\bassign(?:ment|ed|ee)\b/i, /\brole\b/i,
  /\btenan(?:t|cy)\b/i, /\bscope[ds]?\b/i,
  // An explicit refusal.
  /\bforbidden\b/i, /\bPermissionDenied\b/, /\bstatus_code\s*=\s*403\b/, /\bHTTP_403\w*/, /\babort\s*\(\s*403\b/,
];

// `uid = current_user.id` then `filter_by(owner_id=uid)`: a name taken
// from the caller counts like the caller (same rule as the JS side,
// principalBoundNames(), BUG-069).
const PY_PRINCIPAL_BINDING = new RegExp(String.raw`^[ \t]*(\w+)\s*=\s*${PY_PRINCIPAL}\b(?!_)`, "gm");

function pyOwnershipByBoundName(body) {
  for (const m of body.matchAll(PY_PRINCIPAL_BINDING)) {
    const n = m[1];
    const uses = [
      new RegExp(String.raw`\b${PY_OWNER_FIELD}\s*(?:==|!=|=)\s*${n}\b`),
      new RegExp(String.raw`\b${n}\s*(?:==|!=)\s*[\w.]*${PY_OWNER_FIELD}\b`),
    ];
    if (matchesAny(uses, body)) return true;
  }
  return false;
}

/** Drop `#` comments so a "# TODO: add auth" note does not count as auth. */
function stripPyComments(text) {
  return text.split("\n").map((line) => {
    const hash = line.indexOf("#");
    if (hash === -1) return line;
    // Keep the line whole when the hash sits inside a quoted string.
    const before = line.slice(0, hash);
    const quotes = (before.match(/["']/g) ?? []).length;
    return quotes % 2 === 0 ? before : line;
  }).join("\n");
}

const leadingWidth = (line) => line.match(/^[ \t]*/)[0].length;

function findPythonHandlers(content) {
  const lines = content.split("\n");
  const handlers = [];

  for (let i = 0; i < lines.length; i++) {
    const decorator = PY_ROUTE_DECORATOR.exec(lines[i]);
    if (!decorator) continue;
    const indent = decorator[1].length;

    // Walk down through any further decorators to the `def` line.
    let defLine = i;
    while (defLine < lines.length && defLine - i <= PY_MAX_DECORATOR_SPAN && !PY_DEF_LINE.test(lines[defLine])) defLine++;
    if (defLine >= lines.length || defLine - i > PY_MAX_DECORATOR_SPAN) continue;
    if (leadingWidth(lines[defLine]) !== indent) continue;

    // The signature may span lines; it ends where the brackets balance.
    let depth = 0;
    let sigEnd = defLine;
    for (; sigEnd < lines.length; sigEnd++) {
      for (const ch of lines[sigEnd]) {
        if (ch === "(" || ch === "[" || ch === "{") depth++;
        else if (ch === ")" || ch === "]" || ch === "}") depth--;
      }
      if (depth <= 0) break;
    }

    // The body is every following line indented deeper than the `def`.
    let end = sigEnd + 1;
    for (; end < lines.length; end++) {
      if (lines[end].trim() === "") continue;
      if (leadingWidth(lines[end]) <= indent) break;
    }

    // Decorators stacked above the route decorator belong to the handler too.
    let start = i;
    while (start > 0 && /^[ \t]*@/.test(lines[start - 1]) && leadingWidth(lines[start - 1]) === indent) start--;

    handlers.push({
      signature: lines[i].trim(),
      router: decorator[2],
      line: i + 1,
      head: stripPyComments(lines.slice(start, sigEnd + 1).join("\n")),
      body: stripPyComments(lines.slice(sigEnd + 1, end).join("\n")),
    });
    i = end - 1;
  }

  return handlers;
}

function checkPyMissingAuth(content) {
  const authedRouters = pyAuthedRouters(content);
  const findings = [];
  for (const handler of findPythonHandlers(content)) {
    if (authedRouters.has(handler.router)) continue;
    if (isPublicPyRoute(handler.signature)) continue;
    if (!pyHasSideEffect(handler.body)) continue;
    if (matchesAny(PY_AUTH_PATTERNS, `${handler.head}\n${handler.body}`)) continue;
    findings.push({ line: handler.line, content: handler.signature.slice(0, 120) });
  }
  return findings;
}

function checkPyMissingObjectAuthz(content) {
  const authedRouters = pyAuthedRouters(content);
  const findings = [];
  for (const handler of findPythonHandlers(content)) {
    const routerAuth = authedRouters.has(handler.router);
    const whole = `${handler.head}\n${handler.body}`;
    if (!routerAuth && !matchesAny(PY_AUTH_PATTERNS, whole)) continue; // AUTHZ-011 reports that case
    if (!matchesAny(PY_OBJECT_ID_PATTERNS, whole)) continue;
    // Any execute counts here, reads included: a read by a caller-supplied
    // id with no owner check leaks someone else's row.
    if (!matchesAny(PY_SIDE_EFFECT_PATTERNS, handler.body) && !PY_EXECUTE.test(handler.body)) continue;
    if (matchesAny(PY_OWNERSHIP_PATTERNS, whole) || pyOwnershipByBoundName(handler.body)) continue;
    findings.push({ line: handler.line, content: handler.signature.slice(0, 120) });
  }
  return findings;
}

// ---------------------------------------------------------------------------
// PATH TRAVERSAL ANALYZER: PATH-001 (JS/TS), PATH-011 (Python)
// ---------------------------------------------------------------------------
//
// A route handler that hands a request value to a file API lets the caller
// name the file: "../../.env", or an upload named "../server.js" (CWE-22).
// The fault is a flow inside one handler with no containment check on the
// way, so it is an analyzer, like AUTHZ-001.
//
// Inside each handler: the request values (sources), the names bound to
// them, and the file calls whose path arguments hold either. A value
// passes through member access, string building and the calls that build
// a path or a string (path.join, String, replace, os.path.join, Path,
// str); the result of any other call does not hold it, so basename,
// secure_filename, a helper or a database lookup ends it. A name holds a
// request value only when every binding of it does, so reassigning it
// from such a call clears it. A finding also needs no check on the way:
//   - startsWith or is_relative_to on a tainted name, path.relative, an
//     allowlist (includes, has, `in`), a pattern test, or
//   - a call that refuses ".." itself: sendFile or download with a `root`
//     option, Flask's send_from_directory.
// A check that exists is not proved correct, and a helper called with the
// value is not followed: both are stated limits. A strip of "../" is not
// containment ("....//" survives it).

// Request values a JS/TS handler reads. `params` alone counts in a handler
// that takes `{ params }` (Next.js route handlers).
const JS_PATH_SOURCES = [
  /\b(?:req|request)\??\.(?:params|query|body)\b/,
  /\b(?:req|request)\??\.files?\b[\w$.?[\]'"]*\.originalname\b/,
  /\b(?:ctx|context)\??\.(?:params|query|request\??\.body)\b/,
  /\bc\.req\.(?:param|query)\s*\(/,
  /\bsearchParams\??\.get\s*\(/,
  /\bawait\s+(?:req|request)\.(?:json|formData)\s*\(\)/,
];
const JS_NEXT_PARAMS = /(?<![\w$.])params(?![\w$])/;

// File calls. A bare name counts only where it is plainly the fs one (a
// named import from "fs" or "fs/promises"); the short and generic names
// count only on a file-system or response object.
const JS_FILE_READS = ["readFile", "readFileSync", "createReadStream", "readdir", "readdirSync", "readlink", "readlinkSync"];
const JS_FILE_WRITES = ["writeFile", "writeFileSync", "appendFile", "appendFileSync", "createWriteStream", "unlink", "unlinkSync",
  "rmSync", "rmdir", "rmdirSync", "copyFile", "copyFileSync", "cpSync", "mkdir", "mkdirSync", "renameSync", "truncateSync", "symlinkSync"];
const JS_RECEIVER_READS = ["open", "openSync", "stat", "statSync", "access", "accessSync", "realpath", "sendFile", "download", "file"];
const JS_RECEIVER_WRITES = ["rm", "cp", "rename", "truncate", "symlink"];
const JS_FILE_RECEIVER = String.raw`\b(?:fs|fsp|fsPromises|promises|fse|Bun|res|response|reply)\s*\.\s*`;
const JS_FILE_CALL = new RegExp(
  String.raw`(?:(?<![\w$.])(${[...JS_FILE_READS, ...JS_FILE_WRITES].join("|")})` +
  String.raw`|${JS_FILE_RECEIVER}(${[...JS_FILE_READS, ...JS_FILE_WRITES, ...JS_RECEIVER_READS, ...JS_RECEIVER_WRITES].join("|")}))\s*\(`, "g");
const JS_WRITE_NAMES = new Set([...JS_FILE_WRITES, ...JS_RECEIVER_WRITES]);
// Calls whose first two arguments are paths; every other call takes one.
const JS_TWO_PATHS = new Set(["copyFile", "copyFileSync", "cp", "cpSync", "rename", "renameSync", "symlink", "symlinkSync"]);
// Express's sendFile and download refuse ".." when given a root.
const JS_ROOTED_CALLS = new Set(["sendFile", "download"]);
// Calls whose result still holds the value they are given, and keywords
// that are followed by a parenthesis without being calls.
const JS_PASS_THROUGH = new Set(["join", "resolve", "normalize", "String", "decodeURIComponent", "decodeURI", "URL",
  "fileURLToPath", "concat", "replace", "replaceAll", "trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase",
  "slice", "substring", "substr", "toString", "if", "for", "while", "switch", "return", "typeof", "await", "yield", "in", "of"]);
const PY_PASS_THROUGH = new Set(["join", "joinpath", "Path", "PurePath", "PurePosixPath", "PureWindowsPath", "str", "format",
  "replace", "strip", "lstrip", "rstrip", "lower", "upper", "unquote", "unquote_plus", "normpath", "abspath", "realpath",
  "expanduser", "resolve", "absolute", "with_suffix", "with_name", "if", "elif", "while", "for", "return", "not", "and",
  "or", "in", "is", "await", "yield", "with", "assert", "lambda", "del", "raise"]);

/** The text with the arguments of every call outside `passThrough` blanked out, so a value given to one is not seen. */
function withoutOpaqueCalls(text, passThrough) {
  let out = "";
  let pos = 0;
  for (const m of text.matchAll(/([\w$]+)\s*\(/g)) {
    if (m.index < pos || passThrough.has(m[1])) continue;
    const open = m.index + m[0].length - 1;
    const end = closingBracket(text, open, text.length);
    if (end === -1) continue;
    out += `${text.slice(pos, open + 1)}${" ".repeat(end - open - 2)})`;
    pos = end;
  }
  return out + text.slice(pos);
}

/**
 * The names that hold a request value, given every binding of each name
 * as [name, expression] and a test for a source: a name holds one when
 * every binding does. `given` names hold one with no binding needed
 * (Python handler parameters).
 */
function taintedNames(bindings, isSource, given = []) {
  const byName = new Map(given.map((n) => [n, [null]]));
  for (const [name, value] of bindings) {
    if (!byName.has(name)) byName.set(name, []);
    byName.get(name).push(value);
  }
  const tainted = new Set();
  const holds = (text) => isSource(text) || [...tainted].some((n) => nameRef(n).test(text));
  for (let changed = true; changed;) {
    changed = false;
    for (const [name, values] of byName) {
      // `name = name.trim()` keeps what the name held before.
      if (tainted.has(name) || !values.every((v) => v === null || holds(v) || nameRef(name).test(v))) continue;
      tainted.add(name);
      changed = true;
    }
  }
  return { tainted, holds };
}

const nameRef = (name) => new RegExp(String.raw`(?<![\w$.])${name.replace(/\$/g, "\\$")}(?![\w$])`);

/**
 * The top-level comma-separated arguments of a call, from the text just
 * past its `(` to the `)` that closes it or the end of the line.
 * Quote-aware; a JS template literal is read whole.
 */
function callArguments(text) {
  const args = [];
  let depth = 0;
  let current = "";
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"' || ch === "'" || ch === "`") {
      let j = i + 1;
      while (j < text.length && text[j] !== ch) j += text[j] === "\\" ? 2 : 1;
      current += text.slice(i, j + 1);
      i = j;
      continue;
    }
    if (depth === 0 && (ch === ")" || ch === "\n")) break;
    if ("([{".includes(ch)) depth++;
    else if (")]}".includes(ch)) depth--;
    if (depth === 0 && ch === ",") {
      args.push(current);
      current = "";
    } else {
      current += ch;
    }
  }
  return [...args, current].map((a) => a.trim()).filter(Boolean);
}

/** Each name a declaration or an assignment binds, with the expression it is bound to. */
function* jsBindings(body) {
  const binding = /\b(?:const|let|var)\s+(\{[^}]*\}|\[[^\]]*\]|[\w$]+)\s*=(?![=>])\s*([^;\n]+)|(?<![\w$.])([\w$]+)\s*=(?![=>])\s*([^;\n]+)/g;
  for (const m of body.matchAll(binding)) {
    const target = m[1] ?? m[3];
    const value = m[2] ?? m[4];
    if (/^[{[]/.test(target)) {
      for (const part of target.slice(1, -1).split(",")) {
        const name = part.split("=")[0].split(":").pop().replace("...", "").trim();
        if (/^[\w$]+$/.test(name)) yield [name, value];
      }
    } else {
      yield [target, value];
    }
  }
}

/** The names in one JS/TS handler that hold a request value, and a test for an expression that does. */
function jsTaint(handler) {
  const sources = /\{\s*params\b[^}]*\}/.test(handler.head) ? [...JS_PATH_SOURCES, JS_NEXT_PARAMS] : JS_PATH_SOURCES;
  const bindings = [...jsBindings(handler.body)].map(([name, value]) => [name, withoutOpaqueCalls(value, JS_PASS_THROUGH)]);
  const { tainted, holds } = taintedNames(bindings, (text) => matchesAny(sources, text));
  return { tainted, holds: (text) => holds(withoutOpaqueCalls(text, JS_PASS_THROUGH)) };
}

/** A containment check on a tainted name or a request value anywhere in the handler. */
function jsContained(body, tainted) {
  const subject = String.raw`(?:${[...tainted].map((n) => n.replace(/\$/g, "\\$")).join("|") || "(?!)"}|(?:req|request)\.(?:params|query|body)\.[\w$]+)`;
  return matchesAny([
    new RegExp(String.raw`(?<![\w$.])${subject}\s*\.\s*startsWith\s*\(`),
    new RegExp(String.raw`\.(?:test|includes|has)\s*\(\s*${subject}\s*\)`),
    new RegExp(String.raw`\bpath\.relative\s*\([^)]*(?<![\w$.])${subject}(?![\w$])`),
  ], body);
}

/**
 * PATH-001: a JS/TS route handler passes a request value to a file call
 * with no containment check. A write or delete is marked [write].
 */
function checkJsPathTraversal(content) {
  const findings = [];
  for (const handler of findRouteHandlers(content)) {
    const { tainted, holds } = jsTaint(handler);
    if (jsContained(handler.body, tainted)) continue;
    let write = null;
    for (const m of handler.body.matchAll(JS_FILE_CALL)) {
      const name = m[1] ?? m[2];
      const open = m.index + m[0].length - 1;
      const end = skipParenGroup(handler.body, open);
      if (end === -1) continue;
      const args = handler.body.slice(open + 1, end).replace(/\n/g, " ");
      const paths = callArguments(args).slice(0, JS_TWO_PATHS.has(name) ? 2 : 1).join(",");
      if (!holds(paths)) continue;
      if (JS_ROOTED_CALLS.has(name) && /\broot\s*:/.test(args)) continue;
      write = JS_WRITE_NAMES.has(name);
      if (write) break;
    }
    if (write === null) continue;
    findings.push({
      line: handler.line,
      content: `${write ? "[write] " : ""}${handler.signature.replace(/\s+/g, " ").trim()}`.slice(0, 120),
    });
  }
  return findings;
}

const PY_PATH_SOURCES = [
  /\brequest\.(?:args|form|values|files|json|get_json|query_params|path_params|GET|POST|FILES)\b/,
];
// A parameter annotated with one of these cannot carry a path.
const PY_SAFE_TYPES = /\b(?:int|float|bool|UUID|date|datetime|Decimal|PositiveInt|conint)\b/;
const PY_TEXT_TYPES = /\b(?:str|Path|PurePath|PathLike|constr)\b/;
const PY_NOT_INPUT = new Set(["self", "cls", "request", "req", "response", "db", "session", "background_tasks"]);

/** Top-level comma-separated parts of a parameter list, from just past its `(`. */
function pyParams(text) {
  const params = [];
  let depth = 0;
  let current = "";
  for (const ch of text) {
    if (depth === 0 && ch === ")") break;
    if ("([{".includes(ch)) depth++;
    else if (")]}".includes(ch)) depth--;
    if (depth === 0 && ch === ",") {
      params.push(current);
      current = "";
    } else {
      current += ch;
    }
  }
  return [...params, current];
}

/**
 * The parameters of a Python handler a caller sets as text: unannotated
 * (Flask route variables) or annotated str or Path, with no int, float or
 * uuid converter in the route. UploadFile parameters are returned apart:
 * their `.filename` is the caller's.
 */
function pyInputs(handler) {
  const def = /\bdef\s+\w+\s*\(/.exec(handler.head);
  if (!def) return { names: [], uploads: [] };
  const converted = new Set([...handler.signature.matchAll(/<(?:int|float|uuid):(\w+)>/g)].map((m) => m[1]));
  const names = [];
  const uploads = [];
  for (const raw of pyParams(handler.head.slice(def.index + def[0].length))) {
    const m = /^\s*\**(\w+)\s*(?::\s*([^=]+?))?\s*(?:=\s*([\s\S]+))?$/.exec(raw);
    if (!m) continue;
    const [, name, annotation = "", fallback = ""] = m;
    if (PY_NOT_INPUT.has(name) || converted.has(name) || /\b(?:Depends|Security)\s*\(/.test(fallback)) continue;
    if (/\bUploadFile\b/.test(annotation)) uploads.push(name);
    else if (annotation === "" || (PY_TEXT_TYPES.test(annotation) && !PY_SAFE_TYPES.test(annotation))) names.push(name);
  }
  return { names, uploads };
}

// A call whose first argument is the path (two for copy, move and
// rename), and a pathlib method whose receiver is.
const PY_FILE_FUNCTION = /(?<![\w.])(open|io\.open|os\.open|aiofiles\.open|send_file|FileResponse|os\.(?:remove|unlink|rmdir|removedirs|listdir|scandir|rename|replace|makedirs|mkdir|stat)|shutil\.(?:rmtree|copy\w*|move))\s*\(/g;
const PY_FILE_METHOD = /\.(read_text|read_bytes|write_text|write_bytes|unlink|rmdir|iterdir|mkdir|open)\s*\(/g;
const PY_TWO_PATHS = /^(?:os\.(?:rename|replace)|shutil\.(?:copy\w*|move))$/;
const PY_WRITES = /(?:remove|unlink|rmdir|removedirs|rename|replace|makedirs|mkdir|rmtree|copy\w*|move|write_text|write_bytes)$/;
const PY_WRITE_MODE = /^(?:mode\s*=\s*)?["'][^"']*[wax+][^"']*["']$/;

/**
 * PATH-011: a Python route handler passes a request value to a file call
 * with no containment check. Read line by line: a call whose arguments
 * span lines is judged by its first line.
 */
function checkPyPathTraversal(content) {
  const findings = [];
  for (const handler of findPythonHandlers(content)) {
    const { names, uploads } = pyInputs(handler);
    const sources = [...PY_PATH_SOURCES, ...uploads.map((u) => new RegExp(String.raw`(?<![\w.])${u}\.filename\b`))];
    const lines = handler.body.split(/\r?\n/);
    const bindings = lines.map((line) => /^\s*(\w+)\s*(?::\s*[^=]+)?=(?!=)\s*(.+)$/.exec(line))
      .filter(Boolean).map((m) => [m[1], withoutOpaqueCalls(m[2], PY_PASS_THROUGH)]);
    const taint = taintedNames(bindings, (text) => matchesAny(sources, text), names);
    const tainted = taint.tainted;
    const holds = (text) => taint.holds(withoutOpaqueCalls(text, PY_PASS_THROUGH));
    const subject = [...tainted].join("|") || "(?!)";
    const contained = matchesAny([
      new RegExp(String.raw`(?<![\w.])(?:${subject})(?:\.resolve\(\))?\s*\.\s*(?:is_relative_to|relative_to|startswith)\s*\(`),
      new RegExp(String.raw`\bstr\(\s*(?:${subject})\s*\)\s*\.startswith\s*\(`),
      new RegExp(String.raw`(?<![\w.])(?:${subject})\s+(?:not\s+)?in\s+[\w.({[]`),
      new RegExp(String.raw`\b(?:re\.(?:fullmatch|match)|commonpath)\s*\([^)]*(?<![\w.])(?:${subject})(?!\w)`),
    ], handler.body);
    if (contained) continue;
    let write = null;
    const consider = (paths, isWrite) => {
      if (holds(paths)) write = write || isWrite;
    };
    for (const line of lines) {
      for (const m of line.matchAll(PY_FILE_FUNCTION)) {
        const args = callArguments(line.slice(m.index + m[0].length));
        consider(args.slice(0, PY_TWO_PATHS.test(m[1]) ? 2 : 1).join(","),
          PY_WRITES.test(m[1]) || args.slice(1).some((a) => PY_WRITE_MODE.test(a)));
      }
      for (const m of line.matchAll(PY_FILE_METHOD)) {
        // The receiver: the expression before the call, without a leading
        // assignment, return, await, yield or with.
        const receiver = line.slice(0, m.index).replace(/^\s*(?:\w+\s*(?::[^=]+)?=(?!=)|return\b|await\b|yield\b|with\b)\s*/, "");
        const args = callArguments(line.slice(m.index + m[0].length));
        consider(receiver, PY_WRITES.test(m[1]) || (m[1] === "open" && args.some((a) => PY_WRITE_MODE.test(a))));
      }
      if (write) break;
    }
    if (write === null) continue;
    findings.push({ line: handler.line, content: `${write ? "[write] " : ""}${handler.signature}`.slice(0, 120) });
  }
  return findings;
}

/**
 * Read a file for a project check (checkFn). A file that vanished or
 * cannot be read between collectFiles() and the check contributes no
 * text, and the reader says so on stderr (never stdout, so --json stays
 * clean). Pre-fix DEP-001 read with a bare readFileSync and one such
 * file threw out of runAudit (BUG-055).
 */
function readForCheck(file, ruleId, root) {
  try {
    return fs.readFileSync(file, "utf8");
  } catch (err) {
    console.warn(
      `⚠️  [OTLC GUARDIAN] ${ruleId} could not read ` +
      `${path.relative(root, file).replace(/\\/g, "/")}: ${err.message}`
    );
    return "";
  }
}

// ---------------------------------------------------------------------------
// WEB-002 SUPPORT: nginx server block with no Content-Security-Policy (1.5.0)
// ---------------------------------------------------------------------------

const NGINX_FILE_HINT   = /(?:nginx|sites-(?:available|enabled)|conf\.d)[^\n]*$|\.conf(?:\.template)?$/i;
const NGINX_SERVER_OPEN = /\bserver\s*\{/;
const NGINX_SERVER_DIRECTIVE = /\b(?:listen|server_name)\b/;
const CSP_ANYWHERE = /content-security-policy|\bhelmet\s*\(|\bTalisman\s*\(|flask_talisman|\bCSP_DEFAULT_SRC\b|django[-_]csp|\bcsp\.middleware\b|ContentSecurityPolicy/i;
const CONFIG_SCAN_SIZE_CAP = 512 * 1024;

// Comment syntax by file kind, so a note that names a policy ("# TODO:
// add_header Content-Security-Policy") is not read as setting one (BUG-038).
const HASH_COMMENT_EXTS = new Set([".py", ".yml", ".yaml", ".sh", ".toml", ".conf", ".env"]);
const C_COMMENT_EXTS    = new Set([...JS_TS_EXTS, ".css", ".scss"]);
const MARKUP_EXTS       = new Set([".html", ".htm", ".vue", ".svelte"]);

/**
 * An nginx server block: a `server {` opener with a `listen` or
 * `server_name` after it. Two linear searches; the single lazy regex
 * this replaces retried from every opener and went quadratic on a file
 * of unmatched openers (BUG-038).
 */
function hasNginxServerBlock(text) {
  const open = NGINX_SERVER_OPEN.exec(text);
  return open !== null && NGINX_SERVER_DIRECTIVE.test(text.slice(open.index + open[0].length));
}

/** Drop `//` and `/* *\/` comments, leaving string and template literals whole. */
function stripCComments(text) {
  let out = "";
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    const next = text[i + 1];
    if (ch === "/" && next === "/") {
      const nl = text.indexOf("\n", i);
      i = nl === -1 ? text.length : nl;
      continue;
    }
    if (ch === "/" && next === "*") {
      const close = text.indexOf("*/", i + 2);
      i = close === -1 ? text.length : close + 2;
      out += " ";
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") {
      let j = i + 1;
      while (j < text.length && text[j] !== ch && !(ch !== "`" && text[j] === "\n")) {
        j += text[j] === "\\" ? 2 : 1;
      }
      out += text.slice(i, j + 1);
      i = j + 1;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

const stripMarkupComments = (text) => text.replace(/<!--[\s\S]*?(?:-->|$)/g, " ");

/** The text of `file` with its comments removed, by file kind. */
function withoutComments(file, text) {
  const ext = path.extname(file).toLowerCase();
  if (C_COMMENT_EXTS.has(ext)) return stripCComments(text);
  if (MARKUP_EXTS.has(ext)) return stripMarkupComments(text);
  if (HASH_COMMENT_EXTS.has(ext) || NGINX_FILE_HINT.test(file.replace(/\\/g, "/"))) return stripPyComments(text);
  return text;
}

function readSmallText(file) {
  try {
    if (fs.statSync(file).size > CONFIG_SCAN_SIZE_CAP) return "";
    return fs.readFileSync(file, "utf8");
  } catch (err) {
    // Unreadable (permissions, vanished mid-scan): it cannot count as
    // evidence either way, so it contributes nothing.
    return "";
  }
}

/**
 * True when the project ships an nginx server block and nothing in the
 * project sets a Content-Security-Policy (not nginx, not app middleware,
 * not a meta tag). nginx config files usually have no code extension, so
 * they are collected here and not through the rule's fileTypes. Both
 * sides are read with comments removed: a commented-out server block
 * serves nothing and a comment naming the policy sets nothing (BUG-038).
 */
function nginxWithoutCsp(files, projectRoot) {
  const nginxConfigs = collectFiles(projectRoot, [])
    .filter((f) => NGINX_FILE_HINT.test(f.replace(/\\/g, "/")))
    .map((f) => stripPyComments(readSmallText(f)))
    .filter(hasNginxServerBlock);
  if (nginxConfigs.length === 0) return false;
  if (nginxConfigs.some((text) => CSP_ANYWHERE.test(text))) return false;
  return !files.some((f) => CSP_ANYWHERE.test(withoutComments(f, readSmallText(f))));
}

// ---------------------------------------------------------------------------
// WEB-001 SUPPORT: credential words in browser-storage writes (BUG-033)
// ---------------------------------------------------------------------------
//
// A storage key or identifier names a credential when one of its words is
// token, jwt, bearer, credential(s), api key, session id or access key.
// Words split at non-letters and at camelCase changes, so "customer_token",
// "authToken", "TOKEN_KEY" and "accessToken" are credentials and
// "refreshCount", "themeTokens", "showTokenCount" and "tokenizer" are not.
// A single /i regex cannot see a camelCase boundary (it folds [a-z] and
// [A-Z] together), so the words are spelled case-insensitively by ci()
// and the boundaries stay case-sensitive. Must stay above AUDIT_RULES,
// which reads WEB_TOKEN_STORAGE while it is built.

const ci = (word) => word.replace(/[a-z]/g, (ch) => `[${ch}${ch.toUpperCase()}]`);
const WEB_WORD_START = String.raw`(?:(?<![A-Za-z])|(?<=[a-z])(?=[A-Z]))`;
const WEB_WORD_END   = String.raw`(?![a-z])(?!(?<=[A-Z])[A-Z])`;
const WEB_CREDENTIAL_WORD = WEB_WORD_START + "(?:" + [
  ci("credentials"), ci("credential"), ci("token"), ci("jwt"), ci("bearer"),
  `${ci("api")}[_-]?${ci("key")}`, `${ci("session")}[_-]?${ci("id")}`, `${ci("access")}[_-]?${ci("key")}`,
].join("|") + ")" + WEB_WORD_END;

const WEB_QUOTE = "[\"'`]";
const WEB_KEY_LITERAL = `${WEB_QUOTE}[^"'\`\\n]{0,200}?${WEB_CREDENTIAL_WORD}[^"'\`\\n]{0,200}${WEB_QUOTE}|${WEB_QUOTE}${ci("refresh")}${WEB_QUOTE}`;
const WEB_KEY_IDENT = String.raw`[\w$.]{0,64}?` + WEB_CREDENTIAL_WORD + String.raw`[\w$]{0,64}`;
// An identifier that ends in a credential word: accessToken, res.jwt, ACCESS_TOKEN.
const WEB_VALUE_IDENT = String.raw`(?<![\w$])[\w$]{0,64}?` + WEB_CREDENTIAL_WORD + String.raw`(?![\w$])`;

const WEB_TOKEN_STORAGE = new RegExp(
  String.raw`\b(?:localStorage|sessionStorage)(?:` +
    String.raw`\.setItem\s*\(\s*(?:${WEB_KEY_LITERAL}|${WEB_KEY_IDENT})\s*,` +
    String.raw`|\.setItem\s*\(\s*[^,()]{1,200},[^;\n]{0,200}?${WEB_VALUE_IDENT}` +
    String.raw`|\.[\w$]{0,64}?${WEB_CREDENTIAL_WORD}[\w$]{0,64}\s*=(?!=)` +
    String.raw`|\[\s*(?:${WEB_KEY_LITERAL})\s*\]\s*=(?!=)` +
  ")"
);

const AUDIT_RULES = [
  // --- SECRETS ---
  //
  // SEC-001 (and the other sk-* rules): the pre-1.1.1 pattern was
  // `/sk-[a-zA-Z0-9]{20,}/` which silently missed both current-format
  // OpenAI project keys (`sk-proj-...`) and Anthropic Claude keys
  // (`sk-ant-api03-...`) because the hyphen after the provider tag is
  // outside [a-zA-Z0-9]. The regex stopped matching at 4 chars - far
  // below the {20,} threshold - and reported files as clean. A leaked
  // current-format key would pass the audit with no finding.
  //
  // Fix: split into provider-labelled rules so the violation report
  // names the provider the operator just leaked, and keep a legacy
  // fallback for historical `sk-` tokens still in circulation.
  //
  // Every secret the runtime SECRET_PATTERNS (01-injection-guard.js and
  // security/injection_guard.py) knows has an audit rule here. The two
  // tables stay separate because this engine is one self-contained file;
  // the "BUG-054" block in tests/audit.test.js maps each GUARD-SEC id to
  // its audit rule and fails when a runtime pattern has none.
  {
    id: "SEC-001", category: "Secrets", severity: "CRITICAL",
    description: "Hardcoded OpenAI Project API key (sk-proj-...)",
    pattern: /sk-proj-[a-zA-Z0-9_-]{20,}/,
    fileTypes: SECRET_FILE_EXTS,
  },
  {
    id: "SEC-010", category: "Secrets", severity: "CRITICAL",
    description: "Hardcoded Anthropic API key or OAuth token (sk-ant-api, -oat, -admin)",
    pattern: /sk-ant-(?:api|oat|admin)\d{2}-[a-zA-Z0-9_-]{20,}/,
    fileTypes: SECRET_FILE_EXTS,
  },
  {
    id: "SEC-001b", category: "Secrets", severity: "CRITICAL",
    description: "Hardcoded OpenAI API key (legacy sk- format)",
    // The key starts a word: task-, disk- and risk- ids are not keys (BUG-083).
    pattern: /(?<![a-zA-Z0-9])sk-(?!proj-|ant-api\d{2}-)[a-zA-Z0-9]{20,}/,
    fileTypes: SECRET_FILE_EXTS,
  },
  {
    id: "SEC-002", category: "Secrets", severity: "CRITICAL",
    description: "Hardcoded AWS access key",
    pattern: /AKIA[0-9A-Z]{16}/,
    fileTypes: SECRET_FILE_EXTS,
  },
  {
    id: "SEC-003", category: "Secrets", severity: "CRITICAL",
    // Classic (ghp_), OAuth (gho_), user-to-server (ghu_), server
    // (ghs_), refresh (ghr_) and fine-grained (github_pat_) tokens.
    description: "Hardcoded GitHub token",
    pattern: /gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,}/,
    fileTypes: SECRET_FILE_EXTS,
  },
  {
    id: "SEC-004", category: "Secrets", severity: "CRITICAL",
    description: "Private key embedded in code",
    // Any PEM private key header: bare, RSA, EC, DSA, OPENSSH, ENCRYPTED.
    pattern: /-----BEGIN\s+(?:[A-Z0-9]+\s+){0,3}PRIVATE\s+KEY-----/,
    fileTypes: SECRET_FILE_EXTS,
  },
  {
    id: "SEC-005", category: "Secrets", severity: "HIGH",
    description: "Inline password assignment",
    // The key may be quoted itself: "password": "..." in JSON or a Python
    // dict (BUG-076). A value of plain words that holds the word
    // "password" is the field's label or a placeholder ("Password",
    // "Enter your password" in a locale file), not a secret.
    pattern: /password["']?\s*[:=]\s*["'][^"']{6,}["']/i,
    excludeLinePatterns: [/password["']?\s*[:=]\s*["'][A-Za-z ,.:!?()-]*\bpassword\b[A-Za-z ,.:!?()-]*["']/i],
    fileTypes: SECRET_FILE_EXTS,
  },
  {
    id: "SEC-006", category: "Secrets", severity: "HIGH",
    description: "Hardcoded API key assignment",
    // A quoted key counts, and a value of plain words that names an API
    // key ("Your API key") is a label, as for SEC-005 (BUG-076).
    pattern: /api[_-]?key["']?\s*[:=]\s*["'][^"']{8,}["']/i,
    excludeLinePatterns: [/api[_-]?key["']?\s*[:=]\s*["'][A-Za-z ,.:!?()-]*\bapi[ _-]?key\b[A-Za-z ,.:!?()-]*["']/i],
    fileTypes: SECRET_FILE_EXTS,
    excludePatterns: TEST_FILE_EXCLUDES,
  },
  {
    // SEC-011: connection strings with embedded credentials.
    // Previously nothing in the audit flagged something like
    //   "postgresql://admin:hunter2@db.internal:5432/prod"
    // even though every part of the Guardian philosophy treats that as
    // a hardcoded secret. Covers the common protocols developers pin
    // into source without thinking: postgres, mysql, mongodb
    // (including mongodb+srv SRV records), redis/rediss, and amqp/amqps.
    // User part uses `*` so the redis "password only" variant
    // (`redis://:mypass@host`) also matches. Character classes
    // exclude `@` and `/` so the regex cannot walk past the credential
    // boundary into the host portion. Both credential parts are
    // length-bounded, as at runtime: unbounded, a long run of
    // "redis://a:b" with no "@" made the match quadratic.
    id: "SEC-011", category: "Secrets", severity: "HIGH",
    description: "Connection string with embedded credentials (user:pass@host)",
    pattern: /(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqps?):\/\/[^:@\/\s"'`]{0,256}:[^@\s"'`]{1,512}@/i,
    fileTypes: SECRET_FILE_EXTS,
  },
  {
    id: "SEC-012", category: "Secrets", severity: "CRITICAL",
    description: "Hardcoded Google API key (AIza...)",
    pattern: /AIza[0-9A-Za-z\-_]{35}/,
    fileTypes: SECRET_FILE_EXTS,
  },
  {
    id: "SEC-013", category: "Secrets", severity: "CRITICAL",
    description: "Hardcoded Slack token (xoxb-, xoxp-, ...)",
    pattern: /xox[abprs]-[A-Za-z0-9-]{10,}/,
    fileTypes: SECRET_FILE_EXTS,
  },
  {
    id: "SEC-014", category: "Secrets", severity: "CRITICAL",
    description: "Hardcoded Stripe live key (sk_live_, rk_live_)",
    pattern: /[sr]k_live_[A-Za-z0-9]{20,}/,
    fileTypes: SECRET_FILE_EXTS,
  },

  // --- HARDCODED CONFIG ---
  {
    id: "CFG-001", category: "Configuration", severity: "HIGH",
    description: "Hardcoded localhost URL",
    pattern: /["'`]https?:\/\/localhost:\d+/,
    fileTypes: JS_TS_PY_EXTS,
    excludePatterns: TEST_FILE_EXCLUDES,
  },
  {
    id: "CFG-002", category: "Configuration", severity: "HIGH",
    description: "Hardcoded 127.0.0.1 address",
    pattern: /["'`]https?:\/\/127\.0\.0\.1/,
    fileTypes: JS_TS_PY_EXTS,
    excludePatterns: TEST_FILE_EXCLUDES,
  },
  // CFG-003: hardcoded IP address. Excludes test files via the
  // standard TEST_FILE_EXCLUDES list. The excludeLinePatterns list
  // below distinguishes "binding to localhost" (security best
  // practice - refuses external connections) from "URL pointing at a
  // hardcoded IP" (real config leak). Pre-1.2.2 the rule conflated
  // those two opposite things and flagged the safe form as a bug,
  // which is actively misleading security advice. The bind-context
  // patterns are anchored on the syntactic shape of the listen / bind
  // call so they cannot match a URL string in the same line.
  {
    id: "CFG-003", category: "Configuration", severity: "MEDIUM",
    description: "Hardcoded IP address (potential config leak)",
    pattern: /["'`]\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}["'`]/,
    fileTypes: JS_TS_PY_EXTS,
    excludePatterns: TEST_FILE_EXCLUDES,
    excludeLinePatterns: [
      /\bhost\s*[:=]\s*["'`]\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}["'`]/,         // host: '127.0.0.1' / host = '127.0.0.1'
      /\.listen\s*\([^,)]*,\s*["'`]\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}["'`]/,  // .listen(port, '127.0.0.1', ...)
      /\bbind\s*\(\s*["'`]\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}["'`]/,           // bind('127.0.0.1', ...)
    ],
  },

  // --- ERROR HANDLING ---
  //
  // ERR-001: a catch block whose body contains only whitespace and/or
  // comments. The pre-1.1.1 pattern was `catch (...) { }` - literal empty
  // braces only - which missed the most common lazy-dev variant:
  //   try { ... } catch (e) { /* silent failure */ }
  // The comment makes the body non-empty to a character counter but
  // identically harmful to error handling: exceptions are swallowed,
  // recovery paths never execute, and the operator sees no log line
  // when production breaks. The updated pattern accepts any sequence
  // of whitespace, `//` line comments, and `/* ... */` block comments
  // inside the braces and treats that as "silent" for audit purposes.
  //
  // Multiline is required because a multi-line catch body spans lines;
  // the scanner passes whole-file content in so the dotall class works
  // end-to-end.
  {
    id: "ERR-001", category: "Error Handling", severity: "HIGH",
    description: "Silent catch block - swallows errors (empty or comments-only body)",
    pattern: /catch\s*\([^)]*\)\s*\{\s*(?:\/\/[^\n]*\n\s*|\/\*[\s\S]*?\*\/\s*)*\}/,
    fileTypes: JS_TS_EXTS,
    wholeFile: true,
  },
  {
    id: "ERR-002", category: "Error Handling", severity: "HIGH",
    description: "catch block with only console.log - not structured logging",
    pattern: /catch\s*\([^)]*\)\s*\{\s*console\.log/,
    fileTypes: JS_TS_EXTS,
  },
  {
    id: "ERR-003", category: "Error Handling", severity: "MEDIUM",
    description: "console.log() in non-test code - use structured logger",
    pattern: /console\.log\(/,
    fileTypes: JS_TS_EXTS,
    excludePatterns: TEST_FILE_EXCLUDES,
  },

  // --- API DESIGN ---
  {
    id: "API-001", category: "API Design", severity: "MEDIUM",
    description: "API route without version prefix (/api/v1/...)",
    pattern: /(?:app|router)\.(?:get|post|put|patch|delete)\s*\(\s*["'`]\/api\/(?!v\d)/,
    fileTypes: JS_TS_EXTS,
  },

  // --- SECURITY PATTERNS ---
  {
    // Any string-to-code call, whatever its argument: the audit cannot
    // tell user input from a constant, so the description says what is
    // matched. The lookbehind keeps `retrieval(` and Puppeteer's
    // `page.$eval(` out (BUG-040); `window.eval(` still matches.
    id: "INJ-001", category: "Injection Risk", severity: "CRITICAL",
    description: "eval() or new Function() runs a string as code - injection risk",
    pattern: /(?<![\w$])eval\s*\(|\bnew\s+Function\s*\(/,
    fileTypes: JS_TS_EXTS,
  },
  {
    id: "INJ-002", category: "Injection Risk", severity: "HIGH",
    description: "innerHTML assignment - potential XSS",
    // = and +=, never the first = of a comparison (BUG-082).
    pattern: /\.innerHTML\s*\+?=(?!=)/,
    excludePatterns: TEST_FILE_EXCLUDES,
    fileTypes: JS_TS_EXTS,
  },
  {
    id: "INJ-003", category: "Injection Risk", severity: "HIGH",
    description: "dangerouslySetInnerHTML - potential XSS (ensure sanitized)",
    pattern: /dangerouslySetInnerHTML/,
    fileTypes: JS_TS_EXTS,
  },
  //
  // INJ-004 / INJ-005: raw SQL detection. The README has claimed "raw SQL"
  // detection for a long time, but prior to 1.1.1 no rule implemented it.
  // A planted test file with `db.raw("SELECT * FROM users WHERE id = " + id)`
  // received zero findings and sailed past the audit. Fixed here.
  //
  // INJ-004 catches the concatenation form: a query keyword followed by
  // a string concatenation in the same query. Matches both single and
  // double quotes, both template literals (backticks), and covers the
  // common DB driver entry points (query, execute, raw, run, all).
  //
  // INJ-005 catches interpolation inside a template literal containing
  // SQL - `db.query(\`SELECT * FROM users WHERE id = ${userId}\`)`.
  // Template strings with ${} are just as dangerous as + concatenation;
  // many junior devs think the backticks make them "different" but the
  // value still lands in the query string unescaped.
  //
  // Both rules are wholeFile: true because SQL queries frequently span
  // multiple lines and the string concat or interpolation may not sit
  // on the same physical line as the query verb.
  {
    id: "INJ-004", category: "Injection Risk", severity: "CRITICAL",
    description: "Raw SQL built with string concatenation - SQL injection risk",
    // Verbs deliberately limited to the ones that are unambiguously
    // "pass this string to the database": `query`, `execute`, `exec`,
    // `raw`, `prepare`. Looser verbs like `get`/`run`/`all` are common
    // in HTTP clients (axios.get), array methods, and build tools - 
    // including them would produce too many false positives to be
    // worth it. If your ORM uses one of those verbs, add a custom rule
    // in your own fork rather than loosening the default.
    //
    // Bounded lazy spans (`{0,300}?`) around the SQL keyword so queries
    // whose content contains a nested apostrophe like
    //   db.raw("DELETE FROM sessions WHERE id = '" + sid + "'")
    // still match. A prior [^`'"]* form tried to skip the inner quote
    // and either matched at the wrong boundary or not at all. The
    // quantifier bound prevents catastrophic backtracking on pathological
    // inputs - 300 chars is long enough for a realistic query and short
    // enough that worst-case work is millisecond-scale.
    pattern: /\b(?:query|execute|exec|raw|prepare)\s*\(\s*['"`][\s\S]{0,300}?(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b[\s\S]{0,300}?['"`]\s*\+/i,
    fileTypes: JS_TS_PY_EXTS,
    wholeFile: true,
  },
  {
    id: "INJ-005", category: "Injection Risk", severity: "CRITICAL",
    description: "Raw SQL in template literal with ${} interpolation - SQL injection risk",
    pattern: /\b(?:query|execute|exec|raw|prepare)\s*\(\s*`[^`]*(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b[^`]*\$\{[^`]*`/i,
    fileTypes: JS_TS_EXTS,
    wholeFile: true,
  },
  //
  // INJ-005b (new in 1.3.0) - variable-indirection companion to INJ-005.
  //
  // The pre-1.3.0 INJ-005 required the backtick template to be the first
  // argument of `query|execute|exec|raw|prepare`. A simple two-line refactor
  // bypassed the rule entirely:
  //
  //   const sql = `SELECT * FROM users WHERE id = ${userId}`;
  //   db.query(sql);
  //
  // The SQL is still unparameterized; the user input is still spliced into
  // the query text; the injection surface is identical - but the old regex
  // only saw `db.query(sql)` (no backtick, no match) and the bug sailed
  // through the audit.
  //
  // INJ-005b catches the DECLARATION SITE instead of the CALL site. Writing
  //   `SELECT ... ${x}`
  // anywhere in a source file is independently dangerous: if that line
  // exists, the code is broken whether the variable is then passed directly
  // to `db.query(sql)` or through ten more levels of indirection.
  //
  // Both rules are kept. A single vulnerable line like
  //   db.query(`SELECT * FROM u WHERE id = ${id}`)
  // fires both INJ-005 and INJ-005b - slightly redundant but harmless,
  // and splitting them lets the two match independently so a project
  // using only one form still gets caught. Running INJ-005b as a
  // `wholeFile` rule means a multi-line template literal split across
  // several physical lines is still detected.
  //
  // ── 1.4.1 PRECISION REWRITE (BUG-001) ──────────────────────────────
  //
  // The 1.3.0 pattern required only a lone SQL verb plus an
  // interpolation. `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `DROP`, and
  // `ALTER` are also ordinary English words, so ordinary UI strings
  // matched and were reported as CRITICAL SQL injection:
  //
  //   window.confirm(`Delete asset ${asset.name}?`)
  //   console.error(`Failed to update record ${record.id}:`, err)
  //   <span>{`Delete ${count} items`}</span>
  //
  // A real audit of a Base44-generated project returned 6 CRITICAL
  // findings, all six false positives from this one rule. In any
  // codebase on an ORM with no direct SQL, every match was noise. For a
  // security tool that is the worst failure mode there is: the fix
  // users reach for is switching the tool off.
  //
  // The handoff doc proposed inverting this rule to a call-site match
  // (only flag templates passed to `.query(`/`.execute(`/`.raw(`). That
  // would be wrong. A call-site match is precisely what INJ-005 already
  // does, so INJ-005b would become a duplicate and the variable-
  // indirection bypass it exists to close would reopen. The declaration
  // site is the whole point of this rule and has to stay.
  //
  // Fix instead by raising the EVIDENCE BAR for what counts as SQL.
  // Real SQL has clause structure; English prose does not. Requiring
  // each verb to appear with its mandatory companion keyword
  // (SELECT..FROM, INSERT INTO, UPDATE..SET, DELETE FROM, DROP TABLE,
  // ALTER TABLE, TRUNCATE TABLE) removes the false positives without
  // losing real coverage, because valid SQL essentially always carries
  // the companion clause. "Delete asset" has no FROM; "failed to
  // update record" has no SET.
  //
  // No secondary lower-severity hint is emitted for near-misses. The
  // handoff suggested one, but a MEDIUM noise channel reinstates the
  // exact problem this fix exists to remove, and the clause-pair test
  // is orthogonal to the call site - a custom DB wrapper is still
  // caught as long as the SQL it builds is really SQL.
  {
    id: "INJ-005b", category: "Injection Risk", severity: "CRITICAL",
    description: "Template-literal SQL with ${} interpolation - SQL injection risk (variable form)",
    // The leading `(?<!\bsql)` clears the sql-guard tagged template
    // (`sql\`SELECT * FROM users WHERE id = ${id}\``). That tag is
    // security/04-sql-guard.js's auto-parameterizing helper - it is the
    // remediation for this bug class, not an instance of it, and
    // flagging the fix is how you teach people to stop applying it.
    //
    // The `(?=[^`]*\$\{)` lookahead asserts the template contains an
    // interpolation SOMEWHERE, rather than requiring it to sit after
    // the clause pair. Position matters: in
    //   `SELECT ${columns} FROM users`
    // the only interpolation appears between the verb and its
    // companion clause, and a pattern demanding `${` after `FROM`
    // would miss a genuinely unparameterized query.
    pattern: /(?<!\bsql)`(?=[^`]*\$\{)[^`]*(?:\bSELECT\b[^`]*?\bFROM\b|\bINSERT\s+INTO\b|\bUPDATE\b[^`]*?\bSET\b|\bDELETE\s+FROM\b|\b(?:DROP|ALTER|TRUNCATE)\s+(?:TABLE|DATABASE|INDEX|VIEW|SCHEMA)\b)[^`]*`/i,
    fileTypes: JS_TS_EXTS,
    wholeFile: true,
    // This rule is very noisy on documentation files that show the pattern
    // as an example of what NOT to do (e.g. STANDARDS.md, an ORM README).
    // The per-file `otlc-guardian:audit-exempt` marker and the central
    // allowlist short-circuit it at the scanner layer, so no per-rule
    // exclude list is needed here. (`otlc-guardian:doc` has no effect on
    // the audit.)
  },
  {
    id: "INJ-006", category: "Injection Risk", severity: "CRITICAL",
    description: "Python SQL with f-string or % formatting - SQL injection risk",
    // Python equivalents: f"SELECT ... {user}" and "SELECT ... %s" % (user,).
    // cursor.execute is the standard entry point; sqlalchemy's
    // session.execute(text(...)) with f-strings is also caught here.
    //
    // Pre-1.3.0 the inner character class was `[^"']*` which excluded BOTH
    // quote styles. That meant any real-world f-string containing a literal
    // like `WHERE name = 'admin'` broke the match and the rule silently
    // did nothing on most production-shaped SQL.
    //
    // Fix (1.3.0): split into quote-specific alternation branches so each
    // outer quote style allows the opposite inner quote style through.
    //
    //   Branch 1: f"..." - inner class is `[^"]` (allows `'`)
    //   Branch 2: f'...' - inner class is `[^']` (allows `"`)
    //   Branch 3: "..." % (user,) / '...' % (user,) - legacy % formatting
    //             (same two inner classes for the same reason)
    //
    // The third branch also catches `.execute("SELECT ... %s" % user)` via
    // the trailing `%` operator - the old regex had this branch as well,
    // now split into two quote-specific sub-branches.
    pattern: /\bexecute\s*\(\s*(?:f"[^"]*(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b[^"]*\{[^"]*"|f'[^']*(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b[^']*\{[^']*'|"[^"]*(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b[^"]*%[sd][^"]*"\s*%|'[^']*(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b[^']*%[sd][^']*'\s*%)/i,
    fileTypes: [".py"],
    wholeFile: true,
  },

  // --- DEPLOYMENT ---
  //
  // DEP-001 is gated on `looksLikeHttpServer()` so it only fires when the
  // project actually has an HTTP server framework (express, fastify, koa,
  // fastapi, flask, ...) or clearly calls `.listen(` / `createServer(` in
  // source. Pre-1.2.4 the rule fired on every project without a "health"
  // substring, which produced spurious findings on CLI tools, static
  // sites, libraries, notebooks, and desktop apps - none of which should
  // have a /health endpoint. The gate mirrors how `isPythonProject()` in
  // bin/guardian.js only requires the Python injection module when the
  // project actually looks Python-shaped. See 1.2.4 CHANGELOG entry.
  {
    id: "DEP-001", category: "Deployment", severity: "MEDIUM",
    description: "No health check endpoint found",
    pattern: null, // checked separately
    fileTypes: [],
    // 1.3.1: signature is `(files, projectRoot)`. The second arg is
    // the upward-walked project root, NOT the scan target. That lets
    // looksLikeHttpServer find the manifest even when the user runs
    // `guardian audit ./src` from a project whose package.json lives
    // one level up. Pre-1.3.1 the manifest check failed silently in
    // that case and the rule fell through to the source-pattern
    // fallback (which still worked for express because of `app.listen`,
    // but failed for projects whose framework only registered via the
    // manifest).
    evidence: "project",
    checkFn: (files, projectRoot) => {
      if (!looksLikeHttpServer(projectRoot, files)) return false;
      // A .env holds settings, not routes: HEALTHCHECK_URL=... is no
      // evidence that the app serves a health endpoint.
      return !files.some((f) =>
        !DOTENV_FILE.test(path.basename(f)) &&
        /health/.test(readForCheck(f, "DEP-001", projectRoot).toLowerCase()));
    },
  },
  {
    id: "DEP-002", category: "Deployment", severity: "LOW",
    description: ".env file present - should not be committed",
    pattern: null,
    fileTypes: [],
    // BUG-039: collectFiles() keeps a bare .env (DOTENV_FILE) even though
    // it has no extension. A .env that git ignores and does not track is
    // the correct setup, so only one git cannot vouch for is reported.
    checkFn: (files) => files.some((f) => DOTENV_FILE.test(path.basename(f)) && !keptOutOfGit(f)),
  },

  // --- AUTHORIZATION (1.4.0) ---
  //
  // Sourced from two field guides stored verbatim in guides/:
  //   guides/securing-endpoints.md - unauthenticated + under-authenticated routes
  //   guides/authorization-idor.md - "authenticated" is not "authorized"
  //
  // AUTHZ-001 and AUTHZ-003 use the per-file analyzer above rather than a
  // regex, because both describe the ABSENCE of a check inside a block.
  // AUTHZ-002 and AUTHZ-004 are genuine line patterns and stay regexes.
  {
    id: "AUTHZ-001", category: "Authorization", severity: "CRITICAL",
    description: "Route handler performs a side effect with no authentication check",
    pattern: null,
    fileTypes: JS_TS_EXTS,
    excludePatterns: TEST_FILE_EXCLUDES,
    fileCheckFn: checkMissingAuth,
  },
  {
    // The impersonation bug: identity read from the request instead of
    // derived from a verified session. `req.body.userId` is attacker-
    // controlled by definition - anyone can send any value.
    //
    // Excludes the assignment direction (`req.body.userId = user.id`),
    // which is code WRITING a verified identity into the payload before
    // forwarding it, not code trusting an inbound one.
    id: "AUTHZ-002", category: "Authorization", severity: "CRITICAL",
    description: "User identity read from request body/query - derive it from the verified session instead",
    pattern: /\b(?:req|request)\.(?:body|query)\.(?:userId|user_id|email|role|isAdmin|is_admin|accountId|tenantId)\b(?!\s*=[^=])/,
    fileTypes: JS_TS_EXTS,
    excludePatterns: TEST_FILE_EXCLUDES,
  },
  {
    id: "AUTHZ-003", category: "Authorization", severity: "CRITICAL",
    description: "IDOR - authenticated handler acts on a caller-supplied object ID with no ownership check",
    pattern: null,
    fileTypes: JS_TS_EXTS,
    excludePatterns: TEST_FILE_EXCLUDES,
    fileCheckFn: checkMissingObjectAuthz,
  },
  {
    // Shared-secret comparison with `===` is not constant time. String
    // equality short-circuits on the first differing byte, which leaks
    // the secret one byte at a time to an attacker who can time the
    // response. The correct primitive is crypto.timingSafeEqual.
    //
    // excludeLinePatterns clears the line when timingSafeEqual is
    // already present - that is the length pre-check the correct
    // implementation performs before the constant-time compare.
    // The secret can sit on EITHER side of the operator - both
    //   provided === process.env.INTERNAL_API_SECRET
    //   process.env.INTERNAL_API_SECRET === provided
    // are the same bug, and real code writes it both ways. A
    // left-hand-only pattern missed the first form entirely. The
    // operand alternation also covers bracket access
    // (`req.headers["x-internal-secret"]`), which is how header
    // secrets are almost always read.
    id: "AUTHZ-004", category: "Authorization", severity: "HIGH",
    description: "Secret compared with === - not constant time, use crypto.timingSafeEqual",
    pattern: /(?:process\.env\.\w*(?:SECRET|TOKEN|KEY|PASSWORD)\w*|\[\s*["'`][^"'`]*(?:secret|token|api[_-]?key|password)[^"'`]*["'`]\s*\]|\b\w*(?:[sS]ecret|[tT]oken|[aA]pi[_-]?[kK]ey|PASSWORD)\w*)\s*[!=]==?\s*(?!undefined|null|""|''|`)\S|[!=]==?\s*(?:process\.env\.\w*(?:SECRET|TOKEN|KEY|PASSWORD)\w*|\b\w*(?:[sS]ecret|[tT]oken|[aA]pi[_-]?[kK]ey|PASSWORD)\w*)\b/,
    fileTypes: JS_TS_EXTS,
    excludePatterns: TEST_FILE_EXCLUDES,
    excludeLinePatterns: [
      /timingSafeEqual/,
      /\.length\s*[!=]==?\s*/,   // length pre-check, not the secret compare
    ],
  },
  {
    // Cache key built from an object ID with no requesting-user scope.
    // A cache HIT returns the cached value without ever reaching the
    // authorization check below it, so an unscoped key silently
    // downgrades every protected read to public.
    // The user-scope check must span the WHOLE key template, not the
    // first interpolation. An earlier form put the negative lookahead
    // after `[^`]*`, so on `thumbnail:${userId}:${videoId}` the greedy
    // class walked past the user-scoped segment to `${videoId}`, the
    // lookahead passed, and correctly-written code got flagged. The
    // lookahead now sits immediately after the opening backtick and
    // asserts that no user-scoping token appears anywhere in the key.
    id: "AUTHZ-005", category: "Authorization", severity: "HIGH",
    description: "Cache key not scoped to the requesting user - a cache hit bypasses authorization",
    pattern: /\b(?:redis|cache|kv|memcached)\.(?:get|set|setex)\s*\(\s*`(?![^`]*(?:userId|user_id|user\.id|session\.user|currentUser|tenantId|orgId))[^`]*\$\{/,
    fileTypes: JS_TS_EXTS,
    excludePatterns: TEST_FILE_EXCLUDES,
  },

  // --- INPUT VALIDATION (1.4.0) ---
  //
  // Sourced from guides/form-validation.md. The standard is a schema
  // parser at the trust boundary (Zod in Node, Pydantic in Python), not
  // hand-rolled if-chains and not client-side validation - the client is
  // not a trust boundary at all.
  {
    id: "VAL-001", category: "Validation", severity: "HIGH",
    description: "Request body reaches a side effect without schema validation (use Zod safeParse)",
    pattern: null,
    fileTypes: JS_TS_EXTS,
    excludePatterns: TEST_FILE_EXCLUDES,
    fileCheckFn: checkUnvalidatedBody,
  },
  {
    // Email header injection. Interpolating unsanitised input into a raw
    // From/To/Cc/Bcc/Subject/Reply-To header lets an attacker append
    // `\r\nBcc: ...` and turn a contact form into a spam relay.
    //
    // Fires on a template literal that contains an email header followed
    // by an interpolation. The strip helper (`replace(/[\r\n]/g, "")`)
    // on the same line clears it.
    id: "VAL-002", category: "Validation", severity: "CRITICAL",
    description: "Raw email header built by interpolation - CRLF injection turns this into an open relay",
    pattern: /`[^`]*\b(?:From|To|Cc|Bcc|Subject|Reply-To)\s*:[^`]*\$\{/i,
    fileTypes: JS_TS_EXTS,
    excludePatterns: TEST_FILE_EXCLUDES,
    wholeFile: true,
  },

  // --- AUTHORIZATION, PYTHON (1.5.0) ---
  //
  // Python counterparts of AUTHZ-001 and AUTHZ-003, on the indentation-
  // aware analyzer above. Separate ids because they are separate rules
  // with their own blind spots (see the analyzer comment), and HIGH, not
  // CRITICAL, until they have been run against more real Python projects:
  // auth wired up in another file is invisible to a per-file analyzer.
  // Guide: guides/tenant-isolation-tests.md covers what no scanner can.
  {
    id: "AUTHZ-011", category: "Authorization", severity: "HIGH",
    description: "Python route handler performs a side effect with no authentication check",
    pattern: null,
    fileTypes: [".py"],
    excludePatterns: TEST_FILE_EXCLUDES,
    fileCheckFn: checkPyMissingAuth,
  },
  {
    id: "AUTHZ-013", category: "Authorization", severity: "HIGH",
    description: "Python route handler acts on a caller-supplied ID with no owner or tenant check",
    pattern: null,
    fileTypes: [".py"],
    excludePatterns: TEST_FILE_EXCLUDES,
    fileCheckFn: checkPyMissingObjectAuthz,
  },

  // --- FILE ACCESS ---
  //
  // Path traversal (CWE-22): a request value reaches a file call with no
  // containment check, so the caller picks the file. Analyzers, because
  // the fault is a flow inside one handler (see PATH TRAVERSAL ANALYZER).
  {
    id: "PATH-001", category: "File Access", severity: "HIGH",
    description: "Route handler passes a request value to a file path with no containment check (path traversal)",
    pattern: null,
    fileTypes: JS_TS_EXTS,
    excludePatterns: TEST_FILE_EXCLUDES,
    fileCheckFn: checkJsPathTraversal,
  },
  {
    id: "PATH-011", category: "File Access", severity: "HIGH",
    description: "Python route handler passes a request value to a file path with no containment check (path traversal)",
    pattern: null,
    fileTypes: [".py"],
    excludePatterns: TEST_FILE_EXCLUDES,
    fileCheckFn: checkPyPathTraversal,
  },

  // --- WEB CLIENT (1.5.0) ---
  //
  // WEB-001: CLAUDE.md has always said "never store tokens in
  // localStorage, use httpOnly cookies". Nothing enforced it. Anything in
  // browser storage is readable by any script on the page, so one XSS bug
  // becomes account takeover. Matches the three ways a token gets there:
  // setItem("...token...", v) or setItem(TOKEN_KEY, v), setItem(k, token)
  // (the value names a token, JSON-wrapped included), storage.token = ...,
  // storage["...token..."] = .... Credential words are matched as words
  // (WEB_CREDENTIAL_WORD), so refreshCount, themeTokens and tokenizer are
  // not tokens (BUG-033).
  {
    id: "WEB-001", category: "Web Client", severity: "HIGH",
    description: "Auth token kept in browser storage (localStorage/sessionStorage). Use an httpOnly cookie",
    pattern: WEB_TOKEN_STORAGE,
    fileTypes: [...JS_TS_EXTS, ".html", ".vue", ".svelte"],
    excludePatterns: TEST_FILE_EXCLUDES,
  },
  // WEB-002: project-level. An nginx server block ships with the project
  // and nothing anywhere sets a Content-Security-Policy.
  {
    id: "WEB-002", category: "Web Client", severity: "MEDIUM",
    description: "nginx server block with no Content-Security-Policy header anywhere in the project",
    pattern: null,
    fileTypes: [],
    evidence: "project",
    checkFn: nginxWithoutCsp,
  },

  // --- TYPESCRIPT ---
  {
    id: "TS-001", category: "TypeScript", severity: "LOW",
    description: "Use of 'any' type - reduces type safety",
    pattern: /:\s*any(?:\s|;|,|\)|\[)/,
    fileTypes: TS_EXTS,
    excludePatterns: TEST_FILE_EXCLUDES,
  },

  // --- REPUTATION (AV / URL-filter heuristics) ---
  //
  // Added 2026-07-29 after the Material Handling Academy incidents
  // (BUG-002 Verizon filter 2026-07-15, BUG-011 AVG URL:Mal 2026-07-27):
  // twice, shipped pages that pattern-matched malware got the whole domain
  // blocklisted and the site blocked for real users, with days of vendor
  // delisting to undo. None of these shapes is a vulnerability by itself;
  // each is a shape AV reputation engines score, and a static site has no
  // reason to ship any of them. Rules target SHIPPED web content; the
  // thresholds mirror academy/tools/test_inline_js.py in that project.
  {
    id: "REP-001", category: "Reputation", severity: "HIGH",
    description: "Large inline <script> blob in HTML (20KB+) - reads as an injected payload to AV reputation engines; ship JS as external hash-versioned files",
    pattern: /<script(?![^>]*\bsrc=)[^>]*>[\s\S]{20000,}?<\/script>/,
    fileTypes: [".html", ".htm"],
    wholeFile: true,
  },
  {
    id: "REP-002", category: "Reputation", severity: "HIGH",
    description: "Single-line packed payload - a JS line over 24K chars reads as obfuscated/packed to scanners; emit data files with newlines",
    pattern: /^.{24001,}$/m,
    fileTypes: [".js", ".mjs", ".cjs"],
    wholeFile: true,
  },
  {
    id: "REP-003", category: "Reputation", severity: "MEDIUM",
    description: "Static inline event handler (on*=) in shipped HTML - wire listeners from external JS instead",
    pattern: /<[^>]{0,300}\son(?:click|load|error|mouseover|submit|focus|input|change)\s*=/i,
    fileTypes: [".html", ".htm"],
  },
  {
    id: "REP-004", category: "Reputation", severity: "MEDIUM",
    description: "javascript: URL in markup - classic injected-redirect shape; use a real element with a listener",
    pattern: /(?:href|src)\s*=\s*["']\s*javascript:/i,
    fileTypes: [".html", ".htm", ".js"],
  },
  {
    id: "REP-005", category: "Reputation", severity: "MEDIUM",
    description: "Large base64 payload embedded in JS (4KB+ data URI) - reads as a packed resource; ship the asset as a real file",
    pattern: /data:[a-z0-9\/+.-]+;base64,[A-Za-z0-9+\/=]{4000,}/i,
    fileTypes: JS_TS_EXTS,
  },

  // --- AI AGENTS (BUG-002, 1.5.0) ---
  //
  // The runtime guard and the hooks defend what an agent reads at run
  // time; these rules read what a project commits for its agents.
  {
    id: "AGT-001", category: "AI Agent", severity: "HIGH",
    description: "Base44 AI agent may create, update or delete a high-risk entity (money, identity, access, stock); Base44 enforces no approval step",
    pattern: null,
    fileTypes: [],
    includePatterns: [BASE44_AGENT_FILE],
    fileCheckFn: checkBase44AgentWrites,
  },
  {
    id: "AGT-002", category: "AI Agent", severity: "CRITICAL",
    description: "Instruction file an AI agent loads (CLAUDE.md, AGENTS.md, a subagent, a skill) carries a CRITICAL prompt-injection pattern",
    pattern: null,
    fileTypes: [],
    includePatterns: INSTRUCTION_FILES,
    honorsIgnorePaths: true,
    fileCheckFn: checkInstructionInjection,
  },
  {
    id: "AGT-003", category: "AI Agent", severity: "HIGH",
    description: "Committed Claude Code settings switch hooks off (disableAllHooks, a file Claude Code will not load, Guardian installed without its registration) or bring plugins in (enabledPlugins, MEDIUM; an extraKnownMarketplaces source)",
    pattern: null,
    fileTypes: [],
    checkFn: committedSettingsProblems,
  },
];

// ---------------------------------------------------------------------------
// FILE SCANNER
// ---------------------------------------------------------------------------

// Directories the audit walker refuses to enter. Two categories:
//
//   1. Dependency / vendored code - `node_modules` (npm), `vendor`
//      (PHP composer), `bower_components` (legacy JS), `target` (Rust /
//      Maven build outputs that bundle dependencies), `site-packages` /
//      `dist-packages` (Python install dirs). The auditor's job is to
//      scan YOUR code for YOUR bugs. Dependency code is not your code,
//      you can't fix it, and security scanning of dependencies is a
//      different tool's job (npm audit, pip-audit, composer audit) - 
//      all of which are already in Guardian's CI workflow as separate
//      steps. Walking these dirs produces 100% noise that drowns real
//      findings.
//
//   2. Caches and build artifacts - `__pycache__`, `.pytest_cache`,
//      `.mypy_cache`, `.ruff_cache`, `.turbo`, `.cache`, `coverage`,
//      `dist`, `build`, `.next`, `out`, `.git`. Generated content,
//      not source. The auditor would re-flag the same issues as the
//      source dirs above, with confusing line numbers from minified
//      bundles.
//
// Python venvs (`venv`, `.venv`) are kept on the list because most
// projects also store their venv inside the project root. `env` is
// deliberately NOT on this list - too many real projects have a
// legitimate `env/` source directory and we'd rather have false
// positives than false negatives for source code.
const SKIP_DIRS = new Set([
  // JS / TS dependency dirs
  "node_modules", "bower_components",
  // PHP composer
  "vendor",
  // Python venvs and install dirs
  "venv", ".venv", "site-packages", "dist-packages",
  // Build outputs
  "dist", "build", ".next", "out", "target",
  // Caches
  "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
  ".turbo", ".cache", "coverage",
  // Git
  ".git",
]);

// Claude Code keeps its git worktrees in .claude/worktrees/<name>/. Each
// is a second checkout of the same repository, not the project's code, so
// walking them reports every finding once more per worktree (BUG-081).
// Matched with its parent: a folder that is merely named worktrees is the
// project's own and is read. A worktree given as the target is audited,
// because the walk starts inside it.
const isClaudeWorktrees = (parentDir, name) =>
  name === "worktrees" && path.basename(parentDir) === ".claude";

// A linked git worktree (`git worktree add <dir>`) is a second checkout of
// a repository, not the project's code, wherever it is kept (BUG-095). Its
// .git is a file, "gitdir: <repo>/.git/worktrees/<name>", and that folder
// holds a commondir file. Git refuses to track a .git path, so no cloned
// repository carries one; only a local write makes it. A submodule's .git
// file names .git/modules/<name> and is read. A worktree given as the
// target is audited, because the walk starts inside it.
function isLinkedWorktree(dir) {
  let text;
  try {
    const marker = path.join(dir, ".git");
    if (!fs.lstatSync(marker).isFile()) return false;
    text = fs.readFileSync(marker, "utf8");
  } catch {
    return false;
  }
  const gitdir = /^gitdir:\s*(.+?)\s*$/m.exec(text)?.[1];
  if (!gitdir) return false;
  const admin = path.resolve(dir, gitdir);
  return path.basename(path.dirname(admin)) === "worktrees" && fs.existsSync(path.join(admin, "commondir"));
}

// (TEST_FILE_EXCLUDES is defined at the top of this file, before
// AUDIT_RULES, because the rules reference it. See the block there.)

// A bare `.env`. path.extname(".env") is "", so no extension list can
// select it; collectFiles() keeps it by name for DEP-002 (BUG-039). No
// pattern or analyzer rule reads it: their fileTypes never contain "".
const DOTENV_FILE = /^\.env$/i;

const GIT_TIMEOUT_MS = 10_000;

/**
 * True only when git positively keeps the file out of the repository:
 * the file is not tracked AND an ignore rule covers it. A tracked file
 * is committed whatever .gitignore says. No git on PATH, no repository,
 * or any other git failure proves nothing, so the answer is false and
 * the caller reports the file.
 */
function keptOutOfGit(file) {
  const run = (...args) => spawnSync("git", ["-C", path.dirname(file), ...args, "--", path.basename(file)], {
    encoding: "utf8", shell: false, windowsHide: true, timeout: GIT_TIMEOUT_MS,
  });
  if (run("ls-files", "--error-unmatch").status === 0) return false; // tracked
  return run("check-ignore", "-q").status === 0;                     // 0 = ignored
}

/**
 * Every file under rootDir with one of the extensions (all files for an
 * empty list), a bare .env, and any file `byPath(fullPath)` accepts.
 */
function collectFiles(rootDir, extensions, byPath = () => false) {
  const results = [];
  const wanted = (name) =>
    extensions.length === 0 ||
    extensions.includes(path.extname(name).toLowerCase()) ||
    DOTENV_FILE.test(path.basename(name)) ||
    byPath(name);

  // A single file as the target (a commit hook auditing changed files).
  // readdirSync on a file throws, which used to leave the list empty.
  if (fs.statSync(rootDir, { throwIfNoEntry: false })?.isFile()) {
    return wanted(rootDir) ? [rootDir] : [];
  }

  function walk(dir) {
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); }
    catch { return; }

    for (const entry of entries) {
      if (SKIP_DIRS.has(entry.name) || isClaudeWorktrees(dir, entry.name)) continue;

      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!isLinkedWorktree(fullPath)) walk(fullPath);
      } else if (entry.isFile() && wanted(fullPath)) {
        results.push(fullPath);
      }
    }
  }

  walk(rootDir);
  return results;
}

// ---------------------------------------------------------------------------
// EXEMPTION MECHANISMS
// ---------------------------------------------------------------------------
//
// Two ways to exempt a file from audit scanning, both visible to reviewers:
//
//   1. PER-FILE MARKER (otlc-guardian:audit-exempt)
//      A file whose first 4 KB holds a comment line that starts with
//      the marker is skipped. Easy for end users - drop the marker into
//      a file header comment and you're done. Greppable in any code
//      review. A mere mention (a string, a regex, prose about the
//      marker) does not count (BUG-057).
//
//   2. CENTRAL ALLOWLIST (security/.audit-allowlist)
//      A single file listing each exempted path with a required reason.
//      Used by the Guardian repo itself. Every addition is a one-line
//      diff in PR review, and the reason field forces the contributor
//      to justify the exemption. CODEOWNERS can require security-team
//      approval for any change to the allowlist file.
//
// Both mechanisms are tracked separately in the audit summary so you
// always know how many files were skipped and via which mechanism.
// Visibility is the strongest defense against the exemption being abused.

const AUDIT_EXEMPT_MARKER = "otlc-guardian:audit-exempt";
const MARKER_WINDOW = 4096;

// A line that is nothing but a comment opener (`//`, `#`, `/*`, a JSDoc
// `*`, `<!--`, `--`) followed by the marker as a whole word. Text after
// it (a reason, a closing `*/` or `-->`) is allowed. Matched per line,
// so a marker trailing code on the same line does not count. The
// marker text has no regex metacharacters, so it is used as is.
const MARKER_LINE = new RegExp(
  String.raw`^[ \t]*(?:\/\/+|#+|\/\*+|\*+|<!--|--)[ \t]*` + AUDIT_EXEMPT_MARKER + String.raw`(?![\w-])`,
  "m"
);

// A per-rule entry names the rules it suppresses in brackets between the
// path and the reason:
//
//     src/components/ui/chart.jsx  [INJ-003]  # reason: ...
//
// Like `eslint-disable <rule>` or `nosemgrep: <rule-id>`, it switches off
// only those rules in that file; every other rule still runs there. The
// list must be the last thing before the `#`, after whitespace, so a path
// that holds brackets (`app/docs/[id]/page.jsx`) still reads as a path.
const ALLOWLIST_RULE_LIST = /^(.*?)\s+\[([^\[\]]*)\]$/;

/**
 * Resolve the ids of a per-rule entry against AUDIT_RULES (any case).
 * Returns { ids } or { problem } describing why the line is rejected.
 */
function parseAllowlistRules(listText) {
  const parts = listText.split(",").map((p) => p.trim());
  if (parts.length === 1 && parts[0] === "") return { problem: "empty rule list" };
  const byLower = new Map(AUDIT_RULES.map((r) => [r.id.toLowerCase(), r]));
  const ids = [];
  for (const part of parts) {
    const rule = byLower.get(part.toLowerCase());
    if (!rule) return { problem: `unknown rule id "${part}"` };
    // Absence checks judge the whole project, and an exemption never
    // hides a file as evidence (BUG-059), so naming one would do nothing.
    if (rule.evidence === "project") return { problem: `${rule.id} is a project check and cannot be suppressed per file` };
    if (!ids.includes(rule.id)) ids.push(rule.id);
  }
  return { ids };
}

/**
 * Load the central allowlist from security/.audit-allowlist if present.
 * Returns a Map of normalized-path -> { reason, rules }, where `rules` is
 * null for a whole-file entry and a Set of rule ids for a per-rule entry.
 * Lines without a reason, or with a rule list that does not resolve, are
 * rejected loudly so silent additions cannot slip past CI.
 */
function loadAllowlist(rootDir) {
  const allowlistPath = path.join(rootDir, "security", ".audit-allowlist");
  const allowlist = new Map();

  if (!fs.existsSync(allowlistPath)) return allowlist;

  let content;
  try { content = fs.readFileSync(allowlistPath, "utf8"); }
  catch { return allowlist; }

  const lines = content.split("\n");
  lines.forEach((raw, idx) => {
    const line = raw.trim();
    if (!line || line.startsWith("#")) return;

    // Format:  <path>  [RULE-ID, ...]  # reason: <text>   (rule list optional)
    const hashIdx = line.indexOf("#");
    if (hashIdx === -1) {
      console.warn(`⚠️  [OTLC GUARDIAN] .audit-allowlist:${idx + 1} - missing reason, line ignored`);
      return;
    }

    const filePart   = line.slice(0, hashIdx).trim();
    const reasonPart = line.slice(hashIdx + 1).trim();

    if (!filePart) return;
    if (!/^reason:/i.test(reasonPart)) {
      console.warn(`⚠️  [OTLC GUARDIAN] .audit-allowlist:${idx + 1} - reason must start with "reason:", line ignored`);
      return;
    }

    // The reason is the point of the entry: `# reason:` with nothing
    // after it is the same as no reason (BUG-056).
    const reason = reasonPart.replace(/^reason:\s*/i, "");
    if (!reason) {
      console.warn(`⚠️  [OTLC GUARDIAN] .audit-allowlist:${idx + 1} - reason is empty, line ignored`);
      return;
    }

    let pathPart = filePart;
    let rules = null;
    const list = ALLOWLIST_RULE_LIST.exec(filePart);
    if (list) {
      const parsed = parseAllowlistRules(list[2]);
      if (parsed.problem) {
        console.warn(`⚠️  [OTLC GUARDIAN] .audit-allowlist:${idx + 1} - ${parsed.problem}, line ignored`);
        return;
      }
      pathPart = list[1].trim();
      rules = new Set(parsed.ids);
    }

    // Normalize path separators so Windows backslashes match Unix forward slashes
    const normalized = pathPart.replace(/\\/g, "/");
    // Several lines for one path merge: a whole-file entry wins, rule
    // lists add up.
    const previous = allowlist.get(normalized);
    if (previous && (previous.rules === null || rules === null)) {
      allowlist.set(normalized, { reason: rules === null ? reason : previous.reason, rules: null });
    } else if (previous) {
      for (const id of rules) previous.rules.add(id);
    } else {
      allowlist.set(normalized, { reason, rules });
    }
  });

  return allowlist;
}

/**
 * Check whether a file is exempted by either mechanism. Returns the
 * mechanism name ("marker" | "allowlist") or null. We expose this so
 * the audit summary can report counts and the list of skipped files.
 *
 * Allowlist is checked FIRST so a file that appears in both
 * security/.audit-allowlist and contains the marker string in its
 * source (e.g. documentation about how the marker works) is reported
 * via the more-reviewable mechanism.
 */
function exemptionMechanism(filePath, content, allowlist, rootDir) {
  // Allowlist check first - more reviewable, takes precedence
  const rel = path.relative(rootDir, filePath).replace(/\\/g, "/");
  if (allowlist.get(rel)?.rules === null) return "allowlist";

  // Marker fallback - for end-user projects that prefer per-file headers
  if (MARKER_LINE.test(content.slice(0, MARKER_WINDOW))) return "marker";

  return null;
}

/**
 * True when a rule's excludePatterns match the file. The patterns are
 * tested against the path inside the project ("/src/a.test.js"), never
 * the absolute path: a project that lives under a folder named tests
 * used to lose every test-excluded rule on every file (BUG-052). The
 * leading "/" lets the directory forms match a folder at the project
 * root.
 */
function excludedByRule(rule, file, projectRoot) {
  if (!rule.excludePatterns) return false;
  const inProject = "/" + path.relative(projectRoot, file).replace(/\\/g, "/");
  return rule.excludePatterns.some((ep) => ep.test(inProject));
}

/** True when a rule with includePatterns names the file, by its path inside the project. */
function includedByRule(rule, file, projectRoot) {
  if (!rule.includePatterns) return false;
  const inProject = "/" + path.relative(projectRoot, file).replace(/\\/g, "/");
  return rule.includePatterns.some((ip) => ip.test(inProject));
}

/** Whether a pattern or analyzer rule reads the file: by path for includePatterns, else by extension. */
function appliesTo(rule, file, projectRoot) {
  if (rule.includePatterns) return includedByRule(rule, file, projectRoot);
  return rule.fileTypes.length === 0 || rule.fileTypes.includes(path.extname(file).toLowerCase());
}

function scanFile(filePath, rule, scanContext) {
  if (!rule.pattern) return [];

  let content;
  try { content = fs.readFileSync(filePath, "utf8"); }
  catch { return []; }

  // Whole-file exemption - handled outside per-rule logic so the same
  // file isn't checked once per rule. State is precomputed in runAudit.
  if (scanContext.exemptPaths.has(filePath)) return [];
  if (scanContext.ruleExemptions.get(filePath)?.has(rule.id)) return [];

  // Per-rule exclude patterns (e.g. ERR-003 already excludes *.test.*)
  if (excludedByRule(rule, filePath, scanContext.projectRoot)) return [];

  const findings = [];

  // `wholeFile: true` rules need to see the file as one string. This
  // is required for any pattern that legitimately spans multiple lines
  // (e.g. a silent catch block whose comment body wraps, a raw SQL
  // query built from a template literal that runs across lines). For
  // those, we match against the full content and compute the line
  // number from the match offset so the reporter still points at a
  // specific line.
  //
  // Line-by-line scanning is kept as the default because it's faster,
  // more cache-friendly, and correct for the majority of single-line
  // patterns (hardcoded secrets, console.log, innerHTML, any-type).
  if (rule.wholeFile) {
    let match;
    // Clone the regex with the global flag so `.exec` advances through
    // the string. Rules are written without `g` to keep
    // `.test(line)` semantics clean in the default line-by-line path;
    // we add it here only for whole-file scanning.
    const globalRe = new RegExp(rule.pattern.source, rule.pattern.flags.includes("g") ? rule.pattern.flags : rule.pattern.flags + "g");
    while ((match = globalRe.exec(content)) !== null) {
      const before = content.slice(0, match.index);
      const lineNo = before.split("\n").length;
      // Best-effort one-line snippet for the report: the matched text
      // collapsed to a single line and truncated to 120 chars.
      const snippet = match[0].replace(/\s+/g, " ").trim().slice(0, 120);
      findings.push({
        file:    filePath,
        line:    lineNo,
        content: snippet,
        rule,
      });
      // Prevent zero-width infinite loops on oddly anchored patterns.
      if (match.index === globalRe.lastIndex) globalRe.lastIndex++;
    }
    return findings;
  }

  const lines = content.split("\n");

  lines.forEach((line, index) => {
    if (rule.pattern.test(line)) {
      // excludeLinePatterns lets a rule suppress findings whose
      // surrounding line matches one of a list of "this is the safe
      // form" patterns. Used by CFG-003 to distinguish a server bind
      // call (host: '127.0.0.1', listen(port, '127.0.0.1', ...)) - 
      // which is a security best practice - from a hardcoded IP in a
      // URL or config string, which is the real bug. Pre-1.2.2 the
      // rule conflated those two opposite things and flagged the safe
      // form as a config leak.
      if (rule.excludeLinePatterns?.some((p) => p.test(line))) return;

      findings.push({
        file:    filePath,
        line:    index + 1,
        content: line.trim().slice(0, 120), // truncate long lines
        rule,
      });
    }
  });

  return findings;
}

// ---------------------------------------------------------------------------
// PROJECT ROOT DETECTION (1.3.1)
// ---------------------------------------------------------------------------
//
// Walks upward from the scan target looking for project markers. Used
// to separate `projectRoot` (where the manifest, .git, and central
// allowlist live) from `scanRoot` (the directory the user told the
// audit to scan). Pre-1.3.1 the auditor conflated the two: if you
// ran `guardian audit ./src` from a project root, manifest lookups
// hit `./src/package.json` (which doesn't exist) and the central
// allowlist at `<root>/security/.audit-allowlist` was ignored.
//
// Markers, in priority order:
//   1. `.git/` directory - the strongest signal a project root exists
//   2. `security/.audit-allowlist` - Guardian's own central allowlist
//   3. `package.json` (Node), `requirements.txt`/`pyproject.toml`/`Pipfile` (Python)
//
// Walk caps at 8 levels deep or the filesystem root, whichever comes
// first. If no markers are found, falls back to the scan target as
// its own project root (matches pre-1.3.1 behavior for orphan dirs).
//
// Returns an absolute path string.

const PROJECT_ROOT_MARKERS = [
  ".git",
  path.join("security", ".audit-allowlist"),
  "package.json",
  "requirements.txt",
  "pyproject.toml",
  "Pipfile",
];

function findProjectRoot(scanDir) {
  let current = path.resolve(scanDir);
  // Cap depth at 8 - most real projects sit no more than a few levels
  // below the filesystem root, and an attacker-controlled symlink
  // farm shouldn't be able to make us walk forever.
  for (let depth = 0; depth < 8; depth++) {
    for (const marker of PROJECT_ROOT_MARKERS) {
      if (fs.existsSync(path.join(current, marker))) return current;
    }
    const parent = path.dirname(current);
    if (parent === current) break; // hit filesystem root
    current = parent;
  }
  // No markers found anywhere up the tree - fall back to the original
  // scan target. This matches pre-1.3.1 behavior for orphan dirs and
  // avoids surprising users who run audits in /tmp scratch directories.
  return path.resolve(scanDir);
}

// ---------------------------------------------------------------------------
// MAIN AUDIT RUNNER
// ---------------------------------------------------------------------------

function runAudit(targetDir, options = {}) {
  const { outputJson = false, failOnError = false } = options;
  // 1.3.1: scanRoot is what the user asked to scan; projectRoot is where
  // manifests, .git, and the central allowlist live. They're identical
  // when the user audits the project root directly (the common case)
  // and divergent when the user audits a subdirectory.
  const scanRoot    = path.resolve(targetDir);
  const projectRoot = findProjectRoot(scanRoot);

  // Status output routing: in JSON mode, status lines go to stderr so
  // the consumer of stdout (e.g. `node ... --json > out.json` in CI)
  // gets clean parseable JSON. In human mode, status lines go to stdout
  // alongside the human-readable report. This is the standard Unix
  // convention - diagnostic stream vs result stream - and it fixes the
  // CI bug where the JSON file was getting "🔍 SAFETY AUDIT STARTING"
  // text prepended to the actual JSON object.
  const status = outputJson
    ? (msg) => process.stderr.write(msg + "\n")
    : (msg) => process.stdout.write(msg + "\n");

  status(`\n🔍 [OTLC GUARDIAN] SAFETY AUDIT STARTING`);
  status(`    Target  : ${scanRoot}`);
  if (projectRoot !== scanRoot) {
    // Visibility - surfacing the project root makes it obvious why a
    // root-level allowlist is being honored on a subdirectory scan,
    // and helps debug "wrong project root" detection issues.
    status(`    Project : ${projectRoot}`);
  }
  status(
    `    Rules   : ${AUDIT_RULES.filter((r) => r.pattern).length} pattern` +
    ` · ${AUDIT_RULES.filter((r) => r.fileCheckFn).length} analyzer` +
    ` · ${AUDIT_RULES.filter((r) => r.checkFn).length} project`
  );

  // ── Load exemption state once, up front ──────────────────────────────
  // 1.3.1: load from projectRoot, not scanRoot. Pre-1.3.1 a subdir
  // scan would silently ignore the central allowlist at
  // <projectRoot>/security/.audit-allowlist.
  const allowlist = loadAllowlist(projectRoot);

  // Collect all relevant files. Walker scans the user's requested
  // target, NOT the upward-walked project root - the user said "audit
  // ./src" and they meant "audit ./src", not "audit my whole repo".
  const allExtensions = [...new Set(AUDIT_RULES.flatMap((r) => r.fileTypes))];
  const pathRules     = AUDIT_RULES.filter((r) => r.includePatterns);
  const files         = collectFiles(scanRoot, allExtensions, (f) => pathRules.some((r) => includedByRule(r, f, projectRoot)));
  // A file collected only because a rule names its path (an instruction
  // file) is read by that rule alone. As evidence for a project check it
  // would mislead: Guardian's own CLAUDE.md asks for a /health endpoint,
  // which DEP-001 would read as the app having one.
  const collectedByPath = (f) =>
    !allExtensions.includes(path.extname(f).toLowerCase()) && !DOTENV_FILE.test(path.basename(f));

  // Precompute which files are exempt and via which mechanism. We do
  // this once here instead of inside scanFile so the same file isn't
  // re-checked once per rule, and so the audit summary can report
  // exemption counts up front.
  //
  // 1.3.1: exemptionMechanism resolves the file's path RELATIVE TO
  // projectRoot (not scanRoot) when checking against the allowlist.
  // The central .audit-allowlist contains entries like
  // `bin/guardian.js  # reason: ...` which are project-root-relative;
  // computing the rel-path against scanRoot would produce paths like
  // `../../bin/guardian.js` and the lookup would never match.
  const exemptPaths     = new Set();
  const exemptByMarker  = [];
  const exemptByList    = [];
  const ruleExemptions  = new Map(); // file -> Set of rule ids (per-rule entries)
  const exemptByRule    = [];
  const exemptByIgnorePaths = []; // honorsIgnorePaths rules skipped by otlcGuardian.ignorePaths

  for (const file of files) {
    let head;
    try { head = fs.readFileSync(file, "utf8"); }
    catch { continue; }
    const mech = exemptionMechanism(file, head, allowlist, projectRoot);
    if (mech === "marker") {
      exemptPaths.add(file);
      exemptByMarker.push(path.relative(scanRoot, file).replace(/\\/g, "/"));
    } else if (mech === "allowlist") {
      exemptPaths.add(file);
      exemptByList.push(path.relative(scanRoot, file).replace(/\\/g, "/"));
    } else {
      // A per-rule entry: only the named rules skip this file.
      const entry = allowlist.get(path.relative(projectRoot, file).replace(/\\/g, "/"));
      if (entry?.rules) {
        ruleExemptions.set(file, new Set(entry.rules));
        exemptByRule.push({ file: path.relative(scanRoot, file).replace(/\\/g, "/"), rules: [...entry.rules] });
      }
      // otlcGuardian.ignorePaths, for the rules that honor it.
      const ignoring = AUDIT_RULES.filter((r) => r.honorsIgnorePaths && appliesTo(r, file, projectRoot)).map((r) => r.id);
      if (ignoring.length > 0 && ignoredByGuardian(file, projectRoot)) {
        if (!ruleExemptions.has(file)) ruleExemptions.set(file, new Set());
        for (const id of ignoring) ruleExemptions.get(file).add(id);
        exemptByIgnorePaths.push({ file: path.relative(scanRoot, file).replace(/\\/g, "/"), rules: ignoring });
      }
    }
  }

  const scanContext = { exemptPaths, ruleExemptions, projectRoot };

  status(`    Files   : ${files.length} scanned`);
  status(`    Exempt  : ${exemptPaths.size} (${exemptByMarker.length} marker, ${exemptByList.length} allowlist)` +
         (exemptByRule.length > 0 ? `, ${exemptByRule.length} with per-rule exemptions` : ""));

  // Visibility: print the exempt list every run, not just on issues.
  // If this list grows unexpectedly, you see it immediately.
  if (exemptPaths.size > 0) {
    if (exemptByMarker.length > 0) {
      status(`    [marker] ${exemptByMarker.join(", ")}`);
    }
    if (exemptByList.length > 0) {
      status(`    [allowlist] ${exemptByList.join(", ")}`);
    }
  }
  for (const { file, rules } of exemptByRule) {
    status(`    [allowlist rule] ${file} [${rules.join(", ")}]`);
  }
  for (const { file, rules } of exemptByIgnorePaths) {
    status(`    [ignorePaths] ${file} [${rules.join(", ")}]`);
  }
  status("");

  const allFindings = [];

  // Pattern-based rules
  for (const rule of AUDIT_RULES) {
    if (!rule.pattern) continue;

    const relevantFiles = files.filter((f) => appliesTo(rule, f, projectRoot));

    for (const file of relevantFiles) {
      const findings = scanFile(file, rule, scanContext);
      allFindings.push(...findings);
    }
  }

  // Per-file analyzer rules (1.4.0). Signature:
  //   fileCheckFn(content, filePath) -> [{ line, content }]
  //
  // These exist for findings that are an ABSENCE inside a block - a
  // handler with no auth check, an authenticated handler with no
  // ownership check, a body that never meets a schema parser. A regex
  // cannot express "X is missing from within these braces", so the
  // analyzer walks the handler bodies directly. See the ROUTE HANDLER
  // ANALYZER block above for why the gates are as conservative as they
  // are.
  //
  // Exemptions are honoured identically to pattern rules: the shared
  // exemptPaths set is checked here too, so a file carrying the
  // `otlc-guardian:audit-exempt` marker or sitting in the central
  // allowlist is skipped by every rule kind, not just the regex ones.
  for (const rule of AUDIT_RULES) {
    if (!rule.fileCheckFn) continue;

    const relevantFiles = files.filter((f) => appliesTo(rule, f, projectRoot));

    for (const file of relevantFiles) {
      if (exemptPaths.has(file)) continue;
      if (ruleExemptions.get(file)?.has(rule.id)) continue;
      if (excludedByRule(rule, file, projectRoot)) continue;

      let content;
      try { content = fs.readFileSync(file, "utf8"); }
      catch { continue; }

      let hits;
      try {
        hits = rule.fileCheckFn(content, file);
      } catch (err) {
        // A malformed source file must never abort the whole audit - 
        // report the analyzer failure and keep scanning. Silently
        // swallowing it would mean a file that crashes the parser is
        // indistinguishable from a file that is clean.
        console.warn(
          `⚠️  [OTLC GUARDIAN] ${rule.id} analyzer failed on ` +
          `${path.relative(scanRoot, file).replace(/\\/g, "/")}: ${err.message}`
        );
        continue;
      }

      for (const hit of hits) {
        allFindings.push({ file, line: hit.line, content: hit.content, rule });
      }
    }
  }

  // Function-based rules. Signature: checkFn(files, projectRoot).
  // The second arg was added in 1.2.4 so project-shape gates (e.g.
  // DEP-001's looksLikeHttpServer check) can read root-level
  // manifests. In 1.3.1 it was renamed from `rootDir` to
  // `projectRoot` because the auditor now distinguishes the upward-
  // walked project root from the scan target - manifest checks must
  // see the project root, not the subdirectory the user happened to
  // scan. Existing rules that only need the file list (e.g. DEP-002)
  // can still ignore the second argument.
  //
  // BUG-041: a check that proves an absence across the project
  // (`evidence: "project"`: DEP-001 no health route, WEB-002 no CSP)
  // cannot answer from a subfolder or one file, so on a partial scan it
  // gets the project root's files and its finding names the project
  // root. A presence check (DEP-002) keeps the scanned files: a hit
  // there is true for the part the user asked about.
  //
  // BUG-059: an exemption silences findings about a file, it never hides
  // the file as evidence. An absence check therefore reads exempt files
  // too (a health route in an exempt file is still a health route). A
  // presence check is a finding about the file itself, so exempt files
  // are left out of its evidence.
  let projectFiles = null;
  for (const rule of AUDIT_RULES) {
    if (!rule.checkFn) continue;
    const wholeProject = rule.evidence === "project";
    const evidence = !wholeProject
      ? files.filter((f) => !collectedByPath(f) && !exemptPaths.has(f) && !ruleExemptions.get(f)?.has(rule.id))
      : projectRoot !== scanRoot
        ? (projectFiles ??= collectFiles(projectRoot, allExtensions))
        : files.filter((f) => !collectedByPath(f));
    const result = rule.checkFn(evidence, projectRoot);
    if (Array.isArray(result)) {
      // A check that can name the file and line reports each finding, and
      // may give one its own severity.
      for (const hit of result) {
        const finding = { file: hit.file, line: hit.line ?? null, content: hit.content ?? null, rule };
        if (SEVERITIES.includes(hit.severity)) finding.severity = hit.severity;
        allFindings.push(finding);
      }
    } else if (result) {
      allFindings.push({ file: wholeProject ? projectRoot : targetDir, line: null, content: null, rule });
    }
  }

  // A finding's severity is its rule's unless its check gave its own; the
  // report, the JSON and --fail-on-error all read it here.
  for (const f of allFindings) f.severity ??= f.rule.severity;

  // ---------------------------------------------------------------------------
  // REPORT OUTPUT
  // ---------------------------------------------------------------------------

  if (outputJson) {
    console.log(JSON.stringify({
      findings: allFindings,
      total:    allFindings.length,
      exempt:   {
        total:     exemptPaths.size,
        marker:    exemptByMarker,
        allowlist: exemptByList,
        // Per-rule entries: these files are still scanned by every other rule.
        rules:     exemptByRule,
      },
    }, null, 2));
  } else {
    const bySeverity = Object.fromEntries(SEVERITIES.map((s) => [s, allFindings.filter((f) => f.severity === s)]));

    if (allFindings.length === 0) {
      console.info(`✅ [OTLC GUARDIAN] AUDIT COMPLETE - No issues found.\n`);
    } else {
      // Compact one-line severity summary instead of the trailing
      // four-line "Summary:" block the pre-1.2.3 reporter printed
      // after the findings list. Uses middle-dot separators so the
      // four counts read as a single status line.
      const summaryLine =
        `${bySeverity.CRITICAL.length} CRITICAL · ` +
        `${bySeverity.HIGH.length} HIGH · ` +
        `${bySeverity.MEDIUM.length} MEDIUM · ` +
        `${bySeverity.LOW.length} LOW`;

      console.warn(`⚠️  [OTLC GUARDIAN] AUDIT COMPLETE - ${allFindings.length} issue(s) found`);
      console.warn(`    ${summaryLine}\n`);

      // Layout per severity bucket:
      //
      //   ICON SEVERITY (count)
      //
      //     [RULE-ID] description · N occurrence(s)
      //       relative/path/to/file.ts:12, 34, 56
      //         offending line snippet (first occurrence on that file)
      //       relative/path/to/another/file.ts:9
      //         offending line snippet
      //
      //     [NEXT-RULE] ...
      //
      // The pre-1.2.3 layout repeated `[CFG-001] Hardcoded localhost
      // URL` 14 times in a row when the same rule fired on 14 lines,
      // each with a full absolute path. Real-world DevNeural audit
      // (56 findings) was over 200 lines of console output that all
      // looked the same. The grouping below collapses that to one
      // header per rule + one line per file + one snippet per file,
      // with relative paths. Same DevNeural audit now fits in ~30
      // lines that you can actually scan.
      for (const [severity, findings] of Object.entries(bySeverity)) {
        if (findings.length === 0) continue;
        const icon = severity === "CRITICAL" ? "🚨" : severity === "HIGH" ? "⚠️ " : severity === "MEDIUM" ? "🔶" : "🔵";
        console.warn(`${icon} ${severity} (${findings.length})\n`);

        // Group this severity's findings by rule ID. Map preserves
        // insertion order so rules appear in the order they were
        // first encountered in the AUDIT_RULES list.
        const byRule = new Map();
        for (const f of findings) {
          if (!byRule.has(f.rule.id)) {
            byRule.set(f.rule.id, { rule: f.rule, items: [] });
          }
          byRule.get(f.rule.id).items.push(f);
        }

        for (const { rule, items } of byRule.values()) {
          const occLabel = items.length === 1 ? "1 occurrence" : `${items.length} occurrences`;
          console.warn(`   [${rule.id}] ${rule.description} · ${occLabel}`);

          // Within a rule, group findings by the file they hit.
          // Multiple line numbers on the same file collapse to a
          // single comma-separated list (`file.ts:7, 12, 34`) with
          // the first finding's snippet shown once underneath as
          // context - repeating the snippet for every line was the
          // visual mush the pre-1.2.3 reporter produced.
          const byFile = new Map();
          for (const f of items) {
            if (!byFile.has(f.file)) byFile.set(f.file, []);
            byFile.get(f.file).push(f);
          }

          for (const [file, fileItems] of byFile) {
            // Display paths relative to scanRoot (what the user asked
            // to scan), not projectRoot (where the manifest lives).
            // The user thinks in terms of "I ran audit on this dir"
            // and the report should reflect that mental model.
            const relFile = path.relative(scanRoot, file).replace(/\\/g, "/") || file;
            const lineNumbers = fileItems
              .map((f) => f.line)
              .filter((n) => typeof n === "number")
              .sort((a, b) => a - b);
            const lineSuffix = lineNumbers.length > 0
              ? `:${lineNumbers.join(", ")}`
              : "";
            console.warn(`     ${relFile}${lineSuffix}`);

            // First non-empty snippet for this file, indented one
            // step deeper than the file path. Rules without snippets
            // (e.g. DEP-001 which is project-level) print no body.
            const snippet = fileItems.find((f) => f.content)?.content;
            if (snippet) console.warn(`       ${snippet}`);
          }

          console.warn(""); // blank line between rules within a severity
        }
      }
    }
  }

  if (failOnError && allFindings.some((f) => ["CRITICAL", "HIGH"].includes(f.severity))) {
    process.exit(1);
  }

  return allFindings;
}

// ---------------------------------------------------------------------------
// CLI ENTRY POINT
// ---------------------------------------------------------------------------

// Exit codes: 0 clean (or findings without --fail-on-error), 1 a CRITICAL
// or HIGH finding with --fail-on-error, 2 a usage error. A usage error
// never runs an audit: a target that does not exist used to scan 0 files
// and pass, and a mistyped flag used to be ignored, so a CI typo turned
// the gate into a pass (BUG-051).

const USAGE = `Usage: node security/03-audit.js [path] [--json] [--fail-on-error]

  path             directory or file to audit (default: the current directory)
  --json           print the report as JSON on stdout; status goes to stderr
  --fail-on-error  exit 1 when any CRITICAL or HIGH finding is reported
  --help, -h       print this help

Exit codes: 0 no blocking finding, 1 blocking finding with --fail-on-error,
2 usage error (unknown flag, more than one path, path does not exist).
`;

const KNOWN_FLAGS = new Set(["--json", "--fail-on-error", "--help", "-h"]);

/** @returns {{ help: true } | { error: string } | { targetDir: string, outputJson: boolean, failOnError: boolean }} */
function parseArgs(argv) {
  const flags   = argv.filter((a) => a.startsWith("-"));
  const targets = argv.filter((a) => !a.startsWith("-"));
  if (flags.includes("--help") || flags.includes("-h")) return { help: true };
  const unknown = flags.filter((f) => !KNOWN_FLAGS.has(f));
  if (unknown.length > 0) return { error: `unknown option ${unknown.join(", ")}` };
  if (targets.length > 1) return { error: `one path at a time (got ${targets.length}: ${targets.join(", ")})` };
  const targetDir = targets[0] ?? ".";
  if (!fs.existsSync(targetDir)) return { error: `path does not exist: ${path.resolve(targetDir)}` };
  return { targetDir, outputJson: flags.includes("--json"), failOnError: flags.includes("--fail-on-error") };
}

/**
 * True when this file is the program Node was started with, false when it
 * was imported (`import { runAudit } from "otlc-guardian/audit"`). Before
 * BUG-053 the CLI below ran on every import. Real paths are compared, so a
 * start through npm's bin symlink (node_modules/.bin/guardian-audit on
 * Unix) still counts as the entry point.
 */
function isEntryPoint() {
  const started = process.argv[1];
  if (!started) return false;
  try {
    return fs.realpathSync(started) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch (err) {
    // argv[1] names no file we can resolve (node -e, a REPL): not this file.
    return false;
  }
}

if (isEntryPoint()) {
  const parsed = parseArgs(process.argv.slice(2));
  if (parsed.help) {
    process.stdout.write(USAGE);
  } else if (parsed.error) {
    process.stderr.write(`[OTLC GUARDIAN] audit: ${parsed.error}\n\n${USAGE}`);
    process.exitCode = 2;
  } else {
    runAudit(parsed.targetDir, { outputJson: parsed.outputJson, failOnError: parsed.failOnError });
  }
}

export { runAudit, AUDIT_RULES };
