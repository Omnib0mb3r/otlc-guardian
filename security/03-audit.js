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
  const wordEndingAt = (end) => {
    let start = end;
    while (start > 0 && /[\w$]/.test(content[start - 1])) start -= 1;
    return content.slice(start, end + 1);
  };
  let i = slash - 1;
  while (i >= 0 && /\s/.test(content[i])) i -= 1;
  if (i < 0) return true;
  // After a value, `!` (TypeScript), `++` and `--` are postfix: a division follows.
  const doubled = (content[i] === "+" || content[i] === "-") && content[i - 1] === content[i];
  const operand = content[i] === "!" ? i - 1 : doubled ? i - 2 : -1;
  // `if (x)!/re/` against `total()! / 2`: told apart by the space.
  if (content[i] === "!" && content[operand] === ")" && i === slash - 1) return true;
  if (operand >= 0 && /[\w$)\]]/.test(content[operand]) && !REGEX_AFTER_WORD.has(wordEndingAt(operand))) return false;
  return REGEX_AFTER_CHAR.has(content[i]) || REGEX_AFTER_WORD.has(wordEndingAt(i));
}

/**
 * Index just past the regex literal whose opening `/` is at `slash`, or -1
 * when it is no regex (a line ends first). `deadEnds` collects the places
 * (negative inside a character class) from which no regex ends before
 * `limit`, so a line of unterminated ones is read once, not once each.
 */
function regexEnd(content, slash, limit, deadEnds) {
  const passed = [];
  let inClass = false;
  for (let i = slash + 1; i < limit; i++) {
    const ch = content[i];
    const place = inClass ? -i : i;
    if (ch === "\n" || deadEnds.has(place)) break;
    passed.push(place);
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
  for (const place of passed) deadEnds.add(place);
  return -1;
}

/**
 * When a comment, string, template literal or regex literal starts at
 * `i`, the index just past it (at most `limit`); otherwise -1. The block
 * and argument readers skip these, so a brace, parenthesis, quote or `//`
 * inside one is not read as code. `deadEnds` is one set for a whole read
 * of `content` up to `limit` (see regexEnd()).
 */
function skipNonCode(content, i, limit, deadEnds) {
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
  if (ch === "/" && next !== ">" && regexMayStart(content, i)) return regexEnd(content, i, limit, deadEnds);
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
  const deadEnds = new Set();
  let depth = 0;
  for (let i = open; i < limit;) {
    const skipped = skipNonCode(content, i, limit, deadEnds);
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

/**
 * A settings file's text as Claude Code reads it: UTF-16 LE when it starts
 * with that byte order mark, otherwise UTF-8, and one leading mark dropped.
 * A copy of settingsText() in staging/security/claude-settings.js, until
 * the live file has it.
 */
function readSettingsText(file) {
  const bytes = fs.readFileSync(file);
  const text = bytes.toString(bytes[0] === 0xFF && bytes[1] === 0xFE ? "utf16le" : "utf8");
  return text.startsWith("\uFEFF") ? text.slice(1) : text;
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
    const settings = JSON.parse(readSettingsText(path.join(projectRoot, ".claude", "settings.json")));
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
        text = readSettingsText(file);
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
//
// PathFlow reads one handler as tokens and follows its statements in
// order. Each value carries the request keys it was built from
// ("params.name"). A containment check clears the keys it looks at, on
// the branch where it held, so a check on one value never covers another.
// A file call whose path still holds a live key is a finding. A slice, a
// list item and a computed key get a key of their own under the parent's
// ("params.name.~slice(-4)"), so a check on a part never covers the rest.
//
// A value survives member access, string building and the calls that build
// a path or a string. The result of any other call does not hold it, so
// basename, secure_filename, a schema parse or a database lookup ends it.
//
// Limits, by design:
//   - One handler at a time: a helper that is given the value is not read.
//   - A check is recognized, not proved: startsWith(root) without a
//     separator counts. A guard function is trusted when it is called on
//     the value and its failing branch leaves the handler; what it does is
//     not judged.
//   - A schema-parsed value is silent, whatever the schema allows.

/**
 * What an expression holds: request keys, and the kind of value that
 * carries them. "request" is the request object, "data" a value read from
 * it, "files" its uploads, "file" one upload, "model" a Pydantic body, and
 * "text" anything built from those.
 */
const pathValue = (keys = [], kind = "text", extra = {}) => ({ keys: new Set(keys), kind, ...extra });
const NO_VALUE = pathValue();
const holdsKeys = (value) => value.keys.size > 0;
const isPathText = (value) => value.kind === "text" || value.kind === "data";
// What else is known of a value; where two branches meet, only what both have stays:
//   resolved    ".." is gone, so a test of its prefix means something
//   whole       a request value with nothing put in front of it
//   normalized  a whole value whose ".." are all at the front
//   relative    what path.relative() gave
//   segments    a list of the parts between separators
//   segment     one of those parts
//   parts       a list split on something else
//   parents     the parents of a resolved pathlib path
const VALUE_FLAGS = ["resolved", "whole", "normalized", "relative", "segments", "segment", "parts", "parents"];
const PATH_MAX_KEYS = 64;
/** Beyond PATH_MAX_KEYS, the parts of a value share one key: a value cut on many branches holds one per way through them. */
const boundedKeys = (keys) => new Set(keys.length > PATH_MAX_KEYS ? keys.map((key) => key.replace(/\.~.*$/, ".~many")) : keys);
/** A part of a value, under a key of its own. */
const partOf = (value, name) => ({ ...value, keys: boundedKeys([...value.keys].map((key) => `${key}.~${name}`)), checks: undefined });

const JS_PATH_READS = new Set(["readFile", "readFileSync", "createReadStream", "readdir", "readdirSync", "readlink", "readlinkSync",
  "open", "openSync", "opendir", "stat", "statSync", "lstat", "lstatSync", "access", "accessSync", "realpath", "realpathSync",
  "readJson", "readJsonSync"]);
const JS_PATH_WRITES = new Set(["writeFile", "writeFileSync", "appendFile", "appendFileSync", "createWriteStream", "unlink", "unlinkSync",
  "rm", "rmSync", "rmdir", "rmdirSync", "mkdir", "mkdirSync", "truncate", "truncateSync", "outputFile", "outputFileSync", "remove",
  "removeSync", "ensureDir", "ensureDirSync", "writeJson", "writeJsonSync"]);
// Calls whose first two arguments are paths.
const JS_PATH_PAIRS = new Set(["copyFile", "copyFileSync", "cp", "cpSync", "copy", "copySync", "rename", "renameSync", "move", "moveSync",
  "symlink", "symlinkSync", "link", "linkSync"]);

// What each language calls things. `readers` are request methods and the
// part they read; `pass` calls give back a string or path that still holds
// the value; `resolvers` also remove "..", so a prefix check means something.
const JS_FLOW = {
  or: ["||", "??"], and: ["&&"], not: ["!"],
  compare: ["===", "!==", "==", "!=", "<", ">", "<=", ">=", "in", "instanceof"],
  data: ["params", "query", "body", "headers", "cookies", "searchParams", "url", "originalUrl", "path"],
  uploads: { file: "file", files: "files" },
  requests: ["req", "request", "nextUrl"],
  roots: ["req", "request", "ctx", "context"],
  readers: { param: "params", query: "query", header: "headers", get: "headers", json: "body", formData: "body", text: "body",
    parseBody: "body", file: "upload", files: "upload" },
  fileNames: ["originalname", "name"],
  fileMeta: ["path", "filename", "buffer", "size", "mimetype", "destination", "data", "stream", "encoding", "fieldname", "tempFilePath", "md5"],
  pass: new Set(["join", "resolve", "normalize", "dirname", "String", "decodeURIComponent", "decodeURI", "URL", "URLSearchParams",
    "fileURLToPath", "concat", "trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase", "toString", "realpath", "realpathSync"]),
  resolvers: new Set(["join", "resolve", "normalize", "realpath", "realpathSync"]),
  slicers: new Set(["slice", "substring", "substr", "charAt"]),
  // Calls that change a value but put nothing in front of it.
  keepWhole: new Set(["String", "toString", "trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase", "decodeURIComponent", "decodeURI"]),
  same: new Set(["values", "flat", "from", "filter", "reverse"]),
  relative: "relative",
  normalize: "normalize",
};
const PY_FLOW = {
  or: ["or"], and: ["and"], not: ["not"],
  compare: ["==", "!=", "<", ">", "<=", ">=", "in", "is", "not"],
  data: ["args", "form", "values", "json", "query_params", "path_params", "view_args", "headers", "cookies", "path", "data", "GET", "POST"],
  uploads: { files: "files", FILES: "files" },
  requests: [],
  roots: ["request"],
  readers: { get_json: "body", json: "body", form: "body", body: "body" },
  fileNames: ["filename", "name"],
  fileMeta: ["file", "stream", "content_type", "size", "headers", "mimetype"],
  pass: new Set(["join", "joinpath", "Path", "PurePath", "PurePosixPath", "PureWindowsPath", "str", "fspath", "format", "strip", "lstrip",
    "rstrip", "lower", "upper", "unquote", "unquote_plus", "normpath", "abspath", "realpath", "expanduser", "resolve", "absolute",
    "with_suffix", "dirname", "commonpath"]),
  resolvers: new Set(["resolve", "abspath", "realpath", "normpath"]),
  slicers: new Set(),
  keepWhole: new Set(["str", "strip", "lstrip", "rstrip", "lower", "upper", "unquote", "unquote_plus"]),
  same: new Set(["values", "enumerate", "list", "sorted", "reversed"]),
  relative: "relpath",
  normalize: "normpath",
};
// Reading a key out of a request mapping.
const PATH_KEY_READS = new Set(["get", "getAll", "getlist", "pop"]);
// Questions about a value that say nothing about where the path leads.
const PATH_NOT_A_GUARD = new RegExp("^(?:l?exists\\w*|(?:path|file)_?exists\\w*|is_?file|is_?dir\\w*|is_?absolute|isabs|access\\w*|l?stat\\w*"
  + "|ends_?with|is_?array|is_?string|isinstance|hasattr|len|bool|Boolean|get|getAll|getlist|log|info|warn|debug|error|print"
  + "|splitext|extname)$", "i");
const PATH_LEAVING_CALLS = new Set(["abort", "notFound", "redirect", "permanentRedirect", "exit"]);
const PATH_REFUSED_TEXT = /^(?:\.\.[/\\]*|[/\\]+\.*)$/;
// A work limit, so nested expressions cannot dominate a run.
const PATH_MAX_STEPS = 200000;

const JS_PUNCTUATION = /^(?:===|!==|\.\.\.|\?\?=|\|\|=|&&=|\*\*|=>|==|!=|<=|>=|&&|\|\||\?\?|\+=|-=|\*=|\/=|\+\+|--|[\s\S])/;
const PY_PUNCTUATION = /^(?:->|:=|\*\*|\/\/|==|!=|<=|>=|\+=|-=|\*=|\/=|\|=|[\s\S])/;

/** Give each opening bracket the index of its partner as `m`; false when they do not balance. */
function pairBrackets(tokens) {
  const open = [];
  tokens.forEach((t, i) => {
    if (t.k !== "p") return;
    if ("([{".includes(t.v)) open.push(t);
    else if (")]}".includes(t.v) && open.length > 0) open.pop().m = i;
  });
  return open.length === 0;
}

/**
 * JS/TS source as tokens: w(ord), n(umber), s(tring), r(egex) and
 * p(unctuation); `nl` marks the first token of a line. A template literal
 * becomes the parenthesized sum it stands for, and comments are dropped.
 */
function jsTokens(src) {
  const tokens = [];
  const deadEnds = new Set();
  let nl = false;
  const push = (k, v) => {
    tokens.push({ k, v, nl });
    nl = false;
  };
  for (let i = 0; i < src.length;) {
    const ch = src[i];
    if (/\s/.test(ch)) {
      nl = nl || ch === "\n";
      i += 1;
      continue;
    }
    if (ch === "`") {
      push("p", "(");
      push("s", "");
      i += 1;
      let closes = true;
      while (i < src.length && src[i] !== "`") {
        const opens = closes && src.startsWith("${", i);
        const end = opens ? closingBracket(src, i + 1, src.length) : -1;
        if (end === -1) {
          // One `${` that never closes leaves the rest of the template as text.
          if (opens) closes = false;
          i += src[i] === "\\" ? 2 : 1;
          continue;
        }
        push("p", "+");
        push("p", "(");
        tokens.push(...jsTokens(src.slice(i + 2, end - 1)));
        push("p", ")");
        i = end;
      }
      push("p", ")");
      i += 1;
      continue;
    }
    const skipped = skipNonCode(src, i, src.length, deadEnds);
    if (skipped !== -1) {
      const comment = ch === "/" && (src[i + 1] === "/" || src[i + 1] === "*");
      if (comment) nl = nl || src.slice(i, skipped).includes("\n");
      else if (ch === "/") push("r", src.slice(i, skipped));
      else push("s", src.slice(i + 1, skipped - 1));
      i = skipped;
      continue;
    }
    const word = /^[\w$#]+/.exec(src.slice(i, i + 200))?.[0];
    if (word) {
      push(/^\d/.test(word) ? "n" : "w", word);
      i += word.length;
      // Type arguments of a call: `useParams<{ id: string }>(`.
      const generic = src[i] === "<" ? /^<[\w$\s,.|&[\]{}:;"'<>]*>(?=\()/.exec(src.slice(i, i + 200)) : null;
      if (generic) i += generic[0].length;
      continue;
    }
    if (ch === "?" && src[i + 1] === "." && !/\d/.test(src[i + 2] ?? "")) {
      if (src[i + 2] !== "(" && src[i + 2] !== "[") push("p", ".");
      i += 2;
      continue;
    }
    const mark = JS_PUNCTUATION.exec(src.slice(i, i + 3))[0];
    push("p", mark);
    i += mark.length;
  }
  return tokens;
}

/**
 * Python source as tokens, like jsTokens(). A logical line ends in a "\n"
 * token, and its first token carries the indentation. An f-string becomes
 * the parenthesized sum it stands for.
 */
function pyTokens(src) {
  const tokens = [];
  const indentAt = (i) => /^[ \t]*/.exec(src.slice(i, i + 400))[0].length;
  let depth = 0;
  let indent = indentAt(0);
  let fresh = true;
  const push = (k, v) => {
    tokens.push({ k, v, indent: fresh ? indent : 0 });
    fresh = false;
  };
  for (let i = 0; i < src.length;) {
    const ch = src[i];
    if (ch === "\n") {
      i += 1;
      if (depth > 0) continue;
      if (!fresh) push("p", "\n");
      fresh = true;
      indent = indentAt(i);
      continue;
    }
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }
    if (ch === "\\" && /^\\\r?\n/.test(src.slice(i, i + 3))) {
      i = src.indexOf("\n", i) + 1;
      continue;
    }
    if (ch === "#") {
      const end = src.indexOf("\n", i);
      i = end === -1 ? src.length : end;
      continue;
    }
    const quote = /^([rbuf]{0,2})("""|'''|"|')/i.exec(src.slice(i, i + 5));
    if (quote) {
      const start = i + quote[0].length;
      let end = start;
      while (end < src.length && !src.startsWith(quote[2], end)) end += src[end] === "\\" ? 2 : 1;
      const text = src.slice(start, end);
      i = end + quote[2].length;
      if (!/f/i.test(quote[1])) {
        push("s", text);
        continue;
      }
      push("p", "(");
      push("s", "");
      for (const m of text.replace(/\{\{|\}\}/g, "").matchAll(/\{([^{}]+)\}/g)) {
        push("p", "+");
        push("p", "(");
        // `{name!r:>10}`: the conversion and the format are not code.
        tokens.push(...pyTokens(m[1].split(/[!:](?![^[(]*[\])])/)[0].trim()).filter((t) => t.v !== "\n"));
        push("p", ")");
      }
      push("p", ")");
      continue;
    }
    const word = /^\w+/.exec(src.slice(i, i + 200))?.[0];
    if (word) {
      push(/^\d/.test(word) ? "n" : "w", word);
      i += word.length;
      continue;
    }
    const mark = PY_PUNCTUATION.exec(src.slice(i, i + 2))[0];
    if ("([{".includes(mark)) depth += 1;
    else if (")]}".includes(mark)) depth = Math.max(0, depth - 1);
    push("p", mark);
    i += mark.length;
  }
  if (!fresh) push("p", "\n");
  return tokens;
}

const REGEX_CLASS = /\[(?:\\.|[^\]\\])*\]/g;

// An escape that can match "/": a code for it, or a Unicode property other than letters, marks and digits.
const REGEX_SLASH_ESCAPE = /^\\(?:x2[fF]|u002[fF]|u\{0*2[fF]\}|P\{|p\{(?!(?:L|M|N|Lu|Ll|Lt|Lm|Lo|Mn|Mc|Me|Nd|Nl|No|Letter|Mark|Number|Alphabetic|(?:sc|scx|Script|Script_Extensions)=\w+)\}))/;
const REGEX_ITEM = /\\x[0-9a-f]{2}|\\u[0-9a-f]{4}|\\u\{[0-9a-f]+\}|\\p\{[^}]*\}|\\?[\s\S]/gi;

/** Whether a character class of a regex matches "/". */
function classMatchesSlash(cls) {
  const negated = cls[1] === "^";
  const items = cls.slice(negated ? 2 : 1, -1).match(REGEX_ITEM) ?? [];
  const isSet = (item) => /^\\[sdwSDWpP]/.test(item);
  let found = false;
  for (let n = 0; n < items.length; n++) {
    if (isSet(items[n]) || items[n].length > 2) {
      found = found || /^\\[SDW]$/.test(items[n]) || REGEX_SLASH_ESCAPE.test(items[n]);
      continue;
    }
    const range = items[n + 1] === "-" && items[n + 2] !== undefined && !isSet(items[n + 2]);
    // A range that ends in a character code is taken to hold it.
    const last = !range ? items[n] : items[n + 2].length > 2 ? "\uffff" : items[n + 2];
    found = found || (items[n].at(-1) <= "/" && last.at(-1) >= "/");
    if (range) n += 2;
  }
  return found !== negated;
}

/** The alternatives of a regex source, read through one group around all of it. */
function regexAlternatives(text) {
  const parts = [""];
  let depth = 0;
  for (const [item] of text.matchAll(/\\.|\[(?:\\.|[^\]\\])*\]|[\s\S]/g)) {
    if (item === "(") depth += 1;
    if (item === ")") depth -= 1;
    if (item === "|" && depth === 0) parts.push("");
    else parts[parts.length - 1] += item;
  }
  const group = parts.length === 1 ? /^\((?:\?:)?((?:\\.|\[(?:\\.|[^\]\\])*\]|[^()\\[])*)\)$/.exec(text) : null;
  return group ? regexAlternatives(group[1]) : parts;
}

// ".." on its own or between separators: `\.\.`, `(^|[/\\])\.\.([/\\]|$)`.
const REGEX_DOTS = /^(?:\((?:\?:)?\^\|S\))?\\\.(?:\\\.|\{2,?\})\+?(?:S|\((?:\?:)?(?:S|\$)(?:\|(?:S|\$))*\))?$/;

/**
 * What a match of the regex source `text` says about a path: "contains"
 * (the whole value is plain characters), "refuses" (some alternative
 * matches any separator or any ".."), or null. `whole` marks a match of
 * the whole value, `start` one that begins at its start.
 */
function pathPatternVerdict(text, { whole = false, start = false, multiline = false } = {}) {
  const alternatives = regexAlternatives(text);
  const plain = (alt) => {
    const ends = /(?:^|[^\\])(?:\\\\)*(?:\$|\\Z)$/.test(alt);
    if (!whole && !((start || alt.startsWith("^")) && ends)) return false;
    const outside = alt.replace(REGEX_CLASS, "");
    if ((outside.match(REGEX_ITEM) ?? []).some((item) => REGEX_SLASH_ESCAPE.test(item))) return false;
    return !/(?<!\\)\.|\\[SDW]|\//.test(outside) && !(alt.match(REGEX_CLASS) ?? []).some(classMatchesSlash);
  };
  if (!multiline && alternatives.every(plain)) return "contains";
  if (whole || start) return null;
  const refuses = (alt) => {
    if (/^\\?\/$/.test(alt)) return true;
    if (/^\[(?:\\.|[^\]\\])*\]\+?$/.test(alt)) return classMatchesSlash(alt.replace(/\+$/, ""));
    return REGEX_DOTS.test(alt.replace(REGEX_CLASS, (cls) => (classMatchesSlash(cls) ? "S" : "?")).replace(/\\?\/|\\\\/g, "S"));
  };
  return alternatives.some(refuses) ? "refuses" : null;
}

/** Whether taking out every match of the regex source `text` leaves no "/". */
function stripsSeparators(text) {
  if (/^\\?\/[+*]?$/.test(text)) return true;
  const cls = /^(\[(?:\\.|[^\]\\])*\])[+*]?$/.exec(text)?.[1];
  return cls !== undefined && classMatchesSlash(cls);
}

/** Whether the regex source `text` takes every leading ".." and its separator off, as `^(\.\.[/\\])+` does. */
const stripsLeadingDots = (text) => /^\^\((?:\?:)?\\\.\\\.(?:S|\((?:\?:)?(?:S|\$)(?:\|(?:S|\$))*\))\)[+*]$/
  .test(text.replace(REGEX_CLASS, (cls) => (classMatchesSlash(cls) ? "S" : "?")).replace(/\\?\/|\\\\/g, "S"));

const regexBody = (literal) => literal.replace(/^\//, "").replace(/\/[a-z]*$/i, "");
const NO_CHECKS = { yes: [], no: [] };
const flipChecks = ({ yes, no }) => ({ yes: no, no: yes });
const keyChecks = (value, guard = false) => [...value.keys].map((key) => ({ key, guard }));

/** Reads one handler. `writes` gets one entry per finding: true for a write or delete. */
class PathFlow {
  constructor(tokens, py, fsNames = new Map()) {
    this.t = tokens;
    this.py = py;
    this.lang = py ? PY_FLOW : JS_FLOW;
    this.fsNames = fsNames;
    this.writes = [];
    this.steps = 0;
    // Above zero while a condition is read again for its checks.
    this.quiet = 0;
    // The loops and switches being read, innermost last, each with the states a break or continue leaves it in.
    this.targets = [];
  }

  // --- State: what each name holds, and the request keys already checked ---

  static state() { return { vars: new Map(), cleared: new Set() }; }
  static fork(s) { return { vars: new Map(s.vars), cleared: new Set(s.cleared) }; }

  /** The keys of `value` that no check has cleared. Clearing "query" clears "query.file". */
  live(value, s) {
    return [...value.keys].filter((key) => ![...s.cleared].some((c) => key === c || key.startsWith(`${c}.`)));
  }

  clear(s, checks, withGuards) {
    for (const c of checks) if (withGuards || !c.guard) s.cleared.add(c.key);
  }

  /** Two branches meet in `target`: a name holds what either left in it, a key stays cleared when both cleared it. */
  join(target, a, b) {
    const vars = new Map();
    for (const name of new Set([...a.vars.keys(), ...b.vars.keys()])) {
      const [x, y] = [a.vars.get(name), b.vars.get(name)];
      if (x === y) vars.set(name, x);
      else vars.set(name, this.either([[x, a], [y, b]].filter(([v]) => v).map(([v, s]) => ({ ...v, keys: new Set(this.live(v, s)) }))));
    }
    target.vars = vars;
    target.cleared = new Set([...a.cleared].filter((key) => b.cleared.has(key)));
  }

  /** One of several values. */
  either(values) {
    const held = values.filter(holdsKeys);
    if (held.length === 0) return NO_VALUE;
    const [first] = held;
    if (!held.every((v) => v.kind === first.kind && v.fields === first.fields)) return this.union(held);
    const flags = Object.fromEntries(VALUE_FLAGS.map((flag) => [flag, held.every((v) => v[flag])]));
    return { ...first, ...flags, checks: undefined, keys: boundedKeys(held.flatMap((v) => [...v.keys])) };
  }

  /** Text built from several values. */
  union(values) {
    const held = values.filter((v) => holdsKeys(v) && isPathText(v));
    if (held.length === 0) return NO_VALUE;
    return pathValue(boundedKeys(held.flatMap((v) => [...v.keys])), "text", { resolved: held.every((v) => v.resolved) });
  }

  // --- Tokens ---

  isCode(i) { return this.t[i] !== undefined && this.t[i].k !== "s" && this.t[i].k !== "r"; }
  is(i, ...values) { return this.isCode(i) && values.includes(this.t[i].v); }

  /** Index of the first token of [i, j) outside any bracket that passes `test`, or -1. */
  find(i, j, test) {
    for (let n = i; n < j; n++) {
      if (this.isCode(n) && test(this.t[n].v)) return n;
      if (this.t[n].m > n) n = this.t[n].m;
    }
    return -1;
  }

  text(i, j) { return this.t.slice(i, j).map((t) => t.v).join(""); }

  findToken(i, j, value) { return this.find(i, j, (v) => v === value); }

  split(i, j, ...separators) {
    const parts = [];
    for (let start = i; start < j;) {
      const at = this.find(start, j, (v) => separators.includes(v));
      const end = at === -1 ? j : at;
      if (end > start) parts.push([start, end]);
      start = end + 1;
    }
    return parts;
  }

  // --- Expressions ---

  /** What the expression in [i, j) holds. Every file call inside it is judged on the way. */
  eval(i, j, s) {
    if (++this.steps > PATH_MAX_STEPS) return NO_VALUE;
    while (i < j && this.is(i, "await", "return", "new", "yield", "throw", "raise", "...", "*")) i += 1;
    if (i >= j) return NO_VALUE;
    if (this.functionAt(i, j)) return this.runFunction(i, j, s, NO_VALUE);

    const assign = this.find(i, j, (v) => ["=", "+=", "??=", "||=", ":="].includes(v) || (this.py && v === "/="));
    if (assign > i) {
      const right = this.eval(assign + 1, j, s);
      const value = this.is(assign, "=", ":=") ? right : this.union([this.eval(i, assign, s), right]);
      if (assign === i + 1) s.vars.set(this.t[i].v, { ...value, checks: this.checks(assign + 1, j, s) });
      return value;
    }
    const cast = this.py ? -1 : this.find(i + 1, j, (v) => v === "as" || v === "satisfies");
    if (cast !== -1) return this.eval(i, cast, s);
    const items = this.split(i, j, ",");
    if (items.length > 1) return this.union(items.map(([a, b]) => this.eval(a, b, s)));

    const branch = this.conditional(i, j);
    if (branch) {
      const [cond, yes, no] = branch;
      this.eval(...cond, s);
      const checks = this.checks(...cond, s);
      return this.either([this.evalAfter(yes, checks.yes, s), this.evalAfter(no, checks.no, s)]);
    }
    const or = this.split(i, j, ...this.lang.or);
    if (or.length > 1) {
      return this.either(or.map((part, n) => this.evalAfter(part, or.slice(0, n).flatMap((p) => this.checks(...p, s).no), s)));
    }
    const and = this.split(i, j, ...this.lang.and);
    if (and.length > 1) {
      return and.map((part, n) => this.evalAfter(part, and.slice(0, n).flatMap((p) => this.checks(...p, s).yes), s)).pop();
    }
    if (this.is(i, ...this.lang.not, "typeof", "void", "delete", "-", "++", "--")) {
      this.eval(i + 1, j, s);
      return NO_VALUE;
    }
    const compare = this.comparison(i, j);
    if (compare) {
      this.eval(i, compare.at, s);
      this.eval(compare.next, j, s);
      return NO_VALUE;
    }
    // pathlib joins with "/", and "%" formats a Python string.
    const sum = this.split(i, j, "+", ...(this.py ? ["/", "%"] : []));
    if (sum.length > 1) return this.union(sum.map(([a, b]) => this.eval(a, b, s)));
    const maths = this.split(i, j, "-", "*", "/", "%", "**", "//");
    if (maths.length > 1) {
      for (const [a, b] of maths) this.eval(a, b, s);
      return NO_VALUE;
    }
    return this.chain(i, j, s).value;
  }

  /** An expression that is reached only when `checks` held. */
  evalAfter([i, j], checks, s) {
    const inner = PathFlow.fork(s);
    this.clear(inner, checks, false);
    const value = this.eval(i, j, inner);
    return { ...value, keys: new Set(this.live(value, inner)) };
  }

  /** The condition, the value when true and the value when false of a conditional expression, or null. */
  conditional(i, j) {
    if (this.py) {
      const at = this.findToken(i, j, "if");
      const other = at === -1 ? -1 : this.findToken(at, j, "else");
      return other === -1 ? null : [[at + 1, other], [i, at], [other + 1, j]];
    }
    const at = this.findToken(i, j, "?");
    if (at === -1) return null;
    let nested = 0;
    const colon = this.find(at + 1, j, (v) => {
      if (v === "?") nested += 1;
      return v === ":" && nested-- === 0;
    });
    return colon === -1 ? null : [[i, at], [at + 1, colon], [colon + 1, j]];
  }

  comparison(i, j) {
    const at = this.find(i, j, (v) => this.lang.compare.includes(v));
    if (at <= i) return null;
    const two = (this.is(at, "not") && this.is(at + 1, "in")) || (this.is(at, "is") && this.is(at + 1, "not"));
    const op = two ? `${this.t[at].v} ${this.t[at + 1].v}` : this.t[at].v;
    return { at, next: at + (two ? 2 : 1), op: { "===": "==", is: "==", "!==": "!=", "is not": "!=" }[op] ?? op };
  }

  /**
   * A primary and what follows it: `req.params.name`, `path.join(a, b)`.
   * `last` describes the call the expression ends in.
   */
  chain(i, j, s) {
    const base = this.t[i];
    let value = NO_VALUE;
    let names = [];
    let last = null;
    let n = i + 1;
    if (base.m !== undefined) {
      n = base.m + 1;
      if (base.v === "(") value = this.eval(i + 1, base.m, s);
      else if (base.v === "[") value = this.union(this.split(i + 1, base.m, ",").map(([a, b]) => this.eval(a, b, s)));
      else this.object(i + 1, base.m, s);
    } else if (base.k === "w") {
      value = s.vars.get(base.v) ?? NO_VALUE;
      names = [base.v];
    }
    while (n < j) {
      if (this.is(n, "!")) {
        n += 1;
      } else if (this.is(n, ".") && this.t[n + 1]?.k === "w") {
        const name = this.t[n + 1].v;
        names.push(name);
        n += 2;
        if (this.is(n, "(")) continue;
        value = this.member(value, name);
        last = null;
      } else if (this.is(n, "[") && this.t[n].m) {
        value = this.index(value, n + 1, this.t[n].m, s);
        last = null;
        n = this.t[n].m + 1;
      } else if (this.is(n, "(") && this.t[n].m) {
        // A plain `name(...)` has no receiver.
        const receiver = base.k === "w" && names.length === 1 ? NO_VALUE : value;
        const args = this.split(n + 1, this.t[n].m, ",").map(([a, b]) => this.argument(a, b, receiver, s));
        last = { name: names[names.length - 1] ?? "", names: [...names], args, receiver, at: i, text: this.text(n + 1, this.t[n].m) };
        value = this.call(last, s);
        if (last.name === "require" && /^(?:node:)?fs(?:\/promises)?$/.test(args[0]?.text ?? "")) names = ["fs"];
        n = this.t[n].m + 1;
      } else {
        break;
      }
    }
    return { value, last: n >= j ? last : null };
  }

  object(i, j, s) {
    for (const [a, b] of this.split(i, j, ",")) this.eval(this.findToken(a, b, ":") + 1 || a, b, s);
  }

  /** One call argument: its keyword (Python), literal text and value. A callback's first parameter gets what the receiver holds. */
  argument(i, j, receiver, s) {
    const keyword = this.py && this.t[i].k === "w" && this.is(i + 1, "=") ? this.t[i].v : null;
    if (keyword) i += 2;
    const literal = j - i === 1 && !this.isCode(i) ? this.t[i] : null;
    const callback = this.functionAt(i, j) !== null;
    const value = callback ? this.runFunction(i, j, s, this.each(receiver)) : this.eval(i, j, s);
    return { i, j, keyword, callback, text: literal?.v ?? null, regex: literal?.k === "r", value };
  }

  /** One item of a collection, named by how it is reached. */
  item(value, name) {
    if (!holdsKeys(value) || !["text", "data", "files"].includes(value.kind)) return value;
    const kind = value.kind === "files" ? "file" : value.kind;
    return { ...partOf(value, name), kind, segments: false, segment: value.segments === "all" };
  }

  /** Whichever item of a collection a loop or a callback is at. */
  each(value) { return this.item(value, "*"); }

  member(value, name) {
    if (!holdsKeys(value)) return NO_VALUE;
    const extend = (kind) => pathValue([...value.keys].map((key) => `${key}.${name}`), kind, { whole: kind === "data" });
    switch (value.kind) {
      case "request":
        if (this.lang.requests.includes(name)) return value;
        if (this.lang.data.includes(name)) return pathValue([name], "data", { whole: true });
        return Object.hasOwn(this.lang.uploads, name) ? pathValue([name], this.lang.uploads[name]) : NO_VALUE;
      case "files":
        return extend("file");
      case "file":
        if (this.lang.fileNames.includes(name)) return extend("data");
        return this.lang.fileMeta.includes(name) ? NO_VALUE : extend("file");
      case "model":
        return value.fields.has(name) ? extend("data") : NO_VALUE;
      case "data":
        return name === "length" ? NO_VALUE : extend("data");
      default:
        if (name === "searchParams") return { ...value, kind: "data" };
        if (this.py && name === "parts") return { ...value, segments: "all" };
        if (this.py && name === "parents") return { ...value, parents: value.resolved === true };
        // A URL's pathname has no "..", and the last part of a pathlib path no separator.
        return (this.py ? ["name", "stem", "suffix", "suffixes"] : ["length", "pathname"]).includes(name) ? NO_VALUE : value;
    }
  }

  /**
   * Whether index `at` of a list of segments is one segment. A split that
   * stops early leaves separators in its last part (`segments` is "first")
   * or, read from the right, in its first ("last").
   */
  isOneSegment(value, at) {
    if (!value.segments || at.includes(":")) return false;
    return value.segments === "first" ? at === "0" : value.segments === "last" ? at === "-1" : true;
  }

  index(value, i, j, s) {
    this.eval(i, j, s);
    if (!holdsKeys(value)) return NO_VALUE;
    const text = this.text(i, j);
    if (value.parts) return text === "0" ? { ...value, parts: false } : NO_VALUE;
    // One part between separators leads nowhere; a range of them still does.
    if (this.isOneSegment(value, text)) return NO_VALUE;
    if (this.findToken(i, j, ":") !== -1) return partOf(value, `[${text}]`);
    return j - i === 1 && this.t[i].k === "s" ? this.member(value, this.t[i].v) : this.item(value, `[${text}]`);
  }

  call(c, s) {
    const { name, names, args, receiver } = c;
    this.judge(c, s);
    const { lang } = this;
    const [first] = args;
    if (receiver.kind === "request" && Object.hasOwn(lang.readers, name)) {
      const part = lang.readers[name];
      return pathValue([first?.text ? `${part}.${first.text}` : part], "data", { whole: true });
    }
    if (PATH_KEY_READS.has(name) && holdsKeys(receiver) && ["data", "file", "files"].includes(receiver.kind) && !receiver.parts) {
      return first?.text ? this.member(receiver, first.text) : this.item(receiver, `[${c.text}]`);
    }
    const all = [receiver, ...args.map((a) => a.value)];
    const given = all.find(holdsKeys);
    if (!given) return NO_VALUE;
    if (lang.slicers.has(name)) return holdsKeys(receiver) ? partOf(receiver, `${name}(${c.text})`) : NO_VALUE;
    if (name === "filter" && first?.callback) {
      // What the callback lets through has passed its check.
      const item = this.each(receiver);
      const kept = new Set(this.callbackChecks(first, item, s).yes.map((check) => check.key));
      return holdsKeys(item) && [...item.keys].every((key) => kept.has(key)) ? NO_VALUE : receiver;
    }
    if (lang.same.has(name)) return given;
    if (name === lang.relative) return { ...this.union(all), relative: true };
    // Taking separators out is containment only when nothing puts one back.
    const plainText = (a) => typeof a?.text === "string" && !a.regex && !/[/\\]/.test(a.text);
    if (name === "replace" || name === "replaceAll") {
      const every = this.py || name === "replaceAll" || (first?.regex && /\/[a-z]*g[a-z]*$/.test(first.text));
      const pattern = first?.regex ? regexBody(first.text) : first?.text;
      if (every && pattern && stripsSeparators(pattern) && plainText(args[1])) return NO_VALUE;
      if (receiver.normalized && pattern && stripsLeadingDots(pattern) && plainText(args[1])) return NO_VALUE;
      return { ...this.union([receiver]), whole: receiver.whole };
    }
    if (name === "sub" && names[0] === "re") {
      return stripsSeparators(first?.text ?? "") && plainText(args[1]) ? NO_VALUE : this.union([args[2]?.value ?? NO_VALUE]);
    }
    if (/^(?:r?split|r?partition|splitext)$/.test(name)) {
      const onSeparator = !names.includes("path") && (/[/\\]/.test(first?.text ?? "") || (first && this.is(first.j - 1, "sep")));
      const early = name.endsWith("partition") || (this.py && args.length > 1);
      // Every segment together is the whole value, so what is proved of all of them holds for it.
      if (onSeparator && !early) return { ...this.union(all), segments: "all" };
      const list = partOf(this.union(all), `${name}(${c.text})`);
      // Split on anything but a separator, only the first part can still hold one.
      return onSeparator ? { ...list, segments: name.startsWith("r") ? "last" : "first" } : { ...list, parts: true };
    }
    if (receiver.segments && (name === "shift" || name === "pop" || name === "at")) return NO_VALUE;
    if (name === "at") return this.item(receiver, `[${c.text}]`);
    if (name === "shift" && receiver.parts) return { ...receiver, parts: false };
    if (!lang.pass.has(name)) return NO_VALUE;
    const value = this.union(all);
    if (!holdsKeys(value)) return NO_VALUE;
    const whole = lang.keepWhole.has(name) && given.whole === true;
    const normalized = name === lang.normalize && args.length === 1 && given.whole === true;
    return { ...value, whole, normalized, resolved: value.resolved || lang.resolvers.has(name) };
  }

  // --- File calls ---

  judge(c, s) {
    if (this.quiet > 0) return;
    const target = this.py ? this.pyTarget(c) : this.jsTarget(c, s);
    if (target?.paths.some((v) => v && isPathText(v) && this.live(v, s).length > 0)) this.writes.push(target.write);
  }

  /** The paths a JS call reads or writes, or null when it is no file call. */
  jsTarget({ name, names, args, receiver }, s) {
    const values = args.map((a) => a.value);
    if (name === "mv" && receiver.kind === "file") return { paths: [values[0]], write: true };
    if ((name === "sendFile" || name === "download") && ["res", "response"].includes(names[0])) {
      // Express refuses ".." when it is given a root, unless the caller names the root too.
      const options = args.slice(1).find((a) => this.is(a.i, "{"));
      const root = options && this.split(options.i + 1, options.j - 1, ",").find(([a]) => this.is(a, "root"));
      if (root) return { paths: [this.eval(this.is(root[0] + 1, ":") ? root[0] + 2 : root[0], root[1], s)], write: false };
      // sendFile takes an absolute path or a root, so a bare request value has its root in the options.
      if (name === "sendFile" && values[0]?.kind === "data" && args[1] && !args[1].callback) return null;
      return { paths: [values[0]], write: false };
    }
    if (names[0] === "Bun" && (name === "file" || name === "write")) return { paths: [values[0]], write: name === "write" };
    const owned = names.slice(0, -1).some((n) => this.fsNames.get(n) === "*");
    const own = names.length === 1 ? this.fsNames.get(name) : owned ? name : undefined;
    if (JS_PATH_PAIRS.has(own)) return { paths: values.slice(0, 2), write: true };
    if (JS_PATH_WRITES.has(own)) return { paths: [values[0]], write: true };
    return JS_PATH_READS.has(own) ? { paths: [values[0]], write: false } : null;
  }

  /** The paths a Python call reads or writes, or null when it is no file call. */
  pyTarget({ name, names, args, receiver }) {
    const positional = args.filter((a) => !a.keyword);
    const path = (n, ...keywords) => (positional[n] ?? args.find((a) => keywords.includes(a.keyword)))?.value;
    const writes = (n) => /[wax+]/.test((positional[n] ?? args.find((a) => a.keyword === "mode"))?.text ?? "");
    const owner = names.length > 1 ? names[names.length - 2] : this.fsNames.get(name);
    if (name === "open" && (names.length === 1 || ["io", "os", "aiofiles", "codecs"].includes(owner))) {
      return { paths: [path(0, "file")], write: writes(1) };
    }
    if (name === "send_file" || name === "FileResponse") return { paths: [path(0, "path", "path_or_file", "filename_or_fp")], write: false };
    if (name === "send_from_directory") return { paths: [path(0, "directory")], write: false };
    if (owner === "os") {
      if (/^(?:remove|unlink|rmdir|removedirs|makedirs|mkdir)$/.test(name)) return { paths: [path(0, "path", "name")], write: true };
      if (/^(?:rename|renames|replace|link|symlink)$/.test(name)) return { paths: [path(0, "src"), path(1, "dst")], write: true };
      return /^(?:listdir|scandir|stat|walk)$/.test(name) ? { paths: [path(0, "path", "top")], write: false } : null;
    }
    if (owner === "shutil") {
      if (name === "rmtree") return { paths: [path(0, "path")], write: true };
      return /^(?:copy|copy2|copyfile|copytree|move)$/.test(name) ? { paths: [path(0, "src"), path(1, "dst")], write: true } : null;
    }
    if (name === "save" && receiver.kind === "file") return { paths: [path(0, "dst")], write: true };
    // pathlib: the receiver is the path.
    if (/^(?:write_text|write_bytes|unlink|rmdir|mkdir|touch)$/.test(name)) return { paths: [receiver], write: true };
    if (name === "open") return { paths: [receiver], write: writes(0) };
    return /^(?:read_text|read_bytes|iterdir|glob|rglob)$/.test(name) ? { paths: [receiver], write: false } : null;
  }

  // --- Checks ---

  /**
   * The keys a condition proves contained when it is true (`yes`) and when
   * it is false (`no`). `guard` marks one that rests on a function whose
   * sense is not known: it counts only when the other branch leaves.
   */
  checks(i, j, s) {
    this.quiet += 1;
    const found = this.readChecks(i, j, s);
    this.quiet -= 1;
    return found;
  }

  readChecks(i, j, s) {
    while (this.is(i, "await")) i += 1;
    if (i >= j || ++this.steps > PATH_MAX_STEPS) return NO_CHECKS;
    if (this.is(i, "(") && this.t[i].m === j - 1) return this.readChecks(i + 1, j - 1, s);
    // All parts of an "or" are false when it is false; each must prove a key for a true one to.
    for (const [words, all, any] of [[this.lang.or, "no", "yes"], [this.lang.and, "yes", "no"]]) {
      const ranges = this.split(i, j, ...words);
      if (ranges.length < 2) continue;
      const parts = ranges.map(([a, b]) => this.readChecks(a, b, s));
      return {
        [all]: parts.flatMap((c) => c[all]),
        [any]: parts[0][any].filter((c) => parts.every((p) => p[any].some((o) => o.key === c.key))),
      };
    }
    if (this.is(i, ...this.lang.not)) return flipChecks(this.readChecks(i + 1, j, s));
    const compare = this.comparison(i, j);
    if (compare) return this.comparisonChecks(i, j, compare, s);
    const { last } = this.chain(i, j, s);
    if (last) return this.callChecks(last, s);
    // `const ok = isSafe(name); if (!ok)`, and `result.success` of a parse.
    const bound = this.t[i].k === "w" ? s.vars.get(this.t[i].v)?.checks : null;
    return bound && (j === i + 1 || /^(?:success|ok|valid|isValid|is_valid)$/.test(this.t[j - 1].v)) ? bound : NO_CHECKS;
  }

  comparisonChecks(i, j, { at, next, op }, s) {
    const left = this.eval(i, at, s);
    const right = this.eval(next, j, s);
    if (op === "in" || op === "not in") {
      const literal = at === i + 1 && this.t[i].k === "s" ? this.t[i].v : null;
      let found = NO_CHECKS;
      if (literal !== null || left.refused) found = left.refused || PATH_REFUSED_TEXT.test(literal) ? { yes: [], no: keyChecks(right) } : NO_CHECKS;
      else if (right.parents) found = holdsKeys(left) ? NO_CHECKS : { yes: keyChecks(right), no: [] };
      else if (!holdsKeys(right)) found = { yes: keyChecks(left), no: [] };
      return op === "in" ? found : flipChecks(found);
    }
    const end = this.t[j - 1];
    const call = this.chain(i, at, s).last;
    if (end.k === "n" && call?.name === "indexOf") {
      const text = `${op}${this.is(j - 2, "-") ? "-" : ""}${end.v}`;
      if (["==-1", "<0"].includes(text)) return flipChecks(this.callChecks({ ...call, name: "includes" }, s));
      if (["!=-1", ">=0", ">-1"].includes(text)) return this.callChecks({ ...call, name: "includes" }, s);
      if (text === "==0") return this.callChecks({ ...call, name: "startsWith" }, s);
      return text === "!=0" ? flipChecks(this.callChecks({ ...call, name: "startsWith" }, s)) : NO_CHECKS;
    }
    if (op !== "==" && op !== "!=") return NO_CHECKS;
    const word = next === j - 1 && end.k === "w" ? end.v.toLowerCase() : "";
    if (["true", "false", "null", "none", "undefined"].includes(word)) {
      const found = this.readChecks(i, at, s);
      return (word === "true") === (op === "==") ? found : flipChecks(found);
    }
    if ((end.k === "s" && end.v === "") || holdsKeys(left) === holdsKeys(right)) return NO_CHECKS;
    // A segment that is not ".." leads nowhere; a longer value that is not ".." still can.
    if (end.k === "s" && PATH_REFUSED_TEXT.test(end.v)) {
      const isDots = { yes: [], no: left.segment ? keyChecks(left) : [] };
      return op === "==" ? isDots : flipChecks(isDots);
    }
    const equal = { yes: keyChecks(holdsKeys(left) ? left : right), no: [] };
    return op === "==" ? equal : flipChecks(equal);
  }

  /** The checks a callback with an expression for a body makes on the item it is given. */
  callbackChecks(callback, item, s) {
    const { params, body } = this.functionAt(callback.i, callback.j);
    if (!body) return NO_CHECKS;
    const inner = PathFlow.fork(s);
    const [first] = this.split(...params, ",");
    if (first) this.bind(...first, item, inner);
    return this.checks(...body, inner);
  }

  /** What a test on some item (or on `every` one) proves about the collection the items come from. */
  collectionChecks({ yes, no }, item, collection, every) {
    const proves = (checks) => item.refused || (holdsKeys(item) && [...item.keys].every((key) => checks.some((c) => c.key === key)));
    const others = (checks) => checks.filter((c) => !item.keys.has(c.key));
    if (every) return { yes: [...others(yes), ...(proves(yes) ? keyChecks(collection) : [])], no: [] };
    return { yes: others(yes), no: item.refused ? no : proves(no) ? keyChecks(collection, no.some((c) => c.guard && item.keys.has(c.key))) : [] };
  }

  /** An item of a literal list such as ["..", "/"], when one of its texts is refused; otherwise null. */
  refusedItem(i) {
    if (this.t[i]?.m === undefined || !this.is(i, "[", "(", "{")) return null;
    const texts = this.split(i + 1, this.t[i].m, ",").map(([a, b]) => (b - a === 1 && this.t[a].k === "s" ? this.t[a].v : null));
    return texts.every((v) => v !== null) && texts.some((v) => PATH_REFUSED_TEXT.test(v)) ? { ...NO_VALUE, refused: true } : null;
  }

  callChecks({ name, names, args, receiver, at }, s) {
    const base = this.t[at];
    const given = args.map((a) => a.value).filter(holdsKeys);
    const givenKeys = given.flatMap((v) => keyChecks(v));
    if (/^(?:startsWith|startswith|is_relative_to)$/.test(name)) {
      const text = args[0]?.text ?? "";
      if (receiver.relative || (receiver.normalized && text.startsWith(".."))) return { yes: [], no: keyChecks(receiver) };
      if (PATH_REFUSED_TEXT.test(text)) return NO_CHECKS;
      return receiver.resolved ? { yes: keyChecks(receiver), no: [] } : NO_CHECKS;
    }
    if (/^(?:includes|has|contains|hasOwn|hasOwnProperty)$/.test(name)) {
      if (given.length > 0) return holdsKeys(receiver) ? NO_CHECKS : { yes: givenKeys, no: [] };
      return args[0]?.value.refused || PATH_REFUSED_TEXT.test(args[0]?.text ?? "") ? { yes: [], no: keyChecks(receiver) } : NO_CHECKS;
    }
    if (["some", "find", "every"].includes(name) && args[0]?.callback) {
      const item = (names.length === 1 && this.refusedItem(at)) || this.each(receiver);
      return this.collectionChecks(this.callbackChecks(args[0], item, s), item, receiver, name === "every");
    }
    if (this.py && ["next", "any", "all"].includes(name) && args[0]) {
      // `next((s for s in SHOTS if s.key == key), None)`: the test after `if`, or the item any() and all() read.
      const [from, to] = this.is(args[0].i, "(") ? [args[0].i + 1, this.t[args[0].i].m] : [args[0].i, args[0].j];
      const [loop, filter] = [this.findToken(from, to, "for"), this.findToken(from, to, "if")];
      const source = loop === -1 ? -1 : this.findToken(loop, to, "in");
      if (source === -1 || (name === "next" && filter === -1)) return NO_CHECKS;
      const collection = this.eval(source + 1, filter > loop ? filter : to, s);
      const item = this.refusedItem(source + 1) ?? this.each(collection);
      const inner = PathFlow.fork(s);
      for (const [a, b] of this.split(loop + 1, source, ",")) this.bind(a, b, item, inner);
      const kept = filter === -1 ? null : this.readChecks(filter + 1, to, inner);
      if (name === "next") return this.collectionChecks(kept, item, collection, false);
      const test = this.readChecks(from, loop, inner);
      if (!kept) return this.collectionChecks(test, item, collection, name === "all");
      // An item the filter drops is never tested, so a key counts for every item only when both prove it.
      const both = (a, b) => a.filter((c) => b.some((o) => o.key === c.key));
      const checks = name === "all" ? { yes: both(kept.no, test.yes), no: [] } : { yes: [...kept.yes, ...test.yes], no: both(kept.no, test.no) };
      return this.collectionChecks(checks, item, collection, name === "all");
    }
    const pattern = /^(?:test|match|exec|fullmatch|search)$/.test(name) && (base.k === "r" ? base : args[0]?.text ? { k: args[0].regex ? "r" : "s", v: args[0].text } : null);
    if (pattern) {
      const verdict = pathPatternVerdict(pattern.k === "r" ? regexBody(pattern.v) : pattern.v, {
        whole: name === "fullmatch",
        // Python's match() is anchored at the start.
        start: this.py && name === "match",
        multiline: pattern.k === "r" ? /\/[a-z]*m[a-z]*$/.test(pattern.v) : args.some((a) => /\bre\.(?:M|MULTILINE)\b/.test(this.text(a.i, a.j))),
      });
      const keys = [...keyChecks(receiver), ...givenKeys];
      return { yes: verdict === "contains" ? keys : [], no: verdict === "refuses" ? keys : [] };
    }
    const fsCall = names.some((n) => this.fsNames.get(n) === "*") || (names.length === 1 && this.fsNames.has(name));
    if (fsCall || PATH_NOT_A_GUARD.test(name) || this.lang.pass.has(name)) return NO_CHECKS;
    const asked = [receiver, ...given].filter((v) => v.kind !== "request");
    return { yes: asked.flatMap((v) => keyChecks(v)), no: asked.flatMap((v) => keyChecks(v, true)) };
  }

  // --- Functions and bindings ---

  /** The parameters and the body (an expression) or block of the function that fills [i, j), or null. */
  functionAt(i, j) {
    if (this.is(i, "async") && !this.is(i + 1, "=>")) i += 1;
    if (this.py) {
      const colon = this.is(i, "lambda") ? this.findToken(i, j, ":") : -1;
      return colon === -1 ? null : { params: [i + 1, colon], body: [colon + 1, j] };
    }
    if (this.is(i, "function")) {
      const open = this.findToken(i, j, "(");
      const body = open === -1 ? -1 : this.findToken(this.t[open].m + 1, j, "{");
      return body === -1 ? null : { params: [open + 1, this.t[open].m], block: [body + 1, this.t[body].m] };
    }
    const arrow = this.findToken(i, j, "=>");
    if (arrow === -1 || this.find(i, arrow, (v) => ["=", ",", "?"].includes(v)) !== -1) return null;
    const params = this.is(i, "(") ? [i + 1, this.t[i].m] : [i, arrow];
    return this.is(arrow + 1, "{") ? { params, block: [arrow + 2, this.t[arrow + 1].m] } : { params, body: [arrow + 1, j] };
  }

  runFunction(i, j, s, given) {
    const fn = this.functionAt(i, j);
    if (!fn) return NO_VALUE;
    const inner = PathFlow.fork(s);
    this.split(...fn.params, ",").forEach(([a, b], n) => {
      if (!this.is(a, ...this.lang.roots)) this.bind(a, b, n === 0 ? given : NO_VALUE, inner);
    });
    // A break inside a function leaves nothing outside it.
    const { targets } = this;
    this.targets = [];
    if (fn.block) this.block(...fn.block, inner);
    else this.eval(...fn.body, inner);
    this.targets = targets;
    return NO_VALUE;
  }

  /** Bind a name or a destructuring pattern to a value. A type annotation after it is read past. */
  bind(i, j, value, s) {
    if (this.is(i, "...")) i += 1;
    if (i >= j) return;
    if (this.t[i].k === "w") {
      s.vars.set(this.t[i].v, value);
      return;
    }
    if (this.t[i].m === undefined) return;
    this.split(i + 1, this.t[i].m, ",").forEach(([a, b], n, names) => {
      const equals = this.findToken(a, b, "=");
      const end = equals === -1 ? b : equals;
      const colon = this.findToken(a, end, ":");
      let from = this.is(i, "{") && !this.is(a, "...") ? this.member(value, this.t[a].v) : this.element(value, n, names.length);
      if (!holdsKeys(from) && equals !== -1) from = this.eval(equals + 1, b, s);
      this.bind(colon === -1 ? a : colon + 1, end, from, s);
    });
  }

  /** Item `n` of the `count` names a value is unpacked into. */
  element(value, n, count) {
    if (value.parts) return n === 0 ? { ...value, parts: false } : NO_VALUE;
    if (this.isOneSegment(value, value.segments === "last" && n === count - 1 ? "-1" : String(n))) return NO_VALUE;
    return this.item(value, `[${n}]`);
  }

  // --- Statements: each reader returns whether the code always leaves ---

  /** Follow an if: `yes` and `no` read the branches in the state given to them. */
  branch(cond, s, yes, no) {
    this.eval(...cond, s);
    const checks = this.checks(...cond, s);
    const [a, b] = [PathFlow.fork(s), PathFlow.fork(s)];
    this.clear(a, checks.yes, false);
    const yesLeaves = yes(a);
    this.clear(b, checks.no, yesLeaves);
    const noLeaves = no(b);
    if (yesLeaves && noLeaves) return true;
    if (noLeaves) this.clear(a, checks.yes, true);
    if (yesLeaves || noLeaves) Object.assign(s, yesLeaves ? b : a);
    else this.join(s, a, b);
    return false;
  }

  /** Code that may or may not run; `read` returns whether it leaves for good. */
  maybe(s, read) {
    const inner = PathFlow.fork(s);
    if (!read(inner)) this.join(s, s, inner);
  }

  /** The body of a loop: it may not run, and a break or continue leaves it with what it held there. */
  loopBody(s, read) {
    const ends = this.collect("loop", () => this.maybe(s, read));
    for (const end of ends) this.join(s, s, end);
  }

  /** Read a loop or a switch; returns the states its breaks (and a loop's continues) leave it in. */
  collect(kind, read) {
    const target = { kind, ends: [] };
    this.targets.push(target);
    read();
    this.targets.pop();
    return target.ends;
  }

  /** A break or continue. One with a label can leave any of them. */
  jump(isBreak, labelled, s) {
    const open = isBreak ? this.targets : this.targets.filter((target) => target.kind === "loop");
    for (const target of labelled ? open : open.slice(-1)) target.ends.push(PathFlow.fork(s));
  }

  /** `abort(404)`, `notFound()` or `ctx.throw(400)`, not `res.redirect()`, which returns. */
  isLeavingCall(i, j) {
    if (this.is(i, "await")) i += 1;
    const open = this.findToken(i, j, "(");
    if (open <= i || this.t[open].m !== j - 1 || this.is(i, "res", "response", "reply")) return false;
    return PATH_LEAVING_CALLS.has(this.t[open - 1].v) || (this.is(open - 1, "throw") && this.is(open - 2, "."));
  }

  block(i, j, s) {
    for (let n = i; n < j;) {
      const [next, leaves] = this.statement(n, j, s);
      if (leaves) return true;
      n = Math.max(next, n + 1);
    }
    return false;
  }

  /** Read one JS/TS statement; returns [the index after it, whether it always leaves]. */
  statement(i, j, s) {
    if (i >= j) return [j, false];
    if (this.is(i, ";")) return [i + 1, false];
    if (this.is(i, "{")) return [this.t[i].m + 1, this.block(i + 1, this.t[i].m, s)];
    if (this.is(i, "if") && this.is(i + 1, "(")) return this.ifStatement(i, j, s);
    if (this.is(i, "for", "while")) return this.loop(i, j, s);
    if (this.is(i, "do")) {
      let read;
      for (const end of this.collect("loop", () => { read = this.statement(i + 1, j, s); })) this.join(s, s, end);
      return read;
    }
    if (this.is(i, "try") && this.is(i + 1, "{")) return this.tryStatement(i, j, s);
    if (this.is(i, "switch") && this.is(i + 1, "(")) return this.switchStatement(i, s);
    if (this.is(i, "function") || (this.is(i, "async") && this.is(i + 1, "function"))) {
      const body = this.findToken(i, j, "{");
      const end = body === -1 ? j : this.t[body].m + 1;
      this.runFunction(i, end, s, NO_VALUE);
      return [end, false];
    }
    const end = this.statementEnd(i, j);
    if (this.is(i, "break", "continue")) {
      this.jump(this.is(i, "break"), end > i + 1, s);
      return [end, true];
    }
    if (this.is(i, "const", "let", "var")) {
      for (const [a, b] of this.split(i + 1, end, ",")) {
        const equals = this.findToken(a, b, "=");
        const value = equals === -1 ? NO_VALUE : this.eval(equals + 1, b, s);
        this.bind(a, equals === -1 ? b : equals, equals === -1 ? value : { ...value, checks: this.checks(equals + 1, b, s) }, s);
      }
      return [end, false];
    }
    this.eval(i, end, s);
    return [end, this.is(i, "return", "throw") || this.isLeavingCall(i, end)];
  }

  ifStatement(i, j, s) {
    const close = this.t[i + 1].m;
    let next = close + 1;
    const read = (at, state) => {
      const [end, leaves] = this.statement(at, j, state);
      next = end;
      return leaves;
    };
    const leaves = this.branch([i + 2, close], s, (a) => read(close + 1, a), (b) => {
      const other = this.is(next, ";") ? next + 1 : next;
      return this.is(other, "else") ? read(other + 1, b) : false;
    });
    return [next, leaves];
  }

  loop(i, j, s) {
    const open = this.is(i + 1, "await") ? i + 2 : i + 1;
    const close = this.t[open]?.m;
    if (close === undefined) return [i + 1, false];
    const of = this.findToken(open + 1, close, "of");
    const items = of === -1 ? NO_VALUE : this.each(this.eval(of + 1, close, s));
    if (of === -1) for (const [a, b] of this.split(open + 1, close, ";")) this.statement(a, b, s);
    let next = close + 1;
    this.loopBody(s, (inner) => {
      if (of !== -1) this.bind(this.is(open + 1, "const", "let", "var") ? open + 2 : open + 1, of, items, inner);
      const [end, leaves] = this.statement(close + 1, j, inner);
      next = end;
      return leaves;
    });
    return [next, false];
  }

  tryStatement(i, j, s) {
    const before = PathFlow.fork(s);
    let leaves = this.block(i + 2, this.t[i + 1].m, s);
    let n = this.t[i + 1].m + 1;
    if (this.is(n, "catch")) {
      const open = this.findToken(n, j, "{");
      if (!this.block(open + 1, this.t[open].m, before)) {
        if (leaves) Object.assign(s, before);
        else this.join(s, s, before);
        leaves = false;
      }
      n = this.t[open].m + 1;
    }
    if (this.is(n, "finally") && this.is(n + 1, "{")) {
      leaves = this.block(n + 2, this.t[n + 1].m, s) || leaves;
      n = this.t[n + 1].m + 1;
    }
    return [n, leaves];
  }

  /**
   * Each case is read in the state the switch starts in, joined with the
   * case that falls through to it; in a `case` the switched value equals a
   * name the code spells out. What leaves for good does not reach the end.
   */
  switchStatement(i, s) {
    const open = this.t[i + 1].m + 1;
    const close = this.t[open]?.m;
    if (close === undefined) return [open, false];
    const value = this.eval(i + 2, this.t[i + 1].m, s);
    const labels = [];
    for (let n = open + 1; n < close; n++) {
      // `module.default` and a `case:` key are no labels.
      const colon = this.is(n, "case", "default") && !this.is(n - 1, ".") ? this.findToken(n, close, ":") : -1;
      if (colon !== -1 && this.is(n, "case") === colon > n + 1) labels.push({ n, colon });
      if (this.t[n].m > n) n = this.t[n].m;
    }
    let above = null;
    const ends = this.collect("switch", () => labels.forEach(({ n, colon }, index) => {
      const inner = PathFlow.fork(s);
      // A label the caller wrote too proves nothing.
      if (this.is(n, "case") && !holdsKeys(this.eval(n + 1, colon, s))) this.clear(inner, keyChecks(value), false);
      if (above) this.join(inner, inner, above);
      above = this.block(colon + 1, labels[index + 1]?.n ?? close, inner) ? null : inner;
    }));
    if (above) ends.push(above);
    if (!labels.some(({ n }) => this.is(n, "default"))) ends.push(PathFlow.fork(s));
    if (ends.length === 0) return [close + 1, true];
    const [end, ...others] = ends;
    for (const other of others) this.join(end, end, other);
    Object.assign(s, end);
    return [close + 1, false];
  }

  /** Where a statement ends: at its `;`, or at a line break that cannot continue it. */
  statementEnd(i, j) {
    const unary = ["++", "--", "!"];
    for (let n = i; n < j; n++) {
      if (this.is(n, ";")) return n;
      if (n > i && this.t[n].nl) {
        const before = this.t[n - 1];
        const unfinished = before.k === "p" && ![")", "]", "}", "++", "--"].includes(before.v);
        const continues = this.t[n].k === "p" && this.t[n].v !== "{" && !unary.includes(this.t[n].v);
        if (!unfinished && !continues && !this.is(n, "as", "in", "instanceof")) return n;
      }
      if (this.t[n].m > n) n = this.t[n].m;
    }
    return j;
  }

  /** Follow a Python handler body. */
  python(s) {
    // Its logical lines, without the line ends.
    this.rows = [];
    for (let i = 0, n = 0; n < this.t.length; n++) {
      if (!this.is(n, "\n")) continue;
      if (n > i) this.rows.push({ indent: this.t[i].indent, i, j: n });
      i = n + 1;
    }
    this.suite(0, this.rows.length, s);
  }

  /** The line after the block that line `row` opens. */
  suiteEnd(row, to) {
    let end = row + 1;
    while (end < to && this.rows[end].indent > this.rows[row].indent) end += 1;
    return end;
  }

  /** The colon that opens a block on line `row`, when it starts with one of `words`; otherwise -1. */
  clause(row, to, ...words) {
    if (row >= to) return -1;
    const { i, j } = this.rows[row];
    return this.is(this.is(i, "async") ? i + 1 : i, ...words) ? this.findToken(i, j, ":") : -1;
  }

  /** The block line `row` opens at `colon`, on the same line or below it. */
  suiteOf(row, colon, to, s) {
    const { j } = this.rows[row];
    return colon + 1 < j ? this.simple(colon + 1, j, s) : this.suite(row + 1, this.suiteEnd(row, to), s);
  }

  /** Read Python lines [from, to). */
  suite(from, to, s) {
    for (let row = from; row < to;) {
      const colon = this.clause(row, to, "if", "for", "while", "with", "try", "def", "class", "match", "case", "else");
      if (colon === -1) {
        if (this.simple(this.rows[row].i, this.rows[row].j, s)) return true;
        row += 1;
        continue;
      }
      const [next, leaves] = this.compound(row, colon, to, s);
      if (leaves) return true;
      row = next;
    }
    return false;
  }

  /** Read one Python statement that opens a block; returns [the line after it, whether it always leaves]. */
  compound(row, colon, to, s) {
    const i = this.is(this.rows[row].i, "async") ? this.rows[row].i + 1 : this.rows[row].i;
    let next = this.suiteEnd(row, to);
    if (this.is(i, "if")) {
      const follow = (at, end, state) => this.branch([this.rows[at].i + 1, end], state, (a) => this.suiteOf(at, end, to, a), (b) => {
        const other = this.suiteEnd(at, to);
        next = other;
        const elif = this.clause(other, to, "elif");
        if (elif !== -1) return follow(other, elif, b);
        const last = this.clause(other, to, "else");
        if (last === -1) return false;
        next = this.suiteEnd(other, to);
        return this.suiteOf(other, last, to, b);
      });
      const leaves = follow(row, colon, s);
      return [next, leaves];
    }
    if (this.is(i, "with")) {
      for (const [a, b] of this.split(i + 1, colon, ",")) {
        const as = this.findToken(a, b, "as");
        const value = this.eval(a, as === -1 ? b : as, s);
        if (as !== -1) this.bind(as + 1, b, value, s);
      }
      return [next, this.suiteOf(row, colon, to, s)];
    }
    if (this.is(i, "try")) {
      const before = PathFlow.fork(s);
      let leaves = this.suiteOf(row, colon, to, s);
      for (let at; (at = this.clause(next, to, "except", "else", "finally")) !== -1; next = this.suiteEnd(next, to)) {
        if (!this.is(this.rows[next].i, "except")) {
          leaves = this.suiteOf(next, at, to, s) || leaves;
          continue;
        }
        const handler = PathFlow.fork(before);
        if (this.suiteOf(next, at, to, handler)) continue;
        if (leaves) Object.assign(s, handler);
        else this.join(s, s, handler);
        leaves = false;
      }
      return [next, leaves];
    }
    const loop = this.is(i, "for") ? this.findToken(i, colon, "in") : -1;
    const items = loop === -1 ? NO_VALUE : this.each(this.eval(loop + 1, colon, s));
    if (this.is(i, "while")) this.eval(i + 1, colon, s);
    const read = this.is(i, "for", "while") ? this.loopBody : this.maybe;
    read.call(this, s, (inner) => {
      if (loop !== -1) for (const [a, b] of this.split(i + 1, loop, ",")) this.bind(a, b, items, inner);
      return this.suiteOf(row, colon, to, inner);
    });
    return [next, false];
  }

  simple(i, j, s) {
    if (this.is(i, "break", "continue")) {
      this.jump(this.is(i, "break"), false, s);
      return true;
    }
    if (this.is(i, "assert")) {
      this.clear(s, this.checks(i + 1, j, s).yes, true);
      return false;
    }
    const equals = this.findToken(i, j, "=");
    if (equals === -1) {
      this.eval(i, j, s);
      this.quiet += 1;
      const { last } = this.chain(i, j, s);
      this.quiet -= 1;
      // relative_to() raises when the path is outside.
      if (last?.name === "relative_to" && last.receiver.resolved) this.clear(s, keyChecks(last.receiver), true);
      return this.is(i, "return", "raise") || this.isLeavingCall(i, j);
    }
    const value = this.eval(equals + 1, j, s);
    const targets = this.split(i, equals, ",");
    targets.forEach(([a, b], n) => {
      const annotation = this.findToken(a, b, ":");
      // `obj.field = x` and `items[k] = x` are not followed.
      if ((annotation === -1 ? b : annotation) !== a + 1) return;
      this.bind(a, b, targets.length > 1 ? this.element(value, n, targets.length) : { ...value, checks: this.checks(equals + 1, j, s) }, s);
    });
    return false;
  }
}

/** One finding per handler; a write or a delete is marked [write]. */
function pathFinding(handler, flow) {
  if (flow.writes.length === 0) return [];
  const mark = flow.writes.includes(true) ? "[write] " : "";
  return [{ line: handler.line, content: `${mark}${handler.signature.replace(/\s+/g, " ").trim()}`.slice(0, 120) }];
}

/** The names in a JS/TS file that are the fs module ("*") or one of its functions (its name there). */
function jsFsNames(content) {
  const names = new Map(["fs", "fsp", "fse", "fsPromises"].map((name) => [name, "*"]));
  const quoted = String.raw`["'](?:(?:node:)?fs(?:\/promises)?|fs-extra|graceful-fs)["']`;
  const bindings = [
    ...content.matchAll(new RegExp(String.raw`\bimport\s+([^;"']+?)\s+from\s+${quoted}`, "g")),
    ...content.matchAll(new RegExp(String.raw`\b(?:const|let|var)\s+(\{[^}]*\}|[\w$]+)\s*=\s*require\(\s*${quoted}\s*\)`, "g")),
  ];
  for (const [, target] of bindings) {
    for (const part of (/\{([^}]*)\}/.exec(target)?.[1] ?? "").split(",")) {
      const [own, local = own] = part.trim().split(/\s+as\s+|\s*:\s*/);
      if (own) names.set(local, own === "promises" || own === "default" ? "*" : own);
    }
    for (const [word] of target.replace(/\{[^}]*\}/, "").matchAll(/[\w$]+/g)) if (word !== "as") names.set(word, "*");
  }
  for (const m of content.matchAll(/\b(?:const|let|var)\s+([\w$]+)\s*=\s*(?:util\.)?promisify\(\s*fs\.(\w+)\s*\)/g)) names.set(m[1], m[2]);
  return names;
}

/** The state a JS/TS handler starts in, from the parameters of its function. */
function jsHandlerState(handler) {
  const s = PathFlow.state();
  const request = pathValue([""], "request");
  for (const name of JS_FLOW.roots) s.vars.set(name, request);
  const head = jsTokens(handler.head);
  pairBrackets(head);
  // `async ctx => {`
  if (head.at(-1)?.v === "=>" && head.at(-2)?.k === "w") s.vars.set(head.at(-2).v, request);
  let open = -1;
  for (let i = 0; i < head.length; i++) {
    if (head[i].m === undefined) continue;
    if (head[i].v === "(") open = i;
    i = head[i].m;
  }
  if (open === -1) return s;
  const reader = new PathFlow(head, false);
  reader.split(open + 1, head[open].m, ",").forEach(([a, b], n) => {
    if (head[a].v === "{") reader.bind(a, b, request, s);
    else if (n === 0 && head[a].k === "w" && !/^_?err(?:or)?$/.test(head[a].v)) s.vars.set(head[a].v, request);
  });
  return s;
}

/** PATH-001: a JS/TS route handler passes a request value to a file call with no containment check. */
function checkJsPathTraversal(content) {
  const fsNames = jsFsNames(content);
  return findRouteHandlers(content).flatMap((handler) => {
    const tokens = jsTokens(handler.body);
    if (!pairBrackets(tokens)) return [];
    const flow = new PathFlow(tokens, false, fsNames);
    flow.block(1, tokens.length - 1, jsHandlerState(handler));
    return pathFinding(handler, flow);
  });
}

const PY_PLAIN_TEXT = /^(?:Optional\[)?(?:str|(?:pathlib\.)?(?:Pure)?Path)\]?(?:\|None)?$/;

/** The plain text fields of each Pydantic model in a file. A field with a pattern or a validator is not plain. */
function pyModels(content) {
  const models = new Map();
  const lines = content.split(/\r?\n/);
  lines.forEach((line, n) => {
    const head = /^class\s+(\w+)\s*\(([^)]*)\)\s*:/.exec(line);
    const bases = head ? head[2].split(",").map((b) => b.trim()) : [];
    if (!bases.some((b) => /(?:^|\.)(?:BaseModel|SQLModel)$/.test(b) || models.has(b))) return;
    const length = lines.slice(n + 1).findIndex((l) => /^\S/.test(l));
    const body = lines.slice(n + 1, length === -1 ? undefined : n + 1 + length);
    const indent = leadingWidth(body.find((l) => l.trim() !== "") ?? "");
    const validated = body.filter((l) => /@(?:field_)?validator\(/.test(l)).join();
    const fields = new Set(bases.flatMap((b) => [...(models.get(b) ?? [])]));
    for (const l of body) {
      const field = leadingWidth(l) === indent ? /^\s+(\w+)\s*:\s*([^=#]+?)\s*(?:=(.*))?(?:#.*)?$/.exec(l) : null;
      if (!field) continue;
      const [, name, type, fallback = ""] = field;
      const plain = PY_PLAIN_TEXT.test(type.replace(/\s/g, "")) && !/\b(?:pattern|regex)\s*=/.test(fallback) && !new RegExp(`["']${name}["']`).test(validated);
      if (plain) fields.add(name);
      else fields.delete(name);
    }
    models.set(head[1], fields);
  });
  return models;
}

/**
 * The state a Python handler starts in. A parameter counts when a caller
 * sets it as text: unannotated (Flask route variables), str or Path, an
 * UploadFile, or a model from this file; not one with a converter, a
 * pattern or a dependency.
 */
function pyHandlerState(handler, models) {
  const s = PathFlow.state();
  s.vars.set("request", pathValue([""], "request"));
  const head = pyTokens(handler.head);
  pairBrackets(head);
  const reader = new PathFlow(head, true);
  const def = head.findIndex((t) => t.k === "w" && t.v === "def");
  if (def === -1 || head[def + 2]?.m === undefined) return s;
  const converted = new Set([...handler.signature.matchAll(/<(?:int|float|uuid):(\w+)>/g)].map((m) => m[1]));
  for (const [a, b] of reader.split(def + 3, head[def + 2].m, ",")) {
    const name = head[a].v;
    const words = head.slice(a + 1, b).map((t) => t.v);
    if (head[a].k !== "w" || ["self", "cls"].includes(name) || converted.has(name)) continue;
    if (words.includes("Depends") || words.includes("Security")) continue;
    const pattern = words.findIndex((w, n) => (w === "pattern" || w === "regex") && words[n + 1] === "=");
    // A pattern kept in a constant is trusted, like a guard.
    if (pattern !== -1 && (head[a + pattern + 3].k !== "s" || pathPatternVerdict(words[pattern + 2]) === "contains")) continue;
    const equals = reader.findToken(a, b, "=");
    const annotated = words[1] === "Annotated" && head[a + 3]?.m !== undefined;
    const [from, to] = annotated ? reader.split(a + 4, head[a + 3].m, ",")[0] : [a + 2, equals === -1 ? b : equals];
    const type = head.slice(from, to).map((t) => t.v).join("");
    if (words.includes("Request")) s.vars.set(name, pathValue([""], "request"));
    else if (words.includes("UploadFile")) s.vars.set(name, pathValue([`upload ${name}`], "file"));
    else if (models.has(type)) s.vars.set(name, pathValue([`body ${name}`], "model", { fields: models.get(type) }));
    else if (words[0] !== ":" || PY_PLAIN_TEXT.test(type)) s.vars.set(name, pathValue([`path ${name}`], "data", { whole: true }));
  }
  return s;
}

/** PATH-011: a Python route handler passes a request value to a file call with no containment check. */
function checkPyPathTraversal(content) {
  const models = pyModels(content);
  const imported = new Map([...content.matchAll(/^[ \t]*from[ \t]+(os|shutil|aiofiles|io)[ \t]+import[ \t]+([^\n]+)/gm)]
    .flatMap(([, module, list]) => list.split(",").map((name) => [name.replace(/[()]/g, "").trim(), module])));
  return findPythonHandlers(content).flatMap((handler) => {
    const tokens = pyTokens(handler.body);
    if (!pairBrackets(tokens)) return [];
    const flow = new PathFlow(tokens, true, imported);
    flow.python(pyHandlerState(handler, models));
    return pathFinding(handler, flow);
  });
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
