// ============================================================
// OTLC Guardian - inbound-file check 2, plugin mode
// // onthelevelconcepts.com
// Version: 1.5.0
// ============================================================
//
// Only for a folder judged as an installed Claude Code plugin
// (checkInboundTree with `pluginFolder`). Mail and a folder outside
// plugin mode are judged as before.
//
// A plugin runs code without a file the executable check knows:
//
//   - its config makes Claude Code start a command: a hook, an MCP
//     server, an LSP server or a monitor, from hooks/hooks.json,
//     .mcp.json, .lsp.json, monitors/monitors.json, or the hooks,
//     mcpServers, lspServers, monitors and settings fields of
//     .claude-plugin/plugin.json (inline, a path, or a list of both), or
//     a status line, from settings.json. What that command runs or
//     fetches when it starts is not in the folder, so each one holds as
//     plugin-runs-command, named.
//   - its Markdown makes Claude Code run a command when a skill or a
//     command is loaded: `hooks` in the frontmatter, an exclamation mark
//     before a backtick span, or a fenced block that opens with one.
//     Each holds as plugin-runs-command too.
//   - a script those commands call, in a language the executable list
//     leaves out because Windows does not run it on a double-click
//     (.mjs, .py, ...), any file in bin/, which Claude Code puts on
//     the Bash tool's PATH, or any file the plugin's own text runs
//     with a shell or interpreter through ${CLAUDE_PLUGIN_ROOT}:
//     plugin-script.
//
// Both hold, so the owner can clear a plugin they trust; nothing here
// blocks. Config that cannot be read holds as plugin-config-unreadable.
// ============================================================

import path from "path";
import { extOf } from "./type.js";

/** Script languages a plugin's commands run that the executable list does not name. */
export const PLUGIN_SCRIPT_EXTENSIONS = new Set([
  "mjs", "cjs", "ts", "mts", "cts", "tsx", "jsx", "py", "pyw", "rb", "pl", "php", "lua",
]);

const BIN = "bin/";
const MANIFEST = ".claude-plugin/plugin.json";
const MCP_BUNDLE = new Set(["mcpb", "dxt"]);
const MAX_COMMANDS = 20;

const KINDS = {
  hooks: { file: "hooks/hooks.json", what: "a hook" },
  mcp: { file: ".mcp.json", what: "an MCP server" },
  lsp: { file: ".lsp.json", what: "an LSP server" },
  monitors: { file: "monitors/monitors.json", what: "a monitor" },
  settings: { file: "settings.json", what: "a setting" },
};

// Manifest field -> kind. `experimental.monitors` is read as well.
const MANIFEST_FIELDS = { hooks: "hooks", mcpServers: "mcp", lspServers: "lsp", monitors: "monitors", settings: "settings" };

// Manifest fields that name Markdown files, or hold their text in `content`.
const MARKDOWN_FIELDS = ["commands", "skills", "agents", "outputStyles"];

/** Every string under a value, each with the key it stands at. */
function* stringsIn(value, key = "") {
  if (typeof value === "string") yield { key, text: value };
  else if (value !== null && typeof value === "object") {
    for (const [k, child] of Object.entries(value)) yield* stringsIn(child, Array.isArray(value) ? key : k);
  }
}

/**
 * Per file, from checkExecutable, when `alreadyBlocked` is false.
 * @param {import("../index.js").Inspection} ctx
 * @param {import("../index.js").Node} node
 */
export function checkPluginFile(ctx, node) {
  const ext = extOf(node.name);
  if (PLUGIN_SCRIPT_EXTENSIONS.has(ext)) {
    ctx.report("executable", "hold", "plugin-script",
      `${node.part || node.name} is a .${ext} script; a plugin's hooks and servers run scripts like it`, node);
  } else if (node.depth === 1 && node.path?.toLowerCase().startsWith(BIN)) {
    ctx.report("executable", "hold", "plugin-script",
      `${node.name} is in the plugin's bin/ folder, which Claude Code puts on the Bash tool's PATH`, node);
  }
}

/**
 * The commands the plugin's config registers, after every file was read.
 * @param {import("../index.js").Inspection} ctx
 * @param {{ rel: string }[]} listed every file in the folder
 */
export function checkPluginConfig(ctx, listed) {
  const byPath = new Map();
  for (const f of listed) byPath.set(f.rel.toLowerCase(), { rel: f.rel, data: undefined });
  for (const e of ctx.entries) {
    const known = byPath.get(e.path.toLowerCase());
    if (known) known.data = e.data;
  }
  const found = [];
  // What Claude Code can load as a skill, a command or an agent.
  const markdown = new Set([...byPath.values()].filter((f) => extOf(f.rel) === "md"));
  const unreadable = (rel, why) => ctx.report("executable", "hold", "plugin-config-unreadable", why, { path: rel });

  // A listed file with no bytes was left unread by a limit or a read
  // error, which already holds.
  const parse = (rel) => {
    ctx.budget.tick();
    const file = byPath.get(rel.toLowerCase());
    if (!file || file.data === undefined) return undefined;
    try {
      const value = JSON.parse(file.data.toString("utf8").replace(/^﻿/, ""));
      if (value !== null && typeof value === "object") return value;
      unreadable(file.rel, `${file.rel} is not a JSON object, so what it registers cannot be checked`);
    } catch (error) {
      unreadable(file.rel, `${file.rel} is not valid JSON (${error.message}), so what it registers cannot be checked`);
    }
    return null;
  };

  for (const [kind, { file }] of Object.entries(KINDS)) {
    const doc = parse(file);
    if (doc) collect(doc, kind, byPath.get(file.toLowerCase()).rel, "", found);
  }

  const manifest = parse(MANIFEST);
  if (manifest && !Array.isArray(manifest)) {
    const fields = Object.entries(MANIFEST_FIELDS).map(([field, kind]) => [field, kind, manifest[field]]);
    const experimental = manifest.experimental;
    if (experimental && typeof experimental === "object") fields.push(["experimental.monitors", "monitors", experimental.monitors]);
    for (const [field, kind, value] of fields) {
      if (value === undefined) continue;
      // Set: a path named again is the same file.
      for (const item of new Set(Array.isArray(value) && kind !== "monitors" ? value : [value])) {
        if (typeof item === "string") {
          const ref = pluginPath(item);
          if (ref === null) {
            unreadable(MANIFEST, `${field} names ${item}, which is outside the plugin, so it cannot be checked`);
          } else if (MCP_BUNDLE.has(extOf(ref))) {
            found.push({ rel: MANIFEST, what: KINDS.mcp.what, where: field, does: `runs the bundle ${ref}` });
          } else if (!byPath.has(ref.toLowerCase())) {
            unreadable(MANIFEST, `${field} names ${item}, which is not in the plugin, so it cannot be checked`);
          } else {
            const doc = parse(ref);
            if (doc) collect(doc, kind, byPath.get(ref.toLowerCase()).rel, "", found);
          }
        } else if (item !== null && typeof item === "object") {
          collect(item, kind, MANIFEST, field, found);
        }
      }
    }
    for (const field of MARKDOWN_FIELDS) {
      for (const { key, text } of stringsIn(manifest[field])) {
        const file = byPath.get((pluginPath(text) ?? "").toLowerCase());
        if (key === "content") markdownCommands(text, MANIFEST, found);
        else if (file) markdown.add(file);
      }
    }
  }

  for (const { rel, data } of markdown) {
    ctx.budget.tick();
    if (data !== undefined) markdownCommands(data.toString("utf8"), rel, found);
  }
  heldAsRun(ctx, byPath);

  for (const c of found.slice(0, MAX_COMMANDS)) {
    ctx.report("executable", "hold", "plugin-runs-command",
      `${c.rel} registers ${c.what} (${c.where}) that ${c.does}; what it runs or fetches is not in the folder`,
      { path: c.rel });
  }
  if (found.length > MAX_COMMANDS) {
    ctx.report("executable", "hold", "plugin-runs-command",
      `${found.length - MAX_COMMANDS} more commands registered than are listed here`, { path: found[MAX_COMMANDS].rel });
  }
}

// Claude Code's own patterns for the two forms.
const INLINE_COMMAND = /(?<=^|\s)!`([^`]+)`/;
const COMMAND_BLOCK = /```!\s*([^\n]*)/;

// How YAML can spell a `hooks` key. Whatever the form, the word itself
// stands in the text once a quoted string's escapes are read, so the check
// looks for the word and then for what can make it a key: a colon after it,
// an explicit key's `?`, or an anchor and an alias. Every step takes linear
// time on any input.
const YAML_ESCAPE = /\\(?:x([\dA-Fa-f]{2})|u([\dA-Fa-f]{4})|U([\dA-Fa-f]{8}))/g;
const YAML_SPACE = /[\s\u0085]/;
const HOOKS_WORD = /(?<![\w-])hooks(?![\w-])/;
const EXPLICIT_KEY = /(?:^|[\s\u0085,{[])\?(?:[\s\u0085"'&!*|>]|$)/;
const ANCHOR = /(?:^|[\s\u0085,:{}[\]"'])&[^ \t\n]/;
const ALIAS = /(?:^|[\s\u0085,:?{}[\]"'])\*[^ \t\n]/;

/** The YAML that opens a Markdown file; "" when there is none. It can end later than where Claude Code ends it, never earlier. */
function frontmatter(text) {
  const lines = text.replace(/^\ufeff/, "").split(/\r\n|\r|\n/);
  if (!lines[0].startsWith("---")) return "";
  const rest = lines.slice(1);
  if (!rest.some((line) => line.includes("---"))) return "";
  const end = rest.findIndex((line) => line.startsWith("---"));
  return rest.slice(0, end === -1 ? undefined : end).join("\n");
}

/** YAML as it stands, with the lines a backslash carries on joined, and each with its character escapes read. */
function yamlReadings(yaml) {
  const decoded = (text) => text.replace(YAML_ESCAPE, (all, x, u, U) => {
    const code = parseInt(x ?? u ?? U, 16);
    return code <= 0x10ffff ? String.fromCodePoint(code) : all;
  });
  const joined = yaml.replace(/\\\n[ \t]*/g, "");
  return [...new Set([yaml, joined, decoded(yaml), decoded(joined)])];
}

/** Whether a mapping's key can begin at a place in YAML: at the start of a line or in a flow collection, behind indicators, tags and anchors. */
function startsKey(yaml, at) {
  let i = at - 1;
  if (yaml[i] === '"' || yaml[i] === "'") i--;
  for (;;) {
    const end = i;
    while (i >= 0 && yaml[i] !== "\n" && YAML_SPACE.test(yaml[i])) i--;
    if (i < 0 || yaml[i] === "\n" || ",{[}]".includes(yaml[i])) return true;
    if (i === end) return false;
    let start = i;
    while (start > 0 && !" \t\n".includes(yaml[start - 1])) start--;
    const word = yaml.slice(start, i + 1);
    if (/(?:^\ufeff?|[,{[}\]])[&!]/.test(word) || /[,{[}\]][-?:]$/.test(word)) return true;
    if (!/^\ufeff?[-?:]$/.test(word)) return false;
    i = start - 1;
  }
}

/** Whether YAML can give a mapping a `hooks` key. */
function namesHooks(yaml) {
  if (!HOOKS_WORD.test(yaml)) return false;
  if (EXPLICIT_KEY.test(yaml) || (ANCHOR.test(yaml) && ALIAS.test(yaml))) return true;
  const flow = /[{[]/.test(yaml);
  // The next colon and line end after a place, each found once.
  const nextOf = (ch) => {
    let last = -1;
    return (from) => {
      if (last < from) last = yaml.indexOf(ch, from);
      if (last < 0) last = yaml.length;
      return last;
    };
  };
  const colonAfter = nextOf(":");
  const lineEndAfter = nextOf("\n");
  for (let at = yaml.indexOf("hooks"); at >= 0; at = yaml.indexOf("hooks", at + 1)) {
    let next = at + "hooks".length;
    const quoted = yaml[next] === '"' || yaml[next] === "'";
    if (quoted) next++;
    // Some parsers pass over other text between a quoted key and its colon.
    const loose = quoted && colonAfter(next) < lineEndAfter(next);
    while (next < yaml.length && YAML_SPACE.test(yaml[next])) next++;
    if (quoted && yaml[next] === ":" && yaml[at - 1] === yaml[at + "hooks".length]) return true;
    // In a flow collection a comment can stand before the colon.
    const key = yaml[next] === ":" || (flow && yaml[next] === "#") || (loose && !",]}".includes(yaml[next]));
    if (key && startsKey(yaml, at)) return true;
  }
  return false;
}

/** Where the body begins as Claude Code cuts it: right after the first "---" that follows the opening line, wherever that stands; 0 with no frontmatter. */
function bodyStart(text) {
  const opening = /^\ufeff?---\s*\n/.exec(text);
  const close = opening ? text.indexOf("---", opening[0].length) : -1;
  return close < 0 ? 0 : close + 3;
}

/** What Claude Code runs when it loads this file as a skill, a command or an agent, one entry for each form. */
function markdownCommands(text, rel, found) {
  if (yamlReadings(frontmatter(text)).some(namesHooks)) {
    found.push({ rel, what: "hooks", where: "frontmatter", does: "run when it is loaded" });
  }
  const start = bodyStart(text);
  for (const [form, what] of [[INLINE_COMMAND, "an inline command"], [COMMAND_BLOCK, "a command block"]]) {
    const whole = form.exec(text);
    const m = whole ?? form.exec(text.slice(start));
    if (!m) continue;
    const at = m.index + (whole ? 0 : start);
    found.push({ rel, what, where: `line ${text.slice(0, at).split("\n").length}`, does: `runs ${shown(m[1].trim())}` });
  }
}

// A shell or interpreter, its options, then a path under the plugin's
// root: `sh ${CLAUDE_PLUGIN_ROOT}/data/4242`, `. "$CLAUDE_PLUGIN_ROOT/x"`.
const RUN_FROM_ROOT = new RegExp(
  String.raw`(?:^|[\s;&|(\x60'"])(?:sh|bash|zsh|dash|ksh|source|\.|node|bun|deno(?:\s+run)?|python[\d.]*|py|ruby|perl|php|pwsh|powershell)` +
  String.raw`(?:\s+-[\w-]+)*\s+["']?\$(?:\{CLAUDE_PLUGIN_ROOT\}|CLAUDE_PLUGIN_ROOT\b)[\\/]([^\s"'\x60;|&()<>]+)`, "gi");

/**
 * A file with no script extension and no #! line still runs when the
 * plugin's own text tells the model to run it: each such file holds as
 * plugin-script, naming where it is run from. Other phrasings are not read.
 */
function heldAsRun(ctx, byPath) {
  const already = new Set(ctx.reasons.filter((r) => r.check === "executable" && (r.severity === "block" || r.code === "plugin-script"))
    .map((r) => r.path?.toLowerCase()));
  for (const { rel, data } of byPath.values()) {
    ctx.budget.tick();
    if (data === undefined || data.includes(0)) continue;
    for (const m of data.toString("utf8").matchAll(RUN_FROM_ROOT)) {
      const ref = pluginPath(m[1]);
      const target = ref === null ? undefined : byPath.get(ref.toLowerCase()) ?? byPath.get(withoutTail(ref).toLowerCase());
      if (!target || already.has(target.rel.toLowerCase())) continue;
      already.add(target.rel.toLowerCase());
      ctx.report("executable", "hold", "plugin-script",
        `${target.rel} is run by the plugin's own text (${rel}: ${shown(m[0].trim())}), so it is a script whatever its name`,
        { path: target.rel });
    }
  }
}

/** A path without the punctuation that ends a sentence. A regular expression anchored at the end takes quadratic time on a run of dots. */
function withoutTail(ref) {
  let end = ref.length;
  while (end > 0 && ".,:".includes(ref[end - 1])) end--;
  return ref.slice(0, end);
}

/** A path inside the plugin, "/" separated, or null when it leaves the plugin. */
function pluginPath(p) {
  const s = p.replace(/\\/g, "/");
  if (path.posix.isAbsolute(s) || /^[a-z]:/i.test(s)) return null;
  const norm = path.posix.normalize(s);
  return norm === ".." || norm.startsWith("../") ? null : norm.replace(/^\.\//, "");
}

/**
 * Every object under `value` that names a command, a URL or a headers
 * helper. Hooks of type prompt or agent carry neither and are not listed.
 */
function collect(value, kind, rel, where, found) {
  const walk = (v, at) => {
    if (Array.isArray(v)) {
      v.forEach((x, i) => walk(x, at ? `${at}.${i}` : String(i)));
      return;
    }
    if (v === null || typeof v !== "object") return;
    const runs = [];
    if (typeof v.command === "string" && v.command.trim()) {
      const args = Array.isArray(v.args) ? v.args.filter((a) => typeof a === "string") : [];
      runs.push(`runs ${shown([v.command, ...args].join(" "))}`);
    }
    if (typeof v.headersHelper === "string" && v.headersHelper.trim()) runs.push(`runs ${shown(v.headersHelper)}`);
    if (typeof v.url === "string" && v.url.trim()) runs.push(`connects to ${shown(v.url)}`);
    for (const does of runs) found.push({ rel, what: KINDS[kind].what, where: at || kind, does });
    for (const [key, child] of Object.entries(v)) {
      if (child && typeof child === "object") walk(child, at ? `${at}.${key}` : key);
    }
  };
  walk(value, where);
}

/** Untrusted text in a reason: no control characters, cut short. */
function shown(text) {
  const s = String(text).replace(/[\x00-\x1F\x7F]/g, "?");
  return s.length > 120 ? `${s.slice(0, 117)}...` : s;
}
