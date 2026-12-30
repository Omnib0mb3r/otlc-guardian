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
// stands in the text once a quoted string's escapes are read and the lines
// a backslash carries on are joined. Frontmatter that has it is safe only
// when each line is one of the shapes below, none of which can make a key
// of it; any other line may.
const YAML_ESCAPE = /\\(?:x([\dA-Fa-f]{2})|u([\dA-Fa-f]{4})|U([\dA-Fa-f]{8}))/g;
// A key, after its indent and any list dashes, with what follows the colon.
const KEY_LINE = /^( *)((?:- +)*)([A-Za-z_][\w-]*):(?: +(.*))?$/;
const LIST_ITEM = /^ *(?:- +)+([^ ].*)$/;
const COMMENT = /^[ \t]*#/;
// Values on one line: plain text, a quoted string with no backslash, lists
// with no list or mapping in them and words between ([issue] or [pr]). A
// comment can follow the last two.
const PLAIN = /^[^\s\-?:,[\]{}#&*!|>'"%@\x60]/;
const QUOTED = /^(?:"[^"\\]*"|'[^']*')[ \t]*(?:[ \t]#.*)?$/;
const LIST = /^(?:\[(?:"[^"\\]*"|'[^']*'|[^[\]{}"'#])*\][^[\]{}"'#:]*)+(?:#.*)?$/;
const BLOCK_TEXT = /^[|>][+-]?[ \t]*$/;
// Characters some parsers read as a line break, as space or not at all.
const UNCERTAIN = /[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029\ufeff]/;

/** The YAML that opens a Markdown file; "" when there is none. It can end later than where Claude Code ends it, never earlier. */
function frontmatter(text) {
  const lines = text.replace(/^\ufeff/, "").split(/\r\n|\r|\n/);
  if (!lines[0].startsWith("---")) return "";
  const rest = lines.slice(1);
  if (!rest.some((line) => line.includes("---"))) return "";
  const end = rest.findIndex((line) => line.startsWith("---"));
  return rest.slice(0, end === -1 ? undefined : end).join("\n");
}

/** Whether the word hooks stands in YAML, however a quoted string spells it. */
function saysHooks(yaml) {
  const decoded = (text) => text.replace(YAML_ESCAPE, (all, x, u, U) => {
    const code = parseInt(x ?? u ?? U, 16);
    return code <= 0x10ffff ? String.fromCodePoint(code) : all;
  });
  return [yaml, decoded(yaml), decoded(yaml.replace(/\\\n[ \t]*/g, ""))].some((text) => text.includes("hooks"));
}

/** The first line of YAML that is none of the shapes known to be safe, or -1. */
function unsafeLine(yaml) {
  const lines = yaml.split("\n");
  const indentOf = (line) => /^ */.exec(line)[0].length;
  let open = false; // whether the line above can go on in this one
  for (let k = 0; k < lines.length; k++) {
    const line = lines[k];
    if (UNCERTAIN.test(line)) return k;
    if (COMMENT.test(line)) open = false;
    if (line.trim() === "" || COMMENT.test(line)) continue;
    const key = KEY_LINE.exec(line);
    const value = key ? key[4] ?? "" : LIST_ITEM.exec(line)?.[1];
    if (key?.[3] === "hooks") return k;
    if (value === undefined) {
      if (open && /^ /.test(line) && PLAIN.test(line.trimStart()) && !/:(?:\s|$)|\s#/.test(line)) continue;
      return k;
    }
    if (!key && /:(?:\s|$)/.test(value) && !QUOTED.test(value)) return k;
    open = value.trim() === "" || PLAIN.test(value);
    if (open || QUOTED.test(value) || LIST.test(value) || /^#/.test(value)) continue;
    if (!key || key[2] !== "" || !BLOCK_TEXT.test(value)) return k;
    // A block's text is every line indented as its first one is.
    let text = 0;
    for (; k + 1 < lines.length; k++) {
      const next = lines[k + 1];
      if (UNCERTAIN.test(next)) return k + 1;
      const indent = indentOf(next);
      if (/^ *$/.test(next)) {
        if (text === 0 && next !== "") return k + 1;
        continue;
      }
      if (/^ *\t/.test(next) && (text === 0 || indent < text)) return k + 1;
      if (indent <= key[1].length) break;
      if (text === 0) text = indent;
      if (indent < text) return k + 1;
    }
  }
  return -1;
}

/** Where the body begins as Claude Code cuts it: right after the first "---" that follows the opening line, wherever that stands; 0 with no frontmatter. */
function bodyStart(text) {
  const opening = /^\ufeff?---\s*\n/.exec(text);
  const close = opening ? text.indexOf("---", opening[0].length) : -1;
  return close < 0 ? 0 : close + 3;
}

/** What Claude Code runs when it loads this file as a skill, a command or an agent, one entry for each form. */
function markdownCommands(text, rel, found) {
  const yaml = frontmatter(text);
  const unsafe = saysHooks(yaml) ? unsafeLine(yaml) : -1;
  if (unsafe >= 0) {
    const lines = yaml.split("\n");
    found.push(lines.some((line) => KEY_LINE.exec(line)?.[3] === "hooks") ? { rel, what: "hooks", where: "frontmatter", does: "run when it is loaded" }
      : { rel, what: "what may be hooks", where: `frontmatter, line ${unsafe + 2}: ${shown(lines[unsafe].trim())}`, does: "would run when it is loaded" });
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
