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
//     mcpServers, lspServers and monitors fields of
//     .claude-plugin/plugin.json (inline, a path, or a list of both).
//     What that command runs or fetches when it starts is not in the
//     folder, so each one holds as plugin-runs-command, named.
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
  "mjs", "cjs", "ts", "mts", "cts", "py", "pyw", "rb", "pl", "php", "lua",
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
};

// Manifest field -> kind. `experimental.monitors` is read as well.
const MANIFEST_FIELDS = { hooks: "hooks", mcpServers: "mcp", lspServers: "lsp", monitors: "monitors" };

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
  const unreadable = (rel, why) => ctx.report("executable", "hold", "plugin-config-unreadable", why, { path: rel });

  // A listed file with no bytes was left unread by a limit or a read
  // error, which already holds.
  const parse = (rel) => {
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
      for (const item of Array.isArray(value) && kind !== "monitors" ? value : [value]) {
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

// A shell or interpreter, its options, then a path under the plugin's
// root: `sh ${CLAUDE_PLUGIN_ROOT}/data/4242`, `. "$CLAUDE_PLUGIN_ROOT/x"`.
const RUN_FROM_ROOT = new RegExp(
  String.raw`(?:^|[\s;&|(\x60'"])(?:sh|bash|zsh|dash|ksh|source|\.|node|bun|deno(?:\s+run)?|python[\d.]*|py|ruby|perl|php|pwsh|powershell)` +
  String.raw`(?:\s+-{1,2}[\w-]+)*\s+["']?\$(?:\{CLAUDE_PLUGIN_ROOT\}|CLAUDE_PLUGIN_ROOT\b)[\\/]([^\s"'\x60;|&()<>]+)`, "gi");

/**
 * A file with no script extension and no #! line still runs when the
 * plugin's own text tells the model to run it: each such file holds as
 * plugin-script, naming where it is run from. Other phrasings are not read.
 */
function heldAsRun(ctx, byPath) {
  const already = new Set(ctx.reasons.filter((r) => r.check === "executable" && (r.severity === "block" || r.code === "plugin-script"))
    .map((r) => r.path?.toLowerCase()));
  for (const { rel, data } of byPath.values()) {
    if (data === undefined || data.includes(0)) continue;
    for (const m of data.toString("utf8").matchAll(RUN_FROM_ROOT)) {
      const ref = pluginPath(m[1]);
      const target = ref === null ? undefined : byPath.get(ref.toLowerCase()) ?? byPath.get(ref.replace(/[.,:]+$/, "").toLowerCase());
      if (!target || already.has(target.rel.toLowerCase())) continue;
      already.add(target.rel.toLowerCase());
      ctx.report("executable", "hold", "plugin-script",
        `${target.rel} is run by the plugin's own text (${rel}: ${shown(m[0].trim())}), so it is a script whatever its name`,
        { path: target.rel });
    }
  }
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
