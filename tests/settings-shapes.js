/**
 * What Claude Code 2.1.352 did with settings files, one real session each
 * (Windows, -p, bypass mode, a mock API, a throwaway config folder, the file
 * as the project's settings.json). Every file also holds a PreToolUse hook
 * that denies the call: "loads" means that hook ran, "drops" that the call
 * went through because Claude Code loaded nothing from the file.
 */

const DENY = { matcher: "Bash", hooks: [{ type: "command", command: "node deny.mjs" }] };
const GUARD = 'node "${CLAUDE_PROJECT_DIR}/.claude/hooks/injection-guard-hook.mjs"';
const URL_OK = "http://127.0.0.1:9/x";
const pre = (entry) => ({ hooks: { PreToolUse: [DENY, { matcher: "Read", hooks: [entry] }] } });
const event = (name, value) => ({ hooks: { PreToolUse: [DENY], [name]: value } });
const top = (settings) => ({ hooks: { PreToolUse: [DENY] }, ...settings });
const command = (fields) => pre({ type: "command", command: "echo", ...fields });
const http = (fields) => pre({ type: "http", ...fields });
const permissions = (value) => top({ permissions: value });
const market = (value) => top({ extraKnownMarketplaces: { m: value } });
const untyped = [{ hooks: [{ command: "echo" }] }];

const DROPS = {
  "cleanup-x": top({ cleanupPeriodDays: "x" }),
  // hook entries
  "cmd-no-command": pre({ type: "command" }),
  "http-no-url": http({}),
  "http-no-url-guardian-command": http({ command: GUARD }),
  "http-bad-url": http({ url: "x" }),
  "http-url-env": http({ url: "$HOOK_URL/x" }),
  "http-url-empty": http({ url: "" }),
  "http-headers-number": http({ url: URL_OK, headers: { A: 5 } }),
  "prompt-no-prompt": pre({ type: "prompt" }),
  "prompt-no-prompt-guardian-command": pre({ type: "prompt", command: GUARD }),
  "prompt-once-str": pre({ type: "prompt", prompt: "x", once: "x" }),
  "agent-no-prompt-guardian-command": pre({ type: "agent", command: GUARD }),
  "mcp-no-server-guardian-command": pre({ type: "mcp_tool", command: GUARD }),
  "mcp-no-tool": pre({ type: "mcp_tool", server: "s" }),
  "shell-zsh": command({ shell: "zsh" }),
  "timeout-0": command({ timeout: 0 }),
  "timeout-neg": command({ timeout: -1 }),
  "timeout-str": command({ timeout: "5" }),
  "async-str": command({ async: "true" }),
  "once-str": command({ once: "x" }),
  "args-num": command({ args: [5] }),
  "block-empty": { hooks: { PreToolUse: [DENY, {}] } },
  "block-null": { hooks: { PreToolUse: [DENY, null] } },
  "matcher-no-hooks": { hooks: { PreToolUse: [DENY, { matcher: "Read" }] } },
  "matcher-num": { hooks: { PreToolUse: [DENY, { matcher: 5, hooks: [] }] } },
  "hook-null": pre(null),
  "hooks-string": { hooks: "x" },
  "perm-string": event("PermissionRequest", "x"),
  "perm-http-no-url": event("PermissionRequest", [{ hooks: [{ type: "http" }] }]),
  "no-type-PreSkillShellCommand": event("PreSkillShellCommand", untyped),
  // permissions
  "defaultMode-zzz": permissions({ defaultMode: "zzz" }),
  "allow-string": permissions({ allow: "Read" }),
  "dirs-number": permissions({ additionalDirectories: [5] }),
  "bypass-word": permissions({ disableBypassPermissionsMode: "zzz" }),
  "auto-word": permissions({ disableAutoMode: "zzz" }),
  "blockWrites-str": permissions({ blockWritesOutsideWorkingDirectories: "x" }),
  // words
  "channel-zzz": top({ autoUpdatesChannel: "zzz" }),
  "shell-zzz": top({ defaultShell: "zzz" }),
  "tui-zzz": top({ tui: "zzz" }),
  "autoMode-word": top({ disableAutoMode: "zzz" }),
  "workflowSize-word": top({ workflowSizeGuideline: "zzz" }),
  // numbers
  "cleanup-neg": top({ cleanupPeriodDays: -1 }),
  "cleanup-0": top({ cleanupPeriodDays: 0 }),
  "cleanup-1.5": top({ cleanupPeriodDays: 1.5 }),
  "feedbackRate-9": top({ feedbackSurveyRate: 9 }),
  "rate-minus": top({ feedbackSurveyRate: -1 }),
  "listingChars-0": top({ skillListingMaxDescChars: 0 }),
  "listingFraction-0": top({ skillListingBudgetFraction: 0 }),
  "listingFraction-2": top({ skillListingBudgetFraction: 2 }),
  // types
  "env-string": top({ env: "x" }),
  "model-number": top({ model: 5 }),
  "model-null": top({ model: null }),
  "verbose-str": top({ verbose: "x" }),
  "schema-number": top({ $schema: 5 }),
  "apiKeyHelper-number": top({ apiKeyHelper: 5 }),
  "enabledMcpjson-number": top({ enabledMcpjsonServers: [5] }),
  "promptSuggestion-str": top({ promptSuggestionEnabled: "x" }),
  // plugins and marketplaces
  "plugin-number": top({ enabledPlugins: { "x@y": 5 } }),
  "plugin-null": top({ enabledPlugins: { "x@y": null } }),
  "market-bad-source": market({ source: { source: "zzz" } }),
  "strictMarkets-number": top({ strictKnownMarketplaces: [5] }),
  "blockedMarkets-number": top({ blockedMarketplaces: [5] }),
  // objects
  "statusLine-type": top({ statusLine: { type: "zzz", command: "echo" } }),
  "statusLine-empty": top({ statusLine: {} }),
  "sandbox-str": top({ sandbox: { enabled: "x" } }),
  "worktree-str": top({ worktree: { symlinkDirectories: "x" } }),
  "worktree-word": top({ worktree: { baseRef: "zzz" } }),
  "attribution-number": top({ attribution: { commit: 5 } }),
  "fileSuggestion-empty": top({ fileSuggestion: {} }),
  "spinnerVerbs-empty": top({ spinnerVerbs: {} }),
  "spinner-no-verbs": top({ spinnerVerbs: { mode: "append" } }),
  "spinner-verbs-empty": top({ spinnerVerbs: { verbs: [] } }),
};

const LOADS = {
  "plain": top({}),
  // hook entries
  "cmd-empty": command({ command: "" }),
  "cmd-url-number": command({ url: 5 }),
  "entry-extra-key": command({ zzz: 5 }),
  "once-true": command({ once: true }),
  "prompt-empty": pre({ type: "prompt", prompt: "" }),
  "prompt-async-str": pre({ type: "prompt", prompt: "x", async: "x" }),
  "mcp-server-empty": pre({ type: "mcp_tool", server: "", tool: "t" }),
  "http-url-guardian-command": http({ url: URL_OK, command: GUARD }),
  "http-url-localhost": http({ url: "localhost:8080/x" }),
  "http-url-ftp": http({ url: "ftp://127.0.0.1/x" }),
  "http-url-spaces": http({ url: ` ${URL_OK} ` }),
  "hooks-extra-key": { hooks: { PreToolUse: [{ ...DENY, extra: 5 }] } },
  "unknown-event-empty": event("Foo", []),
  "unknown-event-typed": event("Foo", [{ hooks: [{ type: "command", command: "echo" }] }]),
  "stop-string": event("Stop", "x"),
  "stop-object": event("Stop", {}),
  "stop-null": event("Stop", null),
  "stop-block-null": event("Stop", [null]),
  "stop-block-empty": event("Stop", [{}]),
  "stop-hooks-string": event("Stop", [{ hooks: "x" }]),
  "stop-hook-null": event("Stop", [{ hooks: [null] }]),
  "stop-hook-string": event("Stop", [{ hooks: ["x"] }]),
  "stop-timeout-str": event("Stop", [{ hooks: [{ type: "command", command: "echo", timeout: "x" }] }]),
  ...Object.fromEntries(["PostToolUseFailure", "PermissionDenied", "Notification", "SubagentStart", "SubagentStop", "StopFailure", "PreCompact",
    "PostCompact", "SessionEnd", "TaskCreated", "TaskCompleted", "TeammateIdle", "InstructionsLoaded", "CwdChanged", "FileChanged",
    "WorktreeCreate", "WorktreeRemove", "Elicitation", "ElicitationResult", "Setup", "UserPromptExpansion", "PostToolBatch",
    "MessageDisplay", "DirectoryAdded"].map((name) => [`no-type-${name}`, event(name, untyped)])),
  // permissions
  "allow-bad-rule": permissions({ allow: ["Bash("] }),
  "allow-number": permissions({ allow: [5] }),
  "allow-twice": permissions({ allow: ["Read", "Read"] }),
  "deny-empty-rule": permissions({ deny: [""] }),
  "deny-number": permissions({ deny: [5] }),
  "ask-number": permissions({ ask: [5] }),
  "ask-bad-rule": permissions({ ask: ["zzz("] }),
  "dirs-empty": permissions({ additionalDirectories: [""] }),
  "dirs-twice": permissions({ additionalDirectories: ["a", "a"] }),
  "permissions-unknown": permissions({ zzz: 5 }),
  // words
  "effort-zzz": top({ effortLevel: "zzz" }),
  "effort-number": top({ effortLevel: 5 }),
  "login-zzz": top({ forceLoginMethod: "zzz" }),
  "login-number": top({ forceLoginMethod: 5 }),
  "teammate-zzz": top({ teammateMode: "zzz" }),
  "teammate-number": top({ teammateMode: 5 }),
  "editor-zzz": top({ editorMode: "zzz" }),
  "editor-number": top({ editorMode: 5 }),
  "theme-word": top({ theme: "zzz" }),
  "outputStyle-word": top({ outputStyle: "zzz" }),
  "viewMode-word": top({ viewMode: "zzz" }),
  "notif-word": top({ preferredNotifChannel: "zzz" }),
  "askTimeout-word": top({ askUserQuestionTimeout: "zzz" }),
  "minimumVersion-word": top({ minimumVersion: "zzz" }),
  // env
  "env-number": top({ env: { A: 1 } }),
  "env-null": top({ env: { A: null } }),
  "env-object": top({ env: { A: {} } }),
  "env-bad-name": top({ env: { "A-B": "1" } }),
  "env-tier-word": top({ env: { ANTHROPIC_BEDROCK_SERVICE_TIER: "zzz" } }),
  // plugins and marketplaces
  "plugin-badname": top({ enabledPlugins: { bad: true } }),
  "plugin-list": top({ enabledPlugins: { "x@y": ["1"] } }),
  "market-empty": market({}),
  "market-number": market(5),
  "market-source-string": market({ source: "x" }),
  "market-source-empty": market({ source: {} }),
  "market-github-no-repo": market({ source: { source: "github" } }),
  "market-extra-key": market({ source: { source: "github", repo: "a/b", zzz: 5 } }),
  "market-url-bad": market({ source: { source: "url", url: "x" } }),
  "market-autoupdate-str": market({ source: { source: "github", repo: "a/b" }, autoUpdate: "x" }),
  // MCP
  "mcpServers-number": top({ mcpServers: 5 }),
  "allowedMcp-number": top({ allowedMcpServers: [5] }),
  "allowedMcp-string": top({ allowedMcpServers: "x" }),
  "deniedMcp-number": top({ deniedMcpServers: [5] }),
  // objects
  "statusLine-extra": top({ statusLine: { type: "command", command: "echo", zzz: 5 } }),
  "statusLine-refresh-0": top({ statusLine: { type: "command", command: "echo", refreshInterval: 0 } }),
  "worktree-extra": top({ worktree: { zzz: 5 } }),
  "attribution-extra": top({ attribution: { zzz: 5 } }),
  "sandbox-extra": top({ sandbox: { zzz: 5 } }),
  "sandbox-port-0": top({ sandbox: { network: { httpProxyPort: 0 } } }),
  // others
  "cleanup-1": top({ cleanupPeriodDays: 1 }),
  "promptSuggestion-false": top({ promptSuggestionEnabled: false }),
  "otlc-number": top({ otlcGuardian: 5 }),
  "disableAllHooks-false": top({ disableAllHooks: false }),
};

/** name -> { settings, claude: "drops" | "loads" } */
export const SETTINGS_SHAPES = new Map([
  ...Object.entries(DROPS).map(([name, settings]) => [name, { settings, claude: "drops" }]),
  ...Object.entries(LOADS).map(([name, settings]) => [name, { settings, claude: "loads" }]),
]);
