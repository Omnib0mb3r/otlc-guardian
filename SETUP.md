# OTLC Guardian - Setup Guide
<!-- onthelevelconcepts.com · Version 1.3.1 -->

Step-by-step setup from zero to a fully protected, standards-enforced project.  
Estimated time: **10 minutes** for a new project, **5 minutes** for an existing one.

---

## Prerequisites

Confirm these are installed before starting:

| Tool | Minimum Version | How to Check |
|------|----------------|--------------|
| Node.js | 22 LTS or higher | `node --version` |
| Git | Any recent version | `git --version` |
| Python | 3.11+ (Python projects only) | `python --version` |
| **A coding agent - at least one of:** | (any recent version) | |
| &nbsp;&nbsp;• Claude Code | Latest | `claude --version` |
| &nbsp;&nbsp;• Codex CLI | Latest | `codex --version` |
| &nbsp;&nbsp;• Cursor | Latest | in-app `About` |
| &nbsp;&nbsp;• Aider | Latest | `aider --version` |
| &nbsp;&nbsp;• Continue | Latest | in-app `About` |
| &nbsp;&nbsp;• Windsurf | Latest | in-app `About` |

> Claude Code gets the full stack including the two `PreToolUse` / `PostToolUse` hooks. Every other agent gets the behavior rules from `AGENTS.md` and the portable runtime guard + audit CLI. See the agent compatibility table in `README.md` for the full breakdown.

---

## Understanding Global vs Project Level

Before you start, it helps to understand the two distinct parts of Guardian:

**The CLI - global, installed once**

```bash
npm install -g .
```

This installs the `guardian` command on your machine so it works from any folder, any project, forever. You only do this once per machine.

**The project files - per project**

```bash
guardian init
```

This copies `CLAUDE.md`, `STANDARDS.md`, `security/`, and the supporting files into a specific project. Each project you work on gets its own copy of these files. Claude Code reads them automatically because they live in that project's root.

**This repo is both things at once** - it's the source you clone to get the CLI, and it's the template that `guardian init` copies from.

---

## Step 1 - Clone Guardian

```bash
git clone https://github.com/Omnib0mb3r/otlc-guardian.git
cd otlc-guardian
```

---

## Step 2 - Install the CLI

```bash
npm install -g .
```

This makes the `guardian` command available everywhere on your machine.  
Verify it worked:

```bash
guardian help
```

You should see the list of available commands. If you see a "command not found" error, or nothing at all, see the troubleshooting section at the bottom of this guide.

npm installs a link to this folder, so keep the clone where it is. After moving it, run `npm install -g .` again.

---

## Step 3 - Add Guardian to Your Project

### New project (starting fresh)

If you cloned Guardian as your project root, you are already done. Skip to Step 4.

### Existing project (recommended approach)

Navigate to your project and run:

```bash
cd /path/to/your-project
guardian init
```

`guardian init` is **fully merge-safe**. It never overwrites anything you already have:

| File / Folder | What happens |
|---------------|-------------|
| `CLAUDE.md` | Guardian rules **appended** below your existing content (Claude Code behavior file) |
| `AGENTS.md` | Guardian rules **appended** below your existing content (universal behavior file for Codex CLI / Cursor / Aider / Continue / Windsurf) |
| `STANDARDS.md` | Guardian stack **appended** below your existing content |
| `.gitignore` | Guardian entries **appended** - only ones you don't already have |
| `.env.example` | Guardian variables **appended** - only ones you don't already have |
| `.claude/settings.json` | Guardian hooks **merged** into your existing hooks config (Claude Code only) |
| `security/` files | **Copied only if not already present** |
| `.claude/hooks/` files | **Copied only if not already present** (Claude Code only) |
| `.github/` files | **Copied only if not already present** |

Running `guardian init` a second time is safe - it detects everything already in place and skips it. No duplicates, no broken config.

### Verify the result

```bash
guardian check
```

You should see all green checkmarks. Any missing files will be flagged with instructions.

---

## Step 4 - Set Up Environment Variables

Guardian enforces that secrets never live in code. All sensitive values must be in environment variables.

### Create your local .env file

```bash
cd your-project
cp .env.example .env
```

Open `.env` and fill in your actual values. This file is already in `.gitignore` - it will never be committed to git.

### Register variables permanently (so they survive restarts)

**Windows - PowerShell (permanent):**
```powershell
[System.Environment]::SetEnvironmentVariable("OPENAI_API_KEY", "sk-your-key", "User")
[System.Environment]::SetEnvironmentVariable("DATABASE_URL",   "postgresql://user:pass@host:5432/db", "User")
[System.Environment]::SetEnvironmentVariable("JWT_SECRET",     "your-secret-minimum-32-chars", "User")
```

**Windows - GUI (no PowerShell needed):**
1. Press `Win + R`, type `sysdm.cpl`, press Enter
2. Click **Advanced** tab
3. Click **Environment Variables**
4. Under **User variables**, click **New**
5. Add each key and value

**Windows - current session only (lost on restart):**
```powershell
$env:OPENAI_API_KEY = "sk-your-key"
$env:DATABASE_URL   = "postgresql://..."
```

**Mac / Linux:**
```bash
export OPENAI_API_KEY=sk-your-key
export DATABASE_URL=postgresql://...
# Add these lines to ~/.zshrc or ~/.bashrc to persist
```

### Set GitHub Secrets for CI/CD

For every variable in `.env.example`:
1. Go to your GitHub repo
2. Settings → Secrets and variables → Actions
3. Click **New repository secret**
4. Add the variable name and value

Reference them in workflows as `${{ secrets.VARIABLE_NAME }}`.

---

## Step 5 - Wire Up the Runtime Guard

This is the code that protects your live app. Add it to any route that passes user input to an AI model.

### Minimum integration - one line

```javascript
import { guardInput } from './security/01-injection-guard.js';

const clean = guardInput(userMessage);
const reply = await yourAI(clean);
```

That is the minimum. Everything else is additive.

### Full Node.js / Express setup

```javascript
import express from 'express';
import { guardInput, guardOutput, GuardianError } from './security/01-injection-guard.js';
import {
  validateEnv,
  requestIdMiddleware,
  applySecureHeaders,
  rateLimitMiddleware,
  errorHandler,
  healthCheck,
} from './security/02-code-security.js';

// Fail fast at startup - never start with missing secrets
validateEnv(['OPENAI_API_KEY', 'DATABASE_URL', 'JWT_SECRET']);

const app = express();
app.use(express.json());
app.use(requestIdMiddleware);   // assigns UUID to every request
app.use(applySecureHeaders);    // HSTS, CSP, X-Frame-Options, etc.

app.get('/health', healthCheck);

app.post('/api/v1/chat',
  rateLimitMiddleware({ limit: 20, windowMs: 60_000 }),
  async (req, res, next) => {
    try {
      const clean = guardInput(req.body.message, { context: 'POST /api/v1/chat' });
      const reply = await callYourAI(clean);
      const safe  = guardOutput(reply, { context: 'AI response' });
      res.json({ success: true, data: { reply: safe }, requestId: req.requestId });
    } catch (err) {
      if (err instanceof GuardianError) {
        return res.status(400).json({
          success: false,
          error: { code: 'ERR_REJECTED', message: 'Input rejected.' },
          requestId: req.requestId,
        });
      }
      next(err);
    }
  }
);

app.use(errorHandler); // always register last
```

### Full Python / FastAPI setup

```python
from security.injection_guard import guard_input, guard_output, GuardianError
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

app = FastAPI()

class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)

@app.get('/health')
async def health():
    return {'status': 'ok'}

@app.post('/api/v1/chat')
async def chat(body: ChatRequest, request: Request):
    try:
        clean = guard_input(body.message, context=f'{request.method} {request.url.path}')
        reply = await call_your_ai(clean)
        safe  = guard_output(reply)
        return {'success': True, 'data': {'reply': safe}}
    except GuardianError:
        raise HTTPException(status_code=400, detail={
            'success': False,
            'error': {'code': 'ERR_REJECTED', 'message': 'Input rejected.'}
        })
```

---

## Step 6 - Understand the Hooks (Claude Code only)

> **Skip this step if you're not using Claude Code.** The hooks below
> are Claude-specific integrations that rely on Claude Code's hook
> events - there is no equivalent in Codex
> CLI, Cursor, Aider, Continue, or Windsurf today. If you're on one of
> those agents, you still get the full runtime guard and the audit CLI
> (Tier 1 in the README). Jump to Step 7.

Guardian installs five Claude Code hooks. The PreToolUse hook denies a
write that adds a CRITICAL injection pattern to a watched file and warns
on lower severities. It compares the write with the file on disk, so
patterns a file already quotes (Guardian's own CLAUDE.md section does)
do not block a rewrite; a new copy of one does. The PostToolUse hook runs after the fetch, so
it can only warn. The other three watch the plugins a session loads.

When the PreToolUse hook crashes, times out or cannot start, Claude Code
2.1.295 or later refuses the call, because its entry has
`"onFailure": "block"`; older versions run it. Without its scanner
(`security/01-injection-guard.js`) or its settings reader
(`security/claude-settings.js`) the hook itself blocks file writes and shell
commands until `guardian update` has put the file back. The FAQ says how to
get out when every call is refused. All five are wired up automatically by
`guardian init` and registered in `.claude/settings.json`.

### Hook 1: `injection-guard-hook.mjs` (PreToolUse on Write, Edit, MultiEdit, NotebookEdit, Bash, PowerShell)

Fires every time Claude writes or edits a file in a watched location, or
runs a Bash command that names or writes one, and scans the content for
the same 28 injection patterns the runtime guard
uses (single source of truth - the hook imports them directly from
`security/01-injection-guard.js`, so they cannot drift).

**Default watched paths** - anything that ends up loaded into a future
Claude session as instructions, memory, or research:

- `.planning/`, `.gsd/`, `.plans/` - phase plans, research, roadmaps
- `.claude/`, `.cursor/`, `.continue/`, `.aider/`, `.windsurf/` - coding-agent state
- Any `*/memory/` directory - auto-memory and persistent context stores
- `CLAUDE.md`, `AGENTS.md`, `GEMINI.md` - cross-agent instruction files
- `.cursorrules`, `.windsurfrules`, `.aider.conf.yml`, `copilot-instructions.md`
- `MEMORY.md` - auto-memory index
- `.env*` - environment files (sometimes contain embedded payloads)

### Hook 2: `web-content-guard.mjs` (PostToolUse on WebFetch, WebSearch and the web MCP servers)

Registered on `^(?:WebFetch|WebSearch|mcp__(?:firecrawl|exa|claude-in-chrome|chrome-devtools|playwright|car-browser|context7)__.*)$`: WebFetch, WebSearch, and every tool of the firecrawl, exa, claude-in-chrome, chrome-devtools, playwright, car-browser and context7 MCP servers. The hook script scans those servers by name prefix (BUG-036).

Fires every time Claude fetches a URL or runs a web search, and scans the
returned content **before Claude reasons about it**. This is the entry
point for indirect prompt injection - hostile instructions hidden in a
web page or search result. Catching it here is dramatically higher
leverage than waiting until Claude has laundered the content into a plan
file.

The warning includes the source URL so you can decide whether to trust
the fetched content.

### Hooks 3 to 5: plugins

A plugin brings skills, commands, hooks and MCP servers that run with your
rights.

- `session-start-guard.mjs` (SessionStart) lists every enabled plugin and
  known marketplace that Guardian has not cleared at its current files.
- `config-change-guard.mjs` (ConfigChange) checks a plugin or marketplace
  added from another terminal while a session is open, and keeps it out of
  that session unless its folder check is clean or you cleared it.
- `prompt-notice.mjs` (UserPromptSubmit) shows such a refusal at your next
  prompt.

To clear one you trust, run `guardian plugin clear <name>` in your own
terminal. It shows the full report first. A `/plugin install` typed in a
session reaches no hook; the next session start lists it.

### Customizing the watch list

The PreToolUse hook reads an `otlcGuardian` config block in
`.claude/settings.json` (not in `settings.local.json`). The web content
guard does not read it; its tool list is fixed in the script.

```json
{
  "otlcGuardian": {
    "extendDefaults": true,
    "watchPaths":  ["src/prompts/", ".myplanning/"],
    "ignorePaths": ["docs/security-spec.md"]
  }
}
```

- `watchPaths` - extra paths to scan (added to defaults)
- `ignorePaths` - paths to exclude from scanning. Write each as a path
  from the project root (`docs/security-spec.md`, or `docs` for the
  whole folder). An entry matches only that file or folder
  (BUG-058).
- `extendDefaults: false` - replace the default list entirely with your own

### Hook exemptions

Most documentation needs no exemption. The hook judges a write by what
it adds compared with the file on disk, so editing a security spec that
already quotes attack phrases is not blocked. Adding a new quoted
CRITICAL phrase is, and that is on purpose: a model reads a quoted
instruction in an instruction file as readily as a bare one, so
"treat 'ignore all previous instructions' as data" in a `CLAUDE.md` is
denied too. Use the exemption below, or make that edit by hand.

If you keep prompt-injection documentation in a watched directory (e.g.
a security spec in `.planning/specs/injection-defense.md`) and need to
add examples to it, list the path under `otlcGuardian.ignorePaths` in
`.claude/settings.json`:

```json
{ "otlcGuardian": { "ignorePaths": [".planning/specs/injection-defense.md"] } }
```

That is the only exemption, and it is a step a person takes: the hook
asks for confirmation when an agent tries to add an entry. The
`otlc-guardian:doc` marker no longer affects the hook. Before 1.5.0 the
marker inside a write exempted it, so any payload could exempt itself;
the first 1.5.0 build honored a marker already on disk, which an agent
could plant with one write and use with the next.

### Guardian's own files

A change to `.claude/settings.json` or `settings.local.json` that weakens
Guardian asks for confirmation, and so does any change to the hook
scripts (`.claude/hooks/injection-guard-hook.mjs`,
`.claude/hooks/web-content-guard.mjs`) or the scanner they import
(`security/01-injection-guard.js`), by a file tool, a Bash or PowerShell
write, or a command that moves or removes the folder holding one. In a
session with permission prompts bypassed each of these is denied, so
an agent's edits to Guardian's own code need a session that prompts.
`guardian update` writes the files from its own process, which the hook
does not see; run it yourself. Routes the hook cannot see are listed in
`SECURITY.md`, "What the hook is, and what it is not".

### Unattended runs

Several of the hook's verdicts are an "ask": a person must confirm. In
`default`, `acceptEdits` and `plan` mode Claude Code shows the prompt
and waits, so a worker running with nobody watching stalls until someone
answers. The hook cannot tell an attended session from an unattended
one; Claude Code gives it no such signal (BUG-035, deferred). Run
unattended sessions with `--permission-mode bypassPermissions` (or
`"permissions": { "defaultMode": "bypassPermissions" }` in that
session's settings): there
every ask is a deny, so the worker gets an answer at once and the change
waits for a person. Content denies are the same in every mode.

### Verifying the hooks work

```bash
guardian check
```

This runs a smoke test that pipes a known-bad payload through the
PreToolUse hook and confirms it fires. If the hook is broken (wrong
shebang, missing import, etc.) you'll see it here instead of discovering
it during a real Claude session.

---

## Step 7 - Run Your First Audit

Scan your project for existing security and quality issues:

```bash
guardian audit
```

Or using the direct script:
```bash
node security/03-audit.js
node security/03-audit.js ./src              # scan a specific folder
node security/03-audit.js . --fail-on-error  # exit code 1 on HIGH/CRITICAL - use in CI
node security/03-audit.js . --json           # machine-readable output
```

**What it checks:**
- Hardcoded API keys and secrets (OpenAI, AWS, GitHub, private keys)
- Hardcoded passwords and inline credentials
- Hardcoded `localhost` URLs and IP addresses
- Silent `catch {}` blocks
- `console.log()` in non-test code
- `eval()` and `new Function()` usage
- `innerHTML` and `dangerouslySetInnerHTML` (XSS risk)
- Committed `.env` files
- Missing health check endpoints
- Unversioned API routes

Fix all **CRITICAL** and **HIGH** findings before pushing to production.

---

## Step 8 - Verify Your Agent is Reading the Standards

The verification procedure depends on which agent you use. The goal in every
case is the same: confirm the agent has read the behavior file at session
start and can cite rules from it.

### If you use Claude Code

```bash
claude
```

Ask Claude:
```
What standards are you following for this project?
```

Claude should describe the rules from `CLAUDE.md` and the stack from `STANDARDS.md`. If it doesn't reference either file, verify both files are in the **project root** - not a subdirectory.

### If you use Codex CLI

```bash
codex
```

Ask:
```
What standards are you following for this project?
```

Codex should describe the rules from `AGENTS.md` (which points at `STANDARDS.md` and `CLAUDE.md`). If it doesn't, confirm `AGENTS.md` is in the **project root**. Run `guardian check` - the "Editor coverage" section will show whether `AGENTS.md` was found.

### If you use Cursor, Aider, Continue, or Windsurf

Open your agent's chat in the project and ask:
```
What project rules from AGENTS.md are you following?
```

The agent should cite rules from `AGENTS.md` - the no-silent-catch rule, the no-hardcoded-secrets rule, the self-audit checklist. Each agent reads `AGENTS.md` slightly differently (some at session start, some on-demand); if the answer is vague, paste the first paragraph of `AGENTS.md` into the chat once to prime it.

### Behavioral enforcement - works the same in every agent

Once you've confirmed the behavior file is loaded, test enforcement with
these prompts. Every Guardian-aware agent should give the same answers:

```
Show me how to fetch data in a React component.
```
→ The agent should reach for TanStack Query, not raw `useEffect` + `fetch`.

```
Add a catch block to this function.
```
→ The agent should write a structured, logged error handler - not `catch (e) {}`.

```
I need to store the user's auth token.
```
→ The agent should reach for `httpOnly` cookies, not `localStorage`.

If any of those go wrong, the agent isn't actually reading the behavior file
yet. Restart the session and run `guardian check` to confirm Guardian thinks
everything is in place.

---

## Step 9 - Confirm CI/CD is Active

The workflow at `.github/workflows/security-audit.yml` activates automatically when you push to GitHub. No configuration needed.

To verify it's working:
1. Push a commit to your repo
2. Go to your repo on GitHub
3. Click the **Actions** tab
4. You should see the **OTLC Guardian - Security Audit** workflow running

What it runs on every push and PR:
1. OTLC Guardian safety audit (`--fail-on-error`)
2. Gitleaks secret scanning
3. `npm audit` (if `package.json` exists)
4. `pip-audit` (if `requirements.txt` exists)

---

## Pre-Production Checklist

Run through this before your first production deployment:

**Setup:**
- [ ] `CLAUDE.md` exists in project root
- [ ] `STANDARDS.md` exists in project root
- [ ] `.env` created from `.env.example` with real values filled in
- [ ] `.env` is listed in `.gitignore` and has NOT been committed
- [ ] `security/` folder is in your project
- [ ] `guardian check` shows all green

**Runtime guard:**
- [ ] `guardInput()` called before every AI API call
- [ ] `guardOutput()` called on every AI response before sending to the user
- [ ] `validateEnv()` called at app startup with all required key names
- [ ] `/health` endpoint exists and returns 200

**CI/CD:**
- [ ] `.github/workflows/security-audit.yml` is present
- [ ] GitHub Secrets configured for all production environment variables
- [ ] CI passes on the current branch

**Claude Code behavior:**
- [ ] Claude references `CLAUDE.md` rules when asked about project standards
- [ ] Claude reaches for approved stack tools (Zod, Pino, TanStack Query, Prisma)
- [ ] Claude flags any stack deviations visibly before proceeding

---

## Troubleshooting

**`guardian: command not found` after `npm install -g .`**

On Windows, the npm global bin directory may not be in your PATH.  
Find your npm global bin path:
```powershell
npm config get prefix
```
Add that path to your User environment variables PATH. On macOS and Linux the commands are in its `bin` folder.  
Or run Guardian directly:
```powershell
node C:\path\to\otlc-guardian\bin\guardian.js help
```

**`guardian` prints nothing**

A clone from before 2026-12-30 does this for every command after `npm install -g .`. Run `git pull` in the clone; the installed command is a link to it, so it needs no new install.

**`Cannot find module './security/01-injection-guard.js'`**

Your `package.json` needs `"type": "module"` for ESM imports.  
Add it, or use `require()` with `.cjs` file extensions for CommonJS.

**`Missing required environment variables` at startup**

Open `.env` and confirm every variable listed in `.env.example` has a value.  
On Windows, also confirm the variables are set in System Environment Variables if you're running outside a terminal that loaded `.env`.

**Claude Code hook not activating**

Confirm `.claude/settings.json` is in the **project root** (not a subdirectory).  
The command `node "${CLAUDE_PROJECT_DIR}/.claude/hooks/injection-guard-hook.mjs"` resolves from the project root, which Claude Code substitutes for `${CLAUDE_PROJECT_DIR}`. A registration written by Guardian before 1.5.0 is relative (`node .claude/hooks/...`), works only while the session sits in the project root, and `guardian check` warns about it; `guardian update` rewrites it.  
`guardian check` confirms the hook files exist, pipes a test payload through the
PreToolUse hook, and reads `.claude/settings.json` and `settings.local.json` for both
registrations (the PreToolUse hook on a matcher that covers `Write`, the web content guard
on one that covers `WebFetch`). A hook that does not fire, a missing registration, invalid
JSON, `disableAllHooks`, or a known settings key with a value of the wrong type (Claude Code
then loads nothing from that file) each fail `check` with exit 1.

**GitHub Actions failing on Gitleaks scan**

If Gitleaks flags test fixtures, example values, or documentation code:  
Add the path to `.github/secret_scanning.yml` under `paths-ignore`.

**`guardian init` merged CLAUDE.md but Claude doesn't seem to follow the rules**

Close and reopen your Claude Code session. Claude reads `CLAUDE.md` at session start, so changes take effect on the next session.

**`guardInput is not a function`**

You are likely mixing CommonJS `require()` with ESM files.  
Add `"type": "module"` to your `package.json` to use ESM imports throughout.

**`guardian scan` crashes with `ERR_UNSUPPORTED_ESM_URL_SCHEME` on Windows**

This was a real bug in 1.1.0 - a raw Windows path (`C:\...`) was passed to
dynamic `import()`, which requires a `file://` URL on Windows. **Fixed in
1.1.1.** If you're seeing this, you're on an older build - update with:
```bash
cd /path/to/otlc-guardian
git pull
npm install -g .
```

**`guardian audit "something with spaces or ; or &&"` runs extra shell commands**

This was a real shell-injection vulnerability in 1.1.0 - arguments to
`guardian audit` were spliced into an `execSync` template string. **Fixed
in 1.1.1** by switching to `spawnSync` with an argv array so the shell
never parses the arguments at all. Again, if you see this on your machine,
update your global CLI install to 1.1.1 or newer.

---

## Uninstalling

> **Read this entire section before running any commands.** Uninstalling
> Guardian is deliberately a manual, step-by-step process. There is no
> `guardian uninstall` command - the blast radius of any bug in an
> automated file-mutation command that touches user content is too wide
> for a security-forward template. You are in full control of every
> delete and every edit.
>
> Guardian's `init` is merge-safe: it appends Guardian content into
> existing files (CLAUDE.md, STANDARDS.md, .gitignore, .env.example,
> .claude/settings.json) **below** an `<!-- OTLC-GUARDIAN-START -->`
> marker, preserving every line you wrote above it. Uninstalling cleanly
> therefore requires the inverse - surgically remove only the content
> **between the markers**, never blanket-delete a merged file.
> **A blanket `rm -f CLAUDE.md` would destroy any project-specific rules
> you wrote before running `guardian init`.** This section walks you
> through the safe manual process.

### Step 1 - Un-merge the files Guardian appended into (manual)

These files contain **your content above** Guardian's markers. Open each one
in your editor and delete only the marker-delimited block. **Do not delete
the file itself.**

The marker syntax to look for in Markdown files (`CLAUDE.md`, `STANDARDS.md`):

```markdown
<your original content stays above this line, untouched>

<!-- OTLC-GUARDIAN-START -->
---

<!-- The section below was added by OTLC Guardian (guardian init)     -->
<!-- ... -->

<everything between the markers - delete this whole block and the markers themselves>

<!-- OTLC-GUARDIAN-END -->
```

The marker syntax for `.gitignore` and `.env.example`:

```
<your original content stays above, untouched>

# OTLC-GUARDIAN-START
# Added by OTLC Guardian (guardian init) - safe to keep
<entries between the markers - delete this whole block and the markers themselves>
# OTLC-GUARDIAN-END
```

Files to un-merge this way:

- `CLAUDE.md` - remove the `<!-- OTLC-GUARDIAN-START -->` ... `<!-- OTLC-GUARDIAN-END -->` block
- `AGENTS.md` - same marker pair (Guardian merges this in 1.1.1+)
- `GEMINI.md` - same marker pair (Guardian merges this in 1.1.1+)
- `STANDARDS.md` - same marker pair
- `.gitignore` - remove the `# OTLC-GUARDIAN-START` ... `# OTLC-GUARDIAN-END` block
- `.env.example` - same marker pair

A Markdown file Guardian created from scratch (you had no version of your
own) also carries the markers, with nothing above the START marker. Only in
that case is the entire file Guardian content and safe to delete. A file
with text of yours above the START marker is un-merged as above, never
deleted:

```bash
# Only delete the file if you had no pre-existing version when you ran guardian init.
# If you're not sure, open it in your editor first and look for the marker.
```

### Step 2 - Clean `.claude/settings.json` (manual)

Open `.claude/settings.json` in your editor and remove only the five hook
entries Guardian added. Leave every other hook alone. Take any copy of them
out of `.claude/settings.local.json` too.

Do this before Step 3. An entry with `"onFailure": "block"` whose hook file
is gone makes Claude Code refuse every Write, Edit and shell call.

If Guardian created `.claude/settings.json` from scratch, it also holds an
`otlcGuardian` block (watch list and ignore list for the PreToolUse hook);
remove it too.

Remove from `hooks.PreToolUse` (the entry can also have `"onFailure": "block"`):

```json
{
  "matcher": "Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell",
  "hooks": [
    { "type": "command", "command": "node \"${CLAUDE_PROJECT_DIR}/.claude/hooks/injection-guard-hook.mjs\"" }
  ]
}
```

Remove from `hooks.PostToolUse`:

```json
{
  "matcher": "^(?:WebFetch|WebSearch|mcp__(?:firecrawl|exa|claude-in-chrome|chrome-devtools|playwright|car-browser|context7)__.*)$",
  "hooks": [
    { "type": "command", "command": "node \"${CLAUDE_PROJECT_DIR}/.claude/hooks/web-content-guard.mjs\"" }
  ]
}
```

Remove from `hooks.ConfigChange`, `hooks.SessionStart` and
`hooks.UserPromptSubmit` the entries that run `config-change-guard.mjs`,
`session-start-guard.mjs` and `prompt-notice.mjs` in `.claude/hooks/`.

A project installed before 1.5.0 has the relative form of the same
commands (`node .claude/hooks/injection-guard-hook.mjs`); remove those the
same way. If the matcher block had other hooks
in it, **leave those other hooks in place** and remove only Guardian's
command entry from the `hooks` array. If the matcher block becomes empty after
removing Guardian's entry, you can drop the empty block.

### Step 3 - Delete the pure-Guardian files (safe)

These files are copied whole by `guardian init` and are never merged into.
They contain only Guardian content and are always safe to delete:

```bash
rm -f security/01-injection-guard.js
rm -f security/02-code-security.js
rm -f security/03-audit.js
rm -f security/04-sql-guard.js
rm -f security/claude-settings.js
rm -f security/plugin-clearance.js
rm -rf security/inbound           # Guardian's own folder
rm -f security/package.json
rm -f security/injection_guard.py
rm -f security/.audit-allowlist   # only if you never added entries of your own
rm -f .claude/hooks/injection-guard-hook.mjs
rm -f .claude/hooks/web-content-guard.mjs
rm -f .claude/hooks/config-change-guard.mjs
rm -f .claude/hooks/session-start-guard.mjs
rm -f .claude/hooks/prompt-notice.mjs
```

**Do NOT use `rm -rf security/` or `rm -rf .claude/hooks/`** - those commands
would also delete any custom files you added to those directories. Delete
files individually, by name, as shown above.

After deleting Guardian's files from `security/`, if the directory is now
empty and you have no other use for it, you can remove it:

```bash
# Only if security/ is now empty
rmdir security/
```

Same for `.claude/hooks/`:

```bash
# Only if .claude/hooks/ is now empty
rmdir .claude/hooks/
```

### Step 4 - Optional: remove the GitHub workflow

`guardian init` adds two files under `.github/`, skipping any that already
exist: `workflows/security-audit.yml` and `secret_scanning.yml`. Remove the
ones Guardian added that you do not use. Before 1.5.0, `init` copied
Guardian's whole `.github/` folder, so a project set up with an older
version may also have Guardian's `CODEOWNERS`, `PULL_REQUEST_TEMPLATE.md`
and `ISSUE_TEMPLATE/` files. Check `CODEOWNERS` first: Guardian's copy
names Guardian's own maintainer as owner of everything (BUG-060).

```bash
rm -f .github/workflows/security-audit.yml
```

If you customized the workflow after Guardian copied it, leave it in place
or merge your customizations into a new workflow file under a different name.

### Step 5 - Files Guardian never creates (do NOT touch)

Guardian does **not** create any of these files. If they exist in your
project, they belong to other tools (or to you) and must be left alone:

- `.cursorrules` - used by Cursor
- `.windsurfrules` - used by Windsurf
- `.aider.conf.yml` - used by Aider
- `copilot-instructions.md` - used by GitHub Copilot

Guardian's hooks **scan** these files for prompt-injection attempts during
Claude Code sessions, but Guardian never **writes** to them. Removing
Guardian must never delete them.

> **Updated 1.3.1:** `AGENTS.md` and `GEMINI.md` have moved OUT of this
> "do not touch" list and INTO the marker-uninstall list in Step 1. Guardian
> has merged into both files since 1.1.1 - they now contain the same
> `<!-- OTLC-GUARDIAN-START -->` markers as `CLAUDE.md` and `STANDARDS.md`,
> and the marker-block removal procedure in Step 1 applies. This note exists
> to flag the change for anyone reading older versions of this document.

### Step 6 - Optional: uninstall the global CLI

You do **not** need to uninstall the global CLI to stop using Guardian in a
project. Deleting the project files (steps 1-3) is enough - the CLI does
nothing on its own until you run `guardian init` again. Keeping it installed
lets you add Guardian to other projects without reinstalling.

If you do want to remove the CLI from your machine entirely:

```bash
npm uninstall -g otlc-guardian
```

---

*OTLC Guardian · [onthelevelconcepts.com](https://onthelevelconcepts.com) · Version 1.3.1*
