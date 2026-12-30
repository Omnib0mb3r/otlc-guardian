# staging/: candidate next versions of Guardian's protected files

The files here are the next versions of the files the live PreToolUse hook protects, and new files that join that set when they are applied:

| Staged file | Live file |
|---|---|
| `staging/hooks/injection-guard-hook.mjs` | `.claude/hooks/injection-guard-hook.mjs` |
| `staging/hooks/web-content-guard.mjs` | `.claude/hooks/web-content-guard.mjs` |
| `staging/security/01-injection-guard.js` | `security/01-injection-guard.js` |
| `staging/security/claude-settings.js` | `security/claude-settings.js` |
| `staging/hooks/config-change-guard.mjs` | `.claude/hooks/config-change-guard.mjs` |
| `staging/hooks/session-start-guard.mjs` | `.claude/hooks/session-start-guard.mjs` |
| `staging/hooks/prompt-notice.mjs` | `.claude/hooks/prompt-notice.mjs` |
| `staging/security/plugin-clearance.js` | `security/plugin-clearance.js` |

The first three started as exact copies of the live files at commit e2200bf. Hook and scanner fixes land here first, with their tests, so the live files stay untouched until they are applied. `staging/APPLY.md` lists what is pending.

**Lex applies them, from her own session outside this project, and only after an independent re-probe of the staged files comes back clean** (the owner's decision, 2026-11-10; before that the owner applied them by hand at a permission prompt). The worker agent in this repo never copies these over the live files. `staging/APPLY.md` is the runbook: the copy commands, the checks with their one predicted failure, the rollback, and the smoke tests Lex runs afterwards.

`security/claude-settings.js` and `security/plugin-clearance.js`, which the hooks import, are guarded, so their next versions are staged here too. Since the second apply of 2026-12-30 (`8505e98`) all eight were the same as the live files; `staging/APPLY.md` names the ones changed since.

## Why the folder is flat

The live hook watches every path containing `.claude/`, so `staging/.claude/hooks/` would put the staged hooks under its content scan. `hooks/` and `security/` here sit outside every watched and protected path. `npm run test:staging` (`tests/staging.mjs`) copies them into a temporary folder laid out like an install (`.claude/hooks/`, `security/`) and runs the hook and scanner suites there.

## Tests

- `npm test` tests the live files, as before.
- `npm run test:staging` runs `tests/injection-guard.test.js`, `tests/hook.test.js` and `tests/plugin-hooks.test.js` against the staged files, through the `GUARDIAN_ENFORCEMENT_ROOT` environment variable. Name suites after `--` to run only those (`npm run test:staging -- tests/injection-guard.test.js`); a name outside the three is refused. The install it builds also holds the live `bin/guardian.js`, `security/03-audit.js` and `security/inbound/`.

A test for a fix that exists only in staging fails under `npm test` until the fix is applied live, so such tests are marked with `stagedOnly()` and skipped against the live files; see `tests/hook.test.js`.

staging/ is not in the npm package (`files` in package.json does not list it).
