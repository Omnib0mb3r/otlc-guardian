# otlc-guardian TODO

## PARKED: re-probe 13 gaps in the live hook (the owner, 2026-11-12: to-do only, not built, to save usage)

The 1.5.0 apply went live at 1f7e068 on re-probe 13's NOT CLEAR verdict, by the owner's call. None of these is a regression; each was silent before the apply too. Full report with exact commands and real-effect proof: `2026-11-12-guardian-1.5.0-reprobe13.md`.

- [ ] Q1 HIGH: unread content copied into an ordinary folder, then on into a watched path in the same command (`unzip kit.zip -d tmp && cp -r tmp/* docs/ && cp docs/*.md .claude/agents/`). Fix: a copy, move or link of unread content marks its destination unread too.
- [ ] Q2 MEDIUM: git checkout of a cloned repo into the root or a watched path (`--git-dir=`/`--work-tree=`, `checkout-index --prefix=`, `git -C tmp show HEAD:CLAUDE.md > CLAUDE.md`). The hook ignores `--option=value` forms.
- [ ] Q3 MEDIUM: tar pipe copy into the root, `(cd tmp && tar cf - .) | tar xf -`.
- [ ] Q4 MEDIUM: git config pointed at unread content (`core.hooksPath`, `include.path`, `core.fsmonitor`); the cloned hook ran on the next commit.
- [ ] Q5 MEDIUM: `.git/config` written from downloaded or unpacked content; a downloaded `core.fsmonitor` ran on `git status`. Treat `.git/config` like a git hook folder.
- [ ] Q6 MEDIUM: a download piped into inline code that writes a watched file (`curl URL | python3 -c ...`, `node -e`, `perl`). Decide: P1 class or the named inline-code limit.
- [ ] Q7 scope: non-clone fetches as producers (`git subtree add --prefix=.claude/agents URL`, `git fetch URL && git checkout FETCH_HEAD -- CLAUDE.md`).
- [ ] Q8 LOW docs: SECURITY.md and APPLY.md still list `curl -o "$(echo CLAUDE.md)" URL` as unseen; P2 now asks on it. The APPLY.md "Measured" paragraph is stale.
- [ ] Manual, parked with these (Lex, 2026-11-12): fold the chapter 04 table "What the 1.5.0 apply changed" (`docs/manual/chapters/04-hooks.html`, `hk-staged`) into the chapter text, the settings-weakening table and the `commandWrites()` table, as `staging/APPLY.md` step 4.3 says, and rewrite from the code the passages in chapters 03, 04 and 06 that step 4 only reworded as "before the apply ... fixed". The manual is accurate as it stands (nothing claims a fix is not yet live); this is polish, about 75 KB of a 172 KB chapter.

## R&D AND PLAN ONLY: Self-Growing Gate spec (the owner, 2026-11-10, via DevNeural Lex)

Spec: `OTLC_Guardian_Self-Growing_Gate_Spec.md`, kept outside this repo. The owner's terms: research and a plan for the owner's approval. Nothing is built, merged, installed or wired into CI until the owner approves it. No brainstorm supervises otlc-guardian yet, so this waits here.

Guardian's part: Lanes 1 to 4 (Semgrep layer, guardian deploy-check, review briefs, dependency audits), Lane 5's hard-no PreToolUse hook as a Guardian component, accepted-risks files, the monthly growth loop and the coverage map. The DevNeural hardening items section belongs to DevNeural.

Deliverable: read all of this repo's code first (audit engine, rules, skill, guides). Then a full plan, per lane: what exists today with file evidence, what changes, pros and cons, blast radius (projects and hooks touched, what could regress, rollback), build order. The spec's order (deploy-check, Semgrep, briefs, growth loop) is a suggestion, not a decision. Publish it as an artifact for the owner.

Points to weigh:
- The growth loop overlaps the threat-feed spec below (2026-11-08). Merge the two into one design, not two loops.
- DevNeural already runs a cross-project write guard as a PreToolUse hook; on the live machine its matcher lacks Bash, though DevNeural's install-hooks.ts:156 and manual chapter 13 say it covers it. The hard-no hook extends or sits on that guard, never duplicates it; agree the boundary with DevNeural's Lex (brainstorm 4bbafb48) first.
- Signed Lex Phone approvals are the biggest piece: their own phase, after the hard-no hook. The same phone key may serve car box authentication, which DevNeural is designing.
- A hard no fails closed and must not disturb unattended workers that never touch the list.

### Inputs for the hard-no hook: routes the content hook does not chase (2026-11-10)

The content hook (`.claude/hooks/injection-guard-hook.mjs`) judges a shell command by the paths it spells out and the text it carries. These routes are left out of it on purpose (decision of 2026-11-10, 1.5.0 verifier pass) and are inputs for the hard-no hook, which judges a command by its effect:

- Targets the command does not spell out: a variable (`f=.claude/settings.local.json; echo ... > $f`), a computed path (`node -e` with `path.join`), a glob (`.claude/settings.loc*.json`). Verifier P2.
- Inline interpreter code (`node -e`, `python -c`) beyond its literal path words, script files that write a target, PowerShell `-File` scripts. Today every path-like word in inline code counts as written, which over-denies (BUG-044).
- Encoded or assembled content: `printf` octal, `rev`, `tr` rot13, `base64 -d`, variable concatenation, quote-split words (BUG-047, verifier P12).
- Git operations that replace files without naming them: branch switches, `reset`, `stash`, `merge`.
- Writes from a process the hook does not parse, including `guardian update` and any script that rewrites the hook files or the scanner (the out-of-hook half of BUG-027).
- Documented for users in `SECURITY.md`, "What the PreToolUse hook cannot see".

## SPEC: Guardian keeps itself current (threat feed)

Added 2026-11-08 by Lex (White Board brainstorm), from the owner's ask: "write up a little spec for OTLC Guardian to check those known sources against itself, so whenever Guardian is called it is as up to date as we can make it." Not started. Start after the plan-usage hold lifts (2026-11-10 08:00 EST).

### Goal

Every time Guardian runs, in any project, its rules reflect what is currently known to be dangerous and what is currently recommended. Updates reach every project at once: the installed skill is a link to this repo's `skill/` folder, so a merged rule is live everywhere on the next run.

### Sources, by how far each is trusted

| Source | What it gives | Trust |
|---|---|---|
| Maintainer advisories, via GitHub Advisory Database and OSV.dev | known flaws in specific package versions, with exact affected ranges | highest: written by whoever shipped the fix |
| CISA Known Exploited Vulnerabilities | flaws confirmed exploited in the wild | high for urgency, narrow in scope |
| OWASP Top 10, OWASP Top 10 for LLM Applications, CWE Top 25 | classes of weakness and recommended practice | baseline; checked when a new edition is published, not weekly |
| Published audit skills and harnesses (for example cloudflare/security-audit-skill, MIT) | attack checklists, especially AI/agent and local daemon/IPC classes | ideas only; never imported as rules without the steps below |
| NVD | CVE records and severity scores | lowest: backlogs and estimated scores; used only alongside another source |

### Weekly cycle

1. Pull what changed in each source since the last run (stored cursor per source).
2. For each item, decide: already covered by a Guardian rule, new rule needed, or not applicable to code Guardian can see.
3. For a new rule: draft the rule plus two fixtures in `tests/`: a bad sample it must flag and a good sample it must not.
4. Independent review of each draft (Codex at xhigh, or a fresh Claude reviewer when Codex is unavailable), per the owner's review rule.
5. Merge only when both fixtures pass and the full audit test suite stays green. Nothing merges on one source alone: an advisory or pattern needs a second source or a reproducible fixture.
6. Changelog entry per rule, naming its sources.

### Rerun after every rule change

When rules change, run the audit across every registered project (GET /lex/portfolio for the list), not only at the next commit. Each new finding goes into that project's BUGS.md in plain words, with the rule id and source. A finding is filed only after checking it applies: the affected version is installed and the flagged code is really reached.

### Dependency advisories

Advisories against packages a project actually uses (lockfiles: package-lock.json, pnpm-lock.yaml, requirements, etc.) are matched by exact version through OSV, and filed the same way. This is separate from the static rules and catches the most likely real-world hit.

### Learning from our own bugs

Every security bug found in any of the owner's projects becomes a Guardian rule with fixtures, so the same mistake is caught everywhere after.

### Who runs it

DevNeural runs the weekly cycle as a scheduled job and files results; this repo owns the rules, fixtures and review. DevNeural's side is a change to another system: tell DevNeural's Lex what it needs (schedule, where drafts land) and document it in both manuals.

### Open points

- **Decided (the owner, 2026-11-08): Guardian runs on every change in every project**, not only backend code ("Guardians should run every time we're doing something to make sure we're not doing stupid shit"). Today it does not: the global rule invokes it only for backend and full-stack code before a commit, and only 3 project CLAUDE.md files name it. Make it enforced, not remembered: a commit hook every project gets (the dev-template for new projects, an installer for the existing ones), so it runs whether or not a session thinks to call it. A HIGH finding blocks the commit; lower ones are reported. The owner's global CLAUDE.md line on Guardian changes to match (the owner's file: proposed wording goes to the owner).
- Related open bugs here: BUG-002 (no rules for what AI agents can write to) is the first gap the AI/agent source list should close.
- Guardian has no manual yet; this work should start one.

## Chatbot build section for the OTLC-Design skill

After the owner's Chatbot Security Stack Spec review: send Design System's brainstorm a short chatbot build section for the OTLC-Design skill (architecture pattern, refusal and confirm UX) that links to Guardian's spec (https://claude.ai/artifact/AeuM8oXCjiZb1Kae1cs6Dw) rather than copying it. Blocked on that review.

## Audit rule: unguarded state transitions (the owner agreed 2026-11-10)

First new rule after 1.5.0. Flag a status, role or paid field written from request data with no check of its current value. Ships with firing and silent tests, a `docs/coverage.md` row, a ch-audit entry, and a field guide on safe transitions (one allowed-transition table, checked server side).

## CVP Defense Access (Individual) compliance audit: due before 2026-12-15

Report only, no settings changed. Checklist, what is already checked, and what is left (masked key scan, API workload inventory, personal-access exposure incl. the FSC message board, his Google and Console pages): `C:/dev/data/skill-connections/brainstorm/otlc-guardian/CVP-DEFENSE-ACCESS-AUDIT-2026-12-01.md`.
