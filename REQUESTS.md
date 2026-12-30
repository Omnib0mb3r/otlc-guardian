# Requests

Asks for something new or different: a change, tweak, feature or to-do. A request is never a bug;
bugs live in BUGS.md. Statuses: OPEN, IN-PROGRESS, DONE (with how it was checked), DROPPED (with
the reason).

<!-- INDEX START -->
| ID | Status | Summary |
|---|---|---|
| REQ-001 | OPEN | GATE on any rollout: before the command check is switched on in a project other than this one, a blocked command reaches the supervisor, who can clear that exact command once; only risky ones go to the owner |
<!-- INDEX END -->

<!-- DETAILS START -->

### REQ-001: a blocked command has a way through that is not the owner's keyboard

- **Status:** OPEN. Not part of the staged round under review on 2026-12-29.
- **Asked:** 2026-12-29 (the owner agreed the condition).
- **Gate:** the PreToolUse command check is not switched on in any project other than this one until this is DONE.
- **Today:** a worker that runs with permission prompts bypassed has everything the hook would ask about denied, and the message says to run it by hand or leave bypass mode.
- **Wanted:**
  1. A block reaches the supervisor of that worker with the command and the reason.
  2. The supervisor can clear a safe one: that exact command, one time.
  3. Only risky ones go to the owner.
  4. The worker cannot clear a command or forge a clearance itself.
- **To settle first:** carrying a block to the supervisor touches DevNeural, so the design is agreed with DevNeural before anything is built. How a clearance is proven to come from the supervisor, when the worker runs as the same user on the same machine, is the open question.
- **Done when:** in a second project, a worker in bypass mode has a safe command blocked, the supervisor clears it and it runs once; the same command again, a changed one, and a clearance the worker wrote itself are all denied.
- **Related, not covering it:** BUG-044, BUG-087 and BUG-099 (false denies, fixed one by one in the hook); BUG-100 and BUG-111 (clearances of plugins, not commands); the signed phone approvals under "Self-Growing Gate spec" in TODO.md (the owner's own approvals, a later phase).

<!-- DETAILS END -->
