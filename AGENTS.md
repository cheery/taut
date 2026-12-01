# Taut Working Standard (`AGENTS.md`)

Taut practices Lean in how it is built, not just in what it builds. This document is the living standard for every development session—human or AI.

## 1. Session Protocol

### Start of Session (Pull State)
Read these three files before proposing or writing code:
1. [`KANBAN.md`](KANBAN.md) — Check **Andon** blockers and the single **In Progress** item.
2. [`KAIZEN.md`](KAIZEN.md) — Review recent learnings so previous mistakes and environment constraints are not repeated.
3. [`docs/decisions/`](docs/decisions/README.md) — Respect settled architectural decisions unless explicitly revisiting one.

### End of Session (Leave a Clean Hand-off)
1. Update [`KANBAN.md`](KANBAN.md) so the next session sees the exact state of work.
2. Append a terse entry to [`KAIZEN.md`](KAIZEN.md) whenever a session discovers a kernel/environment fact, invalidates an assumption, or refines how we work.
3. When a lesson in `KAIZEN.md` proves permanent, promote it into this file or an ADR and keep `KAIZEN.md` high-signal.

## 2. Lean Rules of Engagement

- **WIP Limit = 1**: Only one vertical slice may be `In Progress` in `KANBAN.md`. Finish, verify, or explicitly park it before pulling the next item.
- **No Overproduction (*Muda*)**: Do not write speculative abstractions, empty module trees, or detailed specs for unchosen architectures. Build the smallest slice that tests a real assumption.
- **Poka-Yoke Verification**: Any assumption about Linux kernel primitives (OverlayFS, Btrfs, Landlock, cgroup v2, user namespaces, `SCM_RIGHTS`) must be verified by a minimal runnable spike before designing around it.
- **Pull the Andon Cord**: Stop and ask the human when encountering:
  - Irreversible architectural forks (e.g., privilege model, language, storage backend),
  - Contradictions between the design and host/kernel reality,
  - Ambiguous product goals.
  Never silently guess past a major trade-off.
- **One Source of Truth**: Do not duplicate status, rules, or specs across multiple documents. Link instead of copying.

## 3. Conventions

- **Language**: All repository files, code, commits, and ADRs are written in **English**. Direct conversation with the user follows the user's language.
- **Decisions**: Record significant architectural choices as numbered ADRs in `docs/decisions/NNNN-short-title.md` (see [`docs/decisions/README.md`](docs/decisions/README.md)).
- **Self-Refinement**: Anyone bound by this standard may propose tightening or simplifying it via a Kaizen entry and an edit here. If a rule creates friction without preventing real failure, delete it.
