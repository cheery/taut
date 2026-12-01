# Taut Kanban

Strict WIP limit: **1 item** in `In Progress`. Pull from `Ready` only when `In Progress` is empty and no blocking `Andon` applies.

---

## Andon (Blocked / Decisions Needed)

*(None currently — A6 cleared.)*

---

## In Progress (WIP Limit: 1)

*(Empty — ready to pull Spike 1.)*

---

## Ready (Next Pull)

- [ ] **Spike 1 — Minimal Pull Supervisor (2-Node Proof)**: Tiny zero-dep rootless Rust daemon where pinning Node A on a declarative Canvas pulls Node B via a capability fd (`AF_UNIX` `SOCK_SEQPACKET` + `SCM_RIGHTS` + `pidfd_open`); unpinning/crashing A breaks the fd, triggers `cgroup.freeze` hysteresis (with explicit `SIGSTOP` test fallback in restricted sandboxes), and stops B cleanly.
- [ ] **Spike 2 — Landlock & Explicit State Handle**: Confine a Taut-native stateful component (Landlock ABI 8) so it can write only to its supervisor-granted state handle and survives freeze/restart with state intact.

---

## Done (Verified)

- [x] **Host & Kernel Capability Probe (Ubuntu Rootless)**: Verified Ubuntu 26.04.1 LTS, Linux 7.0.0, `ext4`, `rustc`/`cargo` 1.97.1, Landlock ABI 8, `pidfd_open`, `SOCK_SEQPACKET` + `SCM_RIGHTS`, delegated cgroup v2 (`cpu memory pids` under `user@1000.service`), and `apparmor_restrict_unprivileged_userns = 1`.
- [x] **Founding Decisions (ADR 0001–0002)**: Resolved A1–A5 and recorded [`0001-v1-scope-canvas-supervisor.md`](docs/decisions/0001-v1-scope-canvas-supervisor.md) and [`0002-state-and-effect-boundaries.md`](docs/decisions/0002-state-and-effect-boundaries.md).
- [x] **Project Bootstrap**: Archived original Finnish seed to [`docs/origin.md`](docs/origin.md) and established Lean repo operating structure (`README.md`, `AGENTS.md`, `KANBAN.md`, `KAIZEN.md`, `docs/decisions/README.md`).
