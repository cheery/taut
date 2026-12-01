# Taut Kanban

Strict WIP limit: **1 item** in `In Progress`. Pull from `Ready` only when `In Progress` is empty and no blocking `Andon` applies.

---

## Andon (Blocked / Decisions Needed)

*(None currently — A6 cleared.)*

---

## In Progress (WIP Limit: 1)

*(Empty — Phase 1 complete: all 5 Lean pillars implemented & verified end-to-end! Ready for Phase 2 planning.)*

---

## Ready (Next Pull — Phase 2 Candidates)

- [ ] **Phase 2 Scoping (ADR 0003)**: Decide the first real-world workload running on Taut (e.g., an MCP/AI-agent tool harness component, a `llama.cpp` pull-activated inference node, or a Lingua Franca Reactor runtime bridge) and revisit deferred choices (IPC card schema / immutable tool packaging via Nix or OCI).
- [ ] **Rootless cgroup v2 Resource Limits (`memory.max` / `cpu.max` / `pids.max`)**: Move supervisor into a sibling `taut-supervisor/` leaf cgroup to satisfy Linux's "no internal processes" rule and enforce per-node resource budgets declaratively in Canvas cards.
- [ ] **Multi-Node Atomic Transactions**: Snapshot & roll back a declared subgraph of Local-Stateful nodes together in a single transaction.

---

## Done (Verified)

- [x] **Spike 7 — Kanban WIP Limit on Canvas Roots**: Added `canvas:` header card (`max_pinned: N`), `--max-pinned <n>`, live `WIP <n|unlimited>` (`taut wip`), static + runtime root WIP enforcement (pulled dependencies belong to their root and do not consume WIP slots), `WipLimitHit` events, and `wip: cur/max` in `STATUS`. Verified 22/22 tests including [`tests/spike7_kanban_wip.rs`](tests/spike7_kanban_wip.rs).
- [x] **Spike 6 — Andon Cord & External-Effect Gating**: Implemented `AndonState`, manual (`ANDON_PULL`), component-initiated (`TautClient::pull_andon`), and automatic (`andon_on_crash`, `andon_on_reject`) stop-the-line halts freezing all running nodes in place, pausing cooldown timers, gating new `PIN`/`PULL`/`TX_BEGIN`/`RELOAD` while keeping inspection/snapshot/rollback open, and resuming same PIDs on `ANDON_CLEAR`. Verified 20/20 tests including [`tests/spike6_andon_cord.rs`](tests/spike6_andon_cord.rs).
- [x] **Spike 5 — Multi-Hop Transitive Pull, Cycle Guard & Reactor Semantics**: Added static DAG validation & Reactor topological levels (`pulls:` in [`src/canvas.rs`](src/canvas.rs), quoted `cmd:` args), runtime active-lease DAG cycle detection (`c -> a -> b -> c` rejected without refcount deadlock), manifest pull ACL enforcement (`pulls: none`), `PullRejected` events, `GRAPH` introspection (`taut graph`), and `demo_node relay`. Verified 18/18 tests including [`tests/spike5_transitive_graph.rs`](tests/spike5_transitive_graph.rs).
- [x] **Spike 4 — Kaizen Event Log & Transactional State Snapshots**: Added append-only plain-text card journal ([`src/journal.rs`](src/journal.rs)), rootless filesystem-agnostic atomic state snapshot store ([`src/snapshot.rs`](src/snapshot.rs)), freeze-consistent `SNAPSHOT`, safe-stop `RESTORE`, and WIP=1 transactional `TX_BEGIN` / `TX_COMMIT` / `TX_ROLLBACK` across supervisor + CLI (`--log`, `--snapshots`). Verified 15/15 tests including [`tests/spike4_kaizen_tx.rs`](tests/spike4_kaizen_tx.rs).
- [x] **Spike 3 — Live Canvas Control Plane & Hot Reload**: Added owner-only `AF_UNIX` `SOCK_SEQPACKET` control plane ([`src/control.rs`](src/control.rs)), `taut daemon`, live CLI (`status`, `pin`, `unpin`, `events`, `watch`, `reload`, `shutdown`), non-blocking single-threaded `poll()` integration, and concurrent multi-peer `stateful-service`. Verified 12/12 tests including [`tests/spike3_control_plane.rs`](tests/spike3_control_plane.rs).
- [x] **Spike 2 — Landlock & Explicit State Handle**: Zero-dep Linux Landlock ABI 1–8 wrapper ([`src/landlock.rs`](src/landlock.rs)) applied in `pre_exec` before `execve` (ruleset prepared in parent, zero child allocations). Verified via [`tests/spike2_landlock_state.rs`](tests/spike2_landlock_state.rs): durable state survives full stop + cold restart via `TAUT_STATE_DIR`, while unauthorized writes, cross-node reads, and undeclared TCP connects all fail at the kernel boundary with `EACCES (13)`. All Spike 1 tests also pass under Landlock by default.
- [x] **Live Host `cgroup.freeze` Verification**: Verified end-to-end on Ubuntu 26.04 (`carbon`) via `systemd-run --user --scope -p Delegate=yes -- ./target/debug/taut run examples/demo.canvas` — real `cgroup-v2` backend attached, froze, thawed/stopped, and cleaned up cleanly.
- [x] **Spike 1 — Minimal Pull Supervisor (2-Node Proof)**: Zero-dep rootless Rust supervisor (`src/linux.rs`, `src/canvas.rs`, `src/freezer.rs`, `src/client.rs`, `src/supervisor.rs`, `src/main.rs`, `src/bin/demo_node.rs`, `examples/demo.canvas`). Verified 4 unit tests + 3 end-to-end process lifecycle tests (pull via `SOCK_SEQPACKET` + `SCM_RIGHTS`, kernel lease `POLLHUP` on `SIGKILL` crash & declarative `unpin`, hysteresis freeze + same-PID thaw preserving in-memory state, graceful teardown & `pidfd` reaping).
- [x] **Host & Kernel Capability Probe (Ubuntu Rootless)**: Verified Ubuntu 26.04.1 LTS, Linux 7.0.0, `ext4`, `rustc`/`cargo` 1.97.1, Landlock ABI 8, `pidfd_open`, `SOCK_SEQPACKET` + `SCM_RIGHTS`, delegated cgroup v2 (`cpu memory pids` under `user@1000.service`), and `apparmor_restrict_unprivileged_userns = 1`.
- [x] **Founding Decisions (ADR 0001–0002)**: Resolved A1–A5 and recorded [`0001-v1-scope-canvas-supervisor.md`](docs/decisions/0001-v1-scope-canvas-supervisor.md) and [`0002-state-and-effect-boundaries.md`](docs/decisions/0002-state-and-effect-boundaries.md).
- [x] **Project Bootstrap**: Archived original Finnish seed to [`docs/origin.md`](docs/origin.md) and established Lean repo operating structure (`README.md`, `AGENTS.md`, `KANBAN.md`, `KAIZEN.md`, `docs/decisions/README.md`).
