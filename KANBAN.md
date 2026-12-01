# Taut Kanban

Strict WIP limit: **1 item** in `In Progress`. Pull from `Ready` only when `In Progress` is empty and no blocking `Andon` applies.

---

## Andon (Blocked / Decisions Needed)

*(None currently — A6 cleared.)*

---

## In Progress (WIP Limit: 1)

*(Empty — P3.2 verified! Ready to pull P3.3 next.)*

---

## Ready (Next Pull — Phase 3 Candidates, aligned with [`docs/principles.md`](docs/principles.md))

- [ ] **P3.3 — Effortless Install Verification (`taut verify`)**: Disposable sandboxed dry-run install/launch + contract smoke test inside a temporary `state_dir`, Landlock domain, and cgroup budget with zero host residue.
- [ ] **P3.4 — Security Hardening (Default-Deny `pulls`, SHA-256 Binary Pinning, seccomp-bpf)**: Tighten default manifest confinement and executable integrity checks.
- [ ] **P3.5 — Automated Kaizen Replay (`taut replay`)**: Rewind to a logged snapshot from a Kaizen journal and deterministically re-run a failed step or Reactor wave.

---

## Done (Verified)

- [x] **P3.2 — Canvas Session Resume & `QUIESCE` Protocol**: Added plain-text atomic [`SessionState`](src/session.rs) persistence (`--session <file>`, `SESSION`, `CHECKPOINT`, `taut session`, `taut checkpoint`, `taut_session`, `taut_checkpoint`) restoring live `pinned` roots, `wip_limit`, and `snapshot.<node>` refs across restarts, plus two-phase `QUIESCE <reason>` -> `QUIESCE_ACK` -> `SIGTERM` graceful flush protocol ([`ControlEvent::Quiesce`](src/client.rs), `NodeState::Quiescing`, `demo_node buffered-service`). Verified 37/37 tests including [`tests/p3_2_session_resume_quiesce.rs`](tests/p3_2_session_resume_quiesce.rs).

- [x] **P3.1 — Zero Silent Errors (Node `stderr` Capture & Fault Surfacing)**: Added non-blocking per-node `stderr` pipe capture into bounded [`StderrRing`](src/supervisor.rs) (`32 lines × 512B`), structured [`FaultRecord`](src/supervisor.rs) tracking (`crash`, `oom`, `pull_rejected`, `wip_limit`, `spawn_error`, `reactor_error`, `io_error`), `STATUS`/`ANDON` fault & `stderr_tail` surfacing, `FAULTS`/`LOGS <node>` control/CLI/MCP commands (`taut faults`, `taut logs`, `taut_faults`, `taut_logs`), and eliminated silent journal/control/controller I/O drops (with deduplicated `SupervisorError` surfacing). Verified 35/35 tests including [`tests/p3_1_zero_silent_errors.rs`](tests/p3_1_zero_silent_errors.rs).

- [x] **P2.5 — Lingua Franca Reactor Ports & Logical Time (Track C)**: Added canonical [`Card`](src/card.rs) + superdense `LogicalTag (t, m)`, declarative `in:`/`out:` ports & `wire:` connections (`after <dt>` delayed feedback + static zero-delay causality cycle rejection), level-synchronized parallel multi-process Reactor coordinator (`REACT` / `taut react` / `taut_react`), and 4-process diamond demo ([`examples/diamond.canvas`](examples/diamond.canvas)). Verified 32/32 tests including [`tests/p2_5_reactor_diamond.rs`](tests/p2_5_reactor_diamond.rs).
- [x] **P2.4 — Multi-Node Atomic Transactions (Subgraph TX)**: Replaced single-node tx map with coordinated `ActiveGroupTx` (`tx_begin_group`, `tx_begin_subgraph`, `tx_commit_group`, `tx_rollback_group`) using simultaneous cross-node freeze cuts, disjointness WIP=1 guards, and shared `tx_id` journaling across CLI + `taut_mcp`. Verified 29/29 tests including [`tests/p2_4_multi_node_tx.rs`](tests/p2_4_multi_node_tx.rs).
- [x] **P2.3 — Real-World AI / Tool Bridge (`taut_mcp`)**: Added zero-dep RFC 8259 JSON parser/serializer ([`src/json.rs`](src/json.rs)) and spec-compliant MCP stdio JSON-RPC 2.0 server ([`src/bin/taut_mcp.rs`](src/bin/taut_mcp.rs)) exposing 16 Lean tools (`taut_step` atomic Poka-Yoke auto-commit/auto-rollback, `taut_call`, `taut_status`, `taut_graph`, `taut_pin`/`unpin`, `taut_tx_*`, `taut_snapshot`/`restore`, `taut_andon`/`andon_pull`, `taut_events`) with human-only `andon-clear`. Verified 28/28 tests including [`tests/p2_3_mcp_bridge.rs`](tests/p2_3_mcp_bridge.rs).
- [x] **P2.2 — `taut-shim` Adapter Component & External `taut call`**: Added zero-blocking external capability `PULL` (`SCM_RIGHTS` over control socket), `taut call <node> <card>` CLI, `/dev/null` Landlock baseline for subprocess spawning, and reusable [`src/bin/taut_shim.rs`](src/bin/taut_shim.rs) (`exec` structured command runner + `daemon` TCP-readiness wrapper). Verified 26/26 tests including [`tests/p2_2_taut_shim.rs`](tests/p2_2_taut_shim.rs).
- [x] **P2.1 — Rootless cgroup v2 Resource Budgets & OOM→Andon**: Upgraded [`CgroupV2Controller`](src/freezer.rs) to migrate supervisor into `taut-supervisor/` ("no internal processes" rule), enable `+cpu +memory +pids`, apply `memory.max` (+ `memory.swap.max = 0`), `pids.max`, and `cpu.max` before attaching PIDs, expose `memory_current` in `STATUS`, and detect `memory.events` (`oom_kill`) → `OomKilled` + automatic Andon halt. Verified 24/24 tests including [`tests/p2_1_resource_budgets.rs`](tests/p2_1_resource_budgets.rs) + live Ubuntu OOM test.
- [x] **ADR 0003 — Phase 2 Direction (Track A→B)**: Recorded [`0003-phase2-resource-budgets-and-shim-boundary.md`](docs/decisions/0003-phase2-resource-budgets-and-shim-boundary.md).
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
