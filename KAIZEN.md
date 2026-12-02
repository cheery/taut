# Kaizen Log

Append-only record of verified learnings, invalidated assumptions, environment facts, and standard refinements across sessions. Keep entries terse and actionable. Promote permanent rules into [`AGENTS.md`](AGENTS.md) or [`docs/decisions/`](docs/decisions/README.md).

---

## 2026-12-01 — Session 1: Project Bootstrap & Founding Decisions

- **What we did**: Established a minimal Lean workspace structure (`README.md`, `AGENTS.md`, `KANBAN.md`, `KAIZEN.md`, `docs/decisions/README.md`) and preserved the founding Finnish note at [`docs/origin.md`](docs/origin.md).
- **Decisions settled**: Locked v1 direction in [`0001-v1-scope-canvas-supervisor.md`](docs/decisions/0001-v1-scope-canvas-supervisor.md) (rootless Canvas Supervisor first, Rust, Taut-native components, Ubuntu host, AI harness decoupled, Lingua Franca Reactor north star; packaging & IPC wire format intentionally deferred) and [`0002-state-and-effect-boundaries.md`](docs/decisions/0002-state-and-effect-boundaries.md) (Pure / Local-Stateful / External-Effect separation).
- **Process note**: Single-file `KANBAN.md` (WIP=1) chosen over a per-card `board/` directory. Re-evaluate if a vertical slice ever needs richer per-task notes than a single board line + ADR/code.
- **Environment risk to verify**: Ubuntu hosts often restrict unprivileged user namespaces via AppArmor (`kernel.apparmor_restrict_unprivileged_userns=1`); verify alongside systemd user cgroup v2 delegation and Landlock ABI in the first host probe.
- **Environment blocker (A6)**: Standard sandbox failed with `sandbox configuration error: readonly ~/budgeting: non-absolute file path`. Waiting for user fix before executing commands.
- **Repo fact**: Workspace is an initialized git repository on branch `main`.

## 2026-12-01 — Session 1 (cont.): Host Capability Probe Verified

- **Sandbox fixed**: Standard sandbox commands work cleanly now (A6 cleared).
- **Verified host facts (Ubuntu 26.04.1 LTS)**:
  - Kernel: `Linux 7.0.0-44-generic` (`x86_64`).
  - Workspace filesystem: `ext4` on LVM (no Btrfs on `/` — confirms we must not hardcode Btrfs assumptions).
  - Toolchain: `rustc 1.97.1`, `cargo 1.97.1`, `cc`, `python3`, `systemd-run`.
  - **Landlock ABI 8** supported (`landlock_create_ruleset` version check succeeded).
  - **`pidfd_open`** and **`AF_UNIX` `SOCK_SEQPACKET` + `SCM_RIGHTS`** verified working in-sandbox.
  - **cgroup v2 delegation**: Unified hierarchy; `/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/` is owned by `henri:henri` with delegated `cpu memory pids` controllers (`cgroup.freeze`, `cgroup.kill` present). Running Taut under `systemd-run --user --scope -p Delegate=yes` (or a `systemd --user` unit) gives a writable rootless cgroup subtree on the host.
  - **Ubuntu userns restriction**: `kernel.apparmor_restrict_unprivileged_userns = 1`. Good news: Canvas Supervisor v1 (capability fds, `pidfd_open`, Landlock ABI 8, delegated cgroup v2) does **not** need user namespaces! Note this for later OverlayFS work (will need an AppArmor profile on Ubuntu or alternative layering).
- **Dev sandbox constraints**: Inside the AI command sandbox, `unshare` returns `ENOSYS`, `/run/user/1000` is hidden, and network is off. Implication: (1) Spike 1 can use zero external Cargo crates (`std` + tiny `linux.rs` syscall shim) for instant offline builds; (2) isolate process freezing behind a trait (`CgroupV2Freezer` for real host runs + explicit `ProcessGroupFreezer` test backend for sandboxed automated tests).
- **Git**: Initialized on `main`, no commits yet.

## 2026-12-01 — Session 1 (cont.): Spike 1 Verified

- **What we built**: Zero-dependency Rust crate (`taut` + `demo_node` + `examples/demo.canvas`) implementing the 2-node Pull Canvas Supervisor. Builds cleanly in <2s offline.
- **Key kernel design validated**:
  - **Zero data-plane proxying + true kernel capability GC**: On `PULL <target>`, supervisor hands `(data_a, lease_w)` to requester A and `(data_b)` to target B via `AF_UNIX` `SOCK_SEQPACKET` + `SCM_RIGHTS`, then drops its copies. Kernel refcounting on the `pipe2(O_CLOEXEC)` lease guarantees immediate `POLLHUP` on `lease_r` in supervisor `poll()` when A drops the handle OR crashes with `SIGKILL` (even across transitive fd delegation).
  - **Thaw before `SIGTERM`**: Frozen processes (`cgroup.freeze=1` or `SIGSTOP`) cannot handle `SIGTERM` while frozen; supervisor explicitly thaws before sending `SIGTERM`, then falls back to `cgroup.kill`/`SIGKILL` after grace timeout.
  - **No silent crash restart loop**: On unexpected exit of a pinned node, supervisor unpins/stops cleanly and records `Exited` (Andon-aligned).
- **Future cgroup v2 reminder**: Core cgroup v2 controls (`cgroup.freeze`, `cgroup.kill`) work in child cgroups even when the supervisor PID stays in the parent cgroup. When we later enable `cpu`/`memory`/`pids` resource limits in `cgroup.subtree_control`, the supervisor must first move itself into a sibling `taut-supervisor/` leaf cgroup to satisfy Linux's "no internal processes" rule.
- **Git sandbox note**: `.git/` is mounted read-only in the standard AI sandbox; `git commit` requires explicit host permission (`BypassSandbox: true`).
- **Live Ubuntu host verification**: User ran `systemd-run --user --scope -p Delegate=yes -- ./target/debug/taut run examples/demo.canvas` on `carbon`; `CgroupV2Controller` auto-detected `/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/run-*.scope` and executed real rootless `cgroup.freeze`, pull lifecycle, and clean teardown with zero errors.

## 2026-12-01 — Session 1 (cont.): Spike 2 Verified (Landlock ABI 8 + Explicit State Handle)

- **What we built**: Zero-dep [`src/landlock.rs`](src/landlock.rs) (ABI 1..8) integrated directly into `Supervisor::spawn_node`, plus explicit `state_dir` (`TAUT_STATE_DIR`), `ro_path`, `rw_path`, `allow_tcp`, and `sandbox` fields in [`src/canvas.rs`](src/canvas.rs).
- **Verified Linux kernel facts**:
  - Checking `/usr/include/linux/landlock.h` directly prevented subtle ABI pitfalls: `landlock_path_beneath_attr` must be `#[repr(C, packed)]`, `LANDLOCK_ACCESS_FS_TRUNCATE` (ABI >= 3) is required for file overwrites (`fs::write`), and directory-only bits must be stripped when adding rules on regular files (like the binary itself or `/etc/ld.so.cache`).
  - Building the Landlock ruleset fd in the **parent** before `fork()` and running only `prctl(PR_SET_NO_NEW_PRIVS)` + `landlock_restrict_self` + `close` inside `pre_exec` keeps `pre_exec` 100% async-signal-safe and prevents children from bypassing confinement before `main()`.
  - Landlock ABI >= 6 `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL` and ABI >= 4 `LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP` work seamlessly alongside inherited/passed `SOCK_SEQPACKET` + `SCM_RIGHTS` capability fds, enforcing ADR 0002 (Pure / Local-Stateful / External-Effect) directly in the kernel (`EACCES`).
- **ADR promoted**: Marked [`0002-state-and-effect-boundaries.md`](docs/decisions/0002-state-and-effect-boundaries.md) as Accepted & Validated.

## 2026-12-01 — Session 1 (cont.): Spike 3 Verified (Live Control Plane & Hot Reload)

- **Live Spike 2 host check**: User ran `examples/stateful.canvas` 3 times consecutively on `carbon` under `systemd-run --user --scope -p Delegate=yes`: `cgroup-v2` + Landlock ABI 8 persisted `count=1 -> 2 -> 3` across cold restarts cleanly.
- **What we built in Spike 3**: Owner-only (`0600`) `AF_UNIX` `SOCK_SEQPACKET` control plane ([`src/control.rs`](src/control.rs)) integrated directly into `Supervisor::step()`'s single-threaded `poll()` loop (`pending_clients` + `watchers` never block the supervisor), hot `RELOAD` diff reconciliation preserving untouched running PIDs, `SIGINT`/`SIGTERM` clean daemon shutdown, and CLI commands (`daemon`, `status`, `pin`, `unpin`, `reload`, `events`, `watch`, `shutdown`).
- **Concurrency catch**: Upgrading `demo_node stateful-service` from a single-peer loop to `poll()` over `[ctrl_fd, peers...]` enabled multiple concurrent pullers (`worker` holding a lease while hot-reloaded `c` pulls `store` simultaneously) — good pattern for all Taut-native services going forward.
- **Test suite**: 12/12 passing (6 unit + 6 real-process integration tests) in ~1.3s with zero external crates.

## 2026-12-01 — Session 1 (cont.): Spike 4 Verified (Kaizen Journal & Transactional Snapshots)

- **What we built**: Append-only plain-text card journal ([`src/journal.rs`](src/journal.rs)), rootless filesystem-agnostic atomic `SnapshotStore` ([`src/snapshot.rs`](src/snapshot.rs)), freeze-consistent `create_snapshot()`, safe-stop `restore_snapshot()`, and WIP=1 transactional `tx_begin`/`tx_commit`/`tx_rollback` in [`src/supervisor.rs`](src/supervisor.rs) + CLI (`--log`, `--snapshots`, `snapshot`, `snapshots`, `restore`, `tx-begin`, `tx-commit`, `tx-rollback`, `journal`).
- **Key Poka-Yoke invariants verified**:
  - Snapshotting a running node briefly freezes it (`cgroup.freeze`/`SIGSTOP`) for point-in-time consistency, then thaws it cleanly — works on `ext4` with zero root/Btrfs/userns requirements.
  - Restoring a snapshot always stops & reaps any live instance first so stale in-memory state cannot overwrite restored disk state, and uses sibling staging + directory rename swap so failed restores never corrupt existing state.
  - Active transactions enforce WIP=1 per node (`tx_begin` rejects overlapping dirty transactions).
- **Test suite**: 15/15 passing (8 unit + 7 real-process integration tests) in ~1.65s with zero external crates.

## 2026-12-01 — Session 1 (cont.): Spike 5 Verified (Multi-Hop DAG, Cycle Guard & Reactor Levels)

- **What we built**: Static DAG validation + Reactor-style topological levels (`pulls:` field + quoted `cmd:` args in [`src/canvas.rs`](src/canvas.rs)), runtime active-lease cycle detection (`detect_runtime_cycle`), manifest capability pull ACLs (`pulls: none` / whitelist), `PullRejected` events, `GRAPH` (`taut graph`) view sorted by `(level, name)`, `demo_node relay`, and [`examples/chain.canvas`](examples/chain.canvas).
- **Test hygiene lesson**: In integration tests using a `Drop` guard that sends `SHUTDOWN` over a Unix socket inside a temp dir, always `drop(daemon)` *before* `fs::remove_dir_all(&root)` — removing the dir first unlinks the socket and causes `Drop` to block on `child.wait()`. Added a 2s bounded kill fallback in `DaemonGuard` as defensive Poka-Yoke.
- **Test suite**: 18/18 passing (9 unit + 9 real-process integration tests) in ~0.38s for Spike 5, zero external crates, zero warnings.

## 2026-12-01 — Session 1 (cont.): Spike 6 Verified (Andon Cord)

- **What we built**: Full Andon stop-the-line mechanism (`AndonState`, `andon_on_crash`, `andon_on_reject`, `TautClient::pull_andon`, `ANDON` / `ANDON_PULL` / `ANDON_CLEAR` control & CLI commands).
- **Key invariants verified**:
  - Pulling Andon immediately freezes all `Running` nodes (`andon_frozen = true`) and pauses cooldown expiry timers so crime-scene state stays preserved for human inspection (`STATUS`, `SNAPSHOT`, `RESTORE`, `TX_ROLLBACK` remain usable).
  - Component-initiated `ANDON <reason>` replies `OK andon pulled` *before* freezing the caller so the caller does not block indefinitely on its control socket.
  - `ANDON_CLEAR` thaws `andon_frozen` nodes with their exact same PIDs and unblocks `PIN`/`PULL`/`TX_BEGIN`/`RELOAD`.
- **Test suite**: 20/20 passing (0.09s for Spike 6 integration tests), zero warnings.

## 2026-12-01 — Session 1 (cont.): Spike 7 Verified — Phase 1 Complete

- **What we built**: Declarative Canvas header card (`canvas:` / `max_pinned:`), `--max-pinned` CLI flag, live `WIP <n|unlimited>` command, `WipLimitHit` event, and static + runtime root WIP enforcement in [`src/canvas.rs`](src/canvas.rs) and [`src/supervisor.rs`](src/supervisor.rs).
- **Design principle validated**: Kanban WIP limits bound **pinned Canvas roots** (active top-level work items), NOT transitively pulled dependencies — so one pinned agent task pulling 2–3 helper services still counts as WIP = 1.
- **Phase 1 milestone**: All 5 founding Lean pillars (Pull/Canvas GC + Hysteresis, Poka-Yoke Landlock + Transactions, Kaizen Journal + Time-Travel, Andon Cord, Kanban WIP Limits) are implemented in zero-dependency Rust (`rustc 1.97.1`) and verified by **22/22 passing tests** (10 unit + 12 real-process integration tests) plus live Ubuntu 26.04 rootless `cgroup v2` + Landlock ABI 8 runs.
- **Process Kaizen reflection**: Single-file `KANBAN.md` with strict WIP=1 worked smoothly through all 7 vertical slices in Session 1 without friction or stale board cards; keep this structure for Phase 2.

## 2026-12-01 — Session 1 (cont.): Phase 2 Kickoff (ADR 0003 + P2.1 Verified)

- **Decision locked**: Recorded [`0003-phase2-resource-budgets-and-shim-boundary.md`](docs/decisions/0003-phase2-resource-budgets-and-shim-boundary.md) committing Phase 2 to Track A→B (`cgroup v2` budgets → `taut-shim` adapter → real-world pull workloads/agent bridge).
- **What we built in P2.1**:
  - Declarative `memory_max` (`64M`/`512K`/`1G`), `pids_max`, `cpu_max` (`50%` or `quota period`) in [`src/canvas.rs`](src/canvas.rs).
  - [`CgroupV2Controller::new`](src/freezer.rs) migrates supervisor PID into `<root>/taut-supervisor/cgroup.procs` before writing `+cpu +memory +pids` to `<root>/cgroup.subtree_control` (Linux "no internal processes" rule).
  - `attach` writes `memory.max` (+ `memory.swap.max = 0` to prevent silent swap thrashing), `pids.max`, and `cpu.max` *before* moving the child PID into `cgroup.procs`.
  - `reap_node` reads `memory.events` (`oom_kill` / `oom_group_kill`) *before* `cleanup` removes the cgroup dir, emitting `OomKilled` and automatically pulling Andon.
- **Test suite**: 24/24 passing (11 unit + 13 real-process integration tests), zero warnings; ready for live Ubuntu OOM verification via [`examples/budget.canvas`](examples/budget.canvas).

## 2026-12-01 — Session 1 (cont.): P2.2 Verified (`taut_shim` & External `taut call`)

- **Live P2.1 host check**: User confirmed real rootless `cgroup v2` resource budgets & OOM→Andon worked cleanly on `carbon`.
- **What we built in P2.2**:
  - Zero-blocking external `PULL <node>` on the supervisor control socket (`SCM_RIGHTS` passes `[data_fd, lease_fd]` directly to CLI/external agents!) + `taut call <node> <card>` CLI.
  - Reusable [`src/bin/taut_shim.rs`](src/bin/taut_shim.rs) keeping Taut core strictly Taut-native while adapting unmodified Linux CLI tools (`exec`) and TCP daemons (`daemon --ready-tcp`).
- **Kernel Poka-Yoke finding**: Subprocesses spawned *inside* an already-Landlocked component (like `taut_shim` calling `Stdio::null()`) open `/dev/null`, which failed with `EACCES (13)` until `/dev/null` was added to `LandlockPolicy::for_component`. Verified Landlock inherits transparently across `fork`/`exec` into unmodified `/bin/sh` and `/usr/bin/python3`.
- **Test suite**: 26/26 passing (11 unit + 15 real-process integration tests), zero external crates, zero warnings.

## 2026-12-01 — Session 1 (cont.): P2.3 Verified (`taut_mcp` MCP Bridge)

- **What we built**: Zero-dep RFC 8259 JSON parser/serializer ([`src/json.rs`](src/json.rs)) + MCP stdio JSON-RPC 2.0 server ([`src/bin/taut_mcp.rs`](src/bin/taut_mcp.rs)) over Taut's `SOCK_SEQPACKET` control socket.
- **Key Poka-Yoke design choices**:
  - `taut_step` wraps `TX_BEGIN → PULL/call → auto TX_COMMIT (on ok) or auto TX_ROLLBACK (on failure)` into a single atomic MCP tool call so failed agent commands never leave dirty workspace state behind.
  - Agents get `taut_andon` and `taut_andon_pull` (can stop the line and call the human), but intentionally do **not** get `taut_andon_clear` — clearing an Andon halt remains a human-only host CLI action.
  - `tools/list` re-serializes the manifest through `json::parse(...).to_json_string()` to guarantee strict single-line newline-delimited MCP framing.
- **Test suite**: 28/28 passing (12 unit + 16 real-process integration tests), zero external crates, zero warnings.

## 2026-12-01 — Session 1 (cont.): P2.4 Verified (Multi-Node Atomic Subgraph Transactions)

- **What we built**: Generalized [`Supervisor`](src/supervisor.rs) transactions into `ActiveGroupTx` (`TX_BEGIN <n1> [n2...]`, `TX_BEGIN_SUBGRAPH <root>`, `TX_COMMIT <n|tx_id>`, `TX_ROLLBACK <n|tx_id>`) across CLI and `taut_mcp`.
- **Key consistency invariant**: `tx_begin_group` and `tx_commit_group` freeze all running participating nodes *simultaneously* before snapshotting any `state_dir`, yielding a globally consistent cross-node point-in-time cut without locking external protocols; `tx_rollback_group` stops & reaps all participating nodes first before restoring every `state_dir`.
- **Test suite**: 29/29 passing (12 unit + 17 real-process integration tests), zero external crates, zero warnings.

## 2026-12-01 — Session 1 (cont.): P2.5 Verified — Phase 2 Complete (Lingua Franca Reactors)

- **What we built**: Canonical [`Card`](src/card.rs) + superdense `LogicalTag (t, m)`, declarative `in:`/`out:` ports & `wire:` connections (`after <dt>` delayed feedback + static zero-delay cycle validation in [`src/canvas.rs`](src/canvas.rs)), level-synchronized parallel multi-process Reactor coordinator (`Supervisor::reactor_execute`, `REACT`, `taut react`, `taut_react`), and 4-process diamond demo ([`examples/diamond.canvas`](examples/diamond.canvas)).
- **Key properties verified**:
  - Zero-delay wires enforce strict topological level barriers across real OS processes (`source -> (left [80ms slow], right [fast]) -> merge`), eliminating diamond race conditions while executing same-level reactors concurrently.
  - Delayed feedback (`after 10`) advances logical time cleanly (`0,0 -> 10,0`) without triggering zero-delay causality rejection.
  - Independent multi-process runs produce bit-for-bit identical reaction traces, and all unpinned reactor nodes automatically enter `cgroup.freeze` hysteresis after the wave finishes.
- **Session 1 milestone**: Both Phase 1 (Spikes 1–7) and Phase 2 (P2.1–P2.5) completed cleanly — **32/32 tests passing** (14 unit + 18 real-process integration tests), **0 external crates**, **0 compiler warnings**, verified live on Ubuntu 26.04 Linux 7.0.

## 2026-12-01 — Session 1 (cont.): Founding Principles & Phase 3 Goals Recorded

- **What we did**: Captured the user's 8 core environment expectations in [`docs/principles.md`](docs/principles.md) with an honest gap audit against Phase 1–2 reality, linked from [`README.md`](README.md), and translated the concrete gaps into prioritized Phase 3 candidates (`P3.1`–`P3.5`) in [`KANBAN.md`](KANBAN.md).
- **Honest self-audit highlights**: Strongest today on AI-native workflows (`taut_mcp`, `taut_step`, cards), Landlock/cgroup confinement, and local-first design; biggest real gaps to tackle in Phase 3 are zero-silent-errors (`stderr` ring-buffer & `last_error` surfacing), Canvas session resume + `QUIESCE`, effortless `taut verify` install testing, and default-deny `pulls` / binary hash pinning / seccomp-bpf.

## 2026-12-01 — Session 2: P3.1 Verified (Zero Silent Errors & Node `stderr` Capture)

- **What we built**: Non-blocking per-node `stderr` pipe (`O_NONBLOCK` read end in supervisor, blocking write end in child via `linux::stderr_pipe`), bounded `StderrRing` (32 lines × 512 bytes), structured `FaultRecord` ring (64 entries), `SupervisorEvent::SupervisorError`, `FAULTS` / `LOGS <node>` commands across supervisor, CLI (`taut faults`, `taut logs`), and `taut_mcp` (`taut_faults`, `taut_logs`), plus full `STATUS` (`faults`, `last_fault`, `journal_error`, `stderr_lines`, `last_stderr`, `last_error`) and `ANDON` (`stderr_tail`) diagnostics.
- **Key Poka-Yoke details verified**:
  - **No `pidfd` vs. `stderr` exit race**: Draining `stderr` pipes *before* `reap_node()` in `step()` AND doing a full non-blocking drain inside `reap_node()` guarantees instant crash-on-startup stderr lines are always captured before constructing crash/Andon diagnostics.
  - **No journal-error spam loop**: Eliminated silent `let _ =` drops on journal flush, control socket send/recv, `chmod 0600`, and controller thaw/cleanup paths; persistent `journal.flush` failures record a single deduplicated `SupervisorError` + `journal_error:` in `STATUS` instead of looping every `poll()` tick.
  - **Non-Andon faults stay loud**: Unexpected non-zero exits with `andon_on_crash: false` still populate `node.last_error`, `FAULTS`, and `STATUS` (`faults: N`, `last_fault: ...`) alongside decoded `exit_code`/`signal`.
- **Test suite**: 35/35 passing (16 unit + 19 real-process integration tests including [`tests/p3_1_zero_silent_errors.rs`](tests/p3_1_zero_silent_errors.rs)), 0 external crates, 0 compiler warnings.

## 2026-12-01 — Session 2 (cont.): P3.2 Verified (Canvas Session Resume & `QUIESCE` Protocol)

- **What we built**: Plain-text atomic [`SessionState`](src/session.rs) (`version: 1`, `wip_limit`, `pinned`, `snapshot.<node>`) wired into `taut daemon --session <file>`, `SESSION`/`CHECKPOINT` commands (CLI + `taut_mcp`), and two-phase `QUIESCE <reason>` -> `QUIESCE_ACK` -> `SIGTERM` graceful teardown (`ControlEvent::Quiesce` in [`src/client.rs`](src/client.rs), `NodeState::Quiescing` in [`src/supervisor.rs`](src/supervisor.rs), `demo_node buffered-service`).
- **Key Poka-Yoke invariants & latent bug caught**:
  - **Backward-compatible `TautClient::accept()`**: Existing services calling `accept()` automatically reply `QUIESCE_ACK` and return `Ok(None)` so they exit cleanly without code changes, while components wanting custom RAM flush use `next_event()` + `ack_quiesce()`.
  - **`Drop` double-shutdown guard**: `Supervisor::shutdown_all()` captures live `pinned` roots *before* clearing pins for teardown and sets `shutdown_saved_session = true` so `Drop::drop` calling `shutdown_all()` a second time never clobbers the saved session with `pinned: none`.
  - **Latent `reap_node` bug caught by `spike7_kanban_wip`**: Reaping a superseded stopping/quiescing instance (`was_stopping == true`) while a node had just been freshly re-pinned previously cleared `node.pinned = false` unconditionally. Guarding unpin with `if !was_stopping` preserves fresh pins while still preventing crash-restart loops.
- **Test suite**: 37/37 passing (17 unit + 20 real-process integration tests including [`tests/p3_2_session_resume_quiesce.rs`](tests/p3_2_session_resume_quiesce.rs)), 0 external crates, 0 compiler warnings.

## 2026-12-01 — Session 2 (cont.): P3.3 Verified (Effortless Install Verification `taut verify`)

- **What we built**: Declarative `verify_card:` / `verify_expect:` smoke-contract fields in [`src/canvas.rs`](src/canvas.rs), in-process [`Supervisor::probe_node_card`](src/supervisor.rs), zero-residue disposable verifier [`src/verify.rs`](src/verify.rs), `taut verify <canvas> [--node <name>] [--timeout-ms <ms>]` CLI in [`src/main.rs`](src/main.rs), and standalone `taut_verify` MCP tool in [`src/bin/taut_mcp.rs`](src/bin/taut_mcp.rs).
- **Key Poka-Yoke invariants verified**:
  - **Zero host residue**: `verify_canvas` redirects every declared `state_dir` into a unique temp directory owned by an RAII `TempSandboxGuard` and **strips declared host `rw_path` grants** so Landlock blocks any attempted host write (`EACCES (13)`) even during malicious/broken dry-runs.
  - **Per-node transitive state isolation**: Wiping the entire ephemeral `state_root` (not just the single target node's subdir) before each node check prevents earlier verification runs from leaking state into transitive pull dependencies (caught immediately by `relay -> store` returning `count=2` instead of `count=1` on first test run!).
  - **Single-threaded in-process probing**: Driving `Supervisor::step()` alongside non-blocking `sup_data` `poll()` verifies transitive pulls, `stderr` capture, OOM/Andon detection, and `QUIESCE` teardown cleanly without needing a background daemon or Unix socket.
- **Test suite**: 40/40 passing (18 unit + 22 real-process integration tests including [`tests/p3_3_verify.rs`](tests/p3_3_verify.rs)), 0 external crates, 0 compiler warnings.

## 2026-12-01 — Session 2 (cont.): P3.4 Verified (Security Hardening: Default-Deny `pulls`, SHA-256 Pinning, `seccomp-bpf`)

- **What we built**:
  - **Default-deny `pulls`**: Replaced `Option<Vec<String>>` with explicit [`PullPolicy`](src/canvas.rs) defaulting to `AllowList([])` (`pulls: none`); dynamic open pulls require explicit opt-in (`pulls: any`). Updated all examples and Phase 1 test manifests to declare explicit pull capabilities.
  - **Zero-dep SHA-256 binary pinning**: Pure-Rust FIPS 180-4 [`src/sha256.rs`](src/sha256.rs) verified against NIST vectors, `sha256:` manifest field checked before `fork()`/`execve()` and in `taut verify` preflight, plus `taut hash <binary>` CLI helper.
  - **Zero-dep Linux `seccomp-bpf` baseline**: Static compile-time `.rodata` BPF filter ([`src/seccomp.rs`](src/seccomp.rs), zero heap allocations in `pre_exec`) applied by default (`seccomp: baseline`) right after Landlock, blocking non-native syscall ABIs and 26 high-risk kernel syscalls (`ptrace`, `bpf`, `io_uring_setup`, `userfaultfd`, `perf_event_open`, `process_vm_readv`/`writev`, `mount`/`umount2`/`pivot_root`/`chroot`, `unshare`/`setns`, `keyctl`/`add_key`/`request_key`, kernel modules, `kexec`, `reboot`, `acct`, `syslog`) with `SECCOMP_RET_ERRNO | EPERM`.
- **Kernel Poka-Yoke verification**: Verified differential kernel interception directly on Linux 7.0 (`io_uring_setup` returns `EPERM (1)` under `seccomp: baseline` vs. non-`EPERM` under `seccomp: off`), and confirmed `prctl(PR_SET_SECCOMP)` stacks cleanly inside both the sandbox and full 44-test suite.
- **Test suite**: 44/44 passing (21 unit + 23 real-process integration tests including [`tests/p3_4_security_hardening.rs`](tests/p3_4_security_hardening.rs)), 0 external crates, 0 compiler warnings.

## 2026-12-01 — Session 2 (cont.): P3.5 Verified — Phase 3 Complete (Automated Kaizen Replay `taut replay`)

- **What we built**: [`src/replay.rs`](src/replay.rs) (Kaizen journal card parser, `resolve_snapshots_at(entries, from_seq)` point-in-time snapshot resolver, `extract_reactor_wave` auto-extractor with bit-for-bit trace comparison, safe-by-default isolated dry-run sandbox + explicit `--apply`), `taut replay` CLI in [`src/main.rs`](src/main.rs), and standalone dry-run `taut_replay` MCP tool in [`src/bin/taut_mcp.rs`](src/bin/taut_mcp.rs).
- **Journal parsing catch**: On cold starts, `spawned` / `confined` / `thawed` events for downstream Reactor levels interleave between `reactor_reaction` cards inside a single logical wave; ignoring those activation events while stopping on wave-ending events (`lease_released`, `frozen`, `exited`, `andon_pulled`) lets `extract_reactor_wave` reconstruct the complete multi-tag wave (`0,0 -> 10,0`) cleanly.
- **Phase 3 milestone**: All 5 Phase 3 slices (`P3.1` Zero Silent Errors, `P3.2` Session Resume & `QUIESCE`, `P3.3` `taut verify`, `P3.4` Default-Deny `pulls` / SHA-256 Pinning / `seccomp-bpf`, `P3.5` `taut replay`) completed in Session 2 — **47/47 tests passing** (22 unit + 25 real-process integration tests), **0 external crates**, **0 compiler warnings**.

## 2026-12-01 — Session 2 (cont.): ADR 0004 & P4.1 Verified (Core Modularity & `taut inspect`)

- **Decision locked**: Recorded [`0004-phase4-daily-driver-and-taut-bundles.md`](docs/decisions/0004-phase4-daily-driver-and-taut-bundles.md) committing Phase 4 to Daily-Driver UX (`taut inspect`, `systemd --user`, `taut top`), Core Modularity, and compact **Content-Addressed Taut Bundles** (`store/sha256-<hash>/`) instead of heavy OCI/userns runtimes in Taut core.
- **What we built in P4.1**:
  - Refactored 3,332-line `src/supervisor.rs` into 4 focused submodules ([`src/supervisor/mod.rs`](src/supervisor/mod.rs), [`tx.rs`](src/supervisor/tx.rs), [`reactor.rs`](src/supervisor/reactor.rs), [`control_plane.rs`](src/supervisor/control_plane.rs)) with zero public API breakage.
  - Implemented `INSPECT <node>`, `taut inspect <node>`, and `taut_inspect` MCP tool surfacing effective Landlock `exec`/`ro`/`rw` paths (honestly including `/dev/null` and dynamic linker paths), `seccomp`, `sha256`, `declared_pulls`, live `inbound_leases` callers, Reactor ports/wires, resource budgets, `verify_card`, and per-node fault summary.
- **Test suite**: 48/48 passing (22 unit + 26 real-process integration tests including [`tests/p4_1_inspect.rs`](tests/p4_1_inspect.rs)), 0 external crates, 0 compiler warnings.

## 2026-12-01 — Session 2 (cont.): P4.2 Verified (`systemd --user` & Daily-Driver Canvas)

- **What we built**: Zero-dep [`src/systemd.rs`](src/systemd.rs) (`taut service render|install|uninstall` generating rootless `Delegate=yes` units with `--session`, `--snapshots`, `--log`, `ExecReload`, and `KillSignal=SIGTERM`, plus `taut mcp-config` JSON generator), verified daily-driver [`examples/dev-workspace.canvas`](examples/dev-workspace.canvas) (`shell-sandbox`, `notes-store`, `py-tools` passing `taut verify` under Landlock + `seccomp-bpf`), and [`docs/daily-driver.md`](docs/daily-driver.md).
- **Linux multi-threaded test catch**: When `cargo test` ran `linux::tests::seqpacket_and_scm_rights_roundtrip` in parallel with `seccomp::tests::baseline_seccomp_filter_installs_cleanly_in_child`, a sibling thread mid-`fork()` briefly held a transient `O_CLOEXEC` copy of `lease_w` before `execve()`, causing instant `poll(timeout=0)` to miss `POLLHUP`. Using a bounded `poll_fds(..., 250)` eliminates the parallel-test race cleanly (production `Supervisor` is single-threaded and immune).
- **Test suite**: 50/50 passing (23 unit + 27 real-process integration tests including [`tests/p4_2_systemd_and_daily_driver.rs`](tests/p4_2_systemd_and_daily_driver.rs)), 0 external crates, 0 compiler warnings.

## 2026-12-01 — Session 2 (cont.): P4.3 Verified (Calm Live Terminal Dashboard `taut top`)

- **What we built**: Zero-dep [`src/top.rs`](src/top.rs) + `taut top [--once] [--interval-ms <ms>] [--no-color]` CLI in [`src/main.rs`](src/main.rs).
- **Calm Computing design verified**: Multiplexes the daemon's `WATCH` fd via `poll()` (zero busy-polling when idle, immediate wakeup on live events), seeds recent history from `EVENTS`, renders Running/Frozen/Stopped footprint + aggregated `memory_current` + WIP + Andon status + concise single-line event summaries, respects `NO_COLOR`, and exits cleanly on `SIGINT`/`SIGTERM` or daemon EOF.
- **Test suite**: 52/52 passing (24 unit + 28 real-process integration tests including [`tests/p4_3_top_dashboard.rs`](tests/p4_3_top_dashboard.rs)), 0 external crates, 0 compiler warnings.

## 2026-12-01 — Session 2 (cont.): P4.4 Verified (Content-Addressed Taut Bundles `taut pack` & `bundle:`)

- **What we built**: Zero-dep [`src/bundle.rs`](src/bundle.rs) (`store/sha256-<merkle>/` with `manifest.card`, `bin/`, optional `lib/` via `--bundle-libs`/`--lib` auto-wired with `LD_LIBRARY_PATH`, and `share/` assets via `TAUT_BUNDLE_DIR`), `bundle:` & `args:` in [`src/canvas.rs`](src/canvas.rs) inheriting manifest defaults (`args`, `verify_card`, `verify_expect`, budgets), pre-exec + `taut verify` full Merkle & per-file SHA-256 verification, `bundle:` surfacing in `INSPECT`, and `taut pack` / `taut bundles` / `taut bundle-verify` CLI.
- **Kernel Poka-Yoke details verified**:
  - **Landlock `exec_paths` for bundled `.so` libs**: `dlopen`/`mmap(PROT_EXEC)` requires `LANDLOCK_ACCESS_FS_EXECUTE` on `<bundle_dir>/lib`, while `<bundle_dir>` itself stays strictly read-only (`ro_paths`) — verified in-process writes into `$TAUT_BUNDLE_DIR` fail at the kernel boundary (`EACCES`).
  - **Zero `userns`/AppArmor friction**: Bundles run on standard Ubuntu 26.04 with `apparmor_restrict_unprivileged_userns=1` using only Landlock + `seccomp-bpf` + SHA-256 + `cgroup v2`.
- **Test suite**: 54/54 passing (25 unit + 29 real-process integration tests including [`tests/p4_4_taut_bundles.rs`](tests/p4_4_taut_bundles.rs)), 0 external crates, 0 compiler warnings.

## 2026-12-01 — Session 2 (cont.): P4.5 Verified — Phase 4 Complete (Typed Port Contracts & `seccomp: pure`)

- **What we built**:
  - **Typed Port/Card Contracts**: Optional `port:type` annotations (`any`, `str`, `int`, `float`, `bool`, `json`) on `in:`/`out:` ports in [`src/canvas.rs`](src/canvas.rs) with static wire type compatibility checks (`wire type mismatch`), runtime Reactor seed & emitted-output validation in [`src/supervisor/reactor.rs`](src/supervisor/reactor.rs) recording `contract_error` faults in `FAULTS`, and typed port display in `INSPECT`.
  - **Stricter `seccomp: pure` Profile**: Static compile-time `.rodata` BPF filter ([`src/seccomp.rs`](src/seccomp.rs), 58 instructions on `x86_64`, zero `pre_exec` heap allocations) extending `baseline` to block `fork`/`vfork`/`clone`/`clone3`/`execveat`, `socket`/`connect`/`bind`/`listen`/`accept`/`accept4`/`socketpair`, and FS mutation syscalls (`mkdir`/`unlink`/`rename`/`chmod`/`chown`/`link`/`symlink` variants) with `SECCOMP_RET_ERRNO | EPERM (1)`, plus static Canvas Poka-Yoke rejecting `seccomp: pure` + `allow_tcp: true`.
- **Kernel Poka-Yoke verification**: Confirmed on Linux 7.0 that Pure Taut-native services and Reactors communicate normally over inherited `SOCK_SEQPACKET` fds (`sendmsg`/`recvmsg`/`poll`) under `seccomp: pure`, while differential probes prove `seccomp: pure` returns `EPERM (1)` on `try-spawn` and `try-socket` vs. `seccomp: baseline` allowing `try-spawn` and hitting Landlock `EACCES (13)` on `try-socket`.
- **Phase 4 milestone**: All 5 Phase 4 slices (`P4.1` Modularity & `taut inspect`, `P4.2` `systemd --user` & `dev-workspace.canvas`, `P4.3` Calm `taut top`, `P4.4` Content-Addressed Taut Bundles, `P4.5` Typed Port Contracts & `seccomp: pure`) completed — **56/56 tests passing** (26 unit + 30 real-process integration tests including [`tests/p4_5_contracts_and_pure_seccomp.rs`](tests/p4_5_contracts_and_pure_seccomp.rs)), **0 external crates**, **0 compiler warnings**.

## 2026-12-02 — Session 3: Phase 5 Kickoff & P5.1 Verified (Composable `.canvas`, `exec:` Shorthand & `taut init`)

- **UX Kaizen reflection**: Honest audit of beginner ergonomics showed that while Taut's defaults are already secure (`landlock`, `seccomp: baseline`, `pulls: none`, `allow_tcp: false`), exposing `./target/debug/taut_shim exec --` and repeating every security knob made `.canvas` look like a kernel policy file instead of a calm workspace manifest.
- **What we built in P5.1**:
  - **Composable `.canvas` (`include:`)**: Added [`Canvas::from_file`](src/canvas.rs) supporting recursive relative and `~/` includes, static cycle detection (`a -> b -> a`), idempotent diamond includes, root-precedence `max_pinned`, cross-file duplicate-node rejection, relative `bundle:` resolution, and post-merge DAG/port validation — wired across CLI, daemon `RELOAD`, and `taut_mcp` (`taut_verify` / `taut_replay`).
  - **Smart sibling `taut_shim` resolution + `exec:` shorthand**: [`resolve_sibling_binary`](src/canvas.rs) locates `taut_shim` next to the running `taut` executable (including `target/<profile>/deps/` during `cargo test`) with `PATH` fallback; `exec: <cmd>` provides jargon-free syntactic sugar for `cmd: taut_shim exec -- <cmd>` while remaining 100% transparent in `taut inspect`.
  - **Zero-jargon onboarding (`taut init`)**: Added `taut init [path] [--name <name>] [--force]` in [`src/main.rs`](src/main.rs) generating a validated, immediately verifiable starter workspace with plain-English next steps, and simplified [`examples/dev-workspace.canvas`](examples/dev-workspace.canvas) so it works unmodified in both debug and release profiles.
- **Test suite**: 60/60 passing (28 unit + 32 real-process integration tests including [`tests/p5_1_composable_canvas_and_init.rs`](tests/p5_1_composable_canvas_and_init.rs)), 0 external crates, 0 compiler warnings.

## 2026-12-02 — Session 3 (cont.): P5.2 Verified (Safe Reload Preview, Plain-Language Capability Diff & One-Step Undo)

- **What we built in P5.2**:
  - **Plain-language diff & risk engine ([`src/diff.rs`](src/diff.rs))**: Computes added/updated/removed/unchanged nodes, WIP & wire changes, concise jargon-free `permissions:` summaries (also surfaced in `taut inspect <node>`), and structured `[HIGH]`/`[WARN]` escalation warnings (`sandbox: off`, `seccomp` weakening/disabling, `allow_tcp: true`, host `rw_path`/`ro_path`, `pulls` expansion, unpinned SHA-256, raised/removed budgets), excluding auto-added `bundle_dir` from `ro_path` warnings.
  - **Safe dry-run & bounded generation undo ([`src/supervisor/mod.rs`](src/supervisor/mod.rs), [`control_plane.rs`](src/supervisor/control_plane.rs))**: Added `Supervisor::preview_reload` (`DIFF` / `RELOAD_DRY_RUN`), 16-generation `canvas_history` stack + `Supervisor::undo_reload` (`RELOAD_UNDO`), `taut diff` (both live daemon and offline 2-file mode), `taut reload --dry-run` / `--undo`, and read-only `taut_diff` in [`taut_mcp`](src/bin/taut_mcp.rs) (keeping live `reload` / `reload --undo` as human-only host CLI actions alongside `andon-clear`).
- **Two Poka-Yoke security catches fixed during P5.2**:
  - **Stale confinement on spec update**: Previously `reload_canvas` updated `node.spec` without restarting an active/frozen instance, meaning a frozen node in cooldown could thaw with its *old* Landlock/seccomp/bundle ruleset. Checking `same_runtime_spec()` and stopping changed active/frozen nodes ensures new (and undone) confinement takes effect immediately while keeping untouched running PIDs completely undisturbed.
  - **Retired-node guard**: Nodes removed by reload or `--undo` remain in the runtime table for `STATUS` history, so adding `retired: bool` ensures `PIN`, internal `PULL`, and external `taut call` immediately reject removed/undone nodes.
- **Test suite**: 63/63 passing (30 unit + 33 real-process integration tests including [`tests/p5_2_safe_reload_diff_and_undo.rs`](tests/p5_2_safe_reload_diff_and_undo.rs)), 0 external crates, 0 compiler warnings.

## 2026-12-02 — Session 3 (cont.): P5.3 Verified (Single-File Portable Bundles `taut bundle export` / `import`)

- **What we built in P5.3**:
  - **Zero-dep POSIX `ustar` `.tar` engine ([`src/bundle.rs`](src/bundle.rs))**: Added `export_bundle_tar` (pre-verifies bundle, streams sorted entries with normalized `uid`/`gid`/`mtime=0` for byte-for-byte reproducible exports, atomic temp-file rename, standard Linux `tar -tf` compatible) and `import_bundle_tar` (validates tar checksums, blocks symlinks/hardlinks/special files, path traversal, duplicate entries, and unlisted smuggled files; verifies full Merkle & per-file SHA-256 + optional `--expect sha256:<hex>` in a guarded staging dir before atomic store commit/deduplication).
  - **CLI ([`src/main.rs`](src/main.rs))**: Added `taut bundle export <sha256:<hex>|dir> [--out <file.tar>] [--store <dir>]`, `taut bundle import <file.tar> [--store <dir>] [--expect <sha256:<hex>>]`, plus `taut bundle list|verify` aliases.
- **Cryptographic Poka-Yoke catch during P5.3**: Tamper-testing an exported `.tar` revealed that hashing only `manifest.files` in `bundle_sha256` left `manifest.card` metadata (`args:`, `verify_card:`, `verify_expect:`, resource budgets) unbound — meaning two packs of the same binary with different `--args` could collide and a tampered `manifest.card` inside a `.tar` could pass `--expect`. Upgraded `BundleManifest::compute_digest()` to hash the entire canonical manifest body (all metadata + sorted per-file SHA-256 table), closing both holes cleanly.
- **Anti-tar-bomb hardening (P5.3 follow-up)**: Added explicit [`ImportLimits`](src/bundle.rs) (`DEFAULT_MAX_TAR_ENTRIES = 1024`, `DEFAULT_MAX_MANIFEST_BYTES = 1 MiB`, `DEFAULT_MAX_BUNDLE_BYTES = 512 MiB`, optional `--max-bytes <size>` CLI override), regular-file archive check, non-zero directory size rejection, and O(1) `size > remaining_archive_bytes` rejection before creating any staging file. Verified all 4 bomb vectors leave zero staging residue.
- **Test suite**: 66/66 passing (32 unit + 34 real-process integration tests including [`tests/p5_3_bundle_export_import.rs`](tests/p5_3_bundle_export_import.rs)), 0 external crates, 0 compiler warnings.

## 2026-12-02 — Session 3 (cont.): P5.4 Verified — Phase 5 Complete (Calm Telemetry & Diagnostics Polish)

- **What we built in P5.4**:
  - **Per-node CPU accounting ([`src/freezer.rs`](src/freezer.rs), [`src/linux.rs`](src/linux.rs), [`src/supervisor/control_plane.rs`](src/supervisor/control_plane.rs), [`src/top.rs`](src/top.rs))**: Added `ProcessController::cpu_usage_usec` reading `cpu.stat` (`usage_usec`) on `cgroup-v2` with automatic `/proc/<pid>/stat` (`utime + stime`, `sysconf(_SC_CLK_TCK)`) fallback for non-cgroup/sandboxed runs; surfaced `cpu_usage_usec:` in `STATUS` & `INSPECT` and formatted `CPU` column + aggregated `CPU:` footprint in `taut top`.
  - **Richer `taut verify` diagnostics ([`src/verify.rs`](src/verify.rs))**: Surfaced plain-language `permissions:` on every node card, captured per-node supervisor `faults:`, and added actionable plain-English `hint:` diagnostics for Landlock/stripped-`rw_path`, `seccomp-bpf`, `pulls:` denial, missing executables, and SHA-256/bundle mismatches.
- **Phase 5 milestone**: All 4 Phase 5 slices (`P5.1` Composable `.canvas` `include:` + smart `taut_shim`/`exec:` + `taut init`, `P5.2` Safe Reload Preview / Plain-Language Capability Diff / One-Step Undo, `P5.3` Portable `.tar` Bundle Export/Import + Anti-Tar-Bomb Guards + Full Manifest Digest Binding, `P5.4` Per-Node CPU Telemetry & Rich Verify Diagnostics) completed — **67/67 tests passing** (32 unit + 35 real-process integration tests including [`tests/p5_4_telemetry_and_verify_diagnostics.rs`](tests/p5_4_telemetry_and_verify_diagnostics.rs)), **0 external crates**, **0 compiler warnings**.

## 2026-12-02 — Session 3 (cont.): Phase 6 Kickoff & P6.1 Verified (Fast Real-Repo Snapshots & Hardlink-CoW Deduplication)

- **What we built in P6.1**:
  - **Declarative `snapshot_exclude:` ([`src/canvas.rs`](src/canvas.rs), [`src/diff.rs`](src/diff.rs), [`src/supervisor/control_plane.rs`](src/supervisor/control_plane.rs))**: Supports comma/whitespace-separated names or clean relative paths (e.g. `snapshot_exclude: target, node_modules, .git`), rejects absolute/`..` traversal patterns statically, and surfaces in `INSPECT` and `diff`.
  - **Exclude-preserving + Hardlink-deduplicated [`SnapshotStore`](src/snapshot.rs)**: `create_with_excludes` skips excluded trees and deduplicates unchanged files against the preceding snapshot via streaming byte-equality check + `fs::hard_link` (with graceful `fs::copy` fallback and `dedup_hardlinks` accounting in `meta.card` & `SNAPSHOT` output); `restore_with_excludes` always restores via independent `fs::copy` (never hardlinking live `state_dir` to immutable snapshots) while preserving excluded trees in-place via O(1) `fs::rename` (with full rollback if swap fails). Wired across `create_snapshot`, `restore_snapshot`, `tx_begin_group`, `tx_commit_group`, `tx_rollback_group`, and `taut replay`.
- **Test suite**: 69/69 passing (33 unit + 36 real-process integration tests including [`tests/p6_1_repo_snapshots_and_dedup.rs`](tests/p6_1_repo_snapshots_and_dedup.rs)), 0 external crates, 0 compiler warnings.

## 2026-12-02 — Session 3 (cont.): P6.2 Verified (`taut doctor` & Guided Poka-Yoke `taut add`)

- **What we built in P6.2**:
  - **Host readiness audit ([`src/doctor.rs`](src/doctor.rs), `taut doctor [--sock <path>] [--store <dir>]`)**: Non-destructive 7-check plain-English audit covering Landlock ABI, `seccomp-bpf`, rootless cgroup v2 delegation (`Delegate=yes`), companion binaries (`taut_shim`, `taut_mcp`), bundle store, live daemon/socket permissions (`0600`), and `systemd --user` service status, with concrete one-line fix tips.
  - **Guided Poka-Yoke `taut add` ([`src/doctor.rs`](src/doctor.rs), [`src/main.rs`](src/main.rs))**: Appends a minimal, jargon-free node card (`--exec` / `--cmd` / `--bundle`, plus optional budgets, `--snapshot-exclude`, `--verify-card`/`--verify-expect`) in a sibling temp file, validates full composed Canvas (`include:`-aware duplicate rejection), prints plain-language permission & escalation diff, runs zero-residue `taut verify --node <name>`, and only atomically commits `.canvas` when verification succeeds (`--dry-run` and `--no-verify` supported).
- **Test suite**: 72/72 passing (35 unit + 37 real-process integration tests including [`tests/p6_2_doctor_and_add.rs`](tests/p6_2_doctor_and_add.rs)), 0 external crates, 0 compiler warnings.

## 2026-12-02 — Session 3 (cont.): P6.3 Verified (Reusable Starter Kits & Daily-Driver Polish)

- **What we built in P6.3**:
  - **Verified starter kits (`examples/kits/`)**: Added [`dev-basics.canvas`](examples/kits/dev-basics.canvas) (`shell-sandbox`, `notes-store`), [`python-kit.canvas`](examples/kits/python-kit.canvas) (`py-tools` with `snapshot_exclude: __pycache__, .venv`), and [`repo-sandbox.canvas`](examples/kits/repo-sandbox.canvas) (`repo-work` with `snapshot_exclude: target, node_modules, .git, __pycache__`), composed into the 5-line [`examples/composed-workspace.canvas`](examples/composed-workspace.canvas) while keeping [`examples/dev-workspace.canvas`](examples/dev-workspace.canvas) self-contained for single-file copying.
  - **Daily-driver guide ([`docs/daily-driver.md`](docs/daily-driver.md))**: Updated end-to-end covering `cargo install --path .`, `taut doctor`, `taut init`, `taut add`, composable kits, `taut reload --dry-run`/`--undo`, `snapshot_exclude` repo transactions, `taut bundle export`/`import`, and `taut_mcp`.
- **Test suite**: 73/73 passing (35 unit + 38 real-process integration tests including [`tests/p6_3_starter_kits.rs`](tests/p6_3_starter_kits.rs)), 0 external crates, 0 compiler warnings.
- **Architectural boundary settled (UI decoupled)**: Decided to keep graphical/interactive UI out of `taut` core and build it as a separate project talking to Taut's owner-only (`0600`) `AF_UNIX` `SOCK_SEQPACKET` control socket (`STATUS`, `GRAPH`, `INSPECT`, `WATCH`, `DIFF`, `PIN`/`UNPIN`, `RELOAD_UNDO`, `ANDON_*`), preserving Taut core's zero-dependency simplicity budget.

## 2026-12-02 — Session 3 (cont.): Control Protocol Spec & P6.4 Verified (Kanban Approval / Review Gate)

- **Protocol contract documented**: Added [`docs/control-protocol.md`](docs/control-protocol.md) specifying the `AF_UNIX` `SOCK_SEQPACKET` control plane, card format, `WATCH` streaming pattern, and every command for external UI projects.
- **What we built in P6.4**:
  - **Non-blocking Kanban review queue ([`src/supervisor/mod.rs`](src/supervisor/mod.rs), [`control_plane.rs`](src/supervisor/control_plane.rs), [`src/top.rs`](src/top.rs))**: Added `ReviewItem` (`reload` and `decision` proposals), `REVIEWS`/`REVIEW <id>`/`PROPOSE_RELOAD`/`PROPOSE_DECISION`/`APPROVE`/`REJECT`, `ReviewProposed`/`ReviewResolved` events over `WATCH` + journal, `pending_reviews:` in `STATUS`, and calm `REVIEWS: N` badge in `taut top` when pending items exist.
  - **TOCTOU Poka-Yoke**: `propose_reload` parses, validates, and snapshots the exact `Canvas` struct + plain-language diff at proposal time — modifying the `.canvas` file on disk afterwards cannot smuggle unreviewed escalations (`sandbox: off`, `allow_tcp: true`) when the human runs `taut approve <id>`.
  - **Human-only approval boundary**: [`taut_mcp`](src/bin/taut_mcp.rs) exposes `taut_propose_reload`, `taut_propose_decision`, and `taut_reviews` (now 28 tools) while strictly withholding `approve`/`reject` alongside `andon-clear`.
- **Scope Kaizen**: Dropped persistent daemon reload history as unnecessary *muda* (`.canvas` files live in git), and queued **P6.5 OpenSSH-signed bundles (`ssh-keygen -Y`)** next.
- **Test suite**: 74/74 passing (35 unit + 39 real-process integration tests including [`tests/p6_4_kanban_review_gate.rs`](tests/p6_4_kanban_review_gate.rs)), 0 external crates, 0 compiler warnings.

## 2026-12-02 — Session 3 (cont.): P6.5 Verified — Phase 6 Complete (OpenSSH-Signed Portable Bundles)

- **What we built in P6.5**:
  - **OpenSSH `SSHSIG` bundle signing & verification ([`src/bundle.rs`](src/bundle.rs))**: Delegated signing (`ssh-keygen -Y sign` via stdin->stdout + atomic temp-file rename) and verification (`ssh-keygen -Y find-principals` + `-Y verify`) in dedicated namespace `taut-bundle` (`<archive>.sig` sidecars), achieving full asymmetric trust with zero hand-rolled cryptography and zero external crates.
  - **Pre-extraction CLI gating ([`src/main.rs`](src/main.rs))**: Added `taut bundle sign`, `taut bundle verify-sig`, `--sign-key` on `taut bundle export`, and `--allowed-signers`/`--sig`/`--signer` on `taut bundle import` verifying signatures BEFORE reading or unpacking any `.tar` bytes (zero store residue on untrusted/tampered/wrong-namespace archives).
- **Phase 6 milestone**: All 5 Phase 6 slices (`P6.1` Fast Real-Repo Snapshots `snapshot_exclude` + hardlink deduplication, `P6.2` `taut doctor` & Poka-Yoke `taut add`, `P6.3` Reusable Starter Kits & Daily-Driver Guide, `P6.4` Human-in-the-Loop Kanban Approval/Review Gate + `docs/control-protocol.md`, `P6.5` OpenSSH-Signed Portable Bundles) completed — **75/75 tests passing** (35 unit + 40 real-process integration tests including [`tests/p6_5_openssh_signed_bundles.rs`](tests/p6_5_openssh_signed_bundles.rs)), **0 external crates**, **0 compiler warnings**.

## 2026-12-02 — Real-Host Bugfix: Non-Delegated Terminal Scopes (`controllers=[]`)

- **Real-host catch on Ubuntu 26.04 (`ptyxis-spawn-*.scope`)**: Running `taut verify ~/workspace.canvas` directly inside a GNOME `ptyxis` shell selected `cgroup-v2` (user-owned scope where `mkdir` succeeds) with `controllers=[]` (no `Delegate=yes`). `CgroupV2Controller::attach` previously wrote `memory.max` / `pids.max` / `cpu.max` unconditionally; on Linux cgroupfs, `fs::write` (`O_CREAT`) on a nonexistent controller file fails with bare `EACCES (os error 13)`, which `taut verify` then misattributed to Landlock.
- **Fixes ([`src/freezer.rs`](src/freezer.rs), [`src/supervisor/mod.rs`](src/supervisor/mod.rs), [`src/verify.rs`](src/verify.rs), [`src/main.rs`](src/main.rs))**:
  - Gated `memory.max`, `pids.max`, and `cpu.max` writes in `CgroupV2Controller::attach` on `has_controller("memory"|"pids"|"cpu")` so `controllers=[]` scopes still attach `cgroup.procs` and enforce real `cgroup.freeze`/`cgroup.kill` cleanly.
  - Tightened `probe_cgroup_root` to verify write permission on parent/child `cgroup.procs` and `cgroup.freeze` when present on kernel cgroupfs, and annotated all cgroupfs `mkdir`/`write` errors with the exact failing path.
  - Reaped and cleaned up freshly spawned children if `controller.attach` fails (no leaked orphans), prioritized `"cgroup"` hints before Landlock in `diagnose_verify_hint`, and clarified the `controllers=[]` startup message.
- **Test suite**: 76/76 passing (36 unit including `cgroup_v2_skips_undelegated_controllers_when_empty` + 40 real-process integration tests), 0 external crates, 0 compiler warnings.

## 2026-12-02 — Real-Host UX & Landlock Port/Exec Primitives (`taut_mcp` Instructions, `exec_path:`, `tcp_bind:`/`tcp_connect:`)

- **Real-host feedback from live `agy` + `taut_mcp` dogfooding**:
  - **Self-describing MCP**: `taut_mcp` previously returned no `instructions` in `initialize` (so lazy-loaded `agy` sessions saw only 28 bare tool names) and used insider jargon in tool descriptions. Added plain-English `instructions` in [`src/bin/taut_mcp.rs`](src/bin/taut_mcp.rs) and self-guiding tool descriptions pointing unfamiliar agents to `taut_status` -> `taut_inspect` -> `taut_step`.
  - **Node/Vite + Python/FastAPI `.venv` confinement**: Running real web apps without `sandbox: off` or wide-open `allow_tcp: true` needed two Linux Landlock ABI 4+ primitives:
    1. `exec_path:` (repeatable, `~/`-expanded) granting read+execute (`FS_EXECUTE`) to non-`/usr` runtimes (`.venv` C extensions, `node_modules/.bin`, `~/.nvm/...`) while keeping writes blocked.
    2. `tcp_bind:` / `tcp_connect:` using kernel `LANDLOCK_RULE_NET_PORT` ([`src/landlock.rs`](src/landlock.rs), [`src/canvas.rs`](src/canvas.rs), [`src/diff.rs`](src/diff.rs), [`src/supervisor/`](src/supervisor/mod.rs)) so localhost dev servers bind/proxy only declared ports while outbound internet (80/443) stays blocked at the kernel boundary.
  - **Project-scoped setup guide**: Added [`docs/project-canvas-setup.md`](docs/project-canvas-setup.md) documenting workspace-local `.agents/plugins/taut-<project>/` scoping and comparing in-repo `app.canvas` vs. separated approved `~/.config/taut/<project>.canvas`.
- **Test suite**: 78/78 passing (37 unit + 41 real-process integration tests including [`tests/p6_6_exec_path_and_net_ports.rs`](tests/p6_6_exec_path_and_net_ports.rs)), 0 external crates, 0 compiler warnings.

## 2026-12-02 — Real-Host Bugfix: `state_dir:` Tilde Expansion & `taut_shim daemon --pull`

- **Real-host catches on `taut-fairbusiness`**:
  1. `state_dir:` in [`src/canvas.rs`](src/canvas.rs) previously used raw `PathBuf::from(val)` instead of `expand_tilde_path(val)?` (unlike `ro_path`/`rw_path`/`exec_path`), causing `state_dir: ~/.local/state/...` under a systemd `WorkingDirectory=~/.config/taut` to create a literal `~/.config/taut/~/.local/state/...` directory instead of using the real `$HOME/.local/state/...` database.
  2. `taut_shim daemon` previously had no mechanism to pull declared upstream dependencies, so `pulls: api` on `web` only acted as an ACL whitelist and `taut pin web` never woke `api`.
- **Fixes ([`src/canvas.rs`](src/canvas.rs), [`src/client.rs`](src/client.rs), [`src/bin/taut_shim.rs`](src/bin/taut_shim.rs), [`docs/project-canvas-setup.md`](docs/project-canvas-setup.md))**:
  - Wired `state_dir:` through `expand_tilde_path(val)?` (supporting both `~/...` and exact `~`).
  - Added repeatable/comma-separated `--pull <node>` to `taut_shim daemon` so wrapped servers acquire and hold kernel capability leases on upstream nodes (`taut pin web` automatically wakes `api`; `taut unpin web` releases the lease so `api` freezes/stops after cooldown; `STATUS` surfaces `pulled: ...`), and deferred `QUIESCE_ACK` until after the wrapped child stops cleanly.
  - Added `pending_events` buffering in [`TautClient`](src/client.rs) so `ACCEPT`/`QUIESCE` packets already queued on `TAUT_CTRL_FD` ahead of a `PULL`/`ANDON` reply (e.g., cold-start `taut call` / `taut verify`) are never lost or misread.
- **Test suite**: All unit & integration tests passing (39 unit + 42 integration including `state_dir_expands_tilde_like_other_paths` and `shim_daemon_pull_wakes_and_releases_upstream_dependency_and_verifies`), 0 external crates, 0 compiler warnings.
