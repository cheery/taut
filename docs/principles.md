# Taut Design Principles & Quality Invariants

Living north-star checklist for Taut as a Lean, AI-native Linux working environment.
Every principle below is tracked honestly against **what is verified today** and **what concrete engineering goals remain**.

---

## 1. Inspectable & Confined to Declared Interfaces and Spec
*Programs should be inspectable and strictly limited to their own declared interfaces and specification.*

- **Verified today**:
  - Landlock ABI 8 confines filesystem writes to explicit `TAUT_STATE_DIR` / `rw_path`, blocks undeclared TCP (`allow_tcp: false`), and scopes signals/abstract Unix sockets.
  - Capability pulls are **default-deny** (`PullPolicy::AllowList([])` unless explicit targets or `pulls: any` are declared); `in:`/`out:` ports support optional typed contracts (`any`/`str`/`int`/`float`/`bool`/`json`) with static wire type checking, static zero-delay cycle rejection, and runtime Reactor input/output validation (`contract_error` faults).
  - Live introspection via `STATUS`, `GRAPH`, `INSPECT <node>` (`taut inspect` / `taut_inspect` showing effective Landlock exec/ro/rw paths, seccomp, SHA-256, budgets, leases, typed ports/wires, and recent faults), `FAULTS`, `LOGS`, `SESSION`, `EVENTS`, `WATCH`, and the append-only Kaizen journal.
- **Open goals**:
  - Optional richer structured card schemas (multi-field record/enum contracts) if real daily-driver workloads need them.

## 2. Effortless Install Verification
*Testing whether a program installs and works as expected must be trivial and risk-free.*

- **Verified today**:
  - **`taut verify <canvas> [--node <name>]`** & standalone **`taut_verify`** MCP tool ([`src/verify.rs`](src/verify.rs)): runs an isolated, disposable preflight + launch/contract (`verify_card:`/`verify_expect:`) smoke test inside a temporary `state_dir`, Landlock confinement (with host `rw_path` stripped), and safe default cgroup v2 resource budgets, surfacing `stderr_tail` on failure and discarding all temporary state with `host_residue: none`.
  - Composes directly with **Content-Addressed Taut Bundles** (`taut pack` + `bundle: sha256:<hex>`): verifies full Merkle/per-file integrity and inherited smoke contracts before adopting any new bundle.
  - Taut's own 56-test suite (unit + real-process integration) runs in seconds.
- **Open goals**:
  - Optional remote/P2P bundle fetch & signature trust rings once multi-machine sharing is needed.

## 3. Secure by Design
*Security is a default architectural property, not an afterthought.*

- **Verified today**:
  - Strictly rootless (no privileged daemon); `PR_SET_NO_NEW_PRIVS` + Landlock ABI 8 + static `seccomp-bpf` profiles (`baseline` default, stricter `pure` profile blocking process spawning, socket creation, and FS mutations) enacted in `pre_exec` before `execve`; default-deny `pulls` (`none`); default-deny TCP; pinned executable SHA-256 digests (`sha256:`) and full Merkle-verified **Content-Addressed Taut Bundles** (`bundle: sha256:<hex>`); owner-only (`0600`) Unix control socket; explicit `TAUT_STATE_DIR` (no hidden state); cgroup v2 `memory.max`/`pids.max`/`cpu.max`; human-only `taut andon-clear` (withheld from `taut_mcp`).
- **Open goals**:
  - Optional bundle signing / trust policies for sharing bundles across machines.

## 4. No Central Server by Default
*Local-first architecture with no mandatory central server.*

- **Verified today**:
  - 100% local execution with zero cloud/remote dependencies; direct peer-to-peer `SOCK_SEQPACKET` data channels between components (no data-plane proxy); declarative `.canvas` file makes the entire environment portable.
- **Open goals**:
  - Preserve the **no-cloud, local-first** guarantee permanently.
  - If multi-machine Canvas sync is ever added, design it as peer-to-peer declarative Canvas replication rather than a central control server.

## 5. Resume Where You Left Off
*Programs should reopen in the exact state they were left in at shutdown.*

- **Verified today**:
  - **Canvas Session Checkpointing & Resume** (`src/session.rs`, `--session <file>`, `taut session`, `taut checkpoint`, `taut_session`, `taut_checkpoint`): atomically persists live Canvas runtime state (`pinned` roots, `wip_limit`, `snapshot.<node>` refs) in a plain UTF-8 card on clean shutdown and automatically restores it on restart.
  - **Graceful `QUIESCE` Protocol**: supervisor sends `QUIESCE <reason>` over `TAUT_CTRL_FD` before `SIGTERM`, waiting for `QUIESCE_ACK` so Taut-native components deterministically flush in-memory state to `TAUT_STATE_DIR` and exit cleanly (`status: 0`).
  - Local-Stateful components persist durable state in `TAUT_STATE_DIR` and re-attach across cold restarts; hysteresis freeze/thaw preserves full live RAM state across short idle gaps.
- **Open goals**:
  - Evaluate optional CRIU checkpoint/restore later for unmodified RAM-stateful processes.

## 6. Hard to Attack
*Minimize attack surface and contain blast radius at the kernel boundary.*

- **Verified today**:
  - Zero third-party Rust dependencies (minimal supply-chain attack surface); no listening network ports by default; rootless execution; Landlock FS/TCP/signal/abstract-socket isolation; static **`seccomp-bpf`** profiles (`baseline` default blocking non-native ABIs and 26 high-risk kernel syscalls with `EPERM`, plus stricter **`seccomp: pure`** blocking `fork`/`clone`/`socket`/`connect`/FS-mutation syscalls); **default-deny `pulls`**; **SHA-256 executable & Merkle bundle verification**; cgroup v2 OOM and fork-bomb (`pids.max`) containment.
- **Open goals**:
  - Optional mount/PID namespace isolation (where host AppArmor permits).

## 7. Designed for AI Collaboration
*Structured, transactional, bounded, and auditable for human + AI workflows.*

- **Verified today**:
  - Canonical plain-text `Card` format, Pull-only lifecycle, `taut_mcp` (23 MCP tools including atomic `taut_step` auto-commit/auto-rollback, `taut_faults`, `taut_logs`, `taut_session`, `taut_checkpoint`, standalone `taut_verify`, and safe dry-run `taut_replay`), human-only Andon clear, Kanban `max_pinned` WIP limits, timestamped Kaizen journal, Lingua Franca deterministic Reactors, and **Automated Kaizen Replay (`taut replay <journal> --canvas <file> --from <seq>`)** restoring pre-failure snapshots and re-running steps or Reactor waves with trace comparison.
- **Open goals**:
  - Expand guided agent/human workflow templates and multi-agent Canvas delegation patterns.

## 8. Zero Silent Errors
*Errors must never be swallowed; anomalies must be surfaced loudly with context.*

- **Verified today**:
  - Per-node non-blocking `stderr` ring-buffer capture (`StderrRing`, 32 lines × 512 bytes) drained deterministically before reaping, inspectable via `taut logs <node>` / `taut_logs` and embedded into `ANDON` (`stderr_tail:`) and `FAULTS` diagnostics.
  - Structured `FaultRecord` tracking and loud `STATUS` surfacing (`faults`, `last_fault`, `journal_error`, per-node `last_error` and `last_stderr`) for unexpected crashes (even when `andon_on_crash: false`), OOM kills, pull rejections, WIP limit hits, spawn/reactor errors, and supervisor I/O failures.
  - Audited and eliminated silent `let _ =` drops on supervisor journal, control socket, `chmod 0600`, and controller paths (deduplicated `SupervisorError` surfacing).
  - Andon Cord (`andon_on_crash`, `andon_on_reject`, automatic `OOM → Andon`), `taut_shim` structured `exit_code` + `stderr` cards, static Canvas validation, and enriched `taut inspect` / `taut verify` reports (per-node `permissions:`, captured `faults:`, and actionable `hint:` diagnostics).
- **Open goals**:
  - Keep auditing any new control/runtime code paths so silent error drops never creep back in.

## 9. Human-Understandable & Learnable
*A human must be able to understand, inspect, and learn the whole system without becoming hostage to a black box.*

- **Verified today**:
  - Modular, zero-dependency Rust core split into crisp single-purpose modules (`supervisor/{mod,tx,reactor,control_plane}`, `canvas`, `landlock`, `seccomp`, `sha256`, `session`, `verify`, `replay`, `systemd`); human-readable plain-text Canvas files, `Card` messages, and Kaizen journals; explicit cause-and-effect in `STATUS`, `GRAPH`, `INSPECT`, and `WATCH`; 1-page daily-driver guide ([`docs/daily-driver.md`](daily-driver.md)) and verified [`examples/dev-workspace.canvas`](../examples/dev-workspace.canvas).
- **Open goals**:
  - Protect the **core simplicity budget** as features grow, pushing complexity out into optional components (`taut_shim`, `taut_mcp`, `taut top`).

## 10. Zero Lock-in & Graceful Exit
*Users must never be trapped inside proprietary formats or opaque storage.*

- **Verified today**:
  - Every node's durable state is a plain directory (`state_dir`), Canvases and Kaizen journals are plain UTF-8 text files, and snapshots are ordinary directory trees on disk.
- **Open goals**:
  - Preserve plain, inspectable on-disk formats permanently—stopping Taut at any point must leave 100% of user data directly usable on standard Linux.

## 11. Portable Environments (Canvas = Machine)
*Reproducing or moving an environment should mean moving a declarative Canvas, not hand-configuring a host.*

- **Verified today**:
  - Declarative `.canvas` files fully describe nodes, ports, wires, Landlock bounds, resource budgets, and WIP limits.
  - **Content-Addressed Taut Bundles** ([`src/bundle.rs`](../src/bundle.rs), `taut pack`, `taut bundle export|import|list|verify`, `bundle: sha256:<digest>`): compact, zero-lock-in `store/sha256-<merkle>/` directories and deterministic single-file POSIX `.tar` archives bundling executable, optional non-core `.so` libraries (`--bundle-libs`, auto-wired via `LD_LIBRARY_PATH` + Landlock `exec_paths`), read-only `share/` assets (`TAUT_BUNDLE_DIR`), and cryptographically bound manifest metadata — verified before import and `execve` with zero userns/AppArmor friction.
- **Open goals**:
  - Optional cryptographic signatures / trust rings when sharing bundles across untrusted networks.

## 12. Calm Computing & Energy Efficiency
*Respect human attention and machine energy: zero background noise, zero runaway WIP.*

- **Verified today**:
  - Demand-driven Pull GC + `cgroup.freeze` hysteresis eliminate idle daemon sprawl; Kanban `max_pinned` prevents concurrent task overload; Andon interrupts only on genuine anomalies.
  - Event-driven `taut top` ([`src/top.rs`](../src/top.rs)): zero-busy-poll live dashboard over `WATCH` + `STATUS` surfacing Running/Frozen/Stopped footprint, aggregated cgroup memory usage, **per-node & total CPU time** (`cpu.stat` `usage_usec` / `/proc/<pid>/stat` fallback, also in `STATUS` & `taut inspect`), WIP slots, and Andon status cleanly (`--once` / `NO_COLOR` supported).
- **Open goals**:
  - Optional power/energy telemetry (e.g., RAPL) if laptop battery profiling becomes a daily-driver need.

## 13. Risk-Free Experimentation & Cheap Reversibility
*Upgrading tools, testing prompts/models, or evolving a Canvas should always be one step away from clean reversal.*

- **Verified today**:
  - Single- and multi-node `TX_BEGIN`/`TX_ROLLBACK`, named `SNAPSHOT`/`RESTORE`, atomic `taut_step`, zero-residue dry-run `taut verify`, safe-by-default dry-run `taut replay` (with opt-in `--apply`), and **safe Canvas reload preview & one-step undo** (`taut diff`, `taut reload --dry-run`, `taut reload --undo`, `taut_diff` with plain-language capability/risk summaries) make both state mutations and Canvas/bundle upgrades cheap to preview and undo.
- **Open goals**:
  - Optional persisted Canvas generation history across daemon restarts (currently in-memory per daemon session, up to 16 generations).
