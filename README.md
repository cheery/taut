# Taut

**A Lean-philosophy inspired Linux environment designed for human + AI collaboration.**

Traditional Unix was designed in the 1970s around mutable global state and unstructured text streams. For AI agents, that creates waste (*muda*): hidden state, fragile side effects, and guesswork.

Taut inverts those defaults using Linux kernel primitives directly:

| Lean Principle | Taut Mechanism |
| --- | --- |
| **Poka-Yoke** (Mistake-proofing) | Read-only base + ephemeral CoW/OverlayFS step layers + Landlock sandboxing. Failed steps discard at zero cost; successful ones commit atomically. |
| **Andon** (Stop the line) | Immediate halt and human escalation on anomalies or invariant violations. |
| **Kanban** (WIP limits) | Bounded work-in-progress so humans review coherent increments instead of drowning in output. |
| **Pull / JIT** (Demand-driven) | **Canvas** as declarative GC root + capability-based (fd/socket) process activation and hysteresis (`cgroup.freeze`). Nothing runs unless pulled. |
| **Kaizen** (Continuous improvement) | Event-sourced session log (inputs, tool results, snapshot IDs) enabling deterministic time-travel replay of failed steps. |

Taut starts as a lightweight user-space supervisor daemon on standard Linux rather than a custom distribution.

## Status

**Phases 1–6 Complete — 78/78 Tests, Zero External Crates.**
Rootless Rust Canvas Supervisor with composable `.canvas` files (`include:`, `exec:` shorthand, `taut init`, `taut doctor`, Poka-Yoke `taut add`, reusable `examples/kits/`), `cgroup v2` freeze/thaw, resource budgets & live CPU/memory telemetry (`memory_max`, `pids_max`, `cpu_max`, `cpu.stat`, OOM→Andon), Landlock ABI 8 + static `seccomp-bpf` (`baseline` & strict `pure` profiles) + default-deny `pulls` + SHA-256 binary pinning & OpenSSH-signed portable **Taut Bundles** (`taut pack`, `taut bundle export|sign|verify-sig|import|list|verify` with anti-tar-bomb guards & full manifest digest binding), typed Reactor port/card contracts, per-node `stderr` ring-buffer & zero-silent-errors fault surfacing, live `SOCK_SEQPACKET` control plane ([`docs/control-protocol.md`](docs/control-protocol.md): `status`, `graph`, `inspect`, `top`, `diff`, `reviews`/`approve`/`reject`, `faults`, `logs`, `call`, `react`, `watch`, `reload --dry-run/--undo`, `session`, `checkpoint`), fast `snapshot_exclude` + hardlink-deduplicated single- & multi-node subgraph transactions, `QUIESCE` session resume, zero-residue `taut verify` with plain-language permissions & hints, automated Kaizen `taut replay`, rootless `systemd --user` integration (`taut service`), reusable `taut_shim` adapter, and 28-tool `taut_mcp` stdio MCP bridge (with human-only `approve`/`reject`/`andon-clear`). See [`KANBAN.md`](KANBAN.md), [`docs/daily-driver.md`](docs/daily-driver.md), and [`docs/decisions/`](docs/decisions/README.md).

### Quick Demos

```bash
cargo test
cargo build

# 1. Deterministic 4-process Lingua Franca Diamond Reactor with real rootless cgroup v2 + Landlock:
systemd-run --user --scope -p Delegate=yes -- \
  ./target/debug/taut daemon examples/diamond.canvas --sock /tmp/taut-diamond.sock
./target/debug/taut react 0,0 until=10 source.x=10 --sock /tmp/taut-diamond.sock
./target/debug/taut shutdown --sock /tmp/taut-diamond.sock

# 2. Transactional Sandboxed Shell + MCP bridge (`taut_mcp`) for Antigravity (`agy`):
systemd-run --user --scope -p Delegate=yes -- \
  ./target/debug/taut daemon examples/shim.canvas \
  --sock /tmp/taut-shim.sock --log /tmp/taut-shim.log --snapshots /tmp/taut-shim-snaps
#    MCP config -> command: "/home/henri/taut/target/debug/taut_mcp", args: ["--sock", "/tmp/taut-shim.sock"]
```

## Repository Map

Every file in this repository exists for a single purpose (no slack, no duplicate truth):

- [`AGENTS.md`](AGENTS.md) — Operating standard and session-handoff protocol for contributors/agents.
- [`KANBAN.md`](KANBAN.md) — Active pull board (WIP limit = 1) and Andon blockers.
- [`KAIZEN.md`](KAIZEN.md) — Cross-session learning log (verified facts, dead ends, standard updates).
- [`docs/principles.md`](docs/principles.md) — Founding product principles, honest current status, and quality goals.
- [`docs/daily-driver.md`](docs/daily-driver.md) — Setup guide for running Taut daily via `systemd --user` (`Delegate=yes`) and `taut_mcp`.
- [`docs/project-canvas-setup.md`](docs/project-canvas-setup.md) — Step-by-step guide (for humans and `agy`) to set up a project-scoped Web App Canvas (`exec_path:`, port-scoped `tcp_bind:`/`tcp_connect:`, workspace-local `.agents/plugins/`, and separated approved `.canvas` option).
- [`docs/control-protocol.md`](docs/control-protocol.md) — Stable `AF_UNIX` `SOCK_SEQPACKET` control plane protocol for external UIs and tooling.
- [`docs/decisions/`](docs/decisions/README.md) — Architecture Decision Records (ADRs), created only when a real decision is settled.
- [`docs/origin.md`](docs/origin.md) — Preserved founding note (Finnish).
