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

**Phase 2 (Track A→B) Core Complete — 28/28 Tests, Zero External Crates.**
Rootless Rust Canvas Supervisor with `cgroup v2` freeze/thaw & resource budgets (`memory_max`, `pids_max`, `cpu_max`, OOM→Andon), Landlock ABI 8 state & TCP confinement, live `SOCK_SEQPACKET` control plane (`taut call`, `watch`, `reload`, `graph`), freeze-consistent transactional snapshots & Kaizen journal, multi-hop DAG cycle guard & Reactor levels, Andon Cord, Kanban root WIP limits, reusable `taut_shim` adapter for unmodified Linux binaries, and `taut_mcp` stdio MCP bridge for AI agents (`agy`, etc.). See [`KANBAN.md`](KANBAN.md) and [`docs/decisions/`](docs/decisions/README.md).

### Quick Demo — AI Agent / MCP + Transactional Sandboxed Shell

```bash
cargo test
cargo build

# 1. Start live Canvas daemon with real rootless cgroup v2 + Landlock ABI 8:
systemd-run --user --scope -p Delegate=yes -- \
  ./target/debug/taut daemon examples/shim.canvas \
  --sock /tmp/taut-shim.sock --log /tmp/taut-shim.log --snapshots /tmp/taut-shim-snaps

# 2. Plug `taut_mcp` into Antigravity (`agy`) or any MCP client:
#    command: "/home/henri/taut/target/debug/taut_mcp"
#    args:    ["--sock", "/tmp/taut-shim.sock"]
#
#    Available MCP tools include `taut_step` (atomic TX_BEGIN -> exec -> auto commit/rollback),
#    `taut_call`, `taut_status`, `taut_graph`, `taut_snapshot`/`restore`, and `taut_andon_pull`
#    (while `taut andon-clear` stays human-only on the host CLI).
```

## Repository Map

Every file in this repository exists for a single purpose (no slack, no duplicate truth):

- [`AGENTS.md`](AGENTS.md) — Operating standard and session-handoff protocol for contributors/agents.
- [`KANBAN.md`](KANBAN.md) — Active pull board (WIP limit = 1) and Andon blockers.
- [`KAIZEN.md`](KAIZEN.md) — Cross-session learning log (verified facts, dead ends, standard updates).
- [`docs/decisions/`](docs/decisions/README.md) — Architecture Decision Records (ADRs), created only when a real decision is settled.
- [`docs/origin.md`](docs/origin.md) — Preserved founding note (Finnish).
