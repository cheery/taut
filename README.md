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

**Phase 1 Complete — All 5 Lean Pillars Implemented & Verified (22/22 Tests, Zero External Crates).**
Rootless Rust Canvas Supervisor with `cgroup v2` freeze/thaw, Landlock ABI 8 state & TCP confinement, live `SOCK_SEQPACKET` control plane & hot reload, freeze-consistent transactional snapshots & Kaizen journal, multi-hop DAG cycle guard & Reactor levels, Andon Cord stop-the-line halts, and Kanban root WIP limits. See [`KANBAN.md`](KANBAN.md) for Phase 2 candidates and [`docs/decisions/`](docs/decisions/README.md) for founding ADRs.

### Quick Demo

```bash
cargo test
cargo build

# Terminal 1 — 3-hop DAG (entry -> relay -> store) with real rootless cgroup.freeze + Landlock ABI 8:
systemd-run --user --scope -p Delegate=yes -- \
  ./target/debug/taut daemon examples/chain.canvas \
  --sock /tmp/taut-chain.sock --log /tmp/taut-kaizen.log --snapshots /tmp/taut-snaps --max-pinned 1

# Terminal 2 — Control the live Canvas (pull, inspect DAG, transact, Andon halt/clear, WIP):
./target/debug/taut pin entry --sock /tmp/taut-chain.sock
./target/debug/taut graph --sock /tmp/taut-chain.sock
./target/debug/taut andon-pull "manual-check" --sock /tmp/taut-chain.sock
./target/debug/taut status --sock /tmp/taut-chain.sock
./target/debug/taut andon-clear --sock /tmp/taut-chain.sock
./target/debug/taut unpin entry --sock /tmp/taut-chain.sock
./target/debug/taut journal /tmp/taut-kaizen.log
./target/debug/taut shutdown --sock /tmp/taut-chain.sock
```

## Repository Map

Every file in this repository exists for a single purpose (no slack, no duplicate truth):

- [`AGENTS.md`](AGENTS.md) — Operating standard and session-handoff protocol for contributors/agents.
- [`KANBAN.md`](KANBAN.md) — Active pull board (WIP limit = 1) and Andon blockers.
- [`KAIZEN.md`](KAIZEN.md) — Cross-session learning log (verified facts, dead ends, standard updates).
- [`docs/decisions/`](docs/decisions/README.md) — Architecture Decision Records (ADRs), created only when a real decision is settled.
- [`docs/origin.md`](docs/origin.md) — Preserved founding note (Finnish).
