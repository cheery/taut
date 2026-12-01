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

**Phase 2 (Track A→B) In Progress — 26/26 Tests, Zero External Crates.**
Rootless Rust Canvas Supervisor with `cgroup v2` freeze/thaw & resource budgets (`memory_max`, `pids_max`, `cpu_max`, OOM→Andon), Landlock ABI 8 state & TCP confinement, live `SOCK_SEQPACKET` control plane (`taut call`, `watch`, `reload`, `graph`), freeze-consistent transactional snapshots & Kaizen journal, multi-hop DAG cycle guard & Reactor levels, Andon Cord, Kanban root WIP limits, and reusable `taut_shim` adapter for unmodified Linux binaries. See [`KANBAN.md`](KANBAN.md) and [`docs/decisions/`](docs/decisions/README.md).

### Quick Demo — Transactional Sandboxed Shell via `taut_shim` + `taut call`

```bash
cargo test
cargo build

# Terminal 1 — Start live Canvas daemon with real rootless cgroup v2 + Landlock ABI 8:
systemd-run --user --scope -p Delegate=yes -- \
  ./target/debug/taut daemon examples/shim.canvas \
  --sock /tmp/taut-shim.sock --log /tmp/taut-shim.log --snapshots /tmp/taut-shim-snaps

# Terminal 2 — Run unmodified /bin/sh inside Landlock + Poka-Yoke TX rollback:
./target/debug/taut tx-begin sh-tool --sock /tmp/taut-shim.sock
./target/debug/taut call sh-tool "echo hello > note.txt && cat note.txt" --sock /tmp/taut-shim.sock
./target/debug/taut call sh-tool "echo hack > /tmp/should-fail.txt" --sock /tmp/taut-shim.sock
./target/debug/taut tx-rollback sh-tool --sock /tmp/taut-shim.sock
./target/debug/taut call sh-tool "ls -la" --sock /tmp/taut-shim.sock
./target/debug/taut shutdown --sock /tmp/taut-shim.sock
```

## Repository Map

Every file in this repository exists for a single purpose (no slack, no duplicate truth):

- [`AGENTS.md`](AGENTS.md) — Operating standard and session-handoff protocol for contributors/agents.
- [`KANBAN.md`](KANBAN.md) — Active pull board (WIP limit = 1) and Andon blockers.
- [`KAIZEN.md`](KAIZEN.md) — Cross-session learning log (verified facts, dead ends, standard updates).
- [`docs/decisions/`](docs/decisions/README.md) — Architecture Decision Records (ADRs), created only when a real decision is settled.
- [`docs/origin.md`](docs/origin.md) — Preserved founding note (Finnish).
