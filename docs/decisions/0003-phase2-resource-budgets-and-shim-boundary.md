# 0003: Phase 2 Direction — Track A→B (Hardened OS Core into Real-World Pull)

- **Status**: Accepted
- **Date**: 2026-12-01

## Context

Phase 1 proved all five founding Lean pillars (Pull/Canvas GC + Hysteresis, Poka-Yoke Landlock + Transactions, Kaizen Journal + Time-Travel, Andon Cord, Kanban WIP Limits) in zero-dependency Rust on Linux 7.0 (`22/22` tests + live rootless `cgroup v2` verification on Ubuntu 26.04).

To transition from proof-of-concept spikes to running real workloads (such as `llama.cpp`, build tools, or an external AI agent harness) without diluting the supervisor's clean Taut-native design, we evaluated three Phase 2 tracks:
- **Track A (Hardened OS Core)**: Rootless `cgroup v2` resource budgets + OOM→Andon, reusable `taut-shim` adapter for unmodified Linux binaries, multi-node subgraph transactions.
- **Track B (Real AI / Tool Usability)**: Pull-activated real workloads (e.g., `llama-server`) and an external MCP/agent bridge on top of Taut's control socket.
- **Track C (Lingua Franca Reactor Depth)**: Explicit `in:`/`out:` ports, superdense logical timestamps `(t, m)`, and deterministic diamond coordination.

## Decision

Execute **Track A → Track B** sequentially (WIP = 1):

1. **P2.1 — Rootless cgroup v2 Resource Budgets & OOM→Andon**: Enforce declarative `memory_max`, `pids_max`, and `cpu_max` per node by migrating the supervisor into a sibling `taut-supervisor/` leaf cgroup (satisfying Linux's "no internal processes" rule), enabling `+cpu +memory +pids`, and wiring `memory.events` (`oom_kill`) directly to Andon.
2. **P2.2 — `taut-shim` Adapter Component**: Keep Taut core strictly Taut-native (`TAUT_CTRL_FD`), and build a separate reusable `taut-shim` component that wraps unmodified Linux binaries (daemons or one-shot tools) so they inherit Pull activation, `cgroup.freeze`, resource budgets, Landlock, Andon, and Kanban WIP limits with zero supervisor bloat.
3. **P2.3+ — Real-World Pull Workload / Agent Bridge**: Dogfood Taut on real tools / `llama.cpp` / agent workflows before committing to Track C's logical-time Reactor wire format.

## Consequences

- **Easier**: Real safety against runaway memory/CPU/fork-bombs on the host; clean separation between pure Taut core and legacy binary adaptation; faster path to real daily dogfooding.
- **Harder**: Requires careful cgroup v2 hierarchy management under delegated `systemd --user` scopes.
- **Deferred**: Logical-time Reactor ports (Track C) and immutable tool packaging (Nix/OCI) remain deliberately open until real workloads clarify their exact requirements.

## Reversibility

High — each Phase 2 slice is additive and preserves the clean zero-dependency supervisor core.
