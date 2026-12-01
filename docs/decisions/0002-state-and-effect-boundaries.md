# 0002: Explicit State and Effect Boundaries

- **Status**: Proposed (Accepted as working design; to be validated in Spike 1+)
- **Date**: 2026-12-01

## Context

In a pull-based Canvas supervisor, processes start on demand and freeze/stop when no longer pulled. Later, Taut will also support transactional execution (Poka-Yoke rollback) and deterministic replay (Kaizen). Stateful services create a classic gap: if a component mutates hidden state on disk or talks to external systems, stopping a process or rolling back a workspace layer leaves inconsistent or unrecoverable state behind.

## Decision

Separate **compute** (ephemeral, pull-driven processes) from **state** (explicit, declared capabilities) by classifying every Taut component interface into three explicit categories:

1. **Pure (Stateless)**: Holds no durable state across lifetimes. May be started, frozen, killed, restarted, or rolled back freely.
2. **Local-Stateful**: Declares named **State Capabilities** (dedicated storage handles/directories) in its Canvas manifest. Landlock confines all writes strictly to granted state handles—no hidden writes to `/var`, `$HOME`, or global paths.
   - When demand drops to zero, the *process* freezes (`cgroup.freeze`) and eventually flushes/stops, while its *state handle* remains durable at rest (zero CPU/RAM).
   - When pulled again, the new process instance re-attaches to the same state handle.
   - When transactional steps are added later, a transaction snapshots/overlays declared state handles atomically alongside workspace layers.
3. **External-Effect (Boundary)**: Interacts with the outside world (network, hardware, external APIs) that cannot be rolled back. Must be explicitly marked as an effect boundary so future transactions can gate it via policy or trigger an **Andon** stop.

## Consequences

- **Easier**: Zero hidden state (*muda* eliminated at the kernel boundary via Landlock); stateful components participate cleanly in Canvas GC without data loss; future transactional rollback and Kaizen replay have a well-defined scope; cleanly matches Reactor-model separation of deterministic local state vs. physical external I/O.
- **Harder**: Taut-native stateful components must receive state paths/handles from the supervisor rather than hardcoding filesystem locations, and must handle graceful quiesce/flush before teardown.

## Reversibility

High during Phase 0–1; becomes a foundational contract once multiple Taut-native components exist.
