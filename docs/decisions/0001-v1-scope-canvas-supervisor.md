# 0001: v1 Scope — Rootless Canvas Supervisor in Rust

- **Status**: Accepted
- **Date**: 2026-12-01

## Context

The founding vision spans two major subsystems: (1) a transactional Poka-Yoke/Kaizen agent execution layer and (2) a pull-based Canvas process supervisor, alongside immutable tool packaging (OSTree/Nix/OCI), structured IPC, and an eventual Lingua Franca Reactor model. Building everything at once violates Lean WIP limits and risks speculative over-engineering.

Target development host: Ubuntu Linux.

## Decision

1. **First Vertical Slice**: Start with the **pull-based Canvas Supervisor** (declarative root graph, capability/fd-based activation, transitive pull, and `cgroup.freeze` hysteresis).
2. **Privilege Model**: **Strictly rootless** (normal Linux user). No root daemon requirement in v1.
3. **Component Target**: Target **Taut-native structured components** first, rather than retrofitting legacy unmodified Unix daemons.
4. **Implementation Language**: **Rust**.
5. **AI Runtime Boundary**: Taut is the **execution environment/runtime**. AI agent harnesses, UIs, and LLM servers (e.g., `llama.cpp`) live outside Taut core as separate projects or components running *on top of* Taut.
6. **Long-Term Execution Model**: Align the supervisor's graph semantics with **Lingua Franca's deterministic Reactor model** (explicit dependencies, deterministic reactions, logical-time compatibility) as a north star, without overbuilding Reactor internals in v1.
7. **Deliberately Deferred (Anti-Muda)**:
   - **Immutable tool packaging** (Nix vs. OSTree vs. OCI) stays open until v1 runs real components; keep component spawning behind a clean artifact/executable descriptor.
   - **Final IPC wire format** stays open until component messaging matters. Human/LLM-readable structured text cards (potentially framed via Unix `SOCK_SEQPACKET` alongside `SCM_RIGHTS` fd passing) are a leading candidate to test later.

## Consequences

- **Easier**: Clean capability-fd lifecycle without legacy daemon proxy hacks; single-focus v1 slice; Rust type safety enforces state-machine invariants (*Poka-Yoke*).
- **Harder**: Strictly rootless execution on Ubuntu must respect host constraints (systemd user cgroup v2 delegation, Ubuntu AppArmor userns policies, Landlock ABI) — all must be verified via a host capability probe before coding.
- **Assumptions**: Ubuntu host provides delegated cgroup v2 user slices (or equivalent) and Landlock support.

## Reversibility

High for deferred choices (packaging, IPC format). Medium for language and privilege model; choosing rootless first keeps the architecture cleaner and easier to relax later than the reverse.
