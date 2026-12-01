# 0004: Phase 4 Direction — Daily-Driver UX, Core Modularity & Content-Addressed Taut Bundles

- **Status**: Accepted
- **Date**: 2026-12-01

## Context

After completing Phases 1–3 (47 passing tests, zero external crates, rootless `cgroup v2`, Landlock ABI 8, `seccomp-bpf`, SHA-256 pinning, transactions, Andon, WIP limits, Reactors, `taut_shim`, `taut_mcp`, `taut verify`, `--session` + `QUIESCE`, and `taut replay`), two strategic needs emerged:

1. **Daily-driver usability & core simplicity**: [`src/supervisor.rs`](../../src/supervisor.rs) grew to ~3,330 LOC, and operators still need one-command `systemd --user` integration (`Delegate=yes`), a single-card node inspector (`taut inspect`), and a calm live terminal view (`taut top`) to use Taut comfortably every day.
2. **Portable packaging ("Canvas = Machine", deferred in ADR 0001)**: On Ubuntu 26.04, `kernel.apparmor_restrict_unprivileged_userns = 1` restricts unprivileged user namespaces, making rootless OCI `userns + overlayfs + pivot_root` require host AppArmor profiles or external runtimes, while heavy multi-hundred-MB images clash with Taut's Lean zero-lock-in philosophy.

## Decision

1. **Sequence Phase 4 as Daily-Driver UX + Core Modularity first, followed by Taut Bundles and Contract/Seccomp hardening**:
   - **P4.1**: Split `src/supervisor.rs` into clean internal submodules (`mod.rs`, `tx.rs`, `reactor.rs`, `control_plane.rs`) and add `taut inspect <node>` / `taut_inspect`.
   - **P4.2**: Add rootless `systemd --user` integration (`Delegate=yes`) and a real daily-driver developer Canvas + MCP setup.
   - **P4.3**: Add a zero-dependency calm live terminal view (`taut top`).
   - **P4.4**: Adopt **Content-Addressed Taut Bundles** (`store/sha256-<hash>/` containing a plain-text `manifest.card`, executable/assets, and optional bundled libs) as Taut's native portable format (`taut pack` / `bundle:`), composing directly with Landlock `ro_path`, SHA-256 verification, and `taut verify` with zero `userns`/AppArmor friction and zero lock-in.
   - **P4.5**: Add optional port/card contract validation and tighter per-component `seccomp` profiles (`pure` / `baseline`).
2. **Keep heavy OCI/Nix runtimes out of Taut core**: If a workload genuinely requires a full Linux distribution rootfs (e.g., an OCI image), wrap an existing rootless runtime behind `taut_shim` rather than bloating the core supervisor.

## Consequences

- **Easier**: Taut core stays small, zero-dependency, readable in an afternoon, and runs identically across Linux distros without root or AppArmor tweaks; bundles can be verified and discarded risk-free via `taut verify`.
- **Harder**: Dynamically linked host-dependent binaries must either be statically linked (e.g., musl) or package their shared libraries inside the bundle (`LD_LIBRARY_PATH` / `RPATH` relative to bundle root) to be fully distro-independent.

## Reversibility

High. `bundle:` compiles down to resolved `program`, `sha256`, and Landlock `ro_path` entries at Canvas load time; adding an external OCI shim adapter later requires zero changes to Taut core.
