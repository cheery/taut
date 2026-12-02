# Taut Daily-Driver Guide (Rootless Ubuntu + `systemd --user` + MCP)

Run Taut continuously on standard Linux with real delegated **cgroup v2** (`cpu`, `memory`, `pids`, `cgroup.freeze`), **Landlock ABI 8**, **seccomp-bpf**, **session resume**, and **AI MCP integration** — with zero root privileges.

## 1. Build, Initialize & Verify (Zero Host Residue)

```bash
cargo build --release
./target/release/taut init workspace.canvas       # or use examples/dev-workspace.canvas directly
./target/release/taut verify workspace.canvas
```

`taut verify` tests every node inside a disposable sandbox (`state_dir` redirected, host `rw_path` stripped, Landlock + `seccomp-bpf` enforced) and reports `host_residue: none`.

## 2. Install as a Rootless `systemd --user` Service

Preview the generated unit file without touching disk:

```bash
./target/release/taut service render examples/dev-workspace.canvas
```

Install into `~/.config/systemd/user/taut.service` (creates `~/.local/state/taut/` for `session.card`, `snapshots/`, and `kaizen.log` automatically):

```bash
./target/release/taut service install examples/dev-workspace.canvas --enable
```

Because the unit sets `Delegate=yes`, `systemd --user` automatically grants Taut a writable cgroup v2 subtree (`cpu`, `memory`, `pids`, `cgroup.freeze`) on login.

### Service Management

```bash
systemctl --user status taut.service
systemctl --user reload taut.service    # hot-reconcile edited .canvas without restarting unchanged nodes
systemctl --user restart taut.service   # sends SIGTERM -> QUIESCE flush -> resumes pinned roots & wip_limit
./target/release/taut service uninstall # removes ~/.config/systemd/user/taut.service cleanly
```

## 3. Daily Commands

Because the unit binds `%t/taut.sock` (`$XDG_RUNTIME_DIR/taut.sock`, matching Taut's default socket), you do not need `--sock`:

```bash
taut status                                    # live Canvas overview (backend, Andon, WIP, faults, nodes)
taut inspect shell-sandbox                     # full single-card view: Landlock paths, seccomp, sha256, budgets, leases, faults
taut call py-tools "print(sum(range(100)))"    # pull-activate, execute, return card, auto-freeze after cooldown
taut faults                                    # inspect any crashes, OOM kills, pull rejections, or supervisor I/O errors
taut logs shell-sandbox                        # read captured per-node stderr ring-buffer
taut hash /path/to/binary                      # print `sha256: <hex>` line ready to pin in a .canvas manifest
taut replay ~/.local/state/taut/kaizen.log --canvas examples/dev-workspace.canvas --from <seq> --snapshots ~/.local/state/taut/snapshots --call notes-store "cat scratch.txt"
```

## 4. Connect an AI Agent via `taut_mcp`

Print a ready-to-paste MCP server configuration block pointing at your running daemon socket:

```bash
./target/release/taut mcp-config
```

Paste the JSON into your MCP client configuration (e.g., Antigravity / `agy` or Claude Code). The agent receives 24 Lean tools including atomic `taut_step` (auto-commit on success, auto-rollback on failure), `taut_inspect`, `taut_verify`, `taut_replay`, `taut_session`, and `taut_andon_pull` — while `taut andon-clear` remains a human-only CLI safety boundary.
