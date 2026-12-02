# Taut Daily-Driver Guide (Rootless Linux + `systemd --user` + MCP)

Run Taut continuously on standard Linux with real delegated **cgroup v2** (`cpu`, `memory`, `pids`, `cgroup.freeze`), **Landlock ABI 8**, **seccomp-bpf**, **session resume**, **fast repo snapshots**, and **AI MCP integration** — with zero root privileges.

---

## 1. Install & Check Your Machine

Install `taut`, `taut_shim`, and `taut_mcp` onto your `$PATH` (or run directly from `./target/release/`):

```bash
cargo install --path .
taut doctor
```

`taut doctor` checks Landlock, `seccomp-bpf`, delegated cgroup v2, companion binaries, your bundle store, and live daemon health in plain English.

---

## 2. Create or Compose a Workspace Canvas

Start from scratch in one command:

```bash
taut init workspace.canvas
taut verify workspace.canvas
```

Or compose reusable starter kits from [`examples/kits/`](../examples/kits/) (see [`examples/composed-workspace.canvas`](../examples/composed-workspace.canvas)):

```text
canvas: my-workspace
max_pinned: 2
include: kits/dev-basics.canvas
include: kits/python-kit.canvas
include: kits/repo-sandbox.canvas
```

Add new tools safely with Poka-Yoke verification (shows plain-English permissions and runs `taut verify` before touching your `.canvas`):

```bash
taut add workspace.canvas my-repo \
  --exec "/bin/sh -c" \
  --state-dir /home/you/src/my-repo \
  --snapshot-exclude "target, node_modules, .git" \
  --verify-card "ls" --verify-expect "Cargo.toml"
```

Every node inherits secure defaults automatically (`sandbox: landlock`, `seccomp: baseline`, `pulls: none`, `allow_tcp: false`).

---

## 3. Run as a Rootless `systemd --user` Service

Preview the generated unit file without touching disk:

```bash
taut service render workspace.canvas
```

Install and start `~/.config/systemd/user/taut.service` (creates `~/.local/state/taut/` for `session.card`, `snapshots/`, and `kaizen.log` automatically):

```bash
taut service install workspace.canvas --enable
```

Because the unit sets `Delegate=yes`, `systemd --user` grants Taut a writable rootless cgroup v2 subtree (`cpu`, `memory`, `pids`, `cgroup.freeze`) automatically on login.

### Service Management

```bash
systemctl --user status taut.service
systemctl --user reload taut.service    # hot-reconcile edited .canvas without restarting unchanged nodes
systemctl --user restart taut.service   # SIGTERM -> QUIESCE flush -> resumes pinned roots & wip_limit
taut service uninstall                  # removes ~/.config/systemd/user/taut.service cleanly
```

---

## 4. Everyday Commands

Because the unit binds `%t/taut.sock` (`$XDG_RUNTIME_DIR/taut.sock`, matching Taut's default socket), you do not need `--sock`:

```bash
taut top                                       # calm live dashboard (Running/Frozen/Stopped, RAM, CPU, WIP, Andon, events)
taut status                                    # full plain-text status cards
taut inspect py-tools                          # plain-English permissions, Landlock paths, seccomp, CPU/RAM, leases, faults
taut call py-tools "print(sum(range(100)))"    # pull-activate, run, return card, auto-freeze after cooldown
taut faults                                    # inspect any crashes, OOM kills, pull rejections, or supervisor I/O errors
taut logs shell-sandbox                        # read captured per-node stderr ring-buffer
```

### Safe Canvas Evolution & One-Step Undo

Always preview changes (especially after an AI edits your `.canvas`) before applying them:

```bash
taut reload workspace.canvas --dry-run         # shows added/updated/unchanged nodes + plain-English risk warnings
taut reload workspace.canvas                   # applies changes; unchanged running nodes keep their PIDs
taut reload --undo                             # reverses the reload cleanly in one step
```

### Fast Real-Repo Transactions & Rollback

Declare `snapshot_exclude: target, node_modules, .git` on project nodes so snapshots skip build/cache/VCS directories, hardlink-deduplicate unchanged files, and preserve excluded directories in-place on rollback:

```bash
taut tx-begin my-repo
taut call my-repo "cargo test"
taut tx-rollback my-repo                       # reverts tracked source files; target/ and .git/ stay untouched
```

### Portable Single-File Bundles (with Optional OpenSSH Signing)

Move verified tools between Linux machines without central servers or lock-in:

```bash
taut pack /path/to/tool --name my-tool --verify-card "ping" --verify-expect "pong"
taut bundle export sha256:<digest> --out my-tool.taut.tar --sign-key ~/.ssh/id_ed25519
# On another Linux machine (verifies OpenSSH signature before unpacking any tar bytes):
taut bundle import my-tool.taut.tar --allowed-signers ~/.config/taut/allowed_signers
```

### Human-in-the-Loop Kanban Review Queue

When an AI agent proposes a `.canvas` reload or decision via MCP (`taut_propose_reload` / `taut_propose_decision`), the Canvas keeps running without halting:

```bash
taut reviews                                   # list pending proposals
taut review 1                                  # inspect plain-English permissions & risk warnings
taut approve 1                                 # applies the exact TOCTOU-safe reviewed snapshot (with --undo available)
taut reject 2 "keep tool offline"              # reject with clear feedback visible back to the AI
```

---

## 5. Connect an AI Agent via `taut_mcp`

Print a ready-to-paste MCP server configuration block pointing at your running daemon socket:

```bash
taut mcp-config
```

Paste the JSON into your MCP client configuration (e.g., Antigravity / `agy` or Claude Code). The agent receives 25 Lean tools including atomic `taut_step` (auto-commit on success, auto-rollback on failure), read-only `taut_diff`, `taut_inspect`, `taut_verify`, `taut_replay`, `taut_session`, and `taut_andon_pull` — while live `taut reload`, `taut reload --undo`, and `taut andon-clear` remain human-only host CLI boundaries.
