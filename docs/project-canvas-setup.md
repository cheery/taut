# Project-Scoped Taut Canvas Setup Guide (For Humans & `agy`)

This guide explains how to set up a **dedicated, project-scoped Taut Canvas** for a local application (such as a **Node/Vite + Python/FastAPI** web app) so that:

1. The application runs inside Linux kernel confinement (**Landlock** filesystem & port-scoped TCP rules, **seccomp-bpf**, and **cgroup v2** memory/PID/freeze limits) with **outbound internet blocked** by default.
2. Only **`agy` sessions started inside that project directory** discover and connect to the project's MCP server (via a workspace-local `.agents/plugins/` plugin).
3. The human retains sole authority over activating or reloading permissions.

> **For an AI agent (`agy`) reading this guide inside another project:**
> Follow the steps below to inspect the project, draft `app.canvas`, verify it with `taut verify`, create the workspace-local `.agents/plugins/taut-<project>/` files, and stop cleanly with the human review & install commands. **Never** run `systemctl --user enable --now`, `taut reload`, or `taut approve` on your own — present the plain-language permission summary and let the human choose Option 1 or Option 2 below.

---

## 1. Inspect the Project Stack First

Before writing `app.canvas`, gather the real paths and ports in the project directory (`<PROJECT>`):

- **Project name** (`<NAME>`): short lowercase slug, e.g. `myapp` (used for service `taut-<NAME>` and socket `/run/user/<UID>/taut-<NAME>.sock`).
- **Python backend (FastAPI / Uvicorn)**:
  - Virtualenv path (e.g. `<PROJECT>/.venv`) and interpreter (`<PROJECT>/.venv/bin/python` — check `readlink -f .venv/bin/python` in case it points outside `/usr`, e.g. `pyenv`, `uv`, or `conda`!).
  - Exact start command & port (e.g. `uvicorn app.main:app --host 127.0.0.1 --port 8000`).
- **Frontend (Node / Vite)**:
  - Node runtime location (`which node` and `readlink -f $(which node)`). If Node lives outside `/usr` (e.g. `~/.nvm/versions/node/v22.x.x` or `~/.fnm/...`), record its parent directory for `exec_path:`.
  - Exact dev command & port (e.g. `node_modules/.bin/vite --host 127.0.0.1 --port 5173`).
  - Does Vite proxy API requests to FastAPI? If so, Vite needs `tcp_connect: 5173, 8000`.
- **Writable paths**:
  - Prefer keeping source code `ro_path:` and directing caches/runtime state into private `state_dir:` folders (or if the dev server must write inside `<PROJECT>` — e.g. Vite's `node_modules/.vite` cache or SQLite dev DB — declare only the narrowest `rw_path:` or `state_dir:` with `snapshot_exclude:`).

---

## 2. Draft `<PROJECT>/app.canvas`

### Key Landlock Primitives for Local Web Apps

| Field | Purpose | Security Effect |
| --- | --- | --- |
| `exec_path: <dir>` | Grants read + execute (`FS_EXECUTE`) to non-`/usr` runtimes (`.venv`, `node_modules`, `~/.nvm/...`, `pyenv`/`uv` python). Required for executing scripts AND `dlopen()`ing native `.so` wheels (`pydantic_core`, `uvloop`, `esbuild`). | Strictly read-only (no writes). |
| `tcp_bind: <ports>` | Kernel Landlock `LANDLOCK_RULE_NET_PORT` allowing `bind(2)` only on listed port(s). | All other bind ports stay blocked (`EACCES`). |
| `tcp_connect: <ports>` | Kernel Landlock `LANDLOCK_RULE_NET_PORT` allowing `connect(2)` only on listed port(s). Include the node's own port when using `taut_shim daemon --ready-tcp 127.0.0.1:<port>` so the shim's readiness probe can connect! | **Outbound internet (80/443/etc.) stays blocked by the kernel!** |
| `ro_path: <dir>` | Read-only host directory (e.g. `<PROJECT>` source tree). | Writes blocked (`EACCES`). |
| `state_dir: <dir>` | Private writable directory (`$TAUT_STATE_DIR`) with `taut_step` automatic snapshot & rollback. | Writes outside `state_dir`/`rw_path` blocked. |
| `snapshot_exclude:` | Skips heavy build/dependency folders during snapshots and preserves them across restores. | Keeps `taut_step` rollbacks fast. |

### Reference Blueprint: Node/Vite + Python/FastAPI

Replace `<PROJECT>`, `<NAME>`, `<NODE_DIR>` (omit if `/usr/bin/node`), and commands/ports with the real values discovered in Step 1:

```yaml
canvas: <NAME>
max_pinned: 3

# Python / FastAPI backend (localhost:8000 only — outbound internet blocked!)
node: api
cmd: taut_shim daemon --ready-tcp 127.0.0.1:8000 --ready-timeout-ms 10000 -- <PROJECT>/.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
env: PYTHONPATH=<PROJECT>
env: PYTHONDONTWRITEBYTECODE=1
ro_path: <PROJECT>
exec_path: <PROJECT>/.venv
# If .venv/bin/python symlinks to pyenv/uv/conda outside /usr, add that dir as exec_path too:
# exec_path: ~/.local/share/uv/python
state_dir: ~/.local/state/taut-<NAME>/api
tcp_bind: 8000
tcp_connect: 8000
memory_max: 512M
pids_max: 64
cooldown_ms: 5000
verify_card: STATUS
verify_expect: status: ready

# Node / Vite frontend (localhost:5173 + proxy to 8000 — outbound internet blocked!)
# `--pull api` acquires a live kernel lease on `api` while `web` runs, so pinning `web`
# automatically wakes `api` and unpinning `web` lets both freeze/stop after cooldown.
node: web
cmd: taut_shim daemon --pull api --ready-tcp 127.0.0.1:5173 --ready-timeout-ms 15000 -- /usr/bin/node <PROJECT>/node_modules/vite/bin/vite.js <PROJECT>/frontend --host 127.0.0.1 --port 5173
# If Node is installed via nvm/fnm/volta outside /usr, add its directory and use its binary above:
# exec_path: ~/.nvm/versions/node/v22.x.x
env: VITE_CACHE_DIR=/home/<USER>/.local/state/taut-<NAME>/web/vite-cache
ro_path: <PROJECT>
exec_path: <PROJECT>/node_modules
state_dir: ~/.local/state/taut-<NAME>/web
tcp_bind: 5173
tcp_connect: 5173, 8000
pulls: api
memory_max: 1G
pids_max: 128
cooldown_ms: 5000
verify_card: STATUS
verify_expect: status: ready

# Sandboxed test & tooling runner (ZERO network access, transactional rollback!)
node: test
exec: /bin/sh -c
ro_path: <PROJECT>
exec_path: <PROJECT>/.venv
exec_path: <PROJECT>/node_modules
state_dir: ~/.local/state/taut-<NAME>/test
memory_max: 1G
pids_max: 128
cooldown_ms: 3000
verify_card: <PROJECT>/.venv/bin/python --version
verify_expect: status: ok
```

> **Tip (Writable repo vs. Read-Only repo):**
> - Keeping `<PROJECT>` as `ro_path:` (as above) is safest: `taut verify` works cleanly with zero host residue, and the running web servers cannot corrupt source files (while Vite/Python caches go into `state_dir`).
> - If you specifically want `taut_step` to snapshot & roll back source files inside `<PROJECT>` (e.g. for a `repo-edit` or migration node), set `state_dir: <PROJECT>` together with `snapshot_exclude: .git, node_modules, .venv, __pycache__, dist, .vite, .next, target`.
> - Note: if a tool needs `/tmp` for temporary files, set `env: TMPDIR=<node_state_dir>` rather than adding `rw_path: /tmp`.

### Validate Before Showing the Human

Run zero-residue verification and inspect the plain-language permission summary:

```bash
taut verify <PROJECT>/app.canvas
taut diff /dev/null <PROJECT>/app.canvas
```

*(If `taut verify` hits `Permission denied`, check `exec_path:` for symlinked runtimes like `nvm`/`uv`/`pyenv`, or check if the server tries to write cache files outside `$TAUT_STATE_DIR`.)*

---

## 3. Scope MCP Access ONLY to `agy` Inside `<PROJECT>`

Create a workspace-local Antigravity plugin inside `<PROJECT>` so **only `agy` sessions launched inside `<PROJECT>`** load this MCP server (other `agy` sessions on the machine never see it):

```text
<PROJECT>/.agents/plugins/taut-<NAME>/
├── plugin.json
└── mcp_config.json
```

**`<PROJECT>/.agents/plugins/taut-<NAME>/plugin.json`**:
```json
{
  "name": "taut-<NAME>"
}
```

**`<PROJECT>/.agents/plugins/taut-<NAME>/mcp_config.json`** (generate directly with `taut mcp-config --name taut-<NAME>`):
```bash
taut mcp-config --name taut-<NAME> > <PROJECT>/.agents/plugins/taut-<NAME>/mcp_config.json
```
Which produces:
```json
{
  "mcpServers": {
    "taut-<NAME>": {
      "command": "/home/<USER>/.cargo/bin/taut_mcp",
      "args": ["--sock", "/run/user/<UID>/taut-<NAME>.sock"]
    }
  }
}
```

*(Using `"taut-<NAME>"` as the server key ensures it never collides with a global `"taut"` MCP server in `~/.gemini/config/mcp_config.json`.)*

---

## 4. Human Activation: Choose One of Two Canvas Security Models

Taut never auto-reloads `.canvas` files on disk, and `taut_mcp` cannot run `reload` or `approve`. Choose how you want `systemd --user` to store the live `.canvas` file:

### Option 1: In-Repo Canvas (Fast Iteration)
The `systemd --user` service loads `<PROJECT>/app.canvas` directly (tracked in git).
- **Live sessions:** safe — `agy` must propose edits via `taut_propose_reload`, which snapshots the validated config for your explicit `taut approve <id>`.
- **Caveat:** if `agy` edits `<PROJECT>/app.canvas` without proposing a reload, a future reboot or `systemctl --user restart taut-<NAME>` would load the updated file — always check `git diff app.canvas` before restarting.

```bash
taut verify <PROJECT>/app.canvas
taut service install <PROJECT>/app.canvas --name taut-<NAME> --enable
```

### Option 2: Separated Approved Canvas (Strictest Poka-Yoke — Recommended)
Keep the live `.canvas` **outside** the project directory where the project's `agy` does not operate:
- `agy` drafts and updates `<PROJECT>/app.canvas` inside the repo (tracked in git) and runs `taut verify`.
- **You** review the diff (`taut diff <PROJECT>/app.canvas --sock /run/user/<UID>/taut-<NAME>.sock`), copy the approved file to `~/.config/taut/<NAME>.canvas`, and run the service from that external copy:

```bash
mkdir -p ~/.config/taut
taut verify <PROJECT>/app.canvas
cp <PROJECT>/app.canvas ~/.config/taut/<NAME>.canvas
taut service install ~/.config/taut/<NAME>.canvas --name taut-<NAME> --enable
```

When `agy` proposes a future change to `<PROJECT>/app.canvas`:
```bash
# Review plain-language permission changes against the running daemon:
taut diff <PROJECT>/app.canvas --name taut-<NAME>

# If approved, update the external copy and reload:
cp <PROJECT>/app.canvas ~/.config/taut/<NAME>.canvas
taut reload ~/.config/taut/<NAME>.canvas --name taut-<NAME>
```

Even across reboots or service crashes, `systemd --user` only ever loads your explicitly copied `~/.config/taut/<NAME>.canvas`.

---

## 5. Daily Workflow Once Active

Restart `agy` inside `<PROJECT>` to pick up `.agents/plugins/taut-<NAME>/`, then:

- **Watch live:** `taut top --name taut-<NAME>`
- **Inspect or check reviews:** `taut status --name taut-<NAME>`, `taut reviews --name taut-<NAME>`
- **Start the full stack:** `taut pin web --name taut-<NAME>` (or `taut_pin("web")` from `agy`) — `--pull api` automatically wakes `api` via kernel lease!
- **Check server logs from `agy`:** `taut_logs("api")`, `taut_logs("web")`, `taut_faults()`
- **Run tests safely from `agy`:** `taut_step("test", "<PROJECT>/.venv/bin/pytest <PROJECT>")`
- **Spin everything down when idle:** `taut unpin web --name taut-<NAME>` (or `taut_unpin("web")`) — Taut freezes/stops `web`, drops its lease on `api`, and freezes/stops `api` automatically after `cooldown_ms`.

---

## 6. Copy-Paste Prompt for `agy` in Another Project

Paste this into an `agy` session opened inside your web app repository:

> Read `/home/henri/taut/docs/project-canvas-setup.md` and set up a project-scoped Taut Canvas for this repository:
> 1. Inspect this project to find the real paths, virtualenvs (`.venv`), Node/Vite runtime paths, dev commands, and local ports.
> 2. Draft `app.canvas` using least-privilege Landlock rules (`ro_path`, `exec_path`, `tcp_bind`/`tcp_connect` with outbound internet blocked, and private `state_dir`s).
> 3. Run `taut verify ./app.canvas` until all nodes pass with zero host residue.
> 4. Create the workspace-local `.agents/plugins/taut-<project>/` (`plugin.json` + `mcp_config.json`) pointing to `/run/user/<uid>/taut-<project>.sock` so only `agy` started in this directory sees it.
> 5. Do NOT start or install the systemd service yourself — summarize the plain-language permissions for each node and give me the exact Option 2 (separated `~/.config/taut/<project>.canvas`) and Option 1 install commands to review and run.
