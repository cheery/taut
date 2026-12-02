# Taut Control Plane Protocol (`AF_UNIX` `SOCK_SEQPACKET`)

Reference specification for external clients — including separate UI applications, CLI wrappers, and AI tool bridges (`taut_mcp`) — talking directly to a running `taut daemon`.

---

## 1. Transport & Socket Location

- **Socket type**: `AF_UNIX`, `SOCK_SEQPACKET` (atomic, kernel-framed UTF-8 messages — no length-prefixing or newline delimiters required).
- **Permissions**: Owner-only (`0600`). No TCP port is opened.
- **Default path**:
  1. `$XDG_RUNTIME_DIR/taut.sock` when `$XDG_RUNTIME_DIR` exists, otherwise
  2. `/tmp/taut-<uid>.sock`.
  Custom paths may be passed via `--sock <path>` (or `$TAUT_SOCK` for `taut_mcp`).

### Connection Modes

1. **Request / Reply (default)**: Connect, send one UTF-8 command packet, receive one UTF-8 response packet, close socket.
2. **Live Event Stream (`WATCH`)**: Connect, send `WATCH`, receive `OK watching`, then keep reading one `SupervisorEvent` card per `SOCK_SEQPACKET` packet until EOF or disconnect.
3. **Direct Capability Pull (`PULL <node>`)**: Connect, send `PULL <node>`, receive `OK <node>` accompanied by **two file descriptors via `SCM_RIGHTS`**: `[data_fd, lease_fd]`. Communicate directly with `<node>` over `data_fd` (`SOCK_SEQPACKET`); closing `lease_fd` (or exiting) drops the kernel lease automatically.

---

## 2. Plain-Text Card Format

Responses use plain UTF-8 `key: value` cards separated by blank lines (`\n\n`):

- **Errors**: Start with `ERR <message>`.
- **Mutations**: Start with `OK <summary>` (optionally followed by `key: value` lines).
- **Multi-card queries** (`STATUS`, `GRAPH`, `EVENTS`, `FAULTS`, `DIFF`, `SNAPSHOTS`, `REACT`): Blank-line-separated cards where the first card is a header summary (when applicable) and subsequent cards describe individual items.

---

## 3. Command Reference

### Read-Only Introspection

| Command | Response |
| --- | --- |
| `STATUS` | Header card (`backend`, `andon`, `wip`, `faults`, optional `pending_reviews`, `last_fault`, `journal_error`) followed by one card per node (`node`, `state`, optional `pid`, `pinned`, `leases`, `state_dir`, `memory_max`, `memory_current`, `cpu_usage_usec`, `pids_max`, `cpu_max`, `tx`, `last_snapshot`, `stderr_lines`, `last_stderr`, `last_error`). |
| `GRAPH` | Nodes sorted by Reactor topological `(level, name)`: `node`, `level`, `gc_root`, `gc_reachable`, `declared_pulls`, `active_pulls`, `inbound_leases`. |
| `INSPECT <node>` | Detailed single card: `node`, `state`, `pid`, `pinned`, `cooldown_ms`, `cmd`, `sha256`, optional `bundle`, `sandbox`, `seccomp`, `allow_tcp`, plain-English `permissions`, `state_dir`, optional `snapshot_exclude`, `effective_exec_paths`, `effective_ro_paths`, `effective_rw_paths`, `declared_pulls`, `inbound_leases`, optional `in_ports`/`out_ports`/`wires`/`verify_card`/`verify_expect`, `memory_max`, `memory_current`, `cpu_usage_usec`, `pids_max`, `cpu_max`, `active_tx`, `last_snapshot`, `stderr_lines`, `last_error`, `fault_count`, `last_fault`. |
| `FAULTS` | `faults: 0`, or one card per fault (`fault`, `source`, `kind`, `message`, optional indented `stderr_tail:`). |
| `LOGS <node>` | `node`, `lines`, followed (after `\n\n`) by the captured per-node `stderr` ring-buffer lines. |
| `ANDON` | `andon: clear`, or `andon: halted` with `source`, `reason`, `frozen_nodes`, optional `stderr_tail:`. |
| `SESSION` | `session_path`, `wip_limit`, `pinned`, and `snapshot.<node>` refs. |
| `EVENTS` | `events: 0`, or all recorded `SupervisorEvent` cards (`seq`, `event`, ...). |
| `SNAPSHOTS <node>` | `snapshots: 0` or one card per snapshot (`snap_id`, `node`, `label`, `files`, `bytes`). |
| `DIFF <abs_canvas_path>` | Read-only reload preview (`RELOAD_DRY_RUN <path>` is an alias): header card (`diff`, `added`, `updated`, `removed`, `unchanged`, `risk_level`, `escalations`, optional `wip_limit`, `wip_check`, `wires_added`, `wires_removed`, `unchanged_nodes`) + one card per changed node (`node`, `change`, `changes`, plain-English `permissions`, and `[HIGH]`/`[WARN]` `warning:` lines). |
| `REVIEWS` | `reviews: 0\npending: 0`, or summary header + one card per Kanban review item (`review_id`, `status`, `kind`, `source`, `summary`, optional `canvas_path`, `risk_level`, `escalations`, `detail`, `resolution`). |
| `REVIEW <id>` | Full single review card; for `reload` proposals, includes the complete plain-language `DIFF` cards captured at proposal time. |

### Live Event Subscription (`WATCH`)

Send `WATCH` on a dedicated connection:

1. Supervisor replies `OK watching`.
2. Supervisor pushes one packet per new event (`seq: <N>`, `event: <kind>`, plus event-specific fields):
   - Lifecycle: `spawned`, `confined`, `frozen`, `thawed`, `quiescing`, `quiesced`, `stopping`, `killed`, `exited`
   - Pull & GC: `pull_granted`, `pull_rejected`, `lease_released`
   - Governance: `andon_pulled`, `andon_cleared`, `wip_limit_hit`, `oom_killed`, `supervisor_error`, `review_proposed`, `review_resolved`
   - State & Session: `snapshot_created`, `state_restored`, `tx_started`, `tx_committed`, `tx_rolled_back`, `session_saved`, `session_restored`
   - Reactors: `reactor_reaction`

**Recommended UI pattern (zero busy-polling):**
1. Open one long-lived `WATCH` connection.
2. Fetch initial state with one-shot `STATUS` + `GRAPH` (+ `INSPECT <node>` on selection).
3. Block on `poll()`/`epoll()` over the `WATCH` fd; whenever an event packet arrives, update the event log and refresh `STATUS` (debounced if desired).

### Lifecycle & Governance

| Command | Effect & Response |
| --- | --- |
| `PIN <node>` | Pins `<node>` as a GC root (subject to Andon & Kanban `wip_limit`) -> `OK pinned <node>`. |
| `UNPIN <node>` | Unpins `<node>` and cascades hysteresis freeze/stop -> `OK unpinned <node>`. |
| `WIP <n\|unlimited>` | Updates Kanban WIP limit on pinned roots -> `OK wip: <cur>/<limit>`. |
| `RELOAD <abs_canvas_path>` | Reconciles edited `.canvas` live, keeping untouched running PIDs and saving the previous generation -> `OK reloaded` (`added`, `updated`, `removed`, `escalations`, `undo_available`). |
| `RELOAD_UNDO` | Rolls back to the previous Canvas generation -> `OK reload_undone` (`added`, `updated`, `removed`, `history_remaining`). |
| `CHECKPOINT` | Atomically saves `session.card` -> `OK checkpoint saved` + session card. |
| `ANDON_PULL <reason>` | Freezes all running nodes in place and halts new work -> `OK andon pulled` + Andon card. |
| `ANDON_CLEAR` | Human-only command: thaws Andon-frozen PIDs and resumes work -> `OK andon cleared` (`resumed_nodes`). |
| `PROPOSE_RELOAD <src> <abs_path> [-- <summary>]` | Queues a non-blocking Kanban reload proposal capturing the exact parsed `Canvas` snapshot (TOCTOU-safe) and plain-language diff -> `OK review_proposed` (`review_id`, `kind`, `risk_level`, `escalations`, `summary`). |
| `PROPOSE_DECISION <src> <summary> \| <detail>` | Queues a non-blocking human review card without freezing the Canvas -> `OK review_proposed` (`review_id`, `kind`, `summary`). |
| `APPROVE <id> [note]` | Human-only command (withheld from `taut_mcp`): approves review `#id`, applying the exact captured `Canvas` snapshot for `reload` proposals (with `--undo` available) -> `OK approved`. |
| `REJECT <id> [reason]` | Human-only command (withheld from `taut_mcp`): rejects review `#id` with an optional reason -> `OK rejected`. |
| `SHUTDOWN` | Saves session checkpoint, quiesces/reaps all nodes cleanly, removes socket, and exits -> `OK shutting down`. |

### State Snapshots, Transactions, Capability Pulls & Reactors

| Command | Effect & Response |
| --- | --- |
| `PULL <node>` | Grants direct peer-to-peer `SOCK_SEQPACKET` channel + lease pipe via `SCM_RIGHTS` (`[data_fd, lease_fd]`) -> `OK <node>`. |
| `SNAPSHOT <node> [label]` | Freeze-consistent snapshot (honoring `snapshot_exclude` + hardlink deduplication) -> `OK snapshot` (`snap_id`, `node`, `files`, `bytes`, `dedup_hardlinks`). |
| `RESTORE <node> <snap_id>` | Stops node and atomically restores `state_dir` (preserving `snapshot_exclude` trees) -> `OK restored <node> <snap_id>`. |
| `TX_BEGIN <n1> [n2 ...]` | Simultaneous freeze cut across nodes -> `OK tx_begin` (`tx_id`, `base_snap`/`base_snaps`). |
| `TX_BEGIN_SUBGRAPH <root>` | Freeze cut across `<root>` and all reachable Local-Stateful `pulls` dependencies. |
| `TX_COMMIT <node\|tx_id>` | Commits active transaction with a post-change snapshot -> `OK tx_commit`. |
| `TX_ROLLBACK <node\|tx_id>` | Stops participating nodes and restores baseline snapshots atomically -> `OK tx_rollback`. |
| `REACT <t,m> [until=<T>] <node.port=val> ...` | Runs a level-synchronized Lingua Franca Reactor wave -> `OK react` (`reactions`) + reaction cards. |

---

## 4. Minimal External Client Example (Python)

Any language with standard Unix `SOCK_SEQPACKET` sockets can talk to Taut directly with zero dependencies:

```python
import os, socket

sock_path = os.path.join(os.environ.get("XDG_RUNTIME_DIR", "/tmp"), "taut.sock")

def taut_cmd(cmd: str) -> str:
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as s:
        s.connect(sock_path)
        s.send(cmd.encode())
        return s.recv(65536).decode()

print(taut_cmd("STATUS"))
```
