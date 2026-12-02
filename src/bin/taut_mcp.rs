//! `taut_mcp` — Zero-dependency MCP (Model Context Protocol) stdio JSON-RPC 2.0 server
//! bridging AI agents (such as Antigravity / `agy` or Claude Code) to a running `taut daemon`.
//!
//! Architecture (ADR 0001 & ADR 0003):
//! - Lives outside Taut core as a thin protocol adapter over Taut's `AF_UNIX` `SOCK_SEQPACKET`
//!   control socket (`--sock <path>` or `$TAUT_SOCK` or default socket).
//! - Exposes Lean primitives as MCP tools, including atomic `taut_step`
//!   (`TX_BEGIN -> PULL & send card -> auto TX_COMMIT on success or auto TX_ROLLBACK on failure`).
//! - Poka-Yoke human safety boundary: agents CAN inspect `taut_andon` and pull `taut_andon_pull`,
//!   but CANNOT clear Andon (`taut andon-clear` remains a human-only CLI action).

use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use taut::canvas::Canvas;
use taut::control::{default_socket_path, named_socket_path, pull_external, send_command};
use taut::diff::diff_canvases;
use taut::freezer::SignalGroupController;
use taut::json::{self, JsonValue, escape_json_str};
use taut::replay::{ReplayAction, ReplayOptions, parse_react_spec, replay_from_journal};
use taut::verify::{VerifyOptions, verify_canvas};

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let sock_path = resolve_sock_path(&args[1..])?;

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line_res in stdin.lock().lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let msg = match json::parse(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = format!(
                    r#"{{"jsonrpc":"2.0","id":null,"error":{{"code":-32700,"message":{}}}}}"#,
                    escape_json_str(&e.to_string())
                );
                writeln!(out, "{err_resp}")?;
                out.flush()?;
                continue;
            }
        };

        // JSON-RPC notifications have no `id` and must not receive a response.
        let Some(id_val) = msg.get("id") else {
            continue;
        };
        let id_json = id_val.to_json_string();
        let method = msg.get("method").and_then(JsonValue::as_str).unwrap_or("");
        let params = msg.get("params");

        let response = match method {
            "initialize" => {
                let proto = params
                    .and_then(|p| p.get("protocolVersion"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("2024-11-05");
                format!(
                    r#"{{"jsonrpc":"2.0","id":{id_json},"result":{{"protocolVersion":{},"capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"taut-mcp","version":"0.1.0"}},"instructions":{}}}}}"#,
                    escape_json_str(proto),
                    escape_json_str(server_instructions())
                )
            }
            "ping" => format!(r#"{{"jsonrpc":"2.0","id":{id_json},"result":{{}}}}"#),
            "tools/list" => {
                // Parse & re-serialize as compact single-line JSON (MCP stdio requires 1 message per line).
                let compact_tools = json::parse(tools_manifest_json())
                    .expect("valid built-in tools manifest")
                    .to_json_string();
                format!(r#"{{"jsonrpc":"2.0","id":{id_json},"result":{{"tools":{compact_tools}}}}}"#)
            }
            "tools/call" => {
                let tool_name = params
                    .and_then(|p| p.get("name"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                let tool_args = params.and_then(|p| p.get("arguments"));
                let (text, is_error) = dispatch_tool(&sock_path, tool_name, tool_args);
                format!(
                    r#"{{"jsonrpc":"2.0","id":{id_json},"result":{{"content":[{{"type":"text","text":{}}}],"isError":{is_error}}}}}"#,
                    escape_json_str(&text)
                )
            }
            other => format!(
                r#"{{"jsonrpc":"2.0","id":{id_json},"error":{{"code":-32601,"message":{}}}}}"#,
                escape_json_str(&format!("Method not found: {other}"))
            ),
        };

        writeln!(out, "{response}")?;
        out.flush()?;
    }

    Ok(())
}

fn resolve_sock_path(args: &[String]) -> io::Result<PathBuf> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--sock"
            && let Some(p) = iter.next()
        {
            return Ok(PathBuf::from(p));
        }
        if arg == "--name"
            && let Some(name) = iter.next()
        {
            return named_socket_path(name);
        }
    }
    if let Ok(env_sock) = std::env::var("TAUT_SOCK")
        && !env_sock.trim().is_empty()
    {
        return Ok(PathBuf::from(env_sock));
    }
    Ok(default_socket_path())
}

fn req_str<'a>(args: Option<&'a JsonValue>, key: &str) -> Result<&'a str, String> {
    args.and_then(|a| a.get(key))
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing required string argument '{key}'"))
}

fn dispatch_tool(sock: &Path, name: &str, args: Option<&JsonValue>) -> (String, bool) {
    match name {
        "taut_status" => run_ctl(sock, "STATUS"),
        "taut_graph" => run_ctl(sock, "GRAPH"),
        "taut_inspect" => match req_str(args, "node") {
            Ok(node) => run_ctl(sock, &format!("INSPECT {node}")),
            Err(e) => (e, true),
        },
        "taut_faults" => run_ctl(sock, "FAULTS"),
        "taut_reviews" => run_ctl(sock, "REVIEWS"),
        "taut_propose_reload" => {
            let canvas_path = match req_str(args, "canvas_path") {
                Ok(p) => p,
                Err(e) => return (e, true),
            };
            let abs = std::fs::canonicalize(canvas_path)
                .unwrap_or_else(|_| PathBuf::from(canvas_path));
            let summary = args
                .and_then(|a| a.get("summary"))
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let cmd = match summary {
                Some(s) => format!("PROPOSE_RELOAD mcp {} -- {s}", abs.display()),
                None => format!("PROPOSE_RELOAD mcp {}", abs.display()),
            };
            run_ctl(sock, &cmd)
        }
        "taut_propose_decision" => {
            let summary = match req_str(args, "summary") {
                Ok(s) => s,
                Err(e) => return (e, true),
            };
            let detail = args
                .and_then(|a| a.get("detail"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            run_ctl(sock, &format!("PROPOSE_DECISION mcp {summary} | {detail}"))
        }
        "taut_session" => run_ctl(sock, "SESSION"),
        "taut_checkpoint" => run_ctl(sock, "CHECKPOINT"),
        "taut_verify" => {
            let canvas_path = match req_str(args, "canvas_path") {
                Ok(p) => p,
                Err(e) => return (e, true),
            };
            let node_filter = args
                .and_then(|a| a.get("node"))
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            run_verify_tool(canvas_path, node_filter)
        }
        "taut_diff" => {
            let canvas_path = match req_str(args, "canvas_path") {
                Ok(p) => p,
                Err(e) => return (e, true),
            };
            let base_path = args
                .and_then(|a| a.get("base_canvas_path"))
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty());
            if let Some(base) = base_path {
                match (Canvas::from_file(base), Canvas::from_file(canvas_path)) {
                    (Ok(old), Ok(next)) => (diff_canvases(&old, &next).format_cards(), false),
                    (Err(e), _) => (format!("ERR failed to load base canvas: {e}"), true),
                    (_, Err(e)) => (format!("ERR failed to load canvas: {e}"), true),
                }
            } else {
                let abs = std::fs::canonicalize(canvas_path)
                    .unwrap_or_else(|_| PathBuf::from(canvas_path));
                run_ctl(sock, &format!("DIFF {}", abs.display()))
            }
        }
        "taut_replay" => run_replay_tool(args),
        "taut_logs" => match req_str(args, "node") {
            Ok(node) => run_ctl(sock, &format!("LOGS {node}")),
            Err(e) => (e, true),
        },
        "taut_events" => run_ctl(sock, "EVENTS"),
        "taut_andon" => run_ctl(sock, "ANDON"),
        "taut_andon_pull" => match req_str(args, "reason") {
            Ok(reason) => run_ctl(sock, &format!("ANDON_PULL {reason}")),
            Err(e) => (e, true),
        },
        "taut_pin" => match req_str(args, "node") {
            Ok(node) => run_ctl(sock, &format!("PIN {node}")),
            Err(e) => (e, true),
        },
        "taut_unpin" => match req_str(args, "node") {
            Ok(node) => run_ctl(sock, &format!("UNPIN {node}")),
            Err(e) => (e, true),
        },
        "taut_call" => {
            let node = match req_str(args, "node") {
                Ok(n) => n,
                Err(e) => return (e, true),
            };
            let card = match req_str(args, "card") {
                Ok(c) => c,
                Err(e) => return (e, true),
            };
            run_direct_call(sock, node, card)
        }
        "taut_react" => match req_str(args, "spec") {
            Ok(spec) => run_ctl(sock, &format!("REACT {spec}")),
            Err(e) => (e, true),
        },
        "taut_step" => {
            let node = match req_str(args, "node") {
                Ok(n) => n,
                Err(e) => return (e, true),
            };
            let card = match req_str(args, "card") {
                Ok(c) => c,
                Err(e) => return (e, true),
            };
            let commit_on_ok = args
                .and_then(|a| a.get("commit_on_ok"))
                .and_then(JsonValue::as_bool)
                .unwrap_or(true);
            run_transactional_step(sock, node, card, commit_on_ok)
        }
        "taut_tx_begin" => match req_str(args, "node") {
            Ok(node) => run_ctl(sock, &format!("TX_BEGIN {node}")),
            Err(e) => (e, true),
        },
        "taut_tx_begin_subgraph" => match req_str(args, "root") {
            Ok(root) => run_ctl(sock, &format!("TX_BEGIN_SUBGRAPH {root}")),
            Err(e) => (e, true),
        },
        "taut_tx_commit" => match req_str(args, "node") {
            Ok(node) => run_ctl(sock, &format!("TX_COMMIT {node}")),
            Err(e) => (e, true),
        },
        "taut_tx_rollback" => match req_str(args, "node") {
            Ok(node) => run_ctl(sock, &format!("TX_ROLLBACK {node}")),
            Err(e) => (e, true),
        },
        "taut_snapshot" => match req_str(args, "node") {
            Ok(node) => {
                let label = args
                    .and_then(|a| a.get("label"))
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.is_empty());
                match label {
                    Some(l) => run_ctl(sock, &format!("SNAPSHOT {node} {l}")),
                    None => run_ctl(sock, &format!("SNAPSHOT {node}")),
                }
            }
            Err(e) => (e, true),
        },
        "taut_snapshots" => match req_str(args, "node") {
            Ok(node) => run_ctl(sock, &format!("SNAPSHOTS {node}")),
            Err(e) => (e, true),
        },
        "taut_restore" => {
            let node = match req_str(args, "node") {
                Ok(n) => n,
                Err(e) => return (e, true),
            };
            let snap_id = match req_str(args, "snap_id") {
                Ok(s) => s,
                Err(e) => return (e, true),
            };
            run_ctl(sock, &format!("RESTORE {node} {snap_id}"))
        }
        other => (format!("unknown tool '{other}'"), true),
    }
}

fn run_ctl(sock: &Path, cmd: &str) -> (String, bool) {
    match send_command(sock, cmd) {
        Ok(reply) => {
            let is_err = reply.starts_with("ERR ");
            (reply, is_err)
        }
        Err(e) => (format!("ERR failed to reach taut daemon ({}): {e}", sock.display()), true),
    }
}

fn run_direct_call(sock: &Path, node: &str, card: &str) -> (String, bool) {
    let handle = match pull_external(sock, node) {
        Ok(h) => h,
        Err(e) => return (format!("ERR pull '{node}' failed: {e}"), true),
    };
    if let Err(e) = handle.send_card(card) {
        return (format!("ERR send to '{node}' failed: {e}"), true);
    }
    match handle.recv_card() {
        Ok(Some(reply)) => {
            let is_err = is_failure_card(&reply);
            (reply, is_err)
        }
        Ok(None) => ("ERR peer closed connection without reply".to_string(), true),
        Err(e) => (format!("ERR recv from '{node}' failed: {e}"), true),
    }
}

/// Atomic Poka-Yoke step: `TX_BEGIN` -> direct capability call -> auto-`TX_COMMIT` on success
/// (if `commit_on_ok`) or automatic `TX_ROLLBACK` on failure so broken state is never left behind.
fn run_transactional_step(
    sock: &Path,
    node: &str,
    card: &str,
    commit_on_ok: bool,
) -> (String, bool) {
    let (begin_rep, begin_err) = run_ctl(sock, &format!("TX_BEGIN {node}"));
    if begin_err {
        return (format!("step_aborted: tx_begin failed\n{begin_rep}"), true);
    }

    let (call_rep, call_err) = run_direct_call(sock, node, card);

    if call_err {
        let (rb_rep, _) = run_ctl(sock, &format!("TX_ROLLBACK {node}"));
        let summary = format!(
            "tx_outcome: rolled_back\n{rb_rep}\n\n--- step_output ---\n{call_rep}"
        );
        return (summary, true);
    }

    if commit_on_ok {
        let (commit_rep, commit_err) = run_ctl(sock, &format!("TX_COMMIT {node}"));
        let summary = format!(
            "tx_outcome: committed\n{commit_rep}\n\n--- step_output ---\n{call_rep}"
        );
        (summary, commit_err)
    } else {
        let (rb_rep, _) = run_ctl(sock, &format!("TX_ROLLBACK {node}"));
        let summary = format!(
            "tx_outcome: dry_run_rolled_back\n{rb_rep}\n\n--- step_output ---\n{call_rep}"
        );
        (summary, false)
    }
}

fn run_verify_tool(canvas_path: &str, node_filter: Option<String>) -> (String, bool) {
    let canvas = match Canvas::from_file(canvas_path) {
        Ok(c) => c,
        Err(e) => return (format!("ERR {e}"), true),
    };
    let opts = VerifyOptions {
        node_filter,
        ..VerifyOptions::default()
    };
    match verify_canvas(&canvas, SignalGroupController, &opts) {
        Ok(report) => (report.format_cards(), !report.all_passed()),
        Err(e) => (format!("ERR verify failed: {e}"), true),
    }
}

fn run_replay_tool(args: Option<&JsonValue>) -> (String, bool) {
    let journal_path = match req_str(args, "journal_path") {
        Ok(p) => PathBuf::from(p),
        Err(e) => return (e, true),
    };
    let canvas_path = match req_str(args, "canvas_path") {
        Ok(p) => p,
        Err(e) => return (e, true),
    };
    let from_seq: usize = match args.and_then(|a| a.get("from_seq")) {
        Some(JsonValue::Number(s)) => match s.parse::<usize>() {
            Ok(n) => n,
            Err(_) => return (format!("invalid integer from_seq '{s}'"), true),
        },
        _ => return ("missing required integer argument 'from_seq'".to_string(), true),
    };
    let snapshots_dir = args
        .and_then(|a| a.get("snapshots_dir"))
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let call_node = args
        .and_then(|a| a.get("call_node"))
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty());
    let call_card = args
        .and_then(|a| a.get("call_card"))
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty());
    let react_spec = args
        .and_then(|a| a.get("react_spec"))
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty());

    let action = if let (Some(node), Some(card)) = (call_node, call_card) {
        ReplayAction::Call {
            node: node.to_string(),
            card: card.to_string(),
        }
    } else if let Some(spec) = react_spec {
        match parse_react_spec(spec) {
            Ok((start_tag, max_time, seeds)) => ReplayAction::React {
                start_tag,
                max_time,
                seeds,
            },
            Err(e) => return (format!("ERR {e}"), true),
        }
    } else {
        ReplayAction::Auto
    };

    let canvas = match Canvas::from_file(canvas_path) {
        Ok(c) => c,
        Err(e) => return (format!("ERR {e}"), true),
    };
    let opts = ReplayOptions {
        from_seq,
        snapshots_dir,
        action,
        apply: false, // MCP replay is always safe isolated dry-run!
        ..ReplayOptions::default()
    };
    match replay_from_journal(&journal_path, &canvas, SignalGroupController, &opts) {
        Ok(report) => (report.format_cards(), !report.passed),
        Err(e) => (format!("ERR replay failed: {e}"), true),
    }
}

fn is_failure_card(reply: &str) -> bool {
    reply.starts_with("ERR ")
        || reply.starts_with("DENIED ")
        || reply.starts_with("status: failed")
        || reply.starts_with("status: spawn_error")
        || reply.starts_with("status: wait_error")
}

fn server_instructions() -> &'static str {
    concat!(
        "Taut is a local Linux kernel-sandboxed workspace (Landlock filesystem/TCP isolation, ",
        "seccomp-bpf, cgroup v2 resource budgets and auto-freeze) with snapshot rollback and ",
        "human-in-the-loop approvals.\n\n",
        "How to orient first:\n",
        "1. Call `taut_status` to discover which nodes exist in the active workspace and their state.\n",
        "2. Call `taut_inspect` on a node to see its command, plain-language `permissions`, ",
        "`state_dir`, and example input (`verify_card`).\n\n",
        "How to run work safely:\n",
        "- Prefer `taut_step` when mutating a node's `state_dir`: it snapshots before running, ",
        "commits on success, and automatically rolls back state on any error.\n",
        "- Use `taut_call` for read-only queries or stateless nodes; idle nodes wake on demand and ",
        "freeze automatically.\n",
        "- For `taut_shim exec` nodes (e.g. shell or python), pass the command/script string as `card`.\n\n",
        "Human-in-the-loop boundaries:\n",
        "- Use `taut_propose_reload` or `taut_propose_decision` to queue non-blocking proposals for ",
        "human approval (you cannot live-reload permissions or approve/reject reviews).\n",
        "- Use `taut_andon_pull` only for real safety stops or severe anomalies: it freezes the entire ",
        "workspace until the human clears it from the host CLI.\n",
        "- On errors, check `taut_faults`, `taut_logs`, and `taut_events`, or rewind with `taut_snapshots` / `taut_restore`."
    )
}

fn tools_manifest_json() -> &'static str {
    r#"[
{"name":"taut_status","description":"Start here: list all nodes in the active Taut sandboxed workspace along with their live state (running/frozen/stopped), PIDs, memory/CPU usage, resource limits, Andon halt state, Kanban WIP usage, and fault count.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},
{"name":"taut_graph","description":"Show the workspace dependency graph in execution order (topological levels, GC reachability, and declared/active node-to-node call permissions).","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},
{"name":"taut_inspect","description":"Inspect one workspace node in detail before calling it: shows its command, plain-language permissions (network, Landlock ro/rw paths, seccomp), example input (verify_card), resource limits, state_dir, active leases/tx, and recent faults.","inputSchema":{"type":"object","properties":{"node":{"type":"string","description":"Workspace node name from taut_status"}},"required":["node"],"additionalProperties":false}},
{"name":"taut_faults","description":"Inspect recent workspace faults (crashes, OOM kills, blocked calls, WIP limit hits, and supervisor errors) with captured stderr output.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},
{"name":"taut_reviews","description":"List pending and resolved human review items (proposed workspace reloads and decisions). Only the human operator can approve or reject reviews via the host CLI.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},
{"name":"taut_propose_reload","description":"Submit a non-blocking review proposal to reload the workspace from a .canvas file without stopping running nodes. Snapshots the validated config and plain-language permission diff for the human to approve via 'taut approve <id>'.","inputSchema":{"type":"object","properties":{"canvas_path":{"type":"string","description":"Path to the proposed .canvas file"},"summary":{"type":"string","description":"Optional plain-English explanation of why this change is proposed"}},"required":["canvas_path"],"additionalProperties":false}},
{"name":"taut_propose_decision","description":"Submit a non-blocking review card asking the human to sign off on a design choice or completed increment without halting the workspace.","inputSchema":{"type":"object","properties":{"summary":{"type":"string","description":"Short one-line summary of the decision or increment"},"detail":{"type":"string","description":"Context or options for the human reviewer"}},"required":["summary"],"additionalProperties":false}},
{"name":"taut_session","description":"Inspect the live workspace session state (session checkpoint path, active pinned nodes, WIP limit, and latest snapshot IDs).","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},
{"name":"taut_checkpoint","description":"Atomically save the live workspace session state (pinned nodes, WIP limit, snapshot refs) to the daemon's configured session file.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},
{"name":"taut_verify","description":"Run an isolated, zero-residue smoke test of a .canvas file (or single node) inside a temporary state_dir and Landlock sandbox before proposing a reload.","inputSchema":{"type":"object","properties":{"canvas_path":{"type":"string","description":"Path to the .canvas file to verify"},"node":{"type":"string","description":"Optional single node name to verify"}},"required":["canvas_path"],"additionalProperties":false}},
{"name":"taut_diff","description":"Safely preview what a .canvas change would do with zero side effects: shows added/updated/removed nodes, plain-language permission summaries, and escalation warnings (internet, host paths, sandbox weakening). Compares against the live daemon by default, or offline against base_canvas_path.","inputSchema":{"type":"object","properties":{"canvas_path":{"type":"string","description":"Path to the proposed .canvas file"},"base_canvas_path":{"type":"string","description":"Optional baseline .canvas file for offline diffing without a running daemon"}},"required":["canvas_path"],"additionalProperties":false}},
{"name":"taut_replay","description":"Dry-run replay from a Taut event journal: rewinds to the logged snapshot at from_seq inside an isolated temp sandbox and deterministically re-runs a failed call (call_node + call_card) or Reactor wave.","inputSchema":{"type":"object","properties":{"journal_path":{"type":"string","description":"Path to Taut journal log file"},"canvas_path":{"type":"string","description":"Path to declarative .canvas file"},"from_seq":{"type":"integer","description":"Journal event seq number to rewind to"},"snapshots_dir":{"type":"string","description":"Path to snapshot store directory (required when rewinding stateful nodes)"},"call_node":{"type":"string","description":"Optional node name to call on rewound state"},"call_card":{"type":"string","description":"Optional request input to send to call_node"},"react_spec":{"type":"string","description":"Optional modified Reactor wave spec, e.g. '0,0 until=10 source.x=20'"}},"required":["journal_path","canvas_path","from_seq"],"additionalProperties":false}},
{"name":"taut_logs","description":"Read the captured stderr ring-buffer for a specific workspace node.","inputSchema":{"type":"object","properties":{"node":{"type":"string","description":"Workspace node name"}},"required":["node"],"additionalProperties":false}},
{"name":"taut_call","description":"Wake a workspace node on demand, send it one text input (e.g. a shell command or script for a taut_shim exec node — check taut_inspect first), return its output, and release the lease so it auto-freezes when idle.","inputSchema":{"type":"object","properties":{"node":{"type":"string","description":"Target workspace node name from taut_status"},"card":{"type":"string","description":"Request text/command to send to the node"}},"required":["node","card"],"additionalProperties":false}},
{"name":"taut_react","description":"Execute a deterministic multi-node Reactor wave across wired workspace nodes at logical tag (t,m).","inputSchema":{"type":"object","properties":{"spec":{"type":"string","description":"Arguments for REACT, e.g. '0,0 until=10 source.x=10'"}},"required":["spec"],"additionalProperties":false}},
{"name":"taut_step","description":"Safely execute a state-changing command on a stateful workspace node with automatic rollback: snapshots the node's state_dir first, runs your input inside Landlock + seccomp + cgroup limits, commits on success (commit_on_ok=true), or rolls back state automatically on any failure.","inputSchema":{"type":"object","properties":{"node":{"type":"string","description":"Stateful workspace node name (has state_dir in taut_status)"},"card":{"type":"string","description":"Request text/command to execute (check taut_inspect for node format)"},"commit_on_ok":{"type":"boolean","description":"Commit snapshot on success (default true; set false for an automatic dry-run rollback)"}},"required":["node","card"],"additionalProperties":false}},
{"name":"taut_pin","description":"Pin a workspace node to keep it awake (counts toward the workspace max_pinned WIP limit and respects Andon halt).","inputSchema":{"type":"object","properties":{"node":{"type":"string","description":"Workspace node name to keep running"}},"required":["node"],"additionalProperties":false}},
{"name":"taut_unpin","description":"Unpin a workspace node so it and any unused dependencies automatically freeze and stop after their cooldown.","inputSchema":{"type":"object","properties":{"node":{"type":"string","description":"Workspace node name to unpin"}},"required":["node"],"additionalProperties":false}},
{"name":"taut_tx_begin","description":"Begin a manual freeze-consistent transaction across one or more space-separated stateful nodes (prefer taut_step for single-node atomic commands).","inputSchema":{"type":"object","properties":{"node":{"type":"string","description":"Node name or space-separated list of stateful nodes"}},"required":["node"],"additionalProperties":false}},
{"name":"taut_tx_begin_subgraph","description":"Begin one coordinated atomic transaction across a root node and all stateful nodes reachable via its declared pulls.","inputSchema":{"type":"object","properties":{"root":{"type":"string","description":"Root workspace node whose reachable stateful subgraph to snapshot"}},"required":["root"],"additionalProperties":false}},
{"name":"taut_tx_commit","description":"Commit an open single-node or multi-node transaction by member node name or numeric tx_id.","inputSchema":{"type":"object","properties":{"node":{"type":"string","description":"Member node name or numeric tx_id"}},"required":["node"],"additionalProperties":false}},
{"name":"taut_tx_rollback","description":"Atomically roll back an open single-node or multi-node transaction, restoring all participating nodes' state_dir snapshots.","inputSchema":{"type":"object","properties":{"node":{"type":"string","description":"Member node name or numeric tx_id"}},"required":["node"],"additionalProperties":false}},
{"name":"taut_snapshot","description":"Take a named freeze-consistent snapshot of a stateful node's state_dir.","inputSchema":{"type":"object","properties":{"node":{"type":"string","description":"Stateful workspace node name"},"label":{"type":"string","description":"Optional human-readable snapshot label"}},"required":["node"],"additionalProperties":false}},
{"name":"taut_snapshots","description":"List all saved snapshots for a stateful workspace node.","inputSchema":{"type":"object","properties":{"node":{"type":"string","description":"Stateful workspace node name"}},"required":["node"],"additionalProperties":false}},
{"name":"taut_restore","description":"Stop a stateful node and atomically restore its state_dir to a previous snapshot ID from taut_snapshots.","inputSchema":{"type":"object","properties":{"node":{"type":"string","description":"Stateful workspace node name"},"snap_id":{"type":"string","description":"Snapshot ID from taut_snapshots"}},"required":["node","snap_id"],"additionalProperties":false}},
{"name":"taut_andon","description":"Check whether the workspace Andon emergency halt is clear or active.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},
{"name":"taut_andon_pull","description":"Emergency stop: pull the Andon cord to immediately freeze all running workspace nodes and summon the human. Use only for real safety/anomaly stops (use taut_propose_decision for normal questions); only the human can clear Andon from the host CLI.","inputSchema":{"type":"object","properties":{"reason":{"type":"string","description":"Clear explanation of the anomaly or safety stop"}},"required":["reason"],"additionalProperties":false}},
{"name":"taut_events","description":"Read recent structured workspace event cards (spawns, freezes, transactions, snapshots, reviews, faults) from the running daemon.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}}
]"#
}
