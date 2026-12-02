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
use taut::control::{default_socket_path, pull_external, send_command};
use taut::diff::diff_canvases;
use taut::freezer::SignalGroupController;
use taut::json::{self, JsonValue, escape_json_str};
use taut::replay::{ReplayAction, ReplayOptions, parse_react_spec, replay_from_journal};
use taut::verify::{VerifyOptions, verify_canvas};

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let sock_path = resolve_sock_path(&args[1..]);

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
                    r#"{{"jsonrpc":"2.0","id":{id_json},"result":{{"protocolVersion":{},"capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"taut-mcp","version":"0.1.0"}}}}}}"#,
                    escape_json_str(proto)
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

fn resolve_sock_path(args: &[String]) -> PathBuf {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--sock"
            && let Some(p) = iter.next()
        {
            return PathBuf::from(p);
        }
    }
    if let Ok(env_sock) = std::env::var("TAUT_SOCK")
        && !env_sock.trim().is_empty()
    {
        return PathBuf::from(env_sock);
    }
    default_socket_path()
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

fn tools_manifest_json() -> &'static str {
    r#"[
{"name":"taut_status","description":"Inspect live Taut Canvas status (backend, Andon halt state, Kanban WIP usage, fault summary, node states, PIDs, memory usage, last errors, and resource limits).","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},
{"name":"taut_graph","description":"Inspect the Canvas dependency DAG in Reactor topological order (levels, GC reachability, declared and active capability pulls).","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},
{"name":"taut_inspect","description":"Inspect a single Canvas node in detail: lifecycle state, command, pinned SHA-256 digest, effective Landlock ro/rw paths, seccomp mode, declared pulls, active inbound leases, Reactor ports/wires, resource budgets, active tx/snapshot, stderr summary, and recent faults.","inputSchema":{"type":"object","properties":{"node":{"type":"string","description":"Canvas node name to inspect"}},"required":["node"],"additionalProperties":false}},
{"name":"taut_faults","description":"Inspect recent Canvas faults (crashes, OOM kills, pull rejections, WIP limit hits, and supervisor I/O errors) with captured stderr tails.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},
{"name":"taut_reviews","description":"Inspect pending and resolved Kanban human review items (proposed Canvas reloads and decisions). Only a human operator can approve or reject reviews via the host CLI.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},
{"name":"taut_propose_reload","description":"Submit a non-blocking Kanban review card proposing a Canvas reload without halting running nodes. Captures the validated Canvas snapshot and plain-language permission diff for human approval via 'taut approve <id>'.","inputSchema":{"type":"object","properties":{"canvas_path":{"type":"string","description":"Path to the proposed .canvas file"},"summary":{"type":"string","description":"Optional plain-English explanation of why this change is proposed"}},"required":["canvas_path"],"additionalProperties":false}},
{"name":"taut_propose_decision","description":"Submit a non-blocking Kanban review card requesting human sign-off on a completed increment or design choice without freezing the Canvas via Andon.","inputSchema":{"type":"object","properties":{"summary":{"type":"string","description":"Short one-line summary of the decision or increment"},"detail":{"type":"string","description":"Context or options for the human reviewer"}},"required":["summary"],"additionalProperties":false}},
{"name":"taut_session","description":"Inspect the live Canvas session state (session file path, active pinned roots, wip_limit, and latest snapshot refs).","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},
{"name":"taut_checkpoint","description":"Atomically persist the live Canvas session state (pinned roots, wip_limit, snapshot refs) to the configured --session checkpoint file.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},
{"name":"taut_verify","description":"Run an isolated, zero-residue dry-run install and contract smoke verification of a declarative Canvas file (or single node) inside a temporary state_dir and Landlock sandbox.","inputSchema":{"type":"object","properties":{"canvas_path":{"type":"string","description":"Path to the .canvas file to verify"},"node":{"type":"string","description":"Optional single node name to verify"}},"required":["canvas_path"],"additionalProperties":false}},
{"name":"taut_diff","description":"Preview a Canvas change safely with zero side effects: shows added, updated, removed, and unchanged nodes plus plain-language permission summaries and escalation warnings (internet, host paths, pulls, sandbox weakening). Compares against the live daemon by default, or offline against base_canvas_path.","inputSchema":{"type":"object","properties":{"canvas_path":{"type":"string","description":"Path to the proposed .canvas file"},"base_canvas_path":{"type":"string","description":"Optional baseline .canvas file for offline diffing without a running daemon"}},"required":["canvas_path"],"additionalProperties":false}},
{"name":"taut_replay","description":"Automated Kaizen replay: rewind to the exact logged snapshot at from_seq in a Kaizen journal inside a safe isolated dry-run sandbox and deterministically re-run a failed step (call_node + call_card) or Reactor wave (auto-extracted or react_spec).","inputSchema":{"type":"object","properties":{"journal_path":{"type":"string","description":"Path to Kaizen journal log file"},"canvas_path":{"type":"string","description":"Path to declarative Canvas file"},"from_seq":{"type":"integer","description":"Journal event seq number to rewind to"},"snapshots_dir":{"type":"string","description":"Path to snapshot store directory (required when rewinding stateful nodes)"},"call_node":{"type":"string","description":"Optional node name to call on rewound state"},"call_card":{"type":"string","description":"Optional request card to send to call_node"},"react_spec":{"type":"string","description":"Optional modified Reactor wave spec, e.g. '0,0 until=10 source.x=20'"}},"required":["journal_path","canvas_path","from_seq"],"additionalProperties":false}},
{"name":"taut_logs","description":"Read the captured per-node stderr ring-buffer from the Taut supervisor.","inputSchema":{"type":"object","properties":{"node":{"type":"string","description":"Canvas node name"}},"required":["node"],"additionalProperties":false}},
{"name":"taut_call","description":"Pull a capability handle to a Canvas node on demand, send one text card directly over SOCK_SEQPACKET, return its response card, and release the lease.","inputSchema":{"type":"object","properties":{"node":{"type":"string","description":"Target Canvas node name"},"card":{"type":"string","description":"Request card text (e.g. shell command for a taut_shim exec node)"}},"required":["node","card"],"additionalProperties":false}},
{"name":"taut_react","description":"Execute a deterministic Lingua Franca Reactor wave across wired Canvas nodes at logical tag (t,m).","inputSchema":{"type":"object","properties":{"spec":{"type":"string","description":"Arguments for REACT, e.g. '0,0 until=10 source.x=10'"}},"required":["spec"],"additionalProperties":false}},
{"name":"taut_step","description":"Execute an atomic Poka-Yoke step on a Local-Stateful Canvas node: automatically runs TX_BEGIN, calls the node inside its Landlock + cgroup sandbox, and either commits on success (commit_on_ok=true) or automatically rolls back state on any failure.","inputSchema":{"type":"object","properties":{"node":{"type":"string","description":"Local-Stateful Canvas node name"},"card":{"type":"string","description":"Request card text to execute"},"commit_on_ok":{"type":"boolean","description":"Commit transaction on success (default true; false runs as dry-run and rolls back)"}},"required":["node","card"],"additionalProperties":false}},
{"name":"taut_pin","description":"Pin a Canvas node as a GC root (subject to Kanban WIP limit and Andon gate).","inputSchema":{"type":"object","properties":{"node":{"type":"string"}},"required":["node"],"additionalProperties":false}},
{"name":"taut_unpin","description":"Unpin a Canvas node from GC roots, cascading hysteresis freeze and stop to unused dependencies.","inputSchema":{"type":"object","properties":{"node":{"type":"string"}},"required":["node"],"additionalProperties":false}},
{"name":"taut_tx_begin","description":"Begin a coordinated freeze-consistent transaction on one or more space-separated Local-Stateful nodes.","inputSchema":{"type":"object","properties":{"node":{"type":"string","description":"Node name or space-separated list of Local-Stateful nodes"}},"required":["node"],"additionalProperties":false}},
{"name":"taut_tx_begin_subgraph","description":"Walk the declared pulls DAG from a root node and begin a single coordinated atomic transaction across all reachable Local-Stateful nodes.","inputSchema":{"type":"object","properties":{"root":{"type":"string","description":"Root Canvas node whose reachable Local-Stateful subgraph to snapshot"}},"required":["root"],"additionalProperties":false}},
{"name":"taut_tx_commit","description":"Commit an active single-node or multi-node transaction by member node name or numeric tx_id.","inputSchema":{"type":"object","properties":{"node":{"type":"string","description":"Member node name or numeric tx_id"}},"required":["node"],"additionalProperties":false}},
{"name":"taut_tx_rollback","description":"Atomically roll back an active single-node or multi-node transaction by member node name or numeric tx_id.","inputSchema":{"type":"object","properties":{"node":{"type":"string","description":"Member node name or numeric tx_id"}},"required":["node"],"additionalProperties":false}},
{"name":"taut_snapshot","description":"Take a named freeze-consistent Kaizen snapshot of a Local-Stateful node's state_dir.","inputSchema":{"type":"object","properties":{"node":{"type":"string"},"label":{"type":"string"}},"required":["node"],"additionalProperties":false}},
{"name":"taut_snapshots","description":"List all Kaizen snapshots recorded for a Local-Stateful node.","inputSchema":{"type":"object","properties":{"node":{"type":"string"}},"required":["node"],"additionalProperties":false}},
{"name":"taut_restore","description":"Kaizen time-travel: stop a node and restore its state_dir atomically from a snapshot ID.","inputSchema":{"type":"object","properties":{"node":{"type":"string"},"snap_id":{"type":"string"}},"required":["node","snap_id"],"additionalProperties":false}},
{"name":"taut_andon","description":"Inspect whether the Canvas Andon cord is clear or halted.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},
{"name":"taut_andon_pull","description":"Pull the Canvas Andon cord to immediately freeze all running nodes and summon human intervention. Only a human operator can clear Andon via the host CLI.","inputSchema":{"type":"object","properties":{"reason":{"type":"string","description":"Clear explanation of the anomaly or decision needed"}},"required":["reason"],"additionalProperties":false}},
{"name":"taut_events","description":"Read the recorded Kaizen session event cards from the running Taut daemon.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}}
]"#
}
