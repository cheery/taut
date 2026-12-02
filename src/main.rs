use std::fs;
use std::io;
use std::path::PathBuf;
use std::time::Duration;

use taut::bundle::{
    ImportLimits, PackOptions, default_sig_path, default_store_dir, export_bundle_tar,
    import_bundle_tar_with_limits, list_bundles, load_bundle_manifest, pack_bundle,
    resolve_bundle_ref, sign_bundle_tar, verify_bundle_dir, verify_bundle_tar_signature,
};
use taut::canvas::{Canvas, ResourceLimits, parse_byte_size};
use taut::control::{
    default_socket_path, named_socket_path, open_watch, pull_external, recv_watch_card,
    send_command,
};
use taut::diff::diff_canvases;
use taut::doctor::{AddNodeOptions, NodeEntrySource, add_node_to_canvas, run_doctor};
use taut::freezer::{CgroupV2Controller, ProcessController, SignalGroupController, probe_cgroup_root};
use taut::journal::Journal;
use taut::linux;
use taut::replay::{ReplayAction, ReplayOptions, parse_react_spec, replay_from_journal};
use taut::sha256;
use taut::supervisor::Supervisor;
use taut::systemd::{
    SystemdUnitConfig, default_state_root, default_user_unit_dir, render_mcp_config_json_named,
    uninstall_unit,
};
use taut::top::run_top;
use taut::verify::{VerifyOptions, verify_canvas};

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("init") => run_init_cmd(&args[2..]),
        Some("doctor") => run_doctor_cmd(&args[2..]),
        Some("add") => run_add_cmd(&args[2..]),
        Some("run") => {
            let canvas_path = require_arg(
                &args,
                2,
                "taut run <canvas_file> [--cgroup-root <dir>] [--log <file>] [--snapshots <dir>]",
            )?;
            let cgroup_arg = parse_flag(&args[3..], "--cgroup-root").map(PathBuf::from);
            let log_arg = parse_flag(&args[3..], "--log").map(PathBuf::from);
            let snap_arg = parse_flag(&args[3..], "--snapshots").map(PathBuf::from);
            let canvas = load_canvas(canvas_path)?;
            with_backend(cgroup_arg, |controller| {
                run_oneshot(canvas, controller, log_arg, snap_arg)
            })
        }
        Some("verify") => {
            let canvas_path = require_arg(
                &args,
                2,
                "taut verify <canvas_file> [--node <name>] [--timeout-ms <ms>] [--cgroup-root <dir>]",
            )?;
            let node_filter = parse_flag(&args[3..], "--node").map(str::to_string);
            let cgroup_arg = parse_flag(&args[3..], "--cgroup-root").map(PathBuf::from);
            let timeout = match parse_flag(&args[3..], "--timeout-ms") {
                Some(v) => {
                    let ms = v.parse::<u64>().map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("invalid --timeout-ms '{v}'"),
                        )
                    })?;
                    Duration::from_millis(ms)
                }
                None => VerifyOptions::default().timeout,
            };
            let canvas = load_canvas(canvas_path)?;
            let opts = VerifyOptions {
                node_filter,
                timeout,
                ..VerifyOptions::default()
            };
            let mut all_ok = false;
            with_backend(cgroup_arg, |controller| {
                let report = verify_canvas(&canvas, controller, &opts)?;
                println!("{}", report.format_cards());
                all_ok = report.all_passed();
                Ok(())
            })?;
            if !all_ok {
                std::process::exit(1);
            }
            Ok(())
        }
        Some("daemon") => {
            let canvas_path = require_arg(
                &args,
                2,
                "taut daemon <canvas_file> [--name <unit> | --sock <path>] [--cgroup-root <dir>] [--log <file>] [--snapshots <dir>] [--session <file>] [--max-pinned <n>]",
            )?;
            let sock_path = sock_from_args(&args[3..])?;
            let cgroup_arg = parse_flag(&args[3..], "--cgroup-root").map(PathBuf::from);
            let log_arg = parse_flag(&args[3..], "--log").map(PathBuf::from);
            let snap_arg = parse_flag(&args[3..], "--snapshots").map(PathBuf::from);
            let session_arg = parse_flag(&args[3..], "--session").map(PathBuf::from);
            let max_pinned = parse_flag(&args[3..], "--max-pinned")
                .map(|v| {
                    v.parse::<usize>().map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, format!("invalid --max-pinned '{v}'"))
                    })
                })
                .transpose()?;
            let mut canvas = load_canvas(canvas_path)?;
            if let Some(n) = max_pinned {
                canvas.max_pinned = Some(n);
                canvas
                    .validate()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            }
            with_backend(cgroup_arg, |controller| {
                run_daemon(canvas, controller, sock_path, log_arg, snap_arg, session_arg)
            })
        }
        Some("status") => run_simple_cmd(&args[2..], "STATUS"),
        Some("graph") => run_simple_cmd(&args[2..], "GRAPH"),
        Some("inspect") => {
            let node = require_arg(&args, 2, "taut inspect <node> [--sock <path>]")?;
            run_simple_cmd(&args[3..], &format!("INSPECT {node}"))
        }
        Some("faults") => run_simple_cmd(&args[2..], "FAULTS"),
        Some("reviews") => run_simple_cmd(&args[2..], "REVIEWS"),
        Some("review") => {
            let id = require_arg(&args, 2, "taut review <id> [--sock <path>]")?;
            run_simple_cmd(&args[3..], &format!("REVIEW {id}"))
        }
        Some("propose-reload") => {
            let canvas_path = require_arg(
                &args,
                2,
                "taut propose-reload <canvas_file> [--summary <text>] [--sock <path>]",
            )?;
            let flags = &args[3..];
            let abs = fs::canonicalize(canvas_path).unwrap_or_else(|_| PathBuf::from(canvas_path));
            let cmd = match parse_flag(flags, "--summary") {
                Some(sum) => format!("PROPOSE_RELOAD operator {} -- {sum}", abs.display()),
                None => format!("PROPOSE_RELOAD operator {}", abs.display()),
            };
            run_simple_cmd(flags, &cmd)
        }
        Some("propose-decision") => {
            let summary = require_arg(
                &args,
                2,
                "taut propose-decision <summary> <detail> [--sock <path>]",
            )?;
            let detail = require_arg(
                &args,
                3,
                "taut propose-decision <summary> <detail> [--sock <path>]",
            )?;
            run_simple_cmd(&args[4..], &format!("PROPOSE_DECISION operator {summary} | {detail}"))
        }
        Some("approve") => {
            let id = require_arg(&args, 2, "taut approve <id> [--note <text>] [--sock <path>]")?;
            let flags = &args[3..];
            let cmd = match parse_flag(flags, "--note") {
                Some(note) => format!("APPROVE {id} {note}"),
                None => format!("APPROVE {id}"),
            };
            run_simple_cmd(flags, &cmd)
        }
        Some("reject") => {
            let id = require_arg(&args, 2, "taut reject <id> [reason] [--sock <path>]")?;
            let (reason, flag_args) = match args.get(3).map(String::as_str) {
                Some(tok) if !tok.starts_with("--") => (Some(tok), &args[4..]),
                _ => (None, &args[3..]),
            };
            let cmd = match reason {
                Some(r) => format!("REJECT {id} {r}"),
                None => format!("REJECT {id}"),
            };
            run_simple_cmd(flag_args, &cmd)
        }
        Some("session") => run_simple_cmd(&args[2..], "SESSION"),
        Some("checkpoint") => run_simple_cmd(&args[2..], "CHECKPOINT"),
        Some("logs") => {
            let node = require_arg(&args, 2, "taut logs <node> [--sock <path>]")?;
            run_simple_cmd(&args[3..], &format!("LOGS {node}"))
        }
        Some("wip") => {
            let val = require_arg(&args, 2, "taut wip <n|unlimited> [--sock <path>]")?;
            run_simple_cmd(&args[3..], &format!("WIP {val}"))
        }
        Some("andon") => run_simple_cmd(&args[2..], "ANDON"),
        Some("andon-pull") => {
            let reason = require_arg(&args, 2, "taut andon-pull <reason> [--sock <path>]")?;
            run_simple_cmd(&args[3..], &format!("ANDON_PULL {reason}"))
        }
        Some("andon-clear") => run_simple_cmd(&args[2..], "ANDON_CLEAR"),
        Some("events") => run_simple_cmd(&args[2..], "EVENTS"),
        Some("shutdown") => run_simple_cmd(&args[2..], "SHUTDOWN"),
        Some("pin") => {
            let node = require_arg(&args, 2, "taut pin <node> [--sock <path>]")?;
            run_simple_cmd(&args[3..], &format!("PIN {node}"))
        }
        Some("unpin") => {
            let node = require_arg(&args, 2, "taut unpin <node> [--sock <path>]")?;
            run_simple_cmd(&args[3..], &format!("UNPIN {node}"))
        }
        Some("diff") => run_diff_cmd(&args[2..]),
        Some("reload") => {
            let sub = &args[2..];
            if sub.iter().any(|a| a == "--undo") {
                run_simple_cmd(sub, "RELOAD_UNDO")
            } else {
                let dry_run = sub.iter().any(|a| a == "--dry-run");
                let mut canvas_path: Option<&str> = None;
                let mut i = 0;
                while i < sub.len() {
                    if sub[i] == "--sock" || sub[i] == "--name" {
                        i += 2;
                        continue;
                    }
                    if !sub[i].starts_with("--") && canvas_path.is_none() {
                        canvas_path = Some(sub[i].as_str());
                    }
                    i += 1;
                }
                let canvas_path = canvas_path.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "usage: taut reload <canvas_file> [--dry-run] [--sock <path>] | taut reload --undo [--sock <path>]",
                    )
                })?;
                let abs =
                    fs::canonicalize(canvas_path).unwrap_or_else(|_| PathBuf::from(canvas_path));
                let verb = if dry_run { "DIFF" } else { "RELOAD" };
                run_simple_cmd(sub, &format!("{verb} {}", abs.display()))
            }
        }
        Some("snapshot") => {
            let node = require_arg(&args, 2, "taut snapshot <node> [label] [--sock <path>]")?;
            let (label, flag_args) = match args.get(3).map(|s| s.as_str()) {
                Some(tok) if !tok.starts_with("--") => (Some(tok), &args[4..]),
                _ => (None, &args[3..]),
            };
            let cmd = match label {
                Some(l) => format!("SNAPSHOT {node} {l}"),
                None => format!("SNAPSHOT {node}"),
            };
            run_simple_cmd(flag_args, &cmd)
        }
        Some("snapshots") => {
            let node = require_arg(&args, 2, "taut snapshots <node> [--sock <path>]")?;
            run_simple_cmd(&args[3..], &format!("SNAPSHOTS {node}"))
        }
        Some("restore") => {
            let node = require_arg(&args, 2, "taut restore <node> <snap_id> [--sock <path>]")?;
            let snap_id = require_arg(&args, 3, "taut restore <node> <snap_id> [--sock <path>]")?;
            run_simple_cmd(&args[4..], &format!("RESTORE {node} {snap_id}"))
        }
        Some("tx-begin") => {
            let mut nodes = Vec::new();
            let mut idx = 2usize;
            while idx < args.len() && !args[idx].starts_with("--") {
                nodes.push(args[idx].as_str());
                idx += 1;
            }
            if nodes.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "usage: taut tx-begin <node1> [node2 ...] [--sock <path>]",
                ));
            }
            run_simple_cmd(&args[idx..], &format!("TX_BEGIN {}", nodes.join(" ")))
        }
        Some("tx-begin-subgraph") => {
            let root = require_arg(&args, 2, "taut tx-begin-subgraph <root_node> [--sock <path>]")?;
            run_simple_cmd(&args[3..], &format!("TX_BEGIN_SUBGRAPH {root}"))
        }
        Some("tx-commit") => {
            let target = require_arg(&args, 2, "taut tx-commit <node|tx_id> [--sock <path>]")?;
            run_simple_cmd(&args[3..], &format!("TX_COMMIT {target}"))
        }
        Some("tx-rollback") => {
            let target = require_arg(&args, 2, "taut tx-rollback <node|tx_id> [--sock <path>]")?;
            run_simple_cmd(&args[3..], &format!("TX_ROLLBACK {target}"))
        }
        Some("watch") => {
            let sock = sock_from_args(&args[2..])?;
            let fd = open_watch(&sock)?;
            while let Some(card) = recv_watch_card(&fd)? {
                println!("{card}\n");
            }
            Ok(())
        }
        Some("top") => {
            let flags = &args[2..];
            let sock = sock_from_args(flags)?;
            let once = flags.iter().any(|a| a == "--once");
            let no_color = once
                || flags.iter().any(|a| a == "--no-color")
                || std::env::var_os("NO_COLOR").is_some();
            let interval = match parse_flag(flags, "--interval-ms") {
                Some(v) => {
                    let ms = v.parse::<u64>().map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("invalid --interval-ms '{v}'"),
                        )
                    })?;
                    Duration::from_millis(ms)
                }
                None => Duration::from_millis(1000),
            };
            run_top(&sock, once, interval, !no_color)
        }
        Some("call") => {
            let node = require_arg(&args, 2, "taut call <node> <card> [--name <unit> | --sock <path>]")?;
            let payload = require_arg(&args, 3, "taut call <node> <card> [--name <unit> | --sock <path>]")?;
            let sock = sock_from_args(&args[4..])?;
            let handle = pull_external(&sock, node)?;
            handle.send_card(payload)?;
            match handle.recv_card()? {
                Some(reply) => println!("{reply}"),
                None => eprintln!("[taut] peer closed connection without reply"),
            }
            Ok(())
        }
        Some("react") => {
            let mut tokens = Vec::new();
            let mut idx = 2usize;
            while idx < args.len() && !args[idx].starts_with("--") {
                tokens.push(args[idx].as_str());
                idx += 1;
            }
            if tokens.len() < 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "usage: taut react <tag> [until=<max_t>] <node.port=val> [...] [--sock <path>]",
                ));
            }
            run_simple_cmd(&args[idx..], &format!("REACT {}", tokens.join(" ")))
        }
        Some("journal") => {
            let path = require_arg(&args, 2, "taut journal <log_file>")?;
            let cards = Journal::read_cards(&PathBuf::from(path))?;
            println!("cards: {}\n", cards.len());
            for card in cards {
                println!("{card}\n");
            }
            Ok(())
        }
        Some("hash") => {
            let program = require_arg(&args, 2, "taut hash <binary>")?;
            let resolved = sha256::resolve_executable(program)?;
            let digest = sha256::sha256_file(&resolved)?;
            println!("sha256: {digest}");
            Ok(())
        }
        Some("replay") => {
            let usage = "taut replay <journal_file> --canvas <canvas_file> --from <seq> [--snapshots <dir>] [--call <node> <card>] [--react <spec>] [--apply] [--timeout-ms <ms>] [--cgroup-root <dir>]";
            let journal_path = PathBuf::from(require_arg(&args, 2, usage)?);
            let rest = &args[3..];
            let canvas_path = parse_flag(rest, "--canvas")
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("missing --canvas\nusage: {usage}")))?;
            let from_seq: usize = parse_flag(rest, "--from")
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("missing --from <seq>\nusage: {usage}")))?
                .parse()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid integer for --from"))?;
            let snapshots_dir = parse_flag(rest, "--snapshots").map(PathBuf::from);
            let cgroup_arg = parse_flag(rest, "--cgroup-root").map(PathBuf::from);
            let apply = rest.iter().any(|a| a == "--apply");
            let timeout = match parse_flag(rest, "--timeout-ms") {
                Some(v) => {
                    let ms = v.parse::<u64>().map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, format!("invalid --timeout-ms '{v}'"))
                    })?;
                    Duration::from_millis(ms)
                }
                None => ReplayOptions::default().timeout,
            };

            let call_pair = parse_flag_pair(rest, "--call")?;
            let react_spec = parse_flag(rest, "--react");
            if call_pair.is_some() && react_spec.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--call and --react are mutually exclusive",
                ));
            }
            let action = if let Some((node, card)) = call_pair {
                ReplayAction::Call {
                    node: node.to_string(),
                    card: card.to_string(),
                }
            } else if let Some(spec) = react_spec {
                let (start_tag, max_time, seeds) = parse_react_spec(spec)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                ReplayAction::React {
                    start_tag,
                    max_time,
                    seeds,
                }
            } else {
                ReplayAction::Auto
            };

            let canvas = load_canvas(canvas_path)?;
            let opts = ReplayOptions {
                from_seq,
                snapshots_dir,
                action,
                apply,
                timeout,
            };
            let mut ok = false;
            with_backend(cgroup_arg, |controller| {
                let report = replay_from_journal(&journal_path, &canvas, controller, &opts)?;
                println!("{}", report.format_cards());
                ok = report.passed;
                Ok(())
            })?;
            if !ok {
                std::process::exit(1);
            }
            Ok(())
        }
        Some("service") => run_service_cmd(&args[2..]),
        Some("pack") => run_pack_cmd(&args[2..]),
        Some("bundle") => run_bundle_cmd(&args[2..]),
        Some("bundles") => run_bundle_list(&args[2..]),
        Some("bundle-verify") => run_bundle_verify(&args[2..]),
        Some("mcp-config") => {
            let flags = &args[2..];
            let sock = sock_from_args(flags)?;
            let server_name = parse_flag(flags, "--name").unwrap_or("taut");
            let mcp_bin = match parse_flag(flags, "--bin") {
                Some(p) => PathBuf::from(p),
                None => {
                    let exe = std::env::current_exe()?;
                    exe.with_file_name("taut_mcp")
                }
            };
            println!("{}", render_mcp_config_json_named(server_name, &mcp_bin, &sock));
            Ok(())
        }
        _ => {
            print_usage();
            std::process::exit(2);
        }
    }
}

fn run_simple_cmd(flag_args: &[String], cmd: &str) -> io::Result<()> {
    let sock = sock_from_args(flag_args)?;
    let reply = send_command(&sock, cmd)?;
    println!("{reply}");
    if reply.starts_with("ERR ") {
        std::process::exit(1);
    }
    Ok(())
}

fn print_usage() {
    eprintln!("Taut — Rootless Pull-Based Canvas Supervisor");
    eprintln!("Usage:");
    eprintln!("  taut init [path] [--name <name>] [--force]");
    eprintln!("  taut doctor [--name <unit> | --sock <path>] [--store <dir>]");
    eprintln!("  taut add <canvas_file> <node_name> (--exec <cmd> | --bundle <ref> | --cmd <cmd>) [--state-dir <dir>] [--snapshot-exclude <list>] [--verify-card <c>] [--verify-expect <e>] [--dry-run] [--no-verify]");
    eprintln!("  taut run <canvas_file> [--cgroup-root <dir>] [--log <file>] [--snapshots <dir>]");
    eprintln!("  taut verify <canvas_file> [--node <name>] [--timeout-ms <ms>] [--cgroup-root <dir>]");
    eprintln!("  taut daemon <canvas_file> [--name <unit> | --sock <path>] [--cgroup-root <dir>] [--log <file>] [--snapshots <dir>] [--session <file>]");
    eprintln!("  taut status | graph | inspect <node> | top [--once] | faults | session | checkpoint | logs <node> | wip <n|unlimited> | andon | andon-pull <reason> | andon-clear | events | watch | shutdown [--name <unit> | --sock <path>]");
    eprintln!("  taut pin <node> | unpin <node> | call <node> <card> | react <tag> [until=<t>] <n.p=v>... | reload <canvas> [--dry-run] | reload --undo [--name <unit> | --sock <path>]");
    eprintln!("  taut diff <canvas_file> [--name <unit> | --sock <path>] | taut diff <old_canvas> <new_canvas>");
    eprintln!("  taut reviews | review <id> | propose-reload <canvas> [--summary <txt>] | propose-decision <sum> <detail> | approve <id> [--note <txt>] | reject <id> [reason] [--name <unit> | --sock <path>]");
    eprintln!("  taut snapshot <node> [label] | snapshots <node> | restore <node> <snap_id> [--name <unit> | --sock <path>]");
    eprintln!("  taut tx-begin <n1> [n2...] | tx-begin-subgraph <root> | tx-commit <n|id> | tx-rollback <n|id> [--name <unit> | --sock <path>]");
    eprintln!("  taut journal <log_file> | hash <binary> | mcp-config [--name <unit> | --sock <path>]");
    eprintln!("  taut pack <binary> --name <name> [--store <dir>] [--args <str>] [--lib <so>]* [--asset <file>]* [--bundle-libs] [--verify-card <card>] [--verify-expect <str>]");
    eprintln!("  taut bundle export <sha256:<hex>|dir> [--out <file.tar>] [--store <dir>] [--sign-key <ssh_key>] [--sig <file.sig>]");
    eprintln!("  taut bundle sign <file.tar> --key <ssh_key> [--sig <file.sig>]");
    eprintln!("  taut bundle verify-sig <file.tar> --allowed-signers <file> [--sig <file.sig>] [--signer <id>]");
    eprintln!("  taut bundle import <file.tar> [--store <dir>] [--expect <sha256:<hex>>] [--allowed-signers <file>] [--sig <file.sig>] [--signer <id>] [--max-bytes <size>]");
    eprintln!("  taut bundles [--store <dir>] | bundle-verify <sha256:<hex>|dir> [--store <dir>]");
    eprintln!("  taut service render|install <canvas_file> [--name <unit>] [--unit-dir <dir>] [--state-dir <dir>] [--sock <path>] [--enable]");
    eprintln!("  taut service uninstall [--name <unit>] [--unit-dir <dir>]");
    eprintln!("  taut replay <journal_file> --canvas <file> --from <seq> [--snapshots <dir>] [--call <node> <card> | --react <spec>] [--apply]");
}

fn run_doctor_cmd(args: &[String]) -> io::Result<()> {
    let sock = if args.iter().any(|a| a == "--sock" || a == "--name") {
        Some(sock_from_args(args)?)
    } else {
        None
    };
    let store = parse_flag(args, "--store").map(PathBuf::from);
    let report = run_doctor(sock.as_deref(), store.as_deref());
    println!("{}", report.format_cards());
    if report.has_failures() {
        std::process::exit(1);
    }
    Ok(())
}

fn run_add_cmd(args: &[String]) -> io::Result<()> {
    let usage = "taut add <canvas_file> <node_name> (--exec <cmd> | --bundle <ref> | --cmd <cmd>) [--state-dir <dir>] [--snapshot-exclude <list>] [--ro-path <p>]* [--rw-path <p>]* [--allow-tcp] [--seccomp <mode>] [--pulls <targets>] [--memory-max <sz>] [--pids-max <n>] [--cpu-max <v>] [--cooldown-ms <ms>] [--pinned] [--verify-card <c>] [--verify-expect <e>] [--dry-run] [--no-verify] [--cgroup-root <dir>]";
    let canvas_path = args
        .first()
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("usage: {usage}")))?;
    let name = args
        .get(1)
        .cloned()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("usage: {usage}")))?;
    let flags = &args[2..];

    let exec_opt = parse_flag(flags, "--exec").map(str::to_string);
    let cmd_opt = parse_flag(flags, "--cmd").map(str::to_string);
    let bundle_opt = parse_flag(flags, "--bundle").map(str::to_string);

    let source = match (exec_opt, cmd_opt, bundle_opt) {
        (Some(e), None, None) => NodeEntrySource::Exec(e),
        (None, Some(c), None) => NodeEntrySource::Cmd(c),
        (None, None, Some(b)) => NodeEntrySource::Bundle(b),
        (None, None, None) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("must specify exactly one of --exec, --cmd, or --bundle (usage: {usage})"),
            ));
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot combine --exec, --cmd, and --bundle; choose exactly one",
            ));
        }
    };

    let cooldown_ms = parse_flag(flags, "--cooldown-ms")
        .map(|v| {
            v.parse::<u64>().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid --cooldown-ms '{v}'"),
                )
            })
        })
        .transpose()?;

    let mut snapshot_exclude = Vec::new();
    for raw in parse_multi_string_flag(flags, "--snapshot-exclude") {
        for tok in raw.split(|c: char| c == ',' || c.is_whitespace()) {
            let t = tok.trim();
            if !t.is_empty() && !snapshot_exclude.iter().any(|x| x == t) {
                snapshot_exclude.push(t.to_string());
            }
        }
    }

    let cgroup_arg = parse_flag(flags, "--cgroup-root").map(PathBuf::from);
    let opts = AddNodeOptions {
        canvas_path: canvas_path.clone(),
        name: name.clone(),
        source,
        state_dir: parse_flag(flags, "--state-dir").map(str::to_string),
        snapshot_exclude,
        ro_paths: parse_multi_string_flag(flags, "--ro-path"),
        rw_paths: parse_multi_string_flag(flags, "--rw-path"),
        allow_tcp: flags.iter().any(|a| a == "--allow-tcp"),
        seccomp: parse_flag(flags, "--seccomp").map(str::to_string),
        pulls: parse_flag(flags, "--pulls").map(str::to_string),
        memory_max: parse_flag(flags, "--memory-max").map(str::to_string),
        pids_max: parse_flag(flags, "--pids-max").map(str::to_string),
        cpu_max: parse_flag(flags, "--cpu-max").map(str::to_string),
        cooldown_ms,
        pinned: flags.iter().any(|a| a == "--pinned"),
        verify_card: parse_flag(flags, "--verify-card").map(str::to_string),
        verify_expect: parse_flag(flags, "--verify-expect").map(str::to_string),
        dry_run: flags.iter().any(|a| a == "--dry-run"),
        skip_verify: flags.iter().any(|a| a == "--no-verify"),
    };

    let mut succeeded = false;
    with_backend(cgroup_arg, |controller| {
        let outcome = add_node_to_canvas(&opts, controller)?;
        let verify_ok = outcome
            .verify_report
            .as_ref()
            .map(|r| r.all_passed())
            .unwrap_or(true);
        let status = if !verify_ok {
            "rejected_verify_failed"
        } else if opts.dry_run {
            "dry_run_ok"
        } else {
            "ok"
        };
        let verified_str = match &outcome.verify_report {
            Some(r) if r.all_passed() => "pass",
            Some(_) => "fail",
            None => "skipped",
        };
        println!(
            "add: {status}\nnode: {name}\ncanvas: {}\napplied: {}\nverified: {}\nrisk_level: {}",
            canvas_path.display(),
            outcome.applied,
            verified_str,
            outcome.diff.max_risk().as_str()
        );
        println!("\n{}", outcome.diff.format_cards());
        if let Some(ref rep) = outcome.verify_report {
            println!("\n{}", rep.format_cards());
        }
        if outcome.applied {
            println!(
                "\nnext: taut reload {} (if daemon is running)",
                canvas_path.display()
            );
        }
        succeeded = verify_ok;
        Ok(())
    })?;

    if !succeeded {
        std::process::exit(1);
    }
    Ok(())
}

fn parse_multi_string_flag(args: &[String], flag: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag
            && let Some(val) = args.get(i + 1)
        {
            out.push(val.clone());
            i += 2;
            continue;
        }
        i += 1;
    }
    out
}

fn run_diff_cmd(args: &[String]) -> io::Result<()> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--sock" || args[i] == "--name" {
            i += 2;
            continue;
        }
        if args[i].starts_with("--") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "unknown flag '{}' (usage: taut diff <canvas_file> [--name <unit> | --sock <path>] | taut diff <old_canvas> <new_canvas>)",
                    args[i]
                ),
            ));
        }
        positionals.push(args[i].as_str());
        i += 1;
    }

    match positionals.as_slice() {
        [canvas_path] => {
            let abs = fs::canonicalize(canvas_path).unwrap_or_else(|_| PathBuf::from(canvas_path));
            run_simple_cmd(args, &format!("DIFF {}", abs.display()))
        }
        [old_path, new_path] => {
            let old = load_canvas(old_path)?;
            let next = load_canvas(new_path)?;
            let report = diff_canvases(&old, &next);
            println!("{}", report.format_cards());
            Ok(())
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: taut diff <canvas_file> [--sock <path>] | taut diff <old_canvas> <new_canvas>",
        )),
    }
}

fn run_init_cmd(args: &[String]) -> io::Result<()> {
    let force = args.iter().any(|a| a == "--force");
    let explicit_name = parse_flag(args, "--name").map(str::to_string);

    let mut target_arg: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--name" {
            i += 2;
            continue;
        }
        if a == "--force" {
            i += 1;
            continue;
        }
        if a.starts_with("--") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown flag '{a}' (usage: taut init [path] [--name <name>] [--force])"),
            ));
        }
        if target_arg.is_none() {
            target_arg = Some(a);
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "usage: taut init [path] [--name <name>] [--force]",
            ));
        }
        i += 1;
    }

    let raw_target = match target_arg {
        Some(p) => {
            let pb = PathBuf::from(p);
            if pb.is_dir() || p.ends_with('/') {
                pb.join("workspace.canvas")
            } else {
                pb
            }
        }
        None => PathBuf::from("workspace.canvas"),
    };

    if raw_target.exists() && !force {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "refusing to overwrite existing '{}' (pass --force to overwrite)",
                raw_target.display()
            ),
        ));
    }

    if let Some(parent) = raw_target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let base_dir = raw_target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()))
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let state_root = base_dir.join("state");

    let canvas_name = explicit_name.unwrap_or_else(|| {
        raw_target
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("workspace")
            .to_string()
    });

    let has_python = PathBuf::from("/usr/bin/python3").is_file();
    let mut node_names = vec!["shell", "notes"];
    let mut content = format!(
        "\
# {canvas_name} — Taut Workspace Canvas
#
# Safe defaults are active automatically for every tool below:
#   - Offline (no internet access unless you add `allow_tcp: true`)
#   - Isolated (can only write inside its own `state_dir`)
#   - On-demand (freezes and stops automatically when idle)
#
# Tip: split shared toolkits into separate files with `include: path/to/kit.canvas`.

canvas: {canvas_name}
max_pinned: 2

node: shell
exec: /bin/sh -c
state_dir: {shell_state}
memory_max: 256M
pids_max: 32
cooldown_ms: 5000
verify_card: echo shell-ok
verify_expect: shell-ok

node: notes
exec: /bin/sh -c
state_dir: {notes_state}
memory_max: 64M
pids_max: 16
cooldown_ms: 3000
verify_card: echo hello > note.txt && cat note.txt
verify_expect: hello
",
        shell_state = state_root.join("shell").display(),
        notes_state = state_root.join("notes").display(),
    );

    if has_python {
        node_names.push("python");
        content.push_str(&format!(
            "\nnode: python\nexec: /usr/bin/python3 -c\nstate_dir: {}\nmemory_max: 256M\npids_max: 16\ncooldown_ms: 3000\nverify_card: print(2 + 2)\nverify_expect: 4\n",
            state_root.join("python").display()
        ));
    }

    fs::write(&raw_target, &content)?;
    // Poka-Yoke: validate the freshly written Canvas immediately.
    let _ = Canvas::from_file(&raw_target)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    let display_path = raw_target.display();
    println!("created: {display_path}");
    println!("canvas: {canvas_name}");
    println!("nodes: {}", node_names.join(", "));
    println!("defaults: offline, isolated folders, zero host writes");
    println!();
    println!("Next steps:");
    println!("  1. Test safely (zero changes to your machine):");
    println!("     taut verify {display_path}");
    println!("  2. Run in the background as your user service:");
    println!("     taut service install {display_path} --enable");
    println!("  3. Watch live status or run a tool:");
    println!("     taut top");
    println!("     taut call notes \"echo hello > note.txt && cat note.txt\"");
    Ok(())
}

fn run_bundle_cmd(args: &[String]) -> io::Result<()> {
    let usage = "taut bundle <export|sign|verify-sig|import|list|verify> ...";
    match args.first().map(String::as_str) {
        Some("export") => {
            let target = args.get(1).map(String::as_str).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "usage: taut bundle export <sha256:<hex>|dir> [--out <file.tar>] [--store <dir>] [--sign-key <ssh_key>] [--sig <file.sig>]",
                )
            })?;
            let flags = &args[2..];
            let store = parse_flag(flags, "--store").map(PathBuf::from);
            let sign_key = parse_flag(flags, "--sign-key").map(PathBuf::from);
            let sig_out = parse_flag(flags, "--sig").map(PathBuf::from);
            if sig_out.is_some() && sign_key.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--sig requires --sign-key <ssh_key>",
                ));
            }
            let (dir, expected) = resolve_bundle_ref(target, store.as_deref())?;
            let out_path = match parse_flag(flags, "--out") {
                Some(p) => PathBuf::from(p),
                None => {
                    let manifest = load_bundle_manifest(&dir)?;
                    let short = &manifest.bundle_sha256[..manifest.bundle_sha256.len().min(12)];
                    PathBuf::from(format!("{}-{short}.taut.tar", manifest.name))
                }
            };
            let exported = export_bundle_tar(&dir, expected.as_deref(), &out_path)?;
            let mut out_lines = vec![
                "bundle_export: ok".to_string(),
                format!("name: {}", exported.manifest.name),
                format!("bundle: sha256:{}", exported.manifest.bundle_sha256),
                format!("archive: {}", exported.archive_path.display()),
                format!("archive_bytes: {}", exported.archive_bytes),
                format!("archive_sha256: {}", exported.archive_sha256),
                format!("files: {}", exported.manifest.files.len()),
            ];
            if let Some(ref key) = sign_key {
                let sig_path = sign_bundle_tar(&exported.archive_path, key, sig_out.as_deref())?;
                out_lines.push(format!("signature: {}", sig_path.display()));
            }
            println!("{}", out_lines.join("\n"));
            Ok(())
        }
        Some("sign") => {
            let archive = args.get(1).map(PathBuf::from).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "usage: taut bundle sign <file.tar> --key <ssh_key> [--sig <file.sig>]",
                )
            })?;
            let flags = &args[2..];
            let key = parse_flag(flags, "--key").map(PathBuf::from).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "missing required --key <ssh_key> (usage: taut bundle sign <file.tar> --key <ssh_key> [--sig <file.sig>])",
                )
            })?;
            let sig_out = parse_flag(flags, "--sig").map(PathBuf::from);
            let sig_path = sign_bundle_tar(&archive, &key, sig_out.as_deref())?;
            println!(
                "bundle_sign: ok\narchive: {}\nsignature: {}\nnamespace: taut-bundle",
                archive.display(),
                sig_path.display()
            );
            Ok(())
        }
        Some("verify-sig") => {
            let archive = args.get(1).map(PathBuf::from).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "usage: taut bundle verify-sig <file.tar> --allowed-signers <file> [--sig <file.sig>] [--signer <id>]",
                )
            })?;
            let flags = &args[2..];
            let allowed = parse_flag(flags, "--allowed-signers")
                .map(PathBuf::from)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "missing required --allowed-signers <file>",
                    )
                })?;
            let sig_path = parse_flag(flags, "--sig")
                .map(PathBuf::from)
                .unwrap_or_else(|| default_sig_path(&archive));
            let expected_signer = parse_flag(flags, "--signer");
            match verify_bundle_tar_signature(&archive, &sig_path, &allowed, expected_signer) {
                Ok(v) => {
                    println!(
                        "bundle_sig_verify: pass\narchive: {}\nsignature: {}\nsigner: {}\ndetail: {}",
                        archive.display(),
                        v.sig_path.display(),
                        v.principal,
                        v.detail
                    );
                    Ok(())
                }
                Err(e) => {
                    println!(
                        "bundle_sig_verify: fail\narchive: {}\nerror: {e}",
                        archive.display()
                    );
                    std::process::exit(1);
                }
            }
        }
        Some("import") => {
            let archive = args.get(1).map(PathBuf::from).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "usage: taut bundle import <file.tar> [--store <dir>] [--expect <sha256:<hex>>] [--allowed-signers <file>] [--sig <file.sig>] [--signer <id>] [--max-bytes <size>]",
                )
            })?;
            let flags = &args[2..];
            let store = match parse_flag(flags, "--store") {
                Some(d) => PathBuf::from(d),
                None => default_store_dir()?,
            };
            let expected = parse_flag(flags, "--expect");
            let allowed_signers = parse_flag(flags, "--allowed-signers").map(PathBuf::from);
            let sig_override = parse_flag(flags, "--sig").map(PathBuf::from);
            let expected_signer = parse_flag(flags, "--signer");

            if (sig_override.is_some() || expected_signer.is_some()) && allowed_signers.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--sig and --signer require --allowed-signers <file>",
                ));
            }

            // Verify OpenSSH signature BEFORE parsing or extracting any tar bytes.
            let verified_signer = if let Some(ref allowed) = allowed_signers {
                let sig_path = sig_override.unwrap_or_else(|| default_sig_path(&archive));
                let v = verify_bundle_tar_signature(&archive, &sig_path, allowed, expected_signer)?;
                Some(v.principal)
            } else {
                None
            };

            let mut limits = ImportLimits::default();
            if let Some(max_str) = parse_flag(flags, "--max-bytes") {
                limits.max_total_bytes = parse_byte_size(max_str)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            }
            let imported = import_bundle_tar_with_limits(&archive, &store, expected, limits)?;
            let mut out_lines = vec![
                "bundle_import: ok".to_string(),
                format!("name: {}", imported.manifest.name),
                format!("bundle: sha256:{}", imported.manifest.bundle_sha256),
                format!("entry: {}", imported.manifest.entry),
                format!("files: {}", imported.manifest.files.len()),
                format!("bytes: {}", imported.total_bytes),
                format!("deduplicated: {}", imported.deduplicated),
                format!("path: {}", imported.dir.display()),
            ];
            if let Some(signer) = verified_signer {
                out_lines.push(format!("signed_by: {signer}"));
            }
            println!("{}", out_lines.join("\n"));
            Ok(())
        }
        Some("list") => run_bundle_list(&args[1..]),
        Some("verify") => run_bundle_verify(&args[1..]),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("usage: {usage}"),
        )),
    }
}

fn run_bundle_list(args: &[String]) -> io::Result<()> {
    let store = match parse_flag(args, "--store") {
        Some(d) => PathBuf::from(d),
        None => default_store_dir()?,
    };
    let items = list_bundles(&store)?;
    if items.is_empty() {
        println!("bundles: 0\nstore: {}", store.display());
    } else {
        let mut cards = vec![format!(
            "bundles: {}\nstore: {}",
            items.len(),
            store.display()
        )];
        for (path, m) in items {
            cards.push(format!(
                "name: {}\nbundle: sha256:{}\nentry: {}\nfiles: {}\nhas_libs: {}\npath: {}",
                m.name,
                m.bundle_sha256,
                m.entry,
                m.files.len(),
                m.has_libs,
                path.display()
            ));
        }
        println!("{}", cards.join("\n\n"));
    }
    Ok(())
}

fn run_bundle_verify(args: &[String]) -> io::Result<()> {
    let target = args.first().map(String::as_str).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: taut bundle-verify <sha256:<hex>|dir> [--store <dir>]",
        )
    })?;
    let store = parse_flag(&args[1..], "--store").map(PathBuf::from);
    let (dir, expected) = resolve_bundle_ref(target, store.as_deref())?;
    match verify_bundle_dir(&dir, expected.as_deref()) {
        Ok(m) => {
            println!(
                "bundle_verify: pass\nname: {}\nbundle: sha256:{}\nfiles: {}\npath: {}",
                m.name,
                m.bundle_sha256,
                m.files.len(),
                dir.display()
            );
            Ok(())
        }
        Err(e) => {
            println!("bundle_verify: fail\nerror: {e}\npath: {}", dir.display());
            std::process::exit(1);
        }
    }
}

fn run_pack_cmd(args: &[String]) -> io::Result<()> {
    let usage = "taut pack <binary> --name <name> [--store <dir>] [--args <str>] [--lib <so>]* [--asset <file>]* [--bundle-libs] [--verify-card <card>] [--verify-expect <str>] [--memory-max <sz>] [--pids-max <n>] [--cpu-max <v>]";
    let binary = args
        .first()
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("usage: {usage}")))?;
    let flags = &args[1..];
    let name = parse_flag(flags, "--name")
        .map(str::to_string)
        .unwrap_or_else(|| {
            binary
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("component")
                .to_string()
        });
    let store_dir = match parse_flag(flags, "--store") {
        Some(d) => PathBuf::from(d),
        None => default_store_dir()?,
    };
    let opts = PackOptions {
        name,
        binary,
        store_dir,
        args: parse_flag(flags, "--args").map(str::to_string),
        libs: parse_multi_flag(flags, "--lib"),
        assets: parse_multi_flag(flags, "--asset"),
        bundle_libs: flags.iter().any(|a| a == "--bundle-libs"),
        verify_card: parse_flag(flags, "--verify-card").map(str::to_string),
        verify_expect: parse_flag(flags, "--verify-expect").map(str::to_string),
        memory_max: parse_flag(flags, "--memory-max").map(str::to_string),
        pids_max: parse_flag(flags, "--pids-max").map(str::to_string),
        cpu_max: parse_flag(flags, "--cpu-max").map(str::to_string),
    };
    let packed = pack_bundle(&opts)?;
    println!(
        "bundle: sha256:{}\nname: {}\nentry: {}\nentry_sha256: {}\nfiles: {}\nbytes: {}\nhas_libs: {}\ndeduplicated: {}\npath: {}",
        packed.manifest.bundle_sha256,
        packed.manifest.name,
        packed.manifest.entry,
        packed.manifest.entry_sha256,
        packed.manifest.files.len(),
        packed.total_bytes,
        packed.manifest.has_libs,
        packed.deduplicated,
        packed.dir.display()
    );
    Ok(())
}

fn parse_multi_flag(args: &[String], flag: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag
            && let Some(val) = args.get(i + 1)
        {
            out.push(PathBuf::from(val));
            i += 2;
            continue;
        }
        i += 1;
    }
    out
}

fn run_service_cmd(args: &[String]) -> io::Result<()> {
    let usage = "taut service <render|install|uninstall> ...";
    match args.first().map(String::as_str) {
        Some("render") => {
            let canvas_arg = args.get(1).map(String::as_str).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "usage: taut service render <canvas_file> [--name <unit>] [--state-dir <dir>] [--sock <path>] [--max-pinned <n>]",
                )
            })?;
            let cfg = build_unit_config(canvas_arg, &args[2..])?;
            print!("{}", cfg.render_unit()?);
            Ok(())
        }
        Some("install") => {
            let canvas_arg = args.get(1).map(String::as_str).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "usage: taut service install <canvas_file> [--name <unit>] [--unit-dir <dir>] [--state-dir <dir>] [--sock <path>] [--max-pinned <n>] [--enable]",
                )
            })?;
            let flags = &args[2..];
            let cfg = build_unit_config(canvas_arg, flags)?;
            let unit_dir = match parse_flag(flags, "--unit-dir") {
                Some(d) => PathBuf::from(d),
                None => default_user_unit_dir()?,
            };
            let unit_path = cfg.install_unit(&unit_dir)?;
            println!("installed: {}", unit_path.display());
            println!("state_dir: {}", cfg.state_root.display());
            println!("service: {}.service", cfg.service_name);

            if flags.iter().any(|a| a == "--enable") {
                let status1 = std::process::Command::new("systemctl")
                    .args(["--user", "daemon-reload"])
                    .status()?;
                if !status1.success() {
                    return Err(io::Error::other(format!(
                        "systemctl --user daemon-reload failed ({status1})"
                    )));
                }
                let unit_name = format!("{}.service", cfg.service_name);
                let status2 = std::process::Command::new("systemctl")
                    .args(["--user", "enable", "--now", &unit_name])
                    .status()?;
                if !status2.success() {
                    return Err(io::Error::other(format!(
                        "systemctl --user enable --now {unit_name} failed ({status2})"
                    )));
                }
                println!("enabled: true");
            } else {
                println!(
                    "next: systemctl --user daemon-reload && systemctl --user enable --now {}.service",
                    cfg.service_name
                );
            }
            Ok(())
        }
        Some("uninstall") => {
            let flags = &args[1..];
            let name = parse_flag(flags, "--name").unwrap_or("taut");
            let unit_dir = match parse_flag(flags, "--unit-dir") {
                Some(d) => PathBuf::from(d),
                None => default_user_unit_dir()?,
            };
            let removed = uninstall_unit(&unit_dir, name)?;
            println!("service: {name}.service");
            println!("removed: {removed}");
            Ok(())
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("usage: {usage}"),
        )),
    }
}

fn build_unit_config(canvas_arg: &str, flags: &[String]) -> io::Result<SystemdUnitConfig> {
    // Validate the Canvas before generating or installing a systemd unit.
    let _ = load_canvas(canvas_arg)?;
    let service_name = parse_flag(flags, "--name").unwrap_or("taut").to_string();
    let taut_bin = std::env::current_exe()?;
    let canvas_path = fs::canonicalize(canvas_arg)?;
    let working_dir = canvas_path
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let sock_path = parse_flag(flags, "--sock").map(PathBuf::from);
    let state_root = match parse_flag(flags, "--state-dir") {
        Some(d) => PathBuf::from(d),
        None => default_state_root(&service_name)?,
    };
    let max_pinned = parse_flag(flags, "--max-pinned")
        .map(|v| {
            v.parse::<usize>().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid --max-pinned '{v}'"),
                )
            })
        })
        .transpose()?;
    Ok(SystemdUnitConfig {
        service_name,
        taut_bin,
        canvas_path,
        sock_path,
        state_root,
        working_dir,
        max_pinned,
    })
}

fn require_arg<'a>(args: &'a [String], idx: usize, usage: &str) -> io::Result<&'a str> {
    args.get(idx)
        .map(|s| s.as_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("usage: {usage}")))
}

fn sock_from_args(args: &[String]) -> io::Result<PathBuf> {
    let has_sock = args.iter().any(|a| a == "--sock");
    let has_name = args.iter().any(|a| a == "--name");
    if has_sock && has_name {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot combine --sock and --name; specify only one",
        ));
    }
    if has_sock {
        let p = parse_flag(args, "--sock").ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "--sock requires a path argument")
        })?;
        return Ok(PathBuf::from(p));
    }
    if has_name {
        let name = parse_flag(args, "--name").ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "--name requires an instance name")
        })?;
        return named_socket_path(name);
    }
    Ok(default_socket_path())
}

fn parse_flag<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == flag {
            return iter.next().map(|s| s.as_str());
        }
    }
    None
}

fn parse_flag_pair<'a>(args: &'a [String], flag: &str) -> io::Result<Option<(&'a str, &'a str)>> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            let Some(a) = args.get(i + 1) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{flag} requires two arguments"),
                ));
            };
            let Some(b) = args.get(i + 2) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{flag} requires two arguments"),
                ));
            };
            return Ok(Some((a.as_str(), b.as_str())));
        }
        i += 1;
    }
    Ok(None)
}

fn load_canvas(path: &str) -> io::Result<Canvas> {
    Canvas::from_file(path).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn detect_writable_cgroup_root() -> Option<PathBuf> {
    let content = fs::read_to_string("/proc/self/cgroup").ok()?;
    for line in content.lines() {
        if let Some(rel) = line.strip_prefix("0::") {
            let rel_trimmed = rel.trim_start_matches('/');
            let full = PathBuf::from("/sys/fs/cgroup").join(rel_trimmed);
            if probe_cgroup_root(&full).is_ok() {
                return Some(full);
            }
        }
    }
    None
}

fn with_backend<F>(cgroup_arg: Option<PathBuf>, f: F) -> io::Result<()>
where
    F: FnOnce(BoxController) -> io::Result<()>,
{
    if let Some(cg_root) = cgroup_arg.or_else(detect_writable_cgroup_root) {
        let controller = CgroupV2Controller::new(&cg_root)?;
        if controller.enabled_controllers().is_empty() {
            eprintln!(
                "[taut] freezer backend: cgroup-v2 ({}, controllers=[] — freeze active; use systemd Delegate=yes for memory/pids/cpu budgets)",
                cg_root.display(),
            );
        } else {
            eprintln!(
                "[taut] freezer backend: cgroup-v2 ({}, controllers={:?})",
                cg_root.display(),
                controller.enabled_controllers()
            );
        }
        f(BoxController::Cgroup(controller))
    } else {
        eprintln!(
            "[taut] freezer backend: signal-pgid-fallback (tip: run via `systemd-run --user --scope -p Delegate=yes -- taut ...` for real cgroup.freeze)"
        );
        f(BoxController::Signal(SignalGroupController))
    }
}

enum BoxController {
    Cgroup(CgroupV2Controller),
    Signal(SignalGroupController),
}

impl ProcessController for BoxController {
    fn attach(&mut self, node: &str, pid: u32, limits: &ResourceLimits) -> io::Result<()> {
        match self {
            BoxController::Cgroup(c) => c.attach(node, pid, limits),
            BoxController::Signal(s) => s.attach(node, pid, limits),
        }
    }
    fn freeze(&mut self, node: &str, pid: u32) -> io::Result<()> {
        match self {
            BoxController::Cgroup(c) => c.freeze(node, pid),
            BoxController::Signal(s) => s.freeze(node, pid),
        }
    }
    fn thaw(&mut self, node: &str, pid: u32) -> io::Result<()> {
        match self {
            BoxController::Cgroup(c) => c.thaw(node, pid),
            BoxController::Signal(s) => s.thaw(node, pid),
        }
    }
    fn terminate(&mut self, node: &str, pid: u32) -> io::Result<()> {
        match self {
            BoxController::Cgroup(c) => c.terminate(node, pid),
            BoxController::Signal(s) => s.terminate(node, pid),
        }
    }
    fn kill(&mut self, node: &str, pid: u32) -> io::Result<()> {
        match self {
            BoxController::Cgroup(c) => c.kill(node, pid),
            BoxController::Signal(s) => s.kill(node, pid),
        }
    }
    fn cleanup(&mut self, node: &str) -> io::Result<()> {
        match self {
            BoxController::Cgroup(c) => c.cleanup(node),
            BoxController::Signal(s) => s.cleanup(node),
        }
    }
    fn backend_name(&self) -> &'static str {
        match self {
            BoxController::Cgroup(c) => c.backend_name(),
            BoxController::Signal(s) => s.backend_name(),
        }
    }
    fn check_oom_killed(&self, node: &str) -> bool {
        match self {
            BoxController::Cgroup(c) => c.check_oom_killed(node),
            BoxController::Signal(s) => s.check_oom_killed(node),
        }
    }
    fn memory_current(&self, node: &str) -> Option<u64> {
        match self {
            BoxController::Cgroup(c) => c.memory_current(node),
            BoxController::Signal(s) => s.memory_current(node),
        }
    }
    fn cpu_usage_usec(&self, node: &str, pid: Option<u32>) -> Option<u64> {
        match self {
            BoxController::Cgroup(c) => c.cpu_usage_usec(node, pid),
            BoxController::Signal(s) => s.cpu_usage_usec(node, pid),
        }
    }
}

fn run_oneshot<C: ProcessController>(
    canvas: Canvas,
    controller: C,
    log_path: Option<PathBuf>,
    snap_root: Option<PathBuf>,
) -> io::Result<()> {
    let mut sup = Supervisor::new(canvas, controller);
    if let Some(p) = log_path {
        sup.attach_journal(p)?;
    }
    if let Some(s) = snap_root {
        sup.attach_snapshots(s)?;
    }
    sup.reconcile_all()?;
    let mut printed = 0usize;

    loop {
        sup.step(Duration::from_millis(100))?;
        let events = sup.events();
        for ev in &events[printed..] {
            eprintln!("[taut] {ev:?}");
        }
        printed = events.len();

        if !sup.is_any_active() {
            eprintln!("[taut] all canvas nodes stopped; exiting cleanly.");
            break;
        }
    }
    Ok(())
}

fn run_daemon<C: ProcessController>(
    canvas: Canvas,
    controller: C,
    sock_path: PathBuf,
    log_path: Option<PathBuf>,
    snap_root: Option<PathBuf>,
    session_path: Option<PathBuf>,
) -> io::Result<()> {
    linux::install_shutdown_handlers();

    let mut sup = Supervisor::new(canvas, controller);
    sup.bind_control(&sock_path)?;
    if let Some(ref p) = log_path {
        sup.attach_journal(p)?;
        eprintln!("[taut] kaizen journal: {}", p.display());
    }
    if let Some(ref s) = snap_root {
        sup.attach_snapshots(s)?;
        eprintln!("[taut] snapshot store: {}", s.display());
    }
    if let Some(ref sp) = session_path {
        match sup.attach_session(sp)? {
            Some(restored) => {
                eprintln!(
                    "[taut] session resumed: {} (pinned={:?}, wip_limit={:?})",
                    sp.display(),
                    restored.pinned,
                    restored.wip_limit
                );
            }
            None => {
                eprintln!("[taut] session file: {} (new session)", sp.display());
            }
        }
    }
    eprintln!("[taut] control socket: {}", sock_path.display());
    sup.reconcile_all()?;
    let mut printed = 0usize;

    loop {
        sup.step(Duration::from_millis(100))?;
        let events = sup.events();
        for ev in &events[printed..] {
            eprintln!("[taut] {ev:?}");
        }
        printed = events.len();

        if sup.is_shutdown_requested() || linux::shutdown_requested() {
            eprintln!("[taut] shutting down Canvas cleanly...");
            sup.shutdown_all()?;
            break;
        }
    }
    Ok(())
}
