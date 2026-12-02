//! `taut_shim` — Reusable Taut-native adapter component for unmodified Linux binaries.
//!
//! Keeps Taut core strictly Taut-native (`TAUT_CTRL_FD`), while giving any existing CLI
//! tool or background server (e.g. `llama-server`, `python3`, `sh`, `cargo`) Pull
//! activation, `cgroup.freeze` hysteresis, resource budgets, Landlock confinement,
//! Andon halt, and transactional `TAUT_STATE_DIR` support automatically.
//!
//! Modes:
//! 1. `taut_shim exec -- <program> [base_args...]`
//!    Structured command runner: each incoming `SOCK_SEQPACKET` card runs `<program>`
//!    inside `TAUT_STATE_DIR` (if granted) and returns a structured text card with
//!    `status`, `exit_code`, `stdout`, and `stderr`.
//! 2. `taut_shim daemon [--pull <node>]... [--ready-tcp <host:port>] [--ready-timeout-ms <ms>] -- <program> [args...]`
//!    Pull-activated daemon wrapper: pulls any declared upstream Canvas dependencies
//!    (holding their kernel leases for its lifetime), starts `<program>`, waits for
//!    optional TCP readiness, monitors child liveness via `pidfd_open`, responds to
//!    `STATUS`/`ENDPOINT`/`PING` cards, and tears down the child cleanly when unpulled.

use std::io::{self, Write};
use std::net::TcpStream;
use std::os::fd::{AsRawFd, OwnedFd};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use taut::client::{CapabilityHandle, ControlEvent, TautClient};
use taut::linux::{self, POLLERR, POLLHUP, POLLIN, PollFd};

const MAX_OUTPUT_BYTES: usize = 48 * 1024;

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        print_usage();
        std::process::exit(2);
    }

    let client = TautClient::from_env()?;

    match args[1].as_str() {
        "exec" => {
            let cmd = split_after_double_dash(&args[2..])?;
            run_exec_mode(client, &cmd[0], &cmd[1..])
        }
        "daemon" => {
            let mut pull_targets: Vec<String> = Vec::new();
            let mut ready_tcp: Option<String> = None;
            let mut ready_timeout_ms: u64 = 5000;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--" => break,
                    "--pull" => {
                        i += 1;
                        let Some(val) = args.get(i) else {
                            eprintln!("taut_shim daemon: --pull requires a node name");
                            std::process::exit(2);
                        };
                        for tok in val.split(',') {
                            let t = tok.trim();
                            if !t.is_empty() && !pull_targets.iter().any(|x| x == t) {
                                pull_targets.push(t.to_string());
                            }
                        }
                    }
                    "--ready-tcp" => {
                        i += 1;
                        ready_tcp = args.get(i).cloned();
                    }
                    "--ready-timeout-ms" => {
                        i += 1;
                        if let Some(v) = args.get(i) {
                            ready_timeout_ms = v.parse().unwrap_or(5000);
                        }
                    }
                    other => {
                        eprintln!("taut_shim daemon: unknown flag '{other}'");
                        std::process::exit(2);
                    }
                }
                i += 1;
            }
            let cmd = split_after_double_dash(&args[2..])?;
            run_daemon_mode(
                client,
                &cmd[0],
                &cmd[1..],
                &pull_targets,
                ready_tcp.as_deref(),
                Duration::from_millis(ready_timeout_ms),
            )
        }
        other => {
            eprintln!("taut_shim: unknown mode '{other}'");
            print_usage();
            std::process::exit(2);
        }
    }
}

fn print_usage() {
    eprintln!("Usage:");
    eprintln!("  taut_shim exec -- <program> [base_args...]");
    eprintln!(
        "  taut_shim daemon [--pull <node>]... [--ready-tcp <host:port>] [--ready-timeout-ms <ms>] -- <program> [args...]"
    );
}

fn split_after_double_dash(args: &[String]) -> io::Result<&[String]> {
    let pos = args
        .iter()
        .position(|a| a == "--")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing '-- <program>'"))?;
    let cmd = &args[pos + 1..];
    if cmd.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "missing program after '--'",
        ));
    }
    Ok(cmd)
}

fn run_exec_mode(client: TautClient, program: &str, base_args: &[String]) -> io::Result<()> {
    let state_dir = TautClient::state_dir().ok();
    let mut peers: Vec<OwnedFd> = Vec::new();

    loop {
        let mut pfds = Vec::with_capacity(1 + peers.len());
        pfds.push(PollFd {
            fd: client.ctrl_raw_fd(),
            events: POLLIN,
            revents: 0,
        });
        for p in &peers {
            pfds.push(PollFd {
                fd: p.as_raw_fd(),
                events: POLLIN,
                revents: 0,
            });
        }

        linux::poll_fds(&mut pfds, -1)?;

        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0 {
            match client.accept()? {
                None => break,
                Some((_caller, data_fd)) => peers.push(data_fd),
            }
        }

        let mut closed = Vec::new();
        for (i, pfd) in pfds[1..].iter().enumerate() {
            if pfd.revents == 0 {
                continue;
            }
            let fd = peers[i].as_raw_fd();
            match linux::recv_packet_with_fds(fd)? {
                None => closed.push(i),
                Some((bytes, _)) => {
                    let req = String::from_utf8_lossy(&bytes);
                    let reply = execute_wrapped(program, base_args, state_dir.as_deref(), &req);
                    let _ = linux::send_text(fd, &reply);
                }
            }
        }
        for i in closed.into_iter().rev() {
            peers.swap_remove(i);
        }
    }
    Ok(())
}

fn execute_wrapped(
    program: &str,
    base_args: &[String],
    state_dir: Option<&std::path::Path>,
    request: &str,
) -> String {
    let (extra_args, stdin_body) = parse_exec_request(request);

    let mut cmd = Command::new(program);
    cmd.args(base_args)
        .args(&extra_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_body.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    if let Some(dir) = state_dir {
        cmd.current_dir(dir);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return format!(
                "status: spawn_error\nerrno: {}\n\n{e}",
                e.raw_os_error().unwrap_or(-1)
            );
        }
    };

    if let Some(body) = stdin_body
        && let Some(mut stdin) = child.stdin.take()
    {
        let _ = stdin.write_all(body.as_bytes());
    }

    match child.wait_with_output() {
        Ok(out) => {
            let code = out.status.code().unwrap_or(-1);
            let status = if out.status.success() { "ok" } else { "failed" };
            let stdout_str = truncate_utf8(&out.stdout, MAX_OUTPUT_BYTES);
            let stderr_str = truncate_utf8(&out.stderr, MAX_OUTPUT_BYTES / 2);

            let mut card = format!(
                "status: {status}\nexit_code: {code}\nstdout_bytes: {}\nstderr_bytes: {}",
                out.stdout.len(),
                out.stderr.len()
            );
            if !stdout_str.is_empty() || !stderr_str.is_empty() {
                card.push_str("\n\n");
                card.push_str(&stdout_str);
                if !stderr_str.is_empty() {
                    if !stdout_str.is_empty() && !stdout_str.ends_with('\n') {
                        card.push('\n');
                    }
                    card.push_str("--- stderr ---\n");
                    card.push_str(&stderr_str);
                }
            }
            card
        }
        Err(e) => format!("status: wait_error\n\n{e}"),
    }
}

/// Parse an exec request card:
/// - If it contains `\n\n` and starts with `args:`, header supplies whitespace args and body supplies stdin.
/// - Otherwise, if non-empty, passes the trimmed string as a single extra argument (ideal for `sh -c`).
fn parse_exec_request(req: &str) -> (Vec<String>, Option<&str>) {
    if let Some((header, body)) = req.split_once("\n\n")
        && let Some(arg_line) = header.trim().strip_prefix("args:")
    {
        let extra = arg_line
            .split_whitespace()
            .map(ToString::to_string)
            .collect();
        return (extra, Some(body));
    }
    let trimmed = req.trim();
    if trimmed.is_empty() {
        (Vec::new(), None)
    } else {
        (vec![trimmed.to_string()], None)
    }
}

fn truncate_utf8(bytes: &[u8], limit: usize) -> String {
    let slice = if bytes.len() > limit {
        &bytes[..limit]
    } else {
        bytes
    };
    String::from_utf8_lossy(slice).into_owned()
}

fn run_daemon_mode(
    client: TautClient,
    program: &str,
    args: &[String],
    pull_targets: &[String],
    ready_tcp: Option<&str>,
    ready_timeout: Duration,
) -> io::Result<()> {
    let shim_pid = std::process::id();
    let state_dir = TautClient::state_dir().ok();

    // Pull upstream dependencies before starting the wrapped daemon so they wake/thaw in parallel
    // and stay leased for the entire lifetime of this daemon.
    let mut pull_handles: Vec<CapabilityHandle> = Vec::with_capacity(pull_targets.len());
    for target in pull_targets {
        match client.pull(target) {
            Ok(h) => pull_handles.push(h),
            Err(e) => {
                eprintln!("[taut_shim] failed to pull dependency '{target}': {e}");
                return Err(e);
            }
        }
    }

    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    if let Some(dir) = state_dir {
        cmd.current_dir(dir);
    }

    let mut child: Child = cmd.spawn()?;
    let child_pid = child.id();
    let child_pidfd = linux::pidfd_open(child_pid)?;

    // Optional TCP readiness probe before announcing READY to pullers.
    if let Some(addr) = ready_tcp {
        let deadline = Instant::now() + ready_timeout;
        loop {
            if let Ok(Some(status)) = child.try_wait() {
                eprintln!("[taut_shim] wrapped daemon exited before ready ({status})");
                std::process::exit(status.code().unwrap_or(1));
            }
            if TcpStream::connect(addr).is_ok() {
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("wrapped daemon not ready on {addr} within {ready_timeout:?}"),
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    let endpoint = ready_tcp.unwrap_or("none");
    let pulled_summary = if pull_targets.is_empty() {
        None
    } else {
        Some(pull_targets.join(", "))
    };
    let mut peers: Vec<OwnedFd> = Vec::new();
    let mut exit_code = 0i32;
    let mut quiesce_requested = false;

    'main: loop {
        // Drain any control events (`ACCEPT`/`QUIESCE`) buffered while pulling dependencies above.
        while client.has_pending_events() {
            match client.next_event()? {
                None => break 'main,
                Some(ControlEvent::Accept { data_fd, .. }) => peers.push(data_fd),
                Some(ControlEvent::Quiesce { .. }) => {
                    quiesce_requested = true;
                    break 'main;
                }
            }
        }

        let mut pfds = Vec::with_capacity(2 + peers.len());
        pfds.push(PollFd {
            fd: client.ctrl_raw_fd(),
            events: POLLIN,
            revents: 0,
        });
        pfds.push(PollFd {
            fd: child_pidfd.as_raw_fd(),
            events: POLLIN,
            revents: 0,
        });
        for p in &peers {
            pfds.push(PollFd {
                fd: p.as_raw_fd(),
                events: POLLIN,
                revents: 0,
            });
        }

        linux::poll_fds(&mut pfds, -1)?;

        // 1. Wrapped daemon exited unexpectedly -> propagate non-zero exit so supervisor/Andon sees it.
        if (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0 {
            let status = child.wait()?;
            exit_code = status.code().unwrap_or(1);
            if exit_code == 0 {
                exit_code = 1;
            }
            break;
        }

        // 2. Incoming supervisor ACCEPT, QUIESCE, or control EOF (shutdown).
        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0 {
            match client.next_event()? {
                None => break,
                Some(ControlEvent::Accept { data_fd, .. }) => peers.push(data_fd),
                Some(ControlEvent::Quiesce { .. }) => {
                    quiesce_requested = true;
                    break;
                }
            }
        }

        // 3. Peer requests (`ENDPOINT`, `STATUS`, `PING`).
        let mut closed = Vec::new();
        for (i, pfd) in pfds[2..].iter().enumerate() {
            if pfd.revents == 0 {
                continue;
            }
            let fd = peers[i].as_raw_fd();
            match linux::recv_packet_with_fds(fd)? {
                None => closed.push(i),
                Some(_) => {
                    let mut reply = format!(
                        "status: ready\nshim_pid: {shim_pid}\nchild_pid: {child_pid}\nendpoint: {endpoint}"
                    );
                    if let Some(ref pulled) = pulled_summary {
                        reply.push_str(&format!("\npulled: {pulled}"));
                    }
                    let _ = linux::send_text(fd, &reply);
                }
            }
        }
        for i in closed.into_iter().rev() {
            peers.swap_remove(i);
        }
    }

    // Cleanly tear down wrapped child before releasing upstream leases and acknowledging QUIESCE.
    if child.try_wait()?.is_none() {
        let _ = linux::send_signal(child_pid as i32, linux::SIGTERM);
        let deadline = Instant::now() + Duration::from_millis(200);
        while Instant::now() < deadline {
            if child.try_wait()?.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if child.try_wait()?.is_none() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
    drop(pull_handles);
    if quiesce_requested {
        let _ = client.ack_quiesce();
    }

    if exit_code != 0 {
        std::process::exit(exit_code);
    }
    Ok(())
}
