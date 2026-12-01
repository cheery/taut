//! Minimal Taut-native demo component binary used by integration tests and live demos.
//!
//! Modes:
//! - `demo_node service`
//!     Stateless/in-memory echo service: accepts capability connections (`ACCEPT <caller>`),
//!     increments an in-memory counter, and echoes each card with `pid=<pid>\ncount=<n>\n...`.
//! - `demo_node stateful-service`
//!     Local-Stateful component: persists its counter inside `TAUT_STATE_DIR/counter.txt`.
//!     Commands over `SOCK_SEQPACKET`:
//!       - `inc` -> increments & persists counter, replies `pid=<pid>\ncount=<n>\nstate_dir=<dir>`
//!       - `try-write <path>` -> attempts writing outside/inside confinement, replies `OK` or `DENIED errno=<n>`
//!       - `try-read <path>` -> attempts reading `<path>`, replies `OK <len>` or `DENIED errno=<n>`
//!       - `try-tcp <host:port>` -> attempts TCP connect, replies `OK` or `DENIED errno=<n>`
//! - `demo_node client <target> <oneshot|hold> [out_file]`
//!     Pulls `<target>`, sends `"ping"`, writes reply to `out_file` or stdout.
//! - `demo_node probe-client <target> <out_file> <cmd1> [cmd2 ...]`
//!     Pulls `<target>`, sends each `<cmd>` card sequentially, writes newline-separated replies to `out_file`, and exits.

use std::fs;
use std::io;
use std::net::TcpStream;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::Duration;

use taut::card::Card;
use taut::client::{ControlEvent, TautClient};
use taut::linux::{self, POLLERR, POLLHUP, POLLIN, PollFd};

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: demo_node <service|stateful-service|client|probe-client ...>");
        std::process::exit(2);
    }

    let client = TautClient::from_env()?;

    match args[1].as_str() {
        "service" => run_service(client),
        "stateful-service" => run_stateful_service(client),
        "buffered-service" => run_buffered_service(client),
        "relay" => {
            if args.len() < 3 {
                eprintln!("usage: demo_node relay <downstream_target>");
                std::process::exit(2);
            }
            run_relay(client, &args[2])
        }
        "client" => {
            if args.len() < 4 {
                eprintln!("usage: demo_node client <target> <oneshot|hold> [out_file]");
                std::process::exit(2);
            }
            let target = &args[2];
            let mode = &args[3];
            let out_file = args.get(4).map(|s| s.as_str());
            run_client(client, target, mode, out_file)
        }
        "probe-client" => {
            if args.len() < 5 {
                eprintln!("usage: demo_node probe-client <target> <out_file> <cmd1> [cmd2 ...]");
                std::process::exit(2);
            }
            let target = &args[2];
            let out_file = &args[3];
            let cmds = &args[4..];
            run_probe_client(client, target, out_file, cmds)
        }
        "andon-trigger" => {
            let reason = args.get(2).map(String::as_str).unwrap_or("anomaly");
            client.pull_andon(reason)?;
            Ok(())
        }
        "crash" => {
            let code: i32 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(42);
            for line in args.iter().skip(3) {
                eprintln!("{line}");
            }
            std::process::exit(code);
        }
        "alloc-mb" => {
            let mb: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(48);
            // Touch every 4KB page so Linux commits physical RSS against cgroup memory.max.
            let mut blocks: Vec<Vec<u8>> = Vec::with_capacity(mb);
            for i in 0..mb {
                let mut buf = vec![0u8; 1024 * 1024];
                for page in (0..buf.len()).step_by(4096) {
                    buf[page] = (i & 0xff) as u8;
                }
                std::hint::black_box(&buf);
                blocks.push(buf);
            }
            std::hint::black_box(&blocks);
            Ok(())
        }
        "reactor" => {
            let role = args.get(2).map(String::as_str).unwrap_or("pass");
            run_reactor(client, role)
        }
        other => {
            eprintln!("unknown mode '{other}'");
            std::process::exit(2);
        }
    }
}

fn run_service(client: TautClient) -> io::Result<()> {
    let pid = std::process::id();
    let mut counter: u64 = 0;

    while let Some((caller, data_fd)) = client.accept()? {
        loop {
            match linux::recv_packet_with_fds(data_fd.as_raw_fd())? {
                None => break,
                Some((bytes, _fds)) => {
                    counter += 1;
                    let body = String::from_utf8_lossy(&bytes);
                    let trimmed = body.trim();
                    let reply = if trimmed == "try-spawn" {
                        match std::process::Command::new("/bin/true").spawn() {
                            Ok(mut child) => {
                                let _ = child.wait();
                                "OK spawned".to_string()
                            }
                            Err(e) => format!("DENIED errno={}", e.raw_os_error().unwrap_or(-1)),
                        }
                    } else if trimmed == "try-socket" {
                        match TcpStream::connect("127.0.0.1:1") {
                            Ok(_) => "OK socket".to_string(),
                            Err(e) => format!("DENIED errno={}", e.raw_os_error().unwrap_or(-1)),
                        }
                    } else {
                        format!("pid={pid}\ncount={counter}\ncaller={caller}\n\n{body}")
                    };
                    let _ = linux::send_text(data_fd.as_raw_fd(), &reply);
                }
            }
        }
    }
    Ok(())
}

fn run_stateful_service(client: TautClient) -> io::Result<()> {
    let pid = std::process::id();
    let state_dir = TautClient::state_dir()?;
    let counter_path = state_dir.join("counter.txt");

    let mut counter: u64 = fs::read_to_string(&counter_path)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);

    // Multiplex supervisor ACCEPT control socket + all concurrent peer data channels via poll().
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

        // 1. Check incoming ACCEPT from supervisor.
        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0 {
            match client.accept()? {
                None => break,
                Some((_caller, data_fd)) => peers.push(data_fd),
            }
        }

        // 2. Check active peer connections (reverse index so swap_remove is safe).
        let mut closed = Vec::new();
        for (i, pfd) in pfds[1..].iter().enumerate() {
            if pfd.revents == 0 {
                continue;
            }
            let fd = peers[i].as_raw_fd();
            match linux::recv_packet_with_fds(fd)? {
                None => closed.push(i),
                Some((bytes, _fds)) => {
                    let cmd = String::from_utf8_lossy(&bytes);
                    let cmd = cmd.trim();
                    let reply = if cmd == "inc" || cmd == "ping" {
                        counter += 1;
                        match fs::write(&counter_path, format!("{counter}\n")) {
                            Ok(()) => format!(
                                "OK pid={pid} count={counter} state_dir={}",
                                state_dir.display()
                            ),
                            Err(e) => {
                                format!("ERR_WRITE errno={}", e.raw_os_error().unwrap_or(-1))
                            }
                        }
                    } else if let Some(path) = cmd.strip_prefix("try-write ") {
                        match fs::write(path.trim(), "unauthorized-escape\n") {
                            Ok(()) => "OK".to_string(),
                            Err(e) => format!("DENIED errno={}", e.raw_os_error().unwrap_or(-1)),
                        }
                    } else if let Some(path) = cmd.strip_prefix("try-read ") {
                        match fs::read_to_string(path.trim()) {
                            Ok(s) => format!("OK len={}", s.len()),
                            Err(e) => format!("DENIED errno={}", e.raw_os_error().unwrap_or(-1)),
                        }
                    } else if cmd == "try-seccomp" {
                        // Probe a baseline-blocked syscall (`io_uring_setup` = 425):
                        // under `seccomp: baseline` the kernel returns EPERM (1) before the
                        // syscall handler runs; under `seccomp: off` it reaches io_uring and
                        // fails with EFAULT (14) / EINVAL (22) instead of EPERM.
                        unsafe extern "C" {
                            fn syscall(number: i64, ...) -> i64;
                        }
                        let rc = unsafe { syscall(425i64, 0u32, 0usize) };
                        if rc == 0 {
                            "OK".to_string()
                        } else {
                            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(-1);
                            format!("DENIED errno={errno}")
                        }
                    } else if let Some(msg) = cmd.strip_prefix("stderr ") {
                        eprintln!("{}", msg.trim());
                        "OK logged".to_string()
                    } else if let Some(addr) = cmd.strip_prefix("try-tcp ") {
                        match TcpStream::connect(addr.trim()) {
                            Ok(_) => "OK".to_string(),
                            Err(e) => format!("DENIED errno={}", e.raw_os_error().unwrap_or(-1)),
                        }
                    } else {
                        format!("ERR unknown command '{cmd}'")
                    };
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

/// RAM-buffered Local-Stateful service that intentionally holds updates in memory and ONLY
/// flushes `TAUT_STATE_DIR/buffer.txt` upon receiving a supervisor `QUIESCE` card.
fn run_buffered_service(client: TautClient) -> io::Result<()> {
    let state_dir = TautClient::state_dir()?;
    let buf_path = state_dir.join("buffer.txt");

    let mut value = fs::read_to_string(&buf_path)
        .ok()
        .and_then(|s| s.lines().next().map(str::to_string))
        .unwrap_or_else(|| "empty".to_string());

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
            match client.next_event()? {
                None => break,
                Some(ControlEvent::Accept { data_fd, .. }) => peers.push(data_fd),
                Some(ControlEvent::Quiesce { reason }) => {
                    fs::write(&buf_path, format!("{value}\nquiesce_reason={reason}\n"))?;
                    client.ack_quiesce()?;
                    break;
                }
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
                    let cmd = String::from_utf8_lossy(&bytes);
                    let cmd = cmd.trim();
                    let reply = if let Some(val) = cmd.strip_prefix("set ") {
                        value = val.trim().to_string();
                        format!("OK buffered={value}")
                    } else if cmd == "get" {
                        format!("OK value={value}")
                    } else {
                        format!("ERR unknown command '{cmd}'")
                    };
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

/// Multi-hop relay component: lazily pulls `downstream` on demand, forwards cards, and
/// supports `try-pull <target>` / `forward <cmd>` for cycle-guard and ACL tests.
fn run_relay(client: TautClient, downstream: &str) -> io::Result<()> {
    let pid = std::process::id();
    let mut peers: Vec<OwnedFd> = Vec::new();
    let mut downstream_handle: Option<taut::client::CapabilityHandle> = None;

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
                Some((bytes, _fds)) => {
                    let cmd = String::from_utf8_lossy(&bytes);
                    let cmd = cmd.trim();

                    let reply = if let Some(target) = cmd.strip_prefix("try-pull ") {
                        match client.pull(target.trim()) {
                            Ok(h) => {
                                drop(h);
                                format!("OK pulled {}", target.trim())
                            }
                            Err(e) => format!("DENIED {e}"),
                        }
                    } else {
                        let forward_payload = cmd.strip_prefix("forward ").unwrap_or(cmd);
                        if downstream_handle.is_none() {
                            match client.pull(downstream) {
                                Ok(h) => downstream_handle = Some(h),
                                Err(e) => {
                                    let _ = linux::send_text(fd, &format!("DENIED {e}"));
                                    continue;
                                }
                            }
                        }
                        let h = downstream_handle.as_ref().unwrap();
                        if let Err(e) = h.send_card(forward_payload) {
                            format!("ERR forward send: {e}")
                        } else {
                            match h.recv_card() {
                                Ok(Some(sub)) => format!("via={pid} | {sub}"),
                                Ok(None) => "ERR downstream eof".to_string(),
                                Err(e) => format!("ERR forward recv: {e}"),
                            }
                        }
                    };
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

fn run_client(
    client: TautClient,
    target: &str,
    mode: &str,
    out_file: Option<&str>,
) -> io::Result<()> {
    let handle = client.pull(target)?;
    handle.send_card("ping")?;
    let reply = handle
        .recv_card()?
        .unwrap_or_else(|| "<eof>".to_string());

    if let Some(path) = out_file {
        fs::write(path, &reply)?;
    } else {
        println!("[demo_client] reply:\n{reply}");
    }

    match mode {
        "oneshot" => {
            drop(handle);
            Ok(())
        }
        "hold" => loop {
            std::thread::sleep(Duration::from_secs(60));
        },
        other => {
            eprintln!("unknown client mode '{other}'");
            std::process::exit(2);
        }
    }
}

fn run_probe_client(
    client: TautClient,
    target: &str,
    out_file: &str,
    cmds: &[String],
) -> io::Result<()> {
    let handle = client.pull(target)?;
    let mut lines = Vec::with_capacity(cmds.len());
    for cmd in cmds {
        handle.send_card(cmd)?;
        let reply = handle
            .recv_card()?
            .unwrap_or_else(|| "<eof>".to_string());
        lines.push(reply);
    }
    if out_file == "-" {
        for line in &lines {
            println!("[probe_client] {line}");
        }
    } else {
        fs::write(out_file, lines.join("\n") + "\n")?;
    }
    drop(handle);
    Ok(())
}

/// Deterministic Lingua Franca Reactor component handling `op: react` cards over `SOCK_SEQPACKET`.
fn run_reactor(client: TautClient, role: &str) -> io::Result<()> {
    while let Some((_caller, data_fd)) = client.accept()? {
        if let Some((bytes, _)) = linux::recv_packet_with_fds(data_fd.as_raw_fd())? {
            let req = Card::parse(&String::from_utf8_lossy(&bytes));
            let tag = req.header("tag").unwrap_or("0,0").to_string();

            let reply = match role {
                "pass" => {
                    let x = req.header("in.x").or_else(|| req.header("in.in")).unwrap_or("0");
                    Card::new()
                        .with_header("tag", tag)
                        .with_header("out.out", x)
                }
                "mul2-slow" => {
                    // Deliberately slow branch (80ms) to prove zero-glitch diamond synchronization!
                    std::thread::sleep(Duration::from_millis(80));
                    let v: i64 = req
                        .header("in.in")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    Card::new()
                        .with_header("tag", tag)
                        .with_header("out.out", (v * 2).to_string())
                }
                "add5" => {
                    let v: i64 = req
                        .header("in.in")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    Card::new()
                        .with_header("tag", tag)
                        .with_header("out.out", (v + 5).to_string())
                }
                "merge-sum" => {
                    // Requires BOTH `in.a` and `in.b` atomically at the exact same logical tag!
                    match (req.header("in.a"), req.header("in.b")) {
                        (Some(a_str), Some(b_str)) => {
                            let a: i64 = a_str.parse().unwrap_or(0);
                            let b: i64 = b_str.parse().unwrap_or(0);
                            Card::new()
                                .with_header("tag", tag)
                                .with_header("out.sum", (a + b).to_string())
                                .with_header("out.detail", format!("a={a}+b={b}={}", a + b))
                        }
                        _ => Card::new()
                            .with_header("tag", tag)
                            .with_header("error", "glitch: merge-sum missing in.a or in.b"),
                    }
                }
                other => Card::new()
                    .with_header("tag", tag)
                    .with_header("error", format!("unknown reactor role '{other}'")),
            };

            let _ = linux::send_text(data_fd.as_raw_fd(), &reply.render());
        }
    }
    Ok(())
}
