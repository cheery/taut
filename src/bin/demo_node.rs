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

use taut::client::TautClient;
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
                    let reply = format!("pid={pid}\ncount={counter}\ncaller={caller}\n\n{body}");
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
