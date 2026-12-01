//! Minimal Taut-native demo component binary used by integration tests and live demos.
//!
//! Modes:
//! - `demo_node service`
//!     Accepts capability connections from the supervisor (`ACCEPT <caller>`),
//!     increments an in-memory counter across connections, and echoes each card with
//!     `pid=<pid>\ncount=<n>\nbody=<body>`.
//! - `demo_node client <target> <oneshot|hold> [out_file]`
//!     Pulls `<target>` from the supervisor, sends one card, writes the reply to
//!     `out_file` (if given) or stdout, and either exits (`oneshot`) or keeps the
//!     capability handle open until terminated (`hold`).

use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::time::Duration;

use taut::client::TautClient;
use taut::linux;

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: demo_node <service|client ...>");
        std::process::exit(2);
    }

    let client = TautClient::from_env()?;

    match args[1].as_str() {
        "service" => run_service(client),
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
                None => break, // Peer closed data channel (dropped handle or crashed).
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
        "hold" => {
            // Keep capability handle open until killed or unpinned (SIGTERM).
            loop {
                std::thread::sleep(Duration::from_secs(60));
            }
        }
        other => {
            eprintln!("unknown client mode '{other}'");
            std::process::exit(2);
        }
    }
}
