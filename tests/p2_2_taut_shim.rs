//! End-to-end integration tests for P2.2: `taut_shim` Adapter & External `taut call`.
//!
//! Proves:
//! 1. `taut_shim exec -- /bin/sh -c` wraps an unmodified Linux binary with Landlock +
//!    explicit `TAUT_STATE_DIR` + `TX_BEGIN`/`TX_ROLLBACK`:
//!    - Authorized writes inside `TAUT_STATE_DIR` succeed and return structured output cards.
//!    - Unauthorized writes outside `TAUT_STATE_DIR` fail inside `/bin/sh` due to inherited Landlock.
//!    - `TX_ROLLBACK` cleanly reverts files created by the unmodified Linux binary!
//! 2. `taut_shim daemon --ready-tcp ...` wraps an unmodified TCP echo server (`python3`):
//!    - Wakes on demand via `pull_external`, waits for TCP readiness, serves real TCP traffic.
//!    - Freezes when lease drops and thaws with the **exact same child PID** on re-pull!
//!    - Tears down cleanly when cooldown expires.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use taut::control::{pull_external, send_command};

fn taut_bin() -> String {
    env!("CARGO_BIN_EXE_taut").to_string()
}

fn shim_bin() -> String {
    env!("CARGO_BIN_EXE_taut_shim").to_string()
}

struct DaemonGuard {
    child: Child,
    sock: PathBuf,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = send_command(&self.sock, "SHUTDOWN");
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                let _ = fs::remove_file(&self.sock);
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_file(&self.sock);
    }
}

fn spawn_daemon(canvas: &Path, sock: &Path, snaps: &Path) -> DaemonGuard {
    let _ = fs::remove_file(sock);
    let child = Command::new(taut_bin())
        .args([
            "daemon",
            &canvas.to_string_lossy(),
            "--sock",
            &sock.to_string_lossy(),
            "--snapshots",
            &snaps.to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn taut daemon");

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if sock.exists() && send_command(sock, "STATUS").is_ok() {
            return DaemonGuard {
                child,
                sock: sock.to_path_buf(),
            };
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("daemon failed to start");
}

fn poll_status_until(sock: &Path, timeout: Duration, mut pred: impl FnMut(&str) -> bool) -> String {
    let deadline = Instant::now() + timeout;
    let mut last = String::new();
    while Instant::now() < deadline {
        last = send_command(sock, "STATUS").expect("STATUS");
        if pred(&last) {
            return last;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("STATUS timed out; last:\n{last}");
}

#[test]
fn shim_exec_inherits_landlock_and_participates_in_tx_rollback() {
    let root = std::env::temp_dir().join(format!("taut-p2-2-exec-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let workspace = root.join("workspace");
    let forbidden_dir = root.join("forbidden");
    let snaps = root.join("snaps");
    let sock = root.join("taut.sock");
    let canvas_path = root.join("shim_exec.canvas");
    fs::create_dir_all(&forbidden_dir).unwrap();

    let forbidden_file = forbidden_dir.join("escape.txt");

    fs::write(
        &canvas_path,
        format!(
            "node: sh\ncmd: {} exec -- /bin/sh -c\nstate_dir: {}\npulls: none\ncooldown_ms: 500\n",
            shim_bin(),
            workspace.display()
        ),
    )
    .unwrap();

    let daemon = spawn_daemon(&canvas_path, &sock, &snaps);

    // 1. Begin Poka-Yoke transaction on the wrapped `/bin/sh` workspace.
    let tx = send_command(&sock, "TX_BEGIN sh").unwrap();
    assert!(tx.starts_with("OK tx_begin"), "{tx}");

    // 2. Pull `sh` externally and mutate its granted `TAUT_STATE_DIR`.
    {
        let h = pull_external(&sock, "sh").expect("pull sh");
        h.send_card("echo hello-taut > note.txt && cat note.txt")
            .unwrap();
        let rep = h.recv_card().unwrap().unwrap();
        assert!(rep.contains("status: ok"), "{rep}");
        assert!(rep.contains("exit_code: 0"), "{rep}");
        assert!(rep.contains("hello-taut"), "{rep}");
    }
    assert!(workspace.join("note.txt").exists());

    // 3. Attempt escape write outside `TAUT_STATE_DIR` -> blocked by inherited Landlock!
    {
        let h = pull_external(&sock, "sh").expect("pull sh");
        h.send_card(&format!("echo bad > {}", forbidden_file.display()))
            .unwrap();
        let rep = h.recv_card().unwrap().unwrap();
        assert!(rep.contains("status: failed"), "expected Landlock block, got: {rep}");
        assert!(!forbidden_file.exists(), "escape file must NOT exist");
    }

    // 4. Roll back transaction -> `note.txt` created by `/bin/sh` disappears cleanly!
    let rb = send_command(&sock, "TX_ROLLBACK sh").unwrap();
    assert!(rb.starts_with("OK tx_rollback"), "{rb}");
    assert!(!workspace.join("note.txt").exists(), "note.txt must be rolled back");

    drop(daemon);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn shim_daemon_pulls_freezes_and_thaws_unmodified_tcp_server() {
    let root = std::env::temp_dir().join(format!("taut-p2-2-daemon-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let snaps = root.join("snaps");
    let sock = root.join("taut.sock");
    let canvas_path = root.join("shim_daemon.canvas");
    fs::create_dir_all(&root).unwrap();

    // Pick a free loopback port.
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").expect("free port");
        l.local_addr().unwrap().port()
    };
    let addr = format!("127.0.0.1:{port}");

    // Write a tiny unmodified Python TCP echo script (simulating e.g. llama-server / HTTP server).
    let py_script = root.join("echo_srv.py");
    let script_body = format!(
        "import socket, os\n\
s = socket.socket()\n\
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n\
s.bind(('127.0.0.1', {port}))\n\
s.listen(8)\n\
while True:\n\
\x20\x20\x20\x20c, _ = s.accept()\n\
\x20\x20\x20\x20data = c.recv(1024)\n\
\x20\x20\x20\x20if data:\n\
\x20\x20\x20\x20\x20\x20\x20\x20c.sendall(f'echo:{{os.getpid()}}:'.encode() + data)\n\
\x20\x20\x20\x20c.close()\n"
    );
    fs::write(&py_script, script_body).unwrap();

    fs::write(
        &canvas_path,
        format!(
            "node: pyserver\ncmd: {} daemon --ready-tcp {addr} -- /usr/bin/python3 {}\n\
             ro_path: {}\nallow_tcp: true\npulls: none\ncooldown_ms: 800\n",
            shim_bin(),
            py_script.display(),
            root.display()
        ),
    )
    .unwrap();

    let daemon = spawn_daemon(&canvas_path, &sock, &snaps);

    // Initially stopped (pure Pull).
    let s0 = send_command(&sock, "STATUS").unwrap();
    assert!(s0.contains("node: pyserver\nstate: stopped"), "{s0}");

    // 1. Pull pyserver -> wakes shim + python3 TCP server, waits for TCP readiness!
    let child_pid_1 = {
        let h = pull_external(&sock, "pyserver").expect("pull pyserver");
        h.send_card("ENDPOINT").unwrap();
        let rep = h.recv_card().unwrap().unwrap();
        assert!(rep.contains("status: ready"), "{rep}");
        assert!(rep.contains(&format!("endpoint: {addr}")), "{rep}");
        let pid_line = rep
            .lines()
            .find_map(|l| l.strip_prefix("child_pid: "))
            .expect("child_pid");

        // Talk to the unmodified Python TCP server directly!
        let mut tcp = TcpStream::connect(&addr).expect("connect to python server");
        tcp.write_all(b"hello-world").unwrap();
        let mut resp = String::new();
        tcp.read_to_string(&mut resp).unwrap();
        assert_eq!(resp, format!("echo:{pid_line}:hello-world"));
        pid_line.to_string()
    };

    // 2. Dropping handle -> kernel drops lease -> pyserver freezes for 800ms cooldown!
    poll_status_until(&sock, Duration::from_secs(2), |s| {
        s.contains("node: pyserver\nstate: frozen")
    });

    // 3. Re-pull before cooldown expires -> thaws the EXACT SAME python3 child PID!
    {
        let h = pull_external(&sock, "pyserver").expect("re-pull pyserver");
        h.send_card("ENDPOINT").unwrap();
        let rep = h.recv_card().unwrap().unwrap();
        assert!(
            rep.contains(&format!("child_pid: {child_pid_1}")),
            "expected same thawed python3 child_pid {child_pid_1}, got:\n{rep}"
        );

        let mut tcp = TcpStream::connect(&addr).expect("reconnect to thawed python server");
        tcp.write_all(b"still-warm").unwrap();
        let mut resp = String::new();
        tcp.read_to_string(&mut resp).unwrap();
        assert_eq!(resp, format!("echo:{child_pid_1}:still-warm"));
    }

    // 4. After cooldown expires -> shim + python3 both stop cleanly!
    poll_status_until(&sock, Duration::from_secs(3), |s| {
        s.contains("node: pyserver\nstate: stopped")
    });

    drop(daemon);
    let _ = fs::remove_dir_all(&root);
}
