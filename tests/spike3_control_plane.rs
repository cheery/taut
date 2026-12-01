//! End-to-end integration tests for Spike 3: Live Canvas Control Plane & Hot Reload.
//!
//! Spawns a real `taut daemon` OS process and exercises the full `AF_UNIX` `SOCK_SEQPACKET`
//! control plane (`STATUS`, `PIN`, `UNPIN`, `WATCH`, `EVENTS`, `RELOAD`, `SHUTDOWN`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use taut::control::{open_watch, recv_watch_card, send_command};

fn taut_bin() -> String {
    env!("CARGO_BIN_EXE_taut").to_string()
}

fn demo_bin() -> String {
    env!("CARGO_BIN_EXE_demo_node").to_string()
}

struct DaemonGuard {
    child: Child,
    sock: PathBuf,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = send_command(&self.sock, "SHUTDOWN");
        let _ = self.child.wait();
        let _ = fs::remove_file(&self.sock);
    }
}

fn spawn_daemon(canvas_path: &Path, sock_path: &Path) -> DaemonGuard {
    let _ = fs::remove_file(sock_path);
    let child = Command::new(taut_bin())
        .args([
            "daemon",
            &canvas_path.to_string_lossy(),
            "--sock",
            &sock_path.to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn taut daemon");

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if sock_path.exists() && send_command(sock_path, "STATUS").is_ok() {
            return DaemonGuard {
                child,
                sock: sock_path.to_path_buf(),
            };
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("daemon did not bind socket {}", sock_path.display());
}

fn poll_status_until(sock: &Path, timeout: Duration, mut pred: impl FnMut(&str) -> bool) -> String {
    let deadline = Instant::now() + timeout;
    let mut last = String::new();
    while Instant::now() < deadline {
        last = send_command(sock, "STATUS").expect("STATUS");
        if pred(&last) {
            return last;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("condition not met in STATUS; last:\n{last}");
}

#[test]
fn daemon_pin_unpin_status_watch_and_shutdown() {
    let root = std::env::temp_dir().join(format!("taut-spike3-ctl-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    let sock = root.join("taut.sock");
    let canvas_path = root.join("live.canvas");
    let state_dir = root.join("store-state");

    fs::write(
        &canvas_path,
        format!(
            "node: store\ncmd: {} stateful-service\nstate_dir: {}\ncooldown_ms: 200\n\n\
             node: worker\ncmd: {} client store hold\npulls: store\npinned: false\n",
            demo_bin(),
            state_dir.display(),
            demo_bin()
        ),
    )
    .unwrap();

    let mut daemon = spawn_daemon(&canvas_path, &sock);

    // 1. Daemon stays alive even when 0 nodes are pinned (pure Pull).
    let status = send_command(&sock, "STATUS").unwrap();
    assert!(status.contains("node: store\nstate: stopped"), "{status}");
    assert!(status.contains("node: worker\nstate: stopped"), "{status}");

    // 2. Attach a live WATCH subscriber before mutating the Canvas.
    let watch_fd = open_watch(&sock).expect("open_watch");

    // 3. PIN worker -> worker starts & pulls store via capability fd.
    let pin_rep = send_command(&sock, "PIN worker").unwrap();
    assert_eq!(pin_rep, "OK pinned worker");

    let status = poll_status_until(&sock, Duration::from_secs(3), |s| {
        s.contains("node: store\nstate: running") && s.contains("leases: 1")
    });
    assert!(status.contains("node: worker\nstate: running"), "{status}");

    // 4. UNPIN worker -> worker stops, lease drops, store freezes then stops after 200ms cooldown.
    let unpin_rep = send_command(&sock, "UNPIN worker").unwrap();
    assert_eq!(unpin_rep, "OK unpinned worker");

    let status = poll_status_until(&sock, Duration::from_secs(3), |s| {
        s.contains("node: store\nstate: stopped") && s.contains("node: worker\nstate: stopped")
    });
    assert!(status.contains("leases: 0"), "{status}");

    // 5. Verify WATCH received real-time structured event cards (spawned, pull_granted, frozen, exited).
    let mut watched = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if let Some(card) = recv_watch_card(&watch_fd).unwrap() {
            let done = card.contains("event: exited") && card.contains("node: store");
            watched.push(card);
            if done {
                break;
            }
        }
    }
    let joined = watched.join("\n---\n");
    assert!(joined.contains("event: spawned\nnode: worker"), "{joined}");
    assert!(joined.contains("event: pull_granted\nfrom: worker\nto: store"), "{joined}");
    assert!(joined.contains("event: frozen\nnode: store"), "{joined}");
    assert!(joined.contains("event: exited\nnode: store"), "{joined}");

    // 6. Verify EVENTS returns the historical session log.
    let events = send_command(&sock, "EVENTS").unwrap();
    assert!(events.contains("event: pull_granted"), "{events}");

    // 7. SHUTDOWN stops daemon cleanly and removes socket file.
    let shut = send_command(&sock, "SHUTDOWN").unwrap();
    assert_eq!(shut, "OK shutting down");
    let exit_status = daemon.child.wait().expect("wait daemon");
    assert!(exit_status.success(), "daemon exit status: {exit_status}");
    assert!(!sock.exists(), "socket file should be removed on shutdown");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn daemon_hot_reload_preserves_running_nodes_and_reconciles_diff() {
    let root = std::env::temp_dir().join(format!("taut-spike3-reload-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    let sock = root.join("taut.sock");
    let canvas_path = root.join("reload.canvas");
    let state_dir = root.join("store-state");
    let out_c = root.join("c-out.txt");

    // Initial Canvas: worker pinned -> pulls store.
    fs::write(
        &canvas_path,
        format!(
            "node: store\ncmd: {} stateful-service\nstate_dir: {}\ncooldown_ms: 500\n\n\
             node: worker\ncmd: {} client store hold\npulls: store\npinned: true\n",
            demo_bin(),
            state_dir.display(),
            demo_bin()
        ),
    )
    .unwrap();

    let mut daemon = spawn_daemon(&canvas_path, &sock);

    let status1 = poll_status_until(&sock, Duration::from_secs(3), |s| {
        s.contains("node: store\nstate: running") && s.contains("leases: 1")
    });
    let store_pid_before = extract_node_pid(&status1, "store").expect("store pid");
    let worker_pid_before = extract_node_pid(&status1, "worker").expect("worker pid");

    // Hot-reload Canvas: keep store + worker untouched, add a brand-new pinned node `c`!
    fs::write(
        &canvas_path,
        format!(
            "node: store\ncmd: {} stateful-service\nstate_dir: {}\ncooldown_ms: 500\n\n\
             node: worker\ncmd: {} client store hold\npulls: store\npinned: true\n\n\
             node: c\ncmd: {} probe-client store {} inc\npulls: store\npinned: true\nrw_path: {}\n",
            demo_bin(),
            state_dir.display(),
            demo_bin(),
            demo_bin(),
            out_c.display(),
            root.display()
        ),
    )
    .unwrap();

    let reload_rep = send_command(&sock, &format!("RELOAD {}", canvas_path.display())).unwrap();
    assert!(reload_rep.contains("OK reloaded"), "{reload_rep}");
    assert!(reload_rep.contains("added: 1"), "{reload_rep}");

    // Wait for new node `c` to write its response from the SAME store process (count=2!).
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !out_c.exists() {
        std::thread::sleep(Duration::from_millis(20));
    }
    let c_reply = fs::read_to_string(&out_c).expect("c output");
    assert!(
        c_reply.contains(&format!("OK pid={store_pid_before} count=2")),
        "expected same store PID {store_pid_before} with count=2, got: {c_reply}"
    );

    // Verify existing worker & store kept their exact PIDs (zero disruption!).
    let status2 = send_command(&sock, "STATUS").unwrap();
    assert_eq!(extract_node_pid(&status2, "store"), Some(store_pid_before));
    assert_eq!(extract_node_pid(&status2, "worker"), Some(worker_pid_before));

    // Now hot-reload removing `worker` from Canvas -> worker stops, store freezes!
    fs::write(
        &canvas_path,
        format!(
            "node: store\ncmd: {} stateful-service\nstate_dir: {}\ncooldown_ms: 500\n",
            demo_bin(),
            state_dir.display()
        ),
    )
    .unwrap();
    let reload_rep2 = send_command(&sock, &format!("RELOAD {}", canvas_path.display())).unwrap();
    assert!(reload_rep2.contains("removed: 1"), "{reload_rep2}");

    let status3 = poll_status_until(&sock, Duration::from_secs(3), |s| {
        s.contains("node: store\nstate: frozen") && s.contains("node: worker\nstate: stopped")
    });
    assert!(status3.contains("leases: 0"), "{status3}");

    let _ = send_command(&sock, "SHUTDOWN");
    let _ = daemon.child.wait();
    let _ = fs::remove_dir_all(&root);
}

fn extract_node_pid(status: &str, node: &str) -> Option<u32> {
    for card in status.split("\n\n") {
        let mut matches_node = false;
        let mut pid = None;
        for line in card.lines() {
            if line == format!("node: {node}") {
                matches_node = true;
            } else if let Some(p) = line.strip_prefix("pid: ") {
                pid = p.trim().parse().ok();
            }
        }
        if matches_node {
            return pid;
        }
    }
    None
}
