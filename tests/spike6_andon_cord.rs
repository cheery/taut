//! End-to-end integration tests for Spike 6: Andon Cord (Stop-the-Line Halt & Human Resume).
//!
//! Proves:
//! 1. Component-triggered `ANDON` freezes all running nodes immediately, gates new PIN/TX_BEGIN,
//!    keeps inspection/SNAPSHOT open, and `ANDON_CLEAR` thaws the exact same PIDs back to Running.
//! 2. `andon_on_crash: true` automatically pulls Andon on unexpected non-zero exit, preserving
//!    sibling running processes frozen in place for inspection.
//! 3. `andon_on_reject: true` automatically pulls Andon when a node violates its manifest `pulls` ACL.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use taut::control::send_command;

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

fn poll_until(sock: &Path, cmd: &str, timeout: Duration, mut pred: impl FnMut(&str) -> bool) -> String {
    let deadline = Instant::now() + timeout;
    let mut last = String::new();
    while Instant::now() < deadline {
        last = send_command(sock, cmd).expect("control cmd");
        if pred(&last) {
            return last;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("condition timed out for '{cmd}'; last:\n{last}");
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

#[test]
fn component_andon_freezes_canvas_gates_new_work_and_clears_cleanly() {
    let root = std::env::temp_dir().join(format!("taut-spike6-comp-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let state_dir = root.join("store-state");
    let snap_dir = root.join("snaps");
    let sock = root.join("taut.sock");
    let canvas_path = root.join("andon.canvas");
    fs::create_dir_all(&root).unwrap();

    fs::write(
        &canvas_path,
        format!(
            "node: store\ncmd: {} stateful-service\nstate_dir: {}\ncooldown_ms: 500\n\n\
             node: worker\ncmd: {} client store hold\npulls: store\npinned: true\n\n\
             node: sentinel\ncmd: {} andon-trigger \"invariant-breach\"\npinned: false\n\n\
             node: extra\ncmd: {} client store oneshot\npulls: store\npinned: false\n",
            demo_bin(),
            state_dir.display(),
            demo_bin(),
            demo_bin(),
            demo_bin()
        ),
    )
    .unwrap();

    let daemon = spawn_daemon(&canvas_path, &sock, &snap_dir);

    // Wait for worker -> store to be running.
    let s1 = poll_until(&sock, "STATUS", Duration::from_secs(3), |s| {
        s.contains("node: worker\nstate: running") && s.contains("node: store\nstate: running")
    });
    let worker_pid = extract_node_pid(&s1, "worker").unwrap();
    let store_pid = extract_node_pid(&s1, "store").unwrap();

    // Pin sentinel -> sentinel pulls the Andon cord!
    assert_eq!(
        send_command(&sock, "PIN sentinel").unwrap(),
        "OK pinned sentinel"
    );

    let andon = poll_until(&sock, "ANDON", Duration::from_secs(3), |s| {
        s.contains("andon: halted")
    });
    assert!(andon.contains("source: sentinel"), "{andon}");
    assert!(andon.contains("reason: invariant-breach"), "{andon}");

    // Both worker and store are frozen in place!
    let s2 = send_command(&sock, "STATUS").unwrap();
    assert!(s2.contains("andon: halted"), "{s2}");
    assert!(s2.contains("node: worker\nstate: frozen"), "{s2}");
    assert!(s2.contains("node: store\nstate: frozen"), "{s2}");

    // Gating: new PIN and TX_BEGIN are blocked while Andon is active!
    let pin_blocked = send_command(&sock, "PIN extra").unwrap();
    assert!(pin_blocked.starts_with("ERR andon active"), "{pin_blocked}");
    let tx_blocked = send_command(&sock, "TX_BEGIN store").unwrap();
    assert!(tx_blocked.starts_with("ERR andon active"), "{tx_blocked}");

    // Inspection/diagnosis: SNAPSHOT still works while halted!
    let snap = send_command(&sock, "SNAPSHOT store crime_scene").unwrap();
    assert!(snap.starts_with("OK snapshot"), "{snap}");

    // Human clears Andon -> worker and store thaw with the EXACT same PIDs!
    let clear = send_command(&sock, "ANDON_CLEAR").unwrap();
    assert!(clear.starts_with("OK andon cleared"), "{clear}");
    assert!(clear.contains("worker") && clear.contains("store"), "{clear}");

    let s3 = send_command(&sock, "STATUS").unwrap();
    assert!(s3.contains("andon: clear"), "{s3}");
    assert!(s3.contains("node: worker\nstate: running"), "{s3}");
    assert!(s3.contains("node: store\nstate: running"), "{s3}");
    assert_eq!(extract_node_pid(&s3, "worker"), Some(worker_pid));
    assert_eq!(extract_node_pid(&s3, "store"), Some(store_pid));

    // New work is unblocked again.
    let pin_ok = send_command(&sock, "PIN extra").unwrap();
    assert_eq!(pin_ok, "OK pinned extra");

    drop(daemon);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn automatic_andon_on_crash_and_manifest_violation() {
    let root = std::env::temp_dir().join(format!("taut-spike6-auto-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let state_dir = root.join("store-state");
    let snap_dir = root.join("snaps");
    let sock = root.join("taut.sock");
    let canvas_path = root.join("auto_andon.canvas");
    fs::create_dir_all(&root).unwrap();

    fs::write(
        &canvas_path,
        format!(
            "node: store\ncmd: {} stateful-service\nstate_dir: {}\npinned: true\n\n\
             node: crasher\ncmd: {} crash 42\npinned: false\nandon_on_crash: true\n\n\
             node: rogue\ncmd: {} client store oneshot\npulls: none\npinned: false\nandon_on_reject: true\n",
            demo_bin(),
            state_dir.display(),
            demo_bin(),
            demo_bin()
        ),
    )
    .unwrap();

    let daemon = spawn_daemon(&canvas_path, &sock, &snap_dir);

    poll_until(&sock, "STATUS", Duration::from_secs(3), |s| {
        s.contains("node: store\nstate: running")
    });

    // 1. Trigger unexpected crash -> auto-Andon halts sibling `store` in place!
    assert_eq!(
        send_command(&sock, "PIN crasher").unwrap(),
        "OK pinned crasher"
    );
    let andon1 = poll_until(&sock, "ANDON", Duration::from_secs(3), |s| {
        s.contains("andon: halted")
    });
    assert!(andon1.contains("source: crasher"), "{andon1}");
    assert!(andon1.contains("unexpected crash"), "{andon1}");

    let s = send_command(&sock, "STATUS").unwrap();
    assert!(s.contains("node: store\nstate: frozen"), "{s}");

    // Clear Andon -> store resumes running.
    assert!(send_command(&sock, "ANDON_CLEAR").unwrap().starts_with("OK andon cleared"));
    poll_until(&sock, "STATUS", Duration::from_secs(2), |s| {
        s.contains("node: store\nstate: running")
    });

    // 2. Trigger manifest ACL violation (`rogue` has `pulls: none` + `andon_on_reject: true`) -> auto-Andon!
    assert_eq!(send_command(&sock, "PIN rogue").unwrap(), "OK pinned rogue");
    let andon2 = poll_until(&sock, "ANDON", Duration::from_secs(3), |s| {
        s.contains("andon: halted")
    });
    assert!(andon2.contains("source: rogue"), "{andon2}");
    assert!(andon2.contains("pull denied by manifest"), "{andon2}");

    drop(daemon);
    let _ = fs::remove_dir_all(&root);
}
