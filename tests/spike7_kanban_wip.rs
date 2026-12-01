//! End-to-end integration tests for Spike 7: Kanban WIP Limit (`max_pinned`) on Canvas Roots.
//!
//! Proves:
//! 1. `max_pinned: 1` allows pinning `worker1` (and `worker1` transitively pulling `store` —
//!    pulled dependencies belong to their root's work item and do NOT consume WIP slots!).
//! 2. Attempting to pin a second root `worker2` is rejected (`ERR kanban wip limit reached (1/1)`),
//!    leaving `worker2` stopped and recording a `WipLimitHit` event.
//! 3. Unpinning `worker1` frees the WIP slot so `worker2` can be pinned (thawing `store`!).
//! 4. Dynamically raising the limit via `WIP 2` allows both roots simultaneously (`wip: 2/2`).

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

fn spawn_daemon(canvas: &Path, sock: &Path) -> DaemonGuard {
    let _ = fs::remove_file(sock);
    let child = Command::new(taut_bin())
        .args([
            "daemon",
            &canvas.to_string_lossy(),
            "--sock",
            &sock.to_string_lossy(),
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
fn kanban_wip_limit_bounds_pinned_roots_without_blocking_pulled_deps() {
    let root = std::env::temp_dir().join(format!("taut-spike7-wip-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let state_dir = root.join("store-state");
    let sock = root.join("taut.sock");
    let canvas_path = root.join("wip.canvas");
    fs::create_dir_all(&root).unwrap();

    fs::write(
        &canvas_path,
        format!(
            "canvas: wip-demo\nmax_pinned: 1\n\n\
             node: store\ncmd: {} stateful-service\nstate_dir: {}\npulls: none\ncooldown_ms: 1000\n\n\
             node: worker1\ncmd: {} client store hold\npulls: store\npinned: false\n\n\
             node: worker2\ncmd: {} client store hold\npulls: store\npinned: false\n",
            demo_bin(),
            state_dir.display(),
            demo_bin(),
            demo_bin()
        ),
    )
    .unwrap();

    let daemon = spawn_daemon(&canvas_path, &sock);

    let s0 = send_command(&sock, "STATUS").unwrap();
    assert!(s0.contains("wip: 0/1"), "{s0}");

    // 1. Pin worker1 -> succeeds (wip 1/1), and worker1 freely pulls store!
    assert_eq!(
        send_command(&sock, "PIN worker1").unwrap(),
        "OK pinned worker1"
    );
    let s1 = poll_status_until(&sock, Duration::from_secs(3), |s| {
        s.contains("node: worker1\nstate: running") && s.contains("node: store\nstate: running")
    });
    assert!(s1.contains("wip: 1/1"), "{s1}");

    // 2. Pin worker2 while worker1 is pinned -> rejected by Kanban WIP limit!
    let rejected = send_command(&sock, "PIN worker2").unwrap();
    assert!(
        rejected.starts_with("ERR kanban wip limit reached (1/1)"),
        "{rejected}"
    );
    let s2 = send_command(&sock, "STATUS").unwrap();
    assert!(s2.contains("node: worker2\nstate: stopped"), "{s2}");

    // Verify WipLimitHit event was recorded.
    let ev = send_command(&sock, "EVENTS").unwrap();
    assert!(ev.contains("event: wip_limit_hit\nnode: worker2\ncurrent: 1\nlimit: 1"), "{ev}");

    // 3. Unpin worker1 -> frees slot -> pin worker2 succeeds!
    assert_eq!(
        send_command(&sock, "UNPIN worker1").unwrap(),
        "OK unpinned worker1"
    );
    assert_eq!(
        send_command(&sock, "PIN worker2").unwrap(),
        "OK pinned worker2"
    );
    let s3 = poll_status_until(&sock, Duration::from_secs(3), |s| {
        s.contains("node: worker2\nstate: running") && s.contains("node: store\nstate: running")
    });
    assert!(s3.contains("wip: 1/1"), "{s3}");

    // 4. Raise WIP limit live to 2 -> now worker1 and worker2 can both be pinned!
    assert_eq!(send_command(&sock, "WIP 2").unwrap(), "OK wip: 1/2");
    assert_eq!(
        send_command(&sock, "PIN worker1").unwrap(),
        "OK pinned worker1"
    );
    let s4 = poll_status_until(&sock, Duration::from_secs(3), |s| {
        s.contains("node: worker1\nstate: running")
            && s.contains("node: worker2\nstate: running")
            && s.contains("leases: 2")
    });
    assert!(s4.contains("wip: 2/2"), "{s4}");

    drop(daemon);
    let _ = fs::remove_dir_all(&root);
}
