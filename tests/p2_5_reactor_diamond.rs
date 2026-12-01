//! End-to-end integration tests for P2.5: Deterministic 4-Process Lingua Franca Diamond Reactor.
//!
//! Proves across 4 real Landlock-confined OS processes (`source`, `left` [80ms slow],
//! `right` [fast], `merge`):
//! 1. `merge` receives BOTH `in.a=20` and `in.b=15` atomically at tag `0,0` (`sum=35`) with
//!    ZERO glitches despite the 80ms asymmetry between `left` and `right`.
//! 2. Delayed feedback wire (`merge.sum -> source.x after 10`) cleanly advances superdense
//!    logical time to tag `10,0`, producing `left=70`, `right=40`, `merge.sum=110`.
//! 3. Running the exact same wave on two independent daemons yields a **bit-for-bit identical**
//!    reaction trace!
//! 4. After the wave completes, all 4 unpinned reactor processes cleanly enter `frozen` hysteresis.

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

fn run_diamond_wave(tag: &str) -> (String, String) {
    let root = std::env::temp_dir().join(format!("taut-p2-5-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    let sock = root.join("taut.sock");
    let canvas_path = root.join("diamond.canvas");

    fs::write(
        &canvas_path,
        format!(
            "node: source\ncmd: {} reactor pass\nin: x\nout: out\npulls: none\ncooldown_ms: 1500\n\n\
             node: left\ncmd: {} reactor mul2-slow\nin: in\nout: out\npulls: none\ncooldown_ms: 1500\n\n\
             node: right\ncmd: {} reactor add5\nin: in\nout: out\npulls: none\ncooldown_ms: 1500\n\n\
             node: merge\ncmd: {} reactor merge-sum\nin: a, b\nout: sum, detail\npulls: none\ncooldown_ms: 1500\n\n\
             wire: source.out -> left.in\n\
             wire: source.out -> right.in\n\
             wire: left.out -> merge.a\n\
             wire: right.out -> merge.b\n\
             wire: merge.sum -> source.x after 10\n",
            demo_bin(),
            demo_bin(),
            demo_bin(),
            demo_bin()
        ),
    )
    .unwrap();

    let daemon = spawn_daemon(&canvas_path, &sock);

    let trace = send_command(&sock, "REACT 0,0 until=10 source.x=10").expect("REACT");
    let status_after = send_command(&sock, "STATUS").expect("STATUS");

    drop(daemon);
    let _ = fs::remove_dir_all(&root);
    (trace, status_after)
}

#[test]
fn four_process_diamond_is_glitch_free_and_bit_for_bit_deterministic() {
    let (trace1, status1) = run_diamond_wave("run1");
    let (trace2, _status2) = run_diamond_wave("run2");

    // 1. Exact 8 reactions across 2 superdense tags: (0,0) and (10,0).
    assert!(trace1.starts_with("OK react\nreactions: 8"), "{trace1}");

    // Tag (0,0): 10 -> left=20, right=15 -> merge=35 (zero glitch!)
    assert!(
        trace1.contains("tag: 0,0\nlevel: 2\nnode: merge\nin: a=20, b=15\nout: detail=a=20+b=15=35, sum=35"),
        "missing deterministic tag 0,0 merge:\n{trace1}"
    );
    // Tag (10,0) via delayed `after 10` feedback: 35 -> left=70, right=40 -> merge=110!
    assert!(
        trace1.contains("tag: 10,0\nlevel: 2\nnode: merge\nin: a=70, b=40\nout: detail=a=70+b=40=110, sum=110"),
        "missing deterministic tag 10,0 feedback merge:\n{trace1}"
    );

    // 2. Bit-for-bit identical trace across two completely independent multi-process runs!
    assert_eq!(trace1, trace2, "Reactor trace must be bit-for-bit deterministic");

    // 3. All 4 unpinned reactor processes cleanly entered hysteresis `frozen` state after wave!
    assert!(status1.contains("node: source\nstate: frozen"), "{status1}");
    assert!(status1.contains("node: left\nstate: frozen"), "{status1}");
    assert!(status1.contains("node: right\nstate: frozen"), "{status1}");
    assert!(status1.contains("node: merge\nstate: frozen"), "{status1}");
}
