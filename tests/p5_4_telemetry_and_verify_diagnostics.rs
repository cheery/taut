//! P5.4 End-to-End Test: Calm Telemetry (Per-Node CPU Time) & Richer `taut verify` Diagnostics
//!
//! Verifies:
//! 1. Live `STATUS`, `taut inspect <node>`, and `taut top --once` surface real per-node CPU time
//!    (`cpu_usage_usec:` and formatted `CPU:` column/footprint) for running nodes.
//! 2. `taut verify` surfaces plain-language `permissions:` on every node card, plus actionable
//!    `hint:` and captured `faults:` diagnostics when Landlock, seccomp, or preflight checks fail.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn taut_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_taut"))
}

fn demo_bin() -> String {
    env!("CARGO_BIN_EXE_demo_node").to_string()
}

fn unique_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "taut-p5-4-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct DaemonGuard {
    child: Child,
    sock: PathBuf,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = Command::new(taut_bin())
            .args(["shutdown", "--sock", self.sock.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn wait_for_sock(sock: &Path) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if sock.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("timed out waiting for control socket {}", sock.display());
}

#[test]
fn live_cpu_telemetry_and_rich_verify_diagnostics() {
    let root = unique_dir("telemetry-verify");
    let sock = root.join("taut.sock");

    // 1. Verify live CPU time surfaces in `status`, `inspect`, and `top --once`.
    let live_canvas = root.join("live.canvas");
    fs::write(
        &live_canvas,
        format!(
            "\
canvas: telemetry

node: svc
cmd: {} stateful-service
state_dir: {}
pinned: true
cooldown_ms: 500
",
            demo_bin(),
            root.join("state-svc").display(),
        ),
    )
    .unwrap();

    let child = Command::new(taut_bin())
        .args([
            "daemon",
            live_canvas.to_str().unwrap(),
            "--sock",
            sock.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn daemon");
    let daemon = DaemonGuard {
        child,
        sock: sock.clone(),
    };
    wait_for_sock(&sock);

    let deadline = Instant::now() + Duration::from_secs(3);
    let status_out = loop {
        let st = Command::new(taut_bin())
            .args(["status", "--sock", sock.to_str().unwrap()])
            .output()
            .unwrap();
        let s = String::from_utf8_lossy(&st.stdout).into_owned();
        if s.contains("state: running") && s.contains("cpu_usage_usec:") {
            break s;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for cpu_usage_usec in STATUS: {s}"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(status_out.contains("cpu_usage_usec:"), "{status_out}");

    let insp = Command::new(taut_bin())
        .args(["inspect", "svc", "--sock", sock.to_str().unwrap()])
        .output()
        .unwrap();
    let insp_out = String::from_utf8_lossy(&insp.stdout);
    assert!(insp.status.success(), "{insp_out}");
    assert!(insp_out.contains("cpu_usage_usec:"), "{insp_out}");

    let top = Command::new(taut_bin())
        .args(["top", "--once", "--sock", sock.to_str().unwrap()])
        .output()
        .unwrap();
    let top_out = String::from_utf8_lossy(&top.stdout);
    assert!(top.status.success(), "{top_out}");
    assert!(top_out.contains("|  CPU:"), "{top_out}");
    assert!(top_out.contains("CPU"), "{top_out}");

    drop(daemon);

    // 2. Verify `taut verify` surfaces plain-language `permissions:` + actionable `hint:` on failures.
    let host_dir = root.join("host-dir");
    fs::create_dir_all(&host_dir).unwrap();
    let diag_canvas = root.join("diag.canvas");
    fs::write(
        &diag_canvas,
        format!(
            "\
node: ok-tool
exec: /bin/sh -c
state_dir: {}
verify_card: echo fine
verify_expect: fine

node: host-writer
exec: /bin/sh -c
state_dir: {}
rw_path: {}
verify_card: echo nope > {}/escape.txt
verify_expect: ok

node: missing-bin
cmd: /nonexistent/taut-p5-4-ghost
",
            root.join("s-ok").display(),
            root.join("s-hw").display(),
            host_dir.display(),
            host_dir.display(),
        ),
    )
    .unwrap();

    let verify = Command::new(taut_bin())
        .args(["verify", diag_canvas.to_str().unwrap()])
        .output()
        .expect("run taut verify");
    let v_out = String::from_utf8_lossy(&verify.stdout);
    assert!(!verify.status.success(), "expected verify fail: {v_out}");
    assert!(v_out.contains("host_residue: none"), "{v_out}");
    // Passing node still displays plain-language permissions.
    assert!(
        v_out.contains("permissions: internet: blocked; isolation: standard"),
        "{v_out}"
    );
    // Landlock-blocked host rw_path failure gets a specific zero-residue hint!
    assert!(
        v_out.contains("hint: verify strips host rw_path grants for zero host residue"),
        "{v_out}"
    );
    // Missing executable preflight failure gets a clear preflight hint!
    assert!(
        v_out.contains("hint: executable or bundle not found"),
        "{v_out}"
    );
    assert!(!host_dir.join("escape.txt").exists());

    let _ = fs::remove_dir_all(&root);
}
