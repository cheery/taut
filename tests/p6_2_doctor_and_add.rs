//! P6.2 End-to-End Test: `taut doctor` Host Readiness Check & Guided Poka-Yoke `taut add`
//!
//! Verifies:
//! 1. `taut doctor` reports Landlock, seccomp-bpf, companion binaries (`taut_shim`, `taut_mcp`),
//!    bundle store, and live daemon status cleanly.
//! 2. `taut add` previews plain-language permissions + risk warnings, runs zero-residue
//!    `taut verify` before touching `.canvas`, refuses to save failing or duplicate nodes,
//!    respects `--dry-run`, and atomically appends verified nodes that hot-reload cleanly.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn taut_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_taut"))
}

fn unique_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "taut-p6-2-{label}-{}-{}",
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
fn doctor_checks_host_and_daemon_and_taut_add_enforces_poka_yoke_verify() {
    let root = unique_dir("doctor-add");
    let sock = root.join("taut.sock");
    let store = root.join("store");
    let canvas_path = root.join("work.canvas");

    // 1. Initialize a clean workspace canvas.
    let init = Command::new(taut_bin())
        .args(["init", canvas_path.to_str().unwrap()])
        .output()
        .expect("run taut init");
    assert!(init.status.success());
    let orig_canvas = fs::read_to_string(&canvas_path).unwrap();

    // 2. `taut doctor` before daemon starts: Landlock, seccomp, binaries all ok!
    let doc1 = Command::new(taut_bin())
        .args([
            "doctor",
            "--sock",
            sock.to_str().unwrap(),
            "--store",
            store.to_str().unwrap(),
        ])
        .output()
        .expect("run taut doctor");
    let d1_out = String::from_utf8_lossy(&doc1.stdout);
    assert!(doc1.status.success(), "{d1_out}");
    assert!(d1_out.contains("check: landlock\nstatus: ok"), "{d1_out}");
    assert!(d1_out.contains("check: seccomp_bpf\nstatus: ok"), "{d1_out}");
    assert!(d1_out.contains("check: binaries\nstatus: ok"), "{d1_out}");
    assert!(d1_out.contains("check: daemon\nstatus: ok"), "{d1_out}");

    // 3. `taut add --dry-run` previews permissions & verifies without modifying work.canvas.
    let dry = Command::new(taut_bin())
        .args([
            "add",
            canvas_path.to_str().unwrap(),
            "net-helper",
            "--exec",
            "/bin/sh -c",
            "--allow-tcp",
            "--verify-card",
            "echo dry-ok",
            "--verify-expect",
            "dry-ok",
            "--dry-run",
        ])
        .output()
        .expect("run taut add --dry-run");
    let dry_out = String::from_utf8_lossy(&dry.stdout);
    assert!(dry.status.success(), "{dry_out}");
    assert!(dry_out.contains("add: dry_run_ok"), "{dry_out}");
    assert!(dry_out.contains("applied: false"), "{dry_out}");
    assert!(dry_out.contains("verified: pass"), "{dry_out}");
    assert!(dry_out.contains("risk_level: high"), "{dry_out}");
    assert!(
        dry_out.contains("[HIGH] grants internet / TCP network access"),
        "{dry_out}"
    );
    assert_eq!(fs::read_to_string(&canvas_path).unwrap(), orig_canvas);

    // 4. `taut add` with failing verify contract rejects and leaves work.canvas untouched!
    let bad = Command::new(taut_bin())
        .args([
            "add",
            canvas_path.to_str().unwrap(),
            "broken-tool",
            "--exec",
            "/bin/sh -c",
            "--verify-card",
            "echo actual-value",
            "--verify-expect",
            "expected-something-else",
        ])
        .output()
        .expect("run failing taut add");
    let bad_out = String::from_utf8_lossy(&bad.stdout);
    assert!(!bad.status.success(), "failing verify must exit non-zero");
    assert!(bad_out.contains("add: rejected_verify_failed"), "{bad_out}");
    assert!(bad_out.contains("applied: false"), "{bad_out}");
    assert_eq!(fs::read_to_string(&canvas_path).unwrap(), orig_canvas);

    // 5. Start daemon on work.canvas, verify `taut doctor` detects live daemon!
    let child = Command::new(taut_bin())
        .args([
            "daemon",
            canvas_path.to_str().unwrap(),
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

    let doc2 = Command::new(taut_bin())
        .args([
            "doctor",
            "--sock",
            sock.to_str().unwrap(),
            "--store",
            store.to_str().unwrap(),
        ])
        .output()
        .expect("run taut doctor against live daemon");
    let d2_out = String::from_utf8_lossy(&doc2.stdout);
    assert!(doc2.status.success(), "{d2_out}");
    assert!(d2_out.contains("detail: running at"), "{d2_out}");

    // 6. Real `taut add` verifies and atomically updates work.canvas -> reload + call works!
    let good = Command::new(taut_bin())
        .args([
            "add",
            canvas_path.to_str().unwrap(),
            "greeter",
            "--exec",
            "/bin/sh -c",
            "--state-dir",
            root.join("state-greeter").to_str().unwrap(),
            "--snapshot-exclude",
            "target, .git",
            "--cooldown-ms",
            "200",
            "--verify-card",
            "echo hello-added",
            "--verify-expect",
            "hello-added",
        ])
        .output()
        .expect("run good taut add");
    let good_out = String::from_utf8_lossy(&good.stdout);
    assert!(good.status.success(), "{good_out}");
    assert!(good_out.contains("add: ok"), "{good_out}");
    assert!(good_out.contains("applied: true"), "{good_out}");
    assert!(good_out.contains("verified: pass"), "{good_out}");
    assert!(good_out.contains("risk_level: none"), "{good_out}");

    // Duplicate add fails cleanly.
    let dup = Command::new(taut_bin())
        .args([
            "add",
            canvas_path.to_str().unwrap(),
            "greeter",
            "--exec",
            "/bin/sh -c",
        ])
        .output()
        .expect("run duplicate taut add");
    assert!(!dup.status.success());

    // Live reload picks up `greeter` and calls it cleanly!
    let rel = Command::new(taut_bin())
        .args([
            "reload",
            canvas_path.to_str().unwrap(),
            "--sock",
            sock.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(rel.status.success());
    let call = Command::new(taut_bin())
        .args([
            "call",
            "greeter",
            "echo added-and-live",
            "--sock",
            sock.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let c_out = String::from_utf8_lossy(&call.stdout);
    assert!(call.status.success(), "{c_out}");
    assert!(c_out.contains("added-and-live"), "{c_out}");

    drop(daemon);
    let _ = fs::remove_dir_all(&root);
}
