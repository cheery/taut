//! P3.4 End-to-End Test: Security Hardening (Default-Deny `pulls`, SHA-256 Pinning, `seccomp-bpf`)
//!
//! Verifies at the Linux kernel & supervisor boundary:
//! 1. **Default-Deny `pulls`**: A node omitting `pulls:` is denied from pulling any other node
//!    by default (`declared_pulls: none` in `GRAPH`, `PullRejected` + `FAULTS` on attempt).
//! 2. **SHA-256 Binary Pinning**: `taut hash <bin>` computes the exact digest; matching `sha256:`
//!    launches cleanly, while a mismatched `sha256:` is blocked before `exec` in both daemon
//!    (`PIN`) and `taut verify` (`preflight`).
//! 3. **`seccomp-bpf` Baseline Filter**: Default `seccomp: baseline` intercepts blocked syscalls
//!    (`io_uring_setup`) in the kernel with `EPERM (1)` while normal Landlocked I/O (`inc`) works
//!    cleanly; `seccomp: off` lets the same syscall reach the kernel handler (non-`EPERM`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use taut::control::{pull_external, send_command};
use taut::sha256;

fn taut_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_taut"))
}

fn demo_node_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_demo_node"))
}

fn unique_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "taut-p3-4-{label}-{}-{}",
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

impl DaemonGuard {
    fn spawn(canvas_path: &Path, sock: PathBuf) -> Self {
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
            .expect("spawn taut daemon");
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if sock.exists() && send_command(&sock, "STATUS").is_ok() {
                return Self { child, sock };
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        panic!("control socket {} did not become ready", sock.display());
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = send_command(&self.sock, "SHUTDOWN");
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn default_deny_pulls_sha256_pinning_and_seccomp_baseline_enforced() {
    let root = unique_dir("hardening");
    let sock = root.join("taut.sock");
    let canvas_path = root.join("hardened.canvas");
    let demo = demo_node_bin();

    // 1. Verify `taut hash <binary>` CLI outputs the exact SHA-256 digest.
    let hash_out = Command::new(taut_bin())
        .args(["hash", demo.to_str().unwrap()])
        .output()
        .expect("run taut hash");
    assert!(hash_out.status.success());
    let hash_stdout = String::from_utf8_lossy(&hash_out.stdout);
    let real_sha256 = hash_stdout
        .trim()
        .strip_prefix("sha256: ")
        .expect("taut hash prints 'sha256: <hex>'")
        .to_string();
    assert_eq!(real_sha256, sha256::sha256_file(&demo).unwrap());
    let wrong_sha256 = "0".repeat(64);

    let canvas_src = format!(
        "\
node: hardened_store
cmd: {} stateful-service
state_dir: {}
sha256: {}
verify_card: inc
verify_expect: count=1

node: unseccomp_store
cmd: {} stateful-service
state_dir: {}
seccomp: off

node: tampered_node
cmd: {} service
sha256: {}

node: undeclared_puller
cmd: {} relay hardened_store
",
        demo.display(),
        root.join("hardened-state").display(),
        real_sha256,
        demo.display(),
        root.join("unseccomp-state").display(),
        demo.display(),
        wrong_sha256,
        demo.display(),
    );
    fs::write(&canvas_path, canvas_src).expect("write canvas");

    // 2. Verify `taut verify` passes pinned valid binary AND fails tampered binary in preflight.
    let v_ok = Command::new(taut_bin())
        .args(["verify", canvas_path.to_str().unwrap(), "--node", "hardened_store"])
        .output()
        .expect("verify hardened_store");
    let v_ok_out = String::from_utf8_lossy(&v_ok.stdout);
    assert!(v_ok.status.success(), "{v_ok_out}");
    assert!(v_ok_out.contains("sandbox: landlock+seccomp"), "{v_ok_out}");

    let v_bad = Command::new(taut_bin())
        .args(["verify", canvas_path.to_str().unwrap(), "--node", "tampered_node"])
        .output()
        .expect("verify tampered_node");
    let v_bad_out = String::from_utf8_lossy(&v_bad.stdout);
    assert!(!v_bad.status.success(), "{v_bad_out}");
    assert!(v_bad_out.contains("mode: preflight"), "{v_bad_out}");
    assert!(v_bad_out.contains("sha256 mismatch"), "{v_bad_out}");

    // 3. Live daemon checks for SHA-256 rejection, default-deny pulls, and seccomp-bpf EPERM!
    let daemon = DaemonGuard::spawn(&canvas_path, sock.clone());

    // 3A. GRAPH shows default `declared_pulls: none` for `undeclared_puller` (no `pulls:` line!).
    let graph = send_command(&sock, "GRAPH").expect("GRAPH");
    assert!(
        graph.contains("node: undeclared_puller") && graph.contains("declared_pulls: none"),
        "{graph}"
    );

    // 3B. Attempting to PIN `tampered_node` is rejected BEFORE exec with sha256 mismatch!
    let pin_tampered = send_command(&sock, "PIN tampered_node").expect("PIN tampered_node");
    assert!(
        pin_tampered.starts_with("ERR ") && pin_tampered.contains("sha256 mismatch"),
        "{pin_tampered}"
    );

    // 3C. Default-deny `pulls`: `undeclared_puller` attempts `try-pull hardened_store` -> DENIED!
    {
        let h = pull_external(&sock, "undeclared_puller").expect("pull undeclared_puller");
        h.send_card("try-pull hardened_store").expect("send");
        let rep = h.recv_card().expect("recv").expect("reply");
        assert!(
            rep.contains("DENIED") && rep.contains("pull denied by manifest"),
            "expected default-deny pull rejection, got: {rep}"
        );
    }

    // 3D. Kernel `seccomp-bpf` differential proof:
    // - Under default `seccomp: baseline`, `hardened_store` works normally (`inc` -> OK) AND
    //   kernel seccomp intercepts `io_uring_setup` with `EPERM (1)`!
    {
        let h = pull_external(&sock, "hardened_store").expect("pull hardened_store");
        h.send_card("inc").expect("send inc");
        let inc_rep = h.recv_card().expect("recv").expect("reply");
        assert!(inc_rep.contains("OK") && inc_rep.contains("count=1"), "{inc_rep}");

        h.send_card("try-seccomp").expect("send try-seccomp");
        let sec_rep = h.recv_card().expect("recv").expect("reply");
        assert_eq!(
            sec_rep, "DENIED errno=1",
            "seccomp: baseline must return EPERM (1) on blocked syscall, got: {sec_rep}"
        );
    }

    // - Under explicit `seccomp: off`, `unseccomp_store` reaches the kernel handler (NOT EPERM=1).
    {
        let h = pull_external(&sock, "unseccomp_store").expect("pull unseccomp_store");
        h.send_card("try-seccomp").expect("send try-seccomp");
        let off_rep = h.recv_card().expect("recv").expect("reply");
        assert_ne!(
            off_rep, "DENIED errno=1",
            "seccomp: off should NOT trigger seccomp EPERM (1), got: {off_rep}"
        );
    }

    drop(daemon);
    let _ = fs::remove_dir_all(&root);
}
