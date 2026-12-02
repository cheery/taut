//! P5.1 End-to-End Test: Composable `.canvas` (`include:`), Smart `taut_shim` Resolution & `taut init`
//!
//! Verifies:
//! 1. `taut init <dir>` generates a minimal beginner-friendly `workspace.canvas` using `exec:`,
//!    refuses to overwrite without `--force`, overwrites cleanly with `--force`, and passes
//!    `taut verify` end-to-end under Landlock + `seccomp: baseline` with `host_residue: none`.
//! 2. Multi-file `.canvas` composition (`include: kits/tools.canvas`) works end-to-end across
//!    `taut verify`, `taut daemon`, `taut call`, and live `taut reload` after editing an included kit,
//!    with both `exec:` and `cmd: taut_shim ...` auto-resolving the sibling `taut_shim` binary.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn taut_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_taut"))
}

fn unique_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "taut-p5-1-{label}-{}-{}",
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
fn taut_init_scaffolds_and_verifies_zero_residue() {
    let root = unique_dir("init");

    // 1. `taut init <dir>` creates `<dir>/workspace.canvas` and prints next steps.
    let init_out = Command::new(taut_bin())
        .args(["init", root.to_str().unwrap(), "--name", "morning"])
        .output()
        .expect("run taut init");
    let stdout = String::from_utf8_lossy(&init_out.stdout);
    let stderr = String::from_utf8_lossy(&init_out.stderr);
    assert!(init_out.status.success(), "stdout={stdout}\nstderr={stderr}");
    assert!(stdout.contains("canvas: morning"), "{stdout}");
    assert!(stdout.contains("taut verify"), "{stdout}");

    let canvas_path = root.join("workspace.canvas");
    assert!(canvas_path.is_file(), "expected {}", canvas_path.display());

    // 2. Refuses to overwrite existing file without `--force`.
    let no_force = Command::new(taut_bin())
        .args(["init", canvas_path.to_str().unwrap()])
        .output()
        .expect("run taut init without force");
    assert!(!no_force.status.success());
    let nf_err = String::from_utf8_lossy(&no_force.stderr);
    assert!(nf_err.contains("--force"), "{nf_err}");

    // 3. Overwrites cleanly with `--force`.
    let with_force = Command::new(taut_bin())
        .args(["init", canvas_path.to_str().unwrap(), "--force"])
        .output()
        .expect("run taut init with force");
    assert!(with_force.status.success());

    // 4. Generated `.canvas` passes `taut verify` out of the box with zero host residue!
    let verify_out = Command::new(taut_bin())
        .args(["verify", canvas_path.to_str().unwrap()])
        .output()
        .expect("run taut verify on initialized canvas");
    let v_stdout = String::from_utf8_lossy(&verify_out.stdout);
    let v_stderr = String::from_utf8_lossy(&verify_out.stderr);
    assert!(
        verify_out.status.success(),
        "stdout={v_stdout}\nstderr={v_stderr}"
    );
    assert!(v_stdout.contains("verify: pass"), "{v_stdout}");
    assert!(v_stdout.contains("host_residue: none"), "{v_stdout}");
    assert!(v_stdout.contains("sandbox: landlock+seccomp"), "{v_stdout}");
    assert!(!root.join("state").exists(), "verify must leave zero host state");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn composable_include_canvas_works_across_verify_daemon_call_and_reload() {
    let root = unique_dir("include");
    let kits = root.join("kits");
    fs::create_dir_all(&kits).unwrap();
    let sock = root.join("taut.sock");

    let kit_path = kits.join("tools.canvas");
    fs::write(
        &kit_path,
        format!(
            "\
node: greeter
exec: /bin/sh -c
state_dir: {}
cooldown_ms: 200
verify_card: echo hi-from-kit
verify_expect: hi-from-kit
",
            root.join("state-greeter").display()
        ),
    )
    .unwrap();

    let main_path = root.join("workspace.canvas");
    fs::write(
        &main_path,
        format!(
            "\
canvas: composed
max_pinned: 2
include: kits/tools.canvas

node: raw-shim
cmd: taut_shim exec -- /bin/sh -c
state_dir: {}
cooldown_ms: 200
verify_card: echo raw-shim-ok
verify_expect: raw-shim-ok
",
            root.join("state-raw").display()
        ),
    )
    .unwrap();

    // 1. `taut verify` composes `include:` and passes both nodes (both `exec:` and `cmd: taut_shim`).
    let verify_out = Command::new(taut_bin())
        .args(["verify", main_path.to_str().unwrap()])
        .output()
        .expect("verify composed canvas");
    let v_stdout = String::from_utf8_lossy(&verify_out.stdout);
    assert!(verify_out.status.success(), "{v_stdout}");
    assert!(v_stdout.contains("checked: 2"), "{v_stdout}");
    assert!(v_stdout.contains("passed: 2"), "{v_stdout}");

    // 2. Start daemon on composed canvas and call the node defined inside `kits/tools.canvas`.
    let child = Command::new(taut_bin())
        .args([
            "daemon",
            main_path.to_str().unwrap(),
            "--sock",
            sock.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn taut daemon");
    let daemon = DaemonGuard {
        child,
        sock: sock.clone(),
    };
    wait_for_sock(&sock);

    let call1 = Command::new(taut_bin())
        .args([
            "call",
            "greeter",
            "echo composed-live",
            "--sock",
            sock.to_str().unwrap(),
        ])
        .output()
        .expect("call greeter");
    let c1_stdout = String::from_utf8_lossy(&call1.stdout);
    assert!(call1.status.success(), "{c1_stdout}");
    assert!(c1_stdout.contains("composed-live"), "{c1_stdout}");

    // 3. Edit the included kit file to add a second node and hot-reload the root canvas!
    let mut updated_kit = fs::read_to_string(&kit_path).unwrap();
    updated_kit.push_str(&format!(
        "\nnode: extra\nexec: /bin/sh -c\nstate_dir: {}\ncooldown_ms: 200\n",
        root.join("state-extra").display()
    ));
    fs::write(&kit_path, updated_kit).unwrap();

    let reload_out = Command::new(taut_bin())
        .args([
            "reload",
            main_path.to_str().unwrap(),
            "--sock",
            sock.to_str().unwrap(),
        ])
        .output()
        .expect("reload composed canvas");
    let r_stdout = String::from_utf8_lossy(&reload_out.stdout);
    assert!(reload_out.status.success(), "{r_stdout}");
    assert!(r_stdout.contains("added: 1"), "{r_stdout}");

    let call2 = Command::new(taut_bin())
        .args([
            "call",
            "extra",
            "echo added-via-include",
            "--sock",
            sock.to_str().unwrap(),
        ])
        .output()
        .expect("call extra");
    let c2_stdout = String::from_utf8_lossy(&call2.stdout);
    assert!(call2.status.success(), "{c2_stdout}");
    assert!(c2_stdout.contains("added-via-include"), "{c2_stdout}");

    drop(daemon);
    let _ = fs::remove_dir_all(&root);
}
