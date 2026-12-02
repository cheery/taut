//! P4.4 End-to-End Test: Content-Addressed Taut Bundles (`taut pack` & `bundle:`)
//!
//! Verifies:
//! 1. `taut pack` creates a deterministic content-addressed `store/sha256-<digest>/` bundle
//!    with binary, `--asset`, `--bundle-libs`, inherited defaults (`args`, `verify_card`, limits),
//!    and deduplicates identical repacks.
//! 2. A minimal `.canvas` referencing ONLY `bundle: sha256:<digest>` inherits defaults from
//!    `manifest.card`, passes `taut verify` (reading `$TAUT_BUNDLE_DIR/share/config.txt` inside
//!    Landlock + `seccomp-bpf`), and surfaces `bundle:` in `taut inspect`.
//! 3. Landlock keeps the bundle directory strictly read-only (cannot write into `$TAUT_BUNDLE_DIR`).
//! 4. Modifying a single byte of a bundled asset causes `taut bundle-verify`, `taut verify`,
//!    and `taut daemon` (`PIN`) to reject the bundle BEFORE `execve`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use taut::control::{pull_external, send_command};

fn taut_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_taut"))
}

fn taut_shim_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_taut_shim"))
}

fn unique_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "taut-p4-4-{label}-{}-{}",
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
    fn spawn(canvas_path: &Path, sock: PathBuf, store: &Path) -> Self {
        let child = Command::new(taut_bin())
            .env("TAUT_STORE", store)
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
fn taut_bundles_pack_verify_run_read_only_and_reject_tampering() {
    let root = unique_dir("bundles");
    let store = root.join("store");
    let asset_file = root.join("config.txt");
    let host_state = root.join("host-shell-state");
    let sock1 = root.join("taut1.sock");
    let sock2 = root.join("taut2.sock");
    let canvas_path = root.join("bundled.canvas");

    fs::write(&asset_file, "taut-bundle-asset-42\n").expect("write asset");

    // 1. Pack `taut_shim` + asset + manifest defaults into content-addressed store.
    let pack1 = Command::new(taut_bin())
        .args([
            "pack",
            taut_shim_bin().to_str().unwrap(),
            "--name",
            "bundled-shell",
            "--store",
            store.to_str().unwrap(),
            "--args",
            "exec -- /bin/sh -c",
            "--asset",
            asset_file.to_str().unwrap(),
            "--bundle-libs",
            "--verify-card",
            "cat \"$TAUT_BUNDLE_DIR/share/config.txt\"",
            "--verify-expect",
            "taut-bundle-asset-42",
            "--memory-max",
            "64M",
            "--pids-max",
            "16",
        ])
        .output()
        .expect("run taut pack");
    let pack1_out = String::from_utf8_lossy(&pack1.stdout);
    assert!(pack1.status.success(), "{pack1_out}");
    assert!(pack1_out.contains("deduplicated: false"), "{pack1_out}");

    let bundle_ref = pack1_out
        .lines()
        .find_map(|l| l.strip_prefix("bundle: "))
        .expect("bundle: line")
        .to_string();
    let bundle_dir = PathBuf::from(
        pack1_out
            .lines()
            .find_map(|l| l.strip_prefix("path: "))
            .expect("path: line"),
    );
    assert!(bundle_ref.starts_with("sha256:"), "{bundle_ref}");

    // 2. Identical second pack deduplicates cleanly.
    let pack2 = Command::new(taut_bin())
        .args([
            "pack",
            taut_shim_bin().to_str().unwrap(),
            "--name",
            "bundled-shell",
            "--store",
            store.to_str().unwrap(),
            "--args",
            "exec -- /bin/sh -c",
            "--asset",
            asset_file.to_str().unwrap(),
            "--bundle-libs",
            "--verify-card",
            "cat \"$TAUT_BUNDLE_DIR/share/config.txt\"",
            "--verify-expect",
            "taut-bundle-asset-42",
            "--memory-max",
            "64M",
            "--pids-max",
            "16",
        ])
        .output()
        .expect("run second taut pack");
    let pack2_out = String::from_utf8_lossy(&pack2.stdout);
    assert!(pack2.status.success(), "{pack2_out}");
    assert!(pack2_out.contains("deduplicated: true"), "{pack2_out}");
    assert!(pack2_out.contains(&bundle_ref), "{pack2_out}");

    // 3. `taut bundles` and `taut bundle-verify` succeed.
    let list_out = Command::new(taut_bin())
        .args(["bundles", "--store", store.to_str().unwrap()])
        .output()
        .expect("run taut bundles");
    let list_txt = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_out.status.success(), "{list_txt}");
    assert!(list_txt.contains("bundles: 1"), "{list_txt}");
    assert!(list_txt.contains("name: bundled-shell"), "{list_txt}");

    let bv_ok = Command::new(taut_bin())
        .args([
            "bundle-verify",
            &bundle_ref,
            "--store",
            store.to_str().unwrap(),
        ])
        .output()
        .expect("run taut bundle-verify");
    assert!(bv_ok.status.success());
    assert!(String::from_utf8_lossy(&bv_ok.stdout).contains("bundle_verify: pass"));

    // 4. Minimal Canvas referencing ONLY `bundle: sha256:<hex>` inherits args, verify_card, limits!
    let canvas_src = format!(
        "\
node: shell
bundle: {bundle_ref}
state_dir: {}
cooldown_ms: 0
",
        host_state.display()
    );
    fs::write(&canvas_path, canvas_src).expect("write canvas");

    // 5. `taut verify` runs the bundle's own smoke contract under Landlock + seccomp with zero residue!
    let v_ok = Command::new(taut_bin())
        .env("TAUT_STORE", &store)
        .args(["verify", canvas_path.to_str().unwrap()])
        .output()
        .expect("run taut verify on bundled canvas");
    let v_ok_txt = String::from_utf8_lossy(&v_ok.stdout);
    assert!(v_ok.status.success(), "{v_ok_txt}");
    assert!(v_ok_txt.contains("verify: pass"), "{v_ok_txt}");
    assert!(v_ok_txt.contains("mode: contract"), "{v_ok_txt}");
    assert!(v_ok_txt.contains("host_residue: none"), "{v_ok_txt}");
    assert!(!host_state.exists(), "verify must never create host state_dir");

    // 6. Live daemon: `taut inspect` shows bundle metadata, and Landlock blocks writing into bundle dir!
    {
        let daemon = DaemonGuard::spawn(&canvas_path, sock1.clone(), &store);

        let inspect = send_command(&sock1, "INSPECT shell").expect("INSPECT shell");
        assert!(inspect.contains(&format!("bundle: {bundle_ref}")), "{inspect}");
        assert!(inspect.contains("memory_max: 67108864"), "{inspect}");
        assert!(inspect.contains("pids_max: 16"), "{inspect}");
        assert!(
            inspect.contains(&bundle_dir.display().to_string()),
            "{inspect}"
        );

        let h = pull_external(&sock1, "shell").expect("pull bundled shell");
        h.send_card("cat \"$TAUT_BUNDLE_DIR/share/config.txt\"")
            .unwrap();
        let read_rep = h.recv_card().unwrap().unwrap();
        assert!(read_rep.contains("status: ok"), "{read_rep}");
        assert!(read_rep.contains("taut-bundle-asset-42"), "{read_rep}");

        // Attempt to mutate bundle directory from inside the sandboxed process -> Landlock EACCES!
        h.send_card("echo pwn > \"$TAUT_BUNDLE_DIR/share/pwn.txt\"")
            .unwrap();
        let write_rep = h.recv_card().unwrap().unwrap();
        assert!(write_rep.contains("status: failed"), "{write_rep}");
        assert!(
            !bundle_dir.join("share/pwn.txt").exists(),
            "bundle store must remain strictly read-only under Landlock"
        );

        drop(h);
        drop(daemon);
    }

    // 7. Tamper with 1 byte of bundled asset -> rejected by bundle-verify, taut verify, AND daemon PIN!
    fs::write(bundle_dir.join("share/config.txt"), "tampered-payload\n").unwrap();

    let bv_bad = Command::new(taut_bin())
        .args([
            "bundle-verify",
            &bundle_ref,
            "--store",
            store.to_str().unwrap(),
        ])
        .output()
        .expect("run taut bundle-verify tampered");
    assert!(!bv_bad.status.success());
    assert!(
        String::from_utf8_lossy(&bv_bad.stdout).contains("bundle integrity mismatch"),
        "{}",
        String::from_utf8_lossy(&bv_bad.stdout)
    );

    let v_bad = Command::new(taut_bin())
        .env("TAUT_STORE", &store)
        .args(["verify", canvas_path.to_str().unwrap()])
        .output()
        .expect("run taut verify tampered");
    let v_bad_txt = String::from_utf8_lossy(&v_bad.stdout);
    assert!(!v_bad.status.success(), "{v_bad_txt}");
    assert!(v_bad_txt.contains("mode: preflight"), "{v_bad_txt}");
    assert!(v_bad_txt.contains("bundle integrity mismatch"), "{v_bad_txt}");

    {
        let daemon2 = DaemonGuard::spawn(&canvas_path, sock2.clone(), &store);
        let pin_bad = send_command(&sock2, "PIN shell").expect("PIN tampered bundle");
        assert!(
            pin_bad.starts_with("ERR ") && pin_bad.contains("bundle integrity mismatch"),
            "{pin_bad}"
        );
        drop(daemon2);
    }

    let _ = fs::remove_dir_all(&root);
}
