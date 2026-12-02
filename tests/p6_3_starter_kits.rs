//! P6.3 End-to-End Test: Reusable Starter Kits (`examples/kits/`) & Composed Workspace
//!
//! Verifies that the real repository `examples/composed-workspace.canvas` (composing
//! `kits/dev-basics.canvas`, `kits/python-kit.canvas`, and `kits/repo-sandbox.canvas`)
//! loads cleanly via `include:` and passes `taut verify` end-to-end under Landlock + seccomp-bpf
//! with zero host residue.

use std::path::PathBuf;
use std::process::Command;

use taut::canvas::Canvas;

fn taut_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_taut"))
}

#[test]
fn composed_workspace_and_starter_kits_verify_cleanly_zero_residue() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let composed_path = manifest_dir
        .join("examples")
        .join("composed-workspace.canvas");

    let canvas = Canvas::from_file(&composed_path).expect("load composed-workspace.canvas");
    assert_eq!(canvas.max_pinned, Some(2));
    assert_eq!(canvas.included_files.len(), 3);
    assert!(canvas.nodes.contains_key("shell-sandbox"));
    assert!(canvas.nodes.contains_key("notes-store"));
    assert!(canvas.nodes.contains_key("py-tools"));
    assert!(canvas.nodes.contains_key("repo-work"));
    assert!(
        canvas.nodes["repo-work"]
            .snapshot_exclude
            .iter()
            .any(|p| p == "target")
    );

    let out = Command::new(taut_bin())
        .args(["verify", composed_path.to_str().unwrap()])
        .output()
        .expect("run taut verify on composed-workspace.canvas");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout={stdout}\nstderr={stderr}");
    assert!(stdout.contains("verify: pass"), "{stdout}");
    assert!(stdout.contains("checked: 4"), "{stdout}");
    assert!(stdout.contains("passed: 4"), "{stdout}");
    assert!(stdout.contains("failed: 0"), "{stdout}");
    assert!(stdout.contains("host_residue: none"), "{stdout}");
    assert!(stdout.contains("sandbox: landlock+seccomp"), "{stdout}");
    assert!(
        stdout.contains("permissions: internet: blocked; isolation: standard"),
        "{stdout}"
    );
}
