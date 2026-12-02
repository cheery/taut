//! P4.2 End-to-End Test: Rootless `systemd --user` Integration & Daily-Driver Canvas
//!
//! Verifies:
//! 1. `taut service render|install|uninstall` generates/installs/removes a rootless `Delegate=yes`
//!    systemd user unit with `--session`, `--snapshots`, `--log`, and `ExecReload`, while rejecting
//!    invalid Canvases upfront.
//! 2. `taut mcp-config` outputs valid MCP JSON pointing at `taut_mcp` and the configured socket.
//! 3. `examples/dev-workspace.canvas` passes `taut verify` end-to-end (`shell-sandbox`,
//!    `notes-store`, `py-tools`) under Landlock + `seccomp: baseline` with zero host residue.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use taut::json;

fn taut_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_taut"))
}

fn unique_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "taut-p4-2-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn systemd_service_cli_mcp_config_and_dev_workspace_canvas_verify() {
    let root = unique_dir("daily-driver");
    let unit_dir = root.join("systemd-user");
    let state_dir = root.join("taut-state");
    let canvas_copy = root.join("dev-workspace.canvas");

    // Run directly against the unmodified repository `examples/dev-workspace.canvas` —
    // `exec:` auto-resolves the sibling `taut_shim` binary in any Cargo profile.
    let repo_canvas = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join("dev-workspace.canvas");
    let raw = fs::read_to_string(&repo_canvas).expect("read examples/dev-workspace.canvas");
    fs::write(&canvas_copy, raw).expect("write temp dev-workspace.canvas");

    // 1. `taut verify` passes all 3 daily-driver nodes under Landlock + seccomp with zero residue!
    let v_out = Command::new(taut_bin())
        .args(["verify", canvas_copy.to_str().unwrap()])
        .output()
        .expect("run taut verify on dev-workspace.canvas");
    let v_stdout = String::from_utf8_lossy(&v_out.stdout);
    assert!(v_out.status.success(), "{v_stdout}");
    assert!(v_stdout.contains("verify: pass"), "{v_stdout}");
    assert!(v_stdout.contains("checked: 3"), "{v_stdout}");
    assert!(v_stdout.contains("passed: 3"), "{v_stdout}");
    assert!(v_stdout.contains("sandbox: landlock+seccomp"), "{v_stdout}");
    assert!(v_stdout.contains("host_residue: none"), "{v_stdout}");

    // 2. `taut service render` prints a valid delegated user unit.
    let render_out = Command::new(taut_bin())
        .args([
            "service",
            "render",
            canvas_copy.to_str().unwrap(),
            "--name",
            "taut-work",
            "--state-dir",
            state_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run taut service render");
    let rendered = String::from_utf8_lossy(&render_out.stdout);
    assert!(render_out.status.success(), "{rendered}");
    assert!(rendered.contains("Delegate=yes"), "{rendered}");
    assert!(rendered.contains("ExecReload="), "{rendered}");
    assert!(rendered.contains("--sock %t/taut-work.sock"), "{rendered}");
    assert!(rendered.contains("session.card"), "{rendered}");
    assert!(rendered.contains("kaizen.log"), "{rendered}");

    // 3. `taut service install` writes the unit cleanly and `uninstall` removes it.
    let install_out = Command::new(taut_bin())
        .args([
            "service",
            "install",
            canvas_copy.to_str().unwrap(),
            "--name",
            "taut-work",
            "--unit-dir",
            unit_dir.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run taut service install");
    let install_stdout = String::from_utf8_lossy(&install_out.stdout);
    assert!(install_out.status.success(), "{install_stdout}");
    let unit_file = unit_dir.join("taut-work.service");
    assert!(unit_file.is_file(), "expected {}", unit_file.display());
    assert!(state_dir.is_dir(), "expected {}", state_dir.display());

    let uninstall_out = Command::new(taut_bin())
        .args([
            "service",
            "uninstall",
            "--name",
            "taut-work",
            "--unit-dir",
            unit_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run taut service uninstall");
    let uninstall_stdout = String::from_utf8_lossy(&uninstall_out.stdout);
    assert!(uninstall_out.status.success(), "{uninstall_stdout}");
    assert!(uninstall_stdout.contains("removed: true"), "{uninstall_stdout}");
    assert!(!unit_file.exists());

    // 4. `taut service render` rejects invalid Canvas upfront.
    let bad_canvas = root.join("bad.canvas");
    fs::write(&bad_canvas, "node: broken\nunknown_field: 123\n").unwrap();
    let bad_out = Command::new(taut_bin())
        .args(["service", "render", bad_canvas.to_str().unwrap()])
        .output()
        .expect("run service render on bad canvas");
    assert!(!bad_out.status.success());

    // 5. `taut mcp-config` outputs valid JSON pointing at `taut_mcp` + socket.
    let mcp_out = Command::new(taut_bin())
        .args(["mcp-config", "--sock", "/tmp/taut-custom.sock"])
        .output()
        .expect("run taut mcp-config");
    let mcp_stdout = String::from_utf8_lossy(&mcp_out.stdout);
    assert!(mcp_out.status.success(), "{mcp_stdout}");
    let parsed = json::parse(&mcp_stdout).expect("valid mcp-config json");
    let cmd = parsed
        .get("mcpServers")
        .and_then(|m| m.get("taut"))
        .and_then(|t| t.get("command"))
        .and_then(|c| c.as_str())
        .expect("command");
    assert!(cmd.ends_with("taut_mcp"), "{cmd}");
    assert!(mcp_stdout.contains("/tmp/taut-custom.sock"), "{mcp_stdout}");

    // 6. `taut mcp-config --name taut-work` names the server & socket consistently,
    //    and combining `--name` + `--sock` is rejected cleanly.
    let named_out = Command::new(taut_bin())
        .args(["mcp-config", "--name", "taut-work"])
        .output()
        .expect("run taut mcp-config --name");
    let named_stdout = String::from_utf8_lossy(&named_out.stdout);
    assert!(named_out.status.success(), "{named_stdout}");
    let named_json = json::parse(&named_stdout).expect("valid named mcp-config json");
    assert!(
        named_json
            .get("mcpServers")
            .and_then(|m| m.get("taut-work"))
            .is_some(),
        "expected mcpServers.taut-work key: {named_stdout}"
    );
    assert!(named_stdout.contains("taut-work"), "{named_stdout}");

    let both_out = Command::new(taut_bin())
        .args(["status", "--name", "taut-work", "--sock", "/tmp/x.sock"])
        .output()
        .expect("run taut status with both flags");
    assert!(!both_out.status.success());

    let _ = fs::remove_dir_all(&root);
}
