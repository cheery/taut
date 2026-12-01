//! P3.3 End-to-End Test: Effortless Install Verification (`taut verify`)
//!
//! Verifies:
//! 1. `taut verify <canvas>` runs isolated contract (`verify_card`/`verify_expect`), transitive
//!    pull (`relay -> store`), `taut_shim exec`, and launch smoke checks inside a disposable
//!    sandbox with zero host residue (never creates or modifies declared host `state_dir`).
//! 2. `taut verify --node <name>` verifies a single target node cleanly.
//! 3. Failures (crash-on-launch with `stderr_tail`, contract expectation mismatch, and attempted
//!    host `rw_path` escape blocked by Landlock `EACCES (13)`) exit with code 1 and leave zero
//!    host residue.
//! 4. `taut_mcp` exposes `taut_verify` standalone over stdio JSON-RPC 2.0.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use taut::json::{self, JsonValue};

fn taut_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_taut"))
}

fn demo_node_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_demo_node"))
}

fn taut_shim_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_taut_shim"))
}

fn taut_mcp_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_taut_mcp"))
}

fn unique_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "taut-p3-3-{label}-{}-{}",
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
fn taut_verify_passes_contract_and_launch_checks_with_zero_host_residue() {
    let root = unique_dir("pass");
    let host_store_state = root.join("host-store-never-touched");
    let host_shim_state = root.join("host-shim-never-touched");
    let canvas_path = root.join("good.canvas");

    let canvas_src = format!(
        "\
node: store
cmd: {} stateful-service
state_dir: {}
pulls: none
verify_card: inc
verify_expect: count=1

node: relay
cmd: {} relay store
pulls: store
verify_card: forward inc
verify_expect: count=1

node: echo_shim
cmd: {} exec -- /bin/sh -c
state_dir: {}
pulls: none
verify_card: echo hello-taut-verify
verify_expect: hello-taut-verify

node: idle_svc
cmd: {} service
pulls: none
",
        demo_node_bin().display(),
        host_store_state.display(),
        demo_node_bin().display(),
        taut_shim_bin().display(),
        host_shim_state.display(),
        demo_node_bin().display(),
    );
    fs::write(&canvas_path, canvas_src).expect("write canvas");

    // 1. Full Canvas verify via CLI.
    let out = Command::new(taut_bin())
        .args(["verify", canvas_path.to_str().unwrap()])
        .output()
        .expect("run taut verify");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "expected exit 0\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("verify: pass"), "{stdout}");
    assert!(stdout.contains("checked: 4"), "{stdout}");
    assert!(stdout.contains("passed: 4"), "{stdout}");
    assert!(stdout.contains("failed: 0"), "{stdout}");
    assert!(stdout.contains("host_residue: none"), "{stdout}");
    assert!(stdout.contains("node: store\nresult: pass\nmode: contract"), "{stdout}");
    assert!(stdout.contains("node: relay\nresult: pass\nmode: contract"), "{stdout}");
    assert!(stdout.contains("node: echo_shim\nresult: pass\nmode: contract"), "{stdout}");
    assert!(stdout.contains("node: idle_svc\nresult: pass\nmode: launch"), "{stdout}");

    // Zero host residue: declared host state_dirs were NEVER created!
    assert!(
        !host_store_state.exists(),
        "verify must never create host state_dir"
    );
    assert!(
        !host_shim_state.exists(),
        "verify must never create host shim state_dir"
    );

    // 2. Single-node verify (`--node store`).
    let single = Command::new(taut_bin())
        .args(["verify", canvas_path.to_str().unwrap(), "--node", "store"])
        .output()
        .expect("run taut verify --node");
    let single_out = String::from_utf8_lossy(&single.stdout);
    assert!(single.status.success(), "{single_out}");
    assert!(single_out.contains("checked: 1"), "{single_out}");
    assert!(single_out.contains("node: store\nresult: pass"), "{single_out}");

    // 3. Verify `taut_mcp` exposes standalone `taut_verify`.
    let mut mcp = Command::new(taut_mcp_bin())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn taut_mcp");
    let mut mcp_in = mcp.stdin.take().unwrap();
    let mut mcp_out = BufReader::new(mcp.stdout.take().unwrap());

    let req = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"taut_verify","arguments":{{"canvas_path":"{}","node":"store"}}}}}}"#,
        canvas_path.display()
    );
    writeln!(mcp_in, "{req}").expect("write mcp");
    mcp_in.flush().expect("flush mcp");
    let mut line = String::new();
    mcp_out.read_line(&mut line).expect("read mcp");
    let parsed = json::parse(line.trim()).expect("valid json");
    let is_err = parsed
        .get("result")
        .and_then(|r| r.get("isError"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(true);
    assert!(!is_err, "taut_verify via MCP failed: {line}");
    assert!(line.contains("verify: pass"), "{line}");

    drop(mcp_in);
    let _ = mcp.wait();

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn taut_verify_catches_crashes_bad_contracts_and_blocks_host_rw_escape() {
    let root = unique_dir("fail");
    let host_rw_dir = root.join("precious-host-dir");
    fs::create_dir_all(&host_rw_dir).expect("create host rw dir");
    let pwn_file = host_rw_dir.join("pwn.txt");
    let canvas_path = root.join("broken.canvas");

    let canvas_src = format!(
        "\
node: crasher
cmd: {} crash 19 \"fatal: broken install\"

node: bad_expect
cmd: {} stateful-service
state_dir: {}
verify_card: inc
verify_expect: count=999

node: escape_attempt
cmd: {} stateful-service
state_dir: {}
rw_path: {}
verify_card: try-write {}
verify_expect: OK
",
        demo_node_bin().display(),
        demo_node_bin().display(),
        root.join("unused-state-1").display(),
        demo_node_bin().display(),
        root.join("unused-state-2").display(),
        host_rw_dir.display(),
        pwn_file.display(),
    );
    fs::write(&canvas_path, canvas_src).expect("write canvas");

    let out = Command::new(taut_bin())
        .args(["verify", canvas_path.to_str().unwrap()])
        .output()
        .expect("run taut verify");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !out.status.success(),
        "expected non-zero exit code for failing canvas:\n{stdout}"
    );
    assert!(stdout.contains("verify: fail"), "{stdout}");
    assert!(stdout.contains("checked: 3"), "{stdout}");
    assert!(stdout.contains("passed: 0"), "{stdout}");
    assert!(stdout.contains("failed: 3"), "{stdout}");
    assert!(stdout.contains("host_residue: none"), "{stdout}");

    // Crash stderr captured and surfaced clearly.
    assert!(
        stdout.contains("stderr_tail:\n  fatal: broken install"),
        "{stdout}"
    );
    // Contract mismatch surfaced clearly.
    assert!(
        stdout.contains("reply did not contain expected substring 'count=999'"),
        "{stdout}"
    );
    // Host rw_path was stripped in dry-run verify -> Landlock returned EACCES (13) and zero host writes!
    assert!(stdout.contains("DENIED errno=13"), "{stdout}");
    assert!(
        !pwn_file.exists(),
        "dry-run verify must strip host rw_path and prevent writing to host files"
    );

    let _ = fs::remove_dir_all(&root);
}
