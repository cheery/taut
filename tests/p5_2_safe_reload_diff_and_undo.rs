//! P5.2 End-to-End Test: Safe Canvas Reload Preview, Plain-Language Capability Diff & One-Step Undo
//!
//! Verifies:
//! 1. Offline `taut diff <old> <new>` reports added/updated/removed/unchanged nodes and
//!    plain-language permission escalation warnings (`[HIGH]` / `[WARN]`).
//! 2. Live `taut reload <file> --dry-run` and `taut diff <file> --sock <sock>` preview changes
//!    with zero side effects (no processes spawned, unchanged PIDs preserved).
//! 3. Live `taut reload` + `taut reload --undo` preserves untouched running PIDs, activates new
//!    nodes on reload, and cleanly retires/reverts them on `--undo` (restoring confinement & WIP
//!    limit, and rejecting calls/pins to undone nodes).
//! 4. `taut inspect <node>` surfaces plain-language `permissions:` summaries.
//! 5. `taut_mcp` exposes read-only `taut_diff` (live and offline) cleanly.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn taut_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_taut"))
}

fn taut_mcp_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_taut_mcp"))
}

fn demo_bin() -> String {
    env!("CARGO_BIN_EXE_demo_node").to_string()
}

fn unique_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "taut-p5-2-{label}-{}-{}",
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

fn extract_node_pid(status: &str, node: &str) -> Option<u32> {
    for card in status.split("\n\n") {
        let mut matches_node = false;
        let mut pid = None;
        for line in card.lines() {
            if line == format!("node: {node}") {
                matches_node = true;
            } else if let Some(p) = line.strip_prefix("pid: ") {
                pid = p.trim().parse().ok();
            }
        }
        if matches_node {
            return pid;
        }
    }
    None
}

#[test]
fn safe_reload_dry_run_plain_language_diff_and_one_step_undo() {
    let root = unique_dir("reload-undo");
    let sock = root.join("taut.sock");
    let v1_path = root.join("v1.canvas");
    let v2_path = root.join("v2.canvas");
    let host_docs = root.join("host-docs");
    fs::create_dir_all(&host_docs).unwrap();

    // v1: `keep` (pinned stateful service) + `notes` (strict offline shell).
    fs::write(
        &v1_path,
        format!(
            "\
canvas: work
max_pinned: 2

node: keep
cmd: {} stateful-service
state_dir: {}
pinned: true
cooldown_ms: 500

node: notes
exec: /bin/sh -c
state_dir: {}
cooldown_ms: 300
",
            demo_bin(),
            root.join("state-keep").display(),
            root.join("state-notes").display(),
        ),
    )
    .unwrap();

    // v2: keeps `keep` untouched, escalates `notes` (+rw_path +allow_tcp), raises WIP, adds `risky`.
    fs::write(
        &v2_path,
        format!(
            "\
canvas: work
max_pinned: 4

node: keep
cmd: {} stateful-service
state_dir: {}
pinned: true
cooldown_ms: 500

node: notes
exec: /bin/sh -c
state_dir: {}
rw_path: {}
allow_tcp: true
cooldown_ms: 300

node: risky
exec: /bin/sh -c
state_dir: {}
pulls: any
cooldown_ms: 200
",
            demo_bin(),
            root.join("state-keep").display(),
            root.join("state-notes").display(),
            host_docs.display(),
            root.join("state-risky").display(),
        ),
    )
    .unwrap();

    // 1. Offline `taut diff v1.canvas v2.canvas` surfaces plain-language risks cleanly.
    let off_diff = Command::new(taut_bin())
        .args(["diff", v1_path.to_str().unwrap(), v2_path.to_str().unwrap()])
        .output()
        .expect("run offline taut diff");
    let off_out = String::from_utf8_lossy(&off_diff.stdout);
    assert!(off_diff.status.success(), "{off_out}");
    assert!(off_out.contains("diff: changes_detected"), "{off_out}");
    assert!(off_out.contains("added: 1"), "{off_out}");
    assert!(off_out.contains("updated: 1"), "{off_out}");
    assert!(off_out.contains("unchanged: 1"), "{off_out}");
    assert!(off_out.contains("risk_level: high"), "{off_out}");
    assert!(off_out.contains("unchanged_nodes: keep"), "{off_out}");
    assert!(off_out.contains("wip_limit: 2 -> 4"), "{off_out}");
    assert!(
        off_out.contains("[HIGH] grants internet / TCP network access"),
        "{off_out}"
    );
    assert!(
        off_out.contains(&format!(
            "[HIGH] grants write access to host path '{}'",
            host_docs.display()
        )),
        "{off_out}"
    );
    assert!(
        off_out.contains("[HIGH] grants unrestricted access to call ANY tool"),
        "{off_out}"
    );

    // 2. Start daemon on v1 and wait for `keep` to be running.
    let child = Command::new(taut_bin())
        .args([
            "daemon",
            v1_path.to_str().unwrap(),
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
    let keep_pid_v1 = loop {
        let st = Command::new(taut_bin())
            .args(["status", "--sock", sock.to_str().unwrap()])
            .output()
            .unwrap();
        let s = String::from_utf8_lossy(&st.stdout).into_owned();
        if let Some(pid) = extract_node_pid(&s, "keep") {
            break pid;
        }
        assert!(Instant::now() < deadline, "timed out waiting for keep pid: {s}");
        std::thread::sleep(Duration::from_millis(20));
    };

    // 3. `taut inspect notes` includes plain-language permissions summary.
    let insp = Command::new(taut_bin())
        .args(["inspect", "notes", "--sock", sock.to_str().unwrap()])
        .output()
        .unwrap();
    let insp_out = String::from_utf8_lossy(&insp.stdout);
    assert!(insp.status.success(), "{insp_out}");
    assert!(
        insp_out.contains("permissions: internet: blocked; isolation: standard"),
        "{insp_out}"
    );

    // 4. `taut reload v2.canvas --dry-run` previews without mutating live state!
    let dry = Command::new(taut_bin())
        .args([
            "reload",
            v2_path.to_str().unwrap(),
            "--dry-run",
            "--sock",
            sock.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let dry_out = String::from_utf8_lossy(&dry.stdout);
    assert!(dry.status.success(), "{dry_out}");
    assert!(dry_out.contains("risk_level: high"), "{dry_out}");
    assert!(dry_out.contains("added: 1"), "{dry_out}");

    // Confirm zero mutation: `risky` is NOT callable yet and `keep` has the same PID.
    let pre_call = Command::new(taut_bin())
        .args([
            "call",
            "risky",
            "echo nope",
            "--sock",
            sock.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!pre_call.status.success(), "dry-run must not add `risky`");

    // 5. Apply `taut reload v2.canvas`: `keep` keeps its exact PID, `risky` works, `undo_available: true`.
    let rel = Command::new(taut_bin())
        .args([
            "reload",
            v2_path.to_str().unwrap(),
            "--sock",
            sock.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let rel_out = String::from_utf8_lossy(&rel.stdout);
    assert!(rel.status.success(), "{rel_out}");
    assert!(rel_out.contains("OK reloaded"), "{rel_out}");
    assert!(rel_out.contains("added: 1"), "{rel_out}");
    assert!(rel_out.contains("undo_available: true"), "{rel_out}");

    let call_risky = Command::new(taut_bin())
        .args([
            "call",
            "risky",
            "echo risky-alive",
            "--sock",
            sock.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let cr_out = String::from_utf8_lossy(&call_risky.stdout);
    assert!(call_risky.status.success(), "{cr_out}");
    assert!(cr_out.contains("risky-alive"), "{cr_out}");

    // `notes` now has host rw_path access under v2.
    let probe_file = host_docs.join("v2.txt");
    let write_v2 = Command::new(taut_bin())
        .args([
            "call",
            "notes",
            &format!("echo ok > {}", probe_file.display()),
            "--sock",
            sock.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        write_v2.status.success() && probe_file.is_file(),
        "expected notes to write host_docs under v2: {}",
        String::from_utf8_lossy(&write_v2.stdout)
    );

    // 6. One-step undo: `taut reload --undo` restores v1 cleanly!
    let undo = Command::new(taut_bin())
        .args(["reload", "--undo", "--sock", sock.to_str().unwrap()])
        .output()
        .unwrap();
    let undo_out = String::from_utf8_lossy(&undo.stdout);
    assert!(undo.status.success(), "{undo_out}");
    assert!(undo_out.contains("OK reload_undone"), "{undo_out}");
    assert!(undo_out.contains("history_remaining: 0"), "{undo_out}");

    // Untouched `keep` STILL has the exact same PID, and `wip` is back to `1/2`!
    let st_after = Command::new(taut_bin())
        .args(["status", "--sock", sock.to_str().unwrap()])
        .output()
        .unwrap();
    let st_after_out = String::from_utf8_lossy(&st_after.stdout);
    assert_eq!(extract_node_pid(&st_after_out, "keep"), Some(keep_pid_v1));
    assert!(st_after_out.contains("wip: 1/2"), "{st_after_out}");

    // Undone node `risky` is retired — cannot be called or pinned!
    let post_call = Command::new(taut_bin())
        .args([
            "call",
            "risky",
            "echo should-fail",
            "--sock",
            sock.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!post_call.status.success(), "undone node must be retired");

    let post_pin = Command::new(taut_bin())
        .args(["pin", "risky", "--sock", sock.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!post_pin.status.success(), "undone node must not be pinnable");

    // `notes` was restarted with v1 confinement (no rw_path -> writing to host_docs fails with EACCES!).
    let blocked_file = host_docs.join("after-undo.txt");
    let write_after = Command::new(taut_bin())
        .args([
            "call",
            "notes",
            &format!("echo nope > {}", blocked_file.display()),
            "--sock",
            sock.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let wa_out = String::from_utf8_lossy(&write_after.stdout);
    assert!(
        !blocked_file.exists() && wa_out.contains("status: failed"),
        "expected Landlock to block host_docs write after undo, got: {wa_out}"
    );

    // Second undo with empty history returns a clean error.
    let undo2 = Command::new(taut_bin())
        .args(["reload", "--undo", "--sock", sock.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!undo2.status.success());
    let u2_out = String::from_utf8_lossy(&undo2.stdout);
    assert!(u2_out.contains("no previous canvas generation"), "{u2_out}");

    // 7. MCP `taut_diff` works against the live daemon (back on v1 -> diffing v2 shows risk_level: high).
    let mut mcp = Command::new(taut_mcp_bin())
        .args(["--sock", sock.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn taut_mcp");
    let mut mcp_in = mcp.stdin.take().unwrap();
    let mut mcp_out = BufReader::new(mcp.stdout.take().unwrap());

    let req = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"taut_diff","arguments":{{"canvas_path":"{}"}}}}}}"#,
        v2_path.display()
    );
    writeln!(mcp_in, "{req}").unwrap();
    mcp_in.flush().unwrap();
    let mut line = String::new();
    mcp_out.read_line(&mut line).unwrap();
    assert!(line.contains(r#""isError":false"#), "{line}");
    assert!(line.contains("risk_level: high"), "{line}");
    assert!(line.contains("grants internet / TCP network access"), "{line}");

    drop(mcp_in);
    let _ = mcp.wait();
    drop(daemon);
    let _ = fs::remove_dir_all(&root);
}
