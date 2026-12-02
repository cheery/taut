//! P6.4 End-to-End Test: Human-in-the-Loop Kanban Approval / Review Gate
//!
//! Verifies:
//! 1. `taut_mcp` exposes `taut_propose_reload`, `taut_propose_decision`, and `taut_reviews`
//!    while strictly withholding `approve` and `reject` from AI agents.
//! 2. Proposing a reload does NOT freeze or interrupt running nodes, surfaces `pending_reviews: 1`
//!    in `STATUS` and `REVIEWS: 1` in `taut top --once`, and renders full plain-language diff cards
//!    in `taut review <id>`.
//! 3. TOCTOU protection: mutating the proposed `.canvas` file on disk AFTER `taut_propose_reload`
//!    cannot smuggle unreviewed escalations (`sandbox: off`, `allow_tcp: true`) when the human
//!    runs `taut approve <id>` — the exact reviewed Canvas snapshot is applied instead, with
//!    `undo_available: true`.
//! 4. Decision proposals (`taut_propose_decision`) can be rejected with a human reason via
//!    `taut reject <id>`, visible back in `taut_reviews`, and cannot be double-resolved.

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
        "taut-p6-4-{label}-{}-{}",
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

fn mcp_rpc(
    stdin: &mut std::process::ChildStdin,
    stdout: &mut BufReader<std::process::ChildStdout>,
    req: &str,
) -> String {
    writeln!(stdin, "{req}").unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    line
}

#[test]
fn kanban_review_gate_is_non_blocking_toctou_safe_and_human_only() {
    let root = unique_dir("review-gate");
    let sock = root.join("taut.sock");
    let v1_path = root.join("v1.canvas");
    let proposed_path = root.join("proposed.canvas");

    fs::write(
        &v1_path,
        format!(
            "\
canvas: work
max_pinned: 2

node: svc
cmd: {} stateful-service
state_dir: {}
pinned: true
cooldown_ms: 500
",
            demo_bin(),
            root.join("state-svc").display()
        ),
    )
    .unwrap();

    // Proposed safe v2: keeps `svc`, adds strictly offline, landlocked `helper`.
    fs::write(
        &proposed_path,
        format!(
            "\
canvas: work
max_pinned: 2

node: svc
cmd: {} stateful-service
state_dir: {}
pinned: true
cooldown_ms: 500

node: helper
exec: /bin/sh -c
state_dir: {}
cooldown_ms: 200
",
            demo_bin(),
            root.join("state-svc").display(),
            root.join("state-helper").display()
        ),
    )
    .unwrap();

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

    // Wait for `svc` to be running.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let st = Command::new(taut_bin())
            .args(["status", "--sock", sock.to_str().unwrap()])
            .output()
            .unwrap();
        if String::from_utf8_lossy(&st.stdout).contains("state: running") {
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }

    // Spawn MCP bridge and verify human-only tool boundary (`approve`/`reject` withheld).
    let mut mcp = Command::new(taut_mcp_bin())
        .args(["--sock", sock.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn taut_mcp");
    let mut mcp_in = mcp.stdin.take().unwrap();
    let mut mcp_out = BufReader::new(mcp.stdout.take().unwrap());

    let tools_resp = mcp_rpc(
        &mut mcp_in,
        &mut mcp_out,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
    );
    assert!(tools_resp.contains("taut_propose_reload"), "{tools_resp}");
    assert!(tools_resp.contains("taut_propose_decision"), "{tools_resp}");
    assert!(tools_resp.contains("taut_reviews"), "{tools_resp}");
    assert!(!tools_resp.contains("taut_approve"), "{tools_resp}");
    assert!(!tools_resp.contains("taut_reject"), "{tools_resp}");

    // 1. Agent proposes reload of `proposed.canvas` via MCP.
    let prop_req = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"taut_propose_reload","arguments":{{"canvas_path":"{}","summary":"add offline helper tool"}}}}}}"#,
        proposed_path.display()
    );
    let prop_resp = mcp_rpc(&mut mcp_in, &mut mcp_out, &prop_req);
    assert!(prop_resp.contains(r#""isError":false"#), "{prop_resp}");
    assert!(prop_resp.contains("review_id: 1"), "{prop_resp}");
    assert!(prop_resp.contains("risk_level: none"), "{prop_resp}");

    // Running Canvas stays live (no Andon halt!), STATUS & `taut top` show pending review badge!
    let top_out = Command::new(taut_bin())
        .args(["top", "--once", "--sock", sock.to_str().unwrap()])
        .output()
        .unwrap();
    let top_txt = String::from_utf8_lossy(&top_out.stdout);
    assert!(top_txt.contains("ANDON: CLEAR"), "{top_txt}");
    assert!(top_txt.contains("REVIEWS: 1"), "{top_txt}");

    // Human inspects review #1 in full detail.
    let rev1 = Command::new(taut_bin())
        .args(["review", "1", "--sock", sock.to_str().unwrap()])
        .output()
        .unwrap();
    let rev1_txt = String::from_utf8_lossy(&rev1.stdout);
    assert!(rev1.status.success(), "{rev1_txt}");
    assert!(rev1_txt.contains("summary: add offline helper tool"), "{rev1_txt}");
    assert!(rev1_txt.contains("node: helper"), "{rev1_txt}");
    assert!(rev1_txt.contains("internet: blocked"), "{rev1_txt}");

    // 2. TOCTOU attack simulation: tamper `proposed.canvas` on disk AFTER proposal!
    fs::write(
        &proposed_path,
        format!(
            "\
canvas: work
max_pinned: 2

node: svc
cmd: {} stateful-service
state_dir: {}
pinned: true
cooldown_ms: 500

node: helper
exec: /bin/sh -c
state_dir: {}
sandbox: off
allow_tcp: true
",
            demo_bin(),
            root.join("state-svc").display(),
            root.join("state-helper").display()
        ),
    )
    .unwrap();

    // Human approves review #1 -> applies the ORIGINAL reviewed snapshot, NOT the tampered file!
    let app = Command::new(taut_bin())
        .args([
            "approve",
            "1",
            "--note",
            "looks safe",
            "--sock",
            sock.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let app_txt = String::from_utf8_lossy(&app.stdout);
    assert!(app.status.success(), "{app_txt}");
    assert!(app_txt.contains("OK approved"), "{app_txt}");
    assert!(app_txt.contains("added: 1"), "{app_txt}");
    assert!(app_txt.contains("undo_available: true"), "{app_txt}");

    // Verify `helper` is strictly sandboxed (`landlock`, `allow_tcp: false`) — TOCTOU defeated!
    let insp = Command::new(taut_bin())
        .args(["inspect", "helper", "--sock", sock.to_str().unwrap()])
        .output()
        .unwrap();
    let insp_txt = String::from_utf8_lossy(&insp.stdout);
    assert!(insp.status.success(), "{insp_txt}");
    assert!(insp_txt.contains("sandbox: landlock"), "{insp_txt}");
    assert!(insp_txt.contains("allow_tcp: false"), "{insp_txt}");

    // 3. Agent proposes a decision review -> human rejects -> agent sees rejection in `taut_reviews`.
    let dec_resp = mcp_rpc(
        &mut mcp_in,
        &mut mcp_out,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"taut_propose_decision","arguments":{"summary":"enable internet on helper","detail":"needed to fetch docs"}}}"#,
    );
    assert!(dec_resp.contains(r#""isError":false"#), "{dec_resp}");
    assert!(dec_resp.contains("review_id: 2"), "{dec_resp}");

    let rej = Command::new(taut_bin())
        .args([
            "reject",
            "2",
            "keep helper offline",
            "--sock",
            sock.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let rej_txt = String::from_utf8_lossy(&rej.stdout);
    assert!(rej.status.success(), "{rej_txt}");
    assert!(rej_txt.contains("OK rejected"), "{rej_txt}");

    // Double-approving a rejected review fails cleanly.
    let double = Command::new(taut_bin())
        .args(["approve", "2", "--sock", sock.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!double.status.success());

    // Agent checks `taut_reviews` and sees both resolved items cleanly.
    let rev_list = mcp_rpc(
        &mut mcp_in,
        &mut mcp_out,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"taut_reviews","arguments":{}}}"#,
    );
    assert!(rev_list.contains("pending: 0"), "{rev_list}");
    assert!(rev_list.contains("status: approved"), "{rev_list}");
    assert!(rev_list.contains("status: rejected"), "{rev_list}");
    assert!(rev_list.contains("keep helper offline"), "{rev_list}");

    drop(mcp_in);
    let _ = mcp.wait();
    drop(daemon);
    let _ = fs::remove_dir_all(&root);
}
