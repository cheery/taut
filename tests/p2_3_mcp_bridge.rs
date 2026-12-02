//! End-to-end integration test for P2.3: `taut_mcp` stdio JSON-RPC 2.0 MCP Bridge.
//!
//! Spawns BOTH a real `taut daemon` (running `taut_shim exec -- /bin/sh -c` under Landlock)
//! AND a real `taut_mcp` child process speaking newline-delimited MCP JSON-RPC 2.0 over stdio:
//! 1. `initialize` + `notifications/initialized` + `tools/list` (verifies valid single-line JSON,
//!    exposes `taut_step` & `taut_andon_pull`, and intentionally does NOT expose `taut_andon_clear`).
//! 2. `tools/call` `taut_step` (succeeding write `note.txt`) -> auto-commits and persists `note.txt`.
//! 3. `tools/call` `taut_step` (mutates `dirty.txt` then exits 1) -> auto-rolls back so `dirty.txt`
//!    does NOT exist while `note.txt` stays intact!
//! 4. `tools/call` `taut_andon_pull` -> halts Canvas; subsequent `taut_call` fails with `andon active`
//!    until human clears Andon via `send_command(sock, "ANDON_CLEAR")`, after which `taut_call` succeeds!

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use taut::control::send_command;
use taut::json::{self, JsonValue};

fn taut_bin() -> String {
    env!("CARGO_BIN_EXE_taut").to_string()
}

fn shim_bin() -> String {
    env!("CARGO_BIN_EXE_taut_shim").to_string()
}

fn mcp_bin() -> String {
    env!("CARGO_BIN_EXE_taut_mcp").to_string()
}

struct DaemonGuard {
    child: Child,
    sock: PathBuf,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = send_command(&self.sock, "SHUTDOWN");
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                let _ = fs::remove_file(&self.sock);
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_file(&self.sock);
    }
}

struct McpClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl McpClient {
    fn spawn(sock: &Path) -> Self {
        let mut child = Command::new(mcp_bin())
            .args(["--sock", &sock.to_string_lossy()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn taut_mcp");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin,
            stdout,
        }
    }

    fn send_notification(&mut self, json_line: &str) {
        writeln!(self.stdin, "{json_line}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn rpc(&mut self, json_line: &str) -> JsonValue {
        writeln!(self.stdin, "{json_line}").unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read mcp line");
        assert!(n > 0, "taut_mcp closed stdout unexpectedly");
        json::parse(line.trim()).expect("valid single-line JSON-RPC response")
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_daemon(canvas: &Path, sock: &Path, snaps: &Path) -> DaemonGuard {
    let _ = fs::remove_file(sock);
    let child = Command::new(taut_bin())
        .args([
            "daemon",
            &canvas.to_string_lossy(),
            "--sock",
            &sock.to_string_lossy(),
            "--snapshots",
            &snaps.to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn taut daemon");

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if sock.exists() && send_command(sock, "STATUS").is_ok() {
            return DaemonGuard {
                child,
                sock: sock.to_path_buf(),
            };
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("daemon failed to start");
}

fn extract_tool_text(resp: &JsonValue) -> (&str, bool) {
    let res = resp.get("result").expect("result field");
    let is_err = res
        .get("isError")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let content = match res.get("content") {
        Some(JsonValue::Array(arr)) => &arr[0],
        other => panic!("unexpected content: {other:?}"),
    };
    let text = content.get("text").and_then(JsonValue::as_str).unwrap();
    (text, is_err)
}

#[test]
fn mcp_bridge_runs_atomic_steps_and_enforces_human_only_andon_clear() {
    let root = std::env::temp_dir().join(format!("taut-p2-3-mcp-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let workspace = root.join("workspace");
    let snaps = root.join("snaps");
    let sock = root.join("taut.sock");
    let canvas_path = root.join("mcp.canvas");
    fs::create_dir_all(&root).unwrap();

    fs::write(
        &canvas_path,
        format!(
            "node: sh\ncmd: {} exec -- /bin/sh -c\nstate_dir: {}\npulls: none\ncooldown_ms: 400\n",
            shim_bin(),
            workspace.display()
        ),
    )
    .unwrap();

    let daemon = spawn_daemon(&canvas_path, &sock, &snaps);
    let mut mcp = McpClient::spawn(&sock);

    // 1. Standard MCP handshake: initialize -> notifications/initialized -> tools/list.
    let init = mcp.rpc(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test-agy","version":"1.0"}}}"#,
    );
    assert_eq!(
        init.get("result")
            .unwrap()
            .get("serverInfo")
            .unwrap()
            .get("name")
            .and_then(JsonValue::as_str),
        Some("taut-mcp")
    );
    let instructions = init
        .get("result")
        .unwrap()
        .get("instructions")
        .and_then(JsonValue::as_str)
        .expect("initialize result must include plain-English instructions");
    assert!(instructions.contains("taut_status"), "{instructions}");
    assert!(instructions.contains("taut_inspect"), "{instructions}");
    assert!(instructions.contains("taut_step"), "{instructions}");
    mcp.send_notification(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);

    let list = mcp.rpc(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#);
    let list_str = list.to_json_string();
    assert!(list_str.contains(r#""name":"taut_step""#), "{list_str}");
    assert!(list_str.contains(r#""name":"taut_andon_pull""#), "{list_str}");
    // Poka-Yoke: AI agent must NOT be given `taut_andon_clear`!
    assert!(
        !list_str.contains("taut_andon_clear"),
        "agent must not have andon_clear tool: {list_str}"
    );

    // 2. Atomic `taut_step` (success) -> auto-commits `note.txt`.
    let step_ok = mcp.rpc(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"taut_step","arguments":{"node":"sh","card":"echo clean-state > note.txt && cat note.txt","commit_on_ok":true}}}"#,
    );
    let (txt_ok, err_ok) = extract_tool_text(&step_ok);
    assert!(!err_ok, "{txt_ok}");
    assert!(txt_ok.contains("tx_outcome: committed"), "{txt_ok}");
    assert!(txt_ok.contains("clean-state"), "{txt_ok}");
    assert!(workspace.join("note.txt").exists());

    // 3. Atomic `taut_step` (failure after dirty write!) -> auto-rolls back `dirty.txt`!
    let step_fail = mcp.rpc(
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"taut_step","arguments":{"node":"sh","card":"echo corrupt > dirty.txt && exit 1","commit_on_ok":true}}}"#,
    );
    let (txt_fail, err_fail) = extract_tool_text(&step_fail);
    assert!(err_fail, "failing step must report isError=true: {txt_fail}");
    assert!(txt_fail.contains("tx_outcome: rolled_back"), "{txt_fail}");
    assert!(!workspace.join("dirty.txt").exists(), "dirty.txt must be rolled back!");
    assert!(workspace.join("note.txt").exists(), "note.txt must remain intact!");

    // 4. Agent pulls Andon cord -> subsequent tool calls blocked until HUMAN clears Andon!
    let andon_rep = mcp.rpc(
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"taut_andon_pull","arguments":{"reason":"ambiguous-spec"}}}"#,
    );
    let (andon_txt, andon_err) = extract_tool_text(&andon_rep);
    assert!(!andon_err, "{andon_txt}");
    assert!(andon_txt.contains("andon: halted"), "{andon_txt}");

    let blocked = mcp.rpc(
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"taut_call","arguments":{"node":"sh","card":"echo hi"}}}"#,
    );
    let (blk_txt, blk_err) = extract_tool_text(&blocked);
    assert!(blk_err, "{blk_txt}");
    assert!(blk_txt.contains("andon active"), "{blk_txt}");

    // Human operator clears Andon via host control plane -> agent can work again!
    assert!(send_command(&sock, "ANDON_CLEAR").unwrap().starts_with("OK andon cleared"));

    let resumed = mcp.rpc(
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"taut_call","arguments":{"node":"sh","card":"cat note.txt"}}}"#,
    );
    let (res_txt, res_err) = extract_tool_text(&resumed);
    assert!(!res_err, "{res_txt}");
    assert!(res_txt.contains("clean-state"), "{res_txt}");

    drop(mcp);
    drop(daemon);
    let _ = fs::remove_dir_all(&root);
}
