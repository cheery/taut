//! P3.1 End-to-End Test: Zero Silent Errors (Node `stderr` Capture & Fault Surfacing)
//!
//! Verifies:
//! 1. Live `stderr` from a running node is captured in the supervisor ring-buffer and
//!    readable via `LOGS <node>` and `STATUS` (`stderr_lines`, `last_stderr`) without false faults.
//! 2. An unexpected crash of a node with `andon_on_crash: false` STILL surfaces loudly in
//!    `STATUS` (`faults`, `last_fault`, node `last_error`, `last_stderr`), `FAULTS`, and `LOGS`.
//! 3. A crash with `andon_on_crash: true` attaches the captured `stderr_tail` directly to `ANDON`
//!    diagnostics while freezing peer nodes cleanly.
//! 4. `taut_mcp` exposes `taut_faults` and `taut_logs` over stdio JSON-RPC 2.0.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use taut::control::{pull_external, send_command};
use taut::json::{self, JsonValue};

fn taut_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_taut"))
}

fn demo_node_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_demo_node"))
}

fn taut_mcp_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_taut_mcp"))
}

fn unique_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "taut-p3-1-{label}-{}-{}",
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
    fn spawn(canvas_path: &Path, sock: PathBuf, log: &Path) -> Self {
        let child = Command::new(taut_bin())
            .args([
                "daemon",
                canvas_path.to_str().unwrap(),
                "--sock",
                sock.to_str().unwrap(),
                "--log",
                log.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn taut daemon");
        wait_for_socket(&sock, Duration::from_secs(3));
        Self { child, sock }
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

fn wait_for_socket(sock: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if sock.exists() && send_command(sock, "STATUS").is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    panic!("control socket {} did not become ready", sock.display());
}

fn poll_until(
    sock: &Path,
    cmd: &str,
    timeout: Duration,
    pred: impl Fn(&str) -> bool,
) -> String {
    let deadline = Instant::now() + timeout;
    let mut last = String::new();
    while Instant::now() < deadline {
        last = send_command(sock, cmd).expect(cmd);
        if pred(&last) {
            return last;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("timed out waiting for {cmd}; last:\n{last}");
}

#[test]
fn crash_stderr_captured_in_status_faults_logs_and_andon() {
    let root = unique_dir("stderr-faults");
    let sock = root.join("taut.sock");
    let log = root.join("session.log");
    let store_state = root.join("store-state");
    let canvas_path = root.join("p3_1.canvas");
    let demo = demo_node_bin();

    let canvas_src = format!(
        "\
node: store
cmd: {} stateful-service
state_dir: {}
pinned: true
cooldown_ms: 0

node: silent_crasher
cmd: {} crash 17 \"fatal: missing key\" \"hint: set API_KEY\"
pinned: false
andon_on_crash: false

node: andon_crasher
cmd: {} crash 23 \"panic: invariant broken\"
pinned: false
andon_on_crash: true
",
        demo.display(),
        store_state.display(),
        demo.display(),
        demo.display()
    );
    fs::write(&canvas_path, canvas_src).expect("write canvas");

    let daemon = DaemonGuard::spawn(&canvas_path, sock.clone(), &log);

    // 1. Live node writes to stderr -> captured cleanly in LOGS & STATUS with 0 faults.
    poll_until(&sock, "STATUS", Duration::from_secs(3), |s| {
        s.contains("node: store\nstate: running")
    });
    {
        let h = pull_external(&sock, "store").expect("pull store");
        h.send_card("stderr warning: cache cold").expect("send stderr cmd");
        let rep = h.recv_card().expect("recv").expect("reply");
        assert_eq!(rep, "OK logged");
    }

    let store_logs = poll_until(&sock, "LOGS store", Duration::from_secs(2), |s| {
        s.contains("warning: cache cold")
    });
    assert!(store_logs.contains("node: store\nlines: 1"), "{store_logs}");

    let s0 = send_command(&sock, "STATUS").expect("STATUS");
    assert!(s0.contains("faults: 0"), "{s0}");
    assert!(s0.contains("stderr_lines: 1"), "{s0}");
    assert!(s0.contains("last_stderr: warning: cache cold"), "{s0}");

    // 2. Crash WITHOUT andon_on_crash -> Andon stays clear, but STATUS/FAULTS/LOGS surface it loudly!
    assert!(send_command(&sock, "PIN silent_crasher").unwrap().starts_with("OK pinned"));
    let s1 = poll_until(&sock, "STATUS", Duration::from_secs(3), |s| {
        s.contains("faults: 1") && s.contains("node: silent_crasher\nstate: stopped")
    });
    assert!(s1.contains("andon: clear"), "andon should stay clear: {s1}");
    assert!(
        s1.contains("last_fault: [silent_crasher/crash] unexpected crash (exit_code=17"),
        "{s1}"
    );
    assert!(
        s1.contains("last_error: unexpected crash (exit_code=17")
            && s1.contains("stderr: hint: set API_KEY"),
        "{s1}"
    );

    let crash_logs = send_command(&sock, "LOGS silent_crasher").expect("LOGS silent_crasher");
    assert!(crash_logs.contains("fatal: missing key"), "{crash_logs}");
    assert!(crash_logs.contains("hint: set API_KEY"), "{crash_logs}");

    let faults1 = send_command(&sock, "FAULTS").expect("FAULTS");
    assert!(faults1.contains("source: silent_crasher"), "{faults1}");
    assert!(faults1.contains("kind: crash"), "{faults1}");
    assert!(faults1.contains("stderr_tail:\n  fatal: missing key\n  hint: set API_KEY"), "{faults1}");

    // 3. Crash WITH andon_on_crash -> Andon halts and embeds stderr_tail + exit_code!
    assert!(send_command(&sock, "PIN andon_crasher").unwrap().starts_with("OK pinned"));
    let andon = poll_until(&sock, "ANDON", Duration::from_secs(3), |s| {
        s.contains("andon: halted")
    });
    assert!(andon.contains("source: andon_crasher"), "{andon}");
    assert!(andon.contains("exit_code=23"), "{andon}");
    assert!(andon.contains("panic: invariant broken"), "{andon}");
    assert!(andon.contains("frozen_nodes: store"), "{andon}");
    assert!(andon.contains("stderr_tail:\n  panic: invariant broken"), "{andon}");

    // 4. Verify taut_mcp exposes taut_faults and taut_logs over stdio JSON-RPC 2.0.
    let mut mcp = Command::new(taut_mcp_bin())
        .args(["--sock", sock.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn taut_mcp");

    let mut mcp_in = mcp.stdin.take().unwrap();
    let mut mcp_out = BufReader::new(mcp.stdout.take().unwrap());

    let mut rpc = |req: &str| -> JsonValue {
        writeln!(mcp_in, "{req}").expect("write rpc");
        mcp_in.flush().expect("flush rpc");
        let mut line = String::new();
        mcp_out.read_line(&mut line).expect("read rpc");
        json::parse(line.trim()).expect("valid json rpc")
    };

    let list = rpc(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
    let list_str = list.to_json_string();
    assert!(list_str.contains("taut_faults"), "{list_str}");
    assert!(list_str.contains("taut_logs"), "{list_str}");

    let extract_text = |v: &JsonValue| -> String {
        match v.get("result").and_then(|r| r.get("content")) {
            Some(JsonValue::Array(items)) => items
                .first()
                .and_then(|c| c.get("text"))
                .and_then(JsonValue::as_str)
                .expect("tool text")
                .to_string(),
            other => panic!("unexpected MCP response: {other:?}"),
        }
    };

    let faults_rpc = rpc(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"taut_faults","arguments":{}}}"#,
    );
    let faults_txt = extract_text(&faults_rpc);
    assert!(faults_txt.contains("source: silent_crasher"), "{faults_txt}");
    assert!(faults_txt.contains("source: andon_crasher"), "{faults_txt}");

    let logs_rpc = rpc(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"taut_logs","arguments":{"node":"andon_crasher"}}}"#,
    );
    let logs_txt = extract_text(&logs_rpc);
    assert!(logs_txt.contains("panic: invariant broken"), "{logs_txt}");

    drop(mcp_in);
    let _ = mcp.wait();

    // Always drop daemon BEFORE removing temp directory so SHUTDOWN reaches socket cleanly.
    drop(daemon);
    let _ = fs::remove_dir_all(&root);
}
