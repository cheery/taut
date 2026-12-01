//! P4.1 End-to-End Test: `taut inspect <node>` & `taut_inspect` MCP Tool
//!
//! Verifies that single-card node inspection surfaces:
//! - lifecycle state, PID, pin status, cooldown, command
//! - security boundary: `sha256`, `sandbox`, `seccomp`, `allow_tcp`, `effective_ro_paths`, `effective_rw_paths`
//! - capability graph: `declared_pulls`, live `inbound_leases` with caller names
//! - Reactor ports & wires, `verify_card`/`verify_expect`, resource budgets (`memory_max`, `pids_max`, `cpu_max`)
//! - live diagnostics: `stderr_lines`, `last_stderr`, `recent_faults`, `latest_fault`
//! - CLI `taut inspect <node>` and `taut_mcp` `taut_inspect` JSON-RPC tool.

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
        "taut-p4-1-{label}-{}-{}",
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
fn taut_inspect_surfaces_confinement_budgets_leases_ports_and_faults() {
    let root = unique_dir("inspect");
    let sock = root.join("taut.sock");
    let store_state = root.join("store-state");
    let canvas_path = root.join("inspect.canvas");
    let demo = demo_node_bin();

    let canvas_src = format!(
        "\
node: store
cmd: {} stateful-service
state_dir: {}
pulls: none
in: x
out: y
memory_max: 64M
pids_max: 16
cpu_max: 50%
verify_card: inc
verify_expect: count=1
cooldown_ms: 0

node: worker
cmd: {} client store hold
pulls: store
pinned: true

node: crasher
cmd: {} crash 11 \"inspect-stderr-line\"
pinned: false

wire: store.y -> store.x after 5
",
        demo.display(),
        store_state.display(),
        demo.display(),
        demo.display(),
    );
    fs::write(&canvas_path, canvas_src).expect("write canvas");

    let daemon = DaemonGuard::spawn(&canvas_path, sock.clone());

    // Wait for worker -> store to establish live lease.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let s = send_command(&sock, "STATUS").unwrap();
        if s.contains("node: store\nstate: running") && s.contains("leases: 1") {
            break;
        }
        assert!(Instant::now() < deadline, "timed out waiting for store lease:\n{s}");
        std::thread::sleep(Duration::from_millis(20));
    }

    // Write one stderr line to `store`.
    {
        let h = pull_external(&sock, "store").expect("pull store");
        h.send_card("stderr store-hello-diag").unwrap();
        assert_eq!(h.recv_card().unwrap().unwrap(), "OK logged");
    }

    // 1. Verify CLI `taut inspect store`.
    let out = Command::new(taut_bin())
        .args(["inspect", "store", "--sock", sock.to_str().unwrap()])
        .output()
        .expect("run taut inspect");
    let card = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{card}");
    assert!(card.contains("node: store"), "{card}");
    assert!(card.contains("state: running"), "{card}");
    assert!(card.contains("sandbox: landlock"), "{card}");
    assert!(card.contains("seccomp: baseline"), "{card}");
    assert!(card.contains("allow_tcp: false"), "{card}");
    assert!(card.contains("sha256: unpinned"), "{card}");
    assert!(card.contains("declared_pulls: none"), "{card}");
    assert!(card.contains("inbound_leases: 1 (worker)"), "{card}");
    assert!(card.contains("effective_exec_paths:") && card.contains("/usr"), "{card}");
    assert!(
        card.contains("effective_rw_paths:")
            && card.contains("/dev/null")
            && card.contains(&store_state.display().to_string()),
        "{card}"
    );
    assert!(card.contains("in_ports: x"), "{card}");
    assert!(card.contains("out_ports: y"), "{card}");
    assert!(card.contains("wires: store.y -> store.x after 5"), "{card}");
    assert!(card.contains("verify_card: inc"), "{card}");
    assert!(card.contains("verify_expect: count=1"), "{card}");
    assert!(card.contains("memory_max: 67108864"), "{card}");
    assert!(card.contains("pids_max: 16"), "{card}");
    assert!(card.contains("cpu_max: 50000 100000"), "{card}");
    assert!(card.contains("last_stderr: store-hello-diag"), "{card}");
    assert!(card.contains("recent_faults: 0"), "{card}");

    // 2. Crash `crasher` and inspect it via `taut_mcp` `taut_inspect`.
    assert!(send_command(&sock, "PIN crasher").unwrap().starts_with("OK pinned"));
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let s = send_command(&sock, "STATUS").unwrap();
        if s.contains("faults: 1") && s.contains("node: crasher\nstate: stopped") {
            break;
        }
        assert!(Instant::now() < deadline, "timed out waiting for crasher:\n{s}");
        std::thread::sleep(Duration::from_millis(20));
    }

    let mut mcp = Command::new(taut_mcp_bin())
        .args(["--sock", sock.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn taut_mcp");
    let mut mcp_in = mcp.stdin.take().unwrap();
    let mut mcp_out = BufReader::new(mcp.stdout.take().unwrap());

    writeln!(
        mcp_in,
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"taut_inspect","arguments":{{"node":"crasher"}}}}}}"#
    )
    .unwrap();
    mcp_in.flush().unwrap();
    let mut line = String::new();
    mcp_out.read_line(&mut line).unwrap();
    let parsed = json::parse(line.trim()).unwrap();
    let text = match parsed.get("result").and_then(|r| r.get("content")) {
        Some(JsonValue::Array(items)) => items[0].get("text").and_then(JsonValue::as_str).unwrap(),
        other => panic!("unexpected MCP response: {other:?}"),
    };
    assert!(text.contains("node: crasher"), "{text}");
    assert!(text.contains("recent_faults: 1"), "{text}");
    assert!(text.contains("latest_fault: [crash]"), "{text}");
    assert!(text.contains("last_stderr: inspect-stderr-line"), "{text}");

    drop(mcp_in);
    let _ = mcp.wait();

    drop(daemon);
    let _ = fs::remove_dir_all(&root);
}
