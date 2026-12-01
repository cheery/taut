//! P3.2 End-to-End Test: Canvas Session Resume & `QUIESCE` Protocol
//!
//! Verifies:
//! 1. `demo_node buffered-service` holds state strictly in RAM until receiving `QUIESCE shutdown`,
//!    then deterministically flushes `buffer.txt` to `TAUT_STATE_DIR`, replies `QUIESCE_ACK`,
//!    and exits cleanly (`status: 0`, zero false faults).
//! 2. Clean daemon shutdown persists live Canvas runtime state (`pinned` roots, `wip_limit`,
//!    `snapshot.<node>` refs) atomically to `--session <file>` without `Drop` clobbering it.
//! 3. Restarting a fresh `taut daemon` with the same static `.canvas` + `--session <file>`
//!    automatically restores `wip_limit`, re-pins live roots (ignoring stale static defaults),
//!    restores snapshot refs, and reopens `buffered-service` with its exact flushed state.
//! 4. `taut_mcp` exposes `taut_session` and `taut_checkpoint`.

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
        "taut-p3-2-{label}-{}-{}",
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
    fn spawn(
        canvas_path: &Path,
        sock: PathBuf,
        log: &Path,
        snaps: &Path,
        session: &Path,
    ) -> Self {
        let child = Command::new(taut_bin())
            .args([
                "daemon",
                canvas_path.to_str().unwrap(),
                "--sock",
                sock.to_str().unwrap(),
                "--log",
                log.to_str().unwrap(),
                "--snapshots",
                snaps.to_str().unwrap(),
                "--session",
                session.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn taut daemon");
        wait_for_socket(&sock, Duration::from_secs(3));
        Self { child, sock }
    }

    fn shutdown_and_wait(mut self) {
        let rep = send_command(&self.sock, "SHUTDOWN").expect("SHUTDOWN");
        assert!(rep.starts_with("OK shutting down"), "{rep}");
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let Ok(Some(status)) = self.child.try_wait() {
                assert!(status.success(), "daemon exited with {status}");
                return;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        panic!("daemon did not exit cleanly after SHUTDOWN");
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let Ok(Some(_)) = self.child.try_wait() {
            return;
        }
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
fn quiesce_flushes_ram_state_and_daemon_resumes_exact_session_across_restart() {
    let root = unique_dir("resume-quiesce");
    let sock1 = root.join("taut1.sock");
    let sock2 = root.join("taut2.sock");
    let log1 = root.join("session1.log");
    let log2 = root.join("session2.log");
    let snaps = root.join("snapshots");
    let session_file = root.join("canvas.session");
    let store_state = root.join("store-state");
    let buf_state = root.join("buffered-state");
    let canvas_path = root.join("resume.canvas");
    let demo = demo_node_bin();

    // Static Canvas defaults: max_pinned=1, store=pinned, buffered=unpinned.
    let canvas_src = format!(
        "\
canvas:
max_pinned: 1

node: store
cmd: {} stateful-service
state_dir: {}
pinned: true
cooldown_ms: 0

node: buffered
cmd: {} buffered-service
state_dir: {}
pinned: false
cooldown_ms: 0
",
        demo.display(),
        store_state.display(),
        demo.display(),
        buf_state.display()
    );
    fs::write(&canvas_path, canvas_src).expect("write canvas");

    // === Run 1: Mutate live state away from static .canvas, buffer RAM state, then SHUTDOWN ===
    let snap_id = {
        let daemon1 =
            DaemonGuard::spawn(&canvas_path, sock1.clone(), &log1, &snaps, &session_file);

        poll_until(&sock1, "STATUS", Duration::from_secs(3), |s| {
            s.contains("node: store\nstate: running") && s.contains("wip: 1/1")
        });

        // Mutate store and take a snapshot so snapshot.<node> ref is recorded.
        {
            let h = pull_external(&sock1, "store").expect("pull store");
            h.send_card("inc").expect("inc");
            let rep = h.recv_card().expect("recv").expect("reply");
            assert!(rep.contains("count=1"), "{rep}");
        }
        let snap_rep = send_command(&sock1, "SNAPSHOT store before-restart").expect("SNAPSHOT");
        assert!(snap_rep.starts_with("OK snapshot"), "{snap_rep}");
        let snap_id = snap_rep
            .lines()
            .find_map(|l| l.strip_prefix("snap_id: "))
            .expect("snap_id line")
            .to_string();

        // Live runtime changes diverging from static .canvas:
        // raise WIP to 3, pin `buffered`, unpin `store`.
        assert_eq!(send_command(&sock1, "WIP 3").unwrap(), "OK wip: 1/3");
        assert_eq!(
            send_command(&sock1, "PIN buffered").unwrap(),
            "OK pinned buffered"
        );
        assert_eq!(
            send_command(&sock1, "UNPIN store").unwrap(),
            "OK unpinned store"
        );

        poll_until(&sock1, "STATUS", Duration::from_secs(3), |s| {
            s.contains("node: buffered\nstate: running")
                && s.contains("node: store\nstate: stopped")
        });

        // Write RAM-only state into `buffered` — must NOT be on disk yet!
        {
            let h = pull_external(&sock1, "buffered").expect("pull buffered");
            h.send_card("set draft-42-unsaved").expect("set");
            assert_eq!(
                h.recv_card().expect("recv").expect("reply"),
                "OK buffered=draft-42-unsaved"
            );
        }
        assert!(
            !buf_state.join("buffer.txt").exists(),
            "buffered-service must NOT write buffer.txt before QUIESCE"
        );

        // Verify live CHECKPOINT + SESSION commands.
        let cp = send_command(&sock1, "CHECKPOINT").expect("CHECKPOINT");
        assert!(cp.starts_with("OK checkpoint saved"), "{cp}");
        assert!(cp.contains("wip_limit: 3"), "{cp}");
        assert!(cp.contains("pinned: buffered"), "{cp}");
        assert!(cp.contains(&format!("snapshot.store: {snap_id}")), "{cp}");

        // Clean shutdown triggers QUIESCE -> flush -> QUIESCE_ACK -> exit(0) -> atomic session save.
        daemon1.shutdown_and_wait();
        snap_id
    };

    // 1. Verify QUIESCE flushed buffered-service's RAM state cleanly to TAUT_STATE_DIR!
    let flushed = fs::read_to_string(buf_state.join("buffer.txt"))
        .expect("QUIESCE must have flushed buffer.txt to TAUT_STATE_DIR");
    assert!(flushed.contains("draft-42-unsaved"), "{flushed}");
    assert!(flushed.contains("quiesce_reason=shutdown"), "{flushed}");

    // 2. Verify Kaizen journal captured QUIESCE -> QUIESCED -> clean exit(0) -> SESSION_SAVED!
    let journal1 = fs::read_to_string(&log1).expect("read journal1");
    assert!(
        journal1.contains("event: quiescing\nnode: buffered"),
        "{journal1}"
    );
    assert!(
        journal1.contains("event: quiesced\nnode: buffered"),
        "{journal1}"
    );
    assert!(
        journal1.contains("event: session_saved") && journal1.contains("pinned: buffered"),
        "{journal1}"
    );

    // 3. Verify plain-text session file on disk was NOT clobbered by Drop!
    let saved_card = fs::read_to_string(&session_file).expect("read session file");
    assert!(saved_card.contains("version: 1"), "{saved_card}");
    assert!(saved_card.contains("wip_limit: 3"), "{saved_card}");
    assert!(saved_card.contains("pinned: buffered"), "{saved_card}");
    assert!(
        saved_card.contains(&format!("snapshot.store: {snap_id}")),
        "{saved_card}"
    );

    // === Run 2: Cold restart with exact same static .canvas + --session ===
    let daemon2 = DaemonGuard::spawn(&canvas_path, sock2.clone(), &log2, &snaps, &session_file);

    // Without ANY PIN/WIP calls, Run 2 resumes `wip: 1/3`, `buffered` running+pinned, `store` stopped+unpinned!
    let s2 = poll_until(&sock2, "STATUS", Duration::from_secs(3), |s| {
        s.contains("node: buffered\nstate: running")
    });
    assert!(s2.contains("wip: 1/3"), "{s2}");
    assert!(s2.contains("faults: 0"), "{s2}");
    assert!(s2.contains("node: store\nstate: stopped"), "{s2}");
    assert!(s2.contains(&format!("last_snapshot: {snap_id}")), "{s2}");

    let ev2 = send_command(&sock2, "EVENTS").expect("EVENTS");
    assert!(
        ev2.contains("event: session_restored")
            && ev2.contains("pinned: buffered")
            && ev2.contains("wip_limit: 3"),
        "{ev2}"
    );

    // `buffered-service` reopened with the exact in-memory state flushed during QUIESCE!
    {
        let h = pull_external(&sock2, "buffered").expect("pull resumed buffered");
        h.send_card("get").expect("get");
        let rep = h.recv_card().expect("recv").expect("reply");
        assert_eq!(rep, "OK value=draft-42-unsaved");
    }

    // 4. Verify taut_mcp exposes taut_session and taut_checkpoint.
    let mut mcp = Command::new(taut_mcp_bin())
        .args(["--sock", sock2.to_str().unwrap()])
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

    let sess_rpc = rpc(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"taut_session","arguments":{}}}"#,
    );
    let sess_txt = extract_text(&sess_rpc);
    assert!(sess_txt.contains("wip_limit: 3"), "{sess_txt}");
    assert!(sess_txt.contains("pinned: buffered"), "{sess_txt}");

    let cp_rpc = rpc(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"taut_checkpoint","arguments":{}}}"#,
    );
    let cp_txt = extract_text(&cp_rpc);
    assert!(cp_txt.starts_with("OK checkpoint saved"), "{cp_txt}");

    drop(mcp_in);
    let _ = mcp.wait();

    daemon2.shutdown_and_wait();
    let _ = fs::remove_dir_all(&root);
}
