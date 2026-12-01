//! P3.5 End-to-End Test: Automated Kaizen Replay (`taut replay`)
//!
//! Verifies:
//! 1. Stateful snapshot rewind + step replay (`--call`): rewinds from drifted host state (`count=3`)
//!    back to a logged journal snapshot (`count=1`), runs `inc` -> `count=2` in an isolated dry-run
//!    sandbox without touching host state, then persists `count=2` with explicit `--apply`.
//! 2. `taut_mcp` exposes standalone `taut_replay` (always safe dry-run).
//! 3. Automatic Reactor wave replay from a Kaizen journal (`--from <seq>`): auto-extracts the
//!    4-process diamond wave (`0,0` -> `10,0`), replays bit-for-bit identically (`trace_match: identical`),
//!    and replays with modified seeds (`--react "0,0 until=10 source.x=20"` -> `trace_match: diverged`).

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use taut::control::{pull_external, send_command};
use taut::json::{self, JsonValue};
use taut::replay::parse_journal_file;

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
        "taut-p3-5-{label}-{}-{}",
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
    fn spawn(canvas_path: &Path, sock: PathBuf, log: &Path, snaps: Option<&Path>) -> Self {
        let mut cmd = Command::new(taut_bin());
        cmd.args([
            "daemon",
            canvas_path.to_str().unwrap(),
            "--sock",
            sock.to_str().unwrap(),
            "--log",
            log.to_str().unwrap(),
        ]);
        if let Some(s) = snaps {
            cmd.args(["--snapshots", s.to_str().unwrap()]);
        }
        let child = cmd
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

    fn shutdown_and_wait(mut self) {
        let _ = send_command(&self.sock, "SHUTDOWN");
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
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

#[test]
fn kaizen_replay_rewinds_snapshot_and_replays_step_dry_run_and_apply() {
    let root = unique_dir("stateful");
    let sock = root.join("taut.sock");
    let log = root.join("kaizen.log");
    let snaps = root.join("snapshots");
    let store_state = root.join("store-state");
    let canvas_path = root.join("store.canvas");

    let canvas_src = format!(
        "\
node: store
cmd: {} stateful-service
state_dir: {}
pulls: none
cooldown_ms: 0
",
        demo_node_bin().display(),
        store_state.display(),
    );
    fs::write(&canvas_path, canvas_src).expect("write canvas");

    // 1. Live session: inc -> 1, snapshot good_v1, then drift to 2 -> 3.
    let snap_v1_id = {
        let daemon = DaemonGuard::spawn(&canvas_path, sock.clone(), &log, Some(&snaps));
        {
            let h = pull_external(&sock, "store").expect("pull store");
            h.send_card("inc").unwrap();
            assert!(h.recv_card().unwrap().unwrap().contains("count=1"));
        }
        let snap_rep = send_command(&sock, "SNAPSHOT store good_v1").expect("SNAPSHOT");
        let snap_id = snap_rep
            .lines()
            .find_map(|l| l.strip_prefix("snap_id: "))
            .expect("snap_id")
            .to_string();

        // Drift live state forward to count=3.
        {
            let h = pull_external(&sock, "store").expect("pull store");
            h.send_card("inc").unwrap();
            assert!(h.recv_card().unwrap().unwrap().contains("count=2"));
            h.send_card("inc").unwrap();
            assert!(h.recv_card().unwrap().unwrap().contains("count=3"));
        }
        daemon.shutdown_and_wait();
        snap_id
    };

    assert_eq!(
        fs::read_to_string(store_state.join("counter.txt")).unwrap().trim(),
        "3"
    );

    // Find the exact journal seq where `snapshot_created` for good_v1 was logged.
    let entries = parse_journal_file(&log).expect("parse journal");
    let snap_seq = entries
        .iter()
        .find(|e| e.event == "snapshot_created" && e.field("snap_id") == Some(snap_v1_id.as_str()))
        .expect("snapshot_created in journal")
        .seq;

    // 2. Isolated dry-run `taut replay`: rewinds to count=1, runs `inc` -> count=2, host stays 3!
    let dry = Command::new(taut_bin())
        .args([
            "replay",
            log.to_str().unwrap(),
            "--canvas",
            canvas_path.to_str().unwrap(),
            "--from",
            &snap_seq.to_string(),
            "--snapshots",
            snaps.to_str().unwrap(),
            "--call",
            "store",
            "inc",
        ])
        .output()
        .expect("run taut replay dry-run");
    let dry_out = String::from_utf8_lossy(&dry.stdout);
    assert!(dry.status.success(), "{dry_out}");
    assert!(dry_out.contains("replay: pass"), "{dry_out}");
    assert!(dry_out.contains("mode: call"), "{dry_out}");
    assert!(dry_out.contains("applied: false"), "{dry_out}");
    assert!(dry_out.contains("host_residue: none"), "{dry_out}");
    assert!(
        dry_out.contains(&format!("restored_snapshots: store={snap_v1_id}")),
        "{dry_out}"
    );
    assert!(dry_out.contains("count=2"), "{dry_out}");

    // Host state was NOT mutated by dry-run replay!
    assert_eq!(
        fs::read_to_string(store_state.join("counter.txt")).unwrap().trim(),
        "3"
    );

    // 3. Verify `taut_mcp` exposes standalone `taut_replay` (always safe dry-run).
    let mut mcp = Command::new(taut_mcp_bin())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn taut_mcp");
    let mut mcp_in = mcp.stdin.take().unwrap();
    let mut mcp_out = BufReader::new(mcp.stdout.take().unwrap());

    let req = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"taut_replay","arguments":{{"journal_path":"{}","canvas_path":"{}","from_seq":{snap_seq},"snapshots_dir":"{}","call_node":"store","call_card":"inc"}}}}}}"#,
        log.display(),
        canvas_path.display(),
        snaps.display()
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
    assert!(!is_err, "taut_replay via MCP failed: {line}");
    assert!(line.contains("count=2") && line.contains("applied: false"), "{line}");
    drop(mcp_in);
    let _ = mcp.wait();

    // 4. Explicit `--apply`: rewinds live host state to snap_v1 (1) and commits replayed `inc` -> 2!
    let applied = Command::new(taut_bin())
        .args([
            "replay",
            log.to_str().unwrap(),
            "--canvas",
            canvas_path.to_str().unwrap(),
            "--from",
            &snap_seq.to_string(),
            "--snapshots",
            snaps.to_str().unwrap(),
            "--call",
            "store",
            "inc",
            "--apply",
        ])
        .output()
        .expect("run taut replay --apply");
    let app_out = String::from_utf8_lossy(&applied.stdout);
    assert!(applied.status.success(), "{app_out}");
    assert!(app_out.contains("applied: true"), "{app_out}");
    assert!(app_out.contains("count=2"), "{app_out}");
    assert_eq!(
        fs::read_to_string(store_state.join("counter.txt")).unwrap().trim(),
        "2"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn kaizen_replay_replays_reactor_wave_identically_and_with_modified_seed() {
    let root = unique_dir("reactor");
    let sock = root.join("taut.sock");
    let log = root.join("reactor.log");
    let canvas_path = root.join("diamond.canvas");
    let demo = demo_node_bin();

    let canvas_src = format!(
        "\
node: source
cmd: {} reactor pass
in: x
out: out

node: left
cmd: {} reactor mul2-slow
in: in
out: out

node: right
cmd: {} reactor add5
in: in
out: out

node: merge
cmd: {} reactor merge-sum
in: a, b
out: sum, detail

wire: source.out -> left.in
wire: source.out -> right.in
wire: left.out -> merge.a
wire: right.out -> merge.b
wire: merge.sum -> source.x after 10
",
        demo.display(),
        demo.display(),
        demo.display(),
        demo.display(),
    );
    fs::write(&canvas_path, canvas_src).expect("write diamond canvas");

    // 1. Run live diamond wave and record it in Kaizen journal.
    {
        let daemon = DaemonGuard::spawn(&canvas_path, sock.clone(), &log, None);
        let rep = send_command(&sock, "REACT 0,0 until=10 source.x=10").expect("REACT");
        assert!(rep.contains("reactions: 8"), "{rep}");
        assert!(rep.contains("sum=35") && rep.contains("sum=110"), "{rep}");
        daemon.shutdown_and_wait();
    }

    // 2. Auto-extracted deterministic Reactor replay directly from journal!
    let auto_rep = Command::new(taut_bin())
        .args([
            "replay",
            log.to_str().unwrap(),
            "--canvas",
            canvas_path.to_str().unwrap(),
            "--from",
            "1",
        ])
        .output()
        .expect("run auto reactor replay");
    let auto_out = String::from_utf8_lossy(&auto_rep.stdout);
    assert!(auto_rep.status.success(), "{auto_out}");
    assert!(auto_out.contains("replay: pass"), "{auto_out}");
    assert!(auto_out.contains("mode: reactor"), "{auto_out}");
    assert!(auto_out.contains("reactions: 8"), "{auto_out}");
    assert!(auto_out.contains("trace_match: identical"), "{auto_out}");
    assert!(auto_out.contains("host_residue: none"), "{auto_out}");

    // 3. Modified-seed Reactor replay (`source.x=20`):
    //    t=0: left=40, right=25 -> merge sum=65
    //    t=10: left=130, right=70 -> merge sum=200
    let mod_rep = Command::new(taut_bin())
        .args([
            "replay",
            log.to_str().unwrap(),
            "--canvas",
            canvas_path.to_str().unwrap(),
            "--from",
            "1",
            "--react",
            "0,0 until=10 source.x=20",
        ])
        .output()
        .expect("run modified reactor replay");
    let mod_out = String::from_utf8_lossy(&mod_rep.stdout);
    assert!(mod_rep.status.success(), "{mod_out}");
    assert!(mod_out.contains("replay: pass"), "{mod_out}");
    assert!(mod_out.contains("reactions: 8"), "{mod_out}");
    assert!(mod_out.contains("trace_match: diverged"), "{mod_out}");
    assert!(mod_out.contains("detail=a=40+b=25=65, sum=65"), "{mod_out}");
    assert!(mod_out.contains("detail=a=130+b=70=200, sum=200"), "{mod_out}");

    let _ = fs::remove_dir_all(&root);
}
