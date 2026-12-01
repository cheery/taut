//! End-to-end integration tests for Spike 4: Kaizen Event Journal & Transactional State Snapshots.
//!
//! Spawns a real `taut daemon` with `--log` and `--snapshots` and proves:
//! 1. `TX_BEGIN` takes a freeze-consistent baseline snapshot and enforces WIP=1 per node.
//! 2. `TX_ROLLBACK` stops stale RAM state and atomically restores `state_dir` so replaying
//!    a step starts from the exact pre-transaction state.
//! 3. `TX_COMMIT` records a post-commit snapshot; `RESTORE <snap_id>` enables full Kaizen
//!    time-travel to any earlier snapshot.
//! 4. Every event is flushed as timestamped plain-text cards into the persistent Kaizen journal.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use taut::control::send_command;
use taut::journal::Journal;

fn taut_bin() -> String {
    env!("CARGO_BIN_EXE_taut").to_string()
}

fn demo_bin() -> String {
    env!("CARGO_BIN_EXE_demo_node").to_string()
}

struct DaemonGuard {
    child: Child,
    sock: PathBuf,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = send_command(&self.sock, "SHUTDOWN");
        let _ = self.child.wait();
        let _ = fs::remove_file(&self.sock);
    }
}

fn spawn_daemon(canvas: &Path, sock: &Path, log: &Path, snaps: &Path) -> DaemonGuard {
    let _ = fs::remove_file(sock);
    let child = Command::new(taut_bin())
        .args([
            "daemon",
            &canvas.to_string_lossy(),
            "--sock",
            &sock.to_string_lossy(),
            "--log",
            &log.to_string_lossy(),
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
    panic!("daemon did not start");
}

fn wait_for_file(path: &Path, timeout: Duration) -> String {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if path.exists() && fs::metadata(path).map(|m| m.len() > 0).unwrap_or(false) {
            return fs::read_to_string(path).unwrap();
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("timed out waiting for {}", path.display());
}

fn extract_field<'a>(card: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key}: ");
    card.lines()
        .find_map(|l| l.strip_prefix(&prefix).map(str::trim))
}

#[test]
fn transactional_rollback_commit_and_kaizen_time_travel() {
    let root = std::env::temp_dir().join(format!("taut-spike4-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let state_dir = root.join("store-state");
    let snap_dir = root.join("snapshots");
    let out_dir = root.join("out");
    let sock = root.join("taut.sock");
    let log_file = root.join("kaizen.log");
    let canvas_path = root.join("tx.canvas");

    fs::create_dir_all(&out_dir).unwrap();

    // 5 independent oneshot probe nodes so we can trigger 5 distinct steps on demand.
    let mut canvas_src = format!(
        "node: store\ncmd: {} stateful-service\nstate_dir: {}\ncooldown_ms: 5000\n\n",
        demo_bin(),
        state_dir.display()
    );
    for i in 1..=5 {
        let out_file = out_dir.join(format!("step{i}.txt"));
        canvas_src.push_str(&format!(
            "node: step{i}\ncmd: {} probe-client store {} inc\npulls: store\npinned: false\nrw_path: {}\n\n",
            demo_bin(),
            out_file.display(),
            out_dir.display()
        ));
    }
    fs::write(&canvas_path, canvas_src).unwrap();

    let mut daemon = spawn_daemon(&canvas_path, &sock, &log_file, &snap_dir);

    // 1. Run step1 -> counter becomes 1.
    assert_eq!(send_command(&sock, "PIN step1").unwrap(), "OK pinned step1");
    let r1 = wait_for_file(&out_dir.join("step1.txt"), Duration::from_secs(3));
    assert!(r1.contains("count=1"), "step1 expected count=1, got: {r1}");

    // Take a named Kaizen snapshot at count=1.
    let snap_rep = send_command(&sock, "SNAPSHOT store at_one").unwrap();
    assert!(snap_rep.starts_with("OK snapshot"), "{snap_rep}");
    let snap_at_one = extract_field(&snap_rep, "snap_id")
        .expect("snap_id")
        .to_string();

    // 2. Begin transaction -> WIP=1 guard rejects overlapping second TX_BEGIN.
    let tx1_rep = send_command(&sock, "TX_BEGIN store").unwrap();
    assert!(tx1_rep.starts_with("OK tx_begin"), "{tx1_rep}");
    let dup_rep = send_command(&sock, "TX_BEGIN store").unwrap();
    assert!(
        dup_rep.starts_with("ERR ") && dup_rep.contains("already has active tx"),
        "expected WIP=1 tx guard, got: {dup_rep}"
    );

    // STATUS reflects active tx.
    let status = send_command(&sock, "STATUS").unwrap();
    assert!(status.contains("tx: 1 (base="), "{status}");

    // Mutate store inside tx1: step2 pushes counter to 2.
    assert_eq!(send_command(&sock, "PIN step2").unwrap(), "OK pinned step2");
    let r2 = wait_for_file(&out_dir.join("step2.txt"), Duration::from_secs(3));
    assert!(r2.contains("count=2"), "step2 expected count=2, got: {r2}");

    // 3. Roll back tx1! Store must stop stale RAM and revert state_dir back to count=1.
    let rb_rep = send_command(&sock, "TX_ROLLBACK store").unwrap();
    assert!(rb_rep.starts_with("OK tx_rollback"), "{rb_rep}");
    assert_eq!(
        fs::read_to_string(state_dir.join("counter.txt"))
            .unwrap()
            .trim(),
        "1"
    );

    // Replay: step3 pulls store -> must observe count=2 (incrementing from rolled-back 1, NOT 3!).
    assert_eq!(send_command(&sock, "PIN step3").unwrap(), "OK pinned step3");
    let r3 = wait_for_file(&out_dir.join("step3.txt"), Duration::from_secs(3));
    assert!(
        r3.contains("count=2"),
        "after rollback, step3 must see count=2 (not 3), got: {r3}"
    );

    // 4. Begin tx2, mutate via step4 (count=3), and COMMIT.
    let tx2_rep = send_command(&sock, "TX_BEGIN store").unwrap();
    assert!(tx2_rep.starts_with("OK tx_begin"), "{tx2_rep}");
    assert_eq!(send_command(&sock, "PIN step4").unwrap(), "OK pinned step4");
    let r4 = wait_for_file(&out_dir.join("step4.txt"), Duration::from_secs(3));
    assert!(r4.contains("count=3"), "step4 expected count=3, got: {r4}");

    let commit_rep = send_command(&sock, "TX_COMMIT store").unwrap();
    assert!(commit_rep.starts_with("OK tx_commit"), "{commit_rep}");

    // Verify SNAPSHOTS lists all snapshots (at_one, tx1-base, tx2-base, tx2-commit).
    let snaps_list = send_command(&sock, "SNAPSHOTS store").unwrap();
    assert!(snaps_list.contains(&snap_at_one), "{snaps_list}");
    assert!(snaps_list.contains("tx2-commit"), "{snaps_list}");

    // 5. Kaizen time-travel: RESTORE back to `snap_at_one` (count=1) -> step5 sees count=2!
    let res_rep = send_command(&sock, &format!("RESTORE store {snap_at_one}")).unwrap();
    assert!(res_rep.starts_with("OK restored store"), "{res_rep}");

    assert_eq!(send_command(&sock, "PIN step5").unwrap(), "OK pinned step5");
    let r5 = wait_for_file(&out_dir.join("step5.txt"), Duration::from_secs(3));
    assert!(
        r5.contains("count=2"),
        "after time-travel restore to count=1, step5 must see count=2, got: {r5}"
    );

    // 6. Clean shutdown & verify persistent Kaizen event journal on disk.
    assert_eq!(send_command(&sock, "SHUTDOWN").unwrap(), "OK shutting down");
    let exit_status = daemon.child.wait().unwrap();
    assert!(exit_status.success());

    let cards = Journal::read_cards(&log_file).expect("read kaizen journal");
    let all_log = cards.join("\n---\n");
    assert!(all_log.contains("event: snapshot_created"), "{all_log}");
    assert!(all_log.contains("event: tx_started"), "{all_log}");
    assert!(all_log.contains("event: tx_rolled_back"), "{all_log}");
    assert!(all_log.contains("event: tx_committed"), "{all_log}");
    assert!(all_log.contains("event: state_restored"), "{all_log}");
    assert!(all_log.contains("t_ms: "), "{all_log}");

    let _ = fs::remove_dir_all(&root);
}
