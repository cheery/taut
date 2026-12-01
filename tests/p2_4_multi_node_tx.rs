//! End-to-end integration tests for P2.4: Multi-Node Atomic Transactions (Subgraph TX).
//!
//! Proves on a live `taut daemon` with two cooperating Local-Stateful services (`ledger` and
//! `audit`) reachable from a `coordinator` node (`pulls: ledger, audit`):
//! 1. `TX_BEGIN_SUBGRAPH coordinator` discovers BOTH `ledger` and `audit`, freezes them together
//!    for a globally consistent baseline cut, and rejects overlapping `TX_BEGIN ledger`.
//! 2. Mutating BOTH `ledger` and `audit`, then calling `TX_ROLLBACK <tx_id>`, atomically
//!    stops and restores BOTH services back to their pre-transaction baseline (`count=1`).
//! 3. `TX_COMMIT <tx_id>` commits BOTH services with matching `tx_id` logged in the Kaizen journal.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use taut::control::{pull_external, send_command};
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
    panic!("daemon failed to start");
}

fn call_inc(sock: &Path, node: &str) -> String {
    let h = pull_external(sock, node).expect("pull node");
    h.send_card("inc").unwrap();
    h.recv_card().unwrap().unwrap()
}

#[test]
fn subgraph_transaction_rolls_back_and_commits_multiple_stateful_nodes_atomically() {
    let root = std::env::temp_dir().join(format!("taut-p2-4-subtx-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let ledger_dir = root.join("ledger-state");
    let audit_dir = root.join("audit-state");
    let snaps = root.join("snaps");
    let log = root.join("kaizen.log");
    let sock = root.join("taut.sock");
    let canvas_path = root.join("subgraph.canvas");
    fs::create_dir_all(&root).unwrap();

    fs::write(
        &canvas_path,
        format!(
            "node: ledger\ncmd: {} stateful-service\nstate_dir: {}\npulls: none\ncooldown_ms: 2000\n\n\
             node: audit\ncmd: {} stateful-service\nstate_dir: {}\npulls: none\ncooldown_ms: 2000\n\n\
             node: coordinator\ncmd: {} relay ledger\npulls: ledger, audit\npinned: false\n",
            demo_bin(),
            ledger_dir.display(),
            demo_bin(),
            audit_dir.display(),
            demo_bin()
        ),
    )
    .unwrap();

    let mut daemon = spawn_daemon(&canvas_path, &sock, &log, &snaps);

    // 1. Seed baseline state: both ledger and audit at count=1.
    assert!(call_inc(&sock, "ledger").contains("count=1"));
    assert!(call_inc(&sock, "audit").contains("count=1"));

    // 2. Start a single coordinated transaction covering coordinator's entire stateful subgraph!
    let tx1 = send_command(&sock, "TX_BEGIN_SUBGRAPH coordinator").unwrap();
    assert!(tx1.starts_with("OK tx_begin"), "{tx1}");
    assert!(tx1.contains("tx_id: 1"), "{tx1}");
    assert!(tx1.contains("nodes: audit, ledger"), "{tx1}");

    // Disjointness guard: cannot start a second overlapping tx on `ledger`!
    let overlap = send_command(&sock, "TX_BEGIN ledger").unwrap();
    assert!(
        overlap.starts_with("ERR ") && overlap.contains("already has active tx 1"),
        "{overlap}"
    );

    // STATUS shows tx 1 on BOTH nodes.
    let status = send_command(&sock, "STATUS").unwrap();
    assert_eq!(status.matches("tx: 1 (base=").count(), 2, "{status}");

    // 3. Mutate BOTH ledger (count=2) and audit (count=2), then roll back by tx_id `1`!
    assert!(call_inc(&sock, "ledger").contains("count=2"));
    assert!(call_inc(&sock, "audit").contains("count=2"));

    let rb = send_command(&sock, "TX_ROLLBACK 1").unwrap();
    assert!(rb.starts_with("OK tx_rollback"), "{rb}");
    assert!(rb.contains("nodes: audit, ledger"), "{rb}");

    // Both state_dirs reverted to 1, and next inc on BOTH produces count=2 (NOT 3)!
    assert_eq!(fs::read_to_string(ledger_dir.join("counter.txt")).unwrap().trim(), "1");
    assert_eq!(fs::read_to_string(audit_dir.join("counter.txt")).unwrap().trim(), "1");
    assert!(call_inc(&sock, "ledger").contains("count=2"));
    assert!(call_inc(&sock, "audit").contains("count=2"));

    // 4. Start explicit multi-node tx2 (`TX_BEGIN ledger audit`), mutate both to 3, and COMMIT by member name!
    let tx2 = send_command(&sock, "TX_BEGIN ledger audit").unwrap();
    assert!(tx2.starts_with("OK tx_begin") && tx2.contains("tx_id: 2"), "{tx2}");
    assert!(call_inc(&sock, "ledger").contains("count=3"));
    assert!(call_inc(&sock, "audit").contains("count=3"));

    let commit = send_command(&sock, "TX_COMMIT ledger").unwrap();
    assert!(commit.starts_with("OK tx_commit") && commit.contains("tx_id: 2"), "{commit}");
    assert!(commit.contains("nodes: audit, ledger"), "{commit}");

    // Clean shutdown and verify Kaizen journal logged matched group tx_ids for both nodes.
    assert_eq!(send_command(&sock, "SHUTDOWN").unwrap(), "OK shutting down");
    assert!(daemon.child.wait().unwrap().success());

    let cards = Journal::read_cards(&log).expect("read journal");
    let joined = cards.join("\n---\n");
    assert!(joined.contains("event: tx_rolled_back\nnode: audit\ntx_id: 1"), "{joined}");
    assert!(joined.contains("event: tx_rolled_back\nnode: ledger\ntx_id: 1"), "{joined}");
    assert!(joined.contains("event: tx_committed\nnode: audit\ntx_id: 2"), "{joined}");
    assert!(joined.contains("event: tx_committed\nnode: ledger\ntx_id: 2"), "{joined}");

    let _ = fs::remove_dir_all(&root);
}
