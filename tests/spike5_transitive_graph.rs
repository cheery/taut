//! End-to-end integration tests for Spike 5:
//! - Multi-hop transitive pull (`entry -> relay -> store`) & transitive GC cascade
//! - Reactor-style topological levels & `GRAPH` introspection
//! - Runtime DAG cycle guard (`c -> a -> b -> c` rejected without refcount deadlock)
//! - Manifest capability pull ACL (`pulls: none` denies unauthorized pulls)

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use taut::control::send_command;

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

fn spawn_daemon(canvas: &Path, sock: &Path) -> DaemonGuard {
    let _ = fs::remove_file(sock);
    let child = Command::new(taut_bin())
        .args([
            "daemon",
            &canvas.to_string_lossy(),
            "--sock",
            &sock.to_string_lossy(),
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
    panic!("daemon failed to bind {}", sock.display());
}

fn poll_status_until(sock: &Path, timeout: Duration, mut pred: impl FnMut(&str) -> bool) -> String {
    let deadline = Instant::now() + timeout;
    let mut last = String::new();
    while Instant::now() < deadline {
        last = send_command(sock, "STATUS").expect("STATUS");
        if pred(&last) {
            return last;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("STATUS condition timed out; last:\n{last}");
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

#[test]
fn three_hop_transitive_pull_graph_and_gc_cascade() {
    let root = std::env::temp_dir().join(format!("taut-spike5-chain-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let state_dir = root.join("store-state");
    let out_file = root.join("entry.txt");
    let sock = root.join("taut.sock");
    let canvas_path = root.join("chain.canvas");
    fs::create_dir_all(&root).unwrap();

    fs::write(
        &canvas_path,
        format!(
            "node: store\ncmd: {} stateful-service\nstate_dir: {}\npulls: none\ncooldown_ms: 150\n\n\
             node: relay\ncmd: {} relay store\npulls: store\ncooldown_ms: 150\n\n\
             node: entry\ncmd: {} client relay hold {}\npulls: relay\npinned: false\nrw_path: {}\n",
            demo_bin(),
            state_dir.display(),
            demo_bin(),
            demo_bin(),
            out_file.display(),
            root.display()
        ),
    )
    .unwrap();

    let daemon = spawn_daemon(&canvas_path, &sock);

    // Pin entry -> transitively pulls relay -> transitively pulls store!
    assert_eq!(send_command(&sock, "PIN entry").unwrap(), "OK pinned entry");

    let reply = wait_for_file(&out_file, Duration::from_secs(3));
    assert!(
        reply.contains("via=") && reply.contains("OK pid=") && reply.contains("count=1"),
        "expected 3-hop reply via relay -> store, got: {reply}"
    );

    // Inspect GRAPH in Reactor topological order: store (0) -> relay (1) -> entry (2).
    let graph = send_command(&sock, "GRAPH").unwrap();
    let store_pos = graph.find("node: store\nlevel: 0").expect("store level 0");
    let relay_pos = graph.find("node: relay\nlevel: 1").expect("relay level 1");
    let entry_pos = graph.find("node: entry\nlevel: 2").expect("entry level 2");
    assert!(store_pos < relay_pos && relay_pos < entry_pos, "{graph}");
    assert!(graph.contains("active_pulls: relay"), "{graph}");
    assert!(graph.contains("active_pulls: store"), "{graph}");
    assert!(graph.contains("gc_reachable: true"), "{graph}");

    // Unpin entry -> entry stops -> relay freezes & stops -> kernel drops relay->store lease -> store freezes & stops!
    assert_eq!(
        send_command(&sock, "UNPIN entry").unwrap(),
        "OK unpinned entry"
    );

    let final_status = poll_status_until(&sock, Duration::from_secs(4), |s| {
        s.contains("node: entry\nstate: stopped")
            && s.contains("node: relay\nstate: stopped")
            && s.contains("node: store\nstate: stopped")
    });
    assert!(final_status.contains("leases: 0"), "{final_status}");

    drop(daemon);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn runtime_cycle_guard_and_manifest_pull_acl() {
    let root = std::env::temp_dir().join(format!("taut-spike5-guards-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let out_cycle = root.join("cycle.txt");
    let out_acl = root.join("acl.txt");
    let sock = root.join("taut.sock");
    let canvas_path = root.join("guards.canvas");
    fs::create_dir_all(&root).unwrap();

    // Part A: Unconstrained 3-node chain (a -> b -> c) where c attempts `PULL a` (cycle!)
    // Part B: Restricted node `restricted` declaring `pulls: none` attempts `PULL b` (ACL deny!)
    fs::write(
        &canvas_path,
        format!(
            "node: c\ncmd: {} relay a\npulls: any\ncooldown_ms: 0\n\n\
             node: b\ncmd: {} relay c\npulls: any\ncooldown_ms: 0\n\n\
             node: a\ncmd: {} probe-client b {} \"forward try-pull a\"\npulls: any\npinned: false\nrw_path: {}\n\n\
             node: restricted\ncmd: {} relay b\npulls: none\ncooldown_ms: 0\n\n\
             node: acl_tester\ncmd: {} probe-client restricted {} \"try-pull b\"\npulls: restricted\npinned: false\nrw_path: {}\n",
            demo_bin(),
            demo_bin(),
            demo_bin(),
            out_cycle.display(),
            root.display(),
            demo_bin(),
            demo_bin(),
            out_acl.display(),
            root.display()
        ),
    )
    .unwrap();

    let daemon = spawn_daemon(&canvas_path, &sock);

    // 1. Trigger a -> b -> c, where c requests `PULL a` -> must be rejected as cycle!
    assert_eq!(send_command(&sock, "PIN a").unwrap(), "OK pinned a");
    let cycle_reply = wait_for_file(&out_cycle, Duration::from_secs(3));
    assert!(
        cycle_reply.contains("DENIED") && cycle_reply.contains("cycle detected: c -> a -> b -> c"),
        "expected cycle rejection 'c -> a -> b -> c', got: {cycle_reply}"
    );

    // Because cycle was rejected, there is no refcount leak: a, b, c all stop cleanly!
    poll_status_until(&sock, Duration::from_secs(3), |s| {
        s.contains("node: a\nstate: stopped")
            && s.contains("node: b\nstate: stopped")
            && s.contains("node: c\nstate: stopped")
    });

    // 2. Trigger acl_tester -> restricted (pulls: none) attempting `PULL b` -> denied by manifest!
    assert_eq!(
        send_command(&sock, "PIN acl_tester").unwrap(),
        "OK pinned acl_tester"
    );
    let acl_reply = wait_for_file(&out_acl, Duration::from_secs(3));
    assert!(
        acl_reply.contains("DENIED") && acl_reply.contains("pull denied by manifest"),
        "expected manifest ACL denial, got: {acl_reply}"
    );

    // Verify both rejections are recorded as PullRejected events in the session log.
    let events = send_command(&sock, "EVENTS").unwrap();
    assert!(events.contains("event: pull_rejected"), "{events}");
    assert!(events.contains("cycle detected: c -> a -> b -> c"), "{events}");
    assert!(events.contains("pull denied by manifest"), "{events}");

    drop(daemon);
    let _ = fs::remove_dir_all(&root);
}
