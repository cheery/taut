//! End-to-end integration tests for Spike 2: Landlock Confinement & Explicit State Handles.
//!
//! Proves kernel-enforced Poka-Yoke boundaries (ADR 0002) on real Linux processes:
//! 1. A Local-Stateful component receives its explicit `TAUT_STATE_DIR` and persists state
//!    durably across freeze/thaw AND full stop + cold restart (new PID, preserved counter).
//! 2. Attempting to write outside `TAUT_STATE_DIR` fails at the kernel boundary with `EACCES` (13).
//! 3. Attempting to read another node's private state fails with `EACCES` (13).
//! 4. Attempting an undeclared TCP connection fails with `EACCES` (13) (Landlock ABI >= 4).

use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use taut::canvas::{Canvas, NodeSpec, PullPolicy, SandboxMode};
use taut::freezer::SignalGroupController;
use taut::supervisor::{NodeState, Supervisor, SupervisorEvent};

const EACCES: i32 = 13;

fn demo_bin() -> String {
    env!("CARGO_BIN_EXE_demo_node").to_string()
}

fn step_until<F>(sup: &mut Supervisor<SignalGroupController>, timeout: Duration, mut pred: F) -> bool
where
    F: FnMut(&Supervisor<SignalGroupController>) -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred(sup) {
            return true;
        }
        sup.step(Duration::from_millis(15)).expect("supervisor step");
    }
    pred(sup)
}

fn wait_for_file(sup: &mut Supervisor<SignalGroupController>, path: &PathBuf, timeout: Duration) -> String {
    let ok = step_until(sup, timeout, |_| {
        path.exists() && fs::metadata(path).map(|m| m.len() > 0).unwrap_or(false)
    });
    assert!(ok, "timed out waiting for {}", path.display());
    fs::read_to_string(path).expect("read reply file")
}

#[test]
fn landlock_enforces_explicit_state_boundary_and_persists_across_cold_restart() {
    let root = std::env::temp_dir().join(format!("taut-spike2-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let state_store = root.join("store-state");
    let other_secret_dir = root.join("other-node-state");
    let escape_dir = root.join("forbidden-write-dir");
    let client_out_dir = root.join("client-out");

    fs::create_dir_all(&other_secret_dir).unwrap();
    fs::create_dir_all(&escape_dir).unwrap();
    fs::create_dir_all(&client_out_dir).unwrap();

    let secret_file = other_secret_dir.join("secret.txt");
    fs::write(&secret_file, "top-secret-other-node-data\n").unwrap();
    let escape_target = escape_dir.join("escaped.txt");

    // Bind a local loopback TCP port in the test process to prove Landlock blocks TCP connect
    // with EACCES (not ECONNREFUSED!).
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let tcp_addr = listener.local_addr().unwrap();

    let out1 = client_out_dir.join("probe1.txt");
    let out2 = client_out_dir.join("probe2.txt");

    let mut store = NodeSpec::new("store", demo_bin());
    store.args = vec!["stateful-service".into()];
    store.state_dir = Some(state_store.clone());
    store.cooldown = Duration::from_millis(120);
    store.sandbox = SandboxMode::Landlock;
    store.allow_tcp = false;

    let mut probe1 = NodeSpec::new("probe1", demo_bin());
    probe1.args = vec![
        "probe-client".into(),
        "store".into(),
        out1.to_string_lossy().into_owned(),
        "inc".into(),
        format!("try-write {}", escape_target.display()),
        format!("try-read {}", secret_file.display()),
        format!("try-tcp {tcp_addr}"),
    ];
    probe1.pinned = true;
    probe1.pulls = PullPolicy::AllowList(vec!["store".into()]);
    probe1.rw_paths = vec![client_out_dir.clone()];

    let mut probe2 = NodeSpec::new("probe2", demo_bin());
    probe2.args = vec![
        "probe-client".into(),
        "store".into(),
        out2.to_string_lossy().into_owned(),
        "inc".into(),
    ];
    probe2.pinned = false;
    probe2.pulls = PullPolicy::AllowList(vec!["store".into()]);
    probe2.rw_paths = vec![client_out_dir.clone()];

    let mut canvas = Canvas::new();
    canvas.add_node(store);
    canvas.add_node(probe1);
    canvas.add_node(probe2);

    let mut sup = Supervisor::new(canvas, SignalGroupController);
    sup.reconcile_all().expect("reconcile");

    // 1. Run probe1: increments state to 1 and tests all three escape attempts.
    let res1 = wait_for_file(&mut sup, &out1, Duration::from_secs(3));
    let lines1: Vec<&str> = res1.lines().collect();
    assert_eq!(lines1.len(), 4, "unexpected probe1 output:\n{res1}");

    let first_store_pid = sup
        .events()
        .iter()
        .find_map(|e| match e {
            SupervisorEvent::Spawned { node, pid } if node == "store" => Some(*pid),
            _ => None,
        })
        .expect("store should have spawned");

    // Authorized write to TAUT_STATE_DIR succeeded!
    assert!(
        lines1[0].starts_with(&format!("OK pid={first_store_pid} count=1 ")),
        "expected OK count=1, got: {}",
        lines1[0]
    );
    // Unauthorized write outside TAUT_STATE_DIR blocked by Landlock with EACCES!
    assert_eq!(
        lines1[1],
        format!("DENIED errno={EACCES}"),
        "escape write must fail with EACCES, got: {}",
        lines1[1]
    );
    assert!(!escape_target.exists(), "escape file must not exist");

    // Unauthorized read of another node's state dir blocked by Landlock with EACCES!
    assert_eq!(
        lines1[2],
        format!("DENIED errno={EACCES}"),
        "cross-node read must fail with EACCES, got: {}",
        lines1[2]
    );

    // Undeclared TCP connect blocked by Landlock with EACCES!
    assert_eq!(
        lines1[3],
        format!("DENIED errno={EACCES}"),
        "undeclared TCP connect must fail with EACCES, got: {}",
        lines1[3]
    );

    // Verify Confined event was emitted for store with its canonical state_dir.
    assert!(sup.events().iter().any(|e| matches!(
        e,
        SupervisorEvent::Confined { node, pid, state_dir: Some(_) }
        if node == "store" && *pid == first_store_pid
    )));

    // 2. Let store freeze and fully STOP (cooldown 120ms expires -> process completely gone).
    let fully_stopped = step_until(&mut sup, Duration::from_secs(3), |s| !s.is_any_active());
    assert!(
        fully_stopped,
        "store should stop completely after cooldown; state={:?}",
        sup.node_state("store")
    );
    assert_eq!(
        fs::read_to_string(state_store.join("counter.txt"))
            .unwrap()
            .trim(),
        "1"
    );

    // 3. Pin probe2 -> cold-restarts store (brand-new PID!) -> re-attaches to explicit state_dir!
    sup.pin("probe2").expect("pin probe2");
    let res2 = wait_for_file(&mut sup, &out2, Duration::from_secs(3));
    let line2 = res2.trim();

    let second_store_pid = sup
        .events()
        .iter()
        .rev()
        .find_map(|e| match e {
            SupervisorEvent::Spawned { node, pid } if node == "store" => Some(*pid),
            _ => None,
        })
        .expect("store should cold-restart");
    assert_ne!(
        first_store_pid, second_store_pid,
        "store must be a fresh cold-started process"
    );
    assert!(
        line2.starts_with(&format!("OK pid={second_store_pid} count=2 ")),
        "state must persist across cold restart (count=2), got: {line2}"
    );

    // Clean shutdown.
    let done = step_until(&mut sup, Duration::from_secs(3), |s| !s.is_any_active());
    assert!(done);
    assert_eq!(sup.node_state("store"), Some(NodeState::Stopped));

    drop(listener);
    let _ = fs::remove_dir_all(&root);
}
