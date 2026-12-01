//! End-to-end integration tests for Spike 1: Minimal Pull Supervisor (2-Node Proof).
//!
//! Proves on real Linux processes (running under Landlock confinement!) using
//! `AF_UNIX` `SOCK_SEQPACKET` + `SCM_RIGHTS` capability fds + kernel-refcounted lease
//! pipes + `pidfd_open`:
//! 1. Pinning A pulls B on demand; A communicates directly with B.
//! 2. Crashing A with `SIGKILL` closes the lease fd in the kernel -> supervisor detects
//!    loss of demand immediately -> freezes B (hysteresis) -> stops B after cooldown.
//! 3. Re-pulling B before cooldown expires **thaws** the exact same PID of B with its
//!    in-memory state preserved (no cold start).
//! 4. Declarative `unpin("a")` cascades freeze & stop cleanly to pulled dependency B.

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use taut::canvas::{Canvas, NodeSpec, PullPolicy};
use taut::freezer::SignalGroupController;
use taut::linux;
use taut::supervisor::{NodeState, Supervisor, SupervisorEvent};

fn demo_bin() -> String {
    env!("CARGO_BIN_EXE_demo_node").to_string()
}

fn unique_tmp_file(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("taut-spike1-{tag}-{}.txt", std::process::id()));
    let _ = fs::remove_file(&p);
    p
}

fn service_spec(name: &str, cooldown: Duration) -> NodeSpec {
    let mut spec = NodeSpec::new(name, demo_bin());
    spec.args = vec!["service".into()];
    spec.cooldown = cooldown;
    spec
}

fn client_spec(name: &str, target: &str, mode: &str, out_file: &PathBuf, pinned: bool) -> NodeSpec {
    let mut spec = NodeSpec::new(name, demo_bin());
    spec.args = vec![
        "client".into(),
        target.into(),
        mode.into(),
        out_file.to_string_lossy().into_owned(),
    ];
    spec.pinned = pinned;
    spec.pulls = PullPolicy::AllowList(vec![target.into()]);
    spec.rw_paths = vec![std::env::temp_dir()];
    spec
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
fn crash_triggers_kernel_lease_drop_freeze_and_teardown() {
    let out_a = unique_tmp_file("crash-a");

    let mut canvas = Canvas::new();
    canvas.add_node(service_spec("b", Duration::from_millis(200)));
    canvas.add_node(client_spec("a", "b", "hold", &out_a, true));

    let mut sup = Supervisor::new(canvas, SignalGroupController);

    // Before reconcile, nothing runs (pure pull).
    assert_eq!(sup.node_state("a"), Some(NodeState::Stopped));
    assert_eq!(sup.node_state("b"), Some(NodeState::Stopped));

    sup.reconcile_all().expect("reconcile");
    let a_pid = sup.node_state("a").unwrap().pid().expect("a running");

    // Wait until A pulls B and writes B's direct SOCK_SEQPACKET reply.
    let reply = wait_for_file(&mut sup, &out_a, Duration::from_secs(3));
    let b_pid = sup.node_state("b").unwrap().pid().expect("b running");
    assert!(reply.contains(&format!("pid={b_pid}")), "reply was: {reply}");
    assert!(reply.contains("count=1"), "reply was: {reply}");
    assert_eq!(sup.lease_count("b"), Some(1));

    // Simulate abrupt crash of A with SIGKILL — A has zero chance to send any cleanup message!
    linux::send_signal(a_pid as i32, linux::SIGKILL).expect("kill A");

    // Kernel closes A's lease_w fd -> supervisor immediately observes POLLHUP and freezes B.
    let frozen = step_until(&mut sup, Duration::from_secs(2), |s| {
        matches!(s.node_state("b"), Some(NodeState::Frozen { pid, .. }) if pid == b_pid)
            && matches!(s.node_state("a"), Some(NodeState::Stopped))
    });
    assert!(
        frozen,
        "B should freeze immediately after A crashes; state={:?}, events={:?}",
        sup.node_state("b"),
        sup.events()
    );
    assert_eq!(sup.lease_count("b"), Some(0));

    // After cooldown expires (200ms), supervisor thaws+terminates B and reaps it cleanly.
    let stopped = step_until(&mut sup, Duration::from_secs(3), |s| {
        matches!(s.node_state("b"), Some(NodeState::Stopped))
    });
    assert!(
        stopped,
        "B should stop after cooldown; state={:?}, events={:?}",
        sup.node_state("b"),
        sup.events()
    );

    let ev = sup.events();
    assert!(ev.iter().any(|e| matches!(e, SupervisorEvent::PullGranted { from, to, .. } if from == "a" && to == "b")));
    assert!(ev.iter().any(|e| matches!(e, SupervisorEvent::LeaseReleased { from, to, .. } if from == "a" && to == "b")));
    assert!(ev.iter().any(|e| matches!(e, SupervisorEvent::Frozen { node, pid } if node == "b" && *pid == b_pid)));
    assert!(ev.iter().any(|e| matches!(e, SupervisorEvent::Exited { node, pid, .. } if node == "b" && *pid == b_pid)));

    let _ = fs::remove_file(&out_a);
}

#[test]
fn repull_during_cooldown_thaws_same_pid_without_cold_start() {
    let out_a1 = unique_tmp_file("thaw-a1");
    let out_a2 = unique_tmp_file("thaw-a2");

    let mut canvas = Canvas::new();
    canvas.add_node(service_spec("b", Duration::from_millis(800)));
    canvas.add_node(client_spec("a1", "b", "oneshot", &out_a1, true));
    canvas.add_node(client_spec("a2", "b", "oneshot", &out_a2, false));

    let mut sup = Supervisor::new(canvas, SignalGroupController);
    sup.reconcile_all().expect("reconcile");

    let reply1 = wait_for_file(&mut sup, &out_a1, Duration::from_secs(3));
    let b_pid_first = sup.node_state("b").unwrap().pid().expect("b spawned");
    assert!(reply1.contains(&format!("pid={b_pid_first}")), "reply1={reply1}");
    assert!(reply1.contains("count=1"), "reply1={reply1}");

    let frozen = step_until(&mut sup, Duration::from_secs(2), |s| {
        matches!(s.node_state("b"), Some(NodeState::Frozen { pid, .. }) if pid == b_pid_first)
    });
    assert!(frozen, "B should freeze after a1 finishes; state={:?}", sup.node_state("b"));

    // Pin a2 BEFORE B's 800ms cooldown expires -> B must THAW (same PID, count=2)!
    sup.pin("a2").expect("pin a2");
    let reply2 = wait_for_file(&mut sup, &out_a2, Duration::from_secs(3));
    assert!(
        reply2.contains(&format!("pid={b_pid_first}")),
        "expected thawed same pid={b_pid_first}, got reply2={reply2}"
    );
    assert!(
        reply2.contains("count=2"),
        "expected in-memory counter preserved (count=2), got reply2={reply2}"
    );

    let b_spawns = sup
        .events()
        .iter()
        .filter(|e| matches!(e, SupervisorEvent::Spawned { node, .. } if node == "b"))
        .count();
    let b_thaws = sup
        .events()
        .iter()
        .filter(|e| matches!(e, SupervisorEvent::Thawed { node, pid } if node == "b" && *pid == b_pid_first))
        .count();
    assert_eq!(b_spawns, 1, "B must NOT cold-start a second time");
    assert_eq!(b_thaws, 1, "B must thaw once");

    let stopped = step_until(&mut sup, Duration::from_secs(3), |s| {
        matches!(s.node_state("b"), Some(NodeState::Stopped))
            && matches!(s.node_state("a2"), Some(NodeState::Stopped))
    });
    assert!(stopped, "all nodes should stop after final cooldown");

    let _ = fs::remove_file(&out_a1);
    let _ = fs::remove_file(&out_a2);
}

#[test]
fn unpinning_root_cascades_freeze_and_stop_to_pulled_dependency() {
    let out_a = unique_tmp_file("unpin-a");

    let mut canvas = Canvas::new();
    canvas.add_node(service_spec("b", Duration::from_millis(150)));
    canvas.add_node(client_spec("a", "b", "hold", &out_a, true));

    let mut sup = Supervisor::new(canvas, SignalGroupController);
    sup.reconcile_all().expect("reconcile");
    let _reply = wait_for_file(&mut sup, &out_a, Duration::from_secs(3));
    let b_pid = sup.node_state("b").unwrap().pid().expect("b running");

    sup.unpin("a").expect("unpin a");

    let frozen = step_until(&mut sup, Duration::from_secs(2), |s| {
        matches!(s.node_state("b"), Some(NodeState::Frozen { pid, .. }) if pid == b_pid)
    });
    assert!(frozen, "B should freeze after A is unpinned; state={:?}", sup.node_state("b"));

    let all_stopped = step_until(&mut sup, Duration::from_secs(3), |s| !s.is_any_active());
    assert!(all_stopped, "all nodes should stop cleanly after cooldown");

    let _ = fs::remove_file(&out_a);
}
