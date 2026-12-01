//! End-to-end tests for P2.1: Rootless cgroup v2 Resource Budgets & OOM -> Andon.
//!
//! Uses a simulated cgroup v2 hierarchy paired with real child processes to verify:
//! 1. Supervisor applies `memory.max`, `pids.max`, `cpu.max` on attach and exposes them +
//!    `memory_current` in `STATUS`.
//! 2. When a budgeted node exits and `memory.events` reports `oom_kill 1`, Supervisor emits
//!    `SupervisorEvent::OomKilled` AND automatically pulls the Andon cord, freezing sibling
//!    running nodes in place until `clear_andon()`.

use std::fs;
use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use taut::canvas::{Canvas, NodeSpec, ResourceLimits};
use taut::freezer::{CgroupV2Controller, ProcessController, SignalGroupController};
use taut::supervisor::{NodeState, Supervisor, SupervisorEvent};

fn demo_bin() -> String {
    env!("CARGO_BIN_EXE_demo_node").to_string()
}

/// Hybrid test controller: writes real cgroup v2 control files into a temp dir (testing
/// `CgroupV2Controller` exact I/O + `memory.events` + `memory.current`) while delegating
/// actual freeze/thaw/kill signals to `SignalGroupController` inside the sandbox.
struct HybridCgroupTestController {
    cg: CgroupV2Controller,
    sig: SignalGroupController,
    root: PathBuf,
}

impl HybridCgroupTestController {
    fn new(root: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&root)?;
        fs::write(root.join("cgroup.controllers"), "cpu memory pids\n")?;
        let cg = CgroupV2Controller::new(&root)?;
        Ok(Self {
            cg,
            sig: SignalGroupController,
            root,
        })
    }

    fn simulate_oom_event(&self, node: &str) {
        let dir = self.root.join(format!("taut-{node}"));
        fs::write(
            dir.join("memory.events"),
            "low 0\nhigh 0\nmax 10\noom 1\noom_kill 1\noom_group_kill 0\n",
        )
        .unwrap();
    }

    fn simulate_memory_current(&self, node: &str, bytes: u64) {
        let dir = self.root.join(format!("taut-{node}"));
        fs::write(dir.join("memory.current"), format!("{bytes}\n")).unwrap();
    }
}

impl ProcessController for HybridCgroupTestController {
    fn attach(&mut self, node: &str, pid: u32, limits: &ResourceLimits) -> io::Result<()> {
        self.cg.attach(node, pid, limits)?;
        self.sig.attach(node, pid, limits)
    }
    fn freeze(&mut self, node: &str, pid: u32) -> io::Result<()> {
        let _ = self.cg.freeze(node, pid);
        self.sig.freeze(node, pid)
    }
    fn thaw(&mut self, node: &str, pid: u32) -> io::Result<()> {
        let _ = self.cg.thaw(node, pid);
        self.sig.thaw(node, pid)
    }
    fn terminate(&mut self, node: &str, pid: u32) -> io::Result<()> {
        self.sig.terminate(node, pid)
    }
    fn kill(&mut self, node: &str, pid: u32) -> io::Result<()> {
        let _ = self.cg.kill(node, pid);
        self.sig.kill(node, pid)
    }
    fn cleanup(&mut self, node: &str) -> io::Result<()> {
        let _ = fs::remove_dir_all(self.root.join(format!("taut-{node}")));
        Ok(())
    }
    fn backend_name(&self) -> &'static str {
        "cgroup-v2-hybrid-test"
    }
    fn check_oom_killed(&self, node: &str) -> bool {
        self.cg.check_oom_killed(node)
    }
    fn memory_current(&self, node: &str) -> Option<u64> {
        self.cg.memory_current(node)
    }
}

#[test]
fn cgroup_budgets_written_and_oom_event_triggers_andon_halt() {
    let root = std::env::temp_dir().join(format!("taut-p2-1-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let cg_root = root.join("cg");
    let state_dir = root.join("store-state");

    let mut store = NodeSpec::new("store", demo_bin());
    store.args = vec!["stateful-service".into()];
    store.state_dir = Some(state_dir);
    store.pinned = true;
    store.limits = ResourceLimits {
        memory_max: Some(64 * 1024 * 1024),
        pids_max: Some(16),
        cpu_max: Some((50_000, 100_000)),
    };

    // Note: `hog` does NOT set `andon_on_crash` — OOM kill alone must trigger Andon!
    let mut hog = NodeSpec::new("hog", demo_bin());
    hog.args = vec!["crash".into(), "137".into()];
    hog.pinned = false;
    hog.limits = ResourceLimits {
        memory_max: Some(16 * 1024 * 1024),
        pids_max: Some(8),
        cpu_max: None,
    };

    let mut canvas = Canvas::new();
    canvas.add_node(store);
    canvas.add_node(hog);

    let ctl = HybridCgroupTestController::new(cg_root.clone()).expect("hybrid ctl");
    let mut sup = Supervisor::new(canvas, ctl);
    sup.reconcile_all().expect("reconcile");

    // Verify cgroup v2 control files were written for `store`.
    let store_cg = cg_root.join("taut-store");
    assert_eq!(
        fs::read_to_string(store_cg.join("memory.max")).unwrap(),
        "67108864\n"
    );
    assert_eq!(fs::read_to_string(store_cg.join("pids.max")).unwrap(), "16\n");
    assert_eq!(
        fs::read_to_string(store_cg.join("cpu.max")).unwrap(),
        "50000 100000\n"
    );

    // Simulate live memory.current and verify STATUS exposes budgets + current memory.
    let status_helper = HybridCgroupTestController::new(cg_root.clone()).unwrap();
    status_helper.simulate_memory_current("store", 2_097_152);
    let status = sup.format_status_cards();
    assert!(status.contains("memory_max: 67108864"), "{status}");
    assert!(status.contains("memory_current: 2097152"), "{status}");
    assert!(status.contains("pids_max: 16"), "{status}");
    assert!(status.contains("cpu_max: 50000 100000"), "{status}");

    // Pin `hog`, mark its cgroup `memory.events` with `oom_kill 1`, and step until reaped!
    sup.pin("hog").expect("pin hog");
    status_helper.simulate_oom_event("hog");

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && sup.andon_state().is_none() {
        sup.step(Duration::from_millis(15)).expect("step");
    }

    // 1. OomKilled event recorded with exact memory_max!
    assert!(sup.events().iter().any(|e| matches!(
        e,
        SupervisorEvent::OomKilled { node, memory_max: Some(16_777_216), .. } if node == "hog"
    )));

    // 2. Andon cord pulled automatically with OOM reason, freezing sibling `store` in place!
    let andon = sup.andon_state().expect("andon should be active after OOM");
    assert_eq!(andon.source, "hog");
    assert!(andon.reason.contains("OOM kill"), "{}", andon.reason);
    assert!(matches!(sup.node_state("store"), Some(NodeState::Frozen { .. })));

    // 3. Clearing Andon thaws `store` back to Running!
    let resumed = sup.clear_andon().expect("clear andon");
    assert_eq!(resumed, vec!["store"]);
    assert!(matches!(sup.node_state("store"), Some(NodeState::Running { .. })));

    sup.shutdown_all().expect("shutdown");
    let _ = fs::remove_dir_all(&root);
}
