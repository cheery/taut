//! Pull-based Canvas Supervisor.
//!
//! Single-threaded, deterministic `poll()` event loop managing:
//! - Declarative root pins (`pinned: true`)
//! - Transitive capability pulls (`PULL <target>` -> `SOCK_SEQPACKET` + kernel lease pipe)
//! - Hysteresis freeze/thaw (`cgroup.freeze` or explicit signal fallback)
//! - Graceful teardown + `pidfd_open` reaping (zero zombies)

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::canvas::{Canvas, NodeSpec, SandboxMode, Wire};
use crate::card::{Card, LogicalTag};
use crate::client::{TAUT_CTRL_FD_ENV, TAUT_STATE_DIR_ENV};
use crate::control::{ControlServer, format_event_card};
use crate::freezer::ProcessController;
use crate::journal::Journal;
use crate::landlock::{self, LandlockPolicy};
use crate::linux::{self, POLLERR, POLLHUP, POLLIN, POLLNVAL, PollFd};
use crate::snapshot::{SnapshotMeta, SnapshotStore};

const GRACEFUL_STOP_TIMEOUT: Duration = Duration::from_millis(300);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeState {
    Stopped,
    Running { pid: u32 },
    Frozen { pid: u32, freeze_until: Instant },
    Stopping { pid: u32, kill_at: Instant },
}

impl NodeState {
    pub fn pid(&self) -> Option<u32> {
        match *self {
            NodeState::Stopped => None,
            NodeState::Running { pid }
            | NodeState::Frozen { pid, .. }
            | NodeState::Stopping { pid, .. } => Some(pid),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SupervisorEvent {
    Spawned { node: String, pid: u32 },
    Confined { node: String, pid: u32, state_dir: Option<PathBuf> },
    PullGranted { from: String, to: String, lease_id: u64 },
    PullRejected { from: String, to: String, reason: String },
    LeaseReleased { from: String, to: String, lease_id: u64 },
    Frozen { node: String, pid: u32 },
    Thawed { node: String, pid: u32 },
    Stopping { node: String, pid: u32 },
    Killed { node: String, pid: u32 },
    Exited { node: String, pid: u32, status: i32 },
    SnapshotCreated { node: String, snap_id: String, label: String },
    StateRestored { node: String, snap_id: String },
    TxStarted { node: String, tx_id: u64, base_snap: String },
    TxCommitted { node: String, tx_id: u64, commit_snap: String },
    TxRolledBack { node: String, tx_id: u64, restored_snap: String },
    AndonPulled { source: String, reason: String, frozen_nodes: Vec<String> },
    AndonCleared { resumed_nodes: Vec<String> },
    WipLimitHit { node: String, current: usize, limit: usize },
    OomKilled { node: String, pid: u32, memory_max: Option<u64> },
    ReactorReaction {
        tag: LogicalTag,
        level: usize,
        node: String,
        inputs: String,
        outputs: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReactionRecord {
    pub tag: LogicalTag,
    pub level: usize,
    pub node: String,
    pub inputs: BTreeMap<String, String>,
    pub outputs: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndonState {
    pub source: String,
    pub reason: String,
    pub frozen_nodes: Vec<String>,
}

#[derive(Debug, Clone)]
struct ActiveGroupTx {
    id: u64,
    base_snaps: BTreeMap<String, String>,
}

struct Lease {
    id: u64,
    from: String,
    read_fd: OwnedFd,
}

struct NodeRuntime {
    spec: NodeSpec,
    pinned: bool,
    state: NodeState,
    ctrl_fd: Option<OwnedFd>,
    pidfd: Option<OwnedFd>,
    inbound_leases: Vec<Lease>,
    andon_frozen: bool,
}

impl NodeRuntime {
    fn has_demand(&self) -> bool {
        self.pinned || !self.inbound_leases.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReloadSummary {
    pub added: usize,
    pub updated: usize,
    pub removed: usize,
}

#[derive(Clone, Copy)]
enum PollTag {
    Control(usize),
    Pidfd(usize),
    Lease(usize, u64),
    ControlListener,
    ControlClient(u64),
    Watcher(u64),
}

pub struct Supervisor<C: ProcessController> {
    nodes: Vec<NodeRuntime>,
    index: BTreeMap<String, usize>,
    controller: C,
    next_lease_id: u64,
    next_tx_id: u64,
    events: Vec<SupervisorEvent>,
    control: Option<ControlServer>,
    journal: Option<Journal>,
    snapshots: Option<SnapshotStore>,
    active_txs: BTreeMap<u64, ActiveGroupTx>,
    andon: Option<AndonState>,
    wip_limit: Option<usize>,
    wires: Vec<Wire>,
}

impl<C: ProcessController> Supervisor<C> {
    pub fn new(canvas: Canvas, controller: C) -> Self {
        let wip_limit = canvas.max_pinned;
        let wires = canvas.wires;
        let mut nodes = Vec::with_capacity(canvas.nodes.len());
        let mut index = BTreeMap::new();
        for (i, (name, spec)) in canvas.nodes.into_iter().enumerate() {
            let pinned = spec.pinned;
            index.insert(name, i);
            nodes.push(NodeRuntime {
                spec,
                pinned,
                state: NodeState::Stopped,
                ctrl_fd: None,
                pidfd: None,
                inbound_leases: Vec::new(),
                andon_frozen: false,
            });
        }
        Self {
            nodes,
            index,
            controller,
            next_lease_id: 1,
            next_tx_id: 1,
            events: Vec::new(),
            control: None,
            journal: None,
            snapshots: None,
            active_txs: BTreeMap::new(),
            andon: None,
            wip_limit,
            wires,
        }
    }

    pub fn pinned_count(&self) -> usize {
        self.nodes.iter().filter(|n| n.pinned).count()
    }

    pub fn wip_limit(&self) -> Option<usize> {
        self.wip_limit
    }

    pub fn set_wip_limit(&mut self, limit: Option<usize>) {
        self.wip_limit = limit;
    }

    pub fn andon_state(&self) -> Option<&AndonState> {
        self.andon.as_ref()
    }

    /// Pull the Andon cord: immediately freeze every running node in place and gate new work
    /// until a human/operator inspects and runs `clear_andon()`.
    pub fn pull_andon(&mut self, source: &str, reason: &str) -> io::Result<()> {
        if self.andon.is_some() {
            return Ok(());
        }
        let mut frozen_nodes = Vec::new();
        let hold_until = Instant::now() + Duration::from_secs(86_400);
        for node in &mut self.nodes {
            if let NodeState::Running { pid } = node.state {
                let name = node.spec.name.clone();
                self.controller.freeze(&name, pid)?;
                node.state = NodeState::Frozen {
                    pid,
                    freeze_until: hold_until,
                };
                node.andon_frozen = true;
                frozen_nodes.push(name.clone());
                self.events.push(SupervisorEvent::Frozen { node: name, pid });
            }
        }
        self.andon = Some(AndonState {
            source: source.to_string(),
            reason: reason.to_string(),
            frozen_nodes: frozen_nodes.clone(),
        });
        self.events.push(SupervisorEvent::AndonPulled {
            source: source.to_string(),
            reason: reason.to_string(),
            frozen_nodes,
        });
        self.broadcast_control_events();
        Ok(())
    }

    /// Clear an active Andon halt and thaw nodes that were frozen by Andon and still have demand.
    pub fn clear_andon(&mut self) -> io::Result<Vec<String>> {
        if self.andon.take().is_none() {
            return Ok(Vec::new());
        }
        let mut resumed_nodes = Vec::new();
        for idx in 0..self.nodes.len() {
            if !self.nodes[idx].andon_frozen {
                continue;
            }
            self.nodes[idx].andon_frozen = false;
            if let NodeState::Frozen { pid, .. } = self.nodes[idx].state {
                let name = self.nodes[idx].spec.name.clone();
                if self.nodes[idx].has_demand() {
                    self.controller.thaw(&name, pid)?;
                    self.nodes[idx].state = NodeState::Running { pid };
                    self.events.push(SupervisorEvent::Thawed {
                        node: name.clone(),
                        pid,
                    });
                    resumed_nodes.push(name);
                } else {
                    let cd = self.nodes[idx].spec.cooldown;
                    if cd.is_zero() {
                        self.controller.thaw(&name, pid)?;
                        self.start_stopping(idx, pid)?;
                    } else {
                        self.nodes[idx].state = NodeState::Frozen {
                            pid,
                            freeze_until: Instant::now() + cd,
                        };
                    }
                }
            }
        }
        self.events.push(SupervisorEvent::AndonCleared {
            resumed_nodes: resumed_nodes.clone(),
        });
        self.broadcast_control_events();
        Ok(resumed_nodes)
    }

    pub fn format_andon_card(&self) -> String {
        match &self.andon {
            None => "andon: clear".to_string(),
            Some(a) => {
                let frozen = if a.frozen_nodes.is_empty() {
                    "none".to_string()
                } else {
                    a.frozen_nodes.join(", ")
                };
                format!(
                    "andon: halted\nsource: {}\nreason: {}\nfrozen_nodes: {}",
                    a.source, a.reason, frozen
                )
            }
        }
    }

    fn require_no_andon(&self) -> io::Result<()> {
        if let Some(ref a) = self.andon {
            return Err(io::Error::other(format!(
                "andon active ({}: {}); inspect and run ANDON_CLEAR first",
                a.source, a.reason
            )));
        }
        Ok(())
    }

    /// Bind an owner-only `AF_UNIX` `SOCK_SEQPACKET` control plane socket to this supervisor.
    pub fn bind_control(&mut self, sock_path: impl Into<PathBuf>) -> io::Result<()> {
        let server = ControlServer::bind(sock_path)?;
        self.control = Some(server);
        Ok(())
    }

    /// Attach a persistent append-only Kaizen event journal file.
    pub fn attach_journal(&mut self, path: impl Into<PathBuf>) -> io::Result<()> {
        let mut journal = Journal::open(path)?;
        let _ = journal.flush_events(&self.events);
        self.journal = Some(journal);
        Ok(())
    }

    /// Attach a rootless state snapshot store directory.
    pub fn attach_snapshots(&mut self, root: impl Into<PathBuf>) -> io::Result<()> {
        self.snapshots = Some(SnapshotStore::new(root)?);
        Ok(())
    }

    /// Create a freeze-consistent snapshot of a Local-Stateful node's explicit `state_dir`.
    pub fn create_snapshot(&mut self, node: &str, label: &str) -> io::Result<SnapshotMeta> {
        let idx = self.lookup(node)?;
        let state_dir = self.nodes[idx].spec.state_dir.clone().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("node '{node}' has no declared state_dir"),
            )
        })?;
        fs::create_dir_all(&state_dir)?;

        if self.snapshots.is_none() {
            return Err(io::Error::other(
                "snapshot store not configured (pass --snapshots <dir>)",
            ));
        }

        // Quiesce running process briefly via cgroup.freeze / SIGSTOP for a consistent snapshot.
        let paused_pid = match self.nodes[idx].state {
            NodeState::Running { pid } => {
                self.controller.freeze(node, pid)?;
                Some(pid)
            }
            _ => None,
        };

        let result = self
            .snapshots
            .as_mut()
            .unwrap()
            .create(node, &state_dir, label);

        if let Some(pid) = paused_pid {
            let _ = self.controller.thaw(node, pid);
        }

        let meta = result?;
        self.events.push(SupervisorEvent::SnapshotCreated {
            node: node.to_string(),
            snap_id: meta.id.clone(),
            label: meta.label.clone(),
        });
        self.broadcast_control_events();
        Ok(meta)
    }

    /// List committed snapshots for `node`.
    pub fn list_snapshots(&self, node: &str) -> io::Result<Vec<SnapshotMeta>> {
        let _ = self.lookup(node)?;
        let store = self.snapshots.as_ref().ok_or_else(|| {
            io::Error::other("snapshot store not configured (pass --snapshots <dir>)")
        })?;
        store.list(node)
    }

    /// Safely restore `node`'s `state_dir` from `snap_id`.
    /// Stops any live instance first so stale in-memory state cannot overwrite restored disk state.
    pub fn restore_snapshot(&mut self, node: &str, snap_id: &str) -> io::Result<()> {
        let idx = self.lookup(node)?;
        let state_dir = self.nodes[idx].spec.state_dir.clone().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("node '{node}' has no declared state_dir"),
            )
        })?;
        if self.snapshots.is_none() {
            return Err(io::Error::other(
                "snapshot store not configured (pass --snapshots <dir>)",
            ));
        }

        let was_pinned = self.nodes[idx].pinned;
        self.stop_and_reap_single(idx)?;

        self.snapshots
            .as_ref()
            .unwrap()
            .restore(node, &state_dir, snap_id)?;

        self.events.push(SupervisorEvent::StateRestored {
            node: node.to_string(),
            snap_id: snap_id.to_string(),
        });

        self.nodes[idx].pinned = was_pinned;
        self.reconcile_node(idx)?;
        self.broadcast_control_events();
        Ok(())
    }

    fn node_active_tx(&self, node: &str) -> Option<(u64, &str)> {
        self.active_txs.values().find_map(|tx| {
            tx.base_snaps
                .get(node)
                .map(|snap| (tx.id, snap.as_str()))
        })
    }

    fn resolve_tx_id(&self, target: &str) -> io::Result<u64> {
        if let Ok(id) = target.parse::<u64>()
            && self.active_txs.contains_key(&id)
        {
            return Ok(id);
        }
        if let Some((id, _)) = self.node_active_tx(target) {
            return Ok(id);
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no active transaction for '{target}'"),
        ))
    }

    /// Begin a coordinated freeze-consistent transaction across one or more Local-Stateful nodes.
    ///
    /// Freezes all currently running participating nodes simultaneously before snapshotting any
    /// `state_dir`, guaranteeing a consistent cross-node point-in-time baseline cut.
    pub fn tx_begin_group(&mut self, nodes: &[&str]) -> io::Result<(u64, BTreeMap<String, String>)> {
        self.require_no_andon()?;
        if nodes.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tx_begin requires at least one node",
            ));
        }
        if self.snapshots.is_none() {
            return Err(io::Error::other(
                "snapshot store not configured (pass --snapshots <dir>)",
            ));
        }

        // 1. Validate uniqueness, existence, state_dir, and WIP=1 disjointness before mutating anything.
        let mut unique_indices: Vec<(usize, String, PathBuf)> = Vec::new();
        for &name in nodes {
            if unique_indices.iter().any(|(_, n, _)| n == name) {
                continue;
            }
            let idx = self.lookup(name)?;
            if let Some((existing_id, existing_base)) = self.node_active_tx(name) {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "node '{name}' already has active tx {existing_id} (base={existing_base})"
                    ),
                ));
            }
            let state_dir = self.nodes[idx].spec.state_dir.clone().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("node '{name}' has no declared state_dir"),
                )
            })?;
            fs::create_dir_all(&state_dir)?;
            unique_indices.push((idx, name.to_string(), state_dir));
        }

        let tx_id = self.next_tx_id;
        self.next_tx_id += 1;

        // 2. Simultaneous freeze cut across all running participating nodes.
        let mut paused: Vec<(String, u32)> = Vec::new();
        for (idx, name, _) in &unique_indices {
            if let NodeState::Running { pid } = self.nodes[*idx].state {
                self.controller.freeze(name, pid)?;
                paused.push((name.clone(), pid));
            }
        }

        // 3. Snapshot each participating node's state_dir while all are quiesced.
        let label = format!("tx{tx_id}-base");
        let mut base_snaps: BTreeMap<String, String> = BTreeMap::new();
        let mut snap_err: Option<io::Error> = None;
        for (_, name, state_dir) in &unique_indices {
            match self.snapshots.as_mut().unwrap().create(name, state_dir, &label) {
                Ok(meta) => {
                    base_snaps.insert(name.clone(), meta.id);
                }
                Err(e) => {
                    snap_err = Some(e);
                    break;
                }
            }
        }

        // 4. Thaw every paused node regardless of snapshot result.
        for (name, pid) in paused {
            let _ = self.controller.thaw(&name, pid);
        }
        if let Some(e) = snap_err {
            return Err(e);
        }

        for (name, snap_id) in &base_snaps {
            self.events.push(SupervisorEvent::SnapshotCreated {
                node: name.clone(),
                snap_id: snap_id.clone(),
                label: label.clone(),
            });
            self.events.push(SupervisorEvent::TxStarted {
                node: name.clone(),
                tx_id,
                base_snap: snap_id.clone(),
            });
        }

        self.active_txs.insert(
            tx_id,
            ActiveGroupTx {
                id: tx_id,
                base_snaps: base_snaps.clone(),
            },
        );
        self.broadcast_control_events();
        Ok((tx_id, base_snaps))
    }

    /// Walk the declared `pulls:` DAG from `root_node` and begin a single atomic transaction
    /// covering every reachable Local-Stateful node (nodes with `state_dir`).
    pub fn tx_begin_subgraph(
        &mut self,
        root_node: &str,
    ) -> io::Result<(u64, BTreeMap<String, String>)> {
        let root_idx = self.lookup(root_node)?;
        let mut visited = vec![false; self.nodes.len()];
        let mut stack = vec![root_idx];
        let mut stateful_names: Vec<String> = Vec::new();

        while let Some(cur) = stack.pop() {
            if visited[cur] {
                continue;
            }
            visited[cur] = true;
            if self.nodes[cur].spec.state_dir.is_some() {
                stateful_names.push(self.nodes[cur].spec.name.clone());
            }
            if let Some(ref pulls) = self.nodes[cur].spec.pulls {
                for dep in pulls {
                    if let Some(&dep_idx) = self.index.get(dep) {
                        stack.push(dep_idx);
                    }
                }
            }
        }
        stateful_names.sort();
        if stateful_names.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("subgraph rooted at '{root_node}' contains no Local-Stateful nodes"),
            ));
        }
        let refs: Vec<&str> = stateful_names.iter().map(String::as_str).collect();
        self.tx_begin_group(&refs)
    }

    /// Begin a Poka-Yoke transaction on a single `node` (WIP=1 active tx per node).
    pub fn tx_begin(&mut self, node: &str) -> io::Result<(u64, String)> {
        let (tx_id, snaps) = self.tx_begin_group(&[node])?;
        let base = snaps.get(node).cloned().unwrap_or_default();
        Ok((tx_id, base))
    }

    /// Commit an active single-node or multi-node transaction (by numeric `tx_id` or any member node).
    pub fn tx_commit_group(
        &mut self,
        target: &str,
    ) -> io::Result<(u64, BTreeMap<String, String>)> {
        let tx_id = self.resolve_tx_id(target)?;
        let tx = self.active_txs.remove(&tx_id).unwrap();

        let mut targets: Vec<(usize, String, PathBuf)> = Vec::new();
        for name in tx.base_snaps.keys() {
            let idx = self.lookup(name)?;
            let state_dir = self.nodes[idx].spec.state_dir.clone().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("node '{name}' has no declared state_dir"),
                )
            })?;
            targets.push((idx, name.clone(), state_dir));
        }

        // Simultaneous freeze cut for consistent commit snapshot.
        let mut paused: Vec<(String, u32)> = Vec::new();
        for (idx, name, _) in &targets {
            if let NodeState::Running { pid } = self.nodes[*idx].state {
                self.controller.freeze(name, pid)?;
                paused.push((name.clone(), pid));
            }
        }

        let label = format!("tx{tx_id}-commit");
        let mut commit_snaps: BTreeMap<String, String> = BTreeMap::new();
        let mut snap_err: Option<io::Error> = None;
        for (_, name, state_dir) in &targets {
            match self.snapshots.as_mut().unwrap().create(name, state_dir, &label) {
                Ok(meta) => {
                    commit_snaps.insert(name.clone(), meta.id);
                }
                Err(e) => {
                    snap_err = Some(e);
                    break;
                }
            }
        }

        for (name, pid) in paused {
            let _ = self.controller.thaw(&name, pid);
        }
        if let Some(e) = snap_err {
            self.active_txs.insert(tx_id, tx);
            return Err(e);
        }

        for (name, snap_id) in &commit_snaps {
            self.events.push(SupervisorEvent::SnapshotCreated {
                node: name.clone(),
                snap_id: snap_id.clone(),
                label: label.clone(),
            });
            self.events.push(SupervisorEvent::TxCommitted {
                node: name.clone(),
                tx_id,
                commit_snap: snap_id.clone(),
            });
        }
        self.broadcast_control_events();
        Ok((tx_id, commit_snaps))
    }

    /// Commit the active transaction on `node`.
    pub fn tx_commit(&mut self, node: &str) -> io::Result<(u64, String)> {
        let (tx_id, snaps) = self.tx_commit_group(node)?;
        let snap = snaps
            .get(node)
            .or_else(|| snaps.values().next())
            .cloned()
            .unwrap_or_default();
        Ok((tx_id, snap))
    }

    /// Roll back an active single-node or multi-node transaction atomically (by `tx_id` or any member node).
    pub fn tx_rollback_group(
        &mut self,
        target: &str,
    ) -> io::Result<(u64, BTreeMap<String, String>)> {
        let tx_id = self.resolve_tx_id(target)?;
        let tx = self.active_txs.remove(&tx_id).unwrap();

        let mut pinned_flags: Vec<(usize, bool)> = Vec::new();
        let mut to_restore: Vec<(usize, String, PathBuf, String)> = Vec::new();

        for (name, base_snap) in &tx.base_snaps {
            let idx = self.lookup(name)?;
            let state_dir = self.nodes[idx].spec.state_dir.clone().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("node '{name}' has no declared state_dir"),
                )
            })?;
            pinned_flags.push((idx, self.nodes[idx].pinned));
            to_restore.push((idx, name.clone(), state_dir, base_snap.clone()));
        }

        // 1. Stop & reap every participating node first so no stale RAM remains anywhere in the group.
        for (idx, _, _, _) in &to_restore {
            self.stop_and_reap_single(*idx)?;
        }

        // 2. Restore every participating node's state_dir from its baseline snapshot.
        for (_, name, state_dir, base_snap) in &to_restore {
            if let Err(e) = self
                .snapshots
                .as_ref()
                .unwrap()
                .restore(name, state_dir, base_snap)
            {
                self.active_txs.insert(tx_id, tx);
                return Err(e);
            }
            self.events.push(SupervisorEvent::StateRestored {
                node: name.clone(),
                snap_id: base_snap.clone(),
            });
            self.events.push(SupervisorEvent::TxRolledBack {
                node: name.clone(),
                tx_id,
                restored_snap: base_snap.clone(),
            });
        }

        // 3. Reconcile pinned participating nodes cleanly on the restored states.
        for (idx, was_pinned) in pinned_flags {
            self.nodes[idx].pinned = was_pinned;
            let _ = self.reconcile_node(idx);
        }

        self.broadcast_control_events();
        Ok((tx_id, tx.base_snaps))
    }

    /// Roll back the active transaction on `node`.
    pub fn tx_rollback(&mut self, node: &str) -> io::Result<(u64, String)> {
        let (tx_id, snaps) = self.tx_rollback_group(node)?;
        let snap = snaps
            .get(node)
            .or_else(|| snaps.values().next())
            .cloned()
            .unwrap_or_default();
        Ok((tx_id, snap))
    }

    fn stop_and_reap_single(&mut self, idx: usize) -> io::Result<()> {
        match self.nodes[idx].state {
            NodeState::Stopped => return Ok(()),
            NodeState::Running { pid } => {
                self.start_stopping(idx, pid)?;
            }
            NodeState::Frozen { pid, .. } => {
                let name = self.nodes[idx].spec.name.clone();
                let _ = self.controller.thaw(&name, pid);
                self.start_stopping(idx, pid)?;
            }
            NodeState::Stopping { .. } => {}
        }

        let deadline = Instant::now() + GRACEFUL_STOP_TIMEOUT + Duration::from_millis(200);
        while !matches!(self.nodes[idx].state, NodeState::Stopped) && Instant::now() < deadline {
            if self.reap_node(idx)? {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        if let Some(pid) = self.nodes[idx].state.pid() {
            let name = self.nodes[idx].spec.name.clone();
            let _ = self.controller.kill(&name, pid);
            for _ in 0..50 {
                if self.reap_node(idx)? {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        Ok(())
    }

    pub fn is_shutdown_requested(&self) -> bool {
        self.control
            .as_ref()
            .is_some_and(|c| c.shutdown_requested)
    }

    pub fn backend_name(&self) -> &'static str {
        self.controller.backend_name()
    }

    pub fn events(&self) -> &[SupervisorEvent] {
        &self.events
    }

    pub fn node_state(&self, name: &str) -> Option<NodeState> {
        self.index.get(name).map(|&i| self.nodes[i].state)
    }

    pub fn lease_count(&self, name: &str) -> Option<usize> {
        self.index
            .get(name)
            .map(|&i| self.nodes[i].inbound_leases.len())
    }

    pub fn is_any_active(&self) -> bool {
        self.nodes
            .iter()
            .any(|n| !matches!(n.state, NodeState::Stopped))
    }

    /// Pin a node as a Canvas GC root and reconcile immediately.
    /// Enforces Canvas Kanban WIP limit (`max_pinned`) on root nodes.
    pub fn pin(&mut self, name: &str) -> io::Result<()> {
        self.require_no_andon()?;
        let idx = self.lookup(name)?;
        if self.nodes[idx].pinned {
            return self.reconcile_node(idx);
        }
        if let Some(limit) = self.wip_limit {
            let current = self.pinned_count();
            if current >= limit {
                self.events.push(SupervisorEvent::WipLimitHit {
                    node: name.to_string(),
                    current,
                    limit,
                });
                self.broadcast_control_events();
                return Err(io::Error::other(format!(
                    "kanban wip limit reached ({current}/{limit}); unpin an existing root first"
                )));
            }
        }
        self.nodes[idx].pinned = true;
        self.reconcile_node(idx)
    }

    /// Unpin a node from the Canvas and reconcile immediately.
    pub fn unpin(&mut self, name: &str) -> io::Result<()> {
        let idx = self.lookup(name)?;
        self.nodes[idx].pinned = false;
        self.reconcile_node(idx)
    }

    /// Diff-reconcile a newly parsed Canvas against the live supervisor without disturbing unchanged running nodes.
    pub fn reload_canvas(&mut self, next: Canvas) -> io::Result<ReloadSummary> {
        self.require_no_andon()?;
        let effective_limit = next.max_pinned.or(self.wip_limit);
        if let Some(limit) = effective_limit {
            let next_pinned = next.nodes.values().filter(|n| n.pinned).count();
            if next_pinned > limit {
                return Err(io::Error::other(format!(
                    "reload exceeds kanban wip limit ({next_pinned}/{limit})"
                )));
            }
        }
        if next.max_pinned.is_some() {
            self.wip_limit = next.max_pinned;
        }
        self.wires = next.wires;
        let mut added = 0usize;
        let mut updated = 0usize;
        let mut removed = 0usize;

        let next_names: Vec<String> = next.nodes.keys().cloned().collect();

        // 1. Add new nodes and update existing specs/pins.
        for (name, spec) in next.nodes {
            if let Some(&idx) = self.index.get(&name) {
                let changed = self.nodes[idx].spec != spec || self.nodes[idx].pinned != spec.pinned;
                self.nodes[idx].pinned = spec.pinned;
                self.nodes[idx].spec = spec;
                if changed {
                    updated += 1;
                }
                self.reconcile_node(idx)?;
            } else {
                let idx = self.nodes.len();
                let pinned = spec.pinned;
                self.index.insert(name, idx);
                self.nodes.push(NodeRuntime {
                    spec,
                    pinned,
                    state: NodeState::Stopped,
                    ctrl_fd: None,
                    pidfd: None,
                    inbound_leases: Vec::new(),
                    andon_frozen: false,
                });
                added += 1;
                self.reconcile_node(idx)?;
            }
        }

        // 2. Unpin any nodes removed from the declarative Canvas so GC freezes/stops them cleanly.
        for idx in 0..self.nodes.len() {
            if !next_names.iter().any(|n| n == &self.nodes[idx].spec.name)
                && self.nodes[idx].pinned
            {
                self.nodes[idx].pinned = false;
                removed += 1;
                self.reconcile_node(idx)?;
            }
        }

        Ok(ReloadSummary {
            added,
            updated,
            removed,
        })
    }

    /// Render the full live Canvas state as blank-line-separated plain-text cards.
    pub fn format_status_cards(&self) -> String {
        let mut cards = Vec::with_capacity(self.nodes.len() + 1);
        let andon_line = match &self.andon {
            None => "andon: clear".to_string(),
            Some(a) => format!("andon: halted ({}: {})", a.source, a.reason),
        };
        let wip_line = match self.wip_limit {
            Some(limit) => format!("wip: {}/{limit}", self.pinned_count()),
            None => format!("wip: {}/unlimited", self.pinned_count()),
        };
        cards.push(format!(
            "backend: {}\n{andon_line}\n{wip_line}",
            self.controller.backend_name()
        ));

        for node in &self.nodes {
            let (state_str, pid_line) = match node.state {
                NodeState::Stopped => ("stopped", None),
                NodeState::Running { pid } => ("running", Some(pid)),
                NodeState::Frozen { pid, .. } => ("frozen", Some(pid)),
                NodeState::Stopping { pid, .. } => ("stopping", Some(pid)),
            };
            let mut lines = vec![
                format!("node: {}", node.spec.name),
                format!("state: {state_str}"),
            ];
            if let Some(pid) = pid_line {
                lines.push(format!("pid: {pid}"));
            }
            lines.push(format!("pinned: {}", node.pinned));
            lines.push(format!("leases: {}", node.inbound_leases.len()));
            if let Some(ref sd) = node.spec.state_dir {
                lines.push(format!("state_dir: {}", sd.display()));
            }
            if let Some(mem) = node.spec.limits.memory_max {
                lines.push(format!("memory_max: {mem}"));
            }
            if let Some(cur) = self.controller.memory_current(&node.spec.name) {
                lines.push(format!("memory_current: {cur}"));
            }
            if let Some(pids) = node.spec.limits.pids_max {
                lines.push(format!("pids_max: {pids}"));
            }
            if let Some((q, p)) = node.spec.limits.cpu_max {
                lines.push(format!("cpu_max: {q} {p}"));
            }
            if let Some((tx_id, base_snap)) = self.node_active_tx(&node.spec.name) {
                lines.push(format!("tx: {tx_id} (base={base_snap})"));
            }
            cards.push(lines.join("\n"));
        }

        cards.join("\n\n")
    }

    /// Execute a deterministic Lingua Franca Reactor wave starting from `seeds` at `start_tag`
    /// up to logical time `max_time` (inclusive).
    ///
    /// - Pull-activates each reactor node on demand (spawn or thaw under Landlock + cgroup v2).
    /// - Runs all triggered reactors at the same topological level **in parallel** across real OS
    ///   processes, waiting at a strict level barrier before dispatching level `L + 1`.
    /// - Routes `out.<port>` cards along declared Canvas `wires` (zero-delay at same tag, or
    ///   `after_time > 0` at `(t + after_time, 0)`).
    /// - Releases temporary reactor leases when the wave completes so unpinned reactors enter
    ///   normal `cgroup.freeze` hysteresis.
    pub fn reactor_execute(
        &mut self,
        start_tag: LogicalTag,
        seeds: Vec<(String, String, String)>,
        max_time: u64,
    ) -> io::Result<Vec<ReactionRecord>> {
        self.require_no_andon()?;

        // Compute deterministic Reactor topological levels from current Canvas wires.
        let mut canvas_view = Canvas::new();
        for node in &self.nodes {
            canvas_view.add_node(node.spec.clone());
        }
        canvas_view.wires = self.wires.clone();
        let levels = canvas_view
            .reactor_levels()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let max_level = levels.values().copied().max().unwrap_or(0);

        // Superdense event queue: LogicalTag -> node_name -> port_name -> value.
        let mut queue: BTreeMap<LogicalTag, BTreeMap<String, BTreeMap<String, String>>> =
            BTreeMap::new();
        for (node, port, val) in seeds {
            let idx = self.lookup(&node)?;
            if !self.nodes[idx].spec.in_ports.iter().any(|p| p == &port) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("node '{node}' has no declared input port '{port}'"),
                ));
            }
            queue
                .entry(start_tag)
                .or_default()
                .entry(node)
                .or_default()
                .insert(port, val);
        }

        // Hold temporary reactor leases for the duration of this logical wave.
        let mut temp_leases: Vec<(usize, u64, OwnedFd)> = Vec::new();
        let mut records: Vec<ReactionRecord> = Vec::new();

        let wave_result: io::Result<()> = (|| {
            while let Some((&tag, _)) = queue.first_key_value() {
                if tag.time > max_time {
                    break;
                }

                for lvl in 0..=max_level {
                    // Collect all nodes at this exact topological level ready at `tag`.
                    let ready_nodes: Vec<(String, BTreeMap<String, String>)> = {
                        let Some(by_node) = queue.get_mut(&tag) else {
                            break;
                        };
                        let matching: Vec<String> = by_node
                            .keys()
                            .filter(|n| levels.get(*n).copied().unwrap_or(0) == lvl)
                            .cloned()
                            .collect();
                        matching
                            .into_iter()
                            .filter_map(|n| by_node.remove(&n).map(|ports| (n, ports)))
                            .collect()
                    };

                    if ready_nodes.is_empty() {
                        continue;
                    }

                    // 1. Dispatch all nodes at level `lvl` concurrently (parallel OS processes!).
                    struct InFlight {
                        node: String,
                        inputs: BTreeMap<String, String>,
                        data_fd: OwnedFd,
                        reply: Option<String>,
                    }
                    let mut inflight: Vec<InFlight> = Vec::with_capacity(ready_nodes.len());

                    for (node_name, inputs) in ready_nodes {
                        let idx = self.lookup(&node_name)?;
                        if !temp_leases.iter().any(|(i, _, _)| *i == idx) {
                            let (lease_r, lease_w) = linux::lease_pipe()?;
                            let lease_id = self.next_lease_id;
                            self.next_lease_id += 1;
                            self.nodes[idx].inbound_leases.push(Lease {
                                id: lease_id,
                                from: "reactor".to_string(),
                                read_fd: lease_r,
                            });
                            temp_leases.push((idx, lease_id, lease_w));
                            self.reconcile_node(idx)?;
                        }

                        let (sup_data, child_data) = linux::seqpacket_pair()?;
                        let target_ctrl = self.nodes[idx]
                            .ctrl_fd
                            .as_ref()
                            .ok_or_else(|| {
                                io::Error::other(format!("reactor '{node_name}' control unavailable"))
                            })?
                            .as_raw_fd();
                        linux::send_packet_with_fds(
                            target_ctrl,
                            b"ACCEPT reactor",
                            &[child_data.as_raw_fd()],
                        )?;
                        drop(child_data);

                        let mut card = Card::new()
                            .with_header("op", "react")
                            .with_header("tag", tag.to_string());
                        for (port, val) in &inputs {
                            card = card.with_header(format!("in.{port}"), val);
                        }
                        linux::send_text(sup_data.as_raw_fd(), &card.render())?;

                        inflight.push(InFlight {
                            node: node_name,
                            inputs,
                            data_fd: sup_data,
                            reply: None,
                        });
                    }

                    // 2. Strict level barrier: wait until ALL parallel nodes at level `lvl` reply.
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while inflight.iter().any(|f| f.reply.is_none()) {
                        let rem = deadline.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                format!("reactor level {lvl} barrier timed out at tag {tag}"),
                            ));
                        }
                        let mut pfds: Vec<PollFd> = Vec::new();
                        let mut idxs: Vec<usize> = Vec::new();
                        for (i, f) in inflight.iter().enumerate() {
                            if f.reply.is_none() {
                                pfds.push(PollFd {
                                    fd: f.data_fd.as_raw_fd(),
                                    events: POLLIN,
                                    revents: 0,
                                });
                                idxs.push(i);
                            }
                        }
                        let timeout_ms = rem.as_millis().min(500) as i32;
                        if linux::poll_fds(&mut pfds, timeout_ms)? > 0 {
                            for (pfd, &i) in pfds.iter().zip(idxs.iter()) {
                                if pfd.revents == 0 {
                                    continue;
                                }
                                match linux::recv_packet_with_fds(inflight[i].data_fd.as_raw_fd())? {
                                    Some((bytes, _)) => {
                                        let txt = String::from_utf8_lossy(&bytes).into_owned();
                                        inflight[i].reply = Some(txt);
                                    }
                                    None => {
                                        return Err(io::Error::new(
                                            io::ErrorKind::UnexpectedEof,
                                            format!(
                                                "reactor '{}' closed channel before replying at tag {tag}",
                                                inflight[i].node
                                            ),
                                        ));
                                    }
                                }
                            }
                        }
                    }

                    // 3. Process outputs in canonical node order and route along wires.
                    for item in inflight {
                        let raw_reply = item.reply.unwrap_or_default();
                        let parsed = Card::parse(&raw_reply);
                        if let Some(err) = parsed.header("error") {
                            return Err(io::Error::other(format!(
                                "reactor '{}' failed at tag {tag}: {err}",
                                item.node
                            )));
                        }
                        let mut outputs: BTreeMap<String, String> = BTreeMap::new();
                        for (k, v) in &parsed.headers {
                            if let Some(port) = k.strip_prefix("out.") {
                                outputs.insert(port.to_string(), v.clone());
                            }
                        }

                        // Route emitted outputs along declared Canvas wires.
                        for (port, val) in &outputs {
                            for w in &self.wires {
                                if w.from_node == item.node && w.from_port == *port {
                                    let dst_tag = tag.after(w.after_time);
                                    queue
                                        .entry(dst_tag)
                                        .or_default()
                                        .entry(w.to_node.clone())
                                        .or_default()
                                        .insert(w.to_port.clone(), val.clone());
                                }
                            }
                        }

                        let in_str = format_kv_map(&item.inputs);
                        let out_str = format_kv_map(&outputs);
                        self.events.push(SupervisorEvent::ReactorReaction {
                            tag,
                            level: lvl,
                            node: item.node.clone(),
                            inputs: in_str,
                            outputs: out_str,
                        });
                        records.push(ReactionRecord {
                            tag,
                            level: lvl,
                            node: item.node,
                            inputs: item.inputs,
                            outputs,
                        });
                    }
                }

                queue.remove(&tag);
            }
            Ok(())
        })();

        // Release temporary reactor leases cleanly so idle reactors enter cgroup.freeze hysteresis.
        for (idx, lease_id, lease_w) in temp_leases {
            drop(lease_w);
            let _ = self.drop_lease(idx, lease_id);
        }
        self.broadcast_control_events();

        wave_result?;
        Ok(records)
    }

    /// Render the live Canvas dependency graph in Reactor topological order (`level: 0` leaves first).
    pub fn format_graph_cards(&self) -> String {
        let mut canvas_view = Canvas::new();
        for node in &self.nodes {
            canvas_view.add_node(node.spec.clone());
        }
        let levels = canvas_view.validate().unwrap_or_default();

        // Build active outgoing pull adjacency from live kernel leases.
        let mut active_out: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (to_idx, node) in self.nodes.iter().enumerate() {
            for lease in &node.inbound_leases {
                if let Some(&from_idx) = self.index.get(&lease.from) {
                    active_out.entry(from_idx).or_default().push(to_idx);
                }
            }
        }

        // Compute GC reachability from pinned root nodes over active pull edges.
        let mut reachable = vec![false; self.nodes.len()];
        let mut stack: Vec<usize> = self
            .nodes
            .iter()
            .enumerate()
            .filter_map(|(i, n)| n.pinned.then_some(i))
            .collect();
        while let Some(cur) = stack.pop() {
            if reachable[cur] {
                continue;
            }
            reachable[cur] = true;
            if let Some(nexts) = active_out.get(&cur) {
                for &nxt in nexts {
                    if !reachable[nxt] {
                        stack.push(nxt);
                    }
                }
            }
        }

        // Sort nodes deterministically by (topological_level, name).
        let mut order: Vec<(usize, &str, usize)> = self
            .nodes
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let lvl = levels.get(&n.spec.name).copied().unwrap_or(0);
                (lvl, n.spec.name.as_str(), i)
            })
            .collect();
        order.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));

        let mut cards = Vec::with_capacity(order.len());
        for (lvl, _, idx) in order {
            let node = &self.nodes[idx];
            let declared = match &node.spec.pulls {
                None => "any".to_string(),
                Some(v) if v.is_empty() => "none".to_string(),
                Some(v) => v.join(", "),
            };
            let active = match active_out.get(&idx) {
                Some(targets) if !targets.is_empty() => {
                    let mut names: Vec<&str> = targets
                        .iter()
                        .map(|&t| self.nodes[t].spec.name.as_str())
                        .collect();
                    names.sort();
                    names.dedup();
                    names.join(", ")
                }
                _ => "none".to_string(),
            };
            cards.push(format!(
                "node: {}\nlevel: {}\ngc_root: {}\ngc_reachable: {}\ndeclared_pulls: {}\nactive_pulls: {}\ninbound_leases: {}",
                node.spec.name,
                lvl,
                node.pinned,
                reachable[idx],
                declared,
                active,
                node.inbound_leases.len()
            ));
        }

        cards.join("\n\n")
    }

    /// Render all recorded session events as blank-line-separated plain-text cards.
    pub fn format_events_cards(&self) -> String {
        if self.events.is_empty() {
            return "events: 0".to_string();
        }
        self.events
            .iter()
            .enumerate()
            .map(|(i, ev)| format_event_card(i + 1, ev))
            .collect::<Vec<_>>()
            .join("\n\n")
    }

    /// Reconcile every node's actual state against its current demand (pinned + inbound leases).
    pub fn reconcile_all(&mut self) -> io::Result<()> {
        for idx in 0..self.nodes.len() {
            self.reconcile_node(idx)?;
        }
        self.broadcast_control_events();
        Ok(())
    }

    /// Run one deterministic `poll()` turn, bounded by `max_wait` and any pending hysteresis/kill deadline.
    pub fn step(&mut self, max_wait: Duration) -> io::Result<()> {
        let now = Instant::now();
        self.process_timers(now)?;
        self.broadcast_control_events();

        let mut poll_fds: Vec<PollFd> = Vec::new();
        let mut tags: Vec<PollTag> = Vec::new();

        for (idx, node) in self.nodes.iter().enumerate() {
            if let Some(ref ctrl) = node.ctrl_fd {
                poll_fds.push(PollFd {
                    fd: ctrl.as_raw_fd(),
                    events: POLLIN,
                    revents: 0,
                });
                tags.push(PollTag::Control(idx));
            }
            if let Some(ref pidfd) = node.pidfd {
                poll_fds.push(PollFd {
                    fd: pidfd.as_raw_fd(),
                    events: POLLIN,
                    revents: 0,
                });
                tags.push(PollTag::Pidfd(idx));
            }
            for lease in &node.inbound_leases {
                poll_fds.push(PollFd {
                    fd: lease.read_fd.as_raw_fd(),
                    events: POLLIN,
                    revents: 0,
                });
                tags.push(PollTag::Lease(idx, lease.id));
            }
        }

        if let Some(ref ctl) = self.control {
            poll_fds.push(PollFd {
                fd: ctl.listener.as_raw_fd(),
                events: POLLIN,
                revents: 0,
            });
            tags.push(PollTag::ControlListener);

            for (conn_id, fd) in &ctl.pending_clients {
                poll_fds.push(PollFd {
                    fd: fd.as_raw_fd(),
                    events: POLLIN,
                    revents: 0,
                });
                tags.push(PollTag::ControlClient(*conn_id));
            }

            for (conn_id, fd) in &ctl.watchers {
                poll_fds.push(PollFd {
                    fd: fd.as_raw_fd(),
                    events: POLLIN,
                    revents: 0,
                });
                tags.push(PollTag::Watcher(*conn_id));
            }
        }

        let wait = self.compute_wait(now, max_wait);
        let timeout_ms = wait.as_millis().min(i32::MAX as u128) as i32;

        if poll_fds.is_empty() {
            if !wait.is_zero() {
                std::thread::sleep(wait);
            }
            self.process_timers(Instant::now())?;
            return Ok(());
        }

        let ready = linux::poll_fds(&mut poll_fds, timeout_ms)?;
        if ready > 0 {
            let mut expired_leases: Vec<(usize, u64)> = Vec::new();
            let mut control_ready: Vec<usize> = Vec::new();
            let mut exited_nodes: Vec<usize> = Vec::new();
            let mut accept_control = false;
            let mut ready_ctl_clients: Vec<u64> = Vec::new();
            let mut dead_watchers: Vec<u64> = Vec::new();

            for (pfd, tag) in poll_fds.iter().zip(tags.iter()) {
                if pfd.revents == 0 {
                    continue;
                }
                match *tag {
                    PollTag::Lease(idx, lease_id) => {
                        if (pfd.revents & (POLLHUP | POLLERR | POLLNVAL | POLLIN)) != 0 {
                            expired_leases.push((idx, lease_id));
                        }
                    }
                    PollTag::Control(idx) => {
                        control_ready.push(idx);
                    }
                    PollTag::Pidfd(idx) => {
                        if (pfd.revents & (POLLIN | POLLHUP | POLLERR)) != 0 {
                            exited_nodes.push(idx);
                        }
                    }
                    PollTag::ControlListener => {
                        accept_control = true;
                    }
                    PollTag::ControlClient(conn_id) => {
                        ready_ctl_clients.push(conn_id);
                    }
                    PollTag::Watcher(conn_id) => {
                        if (pfd.revents & (POLLHUP | POLLERR | POLLNVAL | POLLIN)) != 0 {
                            dead_watchers.push(conn_id);
                        }
                    }
                }
            }

            // 1. Handle capability lease drops first (kernel-GC demand loss).
            for (idx, lease_id) in expired_leases {
                self.drop_lease(idx, lease_id)?;
            }

            // 2. Handle control requests (`PULL <target>`) from running nodes.
            for idx in control_ready {
                self.handle_control_message(idx)?;
            }

            // 3. Handle exited processes via pidfd + non-blocking waitpid.
            for idx in exited_nodes {
                self.reap_node(idx)?;
            }

            // 4. Prune disconnected watch clients & handle external Canvas control commands.
            if !dead_watchers.is_empty()
                && let Some(ref mut ctl) = self.control
            {
                for id in dead_watchers {
                    ctl.drop_watcher(id);
                }
            }

            if accept_control && let Some(ref mut ctl) = self.control {
                ctl.accept_all()?;
            }

            for conn_id in ready_ctl_clients {
                self.handle_external_control_client(conn_id)?;
            }
        }

        self.process_timers(Instant::now())?;
        self.broadcast_control_events();
        Ok(())
    }

    fn broadcast_control_events(&mut self) {
        if let Some(ref mut journal) = self.journal {
            let _ = journal.flush_events(&self.events);
        }
        if let Some(ref mut ctl) = self.control {
            ctl.broadcast_new_events(&self.events);
        }
    }

    fn handle_external_control_client(&mut self, conn_id: u64) -> io::Result<()> {
        let Some(fd) = self.control.as_mut().and_then(|c| c.take_pending(conn_id)) else {
            return Ok(());
        };
        let Ok(Some((bytes, _))) = linux::recv_packet_with_fds(fd.as_raw_fd()) else {
            return Ok(());
        };
        let raw_cmd = String::from_utf8_lossy(&bytes);
        let cmd = raw_cmd.trim();

        if cmd == "WATCH" {
            self.broadcast_control_events();
            let _ = linux::send_text(fd.as_raw_fd(), "OK watching");
            let len = self.events.len();
            if let Some(ref mut ctl) = self.control {
                ctl.add_watcher(fd, len);
            }
            return Ok(());
        }

        if let Some(target_name) = cmd.strip_prefix("PULL ") {
            let target_name = target_name.trim();
            self.handle_external_pull_request(fd.as_raw_fd(), target_name)?;
            self.broadcast_control_events();
            return Ok(());
        }

        let reply = if cmd == "STATUS" {
            self.format_status_cards()
        } else if cmd == "GRAPH" {
            self.format_graph_cards()
        } else if cmd == "ANDON" {
            self.format_andon_card()
        } else if let Some(reason) = cmd.strip_prefix("ANDON_PULL ") {
            let reason = reason.trim();
            match self.pull_andon("operator", reason) {
                Ok(()) => format!("OK andon pulled\n{}", self.format_andon_card()),
                Err(e) => format!("ERR {e}"),
            }
        } else if cmd == "ANDON_CLEAR" {
            match self.clear_andon() {
                Ok(resumed) => {
                    let list = if resumed.is_empty() {
                        "none".to_string()
                    } else {
                        resumed.join(", ")
                    };
                    format!("OK andon cleared\nresumed_nodes: {list}")
                }
                Err(e) => format!("ERR {e}"),
            }
        } else if let Some(val) = cmd.strip_prefix("WIP ") {
            let v = val.trim();
            if v == "unlimited" {
                self.set_wip_limit(None);
                format!("OK wip: {}/unlimited", self.pinned_count())
            } else {
                match v.parse::<usize>() {
                    Ok(n) => {
                        self.set_wip_limit(Some(n));
                        format!("OK wip: {}/{n}", self.pinned_count())
                    }
                    Err(_) => format!("ERR invalid wip limit '{v}' (expected integer or 'unlimited')"),
                }
            }
        } else if cmd == "EVENTS" {
            self.format_events_cards()
        } else if cmd == "SHUTDOWN" {
            if let Some(ref mut ctl) = self.control {
                ctl.shutdown_requested = true;
            }
            "OK shutting down".to_string()
        } else if let Some(node) = cmd.strip_prefix("PIN ") {
            let node = node.trim();
            match self.pin(node) {
                Ok(()) => format!("OK pinned {node}"),
                Err(e) => format!("ERR {e}"),
            }
        } else if let Some(node) = cmd.strip_prefix("UNPIN ") {
            let node = node.trim();
            match self.unpin(node) {
                Ok(()) => format!("OK unpinned {node}"),
                Err(e) => format!("ERR {e}"),
            }
        } else if let Some(path) = cmd.strip_prefix("RELOAD ") {
            let path = path.trim();
            match fs::read_to_string(path)
                .map_err(|e| e.to_string())
                .and_then(|src| Canvas::parse(&src).map_err(|e| e.to_string()))
                .and_then(|next| self.reload_canvas(next).map_err(|e| e.to_string()))
            {
                Ok(sum) => format!(
                    "OK reloaded\nadded: {}\nupdated: {}\nremoved: {}",
                    sum.added, sum.updated, sum.removed
                ),
                Err(e) => format!("ERR {e}"),
            }
        } else if let Some(rest) = cmd.strip_prefix("SNAPSHOT ") {
            let mut parts = rest.split_whitespace();
            match parts.next() {
                Some(node) => {
                    let label = parts.next().unwrap_or("manual");
                    match self.create_snapshot(node, label) {
                        Ok(meta) => format!(
                            "OK snapshot\nsnap_id: {}\nnode: {}\nfiles: {}\nbytes: {}",
                            meta.id, meta.node, meta.files, meta.bytes
                        ),
                        Err(e) => format!("ERR {e}"),
                    }
                }
                None => "ERR usage: SNAPSHOT <node> [label]".to_string(),
            }
        } else if let Some(node) = cmd.strip_prefix("SNAPSHOTS ") {
            let node = node.trim();
            match self.list_snapshots(node) {
                Ok(list) if list.is_empty() => format!("snapshots: 0\nnode: {node}"),
                Ok(list) => list
                    .into_iter()
                    .map(|m| {
                        format!(
                            "snap_id: {}\nnode: {}\nlabel: {}\nfiles: {}\nbytes: {}",
                            m.id, m.node, m.label, m.files, m.bytes
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n\n"),
                Err(e) => format!("ERR {e}"),
            }
        } else if let Some(rest) = cmd.strip_prefix("RESTORE ") {
            let mut parts = rest.split_whitespace();
            match (parts.next(), parts.next()) {
                (Some(node), Some(snap_id)) => match self.restore_snapshot(node, snap_id) {
                    Ok(()) => format!("OK restored {node} {snap_id}"),
                    Err(e) => format!("ERR {e}"),
                },
                _ => "ERR usage: RESTORE <node> <snap_id>".to_string(),
            }
        } else if let Some(rest) = cmd.strip_prefix("REACT ") {
            match parse_react_command(rest) {
                Ok((start_tag, max_time, seeds)) => {
                    match self.reactor_execute(start_tag, seeds, max_time) {
                        Ok(records) if records.is_empty() => "OK react\nreactions: 0".to_string(),
                        Ok(records) => {
                            let mut cards = vec![format!(
                                "OK react\nreactions: {}",
                                records.len()
                            )];
                            for r in records {
                                cards.push(format!(
                                    "tag: {}\nlevel: {}\nnode: {}\nin: {}\nout: {}",
                                    r.tag,
                                    r.level,
                                    r.node,
                                    format_kv_map(&r.inputs),
                                    format_kv_map(&r.outputs)
                                ));
                            }
                            cards.join("\n\n")
                        }
                        Err(e) => format!("ERR {e}"),
                    }
                }
                Err(e) => format!("ERR {e}"),
            }
        } else if let Some(rest) = cmd.strip_prefix("TX_BEGIN_SUBGRAPH ") {
            let root = rest.trim();
            match self.tx_begin_subgraph(root) {
                Ok((tx_id, snaps)) => format_tx_group_reply("OK tx_begin", tx_id, "base_snap", &snaps),
                Err(e) => format!("ERR {e}"),
            }
        } else if let Some(rest) = cmd.strip_prefix("TX_BEGIN ") {
            let nodes: Vec<&str> = rest.split_whitespace().collect();
            match self.tx_begin_group(&nodes) {
                Ok((tx_id, snaps)) => format_tx_group_reply("OK tx_begin", tx_id, "base_snap", &snaps),
                Err(e) => format!("ERR {e}"),
            }
        } else if let Some(target) = cmd.strip_prefix("TX_COMMIT ") {
            let target = target.trim();
            match self.tx_commit_group(target) {
                Ok((tx_id, snaps)) => {
                    format_tx_group_reply("OK tx_commit", tx_id, "commit_snap", &snaps)
                }
                Err(e) => format!("ERR {e}"),
            }
        } else if let Some(target) = cmd.strip_prefix("TX_ROLLBACK ") {
            let target = target.trim();
            match self.tx_rollback_group(target) {
                Ok((tx_id, snaps)) => {
                    format_tx_group_reply("OK tx_rollback", tx_id, "restored_snap", &snaps)
                }
                Err(e) => format!("ERR {e}"),
            }
        } else {
            format!("ERR unknown command '{cmd}'")
        };

        let _ = linux::send_text(fd.as_raw_fd(), &reply);
        Ok(())
    }

    /// Gracefully stop and reap all remaining processes (useful for clean shutdown / Drop).
    pub fn shutdown_all(&mut self) -> io::Result<()> {
        for node in &mut self.nodes {
            node.pinned = false;
            node.inbound_leases.clear();
        }
        for idx in 0..self.nodes.len() {
            match self.nodes[idx].state {
                NodeState::Running { pid } => {
                    self.start_stopping(idx, pid)?;
                }
                NodeState::Frozen { pid, .. } => {
                    let name = self.nodes[idx].spec.name.clone();
                    let _ = self.controller.thaw(&name, pid);
                    self.start_stopping(idx, pid)?;
                }
                NodeState::Stopping { .. } | NodeState::Stopped => {}
            }
        }
        let deadline = Instant::now() + GRACEFUL_STOP_TIMEOUT + Duration::from_millis(500);
        while self.is_any_active() && Instant::now() < deadline {
            self.step(Duration::from_millis(20))?;
        }
        // Final hard kill safety net.
        for idx in 0..self.nodes.len() {
            if let Some(pid) = self.nodes[idx].state.pid() {
                let name = self.nodes[idx].spec.name.clone();
                let _ = self.controller.kill(&name, pid);
                let _ = self.reap_node(idx);
            }
        }
        self.broadcast_control_events();
        Ok(())
    }

    fn lookup(&self, name: &str) -> io::Result<usize> {
        self.index.get(name).copied().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("unknown node '{name}'"))
        })
    }

    fn compute_wait(&self, now: Instant, max_wait: Duration) -> Duration {
        let mut earliest = max_wait;
        for node in &self.nodes {
            let deadline = match node.state {
                NodeState::Frozen { freeze_until, .. } => Some(freeze_until),
                NodeState::Stopping { kill_at, .. } => Some(kill_at),
                _ => None,
            };
            if let Some(dl) = deadline {
                let rem = dl.saturating_duration_since(now);
                if rem < earliest {
                    earliest = rem;
                }
            }
        }
        earliest
    }

    fn process_timers(&mut self, now: Instant) -> io::Result<()> {
        for idx in 0..self.nodes.len() {
            match self.nodes[idx].state {
                NodeState::Frozen { pid, freeze_until } if now >= freeze_until => {
                    // While Andon is active, keep frozen nodes preserved for human inspection.
                    if self.andon.is_none() && !self.nodes[idx].has_demand() {
                        // Thaw before SIGTERM so the process can actually handle graceful shutdown.
                        let name = self.nodes[idx].spec.name.clone();
                        self.controller.thaw(&name, pid)?;
                        self.start_stopping(idx, pid)?;
                    }
                }
                NodeState::Stopping { pid, kill_at } if now >= kill_at => {
                    let name = self.nodes[idx].spec.name.clone();
                    self.controller.kill(&name, pid)?;
                    self.events.push(SupervisorEvent::Killed { node: name, pid });
                    // Push kill_at out so we don't spam kill before pidfd fires.
                    self.nodes[idx].state = NodeState::Stopping {
                        pid,
                        kill_at: now + Duration::from_secs(60),
                    };
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn reconcile_node(&mut self, idx: usize) -> io::Result<()> {
        if self.andon.is_some() {
            return Ok(());
        }
        let demand = self.nodes[idx].has_demand();
        match (demand, self.nodes[idx].state) {
            (true, NodeState::Stopped) => {
                self.spawn_node(idx)?;
            }
            (true, NodeState::Frozen { pid, .. }) => {
                let name = self.nodes[idx].spec.name.clone();
                self.controller.thaw(&name, pid)?;
                self.nodes[idx].state = NodeState::Running { pid };
                self.events.push(SupervisorEvent::Thawed { node: name, pid });
            }
            (true, NodeState::Stopping { pid, .. }) => {
                // Force-finish stopping old instance, reap it, then spawn fresh.
                let name = self.nodes[idx].spec.name.clone();
                let _ = self.controller.kill(&name, pid);
                for _ in 0..50 {
                    if self.reap_node(idx)? {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                if matches!(self.nodes[idx].state, NodeState::Stopped) {
                    self.spawn_node(idx)?;
                }
            }
            (false, NodeState::Running { pid }) => {
                let cooldown = self.nodes[idx].spec.cooldown;
                if !cooldown.is_zero() {
                    let name = self.nodes[idx].spec.name.clone();
                    self.controller.freeze(&name, pid)?;
                    self.nodes[idx].state = NodeState::Frozen {
                        pid,
                        freeze_until: Instant::now() + cooldown,
                    };
                    self.events.push(SupervisorEvent::Frozen { node: name, pid });
                } else {
                    self.start_stopping(idx, pid)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn spawn_node(&mut self, idx: usize) -> io::Result<()> {
        let (sup_ctrl, child_ctrl) = linux::seqpacket_pair()?;
        let child_ctrl_raw = child_ctrl.as_raw_fd();

        let spec = &self.nodes[idx].spec;

        // Materialize explicit state capability directory before preparing Landlock rules.
        let resolved_state_dir = if let Some(ref dir) = spec.state_dir {
            fs::create_dir_all(dir)?;
            Some(fs::canonicalize(dir).unwrap_or_else(|_| dir.clone()))
        } else {
            None
        };

        // Prepare kernel Landlock ruleset in parent BEFORE fork() (zero allocations in pre_exec).
        let landlock_ruleset = match spec.sandbox {
            SandboxMode::Landlock => {
                let mut policy = LandlockPolicy::for_component(&spec.program);
                policy.ro_paths.extend(spec.ro_paths.iter().cloned());
                policy.rw_paths.extend(spec.rw_paths.iter().cloned());
                if let Some(ref sd) = resolved_state_dir {
                    policy.rw_paths.push(sd.clone());
                }
                policy.deny_tcp = !spec.allow_tcp;
                policy.scope_ipc = true;
                Some(policy.build_ruleset()?)
            }
            SandboxMode::Off => None,
        };
        let landlock_raw = landlock_ruleset.as_ref().map(|f| f.as_raw_fd());

        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .env(TAUT_CTRL_FD_ENV, child_ctrl_raw.to_string())
            .stdin(Stdio::null());
        if let Some(ref sd) = resolved_state_dir {
            cmd.env(TAUT_STATE_DIR_ENV, sd);
        }
        for (k, v) in &spec.env {
            cmd.env(k, v);
        }

        // Put child into its own session/process group, expose child_ctrl_raw, and enact Landlock.
        unsafe {
            cmd.pre_exec(move || {
                linux::start_new_session()?;
                linux::clear_cloexec(child_ctrl_raw)?;
                if let Some(ll_fd) = landlock_raw {
                    landlock::enforce_in_pre_exec(ll_fd)?;
                }
                Ok(())
            });
        }

        let child = cmd.spawn()?;
        let pid = child.id();
        // Forget Rust's Child wrapper without closing anything; we own reaping via pidfd + waitpid.
        std::mem::forget(child);
        // Close child's end of control socket and Landlock ruleset fd in supervisor.
        drop(child_ctrl);
        drop(landlock_ruleset);

        let pidfd = linux::pidfd_open(pid)?;
        let name = self.nodes[idx].spec.name.clone();
        let limits = self.nodes[idx].spec.limits;
        self.controller.attach(&name, pid, &limits)?;

        self.nodes[idx].ctrl_fd = Some(sup_ctrl);
        self.nodes[idx].pidfd = Some(pidfd);
        self.nodes[idx].state = NodeState::Running { pid };
        self.events.push(SupervisorEvent::Spawned {
            node: name.clone(),
            pid,
        });
        if landlock_raw.is_some() {
            self.events.push(SupervisorEvent::Confined {
                node: name,
                pid,
                state_dir: resolved_state_dir,
            });
        }
        Ok(())
    }

    fn start_stopping(&mut self, idx: usize, pid: u32) -> io::Result<()> {
        let name = self.nodes[idx].spec.name.clone();
        // Close control socket to signal EOF cleanly as well.
        self.nodes[idx].ctrl_fd = None;
        self.controller.terminate(&name, pid)?;
        self.nodes[idx].state = NodeState::Stopping {
            pid,
            kill_at: Instant::now() + GRACEFUL_STOP_TIMEOUT,
        };
        self.events.push(SupervisorEvent::Stopping { node: name, pid });
        Ok(())
    }

    fn handle_control_message(&mut self, from_idx: usize) -> io::Result<()> {
        let Some(ctrl_raw) = self.nodes[from_idx].ctrl_fd.as_ref().map(|f| f.as_raw_fd()) else {
            return Ok(());
        };
        match linux::recv_packet_with_fds(ctrl_raw) {
            Ok(None) => {
                // Peer closed its control socket cleanly.
                self.nodes[from_idx].ctrl_fd = None;
                Ok(())
            }
            Ok(Some((bytes, _fds))) => {
                let text = String::from_utf8_lossy(&bytes);
                let trimmed = text.trim();
                if let Some(target_name) = trimmed.strip_prefix("PULL ") {
                    let target_name = target_name.trim();
                    self.handle_pull_request(from_idx, target_name)
                } else if let Some(reason) = trimmed.strip_prefix("ANDON ") {
                    let from_name = self.nodes[from_idx].spec.name.clone();
                    // Reply before freezing the caller so its control call returns cleanly.
                    let _ = linux::send_text(ctrl_raw, "OK andon pulled");
                    self.pull_andon(&from_name, reason.trim())
                } else {
                    let _ = linux::send_text(ctrl_raw, "ERR unknown command");
                    Ok(())
                }
            }
            Err(_) => {
                self.nodes[from_idx].ctrl_fd = None;
                Ok(())
            }
        }
    }

    fn handle_pull_request(&mut self, from_idx: usize, target_name: &str) -> io::Result<()> {
        let from_ctrl = match self.nodes[from_idx].ctrl_fd.as_ref() {
            Some(f) => f.as_raw_fd(),
            None => return Ok(()),
        };
        let from_name = self.nodes[from_idx].spec.name.clone();

        if let Err(e) = self.require_no_andon() {
            let reason = e.to_string();
            let _ = linux::send_text(from_ctrl, &format!("ERR {reason}"));
            self.events.push(SupervisorEvent::PullRejected {
                from: from_name,
                to: target_name.to_string(),
                reason,
            });
            return Ok(());
        }

        // 1. Enforce declared capability pull whitelist (if specified in Canvas manifest).
        if let Some(ref allowed) = self.nodes[from_idx].spec.pulls
            && !allowed.iter().any(|t| t == target_name)
        {
            let reason =
                format!("pull denied by manifest: {from_name} may not pull {target_name}");
            let _ = linux::send_text(from_ctrl, &format!("ERR {reason}"));
            self.events.push(SupervisorEvent::PullRejected {
                from: from_name.clone(),
                to: target_name.to_string(),
                reason: reason.clone(),
            });
            if self.nodes[from_idx].spec.andon_on_reject {
                self.pull_andon(&from_name, &reason)?;
            }
            return Ok(());
        }

        let Some(&target_idx) = self.index.get(target_name) else {
            let reason = format!("unknown node {target_name}");
            let _ = linux::send_text(from_ctrl, &format!("ERR {reason}"));
            self.events.push(SupervisorEvent::PullRejected {
                from: from_name.clone(),
                to: target_name.to_string(),
                reason: reason.clone(),
            });
            if self.nodes[from_idx].spec.andon_on_reject {
                self.pull_andon(&from_name, &reason)?;
            }
            return Ok(());
        };

        // 2. Runtime DAG cycle guard: prevent refcount GC deadlocks (A -> B -> ... -> A).
        if let Some(cycle_path) = self.detect_runtime_cycle(from_idx, target_idx) {
            let reason = format!("cycle detected: {}", cycle_path.join(" -> "));
            let _ = linux::send_text(from_ctrl, &format!("ERR {reason}"));
            self.events.push(SupervisorEvent::PullRejected {
                from: from_name.clone(),
                to: target_name.to_string(),
                reason: reason.clone(),
            });
            if self.nodes[from_idx].spec.andon_on_reject {
                self.pull_andon(&from_name, &reason)?;
            }
            return Ok(());
        }

        let (data_a, data_b) = linux::seqpacket_pair()?;
        let (lease_r, lease_w) = linux::lease_pipe()?;

        let lease_id = self.next_lease_id;
        self.next_lease_id += 1;
        let to_name = self.nodes[target_idx].spec.name.clone();

        // Register demand BEFORE reconciling so target spawns or thaws cleanly.
        self.nodes[target_idx].inbound_leases.push(Lease {
            id: lease_id,
            from: from_name.clone(),
            read_fd: lease_r,
        });

        if let Err(e) = self.reconcile_node(target_idx) {
            self.nodes[target_idx]
                .inbound_leases
                .retain(|l| l.id != lease_id);
            let _ = linux::send_text(from_ctrl, &format!("ERR failed to start {to_name}: {e}"));
            return Ok(());
        }

        let target_ctrl = match self.nodes[target_idx].ctrl_fd.as_ref() {
            Some(f) => f.as_raw_fd(),
            None => {
                self.nodes[target_idx]
                    .inbound_leases
                    .retain(|l| l.id != lease_id);
                let _ = linux::send_text(from_ctrl, &format!("ERR {to_name} control unavailable"));
                return Ok(());
            }
        };

        // Deliver server end of direct data channel to target B.
        if let Err(e) = linux::send_packet_with_fds(
            target_ctrl,
            format!("ACCEPT {from_name}").as_bytes(),
            &[data_b.as_raw_fd()],
        ) {
            self.nodes[target_idx]
                .inbound_leases
                .retain(|l| l.id != lease_id);
            let _ = self.reconcile_node(target_idx);
            let _ = linux::send_text(from_ctrl, &format!("ERR accept failed: {e}"));
            return Ok(());
        }

        // Deliver client end of direct data channel + exclusive lease write fd to requester A.
        if linux::send_packet_with_fds(
            from_ctrl,
            format!("GRANT {to_name}").as_bytes(),
            &[data_a.as_raw_fd(), lease_w.as_raw_fd()],
        )
        .is_err()
        {
            self.nodes[target_idx]
                .inbound_leases
                .retain(|l| l.id != lease_id);
            let _ = self.reconcile_node(target_idx);
            return Ok(());
        }

        // Crucial: supervisor drops data_a, data_b, and lease_w immediately so only A owns lease_w.
        drop(data_a);
        drop(data_b);
        drop(lease_w);

        self.events.push(SupervisorEvent::PullGranted {
            from: from_name,
            to: to_name,
            lease_id,
        });
        Ok(())
    }

    /// Grant a direct capability (`data_fd` + kernel `lease_fd`) to an external CLI/agent client
    /// over the control socket without blocking the supervisor event loop.
    fn handle_external_pull_request(
        &mut self,
        client_fd: std::os::fd::RawFd,
        target_name: &str,
    ) -> io::Result<()> {
        if let Err(e) = self.require_no_andon() {
            let reason = e.to_string();
            let _ = linux::send_text(client_fd, &format!("ERR {reason}"));
            self.events.push(SupervisorEvent::PullRejected {
                from: "external".to_string(),
                to: target_name.to_string(),
                reason,
            });
            return Ok(());
        }

        let Some(&target_idx) = self.index.get(target_name) else {
            let reason = format!("unknown node {target_name}");
            let _ = linux::send_text(client_fd, &format!("ERR {reason}"));
            self.events.push(SupervisorEvent::PullRejected {
                from: "external".to_string(),
                to: target_name.to_string(),
                reason,
            });
            return Ok(());
        };

        let (data_a, data_b) = linux::seqpacket_pair()?;
        let (lease_r, lease_w) = linux::lease_pipe()?;

        let lease_id = self.next_lease_id;
        self.next_lease_id += 1;
        let to_name = self.nodes[target_idx].spec.name.clone();

        self.nodes[target_idx].inbound_leases.push(Lease {
            id: lease_id,
            from: "external".to_string(),
            read_fd: lease_r,
        });

        if let Err(e) = self.reconcile_node(target_idx) {
            self.nodes[target_idx]
                .inbound_leases
                .retain(|l| l.id != lease_id);
            let _ = linux::send_text(client_fd, &format!("ERR failed to start {to_name}: {e}"));
            return Ok(());
        }

        let target_ctrl = match self.nodes[target_idx].ctrl_fd.as_ref() {
            Some(f) => f.as_raw_fd(),
            None => {
                self.nodes[target_idx]
                    .inbound_leases
                    .retain(|l| l.id != lease_id);
                let _ = linux::send_text(client_fd, &format!("ERR {to_name} control unavailable"));
                return Ok(());
            }
        };

        if let Err(e) = linux::send_packet_with_fds(
            target_ctrl,
            b"ACCEPT external",
            &[data_b.as_raw_fd()],
        ) {
            self.nodes[target_idx]
                .inbound_leases
                .retain(|l| l.id != lease_id);
            let _ = self.reconcile_node(target_idx);
            let _ = linux::send_text(client_fd, &format!("ERR accept failed: {e}"));
            return Ok(());
        }

        if linux::send_packet_with_fds(
            client_fd,
            format!("GRANT {to_name}").as_bytes(),
            &[data_a.as_raw_fd(), lease_w.as_raw_fd()],
        )
        .is_err()
        {
            self.nodes[target_idx]
                .inbound_leases
                .retain(|l| l.id != lease_id);
            let _ = self.reconcile_node(target_idx);
            return Ok(());
        }

        drop(data_a);
        drop(data_b);
        drop(lease_w);

        self.events.push(SupervisorEvent::PullGranted {
            from: "external".to_string(),
            to: to_name,
            lease_id,
        });
        Ok(())
    }

    /// Check if adding active edge `from_idx -> target_idx` creates a cycle in the live lease DAG.
    /// Returns `Some(path)` describing the cycle if `from_idx` is reachable from `target_idx`.
    fn detect_runtime_cycle(&self, from_idx: usize, target_idx: usize) -> Option<Vec<String>> {
        if from_idx == target_idx {
            let n = self.nodes[from_idx].spec.name.clone();
            return Some(vec![n.clone(), n]);
        }

        // Build active outgoing edges from live inbound leases.
        let mut out: Vec<Vec<usize>> = vec![Vec::new(); self.nodes.len()];
        for (to_i, node) in self.nodes.iter().enumerate() {
            for lease in &node.inbound_leases {
                if let Some(&f_i) = self.index.get(&lease.from) {
                    out[f_i].push(to_i);
                }
            }
        }

        // DFS from `target_idx` searching for `from_idx`.
        let mut visited = vec![false; self.nodes.len()];
        let mut path = vec![from_idx, target_idx];
        if dfs_find_target(target_idx, from_idx, &out, &mut visited, &mut path) {
            Some(
                path.into_iter()
                    .map(|i| self.nodes[i].spec.name.clone())
                    .collect(),
            )
        } else {
            None
        }
    }

    fn drop_lease(&mut self, target_idx: usize, lease_id: u64) -> io::Result<()> {
        if let Some(pos) = self.nodes[target_idx]
            .inbound_leases
            .iter()
            .position(|l| l.id == lease_id)
        {
            let lease = self.nodes[target_idx].inbound_leases.swap_remove(pos);
            let to_name = self.nodes[target_idx].spec.name.clone();
            self.events.push(SupervisorEvent::LeaseReleased {
                from: lease.from,
                to: to_name,
                lease_id,
            });
            self.reconcile_node(target_idx)?;
        }
        Ok(())
    }

    fn reap_node(&mut self, idx: usize) -> io::Result<bool> {
        let Some(pid) = self.nodes[idx].state.pid() else {
            return Ok(true);
        };
        let was_stopping = matches!(self.nodes[idx].state, NodeState::Stopping { .. });
        match linux::try_reap(pid) {
            Ok(Some(status)) => {
                let name = self.nodes[idx].spec.name.clone();
                let memory_max = self.nodes[idx].spec.limits.memory_max;
                // Check cgroup memory.events BEFORE cleanup removes the node's cgroup dir!
                let oom_killed = self.controller.check_oom_killed(&name);
                let trigger_crash_andon =
                    !was_stopping && status != 0 && self.nodes[idx].spec.andon_on_crash;

                self.nodes[idx].ctrl_fd = None;
                self.nodes[idx].pidfd = None;
                self.nodes[idx].state = NodeState::Stopped;
                self.nodes[idx].andon_frozen = false;
                // Unpin on unexpected crash so we don't spin-loop restarting (Andon principle).
                self.nodes[idx].pinned = false;
                let _ = self.controller.cleanup(&name);

                if oom_killed {
                    self.events.push(SupervisorEvent::OomKilled {
                        node: name.clone(),
                        pid,
                        memory_max,
                    });
                }
                self.events.push(SupervisorEvent::Exited {
                    node: name.clone(),
                    pid,
                    status,
                });

                if oom_killed {
                    let msg = match memory_max {
                        Some(bytes) => format!("cgroup OOM kill (memory_max={bytes})"),
                        None => "cgroup OOM kill".to_string(),
                    };
                    let _ = self.pull_andon(&name, &msg);
                } else if trigger_crash_andon {
                    let _ = self.pull_andon(
                        &name,
                        &format!("unexpected crash (wait_status={status})"),
                    );
                }
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(e) if e.raw_os_error() == Some(10) => {
                // ECHILD: already reaped
                let name = self.nodes[idx].spec.name.clone();
                self.nodes[idx].ctrl_fd = None;
                self.nodes[idx].pidfd = None;
                self.nodes[idx].state = NodeState::Stopped;
                let _ = self.controller.cleanup(&name);
                Ok(true)
            }
            Err(e) => Err(e),
        }
    }
}

impl<C: ProcessController> Drop for Supervisor<C> {
    fn drop(&mut self) {
        let _ = self.shutdown_all();
    }
}

fn format_kv_map(map: &BTreeMap<String, String>) -> String {
    if map.is_empty() {
        return "none".to_string();
    }
    map.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Parse `REACT <tag> [until=<max_t>] <node.port=value> [...]`.
fn parse_react_command(rest: &str) -> Result<(LogicalTag, u64, Vec<(String, String, String)>), String> {
    let mut tokens = rest.split_whitespace();
    let tag_tok = tokens
        .next()
        .ok_or_else(|| "usage: REACT <time[,microstep]> [until=<max_t>] <node.port=val> ...".to_string())?;
    let start_tag = LogicalTag::parse(tag_tok)
        .ok_or_else(|| format!("invalid logical tag '{tag_tok}'"))?;
    let mut max_time = start_tag.time;
    let mut seeds = Vec::new();

    for tok in tokens {
        if let Some(u) = tok.strip_prefix("until=") {
            max_time = u
                .parse::<u64>()
                .map_err(|_| format!("invalid until value '{u}'"))?;
        } else if let Some((lhs, val)) = tok.split_once('=') {
            let (node, port) = lhs
                .split_once('.')
                .ok_or_else(|| format!("expected 'node.port=value', got '{tok}'"))?;
            seeds.push((node.to_string(), port.to_string(), val.to_string()));
        } else {
            return Err(format!("invalid REACT token '{tok}'"));
        }
    }
    if seeds.is_empty() {
        return Err("REACT requires at least one <node.port=value> seed".to_string());
    }
    Ok((start_tag, max_time, seeds))
}

fn format_tx_group_reply(
    header: &str,
    tx_id: u64,
    snap_key: &str,
    snaps: &BTreeMap<String, String>,
) -> String {
    if snaps.len() == 1 {
        let (node, snap) = snaps.iter().next().unwrap();
        format!("{header}\nnode: {node}\ntx_id: {tx_id}\n{snap_key}: {snap}")
    } else {
        let members: Vec<String> = snaps.iter().map(|(n, s)| format!("{n}={s}")).collect();
        format!(
            "{header}\ntx_id: {tx_id}\nnodes: {}\n{snap_key}s: {}",
            snaps.keys().cloned().collect::<Vec<_>>().join(", "),
            members.join(", ")
        )
    }
}

fn dfs_find_target(
    cur: usize,
    goal: usize,
    out: &[Vec<usize>],
    visited: &mut [bool],
    path: &mut Vec<usize>,
) -> bool {
    if visited[cur] {
        return false;
    }
    visited[cur] = true;
    for &nxt in &out[cur] {
        path.push(nxt);
        if nxt == goal || dfs_find_target(nxt, goal, out, visited, path) {
            return true;
        }
        path.pop();
    }
    false
}
