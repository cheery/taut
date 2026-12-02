//! Snapshots, coordinated multi-node transactions, and Canvas session persistence.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::freezer::ProcessController;
use crate::linux::{self, POLLIN, PollFd};
use crate::session::SessionState;
use crate::snapshot::{SnapshotMeta, SnapshotStore};

use super::{
    ActiveGroupTx, GRACEFUL_STOP_TIMEOUT, NodeState, QUIESCE_TIMEOUT, Supervisor, SupervisorEvent,
    is_benign_process_gone,
};

impl<C: ProcessController> Supervisor<C> {
    pub fn attach_snapshots(&mut self, root: impl Into<PathBuf>) -> io::Result<()> {
        self.snapshots = Some(SnapshotStore::new(root)?);
        Ok(())
    }

    /// Attach a Canvas session checkpoint file and immediately restore live runtime state
    /// (`pinned` roots, `wip_limit`, `last_snapshots`) if a previous checkpoint exists on disk.
    pub fn attach_session(&mut self, path: impl Into<PathBuf>) -> io::Result<Option<SessionState>> {
        let path = path.into();
        self.session_path = Some(path.clone());
        self.shutdown_saved_session = false;

        let Some(state) = SessionState::load_if_exists(&path)? else {
            return Ok(None);
        };

        let restored_pinned: Vec<String> = state
            .pinned
            .iter()
            .filter(|name| self.index.contains_key(*name))
            .cloned()
            .collect();

        if let Some(limit) = state.wip_limit
            && restored_pinned.len() > limit
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "session checkpoint pinned count ({}) exceeds wip_limit ({limit})",
                    restored_pinned.len()
                ),
            ));
        }

        self.wip_limit = state.wip_limit;
        for node in &mut self.nodes {
            node.pinned = restored_pinned.iter().any(|n| n == &node.spec.name);
        }
        self.last_snapshots.clear();
        for (node, snap_id) in &state.snapshots {
            if self.index.contains_key(node) {
                self.last_snapshots.insert(node.clone(), snap_id.clone());
            }
        }

        self.events.push(SupervisorEvent::SessionRestored {
            path,
            pinned_nodes: restored_pinned,
            wip_limit: self.wip_limit,
        });
        self.broadcast_control_events();
        Ok(Some(state))
    }

    /// Capture the current live Canvas runtime state (`wip_limit`, `pinned` roots, `last_snapshots`).
    pub fn capture_session_state(&self) -> SessionState {
        let pinned: Vec<String> = self
            .nodes
            .iter()
            .filter(|n| n.pinned)
            .map(|n| n.spec.name.clone())
            .collect();
        SessionState::new(self.wip_limit, pinned, self.last_snapshots.clone())
    }

    /// Atomically persist the current live Canvas session state to the configured `--session` file.
    pub fn save_session(&mut self) -> io::Result<SessionState> {
        let Some(path) = self.session_path.clone() else {
            return Err(io::Error::other(
                "session file not configured (pass --session <file>)",
            ));
        };
        let state = self.capture_session_state();
        state.save_atomic(&path)?;
        self.events.push(SupervisorEvent::SessionSaved {
            path,
            pinned_nodes: state.pinned.clone(),
        });
        self.broadcast_control_events();
        Ok(state)
    }

    pub fn format_session_card(&self) -> String {
        let state = self.capture_session_state();
        let path_str = self
            .session_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "none".to_string());
        let wip = match state.wip_limit {
            Some(n) => n.to_string(),
            None => "unlimited".to_string(),
        };
        let pinned = if state.pinned.is_empty() {
            "none".to_string()
        } else {
            state.pinned.join(", ")
        };
        let mut lines = vec![
            format!("session_path: {path_str}"),
            format!("wip_limit: {wip}"),
            format!("pinned: {pinned}"),
        ];
        for (node, snap_id) in &state.snapshots {
            lines.push(format!("snapshot.{node}: {snap_id}"));
        }
        lines.join("\n")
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

        let excludes = self.nodes[idx].spec.snapshot_exclude.clone();
        let result = self.snapshots.as_mut().unwrap().create_with_excludes(
            node,
            &state_dir,
            label,
            &excludes,
        );

        if let Some(pid) = paused_pid
            && let Err(e) = self.controller.thaw(node, pid)
        {
            self.record_supervisor_io_error(&format!("snapshot.thaw({node})"), &e);
        }

        let meta = result?;
        self.last_snapshots
            .insert(node.to_string(), meta.id.clone());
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

        let excludes = self.nodes[idx].spec.snapshot_exclude.clone();
        self.snapshots.as_ref().unwrap().restore_with_excludes(
            node,
            &state_dir,
            snap_id,
            &excludes,
        )?;

        self.last_snapshots
            .insert(node.to_string(), snap_id.to_string());
        self.events.push(SupervisorEvent::StateRestored {
            node: node.to_string(),
            snap_id: snap_id.to_string(),
        });

        self.nodes[idx].pinned = was_pinned;
        self.reconcile_node(idx)?;
        self.broadcast_control_events();
        Ok(())
    }

    pub(super) fn node_active_tx(&self, node: &str) -> Option<(u64, &str)> {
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
        for (idx, name, state_dir) in &unique_indices {
            let excludes = &self.nodes[*idx].spec.snapshot_exclude;
            match self
                .snapshots
                .as_mut()
                .unwrap()
                .create_with_excludes(name, state_dir, &label, excludes)
            {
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
            if let Err(e) = self.controller.thaw(&name, pid) {
                self.record_supervisor_io_error(&format!("tx_begin.thaw({name})"), &e);
            }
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
            if let Some(pulls) = self.nodes[cur].spec.pulls.allow_list() {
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
        for (idx, name, state_dir) in &targets {
            let excludes = &self.nodes[*idx].spec.snapshot_exclude;
            match self
                .snapshots
                .as_mut()
                .unwrap()
                .create_with_excludes(name, state_dir, &label, excludes)
            {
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
            if let Err(e) = self.controller.thaw(&name, pid) {
                self.record_supervisor_io_error(&format!("tx_commit.thaw({name})"), &e);
            }
        }
        if let Some(e) = snap_err {
            self.active_txs.insert(tx_id, tx);
            return Err(e);
        }

        for (name, snap_id) in &commit_snaps {
            self.last_snapshots.insert(name.clone(), snap_id.clone());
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
        for (idx, name, state_dir, base_snap) in &to_restore {
            let excludes = &self.nodes[*idx].spec.snapshot_exclude;
            if let Err(e) = self
                .snapshots
                .as_ref()
                .unwrap()
                .restore_with_excludes(name, state_dir, base_snap, excludes)
            {
                self.active_txs.insert(tx_id, tx);
                return Err(e);
            }
            self.last_snapshots
                .insert(name.clone(), base_snap.clone());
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
            if let Err(e) = self.reconcile_node(idx) {
                let name = self.nodes[idx].spec.name.clone();
                self.record_supervisor_io_error(&format!("tx_rollback.reconcile({name})"), &e);
            }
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
                self.start_stopping(idx, pid, "restore")?;
            }
            NodeState::Frozen { pid, .. } => {
                let name = self.nodes[idx].spec.name.clone();
                if let Err(e) = self.controller.thaw(&name, pid) {
                    self.record_supervisor_io_error(&format!("stop.thaw({name})"), &e);
                }
                self.start_stopping(idx, pid, "restore")?;
            }
            NodeState::Quiescing { .. } | NodeState::Stopping { .. } => {}
        }

        let deadline =
            Instant::now() + QUIESCE_TIMEOUT + GRACEFUL_STOP_TIMEOUT + Duration::from_millis(200);
        while !matches!(self.nodes[idx].state, NodeState::Stopped) && Instant::now() < deadline {
            if let Some(ctrl_raw) = self.nodes[idx].ctrl_fd.as_ref().map(|f| f.as_raw_fd()) {
                let mut pfd = [PollFd {
                    fd: ctrl_raw,
                    events: POLLIN,
                    revents: 0,
                }];
                if linux::poll_fds(&mut pfd, 0).unwrap_or(0) > 0 && pfd[0].revents != 0 {
                    self.handle_control_message(idx)?;
                }
            }
            self.process_timers(Instant::now())?;
            if self.reap_node(idx)? {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        if let Some(pid) = self.nodes[idx].state.pid() {
            let name = self.nodes[idx].spec.name.clone();
            if let Err(e) = self.controller.kill(&name, pid)
                && !is_benign_process_gone(&e)
            {
                self.record_supervisor_io_error(&format!("stop.kill({name})"), &e);
            }
            for _ in 0..50 {
                if self.reap_node(idx)? {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        Ok(())
    }
}
