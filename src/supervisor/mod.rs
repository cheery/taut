//! Pull-based Canvas Supervisor.
//!
//! Single-threaded, deterministic `poll()` event loop managing:
//! - Declarative root pins (`pinned: true`)
//! - Transitive capability pulls (`PULL <target>` -> `SOCK_SEQPACKET` + kernel lease pipe)
//! - Hysteresis freeze/thaw (`cgroup.freeze` or explicit signal fallback)
//! - Graceful teardown + `pidfd_open` reaping (zero zombies)

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::bundle;
use crate::canvas::{Canvas, NodeSpec, SandboxMode, SeccompMode, Wire};
use crate::card::LogicalTag;
use crate::client::{TAUT_CTRL_FD_ENV, TAUT_STATE_DIR_ENV};
use crate::control::ControlServer;
use crate::diff::{self, CanvasDiff};
use crate::freezer::ProcessController;
use crate::journal::Journal;
use crate::landlock::{self, LandlockPolicy};
use crate::linux::{self, POLLERR, POLLHUP, POLLIN, POLLNVAL, PollFd};
use crate::seccomp;
use crate::sha256;
use crate::snapshot::SnapshotStore;

mod control_plane;
mod reactor;
mod tx;


const QUIESCE_TIMEOUT: Duration = Duration::from_millis(250);
const QUIESCE_ACK_EXIT_GRACE: Duration = Duration::from_millis(50);
const GRACEFUL_STOP_TIMEOUT: Duration = Duration::from_millis(300);
const MAX_STDERR_LINES: usize = 32;
const MAX_STDERR_LINE_BYTES: usize = 512;
const MAX_FAULTS: usize = 64;
const ANDON_STDERR_TAIL_LINES: usize = 5;
const MAX_STDERR_DRAIN_CHUNKS: usize = 16;
const MAX_CANVAS_HISTORY: usize = 16;
const MAX_REVIEWS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeState {
    Stopped,
    Running { pid: u32 },
    Frozen { pid: u32, freeze_until: Instant },
    Quiescing { pid: u32, term_at: Instant },
    Stopping { pid: u32, kill_at: Instant },
}

impl NodeState {
    pub fn pid(&self) -> Option<u32> {
        match *self {
            NodeState::Stopped => None,
            NodeState::Running { pid }
            | NodeState::Frozen { pid, .. }
            | NodeState::Quiescing { pid, .. }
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
    Quiescing { node: String, pid: u32, reason: String },
    Quiesced { node: String, pid: u32 },
    Stopping { node: String, pid: u32 },
    Killed { node: String, pid: u32 },
    Exited { node: String, pid: u32, status: i32 },
    SnapshotCreated { node: String, snap_id: String, label: String },
    StateRestored { node: String, snap_id: String },
    SessionSaved { path: PathBuf, pinned_nodes: Vec<String> },
    SessionRestored { path: PathBuf, pinned_nodes: Vec<String>, wip_limit: Option<usize> },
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
    SupervisorError {
        context: String,
        error: String,
    },
    ReviewProposed {
        id: u64,
        source: String,
        kind: String,
        risk_level: String,
        summary: String,
    },
    ReviewResolved {
        id: u64,
        outcome: String,
        note: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewStatus {
    Pending,
    Approved,
    Rejected,
}

impl ReviewStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            ReviewStatus::Pending => "pending",
            ReviewStatus::Approved => "approved",
            ReviewStatus::Rejected => "rejected",
        }
    }
}

#[derive(Debug, Clone)]
pub enum ReviewAction {
    Reload {
        canvas_path: PathBuf,
        proposed_canvas: Canvas,
        diff_cards: String,
        risk_level: String,
        escalations: usize,
    },
    Decision {
        detail: String,
    },
}

#[derive(Debug, Clone)]
pub struct ReviewItem {
    pub id: u64,
    pub source: String,
    pub summary: String,
    pub status: ReviewStatus,
    pub resolution_note: Option<String>,
    pub action: ReviewAction,
}

impl ReviewItem {
    pub fn kind_str(&self) -> &'static str {
        match self.action {
            ReviewAction::Reload { .. } => "reload",
            ReviewAction::Decision { .. } => "decision",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultRecord {
    pub seq: u64,
    pub source: String,
    pub kind: String,
    pub message: String,
    pub stderr_tail: Vec<String>,
}

/// Bounded per-node `stderr` ring-buffer preventing unbounded memory growth while preserving
/// recent diagnostic lines for `STATUS`, `LOGS`, `FAULTS`, and Andon inspection.
#[derive(Debug, Default, Clone)]
struct StderrRing {
    lines: VecDeque<String>,
    partial: Vec<u8>,
    partial_truncated: bool,
}

impl StderrRing {
    fn push_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if b == b'\n' {
                self.finish_partial();
            } else if self.partial.len() < MAX_STDERR_LINE_BYTES {
                self.partial.push(b);
            } else {
                self.partial_truncated = true;
            }
        }
    }

    fn flush_partial(&mut self) {
        if !self.partial.is_empty() {
            self.finish_partial();
        }
    }

    fn finish_partial(&mut self) {
        while self.partial.last() == Some(&b'\r') {
            self.partial.pop();
        }
        let mut line = String::from_utf8_lossy(&self.partial).into_owned();
        if self.partial_truncated {
            line.push_str("...");
        }
        self.partial.clear();
        self.partial_truncated = false;
        if self.lines.len() >= MAX_STDERR_LINES {
            self.lines.pop_front();
        }
        self.lines.push_back(line);
    }

    fn partial_as_line(&self) -> Option<String> {
        if self.partial.is_empty() {
            return None;
        }
        let mut end = self.partial.len();
        while end > 0 && self.partial[end - 1] == b'\r' {
            end -= 1;
        }
        let mut s = String::from_utf8_lossy(&self.partial[..end]).into_owned();
        if self.partial_truncated {
            s.push_str("...");
        }
        Some(s)
    }

    fn all_lines(&self) -> Vec<String> {
        let mut out: Vec<String> = self.lines.iter().cloned().collect();
        if let Some(p) = self.partial_as_line() {
            out.push(p);
        }
        out
    }

    fn tail(&self, n: usize) -> Vec<String> {
        let all = self.all_lines();
        let start = all.len().saturating_sub(n);
        all[start..].to_vec()
    }

    fn last_line(&self) -> Option<String> {
        if let Some(p) = self.partial_as_line() {
            if !p.is_empty() {
                return Some(p);
            }
        }
        self.lines.iter().rev().find(|l| !l.is_empty()).cloned()
    }

    fn len(&self) -> usize {
        self.lines.len() + usize::from(!self.partial.is_empty())
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn clear(&mut self) {
        self.lines.clear();
        self.partial.clear();
        self.partial_truncated = false;
    }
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
    pub stderr_tail: Vec<String>,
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
    retired: bool,
    state: NodeState,
    ctrl_fd: Option<OwnedFd>,
    pidfd: Option<OwnedFd>,
    stderr_fd: Option<OwnedFd>,
    stderr_buf: StderrRing,
    last_error: Option<String>,
    inbound_leases: Vec<Lease>,
    andon_frozen: bool,
}

impl NodeRuntime {
    fn has_demand(&self) -> bool {
        self.pinned || !self.inbound_leases.is_empty()
    }
}

#[derive(Debug, Clone)]
struct CanvasGeneration {
    canvas: Canvas,
    wip_limit: Option<usize>,
    pinned_nodes: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReloadSummary {
    pub added: usize,
    pub updated: usize,
    pub removed: usize,
    pub escalations: usize,
    pub undo_available: bool,
}

#[derive(Clone, Copy)]
enum PollTag {
    Control(usize),
    Pidfd(usize),
    Stderr(usize),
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
    next_fault_seq: u64,
    next_review_id: u64,
    events: Vec<SupervisorEvent>,
    faults: VecDeque<FaultRecord>,
    reviews: VecDeque<ReviewItem>,
    journal_last_error: Option<String>,
    control: Option<ControlServer>,
    journal: Option<Journal>,
    snapshots: Option<SnapshotStore>,
    session_path: Option<PathBuf>,
    last_snapshots: BTreeMap<String, String>,
    shutdown_saved_session: bool,
    active_txs: BTreeMap<u64, ActiveGroupTx>,
    andon: Option<AndonState>,
    wip_limit: Option<usize>,
    wires: Vec<Wire>,
    active_canvas: Canvas,
    canvas_history: Vec<CanvasGeneration>,
}

impl<C: ProcessController> Supervisor<C> {
    pub fn new(canvas: Canvas, controller: C) -> Self {
        let active_canvas = canvas.clone();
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
                retired: false,
                state: NodeState::Stopped,
                ctrl_fd: None,
                pidfd: None,
                stderr_fd: None,
                stderr_buf: StderrRing::default(),
                last_error: None,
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
            next_fault_seq: 1,
            next_review_id: 1,
            events: Vec::new(),
            faults: VecDeque::new(),
            reviews: VecDeque::new(),
            journal_last_error: None,
            control: None,
            journal: None,
            snapshots: None,
            session_path: None,
            last_snapshots: BTreeMap::new(),
            shutdown_saved_session: false,
            active_txs: BTreeMap::new(),
            andon: None,
            wip_limit,
            wires,
            active_canvas,
            canvas_history: Vec::new(),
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

    pub fn faults(&self) -> &VecDeque<FaultRecord> {
        &self.faults
    }

    pub fn node_stderr_lines(&self, name: &str) -> io::Result<Vec<String>> {
        let idx = self.lookup(name)?;
        Ok(self.nodes[idx].stderr_buf.all_lines())
    }

    pub fn node_last_error(&self, name: &str) -> Option<&str> {
        self.index
            .get(name)
            .and_then(|&idx| self.nodes[idx].last_error.as_deref())
    }

    fn record_fault(
        &mut self,
        source: impl Into<String>,
        kind: impl Into<String>,
        message: impl Into<String>,
        stderr_tail: Vec<String>,
    ) {
        let source = source.into();
        let kind = kind.into();
        let message = message.into();
        if let Some(&idx) = self.index.get(&source) {
            self.nodes[idx].last_error = Some(match stderr_tail.last() {
                Some(line) if !line.is_empty() && !message.contains(line.as_str()) => {
                    format!("{message} | stderr: {line}")
                }
                _ => message.clone(),
            });
        }
        let seq = self.next_fault_seq;
        self.next_fault_seq += 1;
        if self.faults.len() >= MAX_FAULTS {
            self.faults.pop_front();
        }
        self.faults.push_back(FaultRecord {
            seq,
            source,
            kind,
            message,
            stderr_tail,
        });
    }

    fn record_supervisor_io_error(&mut self, context: &str, err: &io::Error) {
        let msg = format!("{context}: {err}");
        eprintln!("[taut] ERROR ({context}): {err}");
        self.record_fault("supervisor", "io_error", msg, Vec::new());
        self.events.push(SupervisorEvent::SupervisorError {
            context: context.to_string(),
            error: err.to_string(),
        });
    }

    fn drain_node_stderr(&mut self, idx: usize, max_chunks: usize) {
        let mut buf = [0u8; 4096];
        for _ in 0..max_chunks {
            let Some(fd) = self.nodes[idx].stderr_fd.as_ref().map(|f| f.as_raw_fd()) else {
                break;
            };
            match linux::read_nonblocking(fd, &mut buf) {
                Ok(Some(0)) => {
                    self.nodes[idx].stderr_buf.flush_partial();
                    self.nodes[idx].stderr_fd = None;
                    break;
                }
                Ok(Some(n)) => {
                    self.nodes[idx].stderr_buf.push_bytes(&buf[..n]);
                }
                Ok(None) => break,
                Err(e) => {
                    let name = self.nodes[idx].spec.name.clone();
                    self.nodes[idx].stderr_buf.flush_partial();
                    self.nodes[idx].stderr_fd = None;
                    self.record_supervisor_io_error(&format!("stderr.read({name})"), &e);
                    break;
                }
            }
        }
    }

    /// Pull the Andon cord: immediately freeze every running node in place and gate new work
    /// until a human/operator inspects and runs `clear_andon()`.
    pub fn pull_andon(&mut self, source: &str, reason: &str) -> io::Result<()> {
        if self.andon.is_some() {
            return Ok(());
        }
        // Drain triggering node's stderr before freezing so diagnostics are complete.
        let stderr_tail = if let Some(&src_idx) = self.index.get(source) {
            self.drain_node_stderr(src_idx, MAX_STDERR_DRAIN_CHUNKS);
            self.nodes[src_idx].stderr_buf.tail(ANDON_STDERR_TAIL_LINES)
        } else {
            Vec::new()
        };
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
            stderr_tail,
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
                        self.start_stopping(idx, pid, "idle")?;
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
        let journal = Journal::open(path)?;
        self.attach_journal_instance(journal)
    }

    /// Attach an already-constructed `Journal` and flush existing session events.
    pub fn attach_journal_instance(&mut self, mut journal: Journal) -> io::Result<()> {
        journal.flush_events(&self.events)?;
        self.journal = Some(journal);
        self.journal_last_error = None;
        Ok(())
    }

    /// Attach a rootless state snapshot store directory.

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
        if self.nodes[idx].retired {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("node '{name}' was removed from active canvas"),
            ));
        }
        if self.nodes[idx].pinned {
            return self.reconcile_node(idx);
        }
        if let Some(limit) = self.wip_limit {
            let current = self.pinned_count();
            if current >= limit {
                let msg = format!(
                    "kanban wip limit reached ({current}/{limit}); unpin an existing root first"
                );
                self.record_fault(name, "wip_limit", &msg, Vec::new());
                self.events.push(SupervisorEvent::WipLimitHit {
                    node: name.to_string(),
                    current,
                    limit,
                });
                self.broadcast_control_events();
                return Err(io::Error::other(msg));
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

    /// Number of previous Canvas generations available for `undo_reload()`.
    pub fn canvas_history_len(&self) -> usize {
        self.canvas_history.len()
    }

    pub fn pending_review_count(&self) -> usize {
        self.reviews
            .iter()
            .filter(|r| r.status == ReviewStatus::Pending)
            .count()
    }

    pub fn reviews(&self) -> &VecDeque<ReviewItem> {
        &self.reviews
    }

    /// Submit a non-blocking Kanban review proposal for a Canvas reload.
    ///
    /// Captures the parsed & validated `Canvas` snapshot at proposal time (TOCTOU-safe) along with
    /// its plain-language permission diff and escalation count so a human can inspect and approve
    /// or reject without halting the running Canvas.
    pub fn propose_reload(
        &mut self,
        source: &str,
        canvas_path: PathBuf,
        proposed: Canvas,
        summary: Option<&str>,
    ) -> io::Result<ReviewItem> {
        let diff = self.preview_reload(&proposed);
        if let Some(ref wip_err) = diff.wip_check_error {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, wip_err.clone()));
        }
        let risk_level = diff.max_risk().as_str().to_string();
        let escalations = diff.escalation_count();
        let diff_cards = diff.format_cards();
        let summary_str = summary
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                format!(
                    "reload {} (+{} ~{} -{}, risk={})",
                    canvas_path.display(),
                    diff.added_count(),
                    diff.updated_count(),
                    diff.removed_count(),
                    risk_level
                )
            });

        let id = self.next_review_id;
        self.next_review_id += 1;
        let item = ReviewItem {
            id,
            source: source.to_string(),
            summary: summary_str.clone(),
            status: ReviewStatus::Pending,
            resolution_note: None,
            action: ReviewAction::Reload {
                canvas_path,
                proposed_canvas: proposed,
                diff_cards,
                risk_level: risk_level.clone(),
                escalations,
            },
        };
        if self.reviews.len() >= MAX_REVIEWS {
            self.reviews.pop_front();
        }
        self.reviews.push_back(item.clone());
        self.events.push(SupervisorEvent::ReviewProposed {
            id,
            source: source.to_string(),
            kind: "reload".to_string(),
            risk_level,
            summary: summary_str,
        });
        self.broadcast_control_events();
        Ok(item)
    }

    /// Submit a non-blocking Kanban decision/increment review card for human sign-off.
    pub fn propose_decision(
        &mut self,
        source: &str,
        summary: &str,
        detail: &str,
    ) -> io::Result<ReviewItem> {
        let summary = summary.trim();
        let detail = detail.trim();
        if summary.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "review proposal summary cannot be empty",
            ));
        }
        let id = self.next_review_id;
        self.next_review_id += 1;
        let item = ReviewItem {
            id,
            source: source.to_string(),
            summary: summary.to_string(),
            status: ReviewStatus::Pending,
            resolution_note: None,
            action: ReviewAction::Decision {
                detail: detail.to_string(),
            },
        };
        if self.reviews.len() >= MAX_REVIEWS {
            self.reviews.pop_front();
        }
        self.reviews.push_back(item.clone());
        self.events.push(SupervisorEvent::ReviewProposed {
            id,
            source: source.to_string(),
            kind: "decision".to_string(),
            risk_level: "none".to_string(),
            summary: summary.to_string(),
        });
        self.broadcast_control_events();
        Ok(item)
    }

    /// Human-only approval of a pending Kanban review card.
    /// For `reload` proposals, applies the exact TOCTOU-safe Canvas snapshot captured at proposal time.
    pub fn approve_review(
        &mut self,
        id: u64,
        note: Option<&str>,
    ) -> io::Result<(ReviewItem, Option<ReloadSummary>)> {
        let pos = self
            .reviews
            .iter()
            .position(|r| r.id == id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("unknown review #{id}")))?;
        if self.reviews[pos].status != ReviewStatus::Pending {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "review #{id} is already {}",
                    self.reviews[pos].status.as_str()
                ),
            ));
        }

        let reload_canvas_opt = match &self.reviews[pos].action {
            ReviewAction::Reload {
                proposed_canvas, ..
            } => Some(proposed_canvas.clone()),
            ReviewAction::Decision { .. } => None,
        };

        let reload_summary = if let Some(proposed) = reload_canvas_opt {
            Some(self.reload_canvas(proposed)?)
        } else {
            None
        };

        let clean_note = note
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        self.reviews[pos].status = ReviewStatus::Approved;
        self.reviews[pos].resolution_note = clean_note.clone();
        let resolved = self.reviews[pos].clone();

        self.events.push(SupervisorEvent::ReviewResolved {
            id,
            outcome: "approved".to_string(),
            note: clean_note.unwrap_or_else(|| "approved".to_string()),
        });
        self.broadcast_control_events();
        Ok((resolved, reload_summary))
    }

    /// Human-only rejection of a pending Kanban review card.
    pub fn reject_review(&mut self, id: u64, reason: Option<&str>) -> io::Result<ReviewItem> {
        let pos = self
            .reviews
            .iter()
            .position(|r| r.id == id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("unknown review #{id}")))?;
        if self.reviews[pos].status != ReviewStatus::Pending {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "review #{id} is already {}",
                    self.reviews[pos].status.as_str()
                ),
            ));
        }

        let clean_reason = reason
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        self.reviews[pos].status = ReviewStatus::Rejected;
        self.reviews[pos].resolution_note = clean_reason.clone();
        let resolved = self.reviews[pos].clone();

        self.events.push(SupervisorEvent::ReviewResolved {
            id,
            outcome: "rejected".to_string(),
            note: clean_reason.unwrap_or_else(|| "rejected".to_string()),
        });
        self.broadcast_control_events();
        Ok(resolved)
    }

    /// Preview the structural & capability-risk diff of reloading `next` against the active Canvas
    /// without mutating any supervisor state or running processes.
    pub fn preview_reload(&self, next: &Canvas) -> CanvasDiff {
        let mut current = self.active_canvas.clone();
        current.max_pinned = self.wip_limit;
        for (name, spec) in current.nodes.iter_mut() {
            if let Some(&idx) = self.index.get(name) {
                spec.pinned = self.nodes[idx].pinned;
            }
        }
        let mut diff = diff::diff_canvases(&current, next);
        let effective_limit = next.max_pinned.or(self.wip_limit);
        if let Some(limit) = effective_limit {
            let next_pinned = next.nodes.values().filter(|n| n.pinned).count();
            if next_pinned > limit {
                diff.wip_check_error = Some(format!(
                    "reload exceeds kanban wip limit ({next_pinned}/{limit})"
                ));
            }
        }
        diff
    }

    /// Diff-reconcile a newly parsed Canvas against the live supervisor without disturbing unchanged running nodes.
    ///
    /// Saves the previous generation to an in-memory history stack whenever anything changes so
    /// [`Supervisor::undo_reload`] can reverse a bad edit or bundle upgrade in one step.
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

        let diff = self.preview_reload(&next);
        let escalations = diff.escalation_count();
        if diff.has_changes() {
            let pinned_nodes: BTreeSet<String> = self
                .nodes
                .iter()
                .filter(|n| !n.retired && n.pinned)
                .map(|n| n.spec.name.clone())
                .collect();
            self.canvas_history.push(CanvasGeneration {
                canvas: self.active_canvas.clone(),
                wip_limit: self.wip_limit,
                pinned_nodes,
            });
            if self.canvas_history.len() > MAX_CANVAS_HISTORY {
                self.canvas_history.remove(0);
            }
        }

        let next_wip = next.max_pinned.or(self.wip_limit);
        let (added, updated, removed) = self.apply_canvas_generation(next, next_wip, None)?;
        Ok(ReloadSummary {
            added,
            updated,
            removed,
            escalations,
            undo_available: !self.canvas_history.is_empty(),
        })
    }

    /// Roll back the live Canvas to the immediately preceding generation saved before `reload_canvas`.
    pub fn undo_reload(&mut self) -> io::Result<ReloadSummary> {
        let prev = self.canvas_history.pop().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "no previous canvas generation to undo",
            )
        })?;
        let (added, updated, removed) =
            self.apply_canvas_generation(prev.canvas, prev.wip_limit, Some(&prev.pinned_nodes))?;
        Ok(ReloadSummary {
            added,
            updated,
            removed,
            escalations: 0,
            undo_available: !self.canvas_history.is_empty(),
        })
    }

    fn apply_canvas_generation(
        &mut self,
        next: Canvas,
        next_wip_limit: Option<usize>,
        pinned_override: Option<&BTreeSet<String>>,
    ) -> io::Result<(usize, usize, usize)> {
        self.wip_limit = next_wip_limit;
        self.wires = next.wires.clone();
        self.active_canvas = next.clone();

        let mut added = 0usize;
        let mut updated = 0usize;
        let mut removed = 0usize;

        let next_names: Vec<String> = next.nodes.keys().cloned().collect();

        // 1. Add new nodes and update existing specs/pins.
        for (name, spec) in next.nodes {
            let target_pinned = pinned_override
                .map(|set| set.contains(&name))
                .unwrap_or(spec.pinned);

            if let Some(&idx) = self.index.get(&name) {
                let was_retired = self.nodes[idx].retired;
                let exec_spec_changed = !same_runtime_spec(&self.nodes[idx].spec, &spec);
                let changed =
                    was_retired || self.nodes[idx].spec != spec || self.nodes[idx].pinned != target_pinned;
                self.nodes[idx].retired = false;
                self.nodes[idx].pinned = target_pinned;
                self.nodes[idx].spec = spec;
                if was_retired {
                    added += 1;
                } else if changed {
                    updated += 1;
                }
                // If runtime confinement/command/limits changed on an active or frozen instance,
                // stop the stale process so the updated spec takes effect immediately.
                if exec_spec_changed && self.andon.is_none() {
                    match self.nodes[idx].state {
                        NodeState::Running { pid } => {
                            self.start_stopping(idx, pid, "reload")?;
                        }
                        NodeState::Frozen { pid, .. } => {
                            let n = self.nodes[idx].spec.name.clone();
                            self.controller.thaw(&n, pid)?;
                            self.start_stopping(idx, pid, "reload")?;
                        }
                        _ => {}
                    }
                }
                self.reconcile_node(idx)?;
            } else {
                let idx = self.nodes.len();
                self.index.insert(name, idx);
                self.nodes.push(NodeRuntime {
                    spec,
                    pinned: target_pinned,
                    retired: false,
                    state: NodeState::Stopped,
                    ctrl_fd: None,
                    pidfd: None,
                    stderr_fd: None,
                    stderr_buf: StderrRing::default(),
                    last_error: None,
                    inbound_leases: Vec::new(),
                    andon_frozen: false,
                });
                added += 1;
                self.reconcile_node(idx)?;
            }
        }

        // 2. Retire and unpin nodes removed from the declarative Canvas so GC freezes/stops them cleanly.
        for idx in 0..self.nodes.len() {
            if !next_names.iter().any(|n| n == &self.nodes[idx].spec.name) {
                let was_pinned = self.nodes[idx].pinned;
                self.nodes[idx].retired = true;
                if was_pinned {
                    self.nodes[idx].pinned = false;
                    removed += 1;
                    self.reconcile_node(idx)?;
                }
            }
        }

        Ok((added, updated, removed))
    }

    /// Render the full live Canvas state as blank-line-separated plain-text cards.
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
            if let Some(ref stderr_fd) = node.stderr_fd {
                poll_fds.push(PollFd {
                    fd: stderr_fd.as_raw_fd(),
                    events: POLLIN,
                    revents: 0,
                });
                tags.push(PollTag::Stderr(idx));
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
            let mut stderr_ready: Vec<usize> = Vec::new();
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
                    PollTag::Stderr(idx) => {
                        if (pfd.revents & (POLLIN | POLLHUP | POLLERR)) != 0 {
                            stderr_ready.push(idx);
                        }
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

            // 1. Drain per-node stderr pipes BEFORE reaping so crash diagnostics never race exit.
            for idx in stderr_ready {
                self.drain_node_stderr(idx, MAX_STDERR_DRAIN_CHUNKS);
            }

            // 2. Handle capability lease drops (kernel-GC demand loss).
            for (idx, lease_id) in expired_leases {
                self.drop_lease(idx, lease_id)?;
            }

            // 3. Handle control requests (`PULL <target>`) from running nodes.
            for idx in control_ready {
                self.handle_control_message(idx)?;
            }

            // 4. Handle exited processes via pidfd + non-blocking waitpid.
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

    pub fn shutdown_all(&mut self) -> io::Result<()> {
        // Capture live pinned roots, wip_limit, and snapshot refs BEFORE clearing pins for teardown.
        // Guard against Drop calling shutdown_all() a second time after pins were already cleared!
        let session_to_save = if !self.shutdown_saved_session && self.session_path.is_some() {
            Some(self.capture_session_state())
        } else {
            None
        };

        for node in &mut self.nodes {
            node.pinned = false;
            node.inbound_leases.clear();
        }
        for idx in 0..self.nodes.len() {
            match self.nodes[idx].state {
                NodeState::Running { pid } => {
                    self.start_stopping(idx, pid, "shutdown")?;
                }
                NodeState::Frozen { pid, .. } => {
                    let name = self.nodes[idx].spec.name.clone();
                    if let Err(e) = self.controller.thaw(&name, pid) {
                        self.record_supervisor_io_error(&format!("shutdown.thaw({name})"), &e);
                    }
                    self.start_stopping(idx, pid, "shutdown")?;
                }
                NodeState::Quiescing { .. } | NodeState::Stopping { .. } | NodeState::Stopped => {}
            }
        }
        let deadline =
            Instant::now() + QUIESCE_TIMEOUT + GRACEFUL_STOP_TIMEOUT + Duration::from_millis(500);
        while self.is_any_active() && Instant::now() < deadline {
            self.step(Duration::from_millis(20))?;
        }
        // Final hard kill safety net.
        for idx in 0..self.nodes.len() {
            if let Some(pid) = self.nodes[idx].state.pid() {
                let name = self.nodes[idx].spec.name.clone();
                if let Err(e) = self.controller.kill(&name, pid)
                    && !is_benign_process_gone(&e)
                {
                    self.record_supervisor_io_error(&format!("shutdown.kill({name})"), &e);
                }
                if let Err(e) = self.reap_node(idx) {
                    self.record_supervisor_io_error(&format!("shutdown.reap({name})"), &e);
                }
            }
        }

        if let Some(mut state) = session_to_save
            && let Some(ref path) = self.session_path.clone()
        {
            state.snapshots = self.last_snapshots.clone();
            match state.save_atomic(path) {
                Ok(()) => {
                    self.shutdown_saved_session = true;
                    self.events.push(SupervisorEvent::SessionSaved {
                        path: path.clone(),
                        pinned_nodes: state.pinned,
                    });
                }
                Err(e) => {
                    self.record_supervisor_io_error("session.save", &e);
                }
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
                NodeState::Quiescing { term_at, .. } => Some(term_at),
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
                        // Thaw before QUIESCE/SIGTERM so the process can flush state cleanly.
                        let name = self.nodes[idx].spec.name.clone();
                        self.controller.thaw(&name, pid)?;
                        self.start_stopping(idx, pid, "idle")?;
                    }
                }
                NodeState::Quiescing { pid, term_at } if now >= term_at => {
                    // Quiesce window expired (or ack grace elapsed) -> escalate to SIGTERM.
                    self.start_terminating(idx, pid)?;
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
                if let Err(e) = self.spawn_node(idx) {
                    let name = self.nodes[idx].spec.name.clone();
                    self.record_fault(&name, "spawn_error", e.to_string(), Vec::new());
                    return Err(e);
                }
            }
            (true, NodeState::Frozen { pid, .. }) => {
                let name = self.nodes[idx].spec.name.clone();
                self.controller.thaw(&name, pid)?;
                self.nodes[idx].state = NodeState::Running { pid };
                self.events.push(SupervisorEvent::Thawed { node: name, pid });
            }
            (true, NodeState::Quiescing { pid, .. } | NodeState::Stopping { pid, .. }) => {
                // Force-finish stopping old instance, reap it, then spawn fresh.
                let name = self.nodes[idx].spec.name.clone();
                if let Err(e) = self.controller.kill(&name, pid)
                    && !is_benign_process_gone(&e)
                {
                    self.record_supervisor_io_error(&format!("reconcile.kill({name})"), &e);
                }
                for _ in 0..50 {
                    if self.reap_node(idx)? {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                if matches!(self.nodes[idx].state, NodeState::Stopped) {
                    if let Err(e) = self.spawn_node(idx) {
                        self.record_fault(&name, "spawn_error", e.to_string(), Vec::new());
                        return Err(e);
                    }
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
                    self.start_stopping(idx, pid, "idle")?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn spawn_node(&mut self, idx: usize) -> io::Result<()> {
        let spec = &self.nodes[idx].spec;

        // Verify full Taut bundle integrity (all files + Merkle digest) or pinned binary SHA-256 BEFORE fork().
        if let Some(ref bdir) = spec.bundle_dir {
            bundle::verify_bundle_dir(bdir, spec.bundle_sha256.as_deref())?;
        }
        if let Some(ref expected_hex) = spec.sha256 {
            sha256::verify_executable_sha256(&spec.program, expected_hex)?;
        }

        let (sup_ctrl, child_ctrl) = linux::seqpacket_pair()?;
        let child_ctrl_raw = child_ctrl.as_raw_fd();
        let (stderr_r, stderr_w) = linux::stderr_pipe()?;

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
                if let Some(ref bdir) = spec.bundle_dir {
                    let lib_dir = bdir.join("lib");
                    if lib_dir.is_dir() {
                        policy.exec_paths.push(lib_dir);
                    }
                }
                policy.exec_paths.extend(spec.exec_paths.iter().cloned());
                policy.ro_paths.extend(spec.ro_paths.iter().cloned());
                policy.rw_paths.extend(spec.rw_paths.iter().cloned());
                if let Some(ref sd) = resolved_state_dir {
                    policy.rw_paths.push(sd.clone());
                }
                policy.deny_tcp = !spec.allow_tcp;
                policy.tcp_bind_ports.extend(spec.tcp_bind.iter().copied());
                policy
                    .tcp_connect_ports
                    .extend(spec.tcp_connect.iter().copied());
                policy.scope_ipc = true;
                Some(policy.build_ruleset()?)
            }
            SandboxMode::Off => None,
        };
        let landlock_raw = landlock_ruleset.as_ref().map(|f| f.as_raw_fd());

        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .env(TAUT_CTRL_FD_ENV, child_ctrl_raw.to_string())
            .stdin(Stdio::null())
            .stderr(Stdio::from(stderr_w));
        if let Some(ref sd) = resolved_state_dir {
            cmd.env(TAUT_STATE_DIR_ENV, sd);
        }
        for (k, v) in &spec.env {
            cmd.env(k, v);
        }

        let seccomp_mode = spec.seccomp;

        // Put child into its own session/process group, expose child_ctrl_raw, and enact
        // Landlock + seccomp-bpf (`baseline` or `pure`) before execve (zero child heap allocations).
        unsafe {
            cmd.pre_exec(move || {
                linux::start_new_session()?;
                linux::clear_cloexec(child_ctrl_raw)?;
                if let Some(ll_fd) = landlock_raw {
                    landlock::enforce_in_pre_exec(ll_fd)?;
                }
                match seccomp_mode {
                    SeccompMode::Baseline => seccomp::enforce_baseline_in_pre_exec()?,
                    SeccompMode::Pure => seccomp::enforce_pure_in_pre_exec()?,
                    SeccompMode::Off => {}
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
        if let Err(e) = self.controller.attach(&name, pid, &limits) {
            let _ = linux::send_signal(-(pid as i32), linux::SIGKILL);
            let mut pfd = [linux::PollFd {
                fd: pidfd.as_raw_fd(),
                events: linux::POLLIN,
                revents: 0,
            }];
            let _ = linux::poll_fds(&mut pfd, 200);
            let _ = linux::try_reap(pid);
            let _ = self.controller.cleanup(&name);
            return Err(e);
        }

        self.nodes[idx].ctrl_fd = Some(sup_ctrl);
        self.nodes[idx].pidfd = Some(pidfd);
        self.nodes[idx].stderr_fd = Some(stderr_r);
        self.nodes[idx].stderr_buf.clear();
        self.nodes[idx].last_error = None;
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

    /// Initiate two-phase graceful shutdown: send `QUIESCE <reason>` over `TAUT_CTRL_FD`
    /// first so Taut-native components deterministically flush in-memory state before `SIGTERM`.
    fn start_stopping(&mut self, idx: usize, pid: u32, reason: &str) -> io::Result<()> {
        let name = self.nodes[idx].spec.name.clone();
        if let Some(ctrl_raw) = self.nodes[idx].ctrl_fd.as_ref().map(|f| f.as_raw_fd())
            && linux::send_text(ctrl_raw, &format!("QUIESCE {reason}")).is_ok()
        {
            self.nodes[idx].state = NodeState::Quiescing {
                pid,
                term_at: Instant::now() + QUIESCE_TIMEOUT,
            };
            self.events.push(SupervisorEvent::Quiescing {
                node: name,
                pid,
                reason: reason.to_string(),
            });
            return Ok(());
        }
        self.start_terminating(idx, pid)
    }

    fn start_terminating(&mut self, idx: usize, pid: u32) -> io::Result<()> {
        let name = self.nodes[idx].spec.name.clone();
        // Close control socket to signal EOF cleanly as well.
        self.nodes[idx].ctrl_fd = None;
        if let Err(e) = self.controller.terminate(&name, pid)
            && !is_benign_process_gone(&e)
        {
            return Err(e);
        }
        self.nodes[idx].state = NodeState::Stopping {
            pid,
            kill_at: Instant::now() + GRACEFUL_STOP_TIMEOUT,
        };
        self.events.push(SupervisorEvent::Stopping { node: name, pid });
        Ok(())
    }

    fn send_ctrl_reply(&mut self, fd: std::os::fd::RawFd, context: &str, msg: &str) {
        if let Err(e) = linux::send_text(fd, msg) {
            self.record_supervisor_io_error(context, &e);
        }
    }

    fn handle_control_message(&mut self, from_idx: usize) -> io::Result<()> {
        let Some(ctrl_raw) = self.nodes[from_idx].ctrl_fd.as_ref().map(|f| f.as_raw_fd()) else {
            return Ok(());
        };
        let from_name = self.nodes[from_idx].spec.name.clone();
        match linux::recv_packet_with_fds(ctrl_raw) {
            Ok(None) => {
                // Peer closed its control socket cleanly.
                self.nodes[from_idx].ctrl_fd = None;
                if let NodeState::Quiescing { pid, .. } = self.nodes[from_idx].state {
                    self.nodes[from_idx].state = NodeState::Quiescing {
                        pid,
                        term_at: Instant::now() + QUIESCE_ACK_EXIT_GRACE,
                    };
                }
                Ok(())
            }
            Ok(Some((bytes, _fds))) => {
                let text = String::from_utf8_lossy(&bytes);
                let trimmed = text.trim();
                if trimmed == "QUIESCE_ACK" {
                    if let NodeState::Quiescing { pid, .. } = self.nodes[from_idx].state {
                        self.nodes[from_idx].ctrl_fd = None;
                        self.events.push(SupervisorEvent::Quiesced {
                            node: from_name,
                            pid,
                        });
                        // Give the component a brief grace window to return from main() cleanly
                        // with exit_code=0 before escalating to SIGTERM.
                        self.nodes[from_idx].state = NodeState::Quiescing {
                            pid,
                            term_at: Instant::now() + QUIESCE_ACK_EXIT_GRACE,
                        };
                    }
                    Ok(())
                } else if let Some(target_name) = trimmed.strip_prefix("PULL ") {
                    let target_name = target_name.trim();
                    self.handle_pull_request(from_idx, target_name)
                } else if let Some(reason) = trimmed.strip_prefix("ANDON ") {
                    // Reply before freezing the caller so its control call returns cleanly.
                    self.send_ctrl_reply(
                        ctrl_raw,
                        &format!("control.node_andon_ack({from_name})"),
                        "OK andon pulled",
                    );
                    self.pull_andon(&from_name, reason.trim())
                } else {
                    self.send_ctrl_reply(
                        ctrl_raw,
                        &format!("control.node_unknown_cmd({from_name})"),
                        "ERR unknown command",
                    );
                    Ok(())
                }
            }
            Err(e) => {
                self.nodes[from_idx].ctrl_fd = None;
                self.record_supervisor_io_error(&format!("control.node_recv({from_name})"), &e);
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
            self.send_ctrl_reply(
                from_ctrl,
                &format!("pull.reply({from_name})"),
                &format!("ERR {reason}"),
            );
            self.record_fault(&from_name, "pull_rejected", &reason, Vec::new());
            self.events.push(SupervisorEvent::PullRejected {
                from: from_name,
                to: target_name.to_string(),
                reason,
            });
            return Ok(());
        }

        // 1. Enforce default-deny capability pull policy (manifest whitelist unless `pulls: any`).
        if !self.nodes[from_idx].spec.pulls.allows(target_name) {
            let reason =
                format!("pull denied by manifest: {from_name} may not pull {target_name}");
            self.send_ctrl_reply(
                from_ctrl,
                &format!("pull.reply({from_name})"),
                &format!("ERR {reason}"),
            );
            self.record_fault(&from_name, "pull_rejected", &reason, Vec::new());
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
            self.send_ctrl_reply(
                from_ctrl,
                &format!("pull.reply({from_name})"),
                &format!("ERR {reason}"),
            );
            self.record_fault(&from_name, "pull_rejected", &reason, Vec::new());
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
        if self.nodes[target_idx].retired {
            let reason = format!("node '{target_name}' was removed from active canvas");
            self.send_ctrl_reply(
                from_ctrl,
                &format!("pull.reply({from_name})"),
                &format!("ERR {reason}"),
            );
            self.record_fault(&from_name, "pull_rejected", &reason, Vec::new());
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

        // 2. Runtime DAG cycle guard: prevent refcount GC deadlocks (A -> B -> ... -> A).
        if let Some(cycle_path) = self.detect_runtime_cycle(from_idx, target_idx) {
            let reason = format!("cycle detected: {}", cycle_path.join(" -> "));
            self.send_ctrl_reply(
                from_ctrl,
                &format!("pull.reply({from_name})"),
                &format!("ERR {reason}"),
            );
            self.record_fault(&from_name, "pull_rejected", &reason, Vec::new());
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
            self.send_ctrl_reply(
                from_ctrl,
                &format!("pull.reply({from_name})"),
                &format!("ERR failed to start {to_name}: {e}"),
            );
            return Ok(());
        }

        let target_ctrl = match self.nodes[target_idx].ctrl_fd.as_ref() {
            Some(f) => f.as_raw_fd(),
            None => {
                self.nodes[target_idx]
                    .inbound_leases
                    .retain(|l| l.id != lease_id);
                self.send_ctrl_reply(
                    from_ctrl,
                    &format!("pull.reply({from_name})"),
                    &format!("ERR {to_name} control unavailable"),
                );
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
            if let Err(re) = self.reconcile_node(target_idx) {
                self.record_supervisor_io_error(&format!("pull.rollback_reconcile({to_name})"), &re);
            }
            self.record_supervisor_io_error(&format!("pull.accept({to_name})"), &e);
            self.send_ctrl_reply(
                from_ctrl,
                &format!("pull.reply({from_name})"),
                &format!("ERR accept failed: {e}"),
            );
            return Ok(());
        }

        // Deliver client end of direct data channel + exclusive lease write fd to requester A.
        if let Err(e) = linux::send_packet_with_fds(
            from_ctrl,
            format!("GRANT {to_name}").as_bytes(),
            &[data_a.as_raw_fd(), lease_w.as_raw_fd()],
        ) {
            self.nodes[target_idx]
                .inbound_leases
                .retain(|l| l.id != lease_id);
            if let Err(re) = self.reconcile_node(target_idx) {
                self.record_supervisor_io_error(&format!("pull.rollback_reconcile({to_name})"), &re);
            }
            self.record_supervisor_io_error(&format!("pull.grant({from_name})"), &e);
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
            self.send_ctrl_reply(client_fd, "external_pull.reply", &format!("ERR {reason}"));
            self.record_fault("external", "pull_rejected", &reason, Vec::new());
            self.events.push(SupervisorEvent::PullRejected {
                from: "external".to_string(),
                to: target_name.to_string(),
                reason,
            });
            return Ok(());
        }

        let Some(&target_idx) = self.index.get(target_name) else {
            let reason = format!("unknown node {target_name}");
            self.send_ctrl_reply(client_fd, "external_pull.reply", &format!("ERR {reason}"));
            self.record_fault("external", "pull_rejected", &reason, Vec::new());
            self.events.push(SupervisorEvent::PullRejected {
                from: "external".to_string(),
                to: target_name.to_string(),
                reason,
            });
            return Ok(());
        };
        if self.nodes[target_idx].retired {
            let reason = format!("node '{target_name}' was removed from active canvas");
            self.send_ctrl_reply(client_fd, "external_pull.reply", &format!("ERR {reason}"));
            self.record_fault("external", "pull_rejected", &reason, Vec::new());
            self.events.push(SupervisorEvent::PullRejected {
                from: "external".to_string(),
                to: target_name.to_string(),
                reason,
            });
            return Ok(());
        }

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
            self.send_ctrl_reply(
                client_fd,
                "external_pull.reply",
                &format!("ERR failed to start {to_name}: {e}"),
            );
            return Ok(());
        }

        let target_ctrl = match self.nodes[target_idx].ctrl_fd.as_ref() {
            Some(f) => f.as_raw_fd(),
            None => {
                self.nodes[target_idx]
                    .inbound_leases
                    .retain(|l| l.id != lease_id);
                self.send_ctrl_reply(
                    client_fd,
                    "external_pull.reply",
                    &format!("ERR {to_name} control unavailable"),
                );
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
            if let Err(re) = self.reconcile_node(target_idx) {
                self.record_supervisor_io_error(
                    &format!("external_pull.rollback_reconcile({to_name})"),
                    &re,
                );
            }
            self.record_supervisor_io_error(&format!("external_pull.accept({to_name})"), &e);
            self.send_ctrl_reply(
                client_fd,
                "external_pull.reply",
                &format!("ERR accept failed: {e}"),
            );
            return Ok(());
        }

        if let Err(e) = linux::send_packet_with_fds(
            client_fd,
            format!("GRANT {to_name}").as_bytes(),
            &[data_a.as_raw_fd(), lease_w.as_raw_fd()],
        ) {
            self.nodes[target_idx]
                .inbound_leases
                .retain(|l| l.id != lease_id);
            if let Err(re) = self.reconcile_node(target_idx) {
                self.record_supervisor_io_error(
                    &format!("external_pull.rollback_reconcile({to_name})"),
                    &re,
                );
            }
            self.record_supervisor_io_error("external_pull.grant", &e);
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
        let was_stopping = matches!(
            self.nodes[idx].state,
            NodeState::Stopping { .. } | NodeState::Quiescing { .. }
        );
        match linux::try_reap(pid) {
            Ok(Some(status)) => {
                // Drain any final stderr bytes written immediately before exit!
                self.drain_node_stderr(idx, 256);
                self.nodes[idx].stderr_buf.flush_partial();
                self.nodes[idx].stderr_fd = None;

                let name = self.nodes[idx].spec.name.clone();
                let memory_max = self.nodes[idx].spec.limits.memory_max;
                // Check cgroup memory.events BEFORE cleanup removes the node's cgroup dir!
                let oom_killed = self.controller.check_oom_killed(&name);
                let unexpected_crash = !was_stopping && status != 0;
                let trigger_crash_andon = unexpected_crash && self.nodes[idx].spec.andon_on_crash;

                self.nodes[idx].ctrl_fd = None;
                self.nodes[idx].pidfd = None;
                self.nodes[idx].state = NodeState::Stopped;
                self.nodes[idx].andon_frozen = false;
                // Unpin on unexpected exit/crash so we don't spin-loop restarting (Andon principle),
                // but preserve a fresh `pinned = true` if we were reaping a superseded stopping instance.
                if !was_stopping {
                    self.nodes[idx].pinned = false;
                }
                if let Err(e) = self.controller.cleanup(&name)
                    && e.kind() != io::ErrorKind::NotFound
                {
                    self.record_supervisor_io_error(&format!("reap.cleanup({name})"), &e);
                }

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

                let stderr_tail = self.nodes[idx].stderr_buf.tail(ANDON_STDERR_TAIL_LINES);
                if oom_killed {
                    let msg = match memory_max {
                        Some(bytes) => format!("cgroup OOM kill (memory_max={bytes})"),
                        None => "cgroup OOM kill".to_string(),
                    };
                    self.record_fault(&name, "oom", &msg, stderr_tail);
                    if let Err(e) = self.pull_andon(&name, &msg) {
                        self.record_supervisor_io_error(&format!("reap.andon({name})"), &e);
                    }
                } else if unexpected_crash {
                    let status_desc = linux::format_wait_status(status);
                    let crash_msg = format!("unexpected crash ({status_desc})");
                    self.record_fault(&name, "crash", &crash_msg, stderr_tail.clone());
                    if trigger_crash_andon {
                        let andon_reason = match stderr_tail.last() {
                            Some(line) if !line.is_empty() => {
                                format!("{crash_msg} | stderr: {line}")
                            }
                            _ => crash_msg,
                        };
                        if let Err(e) = self.pull_andon(&name, &andon_reason) {
                            self.record_supervisor_io_error(&format!("reap.andon({name})"), &e);
                        }
                    }
                }
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(e) if e.raw_os_error() == Some(10) => {
                // ECHILD: already reaped
                self.drain_node_stderr(idx, 256);
                self.nodes[idx].stderr_buf.flush_partial();
                self.nodes[idx].stderr_fd = None;
                let name = self.nodes[idx].spec.name.clone();
                self.nodes[idx].ctrl_fd = None;
                self.nodes[idx].pidfd = None;
                self.nodes[idx].state = NodeState::Stopped;
                if let Err(ce) = self.controller.cleanup(&name)
                    && ce.kind() != io::ErrorKind::NotFound
                {
                    self.record_supervisor_io_error(&format!("reap.cleanup({name})"), &ce);
                }
                Ok(true)
            }
            Err(e) => Err(e),
        }
    }
}

fn is_benign_process_gone(err: &io::Error) -> bool {
    err.raw_os_error() == Some(3) || err.kind() == io::ErrorKind::NotFound
}

impl<C: ProcessController> Drop for Supervisor<C> {
    fn drop(&mut self) {
        let _ = self.shutdown_all();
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

fn same_runtime_spec(a: &NodeSpec, b: &NodeSpec) -> bool {
    a.program == b.program
        && a.args == b.args
        && a.env == b.env
        && a.state_dir == b.state_dir
        && a.ro_paths == b.ro_paths
        && a.rw_paths == b.rw_paths
        && a.exec_paths == b.exec_paths
        && a.allow_tcp == b.allow_tcp
        && a.tcp_bind == b.tcp_bind
        && a.tcp_connect == b.tcp_connect
        && a.sandbox == b.sandbox
        && a.seccomp == b.seccomp
        && a.sha256 == b.sha256
        && a.bundle_dir == b.bundle_dir
        && a.bundle_sha256 == b.bundle_sha256
        && a.limits == b.limits
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::freezer::SignalGroupController;
    use std::fs::File;

    #[test]
    fn stderr_ring_bounds_lines_and_truncates_oversized_lines() {
        let mut ring = StderrRing::default();
        for i in 0..(MAX_STDERR_LINES + 10) {
            ring.push_bytes(format!("line-{i}\r\n").as_bytes());
        }
        let all = ring.all_lines();
        assert_eq!(all.len(), MAX_STDERR_LINES);
        assert_eq!(all[0], "line-10");
        assert_eq!(all.last().unwrap(), &format!("line-{}", MAX_STDERR_LINES + 9));

        // Partial line without newline is immediately observable in tail/last_line.
        let huge = "x".repeat(MAX_STDERR_LINE_BYTES + 120);
        ring.push_bytes(huge.as_bytes());
        let last = ring.last_line().expect("partial line visible");
        assert!(last.ends_with("..."), "oversized line must be truncated");
        assert_eq!(last.len(), MAX_STDERR_LINE_BYTES + 3);
    }

    #[test]
    fn journal_flush_error_is_surfaced_without_silent_drop_or_spam() {
        let tmp = std::env::temp_dir().join(format!(
            "taut-sup-journal-err-{}.log",
            std::process::id()
        ));
        fs::write(&tmp, "").expect("seed file");
        // Open strictly READ-ONLY so any write inside Journal::flush_events fails with EBADF.
        let ro_file = File::open(&tmp).expect("open read-only");
        let journal = Journal::from_file(&tmp, ro_file);

        let canvas = Canvas::parse("canvas:\nmax_pinned: 0\n\nnode: a\ncmd: /bin/true\n")
            .expect("parse canvas");
        let mut sup = Supervisor::new(canvas, SignalGroupController);
        // No events yet -> initial attach flush writes 0 bytes and succeeds.
        sup.attach_journal_instance(journal).expect("attach ro journal");

        // Trigger a WIP limit event -> broadcast_control_events attempts to flush to the read-only fd.
        assert!(sup.pin("a").is_err());

        // Second broadcast with the same persistent error must NOT spam duplicate SupervisorError events.
        sup.broadcast_control_events();

        let sup_errs: Vec<_> = sup
            .events()
            .iter()
            .filter(|e| matches!(e, SupervisorEvent::SupervisorError { context, .. } if context == "journal.flush"))
            .collect();
        assert_eq!(
            sup_errs.len(),
            1,
            "expected exactly 1 deduplicated journal.flush SupervisorError, got {:?}",
            sup.events()
        );

        assert!(
            sup.faults()
                .iter()
                .any(|f| f.source == "supervisor" && f.kind == "io_error" && f.message.contains("journal.flush")),
            "expected supervisor io_error fault, got {:?}",
            sup.faults()
        );

        let status = sup.format_status_cards();
        assert!(status.contains("journal_error:"), "{status}");
        assert!(status.contains("last_fault: [supervisor/io_error]"), "{status}");

        let _ = fs::remove_file(&tmp);
    }
}
