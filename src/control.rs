//! Live Canvas control plane over an owner-only `AF_UNIX` `SOCK_SEQPACKET` socket.
//!
//! Protocol (plain-text cards, framed atomically by `SOCK_SEQPACKET`):
//! - `STATUS`         -> multi-card snapshot of backend & every Canvas node
//! - `PIN <node>`     -> pin node as GC root & reconcile
//! - `UNPIN <node>`   -> unpin node & reconcile (cascades freeze/stop)
//! - `EVENTS`         -> full recorded session event log
//! - `WATCH`          -> subscribes socket to live `SupervisorEvent` cards
//! - `RELOAD <path>`  -> parse declarative Canvas file and diff-reconcile live
//! - `SHUTDOWN`       -> gracefully stop/reap all nodes and exit daemon

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use crate::client::CapabilityHandle;
use crate::linux;
use crate::supervisor::SupervisorEvent;

/// Resolve the rootless control socket path for a named Taut instance (`$XDG_RUNTIME_DIR/<name>.sock`
/// or `/tmp/<name>-<uid>.sock`), matching `systemd --user` `%t/<name>.sock`.
pub fn named_socket_path(name: &str) -> io::Result<PathBuf> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid instance name '{name}' (expected ASCII alphanumeric, '-', or '_')"
            ),
        ));
    }
    if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR") {
        let p = PathBuf::from(dir);
        if p.is_dir() {
            return Ok(p.join(format!("{name}.sock")));
        }
    }
    Ok(std::env::temp_dir().join(format!("{name}-{}.sock", linux::current_uid())))
}

/// Default rootless control socket path (`$XDG_RUNTIME_DIR/taut.sock` or `/tmp/taut-<uid>.sock`).
pub fn default_socket_path() -> PathBuf {
    named_socket_path("taut").expect("valid default instance name")
}

/// Format a single `SupervisorEvent` as a concise plain-text card.
pub fn format_event_card(seq: usize, ev: &SupervisorEvent) -> String {
    match ev {
        SupervisorEvent::Spawned { node, pid } => {
            format!("seq: {seq}\nevent: spawned\nnode: {node}\npid: {pid}")
        }
        SupervisorEvent::Confined {
            node,
            pid,
            state_dir,
        } => {
            let sd = state_dir
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "none".to_string());
            format!("seq: {seq}\nevent: confined\nnode: {node}\npid: {pid}\nstate_dir: {sd}")
        }
        SupervisorEvent::PullGranted { from, to, lease_id } => {
            format!("seq: {seq}\nevent: pull_granted\nfrom: {from}\nto: {to}\nlease_id: {lease_id}")
        }
        SupervisorEvent::PullRejected { from, to, reason } => {
            format!("seq: {seq}\nevent: pull_rejected\nfrom: {from}\nto: {to}\nreason: {reason}")
        }
        SupervisorEvent::LeaseReleased { from, to, lease_id } => {
            format!(
                "seq: {seq}\nevent: lease_released\nfrom: {from}\nto: {to}\nlease_id: {lease_id}"
            )
        }
        SupervisorEvent::Frozen { node, pid } => {
            format!("seq: {seq}\nevent: frozen\nnode: {node}\npid: {pid}")
        }
        SupervisorEvent::Thawed { node, pid } => {
            format!("seq: {seq}\nevent: thawed\nnode: {node}\npid: {pid}")
        }
        SupervisorEvent::Stopping { node, pid } => {
            format!("seq: {seq}\nevent: stopping\nnode: {node}\npid: {pid}")
        }
        SupervisorEvent::Quiescing { node, pid, reason } => {
            format!("seq: {seq}\nevent: quiescing\nnode: {node}\npid: {pid}\nreason: {reason}")
        }
        SupervisorEvent::Quiesced { node, pid } => {
            format!("seq: {seq}\nevent: quiesced\nnode: {node}\npid: {pid}")
        }
        SupervisorEvent::SessionSaved { path, pinned_nodes } => {
            let pinned = if pinned_nodes.is_empty() {
                "none".to_string()
            } else {
                pinned_nodes.join(", ")
            };
            format!(
                "seq: {seq}\nevent: session_saved\npath: {}\npinned: {pinned}",
                path.display()
            )
        }
        SupervisorEvent::SessionRestored {
            path,
            pinned_nodes,
            wip_limit,
        } => {
            let pinned = if pinned_nodes.is_empty() {
                "none".to_string()
            } else {
                pinned_nodes.join(", ")
            };
            let wip = wip_limit
                .map(|n| n.to_string())
                .unwrap_or_else(|| "unlimited".to_string());
            format!(
                "seq: {seq}\nevent: session_restored\npath: {}\npinned: {pinned}\nwip_limit: {wip}",
                path.display()
            )
        }
        SupervisorEvent::Killed { node, pid } => {
            format!("seq: {seq}\nevent: killed\nnode: {node}\npid: {pid}")
        }
        SupervisorEvent::Exited { node, pid, status } => {
            format!("seq: {seq}\nevent: exited\nnode: {node}\npid: {pid}\nstatus: {status}")
        }
        SupervisorEvent::SnapshotCreated {
            node,
            snap_id,
            label,
        } => {
            format!("seq: {seq}\nevent: snapshot_created\nnode: {node}\nsnap_id: {snap_id}\nlabel: {label}")
        }
        SupervisorEvent::StateRestored { node, snap_id } => {
            format!("seq: {seq}\nevent: state_restored\nnode: {node}\nsnap_id: {snap_id}")
        }
        SupervisorEvent::TxStarted {
            node,
            tx_id,
            base_snap,
        } => {
            format!("seq: {seq}\nevent: tx_started\nnode: {node}\ntx_id: {tx_id}\nbase_snap: {base_snap}")
        }
        SupervisorEvent::TxCommitted {
            node,
            tx_id,
            commit_snap,
        } => {
            format!(
                "seq: {seq}\nevent: tx_committed\nnode: {node}\ntx_id: {tx_id}\ncommit_snap: {commit_snap}"
            )
        }
        SupervisorEvent::TxRolledBack {
            node,
            tx_id,
            restored_snap,
        } => {
            format!(
                "seq: {seq}\nevent: tx_rolled_back\nnode: {node}\ntx_id: {tx_id}\nrestored_snap: {restored_snap}"
            )
        }
        SupervisorEvent::AndonPulled {
            source,
            reason,
            frozen_nodes,
        } => {
            let frozen = if frozen_nodes.is_empty() {
                "none".to_string()
            } else {
                frozen_nodes.join(", ")
            };
            format!(
                "seq: {seq}\nevent: andon_pulled\nsource: {source}\nreason: {reason}\nfrozen_nodes: {frozen}"
            )
        }
        SupervisorEvent::AndonCleared { resumed_nodes } => {
            let resumed = if resumed_nodes.is_empty() {
                "none".to_string()
            } else {
                resumed_nodes.join(", ")
            };
            format!("seq: {seq}\nevent: andon_cleared\nresumed_nodes: {resumed}")
        }
        SupervisorEvent::WipLimitHit {
            node,
            current,
            limit,
        } => {
            format!(
                "seq: {seq}\nevent: wip_limit_hit\nnode: {node}\ncurrent: {current}\nlimit: {limit}"
            )
        }
        SupervisorEvent::OomKilled {
            node,
            pid,
            memory_max,
        } => {
            let lim = memory_max
                .map(|b| b.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            format!("seq: {seq}\nevent: oom_killed\nnode: {node}\npid: {pid}\nmemory_max: {lim}")
        }
        SupervisorEvent::ReactorReaction {
            tag,
            level,
            node,
            inputs,
            outputs,
        } => {
            format!(
                "seq: {seq}\nevent: reactor_reaction\ntag: {tag}\nlevel: {level}\nnode: {node}\nin: {inputs}\nout: {outputs}"
            )
        }
        SupervisorEvent::SupervisorError { context, error } => {
            format!("seq: {seq}\nevent: supervisor_error\ncontext: {context}\nerror: {error}")
        }
        SupervisorEvent::ReviewProposed {
            id,
            source,
            kind,
            risk_level,
            summary,
        } => {
            format!(
                "seq: {seq}\nevent: review_proposed\nreview_id: {id}\nsource: {source}\nkind: {kind}\nrisk_level: {risk_level}\nsummary: {summary}"
            )
        }
        SupervisorEvent::ReviewResolved { id, outcome, note } => {
            format!(
                "seq: {seq}\nevent: review_resolved\nreview_id: {id}\noutcome: {outcome}\nnote: {note}"
            )
        }
    }
}

pub struct ControlServer {
    sock_path: PathBuf,
    pub(crate) listener: OwnedFd,
    pub(crate) pending_clients: Vec<(u64, OwnedFd)>,
    pub(crate) watchers: Vec<(u64, OwnedFd)>,
    next_conn_id: u64,
    last_broadcast_idx: usize,
    pub(crate) shutdown_requested: bool,
}

impl ControlServer {
    pub fn bind(sock_path: impl Into<PathBuf>) -> io::Result<Self> {
        let sock_path = sock_path.into();
        let listener = linux::seqpacket_bind(&sock_path)?;
        Ok(Self {
            sock_path,
            listener,
            pending_clients: Vec::new(),
            watchers: Vec::new(),
            next_conn_id: 1,
            last_broadcast_idx: 0,
            shutdown_requested: false,
        })
    }

    pub fn sock_path(&self) -> &Path {
        &self.sock_path
    }

    pub(crate) fn accept_all(&mut self) -> io::Result<()> {
        while let Some(fd) = linux::seqpacket_accept(self.listener.as_raw_fd())? {
            let id = self.next_conn_id;
            self.next_conn_id += 1;
            self.pending_clients.push((id, fd));
        }
        Ok(())
    }

    pub(crate) fn take_pending(&mut self, conn_id: u64) -> Option<OwnedFd> {
        let pos = self.pending_clients.iter().position(|(id, _)| *id == conn_id)?;
        Some(self.pending_clients.swap_remove(pos).1)
    }

    pub(crate) fn add_watcher(&mut self, fd: OwnedFd, current_event_len: usize) {
        let id = self.next_conn_id;
        self.next_conn_id += 1;
        // Start streaming from current cursor so watcher sees live events going forward.
        if self.watchers.is_empty() {
            self.last_broadcast_idx = current_event_len;
        }
        self.watchers.push((id, fd));
    }

    pub(crate) fn drop_watcher(&mut self, conn_id: u64) {
        self.watchers.retain(|(id, _)| *id != conn_id);
    }

    pub(crate) fn broadcast_new_events(
        &mut self,
        events: &[SupervisorEvent],
    ) -> Vec<(u64, io::Error)> {
        let mut errors: Vec<(u64, io::Error)> = Vec::new();
        if self.watchers.is_empty() {
            self.last_broadcast_idx = events.len();
            return errors;
        }
        if self.last_broadcast_idx >= events.len() {
            return errors;
        }
        let mut dead: Vec<u64> = Vec::new();
        for (seq, ev) in events.iter().enumerate().skip(self.last_broadcast_idx) {
            let card = format_event_card(seq + 1, ev);
            for (id, fd) in &self.watchers {
                if dead.contains(id) {
                    continue;
                }
                if let Err(e) = linux::send_text(fd.as_raw_fd(), &card) {
                    dead.push(*id);
                    errors.push((*id, e));
                }
            }
        }
        self.last_broadcast_idx = events.len();
        if !dead.is_empty() {
            self.watchers.retain(|(id, _)| !dead.contains(id));
        }
        errors
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.sock_path);
    }
}

/// Send one control command card to a running `taut daemon` and return the response card.
pub fn send_command(sock_path: &Path, command: &str) -> io::Result<String> {
    let fd = linux::seqpacket_connect(sock_path)?;
    linux::send_text(fd.as_raw_fd(), command)?;
    match linux::recv_packet_with_fds(fd.as_raw_fd())? {
        None => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "daemon closed control connection",
        )),
        Some((bytes, _)) => String::from_utf8(bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
    }
}

/// Connect to a running `taut daemon` and subscribe to live `SupervisorEvent` cards.
pub fn open_watch(sock_path: &Path) -> io::Result<OwnedFd> {
    let fd = linux::seqpacket_connect(sock_path)?;
    linux::send_text(fd.as_raw_fd(), "WATCH")?;
    let Some((bytes, _)) = linux::recv_packet_with_fds(fd.as_raw_fd())? else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "daemon closed watch connection",
        ));
    };
    let reply = String::from_utf8_lossy(&bytes);
    if !reply.starts_with("OK") {
        return Err(io::Error::other(reply.to_string()));
    }
    Ok(fd)
}

/// Read the next streamed event card from a `WATCH` fd (`Ok(None)` on daemon shutdown/EOF).
pub fn recv_watch_card(fd: &OwnedFd) -> io::Result<Option<String>> {
    match linux::recv_packet_with_fds(fd.as_raw_fd())? {
        None => Ok(None),
        Some((bytes, _)) => String::from_utf8(bytes)
            .map(Some)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
    }
}

/// Pull a live capability handle (`data_fd` + kernel `lease_fd`) to `node` directly from an
/// external CLI or agent over the `taut daemon` control socket (`SCM_RIGHTS`).
///
/// Dropping the returned [`CapabilityHandle`] immediately closes the kernel lease and signals
/// loss of demand to the supervisor (`POLLHUP`).
pub fn pull_external(sock_path: &Path, node: &str) -> io::Result<CapabilityHandle> {
    let fd = linux::seqpacket_connect(sock_path)?;
    linux::send_text(fd.as_raw_fd(), &format!("PULL {node}"))?;
    let Some((bytes, mut fds)) = linux::recv_packet_with_fds(fd.as_raw_fd())? else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "daemon closed control connection",
        ));
    };
    let msg = String::from_utf8_lossy(&bytes);
    if let Some(err) = msg.strip_prefix("ERR ") {
        return Err(io::Error::other(err.to_string()));
    }
    if !msg.starts_with("GRANT ") || fds.len() != 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected daemon pull reply '{msg}' with {} fds", fds.len()),
        ));
    }
    let lease_fd = fds.pop().unwrap();
    let data_fd = fds.pop().unwrap();
    Ok(CapabilityHandle::new(data_fd, lease_fd))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_socket_path_matches_systemd_convention_and_rejects_traversal() {
        let p = named_socket_path("taut-myapp").expect("valid named socket");
        let file = p.file_name().and_then(|s| s.to_str()).unwrap();
        assert!(
            file == "taut-myapp.sock" || file.starts_with("taut-myapp-"),
            "unexpected socket filename: {file}"
        );
        assert!(named_socket_path("").is_err());
        assert!(named_socket_path("../escape").is_err());
        assert!(named_socket_path("a/b").is_err());
        assert!(named_socket_path("has space").is_err());
    }
}
