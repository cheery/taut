//! Tiny client helper for Taut-native components.
//!
//! Each component inherits a `SOCK_SEQPACKET` control socket from the supervisor
//! via the `TAUT_CTRL_FD` environment variable.
//!
//! Protocol cards (framed by `SOCK_SEQPACKET`):
//! - Component -> Supervisor: `PULL <target>` | `ANDON <reason>` | `QUIESCE_ACK`
//! - Supervisor -> Component: `GRANT <target>` + `[data_fd, lease_fd]`
//! - Supervisor -> Component: `ACCEPT <caller>` + `[data_fd]`
//! - Supervisor -> Component: `QUIESCE <reason>`
//! - Supervisor -> Component: `ERR <reason>`

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;

use crate::linux;

pub const TAUT_CTRL_FD_ENV: &str = "TAUT_CTRL_FD";
pub const TAUT_STATE_DIR_ENV: &str = "TAUT_STATE_DIR";

/// A capability handle to another Canvas node.
///
/// Holding this struct keeps the kernel lease fd open; dropping it (or crashing
/// the owning process) closes both fds immediately and signals loss of demand
/// to the supervisor via kernel `POLLHUP`.
pub struct CapabilityHandle {
    pub data_fd: OwnedFd,
    _lease_fd: OwnedFd,
}

impl CapabilityHandle {
    pub(crate) fn new(data_fd: OwnedFd, lease_fd: OwnedFd) -> Self {
        Self {
            data_fd,
            _lease_fd: lease_fd,
        }
    }

    pub fn send_card(&self, text: &str) -> io::Result<()> {
        linux::send_text(self.data_fd.as_raw_fd(), text)
    }

    pub fn recv_card(&self) -> io::Result<Option<String>> {
        match linux::recv_packet_with_fds(self.data_fd.as_raw_fd())? {
            None => Ok(None),
            Some((bytes, _fds)) => String::from_utf8(bytes)
                .map(Some)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
        }
    }
}

/// Incoming supervisor control event delivered over `TAUT_CTRL_FD`.
pub enum ControlEvent {
    /// A peer pulled this component; communicate directly over `data_fd`.
    Accept { caller: String, data_fd: OwnedFd },
    /// Supervisor is requesting a deterministic graceful flush before shutdown (`SIGTERM`).
    /// Component should flush in-memory state to `TAUT_STATE_DIR`, call `ack_quiesce()`, and exit.
    Quiesce { reason: String },
}

pub struct TautClient {
    ctrl_fd: OwnedFd,
    /// Control events (`ACCEPT`/`QUIESCE`) that arrived while awaiting a synchronous `PULL`/`ANDON` reply.
    pending_events: RefCell<VecDeque<ControlEvent>>,
}

impl TautClient {
    /// Attach to the supervisor control socket inherited via `TAUT_CTRL_FD`.
    pub fn from_env() -> io::Result<Self> {
        let raw_str = std::env::var(TAUT_CTRL_FD_ENV).map_err(|_| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("missing {TAUT_CTRL_FD_ENV} environment variable"),
            )
        })?;
        let raw: RawFd = raw_str.parse().map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("invalid fd: {e}"))
        })?;
        Ok(Self {
            ctrl_fd: unsafe { OwnedFd::from_raw_fd(raw) },
            pending_events: RefCell::new(VecDeque::new()),
        })
    }

    pub fn ctrl_raw_fd(&self) -> RawFd {
        self.ctrl_fd.as_raw_fd()
    }

    /// True if any supervisor `ACCEPT` or `QUIESCE` events were buffered during an earlier `pull()`/`pull_andon()`.
    /// Callers multiplexing `ctrl_raw_fd()` in `poll()` should drain these via `next_event()`/`accept()` before sleeping.
    pub fn has_pending_events(&self) -> bool {
        !self.pending_events.borrow().is_empty()
    }

    /// Return the explicit supervisor-granted state directory (`TAUT_STATE_DIR`), if declared.
    pub fn state_dir() -> io::Result<PathBuf> {
        let val = std::env::var(TAUT_STATE_DIR_ENV).map_err(|_| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("missing {TAUT_STATE_DIR_ENV} environment variable"),
            )
        })?;
        Ok(PathBuf::from(val))
    }

    fn try_buffer_async_event(&self, msg: &str, fds: &mut Vec<OwnedFd>) -> io::Result<bool> {
        if let Some(caller) = msg.strip_prefix("ACCEPT ") {
            let data_fd = fds.pop().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "ACCEPT missing data fd")
            })?;
            self.pending_events.borrow_mut().push_back(ControlEvent::Accept {
                caller: caller.to_string(),
                data_fd,
            });
            return Ok(true);
        }
        if msg == "QUIESCE" || msg.starts_with("QUIESCE ") {
            let reason = msg
                .strip_prefix("QUIESCE")
                .unwrap_or("")
                .trim()
                .to_string();
            self.pending_events
                .borrow_mut()
                .push_back(ControlEvent::Quiesce { reason });
            return Ok(true);
        }
        Ok(false)
    }

    /// Pull a capability handle to `target` from the supervisor.
    ///
    /// Any `ACCEPT` or `QUIESCE` packets already queued on `TAUT_CTRL_FD` ahead of the
    /// supervisor's `GRANT`/`ERR` reply are buffered and returned by subsequent `next_event()`/`accept()` calls.
    pub fn pull(&self, target: &str) -> io::Result<CapabilityHandle> {
        linux::send_text(self.ctrl_fd.as_raw_fd(), &format!("PULL {target}"))?;
        loop {
            let Some((bytes, mut fds)) = linux::recv_packet_with_fds(self.ctrl_fd.as_raw_fd())?
            else {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "supervisor closed control socket",
                ));
            };
            let msg = String::from_utf8_lossy(&bytes);
            if self.try_buffer_async_event(&msg, &mut fds)? {
                continue;
            }
            if let Some(err) = msg.strip_prefix("ERR ") {
                return Err(io::Error::other(err.to_string()));
            }
            if !msg.starts_with("GRANT ") || fds.len() != 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected supervisor reply '{msg}' with {} fds", fds.len()),
                ));
            }
            let lease_fd = fds.pop().unwrap();
            let data_fd = fds.pop().unwrap();
            return Ok(CapabilityHandle {
                data_fd,
                _lease_fd: lease_fd,
            });
        }
    }

    /// Pull the Canvas Andon cord from inside a Taut-native component, halting the line for human inspection.
    pub fn pull_andon(&self, reason: &str) -> io::Result<()> {
        linux::send_text(self.ctrl_fd.as_raw_fd(), &format!("ANDON {reason}"))?;
        loop {
            let Some((bytes, mut fds)) = linux::recv_packet_with_fds(self.ctrl_fd.as_raw_fd())?
            else {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "supervisor closed control socket",
                ));
            };
            let msg = String::from_utf8_lossy(&bytes);
            if self.try_buffer_async_event(&msg, &mut fds)? {
                continue;
            }
            if let Some(err) = msg.strip_prefix("ERR ") {
                return Err(io::Error::other(err.to_string()));
            }
            return Ok(());
        }
    }

    /// Acknowledge a supervisor `QUIESCE` request after flushing in-memory state cleanly.
    pub fn ack_quiesce(&self) -> io::Result<()> {
        linux::send_text(self.ctrl_fd.as_raw_fd(), "QUIESCE_ACK")
    }

    /// Block waiting for the next supervisor control event (`ACCEPT` or `QUIESCE`).
    /// Returns `Ok(None)` when the supervisor closes the control socket.
    pub fn next_event(&self) -> io::Result<Option<ControlEvent>> {
        if let Some(ev) = self.pending_events.borrow_mut().pop_front() {
            return Ok(Some(ev));
        }
        let Some((bytes, mut fds)) = linux::recv_packet_with_fds(self.ctrl_fd.as_raw_fd())? else {
            return Ok(None);
        };
        let msg = String::from_utf8_lossy(&bytes);
        if let Some(caller) = msg.strip_prefix("ACCEPT ") {
            let data_fd = fds.pop().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "ACCEPT missing data fd")
            })?;
            return Ok(Some(ControlEvent::Accept {
                caller: caller.to_string(),
                data_fd,
            }));
        }
        if msg == "QUIESCE" || msg.starts_with("QUIESCE ") {
            let reason = msg
                .strip_prefix("QUIESCE")
                .unwrap_or("")
                .trim()
                .to_string();
            return Ok(Some(ControlEvent::Quiesce { reason }));
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected ACCEPT or QUIESCE card, got '{msg}'"),
        ))
    }

    /// Block waiting for the supervisor to deliver an incoming peer connection (`ACCEPT <caller>`).
    /// Automatically acknowledges `QUIESCE` and returns `Ok(None)` so components exit cleanly.
    pub fn accept(&self) -> io::Result<Option<(String, OwnedFd)>> {
        match self.next_event()? {
            None => Ok(None),
            Some(ControlEvent::Accept { caller, data_fd }) => Ok(Some((caller, data_fd))),
            Some(ControlEvent::Quiesce { .. }) => {
                let _ = self.ack_quiesce();
                Ok(None)
            }
        }
    }
}
