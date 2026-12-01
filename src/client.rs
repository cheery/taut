//! Tiny client helper for Taut-native components.
//!
//! Each component inherits a `SOCK_SEQPACKET` control socket from the supervisor
//! via the `TAUT_CTRL_FD` environment variable.
//!
//! Protocol cards (framed by `SOCK_SEQPACKET`):
//! - Component -> Supervisor: `PULL <target>`
//! - Supervisor -> Component: `GRANT <target>` + `[data_fd, lease_fd]`
//! - Supervisor -> Component: `ACCEPT <caller>` + `[data_fd]`
//! - Supervisor -> Component: `ERR <reason>`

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

pub struct TautClient {
    ctrl_fd: OwnedFd,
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
        })
    }

    pub fn ctrl_raw_fd(&self) -> RawFd {
        self.ctrl_fd.as_raw_fd()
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

    /// Pull a capability handle to `target` from the supervisor.
    pub fn pull(&self, target: &str) -> io::Result<CapabilityHandle> {
        linux::send_text(self.ctrl_fd.as_raw_fd(), &format!("PULL {target}"))?;
        let Some((bytes, mut fds)) = linux::recv_packet_with_fds(self.ctrl_fd.as_raw_fd())? else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "supervisor closed control socket",
            ));
        };
        let msg = String::from_utf8_lossy(&bytes);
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
        Ok(CapabilityHandle {
            data_fd,
            _lease_fd: lease_fd,
        })
    }

    /// Pull the Canvas Andon cord from inside a Taut-native component, halting the line for human inspection.
    pub fn pull_andon(&self, reason: &str) -> io::Result<()> {
        linux::send_text(self.ctrl_fd.as_raw_fd(), &format!("ANDON {reason}"))?;
        let Some((bytes, _)) = linux::recv_packet_with_fds(self.ctrl_fd.as_raw_fd())? else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "supervisor closed control socket",
            ));
        };
        let msg = String::from_utf8_lossy(&bytes);
        if let Some(err) = msg.strip_prefix("ERR ") {
            return Err(io::Error::other(err.to_string()));
        }
        Ok(())
    }

    /// Block waiting for the supervisor to deliver an incoming peer connection (`ACCEPT <caller>`).
    /// Returns `Ok(None)` when the supervisor closes the control socket.
    pub fn accept(&self) -> io::Result<Option<(String, OwnedFd)>> {
        let Some((bytes, mut fds)) = linux::recv_packet_with_fds(self.ctrl_fd.as_raw_fd())? else {
            return Ok(None);
        };
        let msg = String::from_utf8_lossy(&bytes);
        let caller = msg
            .strip_prefix("ACCEPT ")
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("expected ACCEPT card, got '{msg}'"),
                )
            })?
            .to_string();
        let data_fd = fds.pop().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "ACCEPT missing data fd")
        })?;
        Ok(Some((caller, data_fd)))
    }
}
