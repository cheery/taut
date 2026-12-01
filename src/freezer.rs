//! Process lifecycle and freeze/thaw backends.
//!
//! Primary host backend: [`CgroupV2Controller`] (rootless delegated cgroup v2:
//! `cgroup.procs`, `cgroup.freeze`, `cgroup.kill`).
//!
//! Explicit test/sandbox fallback: [`SignalGroupController`] (process-group
//! `SIGSTOP`/`SIGCONT`/`SIGTERM`/`SIGKILL` when cgroupfs is read-only).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::linux;

pub trait ProcessController {
    fn attach(&mut self, node: &str, pid: u32) -> io::Result<()>;
    fn freeze(&mut self, node: &str, pid: u32) -> io::Result<()>;
    fn thaw(&mut self, node: &str, pid: u32) -> io::Result<()>;
    fn terminate(&mut self, node: &str, pid: u32) -> io::Result<()>;
    fn kill(&mut self, node: &str, pid: u32) -> io::Result<()>;
    fn cleanup(&mut self, node: &str) -> io::Result<()>;
    fn backend_name(&self) -> &'static str;
}

/// Rootless cgroup v2 controller operating under a user-owned delegated cgroup directory
/// (e.g., created via `systemd-run --user --scope -p Delegate=yes`).
#[derive(Debug, Clone)]
pub struct CgroupV2Controller {
    root: PathBuf,
}

impl CgroupV2Controller {
    pub fn new(root: impl Into<PathBuf>) -> io::Result<Self> {
        let root = root.into();
        if !root.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("cgroup root does not exist: {}", root.display()),
            ));
        }
        Ok(Self { root })
    }

    fn node_dir(&self, node: &str) -> PathBuf {
        self.root.join(format!("taut-{node}"))
    }

    fn write_control(&self, node: &str, file: &str, value: &str) -> io::Result<()> {
        let path = self.node_dir(node).join(file);
        fs::write(path, value)
    }
}

impl ProcessController for CgroupV2Controller {
    fn attach(&mut self, node: &str, pid: u32) -> io::Result<()> {
        let dir = self.node_dir(node);
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("cgroup.procs"), format!("{pid}\n"))
    }

    fn freeze(&mut self, node: &str, _pid: u32) -> io::Result<()> {
        self.write_control(node, "cgroup.freeze", "1\n")
    }

    fn thaw(&mut self, node: &str, _pid: u32) -> io::Result<()> {
        self.write_control(node, "cgroup.freeze", "0\n")
    }

    fn terminate(&mut self, _node: &str, pid: u32) -> io::Result<()> {
        ignore_esrch(linux::send_signal(-(pid as i32), linux::SIGTERM))
    }

    fn kill(&mut self, node: &str, pid: u32) -> io::Result<()> {
        // Prefer kernel-atomic cgroup.kill (Linux 5.14+), fall back to process-group SIGKILL.
        match self.write_control(node, "cgroup.kill", "1\n") {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                ignore_esrch(linux::send_signal(-(pid as i32), linux::SIGKILL))
            }
            Err(e) => Err(e),
        }
    }

    fn cleanup(&mut self, node: &str) -> io::Result<()> {
        let dir = self.node_dir(node);
        match fs::remove_dir(&dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn backend_name(&self) -> &'static str {
        "cgroup-v2"
    }
}

/// Explicit fallback controller using process-group signals (`setsid` + `kill(-pgid, ...)`).
/// Intended for restricted test sandboxes where delegated cgroupfs is unavailable.
#[derive(Debug, Default, Clone)]
pub struct SignalGroupController;

impl ProcessController for SignalGroupController {
    fn attach(&mut self, _node: &str, _pid: u32) -> io::Result<()> {
        Ok(())
    }

    fn freeze(&mut self, _node: &str, pid: u32) -> io::Result<()> {
        ignore_esrch(linux::send_signal(-(pid as i32), linux::SIGSTOP))
    }

    fn thaw(&mut self, _node: &str, pid: u32) -> io::Result<()> {
        ignore_esrch(linux::send_signal(-(pid as i32), linux::SIGCONT))
    }

    fn terminate(&mut self, _node: &str, pid: u32) -> io::Result<()> {
        ignore_esrch(linux::send_signal(-(pid as i32), linux::SIGTERM))
    }

    fn kill(&mut self, _node: &str, pid: u32) -> io::Result<()> {
        ignore_esrch(linux::send_signal(-(pid as i32), linux::SIGKILL))
    }

    fn cleanup(&mut self, _node: &str) -> io::Result<()> {
        Ok(())
    }

    fn backend_name(&self) -> &'static str {
        "signal-pgid-fallback"
    }
}

fn ignore_esrch(res: io::Result<()>) -> io::Result<()> {
    match res {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(3) => Ok(()), // ESRCH: already exited
        Err(e) => Err(e),
    }
}

/// Inspect a candidate cgroup directory to check if it looks writable (has `cgroup.procs` and allows mkdir).
pub fn probe_cgroup_root(root: &Path) -> io::Result<()> {
    let probe_dir = root.join(format!("taut-probe-{}", std::process::id()));
    fs::create_dir(&probe_dir)?;
    fs::remove_dir(&probe_dir)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_v2_controller_writes_expected_control_files() {
        let tmp = std::env::temp_dir().join(format!("taut-cg-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let mut cg = CgroupV2Controller::new(&tmp).unwrap();
        cg.attach("worker", 12345).unwrap();
        let node_dir = tmp.join("taut-worker");
        assert_eq!(fs::read_to_string(node_dir.join("cgroup.procs")).unwrap(), "12345\n");

        cg.freeze("worker", 12345).unwrap();
        assert_eq!(fs::read_to_string(node_dir.join("cgroup.freeze")).unwrap(), "1\n");

        cg.thaw("worker", 12345).unwrap();
        assert_eq!(fs::read_to_string(node_dir.join("cgroup.freeze")).unwrap(), "0\n");

        cg.kill("worker", 12345).unwrap();
        assert_eq!(fs::read_to_string(node_dir.join("cgroup.kill")).unwrap(), "1\n");

        // Remove simulated files before testing cleanup rmdir.
        let _ = fs::remove_dir_all(&tmp);
    }
}
