//! Process lifecycle, hysteresis freeze/thaw, and cgroup v2 resource-budget backends.
//!
//! Primary host backend: [`CgroupV2Controller`] (rootless delegated cgroup v2:
//! migrates supervisor into `taut-supervisor/` to satisfy Linux's "no internal processes"
//! rule, enables `+cpu +memory +pids`, enforces `memory.max` / `pids.max` / `cpu.max`,
//! reads `memory.current` & `memory.events` for OOM detection, and uses `cgroup.freeze`
//! / `cgroup.kill`).
//!
//! Explicit test/sandbox fallback: [`SignalGroupController`] (process-group
//! `SIGSTOP`/`SIGCONT`/`SIGTERM`/`SIGKILL` when cgroupfs is read-only).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::canvas::ResourceLimits;
use crate::linux;

pub trait ProcessController {
    fn attach(&mut self, node: &str, pid: u32, limits: &ResourceLimits) -> io::Result<()>;
    fn freeze(&mut self, node: &str, pid: u32) -> io::Result<()>;
    fn thaw(&mut self, node: &str, pid: u32) -> io::Result<()>;
    fn terminate(&mut self, node: &str, pid: u32) -> io::Result<()>;
    fn kill(&mut self, node: &str, pid: u32) -> io::Result<()>;
    fn cleanup(&mut self, node: &str) -> io::Result<()>;
    fn backend_name(&self) -> &'static str;

    /// Check whether `node`'s cgroup recorded an OOM kill (`memory.events`: `oom_kill > 0`).
    fn check_oom_killed(&self, _node: &str) -> bool {
        false
    }

    /// Return current memory usage in bytes (`memory.current`), if supported.
    fn memory_current(&self, _node: &str) -> Option<u64> {
        None
    }

    /// Return cumulative CPU usage in microseconds (`cpu.stat` `usage_usec` or `/proc/<pid>/stat`).
    fn cpu_usage_usec(&self, _node: &str, _pid: Option<u32>) -> Option<u64> {
        None
    }
}

/// Rootless cgroup v2 controller operating under a user-owned delegated cgroup directory
/// (e.g., created via `systemd-run --user --scope -p Delegate=yes`).
#[derive(Debug, Clone)]
pub struct CgroupV2Controller {
    root: PathBuf,
    enabled_controllers: Vec<String>,
}

impl CgroupV2Controller {
    /// Initialize a rootless cgroup v2 subtree.
    ///
    /// Satisfies Linux's "no internal processes" rule by:
    /// 1. Creating `<root>/taut-supervisor/` and moving the supervisor's own PID into it.
    /// 2. Enabling available `cpu`, `memory`, `pids` controllers in `<root>/cgroup.subtree_control`.
    pub fn new(root: impl Into<PathBuf>) -> io::Result<Self> {
        let root = root.into();
        if !root.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("cgroup root does not exist: {}", root.display()),
            ));
        }

        let mut enabled_controllers = Vec::new();
        let controllers_path = root.join("cgroup.controllers");
        if let Ok(avail) = fs::read_to_string(&controllers_path) {
            let wanted: Vec<&str> = ["cpu", "memory", "pids"]
                .into_iter()
                .filter(|c| avail.split_whitespace().any(|tok| tok == *c))
                .collect();

            if !wanted.is_empty() {
                // Move supervisor PID into a sibling leaf cgroup so `<root>` has no internal processes.
                let sup_dir = root.join("taut-supervisor");
                fs::create_dir_all(&sup_dir)?;
                let _ = fs::write(
                    sup_dir.join("cgroup.procs"),
                    format!("{}\n", std::process::id()),
                );

                // Enable each desired controller in `<root>/cgroup.subtree_control`.
                let sub_path = root.join("cgroup.subtree_control");
                let enable_str = wanted
                    .iter()
                    .map(|c| format!("+{c}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                if fs::write(&sub_path, format!("{enable_str}\n")).is_ok() {
                    enabled_controllers = wanted.into_iter().map(ToString::to_string).collect();
                } else {
                    // Best-effort per-controller fallback if one controller cannot be enabled.
                    for c in wanted {
                        if fs::write(&sub_path, format!("+{c}\n")).is_ok() {
                            enabled_controllers.push(c.to_string());
                        }
                    }
                }
            }
        }

        Ok(Self {
            root,
            enabled_controllers,
        })
    }

    pub fn enabled_controllers(&self) -> &[String] {
        &self.enabled_controllers
    }

    pub fn has_controller(&self, name: &str) -> bool {
        self.enabled_controllers.iter().any(|c| c == name)
    }

    fn node_dir(&self, node: &str) -> PathBuf {
        self.root.join(format!("taut-{node}"))
    }

    fn write_control(&self, node: &str, file: &str, value: &str) -> io::Result<()> {
        let path = self.node_dir(node).join(file);
        fs::write(&path, value).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("cgroup v2 write '{}': {e}", path.display()),
            )
        })
    }
}

impl ProcessController for CgroupV2Controller {
    fn attach(&mut self, node: &str, pid: u32, limits: &ResourceLimits) -> io::Result<()> {
        let dir = self.node_dir(node);
        fs::create_dir_all(&dir).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("cgroup v2 mkdir '{}': {e}", dir.display()),
            )
        })?;

        // Apply resource budgets BEFORE attaching the process when their controllers are delegated.
        // In non-delegated user scopes (e.g. terminal scopes with `controllers=[]`), attempting
        // `fs::write` on nonexistent cgroupfs files like `memory.max` fails with `EACCES`; skip
        // undelegated controllers while still attaching `cgroup.procs` for real `cgroup.freeze`.
        if let Some(mem_bytes) = limits.memory_max
            && self.has_controller("memory")
        {
            self.write_control(node, "memory.max", &format!("{mem_bytes}\n"))?;
            // Also cap swap to 0 if memory.swap.max exists so memory_max triggers real OOM
            // instead of silently thrashing swap.
            let swap_path = dir.join("memory.swap.max");
            if swap_path.exists() {
                let _ = fs::write(swap_path, "0\n");
            }
        }
        if let Some(pids) = limits.pids_max
            && self.has_controller("pids")
        {
            self.write_control(node, "pids.max", &format!("{pids}\n"))?;
        }
        if let Some((quota, period)) = limits.cpu_max
            && self.has_controller("cpu")
        {
            self.write_control(node, "cpu.max", &format!("{quota} {period}\n"))?;
        }

        self.write_control(node, "cgroup.procs", &format!("{pid}\n"))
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

    fn check_oom_killed(&self, node: &str) -> bool {
        let path = self.node_dir(node).join("memory.events");
        let Ok(content) = fs::read_to_string(path) else {
            return false;
        };
        parse_oom_kill_events(&content) > 0
    }

    fn memory_current(&self, node: &str) -> Option<u64> {
        let path = self.node_dir(node).join("memory.current");
        fs::read_to_string(path).ok()?.trim().parse().ok()
    }

    fn cpu_usage_usec(&self, node: &str, pid: Option<u32>) -> Option<u64> {
        let path = self.node_dir(node).join("cpu.stat");
        if let Ok(content) = fs::read_to_string(path)
            && let Some(us) = parse_cpu_usage_usec(&content)
        {
            return Some(us);
        }
        pid.and_then(read_proc_cpu_usage_usec)
    }
}

/// Parse `usage_usec` from Linux cgroup v2 `cpu.stat`.
pub fn parse_cpu_usage_usec(content: &str) -> Option<u64> {
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        if let (Some("usage_usec"), Some(val)) = (parts.next(), parts.next())
            && let Ok(us) = val.parse::<u64>()
        {
            return Some(us);
        }
    }
    None
}

/// Parse cumulative user+system CPU time in microseconds from `/proc/<pid>/stat`.
pub fn read_proc_cpu_usage_usec(pid: u32) -> Option<u64> {
    let content = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_stat_cpu_usec(&content, linux::clock_ticks_per_sec())
}

pub fn parse_proc_stat_cpu_usec(content: &str, ticks_per_sec: u64) -> Option<u64> {
    let close = content.rfind(')')?;
    let rest = content.get(close + 1..)?;
    let mut fields = rest.split_whitespace();
    let utime: u64 = fields.nth(11)?.parse().ok()?;
    let stime: u64 = fields.next()?.parse().ok()?;
    let total_ticks = utime.saturating_add(stime);
    let hz = ticks_per_sec.max(1);
    Some(total_ticks.saturating_mul(1_000_000) / hz)
}

/// Parse `oom_kill` + `oom_group_kill` counters from Linux cgroup v2 `memory.events`.
pub fn parse_oom_kill_events(content: &str) -> u64 {
    let mut total = 0u64;
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(key), Some(val)) = (parts.next(), parts.next())
            && (key == "oom_kill" || key == "oom_group_kill")
            && let Ok(n) = val.parse::<u64>()
        {
            total += n;
        }
    }
    total
}

/// Explicit fallback controller using process-group signals (`setsid` + `kill(-pgid, ...)`).
/// Intended for restricted test sandboxes where delegated cgroupfs is unavailable.
#[derive(Debug, Default, Clone)]
pub struct SignalGroupController;

impl ProcessController for SignalGroupController {
    fn attach(&mut self, _node: &str, _pid: u32, _limits: &ResourceLimits) -> io::Result<()> {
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

    fn cpu_usage_usec(&self, _node: &str, pid: Option<u32>) -> Option<u64> {
        pid.and_then(read_proc_cpu_usage_usec)
    }
}

fn ignore_esrch(res: io::Result<()>) -> io::Result<()> {
    match res {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(3) => Ok(()), // ESRCH: already exited
        Err(e) => Err(e),
    }
}

/// Inspect a candidate cgroup directory to check if it allows creating child cgroups
/// and writing core cgroup v2 controls (`cgroup.procs` / `cgroup.freeze` when present).
pub fn probe_cgroup_root(root: &Path) -> io::Result<()> {
    let probe_dir = root.join(format!("taut-probe-{}", std::process::id()));
    fs::create_dir(&probe_dir)?;
    let check: io::Result<()> = (|| {
        // On real kernel cgroupfs, moving a process into a child cgroup requires write access
        // to both the parent and child `cgroup.procs`, and freezing requires `cgroup.freeze`.
        // Mock temp directories in unit tests do not pre-create these kernel files.
        for path in [
            root.join("cgroup.procs"),
            probe_dir.join("cgroup.procs"),
            probe_dir.join("cgroup.freeze"),
        ] {
            if path.exists() {
                fs::OpenOptions::new().write(true).open(&path)?;
            }
        }
        Ok(())
    })();
    let rm = fs::remove_dir(&probe_dir);
    check?;
    rm
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_v2_skips_undelegated_controllers_when_empty() {
        let tmp = std::env::temp_dir().join(format!(
            "taut-cg-empty-controllers-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        // Simulate a non-delegated user terminal scope (e.g., ptyxis-spawn-*.scope)
        // where mkdir works and cgroup.freeze works, but `cgroup.controllers` is empty.
        fs::write(tmp.join("cgroup.controllers"), "\n").unwrap();

        let mut cg = CgroupV2Controller::new(&tmp).unwrap();
        assert!(cg.enabled_controllers().is_empty());
        assert!(!cg.has_controller("memory"));
        assert!(!cg.has_controller("pids"));
        assert!(!cg.has_controller("cpu"));

        let limits = ResourceLimits {
            memory_max: Some(64 * 1024 * 1024),
            pids_max: Some(32),
            cpu_max: Some((50_000, 100_000)),
        };
        cg.attach("notes", 54321, &limits).unwrap();

        let node_dir = tmp.join("taut-notes");
        assert_eq!(
            fs::read_to_string(node_dir.join("cgroup.procs")).unwrap(),
            "54321\n"
        );
        assert!(
            !node_dir.join("memory.max").exists(),
            "memory.max must not be written when memory controller is not delegated"
        );
        assert!(
            !node_dir.join("pids.max").exists(),
            "pids.max must not be written when pids controller is not delegated"
        );
        assert!(
            !node_dir.join("cpu.max").exists(),
            "cpu.max must not be written when cpu controller is not delegated"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn cgroup_v2_migrates_supervisor_enables_controllers_and_applies_limits() {
        let tmp = std::env::temp_dir().join(format!("taut-cg-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("cgroup.controllers"), "cpu memory pids\n").unwrap();

        let mut cg = CgroupV2Controller::new(&tmp).unwrap();
        assert_eq!(cg.enabled_controllers(), &["cpu", "memory", "pids"]);
        assert_eq!(
            fs::read_to_string(tmp.join("taut-supervisor/cgroup.procs")).unwrap(),
            format!("{}\n", std::process::id())
        );
        assert_eq!(
            fs::read_to_string(tmp.join("cgroup.subtree_control")).unwrap(),
            "+cpu +memory +pids\n"
        );

        let limits = ResourceLimits {
            memory_max: Some(32 * 1024 * 1024),
            pids_max: Some(16),
            cpu_max: Some((50_000, 100_000)),
        };
        cg.attach("worker", 12345, &limits).unwrap();
        let node_dir = tmp.join("taut-worker");
        assert_eq!(
            fs::read_to_string(node_dir.join("memory.max")).unwrap(),
            "33554432\n"
        );
        assert_eq!(fs::read_to_string(node_dir.join("pids.max")).unwrap(), "16\n");
        assert_eq!(
            fs::read_to_string(node_dir.join("cpu.max")).unwrap(),
            "50000 100000\n"
        );
        assert_eq!(
            fs::read_to_string(node_dir.join("cgroup.procs")).unwrap(),
            "12345\n"
        );

        // Verify memory.events OOM parsing and memory.current readback.
        fs::write(
            node_dir.join("memory.events"),
            "low 0\nhigh 0\nmax 4\noom 1\noom_kill 1\noom_group_kill 0\n",
        )
        .unwrap();
        fs::write(node_dir.join("memory.current"), "4194304\n").unwrap();
        fs::write(
            node_dir.join("cpu.stat"),
            "usage_usec 250000\nuser_usec 200000\nsystem_usec 50000\n",
        )
        .unwrap();
        assert!(cg.check_oom_killed("worker"));
        assert_eq!(cg.memory_current("worker"), Some(4_194_304));
        assert_eq!(cg.cpu_usage_usec("worker", None), Some(250_000));

        // Verify /proc/<pid>/stat CPU parsing (including comm with spaces/parens).
        let fake_stat = "42 (my (app) 1) S 1 42 42 0 -1 4194304 10 0 0 0 15 10 0 0 20 0 1 0 100";
        assert_eq!(parse_proc_stat_cpu_usec(fake_stat, 100), Some(250_000));

        cg.freeze("worker", 12345).unwrap();
        assert_eq!(
            fs::read_to_string(node_dir.join("cgroup.freeze")).unwrap(),
            "1\n"
        );
        cg.thaw("worker", 12345).unwrap();
        assert_eq!(
            fs::read_to_string(node_dir.join("cgroup.freeze")).unwrap(),
            "0\n"
        );
        cg.kill("worker", 12345).unwrap();
        assert_eq!(
            fs::read_to_string(node_dir.join("cgroup.kill")).unwrap(),
            "1\n"
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
