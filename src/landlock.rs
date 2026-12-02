//! Zero-dependency Linux Landlock LSM wrapper (supports ABI 1..8).
//!
//! Design:
//! 1. The supervisor builds the Landlock ruleset fd in the parent process *before* `fork()`
//!    (normal safe Rust; paths validated upfront).
//! 2. Inside `CommandExt::pre_exec` (after `fork()`, before `execve()`), the child executes
//!    only async-signal-safe raw syscalls: `prctl(PR_SET_NO_NEW_PRIVS)` +
//!    `landlock_restrict_self(ruleset_fd)` + `close(ruleset_fd)`.
//! 3. Therefore the child cannot bypass confinement before `main()`, while the parent
//!    supervisor remains unrestricted.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const SYS_LANDLOCK_CREATE_RULESET: i64 = 444;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const SYS_LANDLOCK_ADD_RULE: i64 = 445;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const SYS_LANDLOCK_RESTRICT_SELF: i64 = 446;

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
const LANDLOCK_RULE_NET_PORT: u32 = 2;

const PR_SET_NO_NEW_PRIVS: i32 = 38;
const O_PATH: i32 = 0o10000000;
const O_CLOEXEC: i32 = 0o2000000;

// Filesystem access rights (from <linux/landlock.h>)
const FS_EXECUTE: u64 = 1 << 0;
const FS_WRITE_FILE: u64 = 1 << 1;
const FS_READ_FILE: u64 = 1 << 2;
const FS_READ_DIR: u64 = 1 << 3;
const FS_REMOVE_DIR: u64 = 1 << 4;
const FS_REMOVE_FILE: u64 = 1 << 5;
const FS_MAKE_CHAR: u64 = 1 << 6;
const FS_MAKE_DIR: u64 = 1 << 7;
const FS_MAKE_REG: u64 = 1 << 8;
const FS_MAKE_SOCK: u64 = 1 << 9;
const FS_MAKE_FIFO: u64 = 1 << 10;
const FS_MAKE_BLOCK: u64 = 1 << 11;
const FS_MAKE_SYM: u64 = 1 << 12;
const FS_REFER: u64 = 1 << 13; // ABI >= 2
const FS_TRUNCATE: u64 = 1 << 14; // ABI >= 3
const FS_IOCTL_DEV: u64 = 1 << 15; // ABI >= 5

// Network access rights (ABI >= 4)
const NET_BIND_TCP: u64 = 1 << 0;
const NET_CONNECT_TCP: u64 = 1 << 1;

// Scope flags (ABI >= 6)
const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const SCOPE_SIGNAL: u64 = 1 << 1;

// File-only vs directory+file masks (Landlock rejects dir-only bits on regular files with EINVAL).
const FILE_EXEC_READ: u64 = FS_EXECUTE | FS_READ_FILE;
const DIR_EXEC_READ: u64 = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR;
const FILE_RO: u64 = FS_READ_FILE;
const DIR_RO: u64 = FS_READ_FILE | FS_READ_DIR;
const FILE_RW: u64 = FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE;
const DIR_RW: u64 = FS_READ_FILE
    | FS_READ_DIR
    | FS_WRITE_FILE
    | FS_REMOVE_DIR
    | FS_REMOVE_FILE
    | FS_MAKE_DIR
    | FS_MAKE_REG
    | FS_MAKE_SYM
    | FS_REFER
    | FS_TRUNCATE;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
struct NetPortAttr {
    allowed_access: u64,
    port: u64,
}

unsafe extern "C" {
    fn syscall(number: i64, ...) -> i64;
    fn prctl(option: i32, ...) -> i32;
    fn open(pathname: *const i8, flags: i32) -> i32;
    fn close(fd: i32) -> i32;
}

/// Query the running kernel's supported Landlock ABI version (e.g. 8 on Linux 7.0).
pub fn abi_version() -> io::Result<i32> {
    let rc = unsafe {
        syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc as i32)
    }
}

#[derive(Debug, Clone)]
pub struct LandlockPolicy {
    pub exec_paths: Vec<PathBuf>,
    pub ro_paths: Vec<PathBuf>,
    pub rw_paths: Vec<PathBuf>,
    pub deny_tcp: bool,
    pub tcp_bind_ports: Vec<u16>,
    pub tcp_connect_ports: Vec<u16>,
    pub scope_ipc: bool,
}

impl LandlockPolicy {
    /// Build a baseline policy allowing dynamic-linker system libraries + the component's own binary.
    pub fn for_component(program: &str) -> Self {
        let mut exec_paths = Vec::new();
        for sys_path in [
            "/usr",
            "/lib",
            "/lib64",
            "/etc/ld.so.cache",
            "/etc/ld.so.conf",
            "/etc/ld.so.conf.d",
        ] {
            let p = PathBuf::from(sys_path);
            if p.exists() {
                exec_paths.push(p);
            }
        }
        if let Some(resolved) = resolve_executable(program) {
            exec_paths.push(resolved);
        }
        // Standard Unix null device (needed by subprocesses opening `Stdio::null()`).
        let mut rw_paths = Vec::new();
        let dev_null = PathBuf::from("/dev/null");
        if dev_null.exists() {
            rw_paths.push(dev_null);
        }
        Self {
            exec_paths,
            ro_paths: Vec::new(),
            rw_paths,
            deny_tcp: true,
            tcp_bind_ports: Vec::new(),
            tcp_connect_ports: Vec::new(),
            scope_ipc: true,
        }
    }

    /// Create and populate a kernel Landlock ruleset fd in the parent process before `fork()`.
    pub fn build_ruleset(&self) -> io::Result<OwnedFd> {
        let abi = abi_version()?;

        let mut handled_fs = FS_EXECUTE
            | FS_WRITE_FILE
            | FS_READ_FILE
            | FS_READ_DIR
            | FS_REMOVE_DIR
            | FS_REMOVE_FILE
            | FS_MAKE_CHAR
            | FS_MAKE_DIR
            | FS_MAKE_REG
            | FS_MAKE_SOCK
            | FS_MAKE_FIFO
            | FS_MAKE_BLOCK
            | FS_MAKE_SYM;
        if abi >= 2 {
            handled_fs |= FS_REFER;
        }
        if abi >= 3 {
            handled_fs |= FS_TRUNCATE;
        }
        if abi >= 5 {
            handled_fs |= FS_IOCTL_DEV;
        }

        let handled_net = if self.deny_tcp && abi >= 4 {
            NET_BIND_TCP | NET_CONNECT_TCP
        } else {
            0
        };

        let scoped = if self.scope_ipc && abi >= 6 {
            SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL
        } else {
            0
        };

        let attr = RulesetAttr {
            handled_access_fs: handled_fs,
            handled_access_net: handled_net,
            scoped,
        };
        let attr_size = if abi >= 6 {
            std::mem::size_of::<RulesetAttr>()
        } else if abi >= 4 {
            16
        } else {
            8
        };

        let fd = unsafe {
            syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const RulesetAttr,
                attr_size,
                0u32,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let ruleset = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };

        for p in &self.exec_paths {
            add_path_rule(&ruleset, p, DIR_EXEC_READ & handled_fs, FILE_EXEC_READ & handled_fs)?;
        }
        for p in &self.ro_paths {
            add_path_rule(&ruleset, p, DIR_RO & handled_fs, FILE_RO & handled_fs)?;
        }
        for p in &self.rw_paths {
            add_path_rule(&ruleset, p, DIR_RW & handled_fs, FILE_RW & handled_fs)?;
        }

        if handled_net != 0 {
            let mut port_masks: std::collections::BTreeMap<u16, u64> =
                std::collections::BTreeMap::new();
            for &port in &self.tcp_bind_ports {
                *port_masks.entry(port).or_insert(0) |= NET_BIND_TCP;
            }
            for &port in &self.tcp_connect_ports {
                *port_masks.entry(port).or_insert(0) |= NET_CONNECT_TCP;
            }
            for (port, mask) in port_masks {
                add_net_port_rule(&ruleset, port, mask & handled_net)?;
            }
        }

        Ok(ruleset)
    }
}

/// Async-signal-safe enforcement routine intended to run inside `CommandExt::pre_exec`.
///
/// Calls `prctl(PR_SET_NO_NEW_PRIVS, 1)`, `landlock_restrict_self(ruleset_fd, 0)`,
/// and closes `ruleset_fd` so it is not leaked to the child image.
pub fn enforce_in_pre_exec(ruleset_fd: RawFd) -> io::Result<()> {
    let rc = unsafe { prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let rc = unsafe { syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let _ = unsafe { close(ruleset_fd) };
    Ok(())
}

fn add_path_rule(
    ruleset: &OwnedFd,
    path: &Path,
    dir_access: u64,
    file_access: u64,
) -> io::Result<()> {
    let meta = std::fs::metadata(path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("landlock rule path '{}': {e}", path.display()),
        )
    })?;
    let allowed_access = if meta.is_dir() {
        dir_access
    } else {
        file_access
    };

    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))?;
    let raw_fd = unsafe { open(c_path.as_ptr(), O_PATH | O_CLOEXEC) };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let parent_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let attr = PathBeneathAttr {
        allowed_access,
        parent_fd: parent_fd.as_raw_fd(),
    };
    let rc = unsafe {
        syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset.as_raw_fd(),
            LANDLOCK_RULE_PATH_BENEATH,
            &attr as *const PathBeneathAttr,
            0u32,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn add_net_port_rule(ruleset: &OwnedFd, port: u16, allowed_access: u64) -> io::Result<()> {
    let attr = NetPortAttr {
        allowed_access,
        port: u64::from(port),
    };
    let rc = unsafe {
        syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset.as_raw_fd(),
            LANDLOCK_RULE_NET_PORT,
            &attr as *const NetPortAttr,
            0u32,
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::new(
            err.kind(),
            format!("landlock net port rule (port {port}): {err}"),
        ));
    }
    Ok(())
}

fn resolve_executable(program: &str) -> Option<PathBuf> {
    let p = Path::new(program);
    if p.components().count() > 1 || p.is_absolute() {
        return std::fs::canonicalize(p).ok().or_else(|| Some(p.to_path_buf()));
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(program);
            if candidate.is_file() {
                return std::fs::canonicalize(&candidate).ok().or(Some(candidate));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn landlock_abi_is_available_and_ruleset_builds() {
        let abi = abi_version().expect("landlock ABI");
        assert!(abi >= 1, "expected Landlock ABI >= 1, got {abi}");

        let tmp = std::env::temp_dir().join(format!("taut-ll-test-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();

        let mut policy = LandlockPolicy::for_component("/bin/true");
        policy.rw_paths.push(tmp.clone());
        policy.tcp_bind_ports.push(5173);
        policy.tcp_connect_ports.push(8000);
        let ruleset = policy.build_ruleset().expect("build ruleset");
        assert!(ruleset.as_raw_fd() >= 0);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
