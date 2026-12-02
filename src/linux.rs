//! Minimal, zero-dependency Linux syscall wrappers for Taut's core primitives:
//! - `AF_UNIX` `SOCK_SEQPACKET` socket pairs (kernel-framed messaging)
//! - `SCM_RIGHTS` file-descriptor capability passing
//! - `pipe2(O_CLOEXEC)` kernel-refcounted capability leases
//! - `pidfd_open` race-free process lifecycle handles
//! - `poll` deterministic event loop multiplexing
//! - `setsid`, `kill`, `waitpid` process group & reaping helpers

use std::ffi::c_void;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

pub const AF_UNIX: i32 = 1;
pub const SOCK_SEQPACKET: i32 = 5;
pub const SOCK_NONBLOCK: i32 = 0o4000;
pub const SOCK_CLOEXEC: i32 = 0o2000000;
pub const O_NONBLOCK: i32 = 0o4000;
pub const O_CLOEXEC: i32 = 0o2000000;

pub const SOL_SOCKET: i32 = 1;
pub const SCM_RIGHTS: i32 = 1;
pub const MSG_NOSIGNAL: i32 = 0x4000;
pub const MSG_CMSG_CLOEXEC: i32 = 0x4000_0000;

pub const F_GETFD: i32 = 1;
pub const F_SETFD: i32 = 2;
pub const F_GETFL: i32 = 3;
pub const F_SETFL: i32 = 4;
pub const FD_CLOEXEC: i32 = 1;

pub const POLLIN: i16 = 0x0001;
pub const POLLERR: i16 = 0x0008;
pub const POLLHUP: i16 = 0x0010;
pub const POLLNVAL: i16 = 0x0020;

pub const SIGINT: i32 = 2;
pub const SIGKILL: i32 = 9;
pub const SIGTERM: i32 = 15;
pub const SIGCONT: i32 = 18;
pub const SIGSTOP: i32 = 19;

pub const WNOHANG: i32 = 1;

#[cfg(target_arch = "x86_64")]
const SYS_PIDFD_OPEN: i64 = 434;
#[cfg(target_arch = "aarch64")]
const SYS_PIDFD_OPEN: i64 = 434;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PollFd {
    pub fd: RawFd,
    pub events: i16,
    pub revents: i16,
}

#[repr(C)]
struct IoVec {
    iov_base: *mut c_void,
    iov_len: usize,
}

#[repr(C)]
struct MsgHdr {
    msg_name: *mut c_void,
    msg_namelen: u32,
    _pad0: u32,
    msg_iov: *mut IoVec,
    msg_iovlen: usize,
    msg_control: *mut c_void,
    msg_controllen: usize,
    msg_flags: i32,
    _pad1: i32,
}

#[repr(C)]
struct CMsgHdr {
    cmsg_len: usize,
    cmsg_level: i32,
    cmsg_type: i32,
}

const fn cmsg_align(len: usize) -> usize {
    let align = std::mem::size_of::<usize>();
    (len + align - 1) & !(align - 1)
}

const fn cmsg_space(data_len: usize) -> usize {
    cmsg_align(std::mem::size_of::<CMsgHdr>()) + cmsg_align(data_len)
}

const fn cmsg_len(data_len: usize) -> usize {
    cmsg_align(std::mem::size_of::<CMsgHdr>()) + data_len
}

#[repr(C)]
struct SockAddrUn {
    sun_family: u16,
    sun_path: [u8; 108],
}

unsafe extern "C" {
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn bind(fd: i32, addr: *const SockAddrUn, addrlen: u32) -> i32;
    fn listen(fd: i32, backlog: i32) -> i32;
    fn accept4(fd: i32, addr: *mut c_void, addrlen: *mut u32, flags: i32) -> i32;
    fn connect(fd: i32, addr: *const SockAddrUn, addrlen: u32) -> i32;
    fn socketpair(domain: i32, ty: i32, protocol: i32, sv: *mut i32) -> i32;
    fn pipe2(fds: *mut i32, flags: i32) -> i32;
    fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
    fn sendmsg(fd: i32, msg: *const MsgHdr, flags: i32) -> isize;
    fn recvmsg(fd: i32, msg: *mut MsgHdr, flags: i32) -> isize;
    fn poll(fds: *mut PollFd, nfds: u64, timeout: i32) -> i32;
    fn syscall(number: i64, ...) -> i64;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn setsid() -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn waitpid(pid: i32, wstatus: *mut i32, options: i32) -> i32;
    fn getuid() -> u32;
    fn sysconf(name: i32) -> i64;
    fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
}

const SC_CLK_TCK: i32 = 2;

/// Return the kernel clock ticks per second (`_SC_CLK_TCK`, typically 100 on Linux).
pub fn clock_ticks_per_sec() -> u64 {
    let v = unsafe { sysconf(SC_CLK_TCK) };
    if v > 0 { v as u64 } else { 100 }
}

static SHUTDOWN_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shutdown_signal(_sig: i32) {
    SHUTDOWN_FLAG.store(true, Ordering::SeqCst);
}

pub fn install_shutdown_handlers() {
    SHUTDOWN_FLAG.store(false, Ordering::SeqCst);
    unsafe {
        signal(SIGINT, handle_shutdown_signal);
        signal(SIGTERM, handle_shutdown_signal);
    }
}

pub fn shutdown_requested() -> bool {
    SHUTDOWN_FLAG.load(Ordering::SeqCst)
}

pub fn current_uid() -> u32 {
    unsafe { getuid() }
}

fn make_sockaddr_un(path: &Path) -> io::Result<(SockAddrUn, u32)> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.len() >= 108 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unix socket path length must be 1..107 bytes: {}", path.display()),
        ));
    }
    if bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unix socket path contains NUL byte",
        ));
    }
    let mut addr = SockAddrUn {
        sun_family: AF_UNIX as u16,
        sun_path: [0u8; 108],
    };
    addr.sun_path[..bytes.len()].copy_from_slice(bytes);
    let len = (std::mem::size_of::<u16>() + bytes.len() + 1) as u32;
    Ok((addr, len))
}

/// Bind and listen on an owner-only (`0600`) `AF_UNIX` `SOCK_SEQPACKET` control socket.
pub fn seqpacket_bind(path: &Path) -> io::Result<OwnedFd> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(path);

    let raw = unsafe { socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let (addr, len) = make_sockaddr_un(path)?;
    let rc = unsafe { bind(fd.as_raw_fd(), &addr, len) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    let rc = unsafe { listen(fd.as_raw_fd(), 64) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// Non-blocking accept on a `SOCK_SEQPACKET` listener; returns `Ok(None)` on `EAGAIN`.
pub fn seqpacket_accept(listener: RawFd) -> io::Result<Option<OwnedFd>> {
    loop {
        let raw = unsafe {
            accept4(
                listener,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                SOCK_CLOEXEC,
            )
        };
        if raw < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(err);
        }
        return Ok(Some(unsafe { OwnedFd::from_raw_fd(raw) }));
    }
}

/// Connect to a bound `AF_UNIX` `SOCK_SEQPACKET` control socket.
pub fn seqpacket_connect(path: &Path) -> io::Result<OwnedFd> {
    let raw = unsafe { socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let (addr, len) = make_sockaddr_un(path)?;
    let rc = unsafe { connect(fd.as_raw_fd(), &addr, len) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// Create a connected pair of `AF_UNIX` `SOCK_SEQPACKET` sockets with `SOCK_CLOEXEC`.
pub fn seqpacket_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1i32; 2];
    let rc = unsafe { socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, fds.as_mut_ptr()) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// Create an `O_CLOEXEC` pipe `(read_end, write_end)` used as a kernel-refcounted capability lease.
pub fn lease_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1i32; 2];
    let rc = unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// Create an `O_CLOEXEC` pipe `(read_end, write_end)` for capturing child `stderr`.
/// The supervisor's `read_end` is marked `O_NONBLOCK` so draining never stalls the event loop,
/// while the child's `write_end` remains blocking like standard Unix `stderr`.
pub fn stderr_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let (read_end, write_end) = lease_pipe()?;
    let flags = unsafe { fcntl(read_end.as_raw_fd(), F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let rc = unsafe { fcntl(read_end.as_raw_fd(), F_SETFL, flags | O_NONBLOCK) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((read_end, write_end))
}

/// Perform a non-blocking read from `fd`.
/// - `Ok(Some(n))` with `n > 0`: read `n` bytes
/// - `Ok(Some(0))`: EOF (writer closed)
/// - `Ok(None)`: `EAGAIN` / `EWOULDBLOCK` (no bytes currently available)
pub fn read_nonblocking(fd: RawFd, buf: &mut [u8]) -> io::Result<Option<usize>> {
    loop {
        let rc = unsafe { read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(err);
        }
        return Ok(Some(rc as usize));
    }
}

/// Format a Linux `waitpid` status word into a concise human-readable reason.
pub fn format_wait_status(status: i32) -> String {
    let sig = status & 0x7f;
    if sig == 0 {
        let code = (status >> 8) & 0xff;
        format!("exit_code={code} (wait_status={status})")
    } else {
        format!("signal={sig} (wait_status={status})")
    }
}

/// Open a race-free `pidfd` for a process.
pub fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    let fd = unsafe { syscall(SYS_PIDFD_OPEN, pid as i32, 0u32) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// Clear `FD_CLOEXEC` on an fd (used in `pre_exec` right before `exec` to hand a child its control fd).
pub fn clear_cloexec(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { fcntl(fd, F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let rc = unsafe { fcntl(fd, F_SETFD, flags & !FD_CLOEXEC) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Start a new session/process group (async-signal-safe, suitable for `pre_exec`).
pub fn start_new_session() -> io::Result<()> {
    let rc = unsafe { setsid() };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Send a signal to a PID (positive) or process group (negative `-pgid`).
pub fn send_signal(pid_or_neg_pgid: i32, sig: i32) -> io::Result<()> {
    let rc = unsafe { kill(pid_or_neg_pgid, sig) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Non-blocking waitpid; returns `Ok(Some(status))` if reaped, `Ok(None)` if still running.
pub fn try_reap(pid: u32) -> io::Result<Option<i32>> {
    let mut status: i32 = 0;
    let rc = unsafe { waitpid(pid as i32, &mut status, WNOHANG) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    if rc == 0 {
        Ok(None)
    } else {
        Ok(Some(status))
    }
}

/// Wait on a slice of `PollFd`s with timeout in milliseconds (`-1` = infinite).
/// Automatically retries on `EINTR`.
pub fn poll_fds(fds: &mut [PollFd], timeout_ms: i32) -> io::Result<usize> {
    loop {
        let rc = unsafe { poll(fds.as_mut_ptr(), fds.len() as u64, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(rc as usize);
    }
}

const MAX_PASSED_FDS: usize = 8;

/// Send a framed byte payload plus up to 8 file descriptors over a `SOCK_SEQPACKET` socket.
pub fn send_packet_with_fds(sock: RawFd, payload: &[u8], fds: &[RawFd]) -> io::Result<usize> {
    if fds.len() > MAX_PASSED_FDS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many fds for single SCM_RIGHTS message",
        ));
    }
    let mut iov = IoVec {
        iov_base: payload.as_ptr() as *mut c_void,
        iov_len: payload.len(),
    };

    // Align control buffer to usize boundary.
    const CTRL_WORDS: usize = cmsg_space(MAX_PASSED_FDS * std::mem::size_of::<RawFd>())
        / std::mem::size_of::<usize>()
        + 1;
    let mut ctrl_buf = [0usize; CTRL_WORDS];

    let (msg_control, msg_controllen) = if fds.is_empty() {
        (std::ptr::null_mut(), 0)
    } else {
        let data_bytes = std::mem::size_of_val(fds);
        let cmsg_ptr = ctrl_buf.as_mut_ptr() as *mut CMsgHdr;
        unsafe {
            (*cmsg_ptr).cmsg_len = cmsg_len(data_bytes);
            (*cmsg_ptr).cmsg_level = SOL_SOCKET;
            (*cmsg_ptr).cmsg_type = SCM_RIGHTS;
            let data_ptr = (cmsg_ptr as *mut u8).add(cmsg_align(std::mem::size_of::<CMsgHdr>()))
                as *mut RawFd;
            std::ptr::copy_nonoverlapping(fds.as_ptr(), data_ptr, fds.len());
        }
        (ctrl_buf.as_mut_ptr() as *mut c_void, cmsg_space(data_bytes))
    };

    let msg = MsgHdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        _pad0: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control,
        msg_controllen,
        msg_flags: 0,
        _pad1: 0,
    };

    loop {
        let rc = unsafe { sendmsg(sock, &msg, MSG_NOSIGNAL) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(rc as usize);
    }
}

/// Receive a framed message and any attached `SCM_RIGHTS` fds from a `SOCK_SEQPACKET` socket.
/// Returns `Ok(None)` on clean EOF (peer closed).
pub fn recv_packet_with_fds(sock: RawFd) -> io::Result<Option<(Vec<u8>, Vec<OwnedFd>)>> {
    let mut buf = vec![0u8; 65536];
    let mut iov = IoVec {
        iov_base: buf.as_mut_ptr() as *mut c_void,
        iov_len: buf.len(),
    };

    const CTRL_WORDS: usize = cmsg_space(MAX_PASSED_FDS * std::mem::size_of::<RawFd>())
        / std::mem::size_of::<usize>()
        + 1;
    let mut ctrl_buf = [0usize; CTRL_WORDS];

    let mut msg = MsgHdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        _pad0: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: ctrl_buf.as_mut_ptr() as *mut c_void,
        msg_controllen: std::mem::size_of_val(&ctrl_buf),
        msg_flags: 0,
        _pad1: 0,
    };

    let n = loop {
        let rc = unsafe { recvmsg(sock, &mut msg, MSG_CMSG_CLOEXEC) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        break rc as usize;
    };

    if n == 0 {
        return Ok(None);
    }
    buf.truncate(n);

    let mut received_fds = Vec::new();
    let ctrl_base = ctrl_buf.as_ptr() as *const u8;
    let ctrl_end = msg.msg_controllen;
    let hdr_aligned = cmsg_align(std::mem::size_of::<CMsgHdr>());
    let mut offset = 0usize;

    while offset + std::mem::size_of::<CMsgHdr>() <= ctrl_end {
        let cmsg = unsafe { &*(ctrl_base.add(offset) as *const CMsgHdr) };
        if cmsg.cmsg_len < hdr_aligned || offset + cmsg.cmsg_len > ctrl_end {
            break;
        }
        if cmsg.cmsg_level == SOL_SOCKET && cmsg.cmsg_type == SCM_RIGHTS {
            let data_len = cmsg.cmsg_len - hdr_aligned;
            let count = data_len / std::mem::size_of::<RawFd>();
            let data_ptr = unsafe { ctrl_base.add(offset + hdr_aligned) as *const RawFd };
            for i in 0..count {
                let raw = unsafe { std::ptr::read_unaligned(data_ptr.add(i)) };
                received_fds.push(unsafe { OwnedFd::from_raw_fd(raw) });
            }
        }
        let step = cmsg_align(cmsg.cmsg_len);
        if step == 0 {
            break;
        }
        offset += step;
    }

    Ok(Some((buf, received_fds)))
}

/// Convenience helper for sending a UTF-8 text card without fds.
pub fn send_text(sock: RawFd, text: &str) -> io::Result<()> {
    send_packet_with_fds(sock, text.as_bytes(), &[])?;
    Ok(())
}

/// Check if an fd is already closed/broken on the peer side (`POLLHUP`/`POLLERR`) without blocking.
pub fn is_peer_closed(fd: &OwnedFd) -> io::Result<bool> {
    let mut pfd = [PollFd {
        fd: fd.as_raw_fd(),
        events: POLLIN,
        revents: 0,
    }];
    poll_fds(&mut pfd, 0)?;
    Ok((pfd[0].revents & (POLLHUP | POLLERR | POLLNVAL)) != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seqpacket_and_scm_rights_roundtrip() {
        let (a, b) = seqpacket_pair().expect("seqpacket_pair");
        let (lease_r, lease_w) = lease_pipe().expect("lease_pipe");

        assert!(!is_peer_closed(&lease_r).unwrap());

        send_packet_with_fds(a.as_raw_fd(), b"GRANT\n\nnode=b", &[lease_w.as_raw_fd()])
            .expect("sendmsg");
        // Drop supervisor's copy of lease_w; receiver now exclusively owns the lease!
        drop(lease_w);

        let (payload, fds) = recv_packet_with_fds(b.as_raw_fd())
            .expect("recvmsg")
            .expect("non-eof");
        assert_eq!(payload, b"GRANT\n\nnode=b");
        assert_eq!(fds.len(), 1);

        // Lease is still open while receiver holds the received fd.
        assert!(!is_peer_closed(&lease_r).unwrap());

        // Dropping receiver's fd triggers kernel POLLHUP on lease_r (use bounded poll rather than
        // timeout=0 in case a parallel unit-test thread is mid-fork before O_CLOEXEC on execve).
        drop(fds);
        let mut pfd = [PollFd {
            fd: lease_r.as_raw_fd(),
            events: POLLIN,
            revents: 0,
        }];
        poll_fds(&mut pfd, 250).expect("poll lease_r");
        assert!((pfd[0].revents & (POLLHUP | POLLERR)) != 0);
    }

    #[test]
    fn pidfd_open_works_for_self() {
        let pidfd = pidfd_open(std::process::id()).expect("pidfd_open");
        assert!(pidfd.as_raw_fd() >= 0);
    }

    #[test]
    fn seqpacket_bind_connect_accept_roundtrip() {
        let sock_path = std::env::temp_dir().join(format!("taut-linux-test-{}.sock", std::process::id()));
        let listener = seqpacket_bind(&sock_path).expect("bind");
        let client = seqpacket_connect(&sock_path).expect("connect");
        let server = seqpacket_accept(listener.as_raw_fd())
            .expect("accept")
            .expect("client ready");

        send_text(client.as_raw_fd(), "STATUS").unwrap();
        let (req, _) = recv_packet_with_fds(server.as_raw_fd()).unwrap().unwrap();
        assert_eq!(req, b"STATUS");

        send_text(server.as_raw_fd(), "OK\n\nnode: a").unwrap();
        let (rep, _) = recv_packet_with_fds(client.as_raw_fd()).unwrap().unwrap();
        assert_eq!(rep, b"OK\n\nnode: a");

        let _ = std::fs::remove_file(&sock_path);
    }
}
