//! Zero-dependency Linux `seccomp-bpf` baseline syscall filter.
//!
//! Applied in `CommandExt::pre_exec` right after Landlock confinement (zero heap allocations,
//! 100% async-signal-safe). Blocks non-native syscall ABIs (e.g., 32-bit x86 compat) and
//! high-risk kernel-attack-surface syscalls (`ptrace`, `bpf`, `io_uring_setup`, `userfaultfd`,
//! `perf_event_open`, `process_vm_readv`/`writev`, `mount`, `unshare`, `setns`, `keyctl`,
//! kernel modules, `kexec`, `reboot`, etc.) with `SECCOMP_RET_ERRNO | EPERM`.

use std::io;

const PR_SET_SECCOMP: i32 = 22;
const PR_SET_NO_NEW_PRIVS: i32 = 38;
const SECCOMP_MODE_FILTER: usize = 2;

const BPF_LD: u16 = 0x00;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;

const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const EPERM: u32 = 1;
const RET_EPERM: u32 = SECCOMP_RET_ERRNO | EPERM;

const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;

#[cfg(target_arch = "x86_64")]
const NATIVE_AUDIT_ARCH: u32 = 62 | 0x8000_0000 | 0x4000_0000; // AUDIT_ARCH_X86_64
#[cfg(target_arch = "aarch64")]
const NATIVE_AUDIT_ARCH: u32 = 183 | 0x8000_0000 | 0x4000_0000; // AUDIT_ARCH_AARCH64

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const fn bpf_stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

const fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// High-risk Linux syscalls denied by Taut's default `seccomp: baseline` filter.
#[cfg(target_arch = "x86_64")]
const BLOCKED_SYSCALLS: &[u32] = &[
    101, // ptrace
    103, // syslog
    155, // pivot_root
    161, // chroot
    163, // acct
    165, // mount
    166, // umount2
    167, // swapon
    168, // swapoff
    169, // reboot
    175, // init_module
    176, // delete_module
    246, // kexec_load
    248, // add_key
    249, // request_key
    250, // keyctl
    272, // unshare
    298, // perf_event_open
    308, // setns
    310, // process_vm_readv
    311, // process_vm_writev
    313, // finit_module
    320, // kexec_file_load
    321, // bpf
    323, // userfaultfd
    425, // io_uring_setup
];

#[cfg(target_arch = "aarch64")]
const BLOCKED_SYSCALLS: &[u32] = &[
    117, // ptrace
    116, // syslog
    41,  // pivot_root
    51,  // chroot
    89,  // acct
    40,  // mount
    39,  // umount2
    224, // swapon
    225, // swapoff
    142, // reboot
    105, // init_module
    106, // delete_module
    104, // kexec_load
    217, // add_key
    218, // request_key
    219, // keyctl
    97,  // unshare
    241, // perf_event_open
    268, // setns
    270, // process_vm_readv
    271, // process_vm_writev
    273, // finit_module
    294, // kexec_file_load
    280, // bpf
    282, // userfaultfd
    425, // io_uring_setup
];

/// Compile-time static BPF program (lives in `.rodata` — zero allocations in `pre_exec`!).
const FILTER_LEN: usize = 4 + BLOCKED_SYSCALLS.len() + 1;

const fn build_baseline_filter() -> [SockFilter; FILTER_LEN] {
    let mut prog = [bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW); FILTER_LEN];
    let deny_idx = FILTER_LEN - 1;
    // 0: load seccomp_data.arch
    prog[0] = bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARCH);
    // 1: if arch == NATIVE_AUDIT_ARCH -> jump to 2, else jump to deny_idx
    prog[1] = bpf_jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        NATIVE_AUDIT_ARCH,
        0,
        (deny_idx - 2) as u8,
    );
    // 2: load seccomp_data.nr
    prog[2] = bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR);

    // 3..3+N: compare nr against each blocked syscall; on match jump to deny_idx.
    let mut i = 0;
    while i < BLOCKED_SYSCALLS.len() {
        let pc = 3 + i;
        let jt = (deny_idx - (pc + 1)) as u8;
        prog[pc] = bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, BLOCKED_SYSCALLS[i], jt, 0);
        i += 1;
    }

    // 3+N: allow all other syscalls
    prog[3 + BLOCKED_SYSCALLS.len()] = bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    // deny_idx: return EPERM
    prog[deny_idx] = bpf_stmt(BPF_RET | BPF_K, RET_EPERM);
    prog
}

static BASELINE_FILTER: [SockFilter; FILTER_LEN] = build_baseline_filter();

unsafe extern "C" {
    fn prctl(option: i32, ...) -> i32;
}

/// Enforce the static baseline `seccomp-bpf` syscall filter in the current process.
/// Async-signal-safe (zero heap allocations): safe to call inside `CommandExt::pre_exec`.
pub fn enforce_baseline_in_pre_exec() -> io::Result<()> {
    let rc = unsafe { prctl(PR_SET_NO_NEW_PRIVS, 1usize, 0usize, 0usize, 0usize) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let prog = SockFprog {
        len: BASELINE_FILTER.len() as u16,
        filter: BASELINE_FILTER.as_ptr(),
    };
    let rc = unsafe {
        prctl(
            PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            (&prog as *const SockFprog) as usize,
            0usize,
            0usize,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    #[test]
    fn baseline_seccomp_filter_installs_cleanly_in_child() {
        // Poka-Yoke kernel check: verify prctl(PR_SET_SECCOMP) succeeds in a child process
        // without breaking normal execve/exit!
        let mut cmd = Command::new("/bin/true");
        unsafe {
            cmd.pre_exec(|| enforce_baseline_in_pre_exec());
        }
        let status = cmd.status().expect("spawn /bin/true under seccomp-bpf");
        assert!(status.success(), "child under seccomp-bpf failed: {status}");
    }
}
