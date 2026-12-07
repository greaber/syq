//! Defense-in-depth Linux kernel sandboxing (Landlock + seccomp-bpf) for
//! pure receiver processes.
//!
//! Userspace authority checks ([`crate::restricted::RestrictedAuthority`],
//! [`crate::restricted::source::SourceAuthority`]) and descriptor-rooted
//! `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` traversal remain the
//! primary enforcement layer. This module adds kernel confinement on top for
//! `--restricted-receiver` (`Destination`, `Source`, and handed-over `Worker`
//! sessions) and seccomp-bpf for `--server --local-receiver`, while leaving
//! `CoordinatingSource` unfiltered because it spawns `ssh` to the destination
//! host.
//!
//! When a kernel lacks Landlock (`ENOSYS`/`EOPNOTSUPP`), Landlock ABI v1 would
//! break cross-directory hardlinks (`EXDEV`), or a container blocks
//! `PR_SET_NO_NEW_PRIVS` or `seccomp(2)`, confinement degrades gracefully so
//! legitimate copies still succeed, and reports its state under `SYQ_DEBUG`.

use crate::restricted::Checker;
use std::fmt;
use std::path::Path;

/// Outcome of applying Landlock filesystem confinement.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) enum LandlockStatus {
    Enforced { abi: u32 },
    Skipped(&'static str),
    Unavailable { reason: String },
}

impl fmt::Display for LandlockStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Enforced { abi } => write!(f, "enforced(abi=v{abi})"),
            Self::Skipped(reason) => write!(f, "skipped({reason})"),
            Self::Unavailable { reason } => write!(f, "unavailable({reason})"),
        }
    }
}

/// Outcome of installing the seccomp-bpf syscall deny-list.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) enum SeccompStatus {
    Enforced { tsync: bool },
    Unavailable { reason: String },
}

impl fmt::Display for SeccompStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Enforced { tsync } => write!(f, "enforced(tsync={tsync})"),
            Self::Unavailable { reason } => write!(f, "unavailable({reason})"),
        }
    }
}

/// Combined defense-in-depth sandbox status reported under `SYQ_DEBUG` and in tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SandboxStatus {
    pub(crate) role: &'static str,
    pub(crate) landlock: LandlockStatus,
    pub(crate) seccomp: SeccompStatus,
}

impl SandboxStatus {
    pub(crate) fn log_if_debug(&self) {
        if crate::output::debug() {
            crate::output::diagnostic!("{self}");
        }
    }
}

impl fmt::Display for SandboxStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "syq sandbox ({}): landlock={}, seccomp={}",
            self.role, self.landlock, self.seccomp
        )
    }
}

// ---------------------------------------------------------------------------
// Landlock UAPI constants and ABI masking (<linux/landlock.h>)
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
#[cfg(target_os = "linux")]
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

#[cfg(any(target_os = "linux", test))]
const FS_EXECUTE: u64 = 1 << 0;
#[cfg(any(target_os = "linux", test))]
const FS_WRITE_FILE: u64 = 1 << 1;
#[cfg(any(target_os = "linux", test))]
const FS_READ_FILE: u64 = 1 << 2;
#[cfg(any(target_os = "linux", test))]
const FS_READ_DIR: u64 = 1 << 3;
#[cfg(any(target_os = "linux", test))]
const FS_REMOVE_DIR: u64 = 1 << 4;
#[cfg(any(target_os = "linux", test))]
const FS_REMOVE_FILE: u64 = 1 << 5;
#[cfg(any(target_os = "linux", test))]
const FS_MAKE_CHAR: u64 = 1 << 6;
#[cfg(any(target_os = "linux", test))]
const FS_MAKE_DIR: u64 = 1 << 7;
#[cfg(any(target_os = "linux", test))]
const FS_MAKE_REG: u64 = 1 << 8;
#[cfg(any(target_os = "linux", test))]
const FS_MAKE_SOCK: u64 = 1 << 9;
#[cfg(any(target_os = "linux", test))]
const FS_MAKE_FIFO: u64 = 1 << 10;
#[cfg(any(target_os = "linux", test))]
const FS_MAKE_BLOCK: u64 = 1 << 11;
#[cfg(any(target_os = "linux", test))]
const FS_MAKE_SYM: u64 = 1 << 12;
/// Added in Landlock ABI v2 (Linux 5.19).
#[cfg(any(target_os = "linux", test))]
const FS_REFER: u64 = 1 << 13;
/// Added in Landlock ABI v3 (Linux 6.2).
#[cfg(any(target_os = "linux", test))]
const FS_TRUNCATE: u64 = 1 << 14;
/// Added in Landlock ABI v5 (Linux 6.10).
#[cfg(any(target_os = "linux", test))]
const FS_IOCTL_DEV: u64 = 1 << 15;

#[cfg(any(target_os = "linux", test))]
const FS_ABI_V1: u64 = FS_EXECUTE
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

/// Rights valid on a non-directory `parent_fd` in `LANDLOCK_RULE_PATH_BENEATH`.
/// Passing any directory-only bit for a regular file or device returns `EINVAL`.
#[cfg(any(target_os = "linux", test))]
const FS_FILE_ONLY: u64 = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV;

#[cfg(any(target_os = "linux", test))]
const FS_READ_ONLY_DIR: u64 = FS_READ_FILE | FS_READ_DIR;
#[cfg(any(target_os = "linux", test))]
const FS_READ_ONLY_FILE: u64 = FS_READ_FILE;
#[cfg(any(target_os = "linux", test))]
const FS_DEV_NULL: u64 = FS_READ_FILE | FS_WRITE_FILE;

/// Rights granted on a restricted destination root. Deliberately omits
/// `EXECUTE`, `MAKE_CHAR`, `MAKE_BLOCK`, and `IOCTL_DEV`.
#[cfg(any(target_os = "linux", test))]
const FS_DESTINATION_DIR: u64 = FS_READ_FILE
    | FS_WRITE_FILE
    | FS_READ_DIR
    | FS_REMOVE_DIR
    | FS_REMOVE_FILE
    | FS_MAKE_DIR
    | FS_MAKE_REG
    | FS_MAKE_SOCK
    | FS_MAKE_FIFO
    | FS_MAKE_SYM
    | FS_REFER
    | FS_TRUNCATE;

/// Rights granted on an already-bound SSH worker socket directory so dropping
/// the broker or running termination cleanup can remove the socket and subdir.
#[cfg(any(target_os = "linux", test))]
const FS_BROKER_CLEANUP_DIR: u64 = FS_READ_DIR | FS_REMOVE_FILE | FS_REMOVE_DIR;

/// Rights granted on the account's private socket directory (`BrokerBase::Account`)
/// for a restricted source's lazily created descriptor broker.
#[cfg(any(target_os = "linux", test))]
const FS_ACCOUNT_BROKER_DIR: u64 =
    FS_READ_DIR | FS_MAKE_DIR | FS_MAKE_SOCK | FS_REMOVE_FILE | FS_REMOVE_DIR;

/// Rights granted on `TMPDIR` (or `/tmp`) for a bandwidth-limited restricted
/// source's unlinked shared pacing file.
#[cfg(any(target_os = "linux", test))]
const FS_TEMP_FILE_DIR: u64 =
    FS_READ_FILE | FS_WRITE_FILE | FS_MAKE_REG | FS_REMOVE_FILE | FS_TRUNCATE;

/// `handled_access_fs` bitmask supported by Landlock ABI `abi` (probed via
/// `LANDLOCK_CREATE_RULESET_VERSION`). ABI v4 added only network rules, so its
/// filesystem mask matches ABI v3. Higher ABIs cap at v5 (`IOCTL_DEV`).
#[cfg(any(target_os = "linux", test))]
const fn handled_access_fs(abi: u32) -> u64 {
    match abi {
        0 => 0,
        1 => FS_ABI_V1,
        2 => FS_ABI_V1 | FS_REFER,
        3 | 4 => FS_ABI_V1 | FS_REFER | FS_TRUNCATE,
        _ => FS_ABI_V1 | FS_REFER | FS_TRUNCATE | FS_IOCTL_DEV,
    }
}

/// Whether Landlock must be skipped for ABI `abi` because cross-directory
/// hardlinks/renames (`LANDLOCK_ACCESS_FS_REFER`) are needed. ABI v1 (Linux
/// 5.13-5.18) denies cross-directory `linkat`/`renameat` with `EXDEV` even
/// within a single allowed directory hierarchy.
#[cfg(any(target_os = "linux", test))]
const fn skip_landlock_for_abi(abi: u32, needs_cross_dir_refer: bool) -> bool {
    abi < 2 && needs_cross_dir_refer
}

/// Mask `requested` Landlock rights against the ruleset's `handled` bits and,
/// for non-directory descriptors, against the file-compatible subset.
#[cfg(any(target_os = "linux", test))]
const fn rule_access(requested: u64, handled: u64, is_dir: bool) -> u64 {
    let allowed = if is_dir {
        handled
    } else {
        handled & FS_FILE_ONLY
    };
    requested & allowed
}

/// Matches `struct landlock_ruleset_attr` (v1 prefix; `copy_struct_from_user`
/// zero-extends later fields on newer kernels).
#[cfg(any(target_os = "linux", test))]
#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

/// Matches `struct landlock_path_beneath_attr` (`__attribute__((packed))`).
#[cfg(any(target_os = "linux", test))]
#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

// ---------------------------------------------------------------------------
// Minimal static seccomp-bpf deny-list (<linux/filter.h>, <linux/seccomp.h>)
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "linux", test))]
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[cfg(any(target_os = "linux", test))]
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

#[cfg(any(
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64"
    ),
    all(target_os = "linux", target_arch = "aarch64"),
    test
))]
const BPF_LD_W_ABS: u16 = 0x20; // BPF_LD (0x00) | BPF_W (0x00) | BPF_ABS (0x20)
#[cfg(any(
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64"
    ),
    all(target_os = "linux", target_arch = "aarch64"),
    test
))]
const BPF_JMP_JEQ_K: u16 = 0x15; // BPF_JMP (0x05) | BPF_JEQ (0x10) | BPF_K (0x00)
#[cfg(any(
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64"
    ),
    test
))]
const BPF_JMP_JGE_K: u16 = 0x35; // BPF_JMP (0x05) | BPF_JGE (0x30) | BPF_K (0x00)
#[cfg(any(
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64"
    ),
    all(target_os = "linux", target_arch = "aarch64"),
    test
))]
const BPF_RET_K: u16 = 0x06; // BPF_RET (0x06) | BPF_K (0x00)

#[cfg(any(
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64"
    ),
    all(target_os = "linux", target_arch = "aarch64"),
    test
))]
const SECCOMP_DATA_NR_OFFSET: u32 = 0;
#[cfg(any(
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64"
    ),
    all(target_os = "linux", target_arch = "aarch64"),
    test
))]
const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;

#[cfg(any(
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64"
    ),
    all(target_os = "linux", target_arch = "aarch64"),
    test
))]
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
#[cfg(any(
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64"
    ),
    all(target_os = "linux", target_arch = "aarch64"),
    test
))]
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
/// `EPERM` is 1 on Linux `x86_64` and `aarch64`.
#[cfg(any(
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64"
    ),
    all(target_os = "linux", target_arch = "aarch64"),
    test
))]
const LINUX_EPERM: u32 = 1;
#[cfg(any(
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64"
    ),
    all(target_os = "linux", target_arch = "aarch64"),
    test
))]
const SECCOMP_RET_DENY: u32 = SECCOMP_RET_ERRNO | LINUX_EPERM;

/// `EM_X86_64 (62) | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`.
#[cfg(any(
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64"
    ),
    test
))]
const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;

/// `__X32_SYSCALL_BIT`: x32 ABI syscalls arrive with `AUDIT_ARCH_X86_64` and
/// bit 30 set, so reject `nr >= X32_SYSCALL_BIT` on native LP64 `x86_64`.
#[cfg(any(
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64"
    ),
    test
))]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// `EM_AARCH64 (183) | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`.
#[cfg(any(all(target_os = "linux", target_arch = "aarch64"), test))]
const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;

#[cfg(any(
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64"
    ),
    all(target_os = "linux", target_arch = "aarch64"),
    test
))]
const DENIED_COUNT: usize = 23;

/// Linux `x86_64` syscall numbers (`arch/x86/entry/syscalls/syscall_64.tbl`).
/// Verified against `libc::SYS_*` in Linux `x86_64` tests.
#[cfg(any(
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64"
    ),
    test
))]
const DENIED_SYSCALLS_X86_64: [u32; DENIED_COUNT] = [
    59,  // execve
    322, // execveat
    101, // ptrace
    310, // process_vm_readv
    311, // process_vm_writev
    165, // mount
    166, // umount2
    155, // pivot_root
    161, // chroot
    272, // unshare
    308, // setns
    321, // bpf
    246, // kexec_load
    320, // kexec_file_load
    175, // init_module
    313, // finit_module
    176, // delete_module
    250, // keyctl
    248, // add_key
    249, // request_key
    323, // userfaultfd
    298, // perf_event_open
    425, // io_uring_setup
];

/// Linux `aarch64` syscall numbers (`include/uapi/asm-generic/unistd.h`).
/// Numeric constants also cover `aarch64-unknown-linux-musl`, where `libc`
/// omits `SYS_kexec_file_load` (294). Verified against `libc::SYS_*` in Linux
/// `aarch64` tests.
#[cfg(any(all(target_os = "linux", target_arch = "aarch64"), test))]
const DENIED_SYSCALLS_AARCH64: [u32; DENIED_COUNT] = [
    221, // execve
    281, // execveat
    117, // ptrace
    270, // process_vm_readv
    271, // process_vm_writev
    40,  // mount
    39,  // umount2
    41,  // pivot_root
    51,  // chroot
    97,  // unshare
    268, // setns
    280, // bpf
    104, // kexec_load
    294, // kexec_file_load
    105, // init_module
    273, // finit_module
    106, // delete_module
    219, // keyctl
    217, // add_key
    218, // request_key
    282, // userfaultfd
    241, // perf_event_open
    425, // io_uring_setup
];

#[cfg(any(
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64"
    ),
    all(target_os = "linux", target_arch = "aarch64"),
    test
))]
const fn bpf_stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

#[cfg(any(
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64"
    ),
    all(target_os = "linux", target_arch = "aarch64"),
    test
))]
const fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// Build the static `x86_64` cBPF deny-list program: verify `AUDIT_ARCH_X86_64`,
/// reject x32 syscalls (`nr >= 0x4000_0000`), deny each entry in `denied` with
/// `EPERM`, and allow everything else.
#[cfg(any(
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64"
    ),
    test
))]
const fn build_x86_64_filter(
    audit_arch: u32,
    denied: &[u32; DENIED_COUNT],
) -> [SockFilter; DENIED_COUNT + 6] {
    assert!(DENIED_COUNT + 3 <= u8::MAX as usize);
    let mut prog = [bpf_stmt(BPF_RET_K, SECCOMP_RET_DENY); DENIED_COUNT + 6];
    let deny_idx = DENIED_COUNT + 5;
    // [0] load seccomp_data.arch
    prog[0] = bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARCH_OFFSET);
    // [1] if arch != AUDIT_ARCH_X86_64 -> jump to deny_idx
    prog[1] = bpf_jump(BPF_JMP_JEQ_K, audit_arch, 0, (deny_idx - 2) as u8);
    // [2] load seccomp_data.nr
    prog[2] = bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_NR_OFFSET);
    // [3] if nr >= X32_SYSCALL_BIT -> jump to deny_idx
    prog[3] = bpf_jump(BPF_JMP_JGE_K, X32_SYSCALL_BIT, (deny_idx - 4) as u8, 0);
    // [4..4+DENIED_COUNT] compare each denied syscall number
    let mut i = 0;
    while i < DENIED_COUNT {
        let idx = 4 + i;
        prog[idx] = bpf_jump(BPF_JMP_JEQ_K, denied[i], (deny_idx - (idx + 1)) as u8, 0);
        i += 1;
    }
    // [4+DENIED_COUNT] allow
    prog[DENIED_COUNT + 4] = bpf_stmt(BPF_RET_K, SECCOMP_RET_ALLOW);
    // [5+DENIED_COUNT] deny with EPERM
    prog[deny_idx] = bpf_stmt(BPF_RET_K, SECCOMP_RET_DENY);
    prog
}

/// Build the static `aarch64` cBPF deny-list program: verify
/// `AUDIT_ARCH_AARCH64`, deny each entry in `denied` with `EPERM`, and allow
/// everything else.
#[cfg(any(all(target_os = "linux", target_arch = "aarch64"), test))]
const fn build_aarch64_filter(
    audit_arch: u32,
    denied: &[u32; DENIED_COUNT],
) -> [SockFilter; DENIED_COUNT + 5] {
    assert!(DENIED_COUNT + 2 <= u8::MAX as usize);
    let mut prog = [bpf_stmt(BPF_RET_K, SECCOMP_RET_DENY); DENIED_COUNT + 5];
    let deny_idx = DENIED_COUNT + 4;
    // [0] load seccomp_data.arch
    prog[0] = bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARCH_OFFSET);
    // [1] if arch != AUDIT_ARCH_AARCH64 -> jump to deny_idx
    prog[1] = bpf_jump(BPF_JMP_JEQ_K, audit_arch, 0, (deny_idx - 2) as u8);
    // [2] load seccomp_data.nr
    prog[2] = bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_NR_OFFSET);
    // [3..3+DENIED_COUNT] compare each denied syscall number
    let mut i = 0;
    while i < DENIED_COUNT {
        let idx = 3 + i;
        prog[idx] = bpf_jump(BPF_JMP_JEQ_K, denied[i], (deny_idx - (idx + 1)) as u8, 0);
        i += 1;
    }
    // [3+DENIED_COUNT] allow
    prog[DENIED_COUNT + 3] = bpf_stmt(BPF_RET_K, SECCOMP_RET_ALLOW);
    // [4+DENIED_COUNT] deny with EPERM
    prog[deny_idx] = bpf_stmt(BPF_RET_K, SECCOMP_RET_DENY);
    prog
}

#[cfg(any(
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64"
    ),
    test
))]
static X86_64_FILTER: [SockFilter; DENIED_COUNT + 6] =
    build_x86_64_filter(AUDIT_ARCH_X86_64, &DENIED_SYSCALLS_X86_64);

#[cfg(any(all(target_os = "linux", target_arch = "aarch64"), test))]
static AARCH64_FILTER: [SockFilter; DENIED_COUNT + 5] =
    build_aarch64_filter(AUDIT_ARCH_AARCH64, &DENIED_SYSCALLS_AARCH64);

#[cfg(target_os = "linux")]
fn host_seccomp_filter() -> Option<&'static [SockFilter]> {
    #[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
    {
        Some(&X86_64_FILTER)
    }
    #[cfg(target_arch = "aarch64")]
    {
        Some(&AARCH64_FILTER)
    }
    #[cfg(not(any(
        all(target_arch = "x86_64", target_pointer_width = "64"),
        target_arch = "aarch64"
    )))]
    {
        None
    }
}

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

/// Confine a standalone `--restricted-receiver` serving a verified copy
/// (`Checker::Destination` or `Checker::Source`).
///
/// Must be called on the main thread *after* directive verification, replay
/// redemption, root setup, and binding the SSH worker socket, and *before*
/// spawning the SSH worker accept thread or termination thread so every thread
/// that serves requests inherits the Landlock domain as well as the seccomp
/// filter (which also synchronizes the revocation watcher via `TSYNC`).
pub(crate) fn apply_restricted_receiver(
    checker: &Checker,
    ssh_socket_dir: Option<&Path>,
) -> SandboxStatus {
    let role = match checker {
        Checker::Destination(_) => "restricted-destination",
        Checker::Source { .. } => "restricted-source",
    };
    #[cfg(target_os = "linux")]
    let status = linux::apply_restricted_receiver(role, checker, ssh_socket_dir);
    #[cfg(not(target_os = "linux"))]
    let status = {
        let _ = ssh_socket_dir;
        non_linux_status(role)
    };
    status.log_if_debug();
    status
}

/// Confine a `--restricted-receiver` SSH worker session process after it has
/// connected to the running copy's broker socket and released its unverified
/// admission slot, leaving only `/dev/null` reachable while it hands over
/// standard streams and waits for the connection to finish.
pub(crate) fn apply_restricted_worker() -> SandboxStatus {
    const ROLE: &str = "restricted-worker";
    #[cfg(target_os = "linux")]
    let status = linux::apply_restricted_worker(ROLE);
    #[cfg(not(target_os = "linux"))]
    let status = non_linux_status(ROLE);
    status.log_if_debug();
    status
}

/// Confine `--server --local-receiver` with the seccomp-bpf syscall deny-list.
///
/// Landlock is skipped because a local receiver starts without an upfront
/// signed destination path and later accepts dynamically handed `copy_sources`
/// descriptors for local-to-local copies.
pub(crate) fn apply_local_receiver() -> SandboxStatus {
    const ROLE: &str = "local-receiver";
    #[cfg(target_os = "linux")]
    let status = linux::apply_local_receiver(ROLE);
    #[cfg(not(target_os = "linux"))]
    let status = non_linux_status(ROLE);
    status.log_if_debug();
    status
}

#[cfg(not(target_os = "linux"))]
fn non_linux_status(role: &'static str) -> SandboxStatus {
    SandboxStatus {
        role,
        landlock: LandlockStatus::Skipped("not Linux"),
        seccomp: SeccompStatus::Unavailable {
            reason: "not Linux".to_owned(),
        },
    }
}

// ---------------------------------------------------------------------------
// Linux syscall implementation
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::ffi::CString;
    use std::fs::File;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;

    pub(super) struct PathRule {
        pub(super) fd: File,
        pub(super) access: u64,
        pub(super) is_dir: bool,
    }

    pub(super) fn apply_restricted_receiver(
        role: &'static str,
        checker: &Checker,
        ssh_socket_dir: Option<&Path>,
    ) -> SandboxStatus {
        if let Err(error) = set_no_new_privs() {
            let reason = format!("PR_SET_NO_NEW_PRIVS failed: {error}");
            return SandboxStatus {
                role,
                landlock: LandlockStatus::Unavailable {
                    reason: reason.clone(),
                },
                seccomp: SeccompStatus::Unavailable { reason },
            };
        }

        let landlock = match build_receiver_rules(checker, ssh_socket_dir) {
            Ok((required, needs_cross_dir_refer)) => {
                apply_landlock(&required, needs_cross_dir_refer, true)
            }
            Err(reason) => LandlockStatus::Unavailable { reason },
        };
        let seccomp = apply_seccomp_after_nnp();
        SandboxStatus {
            role,
            landlock,
            seccomp,
        }
    }

    pub(super) fn apply_restricted_worker(role: &'static str) -> SandboxStatus {
        if let Err(error) = set_no_new_privs() {
            let reason = format!("PR_SET_NO_NEW_PRIVS failed: {error}");
            return SandboxStatus {
                role,
                landlock: LandlockStatus::Unavailable {
                    reason: reason.clone(),
                },
                seccomp: SeccompStatus::Unavailable { reason },
            };
        }
        let landlock = match open_opath(Path::new("/dev/null"), false) {
            Ok(null_fd) => apply_landlock(
                &[PathRule {
                    fd: null_fd,
                    access: FS_DEV_NULL,
                    is_dir: false,
                }],
                false,
                false,
            ),
            Err(error) => LandlockStatus::Unavailable {
                reason: format!("open /dev/null: {error}"),
            },
        };
        let seccomp = apply_seccomp_after_nnp();
        SandboxStatus {
            role,
            landlock,
            seccomp,
        }
    }

    pub(super) fn apply_local_receiver(role: &'static str) -> SandboxStatus {
        let seccomp = match set_no_new_privs() {
            Ok(()) => apply_seccomp_after_nnp(),
            Err(error) => SeccompStatus::Unavailable {
                reason: format!("PR_SET_NO_NEW_PRIVS failed: {error}"),
            },
        };
        SandboxStatus {
            role,
            landlock: LandlockStatus::Skipped("dynamic copy roots"),
            seccomp,
        }
    }

    fn build_receiver_rules(
        checker: &Checker,
        ssh_socket_dir: Option<&Path>,
    ) -> std::result::Result<(Vec<PathRule>, bool), String> {
        let mut rules = Vec::new();
        let mut needs_cross_dir_refer = false;

        match checker {
            Checker::Destination(authority) => {
                let (root_fd, hardlinks) = authority
                    .sandbox_root()
                    .map_err(|error| format!("open destination sandbox root: {error:#}"))?;
                rules.push(PathRule {
                    fd: root_fd,
                    access: FS_DESTINATION_DIR,
                    is_dir: true,
                });
                needs_cross_dir_refer = hardlinks;
            }
            Checker::Source { authority, .. } => {
                let policy = authority.policy();
                collect_source_rules(policy, &mut rules);
                // `RegisterSourceRoots` lazily binds a descriptor broker in
                // `BrokerBase::Account` (`$XDG_RUNTIME_DIR/syq-<uid>` or
                // `$TMPDIR/syq-<uid>`). Prepare it before locking so only that
                // private directory (not all of `/tmp`) needs socket creation.
                let account_dir = crate::private_broker::prepare_account_directory()
                    .map_err(|error| format!("prepare account broker directory: {error:#}"))?;
                let account_fd = open_opath(&account_dir, true).map_err(|error| {
                    format!(
                        "open account broker directory {}: {error}",
                        account_dir.display()
                    )
                })?;
                rules.push(PathRule {
                    fd: account_fd,
                    access: FS_ACCOUNT_BROKER_DIR,
                    is_dir: true,
                });
                // Shared bandwidth budgets open an unlinked temporary file in
                // `std::env::temp_dir()` and resize it with `set_len`.
                if policy.send_rate.is_some() {
                    let temp_dir = std::env::temp_dir();
                    let temp_fd = open_opath(&temp_dir, true).map_err(|error| {
                        format!("open temporary directory {}: {error}", temp_dir.display())
                    })?;
                    rules.push(PathRule {
                        fd: temp_fd,
                        access: FS_TEMP_FILE_DIR,
                        is_dir: true,
                    });
                }
            }
        }

        // Allow cleanup of this session's already-bound SSH worker directory
        // (`./w-<pid>-XXXXXX`) inside the enrollment state directory (cwd `.`),
        // without granting read/write/create/unlink on enrollment files such as
        // `config.json`, `results.key`, `replay/`, `active-receivers`, or `revoked`.
        if let Some(socket_dir) = ssh_socket_dir {
            let socket_fd = open_opath(socket_dir, true).map_err(|error| {
                format!(
                    "open SSH worker directory {}: {error}",
                    socket_dir.display()
                )
            })?;
            rules.push(PathRule {
                fd: socket_fd,
                access: FS_BROKER_CLEANUP_DIR,
                is_dir: true,
            });
            let state_fd = open_opath(Path::new("."), true)
                .map_err(|error| format!("open enrollment directory: {error}"))?;
            rules.push(PathRule {
                fd: state_fd,
                access: FS_REMOVE_DIR,
                is_dir: true,
            });
        }

        Ok((rules, needs_cross_dir_refer))
    }

    fn collect_source_rules(
        policy: &crate::restricted::source::SourcePolicy,
        rules: &mut Vec<PathRule>,
    ) {
        let mut base = policy.base.clone();
        if let Some(resolved) = &policy.resolved_base {
            base.path = Some(resolved.clone());
        }
        let paths: Vec<PathBuf> = policy
            .selections
            .iter()
            .map(|selection| crate::fsops::resolve(&selection.path))
            .collect();
        let needs_base = paths.iter().any(|path| !path.is_absolute());
        let Ok(selector) = crate::fsops::SourceSelector::new(
            "source base",
            &base,
            policy.outer_root.as_deref(),
            policy.symlink_policy,
            needs_base,
        ) else {
            // Missing or rejected base is left for `RegisterSourceRoots` to
            // report with its normal protocol error (O_PATH / fstatat lookups
            // are not restricted by Landlock).
            return;
        };
        for (selection, path) in policy.selections.iter().zip(paths) {
            let Ok(pinned) =
                selector.resolve(&path, selection.follow_root, || path.display().to_string())
            else {
                continue;
            };
            match pinned {
                crate::rooted::PinnedPath::Directory(directory) => {
                    let (fd, _) = directory.into_parts();
                    rules.push(PathRule {
                        fd,
                        access: FS_READ_ONLY_DIR,
                        is_dir: true,
                    });
                }
                crate::rooted::PinnedPath::Leaf(leaf) => {
                    let metadata = leaf.metadata();
                    // Symlinks, sockets, and device nodes are only inspected
                    // via readlinkat/fstatat/getxattr on O_PATH descriptors and
                    // are never opened for payload reads.
                    if metadata.is_file() || metadata.is_fifo() {
                        let (parent, _, _, object) = leaf.into_parts();
                        if let Some(fd) = object {
                            rules.push(PathRule {
                                fd,
                                access: FS_READ_ONLY_FILE,
                                is_dir: false,
                            });
                        } else {
                            rules.push(PathRule {
                                fd: parent,
                                access: FS_READ_ONLY_FILE,
                                is_dir: true,
                            });
                        }
                    }
                }
                crate::rooted::PinnedPath::Missing(_) | crate::rooted::PinnedPath::OpenFile(_) => {}
            }
        }
    }

    pub(super) fn set_no_new_privs() -> io::Result<()> {
        // SAFETY: PR_SET_NO_NEW_PRIVS with arg2=1 and remaining args 0 is a
        // documented thread attribute toggle with no pointer arguments.
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_NO_NEW_PRIVS,
                1 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub(super) fn probe_landlock_abi() -> io::Result<u32> {
        // SAFETY: probing the Landlock ABI version passes NULL, 0, and
        // LANDLOCK_CREATE_RULESET_VERSION per landlock_create_ruleset(2).
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<LandlockRulesetAttr>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION as libc::c_ulong,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        u32::try_from(rc).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
    }

    pub(super) fn apply_landlock(
        required: &[PathRule],
        needs_cross_dir_refer: bool,
        include_runtime_paths: bool,
    ) -> LandlockStatus {
        let abi = match probe_landlock_abi() {
            Ok(abi) if abi >= 1 => abi,
            Ok(_) => {
                return LandlockStatus::Unavailable {
                    reason: "kernel reported Landlock ABI 0".to_owned(),
                };
            }
            Err(error) => {
                return LandlockStatus::Unavailable {
                    reason: error.to_string(),
                };
            }
        };

        if skip_landlock_for_abi(abi, needs_cross_dir_refer) {
            return LandlockStatus::Skipped("ABI v1 blocks cross-directory hardlinks");
        }

        let handled = handled_access_fs(abi);
        let ruleset = match create_ruleset(handled) {
            Ok(fd) => fd,
            Err(error) => {
                return LandlockStatus::Unavailable {
                    reason: format!("landlock_create_ruleset: {error}"),
                };
            }
        };

        for rule in required {
            let access = rule_access(rule.access, handled, rule.is_dir);
            if access == 0 {
                continue;
            }
            if let Err(error) =
                add_path_beneath_rule(ruleset.as_raw_fd(), rule.fd.as_raw_fd(), access)
            {
                return LandlockStatus::Unavailable {
                    reason: format!("landlock_add_rule: {error}"),
                };
            }
        }

        if include_runtime_paths {
            add_optional_runtime_rules(ruleset.as_raw_fd(), handled);
        }

        // SAFETY: `ruleset` is a live Landlock ruleset descriptor and flags is 0.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_restrict_self,
                ruleset.as_raw_fd(),
                0 as libc::c_ulong,
            )
        };
        if rc == 0 {
            LandlockStatus::Enforced { abi }
        } else {
            LandlockStatus::Unavailable {
                reason: format!("landlock_restrict_self: {}", io::Error::last_os_error()),
            }
        }
    }

    fn create_ruleset(handled_access_fs: u64) -> io::Result<OwnedFd> {
        let attr = LandlockRulesetAttr { handled_access_fs };
        // SAFETY: `attr` is initialized and lives for the duration of the syscall.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                (&attr as *const LandlockRulesetAttr).cast::<libc::c_void>(),
                std::mem::size_of::<LandlockRulesetAttr>(),
                0 as libc::c_ulong,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = RawFd::try_from(rc).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        // SAFETY: the kernel returned a freshly owned Landlock ruleset fd.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn add_path_beneath_rule(
        ruleset_fd: RawFd,
        parent_fd: RawFd,
        allowed_access: u64,
    ) -> io::Result<()> {
        let attr = LandlockPathBeneathAttr {
            allowed_access,
            parent_fd,
        };
        // SAFETY: `attr` is a valid packed `landlock_path_beneath_attr` and both
        // descriptors remain open for the duration of the syscall.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH as libc::c_ulong,
                (&attr as *const LandlockPathBeneathAttr).cast::<libc::c_void>(),
                0 as libc::c_ulong,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Optional read-only runtime paths used for descriptor counting, mount
    /// inspection, per-thread stats, `/proc/thread-self/fd` (under
    /// `/proc/self/task`), NIC speed ranking during `TcpListen`, and `/dev/null`
    /// for descriptor table reservation. Missing paths are skipped individually.
    fn add_optional_runtime_rules(ruleset_fd: RawFd, handled: u64) {
        let optional_dirs = [
            ("/proc/self/fd", FS_READ_DIR),
            ("/proc/self/fdinfo", FS_READ_ONLY_FILE),
            ("/proc/self/task", FS_READ_ONLY_DIR),
        ];
        for (path, requested) in optional_dirs {
            add_optional_path(ruleset_fd, Path::new(path), requested, handled, true);
        }
        let optional_files = [
            ("/proc/self/mountinfo", FS_READ_ONLY_FILE),
            ("/proc/self/status", FS_READ_ONLY_FILE),
            ("/dev/null", FS_DEV_NULL),
        ];
        for (path, requested) in optional_files {
            add_optional_path(ruleset_fd, Path::new(path), requested, handled, false);
        }
        if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
            for entry in entries.flatten() {
                let speed = entry.path().join("speed");
                add_optional_path(ruleset_fd, &speed, FS_READ_ONLY_FILE, handled, false);
            }
        }
    }

    fn add_optional_path(
        ruleset_fd: RawFd,
        path: &Path,
        requested: u64,
        handled: u64,
        is_dir: bool,
    ) {
        let access = rule_access(requested, handled, is_dir);
        if access == 0 {
            return;
        }
        if let Ok(file) = open_opath(path, is_dir) {
            let _ = add_path_beneath_rule(ruleset_fd, file.as_raw_fd(), access);
        }
    }

    pub(super) fn open_opath(path: &Path, is_dir: bool) -> io::Result<File> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        let mut flags = libc::O_PATH | libc::O_CLOEXEC;
        if is_dir {
            flags |= libc::O_DIRECTORY;
        }
        crate::sys::open_at(libc::AT_FDCWD, &c_path, flags, 0)
    }

    pub(super) fn apply_seccomp_after_nnp() -> SeccompStatus {
        let Some(filter) = host_seccomp_filter() else {
            return SeccompStatus::Unavailable {
                reason: "unsupported architecture".to_owned(),
            };
        };
        let Ok(len) = u16::try_from(filter.len()) else {
            return SeccompStatus::Unavailable {
                reason: "BPF program exceeds u16::MAX instructions".to_owned(),
            };
        };
        let prog = SockFprog {
            len,
            filter: filter.as_ptr(),
        };
        match seccomp_set_filter(&prog, libc::SECCOMP_FILTER_FLAG_TSYNC) {
            Ok(()) => SeccompStatus::Enforced { tsync: true },
            Err(tsync_error) => {
                // Retry without TSYNC if thread sync is unsupported or conflicted
                // with an existing sibling thread, so this thread and every
                // future worker thread it spawns are still confined.
                if seccomp_set_filter(&prog, 0).is_ok() {
                    SeccompStatus::Enforced { tsync: false }
                } else {
                    SeccompStatus::Unavailable {
                        reason: tsync_error,
                    }
                }
            }
        }
    }

    fn seccomp_set_filter(
        prog: &SockFprog,
        flags: libc::c_ulong,
    ) -> std::result::Result<(), String> {
        // SAFETY: `prog` points to a static validated cBPF program that outlives
        // the syscall; `PR_SET_NO_NEW_PRIVS` was already enabled.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER as libc::c_ulong,
                flags,
                (prog as *const SockFprog).cast::<libc::c_void>(),
            )
        };
        if rc == 0 {
            Ok(())
        } else if rc > 0 {
            Err(format!("seccomp TSYNC conflicted with thread {rc}"))
        } else {
            Err(format!("seccomp: {}", io::Error::last_os_error()))
        }
    }
}

// ---------------------------------------------------------------------------
// Tests (cross-platform ABI/BPF checks + live Linux enforcement)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// Minimal cBPF evaluator matching Linux `seccomp_run_filters` for the
    /// instruction subset emitted by this module (`LD W ABS`, `JMP JEQ/JGE K`,
    /// `RET K`).
    fn eval_bpf(prog: &[SockFilter], arch: u32, nr: u32) -> u32 {
        assert!(!prog.is_empty(), "BPF program must not be empty");
        let mut pc = 0usize;
        let mut acc = 0u32;
        let mut steps = 0usize;
        loop {
            steps += 1;
            assert!(steps <= prog.len(), "BPF program exceeded acyclic bound");
            let insn = *prog.get(pc).expect("BPF jump target out of bounds");
            match insn.code {
                BPF_LD_W_ABS => {
                    acc = match insn.k {
                        SECCOMP_DATA_NR_OFFSET => nr,
                        SECCOMP_DATA_ARCH_OFFSET => arch,
                        other => panic!("unexpected seccomp_data offset {other}"),
                    };
                    pc += 1;
                }
                BPF_JMP_JEQ_K => {
                    let offset = if acc == insn.k { insn.jt } else { insn.jf };
                    pc = pc + 1 + usize::from(offset);
                }
                BPF_JMP_JGE_K => {
                    let offset = if acc >= insn.k { insn.jt } else { insn.jf };
                    pc = pc + 1 + usize::from(offset);
                }
                BPF_RET_K => return insn.k,
                other => panic!("unexpected BPF opcode {other:#x}"),
            }
        }
    }

    #[test]
    fn uapi_struct_sizes_match_linux_headers() {
        assert_eq!(std::mem::size_of::<LandlockRulesetAttr>(), 8);
        assert_eq!(std::mem::size_of::<LandlockPathBeneathAttr>(), 12);
        assert_eq!(std::mem::size_of::<SockFilter>(), 8);
        #[cfg(target_pointer_width = "64")]
        assert_eq!(std::mem::size_of::<SockFprog>(), 16);
        #[cfg(target_os = "linux")]
        {
            assert_eq!(
                std::mem::size_of::<SockFilter>(),
                std::mem::size_of::<libc::sock_filter>()
            );
            assert_eq!(
                std::mem::align_of::<SockFilter>(),
                std::mem::align_of::<libc::sock_filter>()
            );
            assert_eq!(
                std::mem::size_of::<SockFprog>(),
                std::mem::size_of::<libc::sock_fprog>()
            );
            assert_eq!(
                std::mem::align_of::<SockFprog>(),
                std::mem::align_of::<libc::sock_fprog>()
            );
        }
    }

    #[test]
    fn landlock_abi_masking_covers_v1_through_v5() {
        assert_eq!(handled_access_fs(0), 0);
        assert_eq!(handled_access_fs(1), 0x1fff);
        assert_eq!(handled_access_fs(2), 0x3fff);
        assert_eq!(handled_access_fs(2) & FS_REFER, FS_REFER);
        assert_eq!(handled_access_fs(2) & FS_TRUNCATE, 0);
        assert_eq!(handled_access_fs(3), 0x7fff);
        assert_eq!(handled_access_fs(3) & FS_TRUNCATE, FS_TRUNCATE);
        assert_eq!(handled_access_fs(3) & FS_IOCTL_DEV, 0);
        // ABI v4 added network access rights only.
        assert_eq!(handled_access_fs(4), handled_access_fs(3));
        assert_eq!(handled_access_fs(5), 0xffff);
        assert_eq!(handled_access_fs(5) & FS_IOCTL_DEV, FS_IOCTL_DEV);
        // Future ABIs cap at the rights we explicitly understand.
        assert_eq!(handled_access_fs(6), handled_access_fs(5));
        assert_eq!(handled_access_fs(99), handled_access_fs(5));

        // Destination root never requests execute, device creation, or device ioctl.
        assert_eq!(
            FS_DESTINATION_DIR & (FS_EXECUTE | FS_MAKE_CHAR | FS_MAKE_BLOCK | FS_IOCTL_DEV),
            0
        );
        // Non-directory rules strip directory-only bits so landlock_add_rule never gets EINVAL.
        let v5 = handled_access_fs(5);
        assert_eq!(rule_access(FS_READ_ONLY_DIR, v5, false), FS_READ_FILE);
        assert_eq!(rule_access(FS_READ_ONLY_FILE, v5, false), FS_READ_FILE);
        assert_eq!(
            rule_access(FS_DEV_NULL, v5, false),
            FS_READ_FILE | FS_WRITE_FILE
        );
        assert_eq!(
            rule_access(FS_DESTINATION_DIR, v5, false),
            FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE
        );
        assert_eq!(
            rule_access(FS_DESTINATION_DIR, handled_access_fs(1), true) & (FS_REFER | FS_TRUNCATE),
            0
        );
        assert_eq!(
            rule_access(FS_DESTINATION_DIR, handled_access_fs(2), true) & FS_TRUNCATE,
            0
        );
        assert_eq!(
            rule_access(FS_DESTINATION_DIR, handled_access_fs(2), true) & FS_REFER,
            FS_REFER
        );
        assert_eq!(
            rule_access(FS_DESTINATION_DIR, handled_access_fs(3), true) & FS_TRUNCATE,
            FS_TRUNCATE
        );
        // Broker cleanup / account broker rules stay within handled bits and never grant execute.
        assert_eq!(
            FS_BROKER_CLEANUP_DIR & (FS_EXECUTE | FS_READ_FILE | FS_WRITE_FILE),
            0
        );
        assert_eq!(
            FS_ACCOUNT_BROKER_DIR & (FS_EXECUTE | FS_READ_FILE | FS_WRITE_FILE | FS_MAKE_REG),
            0
        );
        assert_eq!(
            rule_access(FS_TEMP_FILE_DIR, handled_access_fs(1), true) & FS_TRUNCATE,
            0
        );
        assert_eq!(
            rule_access(FS_TEMP_FILE_DIR, handled_access_fs(3), true) & FS_TRUNCATE,
            FS_TRUNCATE
        );
        assert!(skip_landlock_for_abi(1, true));
        assert!(!skip_landlock_for_abi(1, false));
        assert!(!skip_landlock_for_abi(2, true));
        assert!(!skip_landlock_for_abi(5, true));
    }

    #[test]
    fn x86_64_seccomp_filter_denies_expected_syscalls_and_foreign_abis() {
        let unique: HashSet<u32> = DENIED_SYSCALLS_X86_64.into_iter().collect();
        assert_eq!(unique.len(), DENIED_COUNT, "duplicate x86_64 syscall entry");
        for &nr in &DENIED_SYSCALLS_X86_64 {
            assert_eq!(
                eval_bpf(&X86_64_FILTER, AUDIT_ARCH_X86_64, nr),
                SECCOMP_RET_DENY,
                "x86_64 syscall {nr} must be denied with EPERM"
            );
        }
        // Allowed core syscalls on x86_64: read(0), write(1), close(3), fstat(5),
        // mmap(9), ioctl(16), socket(41), clone(56), kill(62), futex(202),
        // exit_group(231), openat(257), accept4(288), copy_file_range(326),
        // clone3(435), openat2(437).
        for nr in [
            0, 1, 3, 5, 9, 16, 41, 56, 62, 202, 231, 257, 288, 326, 435, 437,
        ] {
            assert_eq!(
                eval_bpf(&X86_64_FILTER, AUDIT_ARCH_X86_64, nr),
                SECCOMP_RET_ALLOW,
                "x86_64 syscall {nr} must be allowed"
            );
        }
        // x32 compat ABI (bit 30 set) must be denied even for read/execve.
        assert_eq!(
            eval_bpf(&X86_64_FILTER, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT),
            SECCOMP_RET_DENY
        );
        assert_eq!(
            eval_bpf(&X86_64_FILTER, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT | 520),
            SECCOMP_RET_DENY
        );
        // Foreign architectures (i386 = 0x4000_0003, aarch64) must be denied.
        for foreign in [0x4000_0003, AUDIT_ARCH_AARCH64, 0] {
            assert_eq!(
                eval_bpf(&X86_64_FILTER, foreign, 0),
                SECCOMP_RET_DENY,
                "foreign arch {foreign:#x} must be denied"
            );
        }
    }

    #[test]
    fn aarch64_seccomp_filter_denies_expected_syscalls_and_foreign_abis() {
        let unique: HashSet<u32> = DENIED_SYSCALLS_AARCH64.into_iter().collect();
        assert_eq!(
            unique.len(),
            DENIED_COUNT,
            "duplicate aarch64 syscall entry"
        );
        for &nr in &DENIED_SYSCALLS_AARCH64 {
            assert_eq!(
                eval_bpf(&AARCH64_FILTER, AUDIT_ARCH_AARCH64, nr),
                SECCOMP_RET_DENY,
                "aarch64 syscall {nr} must be denied with EPERM"
            );
        }
        // Allowed core syscalls on aarch64: ioctl(29), openat(56), close(57),
        // read(63), write(64), fstat(80), exit_group(94), futex(98), kill(129),
        // socket(198), clone(220), mmap(222), accept4(242), copy_file_range(285),
        // clone3(435), openat2(437).
        for nr in [
            29, 56, 57, 63, 64, 80, 94, 98, 129, 198, 220, 222, 242, 285, 435, 437,
        ] {
            assert_eq!(
                eval_bpf(&AARCH64_FILTER, AUDIT_ARCH_AARCH64, nr),
                SECCOMP_RET_ALLOW,
                "aarch64 syscall {nr} must be allowed"
            );
        }
        // Foreign architectures (ARM EABI = 0x4000_0028, x86_64) must be denied.
        for foreign in [0x4000_0028, AUDIT_ARCH_X86_64, 0] {
            assert_eq!(
                eval_bpf(&AARCH64_FILTER, foreign, 63),
                SECCOMP_RET_DENY,
                "foreign arch {foreign:#x} must be denied"
            );
        }
    }

    #[test]
    fn sandbox_status_display_is_explicit() {
        let status = SandboxStatus {
            role: "restricted-destination",
            landlock: LandlockStatus::Enforced { abi: 5 },
            seccomp: SeccompStatus::Enforced { tsync: true },
        };
        assert_eq!(
            status.to_string(),
            "syq sandbox (restricted-destination): landlock=enforced(abi=v5), seccomp=enforced(tsync=true)"
        );
        let degraded = SandboxStatus {
            role: "local-receiver",
            landlock: LandlockStatus::Skipped("dynamic copy roots"),
            seccomp: SeccompStatus::Unavailable {
                reason: "ENOSYS".to_owned(),
            },
        };
        assert_eq!(
            degraded.to_string(),
            "syq sandbox (local-receiver): landlock=skipped(dynamic copy roots), seccomp=unavailable(ENOSYS)"
        );
        let unavailable = SandboxStatus {
            role: "restricted-source",
            landlock: LandlockStatus::Unavailable {
                reason: "EOPNOTSUPP".to_owned(),
            },
            seccomp: SeccompStatus::Enforced { tsync: false },
        };
        assert_eq!(
            unavailable.to_string(),
            "syq sandbox (restricted-source): landlock=unavailable(EOPNOTSUPP), seccomp=enforced(tsync=false)"
        );
    }

    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64"
    ))]
    #[test]
    fn x86_64_syscall_numbers_match_libc() {
        let expected = [
            libc::SYS_execve,
            libc::SYS_execveat,
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_chroot,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_bpf,
            libc::SYS_kexec_load,
            libc::SYS_kexec_file_load,
            libc::SYS_init_module,
            libc::SYS_finit_module,
            libc::SYS_delete_module,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_userfaultfd,
            libc::SYS_perf_event_open,
            libc::SYS_io_uring_setup,
        ];
        assert_eq!(DENIED_SYSCALLS_X86_64.map(libc::c_long::from), expected);
        assert_eq!(LINUX_EPERM, libc::EPERM as u32);
    }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    #[test]
    fn aarch64_syscall_numbers_match_libc() {
        #[cfg(not(target_env = "musl"))]
        let kexec_file_load = libc::SYS_kexec_file_load;
        #[cfg(target_env = "musl")]
        let kexec_file_load: libc::c_long = 294;
        let expected = [
            libc::SYS_execve,
            libc::SYS_execveat,
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_chroot,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_bpf,
            libc::SYS_kexec_load,
            kexec_file_load,
            libc::SYS_init_module,
            libc::SYS_finit_module,
            libc::SYS_delete_module,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_userfaultfd,
            libc::SYS_perf_event_open,
            libc::SYS_io_uring_setup,
        ];
        assert_eq!(DENIED_SYSCALLS_AARCH64.map(libc::c_long::from), expected);
        assert_eq!(LINUX_EPERM, libc::EPERM as u32);
    }

    #[cfg(target_os = "linux")]
    mod live_linux {
        use super::super::linux::{
            apply_landlock, open_opath, probe_landlock_abi, set_no_new_privs, PathRule,
        };
        use super::super::{
            apply_local_receiver, apply_restricted_worker, host_seccomp_filter, LandlockStatus,
            SeccompStatus, FS_BROKER_CLEANUP_DIR, FS_DESTINATION_DIR, FS_READ_ONLY_DIR,
            FS_READ_ONLY_FILE, FS_REMOVE_DIR,
        };
        use crate::process::CommandExt as _;
        use std::ffi::CString;
        use std::io;
        use std::os::fd::AsRawFd;
        use std::os::unix::net::{UnixListener, UnixStream};
        use std::path::Path;
        use std::process::Command;
        use std::sync::{Arc, Barrier};

        const CASE_ENV: &str = "SYQ_TEST_SANDBOX_CASE";
        const ROOT_ENV: &str = "SYQ_TEST_SANDBOX_ROOT";

        fn run_child(case: &str, root: Option<&Path>) -> String {
            let mut cmd = Command::new(std::env::current_exe().unwrap());
            cmd.args([
                "--exact",
                "sandbox::tests::live_linux::sandbox_child",
                "--nocapture",
            ])
            .env(CASE_ENV, case)
            .env("SYQ_DEBUG", "1");
            if let Some(root) = root {
                cmd.env(ROOT_ENV, root);
            }
            let output = cmd.capture_output().unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            assert!(
                output.status.success(),
                "sandbox child {case:?} failed ({:?}): stdout={} stderr={stderr}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
            );
            stderr
        }

        fn assert_execve_eperm() {
            let path = c"/bin/true";
            let argv = [path.as_ptr(), std::ptr::null()];
            let envp = [std::ptr::null()];
            // SAFETY: null-terminated path, argv, and envp arrays.
            let rc = unsafe { libc::execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
            assert_eq!(rc, -1, "execve unexpectedly succeeded under seccomp");
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM),
                "execve must fail with EPERM under seccomp"
            );
        }

        fn assert_syscall_eperm(nr: libc::c_long, name: &str) {
            // SAFETY: denied syscalls are intercepted by seccomp before executing.
            let rc = unsafe {
                libc::syscall(
                    nr,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                )
            };
            assert_eq!(rc, -1, "{name} unexpectedly succeeded under seccomp");
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM),
                "{name} must fail with EPERM under seccomp"
            );
        }

        #[test]
        fn sandbox_child() {
            let Ok(case) = std::env::var(CASE_ENV) else {
                return;
            };
            match case.as_str() {
                "seccomp" => child_seccomp(),
                "landlock" => child_landlock(Path::new(&std::env::var_os(ROOT_ENV).unwrap())),
                "worker" => child_worker(Path::new(&std::env::var_os(ROOT_ENV).unwrap())),
                other => panic!("unknown sandbox test case: {other}"),
            }
        }

        fn child_seccomp() {
            if host_seccomp_filter().is_none() {
                return;
            }
            // Start a sibling thread before installing seccomp so TSYNC is proven
            // to cover already-running threads (such as receiver-revocation).
            let ready = Arc::new(Barrier::new(2));
            let installed = Arc::new(Barrier::new(2));
            let sibling_ready = Arc::clone(&ready);
            let sibling_installed = Arc::clone(&installed);
            let sibling = std::thread::spawn(move || {
                sibling_ready.wait();
                sibling_installed.wait();
                assert_execve_eperm();
                assert_syscall_eperm(libc::SYS_io_uring_setup, "io_uring_setup");
            });
            ready.wait();

            let status = apply_local_receiver();
            match &status.seccomp {
                SeccompStatus::Enforced { tsync } => {
                    assert!(*tsync, "expected seccomp TSYNC to succeed: {status}");
                }
                SeccompStatus::Unavailable { reason } => {
                    panic!("seccomp unexpectedly unavailable: {reason}");
                }
            }
            installed.wait();
            sibling.join().unwrap();

            assert_execve_eperm();
            assert_syscall_eperm(libc::SYS_execveat, "execveat");
            assert_syscall_eperm(libc::SYS_ptrace, "ptrace");
            assert_syscall_eperm(libc::SYS_bpf, "bpf");
            assert_syscall_eperm(libc::SYS_unshare, "unshare");
            assert_syscall_eperm(libc::SYS_keyctl, "keyctl");
            assert_syscall_eperm(libc::SYS_io_uring_setup, "io_uring_setup");

            // Future threads must inherit the filter too.
            std::thread::spawn(|| {
                assert_execve_eperm();
                assert_syscall_eperm(libc::SYS_ptrace, "ptrace");
            })
            .join()
            .unwrap();
        }

        fn child_landlock(root: &Path) {
            let allowed_rw = root.join("dst");
            let allowed_ro = root.join("src");
            let exact_ro = root.join("single").join("allowed.txt");
            let sibling_ro = root.join("single").join("secret.txt");
            let forbidden = root.join("forbidden");
            let state = root.join("state");
            let socket_dir = state.join("w-1-test");
            let socket_path = socket_dir.join("s");

            std::fs::create_dir_all(allowed_rw.join("sub1")).unwrap();
            std::fs::create_dir_all(allowed_rw.join("sub2")).unwrap();
            std::fs::create_dir_all(&allowed_ro).unwrap();
            std::fs::create_dir_all(exact_ro.parent().unwrap()).unwrap();
            std::fs::create_dir_all(&forbidden).unwrap();
            std::fs::create_dir_all(&socket_dir).unwrap();

            std::fs::write(allowed_ro.join("data.txt"), b"readonly").unwrap();
            std::fs::write(&exact_ro, b"exact").unwrap();
            std::fs::write(&sibling_ro, b"sibling-secret").unwrap();
            std::fs::write(forbidden.join("secret.txt"), b"top-secret").unwrap();
            std::fs::write(state.join("results.key"), b"private-key").unwrap();
            std::fs::write(state.join("revoked"), b"marker").unwrap();

            let listener = UnixListener::bind(&socket_path).unwrap();

            let probed = probe_landlock_abi();
            let expected_abi = match probed {
                Ok(abi) => abi,
                Err(error)
                    if matches!(error.raw_os_error(), Some(libc::ENOSYS | libc::EOPNOTSUPP)) =>
                {
                    eprintln!("skipping live Landlock assertions: {error}");
                    return;
                }
                Err(error) => panic!("unexpected Landlock probe failure: {error}"),
            };

            set_no_new_privs().unwrap();
            let rules = vec![
                PathRule {
                    fd: open_opath(&allowed_rw, true).unwrap(),
                    access: FS_DESTINATION_DIR,
                    is_dir: true,
                },
                PathRule {
                    fd: open_opath(&allowed_ro, true).unwrap(),
                    access: FS_READ_ONLY_DIR,
                    is_dir: true,
                },
                PathRule {
                    fd: open_opath(&exact_ro, false).unwrap(),
                    access: FS_READ_ONLY_FILE,
                    is_dir: false,
                },
                PathRule {
                    fd: open_opath(&socket_dir, true).unwrap(),
                    access: FS_BROKER_CLEANUP_DIR,
                    is_dir: true,
                },
                PathRule {
                    fd: open_opath(&state, true).unwrap(),
                    access: FS_REMOVE_DIR,
                    is_dir: true,
                },
            ];
            let status = apply_landlock(&rules, expected_abi >= 2, true);
            assert_eq!(status, LandlockStatus::Enforced { abi: expected_abi });
            eprintln!("landlock={status}");

            // Allowed RW: create, write, truncate, read, rename, remove.
            let staged = allowed_rw.join("sub1").join(".a.syq-tmp.1");
            let file_a = allowed_rw.join("sub1").join("a");
            std::fs::write(&staged, b"hello world").unwrap();
            {
                let f = std::fs::OpenOptions::new()
                    .write(true)
                    .open(&staged)
                    .unwrap();
                f.set_len(5).unwrap();
            }
            std::fs::rename(&staged, &file_a).unwrap();
            assert_eq!(std::fs::read(&file_a).unwrap(), b"hello");

            // `/proc/thread-self/fd/N` xattr lookup and cross-dir hardlink (ABI >= 2).
            let held = open_opath(&file_a, false).unwrap();
            let proc_path = CString::new(crate::sys::proc_fd_path(&held)).unwrap();
            let mut xattr_buf = [0 as libc::c_char; 64];
            let xattr_rc = unsafe {
                libc::listxattr(proc_path.as_ptr(), xattr_buf.as_mut_ptr(), xattr_buf.len())
            };
            if xattr_rc < 0 {
                let err = io::Error::last_os_error().raw_os_error();
                assert_ne!(
                    err,
                    Some(libc::EACCES),
                    "listxattr on /proc/thread-self/fd must not fail with EACCES"
                );
            }
            if expected_abi >= 2 {
                let sub2 = open_opath(&allowed_rw.join("sub2"), true).unwrap();
                let rc = unsafe {
                    libc::linkat(
                        libc::AT_FDCWD,
                        proc_path.as_ptr(),
                        sub2.as_raw_fd(),
                        c"linked".as_ptr(),
                        libc::AT_SYMLINK_FOLLOW,
                    )
                };
                assert_eq!(
                    rc,
                    0,
                    "cross-dir hardlink via proc fd failed: {}",
                    io::Error::last_os_error()
                );
                assert_eq!(
                    std::fs::read(allowed_rw.join("sub2").join("linked")).unwrap(),
                    b"hello"
                );
            }

            // Allowed RO dir & exact file: read succeeds, writes and sibling reads fail with EACCES.
            assert_eq!(
                std::fs::read(allowed_ro.join("data.txt")).unwrap(),
                b"readonly"
            );
            assert_eq!(
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(allowed_ro.join("data.txt"))
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EACCES)
            );
            assert_eq!(std::fs::read(&exact_ro).unwrap(), b"exact");
            assert_eq!(
                std::fs::read(&sibling_ro).unwrap_err().raw_os_error(),
                Some(libc::EACCES)
            );

            // Forbidden dir: read, write, and listing fail with EACCES on main and spawned threads.
            assert_eq!(
                std::fs::read(forbidden.join("secret.txt"))
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EACCES)
            );
            assert_eq!(
                std::fs::write(forbidden.join("escape.txt"), b"nope")
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EACCES)
            );
            assert_eq!(
                std::fs::read_dir(&forbidden).unwrap_err().raw_os_error(),
                Some(libc::EACCES)
            );
            let forbidden_thread = forbidden.join("secret.txt");
            std::thread::spawn(move || {
                assert_eq!(
                    std::fs::read(&forbidden_thread).unwrap_err().raw_os_error(),
                    Some(libc::EACCES)
                );
            })
            .join()
            .unwrap();

            // Enrollment state files remain protected, while waking and cleaning up our own
            // SSH worker socket directory succeeds.
            assert_eq!(
                std::fs::read(state.join("results.key"))
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EACCES)
            );
            assert_eq!(
                std::fs::remove_file(state.join("revoked"))
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EACCES)
            );
            assert_eq!(
                std::fs::write(state.join("evil"), b"x")
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EACCES)
            );
            let _ = UnixStream::connect(&socket_path).unwrap();
            drop(listener);
            std::fs::remove_dir_all(&socket_dir).unwrap();
            assert!(!socket_dir.exists());

            // Runtime procfs and /dev/null remain readable.
            assert!(std::fs::read_dir("/proc/self/fd").is_ok());
            assert!(std::fs::read("/proc/self/mountinfo").is_ok());
            assert!(std::fs::read_to_string("/proc/self/status").is_ok());
            assert!(std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/null")
                .is_ok());
        }

        fn child_worker(root: &Path) {
            let secret = root.join("secret.txt");
            std::fs::write(&secret, b"nope").unwrap();
            let probed = probe_landlock_abi();
            let status = apply_restricted_worker();
            if let Ok(abi) = probed {
                assert_eq!(status.landlock, LandlockStatus::Enforced { abi });
                assert_eq!(
                    std::fs::read(&secret).unwrap_err().raw_os_error(),
                    Some(libc::EACCES)
                );
            }
            if host_seccomp_filter().is_some() {
                assert!(matches!(status.seccomp, SeccompStatus::Enforced { .. }));
                assert_execve_eperm();
            }
            assert!(std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/null")
                .is_ok());
        }

        #[test]
        fn seccomp_blocks_execve_and_dangerous_syscalls_across_threads() {
            let stderr = run_child("seccomp", None);
            if host_seccomp_filter().is_some() {
                assert!(
                    stderr.contains("seccomp=enforced(tsync=true)"),
                    "expected debug sandbox status on stderr, got: {stderr}"
                );
            }
        }

        #[test]
        fn landlock_enforces_destination_source_and_state_boundaries() {
            let temp = crate::test_support::short_tempdir().unwrap();
            let stderr = run_child("landlock", Some(temp.path()));
            if let Ok(abi) = probe_landlock_abi() {
                assert!(
                    stderr.contains(&format!("landlock=enforced(abi=v{abi})")),
                    "expected enforced Landlock status on stderr, got: {stderr}"
                );
            }
        }

        #[test]
        fn restricted_worker_sandbox_allows_only_dev_null_and_denies_execve() {
            let temp = crate::test_support::tempdir().unwrap();
            let stderr = run_child("worker", Some(temp.path()));
            if let Ok(abi) = probe_landlock_abi() {
                assert!(
                    stderr.contains(&format!("landlock=enforced(abi=v{abi})")),
                    "expected enforced Landlock status on stderr, got: {stderr}"
                );
            }
            if host_seccomp_filter().is_some() {
                assert!(
                    stderr.contains("seccomp=enforced("),
                    "expected enforced seccomp status on stderr, got: {stderr}"
                );
            }
        }
    }
}
