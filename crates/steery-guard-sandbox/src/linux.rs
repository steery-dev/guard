//! Linux 4-layer confinement stack (`specs/PUBLIC_GUARD.md` §6.2):
//! 1. Single-threaded fresh stub check + FDs 0..2 -> `/dev/null` + `PR_SET_DUMPABLE=0` + `PR_SET_NO_NEW_PRIVS`
//! 2. `unshare(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWIPC)` (honest Ubuntu 24.04 AppArmor fallback)
//! 3. Landlock LSM (`ABI v1-v5`: read-only on `/usr/lib`, `/lib`, `/lib64`, `/usr/lib64`, `/etc/ld.so.cache`,
//!    NO `EXECUTE` on writable or library dirs, single-inode `EXECUTE` strictly on O_CLOEXEC `engine_fd`,
//!    and ABI v4+ TCP bind/connect deny)
//! 4. Strict allowlist `seccomp-bpf` BPF program:
//!    - `SECCOMP_RET_KILL_PROCESS` on wrong `AUDIT_ARCH`
//!    - Returns `ENOSYS` for `clone3` and `openat2` (clean glibc fallback)
//!    - Allows one-shot `execveat(fd == 5, "", AT_EMPTY_PATH)` where FD 5 carries `O_CLOEXEC`
//!    - Restricts `openat` to read-only flags (`WRITE_OPEN_FLAGS` denied)
//!    - Restricts `clone` strictly to `CLONE_THREAD` allowlist flags (blocks `fork`, `vfork`, `CLONE_NEW*`, `CLONE_PTRACE`)
//!    - Restricts `recvmsg` strictly to `IPC_FD` (3) with `0 | MSG_CMSG_CLOEXEC` (for `SCM_RIGHTS` RO FD handoff)
//!    - Blocks `socket`, `connect`, `bind`, `execve`, `fork`, `ptrace`, `io_uring_setup`, write `openat`.
//!
//! Both the BPF instruction compiler/VM evaluator and the Landlock ABI ruleset builder compile
//! cross-platform so every instruction and ABI mask is unit-tested on macOS and Linux.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub const IPC_FD: u32 = 3;
pub const ENGINE_BIN_FD: u32 = 5;
pub const AT_EMPTY_PATH: u32 = 0x1000;

/// Individual write/create/truncate/tmpfile `openat` flag bits denied by seccomp.
pub const WRITE_OPEN_FLAG_BITS: &[u32] = &[0x1, 0x2, 0x40, 0x200, 0x40_0000];
/// `openat` flag mask blocking any write/create/truncate/tmpfile open (`O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | __O_TMPFILE`).
pub const WRITE_OPEN_FLAGS: u32 = 0x1 | 0x2 | 0x40 | 0x200 | 0x40_0000;

// Linux `clone(2)` thread flag constants (identical on x86_64 and aarch64).
pub const CLONE_VM: u32 = 0x0000_0100;
pub const CLONE_FS: u32 = 0x0000_0200;
pub const CLONE_FILES: u32 = 0x0000_0400;
pub const CLONE_SIGHAND: u32 = 0x0000_0800;
pub const CLONE_THREAD: u32 = 0x0001_0000;
pub const CLONE_SYSVSEM: u32 = 0x0004_0000;
pub const CLONE_SETTLS: u32 = 0x0008_0000;
pub const CLONE_PARENT_SETTID: u32 = 0x0010_0000;
pub const CLONE_CHILD_CLEARTID: u32 = 0x0020_0000;
pub const CLONE_DETACHED: u32 = 0x0040_0000;
pub const CLONE_CHILD_SETTID: u32 = 0x0100_0000;

/// Required `clone(2)` flags for every allowed thread creation (blocks fork/process creation).
pub const CLONE_THREAD_REQUIRED_FLAGS: u32 = CLONE_VM | CLONE_SIGHAND | CLONE_THREAD;

/// Complete allowlist of `clone(2)` flags permitted for glibc/musl `pthread_create`.
/// Every other bit (CSIGNAL, CLONE_VFORK, CLONE_PTRACE, CLONE_PIDFD, CLONE_PARENT,
/// CLONE_UNTRACED, CLONE_IO, and all CLONE_NEW* namespace flags) is denied with `EPERM`.
pub const CLONE_THREAD_ALLOWED_FLAGS: u32 = CLONE_VM
    | CLONE_FS
    | CLONE_FILES
    | CLONE_SIGHAND
    | CLONE_THREAD
    | CLONE_SYSVSEM
    | CLONE_SETTLS
    | CLONE_PARENT_SETTID
    | CLONE_CHILD_CLEARTID
    | CLONE_DETACHED
    | CLONE_CHILD_SETTID;

/// Denied `clone(2)` flag mask (`!CLONE_THREAD_ALLOWED_FLAGS`).
pub const CLONE_DISALLOWED_FLAGS: u32 = !CLONE_THREAD_ALLOWED_FLAGS;

/// Linux `MSG_CMSG_CLOEXEC` flag (identical on x86_64 and aarch64).
pub const MSG_CMSG_CLOEXEC: u32 = 0x4000_0000;
/// Allowed `recvmsg(2)` flags on `IPC_FD` (strictly `0` or `MSG_CMSG_CLOEXEC`).
pub const RECVMSG_ALLOWED_FLAGS: u32 = MSG_CMSG_CLOEXEC;
/// Denied `recvmsg(2)` flag mask (`!RECVMSG_ALLOWED_FLAGS`).
pub const RECVMSG_DISALLOWED_FLAGS: u32 = !RECVMSG_ALLOWED_FLAGS;

/// Portable representation of `struct sock_filter` for cross-platform BPF generation & verification.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

// Classic BPF constants
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_ALU: u16 = 0x04;
const BPF_AND: u16 = 0x50;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_JSET: u16 = 0x40;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

pub const EPERM_U32: u32 = 1;
pub const ENOSYS_U32: u32 = 38;

// Offsets inside Linux `struct seccomp_data` (little-endian x86_64 & aarch64)
const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;
const OFFSET_ARG0_LO: u32 = 16;
const OFFSET_ARG0_HI: u32 = 20;
const OFFSET_ARG2_LO: u32 = 32;
const OFFSET_ARG2_HI: u32 = 36;
const OFFSET_ARG4_LO: u32 = 48;

// Linux Landlock LSM UAPI constants (ABI v1–v5)
pub const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
pub const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
pub const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
pub const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
pub const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
pub const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
pub const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
pub const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
pub const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
pub const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
pub const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
pub const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
pub const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
pub const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;
pub const LANDLOCK_ACCESS_FS_IOCTL_DEV: u64 = 1 << 15;

pub const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

pub const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
pub const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

/// Linux `struct landlock_ruleset_attr` (ABI v1–v5).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LandlockRulesetAttr {
    pub handled_access_fs: u64,
    pub handled_access_net: u64,
}

/// Linux `struct landlock_path_beneath_attr` (`__attribute__((packed))`, exactly 12 bytes).
#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct LandlockPathBeneathAttr {
    pub allowed_access: u64,
    pub parent_fd: i32,
}

/// Computes the handled filesystem bitmask for a given kernel Landlock ABI version (1..=5+).
pub fn landlock_handled_fs_for_abi(abi: u32) -> u64 {
    let mut mask = LANDLOCK_ACCESS_FS_EXECUTE
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_READ_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_FILE
        | LANDLOCK_ACCESS_FS_MAKE_CHAR
        | LANDLOCK_ACCESS_FS_MAKE_DIR
        | LANDLOCK_ACCESS_FS_MAKE_REG
        | LANDLOCK_ACCESS_FS_MAKE_SOCK
        | LANDLOCK_ACCESS_FS_MAKE_FIFO
        | LANDLOCK_ACCESS_FS_MAKE_BLOCK
        | LANDLOCK_ACCESS_FS_MAKE_SYM;
    if abi >= 2 {
        mask |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= 3 {
        mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    if abi >= 5 {
        mask |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }
    mask
}

/// Builds `(LandlockRulesetAttr, attr_size_bytes)` for `landlock_create_ruleset(2)`.
/// On ABI v4+, also handles (and denies by omission) TCP bind & connect.
pub fn landlock_ruleset_attr_for_abi(abi: u32) -> (LandlockRulesetAttr, usize) {
    let handled_access_fs = landlock_handled_fs_for_abi(abi);
    if abi >= 4 {
        (
            LandlockRulesetAttr {
                handled_access_fs,
                handled_access_net: LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP,
            },
            std::mem::size_of::<LandlockRulesetAttr>(),
        )
    } else {
        (
            LandlockRulesetAttr {
                handled_access_fs,
                handled_access_net: 0,
            },
            std::mem::size_of::<u64>(),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxArch {
    X86_64,
    Aarch64,
}

impl LinuxArch {
    pub fn audit_arch(self) -> u32 {
        match self {
            Self::X86_64 => 0xC000_003E,  // AUDIT_ARCH_X86_64
            Self::Aarch64 => 0xC000_00B7, // AUDIT_ARCH_AARCH64
        }
    }

    pub fn nr_clone3(self) -> u32 {
        435 // identical on x86_64 and aarch64
    }

    pub fn nr_openat2(self) -> u32 {
        437 // identical on x86_64 and aarch64
    }

    pub fn nr_openat(self) -> u32 {
        match self {
            Self::X86_64 => 257,
            Self::Aarch64 => 56,
        }
    }

    pub fn nr_execveat(self) -> u32 {
        match self {
            Self::X86_64 => 322,
            Self::Aarch64 => 281,
        }
    }

    pub fn nr_clone(self) -> u32 {
        match self {
            Self::X86_64 => 56,
            Self::Aarch64 => 220,
        }
    }

    pub fn nr_recvmsg(self) -> u32 {
        match self {
            Self::X86_64 => 47,
            Self::Aarch64 => 212,
        }
    }

    /// Minimal thread/signal/I/O allowlist (zero network, zero fork/execve, zero io_uring, zero ptrace).
    /// `clone` and `recvmsg` are intentionally excluded here and enforced via strict BPF argument filters.
    pub fn unconditional_allowlist_entries(self) -> &'static [(u32, &'static str)] {
        match self {
            Self::X86_64 => &[
                (0, "read"),
                (1, "write"),
                (3, "close"),
                (5, "fstat"),
                (9, "mmap"),
                (10, "mprotect"),
                (11, "munmap"),
                (12, "brk"),
                (13, "rt_sigaction"),
                (14, "rt_sigprocmask"),
                (15, "rt_sigreturn"),
                (24, "sched_yield"),
                (35, "nanosleep"),
                (60, "exit"),
                (131, "sigaltstack"),
                (202, "futex"),
                (204, "sched_getaffinity"),
                (218, "set_tid_address"),
                (228, "clock_gettime"),
                (231, "exit_group"),
                (232, "epoll_wait"),
                (233, "epoll_ctl"),
                (234, "tgkill"),
                (273, "set_robust_list"),
                (281, "epoll_pwait"),
                (291, "epoll_create1"),
                (318, "getrandom"),
                (334, "rseq"),
            ],
            Self::Aarch64 => &[
                (63, "read"),
                (64, "write"),
                (57, "close"),
                (80, "fstat"),
                (222, "mmap"),
                (226, "mprotect"),
                (215, "munmap"),
                (214, "brk"),
                (134, "rt_sigaction"),
                (135, "rt_sigprocmask"),
                (139, "rt_sigreturn"),
                (124, "sched_yield"),
                (101, "nanosleep"),
                (93, "exit"),
                (132, "sigaltstack"),
                (98, "futex"),
                (123, "sched_getaffinity"),
                (96, "set_tid_address"),
                (113, "clock_gettime"),
                (94, "exit_group"),
                (22, "epoll_pwait"),
                (21, "epoll_ctl"),
                (131, "tgkill"),
                (99, "set_robust_list"),
                (20, "epoll_create1"),
                (278, "getrandom"),
                (293, "rseq"),
            ],
        }
    }

    pub fn explicitly_blocked_examples(self) -> &'static [(u32, &'static str)] {
        match self {
            Self::X86_64 => &[
                (41, "socket"),
                (42, "connect"),
                (49, "bind"),
                (59, "execve"),
                (101, "ptrace"),
                (425, "io_uring_setup"),
            ],
            Self::Aarch64 => &[
                (198, "socket"),
                (203, "connect"),
                (200, "bind"),
                (221, "execve"),
                (117, "ptrace"),
                (425, "io_uring_setup"),
            ],
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyscallEntryDoc {
    pub nr: u32,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchSeccompAllowlistDoc {
    pub audit_arch: String,
    pub bpf_instruction_count: usize,
    pub nr_clone3: u32,
    pub nr_openat2: u32,
    pub nr_openat: u32,
    pub nr_execveat: u32,
    pub nr_clone: u32,
    pub nr_recvmsg: u32,
    pub unconditional_allowlist: Vec<SyscallEntryDoc>,
    pub explicitly_blocked_examples: Vec<SyscallEntryDoc>,
}

/// Generates the canonical declarative `profiles/linux/seccomp-allowlist.json`
/// directly from `LinuxArch` and `build_seccomp_allowlist_bpf` (single source of truth).
pub fn generate_seccomp_allowlist_json() -> String {
    let mut architectures = BTreeMap::new();
    for arch in [LinuxArch::X86_64, LinuxArch::Aarch64] {
        let prog = build_seccomp_allowlist_bpf(arch);
        architectures.insert(
            arch.name().to_string(),
            ArchSeccompAllowlistDoc {
                audit_arch: format!("0x{:08x}", arch.audit_arch()),
                bpf_instruction_count: prog.len(),
                nr_clone3: arch.nr_clone3(),
                nr_openat2: arch.nr_openat2(),
                nr_openat: arch.nr_openat(),
                nr_execveat: arch.nr_execveat(),
                nr_clone: arch.nr_clone(),
                nr_recvmsg: arch.nr_recvmsg(),
                unconditional_allowlist: arch
                    .unconditional_allowlist_entries()
                    .iter()
                    .map(|&(nr, name)| SyscallEntryDoc {
                        nr,
                        name: name.to_string(),
                    })
                    .collect(),
                explicitly_blocked_examples: arch
                    .explicitly_blocked_examples()
                    .iter()
                    .map(|&(nr, name)| SyscallEntryDoc {
                        nr,
                        name: name.to_string(),
                    })
                    .collect(),
            },
        );
    }

    let doc = serde_json::json!({
        "schema_version": 1,
        "generated_from": "crates/steery-guard-sandbox/src/linux.rs",
        "default_action": "SECCOMP_RET_ERRNO(EPERM)",
        "wrong_arch_action": "SECCOMP_RET_KILL_PROCESS",
        "glibc_fallback_enosys": ["clone3", "openat2"],
        "conditional_rules": {
            "clone": {
                "action": "SECCOMP_RET_ALLOW",
                "arg0_hi": 0,
                "arg0_required_mask": format!("0x{CLONE_THREAD_REQUIRED_FLAGS:08x}"),
                "required_flags": ["CLONE_VM", "CLONE_SIGHAND", "CLONE_THREAD"],
                "arg0_allowed_mask": format!("0x{CLONE_THREAD_ALLOWED_FLAGS:08x}"),
                "arg0_disallowed_mask": format!("0x{CLONE_DISALLOWED_FLAGS:08x}"),
                "otherwise": "SECCOMP_RET_ERRNO(EPERM)",
                "note": "Thread-only clone for glibc/musl pthread_create; blocks fork, vfork, CSIGNAL, CLONE_PTRACE, and all CLONE_NEW* namespace flags"
            },
            "execveat": {
                "action": "SECCOMP_RET_ALLOW",
                "arg0_fd": ENGINE_BIN_FD,
                "arg0_hi": 0,
                "arg4_required_flag": "AT_EMPTY_PATH",
                "arg4_mask": format!("0x{AT_EMPTY_PATH:x}"),
                "otherwise": "SECCOMP_RET_ERRNO(EPERM)",
                "note": "One-shot execveat on O_CLOEXEC engine binary FD 5"
            },
            "openat": {
                "action": "SECCOMP_RET_ALLOW",
                "arg2_denied_flags_mask": format!("0x{WRITE_OPEN_FLAGS:x}"),
                "denied_flags": ["O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "__O_TMPFILE"],
                "otherwise": "SECCOMP_RET_ERRNO(EPERM)"
            },
            "recvmsg": {
                "action": "SECCOMP_RET_ALLOW",
                "arg0_fd": IPC_FD,
                "arg0_hi": 0,
                "arg2_hi": 0,
                "arg2_allowed_flags_mask": format!("0x{RECVMSG_ALLOWED_FLAGS:08x}"),
                "allowed_flags": ["0", "MSG_CMSG_CLOEXEC"],
                "otherwise": "SECCOMP_RET_ERRNO(EPERM)",
                "note": "SCM_RIGHTS read-only FD handoff strictly on Guard IPC socketpair FD 3; blocked on all other FDs"
            }
        },
        "architectures": architectures,
    });
    let mut out = serde_json::to_string_pretty(&doc).expect("serialize seccomp allowlist");
    out.push('\n');
    out
}

fn stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// Compiles the strict allowlist `seccomp-bpf` filter for `arch`.
pub fn build_seccomp_allowlist_bpf(arch: LinuxArch) -> Vec<SockFilter> {
    let mut f = Vec::with_capacity(96);

    // 1. Validate architecture: kill process immediately on mismatch (closes x32/compat bypass).
    f.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARCH));
    f.push(jump(BPF_JMP | BPF_JEQ | BPF_K, arch.audit_arch(), 1, 0));
    f.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));

    // 2. Load syscall number.
    f.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR));

    // 3. Return ENOSYS for clone3 and openat2 so glibc cleanly falls back to clone/openat.
    f.push(jump(BPF_JMP | BPF_JEQ | BPF_K, arch.nr_clone3(), 0, 1));
    f.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS_U32));
    f.push(jump(BPF_JMP | BPF_JEQ | BPF_K, arch.nr_openat2(), 0, 1));
    f.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS_U32));

    // 4. One-shot `execveat(fd == ENGINE_BIN_FD, "", AT_EMPTY_PATH)` — FD 5 has O_CLOEXEC.
    //    If nr != nr_execveat, skip all 8 instructions below to land directly on `LD OFFSET_NR`.
    f.push(jump(BPF_JMP | BPF_JEQ | BPF_K, arch.nr_execveat(), 0, 8));
    f.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0_HI));
    f.push(jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 4));
    f.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0_LO));
    f.push(jump(BPF_JMP | BPF_JEQ | BPF_K, ENGINE_BIN_FD, 0, 2));
    f.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG4_LO));
    f.push(jump(BPF_JMP | BPF_JSET | BPF_K, AT_EMPTY_PATH, 1, 0));
    f.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM_U32));
    f.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

    // Reload nr after inspecting execveat args
    f.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR));

    // 5. Read-only `openat`: deny if flags (arg2) contain WRITE_OPEN_FLAGS.
    //    If nr != nr_openat, skip all 4 instructions below to land directly on `LD OFFSET_NR`.
    f.push(jump(BPF_JMP | BPF_JEQ | BPF_K, arch.nr_openat(), 0, 4));
    f.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG2_LO));
    f.push(jump(BPF_JMP | BPF_JSET | BPF_K, WRITE_OPEN_FLAGS, 0, 1));
    f.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM_U32));
    f.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

    // Reload nr after inspecting openat args
    f.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR));

    // 6. Thread-only `clone`: require `arg0_hi == 0`, zero disallowed bits (`!CLONE_THREAD_ALLOWED_FLAGS`),
    //    and all required thread bits (`CLONE_VM | CLONE_SIGHAND | CLONE_THREAD`).
    //    If nr != nr_clone, skip all 8 instructions below to land directly on `LD OFFSET_NR`.
    f.push(jump(BPF_JMP | BPF_JEQ | BPF_K, arch.nr_clone(), 0, 8));
    f.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0_HI));
    f.push(jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 4));
    f.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0_LO));
    f.push(jump(
        BPF_JMP | BPF_JSET | BPF_K,
        CLONE_DISALLOWED_FLAGS,
        2,
        0,
    ));
    f.push(stmt(BPF_ALU | BPF_AND | BPF_K, CLONE_THREAD_REQUIRED_FLAGS));
    f.push(jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        CLONE_THREAD_REQUIRED_FLAGS,
        1,
        0,
    ));
    f.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM_U32));
    f.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

    // Reload nr after inspecting clone args
    f.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR));

    // 7. IPC-only `recvmsg`: strictly `arg0 == IPC_FD` (3) and `arg2` in `0 | MSG_CMSG_CLOEXEC`
    //    for receiving `SCM_RIGHTS` read-only FDs from Guard over the pre-opened socketpair.
    //    If nr != nr_recvmsg, skip all 10 instructions below to land directly on `LD OFFSET_NR`.
    f.push(jump(BPF_JMP | BPF_JEQ | BPF_K, arch.nr_recvmsg(), 0, 10));
    f.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0_HI));
    f.push(jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 6));
    f.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0_LO));
    f.push(jump(BPF_JMP | BPF_JEQ | BPF_K, IPC_FD, 0, 4));
    f.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG2_HI));
    f.push(jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2));
    f.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG2_LO));
    f.push(jump(
        BPF_JMP | BPF_JSET | BPF_K,
        RECVMSG_DISALLOWED_FLAGS,
        0,
        1,
    ));
    f.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM_U32));
    f.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

    // Reload nr for unconditional allowlist
    f.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR));
    for &(nr, _) in arch.unconditional_allowlist_entries() {
        f.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1));
        f.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    }

    // 8. Default deny: EPERM for everything else (socket, connect, bind, execve, fork, ptrace, io_uring_setup...).
    f.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM_U32));
    f
}

/// Synthetic Linux `struct seccomp_data` for cross-platform BPF VM verification.
#[derive(Debug, Clone, Copy, Default)]
pub struct SeccompData {
    pub nr: u32,
    pub arch: u32,
    pub args: [u64; 6],
}

impl SeccompData {
    fn load_u32(&self, offset: u32) -> Result<u32, String> {
        match offset {
            0 => Ok(self.nr),
            4 => Ok(self.arch),
            8 | 12 => Ok(0),
            o if (16..64).contains(&o) && o.is_multiple_of(4) => {
                let arg_idx = ((o - 16) / 8) as usize;
                let is_hi = ((o - 16) % 8) == 4;
                let v = self.args[arg_idx];
                Ok(if is_hi { (v >> 32) as u32 } else { v as u32 })
            }
            _ => Err(format!("out-of-bounds seccomp_data load offset {offset}")),
        }
    }
}

/// Pure-Rust classic BPF evaluator proving every jump offset and syscall verdict cross-platform.
pub fn eval_seccomp_bpf(prog: &[SockFilter], data: &SeccompData) -> Result<u32, String> {
    let mut pc: usize = 0;
    let mut acc: u32 = 0;
    let mut steps: usize = 0;
    while pc < prog.len() {
        steps += 1;
        if steps > prog.len() + 1 {
            return Err("BPF program loop detected".into());
        }
        let insn = prog[pc];
        match insn.code {
            c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                acc = data.load_u32(insn.k)?;
                pc += 1;
            }
            c if c == (BPF_ALU | BPF_AND | BPF_K) => {
                acc &= insn.k;
                pc += 1;
            }
            c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                let jump_off = if acc == insn.k { insn.jt } else { insn.jf } as usize;
                pc = pc + 1 + jump_off;
            }
            c if c == (BPF_JMP | BPF_JSET | BPF_K) => {
                let jump_off = if (acc & insn.k) != 0 {
                    insn.jt
                } else {
                    insn.jf
                } as usize;
                pc = pc + 1 + jump_off;
            }
            c if c == (BPF_RET | BPF_K) => return Ok(insn.k),
            other => return Err(format!("unsupported BPF opcode 0x{other:04x} at pc={pc}")),
        }
    }
    Err(format!("BPF program fell off end at pc={pc}"))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxConfinementStatus {
    pub dumpable_cleared: bool,
    pub netns_isolated: bool,
    pub landlock_active: bool,
    pub landlock_abi: u32,
    pub seccomp_installed: bool,
    pub notes: Vec<String>,
}

/// Installs Landlock LSM ABI v1–v5 ruleset restricting filesystem access strictly to:
/// - `engine_fd`: `READ_FILE | EXECUTE` (single already-opened `O_CLOEXEC` binary inode)
/// - `/usr/lib`, `/usr/lib64`, `/lib`, `/lib64`: `READ_FILE | READ_DIR` (NO `EXECUTE`, NO `WRITE_FILE`)
/// - `/etc/ld.so.cache`: `READ_FILE`
/// - ABI v4+: denies all TCP bind/connect.
#[cfg(target_os = "linux")]
pub fn apply_landlock_for_engine(engine_fd: i32) -> Result<u32, String> {
    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

    let abi_raw = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi_raw < 1 {
        return Err(format!(
            "landlock unsupported or disabled (rc={abi_raw}, err={})",
            std::io::Error::last_os_error()
        ));
    }
    let abi = abi_raw as u32;
    let (attr, attr_size) = landlock_ruleset_attr_for_abi(abi);
    let ruleset_fd = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &attr as *const LandlockRulesetAttr,
            attr_size,
            0u32,
        )
    };
    if ruleset_fd < 0 {
        return Err(format!(
            "landlock_create_ruleset failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let ruleset_fd = ruleset_fd as i32;

    let add_fd_rule = |parent_fd: i32, allowed_access: u64| -> Result<(), String> {
        let rule = LandlockPathBeneathAttr {
            allowed_access,
            parent_fd,
        };
        let rc = unsafe {
            libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &rule as *const LandlockPathBeneathAttr,
                0u32,
            )
        };
        if rc != 0 {
            return Err(format!(
                "landlock_add_rule failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    };

    // 1. Grant single-inode EXECUTE | READ_FILE strictly on the O_CLOEXEC engine binary FD.
    if let Err(e) = add_fd_rule(
        engine_fd,
        LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_EXECUTE,
    ) {
        unsafe { libc::close(ruleset_fd) };
        return Err(e);
    }

    // 2. Grant strictly READ_FILE | READ_DIR (zero EXECUTE, zero WRITE_FILE) on system library dirs.
    let ro_dirs: [&std::ffi::CStr; 4] = [c"/usr/lib", c"/usr/lib64", c"/lib", c"/lib64"];
    for dir in ro_dirs {
        let fd = unsafe { libc::open(dir.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd >= 0 {
            let res = add_fd_rule(
                fd,
                LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR,
            );
            unsafe { libc::close(fd) };
            if let Err(e) = res {
                unsafe { libc::close(ruleset_fd) };
                return Err(e);
            }
        }
    }

    // 3. Grant strictly READ_FILE on `/etc/ld.so.cache` if present.
    let cache_fd =
        unsafe { libc::open(c"/etc/ld.so.cache".as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if cache_fd >= 0 {
        let res = add_fd_rule(cache_fd, LANDLOCK_ACCESS_FS_READ_FILE);
        unsafe { libc::close(cache_fd) };
        if let Err(e) = res {
            unsafe { libc::close(ruleset_fd) };
            return Err(e);
        }
    }

    let restrict_rc = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) };
    unsafe { libc::close(ruleset_fd) };
    if restrict_rc != 0 {
        return Err(format!(
            "landlock_restrict_self failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(abi)
}

/// Live handle to a Linux netns + Landlock + seccomp confined child process owned by Public Guard.
#[cfg(target_os = "linux")]
pub struct LockedChildLinux {
    pub pid: u32,
    pub ipc_fd: std::os::fd::OwnedFd,
    pub confinement: steery_guard_core::confinement::ExternalConfinementReport,
}

#[cfg(target_os = "linux")]
impl LockedChildLinux {
    pub fn wait(self) -> i32 {
        let mut status: libc::c_int = 0;
        unsafe { libc::waitpid(self.pid as libc::pid_t, &mut status, 0) };
        status
    }
}

#[cfg(target_os = "linux")]
fn reap_linux_child(pid: libc::pid_t) {
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        let mut status: libc::c_int = 0;
        libc::waitpid(pid, &mut status, 0);
    }
}

/// Spawns `launcher_bin` with `--internal-lock-headless <engine_bin> <engine_args...>`, inherits
/// socketpair FD 3 (`IPC_FD`) and read-only engine FD 5 (`ENGINE_BIN_FD`), receives
/// `sys.launcher_ready` sent BEFORE `execveat`, and verifies confinement externally via
/// `/proc/<pid>/status` (`Seccomp: 2`) and `/proc/<pid>/ns/net`.
#[cfg(target_os = "linux")]
pub fn spawn_locked_headless(
    launcher_bin: &std::path::Path,
    engine_bin: &std::path::Path,
    engine_args: &[&str],
) -> Result<LockedChildLinux, String> {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;

    use steery_guard_core::confinement::{PeerIdentityPin, verify_peer_socket_confinement};
    use steery_guard_ipc::{EnvelopePayload, GuardMessage, SandboxMode, TargetRole};

    use crate::linux_seccomp_allowlist_sha256;
    use crate::transport::{create_socketpair, recv_envelope};

    let mut allowed_peers = vec![
        PeerIdentityPin::from_binary_path(launcher_bin)
            .map_err(|e| format!("pin launcher binary failed: {e}"))?,
    ];
    let engine_pin = PeerIdentityPin::from_binary_path(engine_bin)
        .map_err(|e| format!("pin engine binary failed: {e}"))?;
    if !allowed_peers.contains(&engine_pin) {
        allowed_peers.push(engine_pin);
    }

    let (guard_fd, child_fd) = create_socketpair().map_err(|e| e.to_string())?;
    let engine_c = CString::new(engine_bin.as_os_str().as_bytes())
        .map_err(|_| "engine path contains NUL".to_string())?;
    let engine_raw = unsafe { libc::open(engine_c.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if engine_raw < 0 {
        return Err(format!(
            "open engine binary failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    // Duplicate child IPC & engine FDs to >= 6 so dup2 onto IPC_FD (3) and ENGINE_BIN_FD (5)
    // can never collide regardless of inherited descriptor numbers.
    let tmp_ipc = unsafe { libc::fcntl(child_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 6) };
    let tmp_eng = unsafe { libc::fcntl(engine_raw, libc::F_DUPFD_CLOEXEC, 6) };
    unsafe { libc::close(engine_raw) };
    if tmp_ipc < 0 || tmp_eng < 0 {
        if tmp_ipc >= 0 {
            unsafe { libc::close(tmp_ipc) };
        }
        if tmp_eng >= 0 {
            unsafe { libc::close(tmp_eng) };
        }
        return Err(format!(
            "F_DUPFD_CLOEXEC failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let mut actions: libc::posix_spawn_file_actions_t = unsafe { std::mem::zeroed() };
    let init_rc = unsafe { libc::posix_spawn_file_actions_init(&mut actions) };
    if init_rc != 0 {
        unsafe {
            libc::close(tmp_ipc);
            libc::close(tmp_eng);
        }
        return Err(format!(
            "posix_spawn_file_actions_init failed: {}",
            std::io::Error::from_raw_os_error(init_rc)
        ));
    }
    let action_rc = unsafe {
        let mut r = libc::posix_spawn_file_actions_addopen(
            &mut actions,
            0,
            c"/dev/null".as_ptr(),
            libc::O_RDWR,
            0,
        );
        if r == 0 {
            r = libc::posix_spawn_file_actions_adddup2(&mut actions, 0, 1);
        }
        if r == 0 {
            r = libc::posix_spawn_file_actions_adddup2(&mut actions, 0, 2);
        }
        if r == 0 {
            r = libc::posix_spawn_file_actions_adddup2(
                &mut actions,
                tmp_ipc,
                IPC_FD as libc::c_int,
            );
        }
        if r == 0 {
            r = libc::posix_spawn_file_actions_adddup2(
                &mut actions,
                tmp_eng,
                ENGINE_BIN_FD as libc::c_int,
            );
        }
        if r == 0 {
            r = libc::posix_spawn_file_actions_addclose(&mut actions, 4);
        }
        r
    };
    if action_rc != 0 {
        unsafe {
            libc::posix_spawn_file_actions_destroy(&mut actions);
            libc::close(tmp_ipc);
            libc::close(tmp_eng);
        }
        return Err(format!(
            "posix_spawn_file_actions failed: {}",
            std::io::Error::from_raw_os_error(action_rc)
        ));
    }

    let mut arg_cstrs = vec![
        CString::new(launcher_bin.as_os_str().as_bytes())
            .map_err(|_| "launcher path contains NUL".to_string())?,
        CString::new("--internal-lock-headless").expect("static cstr"),
        engine_c,
    ];
    for a in engine_args {
        arg_cstrs.push(CString::new(*a).map_err(|_| "engine arg contains NUL".to_string())?);
    }
    let mut argv: Vec<*mut libc::c_char> = arg_cstrs
        .iter()
        .map(|s| s.as_ptr() as *mut libc::c_char)
        .collect();
    argv.push(std::ptr::null_mut());

    let env_keep = [
        CString::new("HOME=/var/empty").unwrap(),
        CString::new(format!(
            "TZ={}",
            std::env::var("TZ").unwrap_or_else(|_| "UTC".into())
        ))
        .unwrap(),
        CString::new(format!(
            "LANG={}",
            std::env::var("LANG").unwrap_or_else(|_| "en_US.UTF-8".into())
        ))
        .unwrap(),
    ];
    let mut envp: Vec<*mut libc::c_char> = env_keep
        .iter()
        .map(|s| s.as_ptr() as *mut libc::c_char)
        .collect();
    envp.push(std::ptr::null_mut());

    let mut pid: libc::pid_t = 0;
    let rc = unsafe {
        libc::posix_spawn(
            &mut pid,
            arg_cstrs[0].as_ptr(),
            &actions,
            std::ptr::null(),
            argv.as_ptr(),
            envp.as_ptr(),
        )
    };
    unsafe {
        libc::posix_spawn_file_actions_destroy(&mut actions);
        libc::close(tmp_ipc);
        libc::close(tmp_eng);
    }
    drop(child_fd);
    if rc != 0 {
        return Err(format!(
            "posix_spawn linux stub failed: {}",
            std::io::Error::from_raw_os_error(rc)
        ));
    }

    let (hello, _) = match recv_envelope(guard_fd.as_raw_fd()) {
        Ok(v) => v,
        Err(e) => {
            reap_linux_child(pid);
            return Err(format!("linux stub handshake failed before ready: {e}"));
        }
    };
    let expected_hash = linux_seccomp_allowlist_sha256();
    match hello.payload {
        EnvelopePayload::Message(GuardMessage::SysLauncherReady(r))
            if r.target_role == TargetRole::RustEngine
                && matches!(
                    r.sandbox_mode,
                    SandboxMode::LinuxNetnsLandlockSeccomp | SandboxMode::LinuxLandlockSeccomp
                )
                && r.profile_sha256 == expected_hash
                && r.launcher_probes_passed => {}
        _ => {
            reap_linux_child(pid);
            return Err("unexpected linux launcher handshake payload".into());
        }
    }

    let confinement = match verify_peer_socket_confinement(guard_fd.as_raw_fd(), &allowed_peers) {
        Ok(c) if c.pid == pid as u32 => c,
        Ok(c) => {
            reap_linux_child(pid);
            return Err(format!(
                "socketpair peer PID {} did not match spawned child PID {pid}",
                c.pid
            ));
        }
        Err(e) => {
            reap_linux_child(pid);
            return Err(format!("external linux confinement check failed: {e}"));
        }
    };

    Ok(LockedChildLinux {
        pid: pid as u32,
        ipc_fd: guard_fd,
        confinement,
    })
}

/// Fail-closed 4-probe confinement self-test executed inside the Linux stub AFTER seccomp install
/// and BEFORE `execveat`: blocks `socket`, write `openat`, `clone(SIGCHLD)`, and non-IPC `recvmsg`.
#[cfg(target_os = "linux")]
fn run_linux_self_probes() -> Result<(), String> {
    // 1. Outbound socket creation must fail with EPERM.
    let s = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if s >= 0 {
        unsafe { libc::close(s) };
        return Err("linux self-probe failed: socket(AF_INET) allowed".into());
    }

    // 2. Write openat to /tmp must fail with EPERM/EACCES.
    let wf = unsafe {
        libc::openat(
            libc::AT_FDCWD,
            c"/tmp/steery-guard-self-probe".as_ptr(),
            libc::O_CREAT | libc::O_WRONLY,
            0o600,
        )
    };
    if wf >= 0 {
        unsafe { libc::close(wf) };
        return Err("linux self-probe failed: write openat allowed".into());
    }

    // 3. Process fork via clone(SIGCHLD, 0) must fail with EPERM (never fork a child).
    #[cfg(target_arch = "x86_64")]
    let nr_clone = LinuxArch::X86_64.nr_clone() as libc::c_long;
    #[cfg(target_arch = "aarch64")]
    let nr_clone = LinuxArch::Aarch64.nr_clone() as libc::c_long;
    let clone_rc = unsafe {
        libc::syscall(
            nr_clone,
            libc::SIGCHLD as libc::c_ulong,
            0usize,
            0usize,
            0usize,
            0usize,
        )
    };
    if clone_rc >= 0 {
        if clone_rc == 0 {
            unsafe { libc::_exit(77) };
        }
        return Err("linux self-probe failed: clone(SIGCHLD) fork allowed".into());
    }
    if std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
        return Err(format!(
            "linux self-probe failed: clone(SIGCHLD) returned {}, expected EPERM",
            std::io::Error::last_os_error()
        ));
    }

    // 4. recvmsg on non-IPC FD (FD 0) must be rejected by seccomp with EPERM (before ENOTSOCK).
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    let rm_rc = unsafe { libc::recvmsg(0, &mut msg, 0) };
    if rm_rc >= 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
        return Err(format!(
            "linux self-probe failed: recvmsg(fd=0) returned rc={rm_rc} err={}, expected EPERM",
            std::io::Error::last_os_error()
        ));
    }

    Ok(())
}

/// Applies the full Linux 4-layer confinement stack inside a fresh single-threaded stub
/// before sending `sys.launcher_ready` and invoking `execveat(ENGINE_BIN_FD, "", ..., AT_EMPTY_PATH)`.
#[cfg(target_os = "linux")]
pub fn lock_and_exec_linux(
    engine_fd: i32,
    require_netns: bool,
    require_landlock: bool,
    engine_args: &[String],
) -> Result<std::convert::Infallible, String> {
    use std::ffi::CString;

    use steery_guard_ipc::{
        EnvelopePayload, FrameKind, GuardMessage, IpcEnvelope, PROTOCOL_VERSION, SandboxMode,
        SysLauncherReady, TargetRole,
    };

    use crate::linux_seccomp_allowlist_sha256;
    use crate::transport::send_envelope;

    // Precompute profile hash and execveat argv/envp before installing seccomp.
    let profile_sha256 = linux_seccomp_allowlist_sha256();
    let mut arg_cstrs = vec![CString::new("steery-engine").expect("static cstr")];
    for a in engine_args {
        arg_cstrs
            .push(CString::new(a.as_str()).map_err(|_| "engine arg contains NUL".to_string())?);
    }
    let mut argv: Vec<*const libc::c_char> = arg_cstrs.iter().map(|s| s.as_ptr()).collect();
    argv.push(std::ptr::null());

    // 1. Single-threaded check
    let status = std::fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
    let single = status
        .lines()
        .any(|l| l.starts_with("Threads:") && l.split_whitespace().nth(1) == Some("1"));
    if !single {
        return Err("linux stub must be single-threaded before locking".into());
    }

    // Move engine_fd onto ENGINE_BIN_FD (5) with O_CLOEXEC, redirect 0..2 to /dev/null, and close
    // every other FD >= 4 via close_range / /proc/self/fd / RLIMIT_NOFILE before confinement.
    unsafe {
        if engine_fd != ENGINE_BIN_FD as i32 {
            if libc::dup2(engine_fd, ENGINE_BIN_FD as i32) < 0 {
                return Err("dup2 engine fd failed".into());
            }
            libc::close(engine_fd);
        }
        libc::fcntl(ENGINE_BIN_FD as i32, libc::F_SETFD, libc::FD_CLOEXEC);
        let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
        if devnull >= 0 {
            libc::dup2(devnull, 0);
            libc::dup2(devnull, 1);
            libc::dup2(devnull, 2);
            if devnull > IPC_FD as i32 && devnull != ENGINE_BIN_FD as i32 {
                libc::close(devnull);
            }
        }
        crate::transport::close_fds_from(4, Some(ENGINE_BIN_FD as i32));
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            return Err("PR_SET_DUMPABLE=0 failed".into());
        }
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err("PR_SET_NO_NEW_PRIVS failed".into());
        }
    }

    // 2. Unprivileged User + Net + IPC namespaces (Ubuntu 24.04 AppArmor may return EPERM)
    let ns_rc =
        unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET | libc::CLONE_NEWIPC) };
    let netns_isolated = ns_rc == 0;
    if !netns_isolated && require_netns {
        return Err("CLONE_NEWNET required but denied by host userns policy".into());
    }

    // 3. Landlock LSM (ABI v1–v5: RO system libs, NO EXECUTE on writable dirs, single-inode exec on FD 5)
    if let Err(e) = apply_landlock_for_engine(ENGINE_BIN_FD as i32)
        && require_landlock
    {
        return Err(e);
    }

    // 4. Install strict allowlist seccomp-bpf (with SECCOMP_FILTER_FLAG_TSYNC)
    #[cfg(target_arch = "x86_64")]
    let arch = LinuxArch::X86_64;
    #[cfg(target_arch = "aarch64")]
    let arch = LinuxArch::Aarch64;
    let prog = build_seccomp_allowlist_bpf(arch);
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }
    let fprog = SockFprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    const SYS_SECCOMP: libc::c_long = if cfg!(target_arch = "x86_64") {
        317
    } else {
        277
    };
    const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
    const SECCOMP_FILTER_FLAG_TSYNC: libc::c_ulong = 1;
    let sc_rc = unsafe {
        libc::syscall(
            SYS_SECCOMP,
            SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_TSYNC,
            &fprog as *const SockFprog,
        )
    };
    if sc_rc != 0 {
        return Err(format!(
            "seccomp install failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    // 5. Run fail-closed self-probes under seccomp before signaling ready & calling execveat.
    run_linux_self_probes()?;

    let ready = IpcEnvelope {
        v: PROTOCOL_VERSION,
        id: 1,
        kind: FrameKind::Req,
        deadline_ms: Some(5000),
        payload: EnvelopePayload::Message(GuardMessage::SysLauncherReady(SysLauncherReady {
            target_role: TargetRole::RustEngine,
            sandbox_mode: if netns_isolated {
                SandboxMode::LinuxNetnsLandlockSeccomp
            } else {
                SandboxMode::LinuxLandlockSeccomp
            },
            profile_sha256,
            launcher_probes_passed: true,
        })),
    };
    send_envelope(IPC_FD as i32, &ready, None).map_err(|e| e.to_string())?;

    // 6. One-shot execveat on O_CLOEXEC FD 5
    const SYS_EXECVEAT: libc::c_long = if cfg!(target_arch = "x86_64") {
        322
    } else {
        281
    };
    let empty = c"";
    let envp: [*const libc::c_char; 3] = [
        c"HOME=/var/empty".as_ptr(),
        c"STEERY_IPC_FD=3".as_ptr(),
        std::ptr::null(),
    ];
    unsafe {
        libc::syscall(
            SYS_EXECVEAT,
            ENGINE_BIN_FD as libc::c_int,
            empty.as_ptr(),
            argv.as_ptr(),
            envp.as_ptr(),
            AT_EMPTY_PATH as libc::c_int,
        );
        libc::_exit(79);
    }
}
