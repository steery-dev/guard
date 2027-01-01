//! `steery-guard`: Public Guard supervisor, live confinement auditor, codegen CLI,
//! `self_built_device` enrollment, 2-of-N threshold update verification, and self-confining
//! headless engine launcher (`PolyForm-Shield-1.0.0`).

mod router;

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::{Parser, Subcommand};
use p256::ecdsa::{SigningKey, VerifyingKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use steery_guard_core::chain::{
    ChainEntry, ChainError, ChainFault, CoreChainError, Envelope, Key, Level, Timestamp,
    VerifiedChain,
};
use steery_guard_core::confinement::{PeerIdentityPin, verify_peer_socket_confinement};
use steery_guard_core::crypto::{
    MAX_SEALED_OBJECT_KEYS, RootKey, TRUST_ENVELOPE_V2, TrustEnvelope, ZK_RESOURCE_MARKER,
    open_workspace_envelope, open_workspace_text, seal_workspace_text,
};
use steery_guard_core::egress::{
    MAX_CARD_ANSWER_FILES, blob_read_path, is_safe_blob_id, read_http_response,
};
use steery_guard_core::ffi::{
    steery_guard_sanitize_biometric_reason, steery_guard_string_free,
    steery_guard_strip_terminal_escapes, steery_guard_verify_peer_socket_confinement_json,
};
use steery_guard_core::update::{
    GuardUpdatePolicy, SignedGuardManifest, TrustedRootKeySet, UpdateError, UpdateVerdict,
    current_target_triple, verify_guard_update,
};
use steery_guard_ipc::codegen::{generate_envelope_schema_json, generate_swift_op_enum};
use steery_guard_ipc::policy::{
    AudienceClass, CatalogOpId, MAX_PLAIN_ARRAY_ITEM_BYTES, MAX_PLAIN_ARRAY_ITEMS,
    MAX_PLAIN_SCALAR_BYTES, PlainJudgeBudget, scrub_response_secrets,
};
use steery_guard_ipc::{
    BlobPurpose, EnvelopePayload, ErrorCode, FrameKind, GuardMessage, GuardMode, IpcEnvelope,
    NetBlobFetch, NetCatalogCall, OsOpenUrl, PROTOCOL_VERSION, SysPing, TargetRole, UrlSource,
};
use steery_guard_sandbox::linux::{
    AT_EMPTY_PATH, CLONE_CHILD_CLEARTID, CLONE_DETACHED, CLONE_FILES, CLONE_FS,
    CLONE_PARENT_SETTID, CLONE_SETTLS, CLONE_SIGHAND, CLONE_SYSVSEM, CLONE_THREAD,
    CLONE_THREAD_REQUIRED_FLAGS, CLONE_VM, ENGINE_BIN_FD, ENOSYS_U32, EPERM_U32, IPC_FD,
    LANDLOCK_ACCESS_FS_IOCTL_DEV, LANDLOCK_ACCESS_FS_REFER, LANDLOCK_ACCESS_FS_TRUNCATE,
    LANDLOCK_ACCESS_NET_BIND_TCP, LANDLOCK_ACCESS_NET_CONNECT_TCP, LandlockPathBeneathAttr,
    LinuxArch, MSG_CMSG_CLOEXEC, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS,
    SeccompData, WRITE_OPEN_FLAG_BITS, WRITE_OPEN_FLAGS, build_seccomp_allowlist_bpf,
    eval_seccomp_bpf, generate_seccomp_allowlist_json, landlock_ruleset_attr_for_abi,
};
use steery_guard_sandbox::transport::{create_socketpair, recv_envelope, send_envelope};
use uuid::Uuid;

use crate::router::GuardRouter;

const GUARD_VERSION: &str = "guard-v1.0.0";
const GUARD_REPO_URL: &str = "https://github.com/steery-dev/guard";

#[derive(Parser)]
#[command(
    name = "steery-guard",
    about = "Steery Public Guard (PolyForm Shield 1.0.0)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print Public Guard version, license, and source repository.
    Version {
        #[arg(long)]
        guard: bool,
        #[arg(long)]
        json: bool,
    },
    /// Run live OS confinement or Strict/BYOK zero-knowledge egress audits.
    Audit {
        #[arg(long)]
        live: bool,
        /// Run runtime Strict/BYOK zero-knowledge egress proof against a local loopback sink.
        #[arg(long)]
        egress: bool,
        /// Optional path to write captured egress JSONL wire frames (or set STEERY_GUARD_EGRESS_LOG).
        #[arg(long, env = "STEERY_GUARD_EGRESS_LOG")]
        egress_log: Option<PathBuf>,
        /// Optional canary string to verify 0 plaintext bytes on the wire in --egress mode.
        #[arg(long)]
        canary: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Enroll a customer self-built Guard (`self_built_device`) approved by member-authorized Go.
    EnrollSelfBuilt {
        /// Run offline verification proving workspace binding, self-enroll/quorum, non-empty member guard, and policy rejection.
        #[arg(long)]
        self_verify: bool,
        /// Existing trust_chain entries JSON file to append the enrolled self-built device to.
        #[arg(long)]
        chain: Option<PathBuf>,
        /// Expected workspace UUID bound to Genesis.
        #[arg(long)]
        workspace_id: Option<Uuid>,
        /// Output path for the updated signed trust_chain entries JSON.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Approving live Member key ID in the workspace trust_chain.
        #[arg(long)]
        approver_key_id: Option<String>,
        /// Base64url-encoded P-256 private scalar (32 bytes) of the approving Member device.
        #[arg(long)]
        approver_priv_b64: Option<String>,
        /// Member UUID who owns the new self-built Guard device.
        #[arg(long)]
        member_id: Option<Uuid>,
        /// Logical key ID for the new self-built Guard device.
        #[arg(long)]
        device_key_id: Option<String>,
        /// Optional pinned genesis hash to guard against chain substitution.
        #[arg(long)]
        pinned_genesis: Option<String>,
        /// Optional pinned chain head hash to guard against rollback.
        #[arg(long)]
        pinned_head: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Verify slow-track Public Guard updates (2-of-N threshold roots, `VerifiedAuto` or opt-in `ManualApproval`).
    Update {
        #[command(subcommand)]
        sub: UpdateCmd,
    },
    /// Bind a 0600 Unix domain socket and serve the Guard IPC router across peer sessions.
    Serve {
        #[arg(long)]
        socket: PathBuf,
        #[arg(long)]
        strict_byok: bool,
        #[arg(long, env = "STEERY_SERVER_URL")]
        upstream: Option<String>,
        #[arg(long)]
        blob_dir: Option<PathBuf>,
        #[arg(long)]
        home_dir: Option<PathBuf>,
        /// Repeatable path to an allowed confined peer executable (pinned by canonical path + SHA-256).
        #[arg(long = "allowed-peer-binary")]
        allowed_peer_binaries: Vec<PathBuf>,
        /// Optional Apple Developer Team ID (`[A-Z0-9]{10}`) for macOS SecCode peer verification.
        #[arg(long)]
        allowed_peer_team_id: Option<String>,
        /// Repeatable macOS signing identifier(s) paired with `--allowed-peer-team-id`.
        #[arg(long = "allowed-peer-identifier")]
        allowed_peer_identifiers: Vec<String>,
        #[arg(long)]
        allow_unconfined_debug: bool,
    },
    /// Generate JSON Schema, Swift IPC enum, and Linux seccomp allowlist JSON from Rust sources.
    Codegen {
        #[arg(long)]
        schema: Option<PathBuf>,
        #[arg(long)]
        swift: Option<PathBuf>,
        #[arg(long)]
        seccomp_allowlist: Option<PathBuf>,
    },
    /// Internal public stub: installs Seatbelt `strict-headless.sb`, self-tests, and execs engine.
    #[command(name = "--internal-lock-headless", hide = true)]
    InternalLockHeadless {
        engine_bin: PathBuf,
        home_dir: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        engine_args: Vec<String>,
    },
    /// Internal minimal locked-engine probe harness running inside the Locked Box on FD 3.
    #[command(name = "--internal-engine-stub", hide = true)]
    InternalEngineStub,
}

#[derive(Subcommand)]
enum UpdateCmd {
    /// Verify a signed slow-track Guard update manifest against a 2-of-N threshold root key set JSON.
    Check {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        binary: PathBuf,
        /// JSON file `{"threshold":2,"keys":{"root-1":"<sec1-b64url>",...}}`.
        #[arg(long)]
        roots_json: PathBuf,
        #[arg(long)]
        installed_seq: u64,
        /// Enable opt-in manual Guard update approval mode (shows commit + Rekor links + local checks).
        #[arg(long)]
        manual: bool,
        /// Include a passing local confinement probe flag in the approval summary.
        #[arg(long)]
        local_probe_ok: bool,
        #[arg(long)]
        json: bool,
    },
    /// Run offline verification of 2-of-N quorum, control-char rejection, target binding, anti-rollback, and tamper checks.
    SelfVerify {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Deserialize)]
struct CliRootKeySet {
    threshold: usize,
    keys: BTreeMap<String, String>,
}

#[derive(Debug, Serialize)]
struct LiveAuditReport {
    platform: &'static str,
    external_kernel_confinement: bool,
    peer_identity_verified: bool,
    partial_sandbox_impersonation_rejected: bool,
    home_subpath_bypass_rejected: bool,
    non_hardened_runtime_peer_rejected: bool,
    app_bundle_peer_verified: bool,
    unpinned_confined_peer_rejected: bool,
    confinement_detail: String,
    ping_roundtrip_ok: bool,
    scm_rights_readonly_fd_ok: bool,
    scm_rights_write_denied: bool,
    unauthorized_op_denied: bool,
    open_url_spoofed_source_denied: bool,
    camelcase_secret_scrub_verified: bool,
    linux_bpf_vm_verified: bool,
    linux_landlock_abi_verified: bool,
    ffi_bridge_verified: bool,
    linux_x86_64_bpf_insns: usize,
    linux_aarch64_bpf_insns: usize,
    verdict: &'static str,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn generate_p256_key() -> SigningKey {
    let mut scalar = [0u8; 32];
    loop {
        rand::rng().fill_bytes(&mut scalar);
        if let Ok(sk) = SigningKey::from_slice(&scalar) {
            return sk;
        }
    }
}

fn verify_camelcase_secret_scrubbing() -> bool {
    let mut doc = serde_json::json!({
        "displayName": "Ada",
        "workspaceId": "01a10ff4-65e3-78a3-b20e-2d1b836a497c",
        "accessToken": "tok-1",
        "refreshToken": "tok-2",
        "apiKey": "key-3",
        "clientSecret": "sec-4",
        "privateKey": "priv-5",
        "idToken": "id-6",
        "jwt": "jwt-7",
        "authorization": "Bearer abc",
        "cookie": "sid=xyz",
        "sessionToken": "sess-8",
        "set-cookie": "a=b",
        "X-Api-Key": "xkey-9"
    });
    let mut minted = 0usize;
    scrub_response_secrets(&mut doc, &mut |_raw| {
        minted += 1;
        Uuid::now_v7()
    });
    let safe_kept =
        doc["displayName"] == "Ada" && doc["workspaceId"] == "01a10ff4-65e3-78a3-b20e-2d1b836a497c";
    let all_scrubbed = [
        "accessToken",
        "refreshToken",
        "apiKey",
        "clientSecret",
        "privateKey",
        "idToken",
        "jwt",
        "authorization",
        "cookie",
        "sessionToken",
        "set-cookie",
        "X-Api-Key",
    ]
    .iter()
    .all(|k| {
        doc[k]
            .get("$guard_secret_handle")
            .and_then(|v| v.as_str())
            .is_some()
    });

    safe_kept && all_scrubbed && minted == 12
}

fn verify_linux_bpf_and_landlock() -> (bool, bool, usize, usize) {
    let mut bpf_ok = true;
    let mut x86_len = 0;
    let mut arm_len = 0;

    for arch in [LinuxArch::X86_64, LinuxArch::Aarch64] {
        let prog = build_seccomp_allowlist_bpf(arch);
        match arch {
            LinuxArch::X86_64 => x86_len = prog.len(),
            LinuxArch::Aarch64 => arm_len = prog.len(),
        }
        let good = arch.audit_arch();
        let wrong = match arch {
            LinuxArch::X86_64 => 0x4000_0003,
            LinuxArch::Aarch64 => 0xC000_003E,
        };
        bpf_ok &= eval_seccomp_bpf(
            &prog,
            &SeccompData {
                nr: 0,
                arch: wrong,
                args: [0; 6],
            },
        ) == Ok(SECCOMP_RET_KILL_PROCESS);
        for nr in [arch.nr_clone3(), arch.nr_openat2()] {
            bpf_ok &= eval_seccomp_bpf(
                &prog,
                &SeccompData {
                    nr,
                    arch: good,
                    args: [0; 6],
                },
            ) == Ok(SECCOMP_RET_ERRNO | ENOSYS_U32);
        }
        bpf_ok &= eval_seccomp_bpf(
            &prog,
            &SeccompData {
                nr: arch.nr_execveat(),
                arch: good,
                args: [ENGINE_BIN_FD as u64, 0, 0, 0, AT_EMPTY_PATH as u64, 0],
            },
        ) == Ok(SECCOMP_RET_ALLOW);
        for bad_args in [
            [6, 0, 0, 0, AT_EMPTY_PATH as u64, 0],
            [ENGINE_BIN_FD as u64, 0, 0, 0, 0, 0],
            [
                (1u64 << 32) | (ENGINE_BIN_FD as u64),
                0,
                0,
                0,
                AT_EMPTY_PATH as u64,
                0,
            ],
        ] {
            bpf_ok &= eval_seccomp_bpf(
                &prog,
                &SeccompData {
                    nr: arch.nr_execveat(),
                    arch: good,
                    args: bad_args,
                },
            ) == Ok(SECCOMP_RET_ERRNO | EPERM_U32);
        }
        bpf_ok &= eval_seccomp_bpf(
            &prog,
            &SeccompData {
                nr: arch.nr_openat(),
                arch: good,
                args: [0, 0, 0x80000, 0, 0, 0],
            },
        ) == Ok(SECCOMP_RET_ALLOW);
        bpf_ok &= WRITE_OPEN_FLAG_BITS
            .iter()
            .copied()
            .fold(0u32, |a, b| a | b)
            == WRITE_OPEN_FLAGS;
        for &write_flag in WRITE_OPEN_FLAG_BITS {
            bpf_ok &= eval_seccomp_bpf(
                &prog,
                &SeccompData {
                    nr: arch.nr_openat(),
                    arch: good,
                    args: [0, 0, u64::from(write_flag), 0, 0, 0],
                },
            ) == Ok(SECCOMP_RET_ERRNO | EPERM_U32);
        }

        // Verify conditional `clone` rule: strictly thread creation (glibc/musl pthread_create),
        // blocking fork(SIGCHLD), vfork, CLONE_THREAD alone, namespaces, ptrace, and high-bit smuggling.
        let glibc_thread_flags = CLONE_VM
            | CLONE_FS
            | CLONE_FILES
            | CLONE_SIGHAND
            | CLONE_THREAD
            | CLONE_SYSVSEM
            | CLONE_SETTLS
            | CLONE_PARENT_SETTID
            | CLONE_CHILD_CLEARTID;
        let musl_thread_flags = glibc_thread_flags | CLONE_DETACHED;
        for good_clone in [
            u64::from(CLONE_THREAD_REQUIRED_FLAGS),
            u64::from(glibc_thread_flags),
            u64::from(musl_thread_flags),
        ] {
            bpf_ok &= eval_seccomp_bpf(
                &prog,
                &SeccompData {
                    nr: arch.nr_clone(),
                    arch: good,
                    args: [good_clone, 0, 0, 0, 0, 0],
                },
            ) == Ok(SECCOMP_RET_ALLOW);
        }
        for bad_clone in [
            0u64,                                                 // bare clone(0)
            17u64,                                                // fork() SIGCHLD
            u64::from(CLONE_VM | 0x4000 | 17),                    // vfork()
            u64::from(CLONE_THREAD),                              // missing CLONE_VM|CLONE_SIGHAND
            u64::from(CLONE_THREAD_REQUIRED_FLAGS | 0x0000_2000), // CLONE_PTRACE
            u64::from(CLONE_THREAD_REQUIRED_FLAGS | 0x0002_0000), // CLONE_NEWNS
            u64::from(CLONE_THREAD_REQUIRED_FLAGS | 0x0800_0000), // CLONE_NEWIPC
            u64::from(CLONE_THREAD_REQUIRED_FLAGS | 0x1000_0000), // CLONE_NEWUSER
            u64::from(CLONE_THREAD_REQUIRED_FLAGS | 0x2000_0000), // CLONE_NEWPID
            u64::from(CLONE_THREAD_REQUIRED_FLAGS | 0x4000_0000), // CLONE_NEWNET
            (1u64 << 32) | u64::from(glibc_thread_flags),         // high-32-bit smuggling
        ] {
            bpf_ok &= eval_seccomp_bpf(
                &prog,
                &SeccompData {
                    nr: arch.nr_clone(),
                    arch: good,
                    args: [bad_clone, 0, 0, 0, 0, 0],
                },
            ) == Ok(SECCOMP_RET_ERRNO | EPERM_U32);
        }

        // Verify conditional `recvmsg` rule: strictly IPC_FD (3) with 0 or MSG_CMSG_CLOEXEC.
        for good_flags in [0u64, u64::from(MSG_CMSG_CLOEXEC)] {
            bpf_ok &= eval_seccomp_bpf(
                &prog,
                &SeccompData {
                    nr: arch.nr_recvmsg(),
                    arch: good,
                    args: [u64::from(IPC_FD), 0, good_flags, 0, 0, 0],
                },
            ) == Ok(SECCOMP_RET_ALLOW);
        }
        for bad_recvmsg in [
            [0u64, 0, 0, 0, 0, 0],
            [4u64, 0, 0, 0, 0, 0],
            [(1u64 << 32) | u64::from(IPC_FD), 0, 0, 0, 0, 0],
            [u64::from(IPC_FD), 0, 1, 0, 0, 0], // MSG_OOB
            [u64::from(IPC_FD), 0, 2, 0, 0, 0], // MSG_PEEK
            [u64::from(IPC_FD), 0, 1u64 << 32, 0, 0, 0],
        ] {
            bpf_ok &= eval_seccomp_bpf(
                &prog,
                &SeccompData {
                    nr: arch.nr_recvmsg(),
                    arch: good,
                    args: bad_recvmsg,
                },
            ) == Ok(SECCOMP_RET_ERRNO | EPERM_U32);
        }

        // Neither clone nor recvmsg may ever sit in unconditional_allowlist_entries.
        bpf_ok &= arch
            .unconditional_allowlist_entries()
            .iter()
            .all(|&(nr, _)| nr != arch.nr_clone() && nr != arch.nr_recvmsg());

        for &(nr, _) in arch.explicitly_blocked_examples() {
            bpf_ok &= eval_seccomp_bpf(
                &prog,
                &SeccompData {
                    nr,
                    arch: good,
                    args: [0; 6],
                },
            ) == Ok(SECCOMP_RET_ERRNO | EPERM_U32);
        }
        for &(nr, _) in arch.unconditional_allowlist_entries() {
            bpf_ok &= eval_seccomp_bpf(
                &prog,
                &SeccompData {
                    nr,
                    arch: good,
                    args: [0; 6],
                },
            ) == Ok(SECCOMP_RET_ALLOW);
        }
    }

    let (a1, sz1) = landlock_ruleset_attr_for_abi(1);
    let (a3, sz3) = landlock_ruleset_attr_for_abi(3);
    let (a5, sz5) = landlock_ruleset_attr_for_abi(5);
    let landlock_ok = std::mem::size_of::<LandlockPathBeneathAttr>() == 12
        && sz1 == 8
        && (a1.handled_access_fs & LANDLOCK_ACCESS_FS_REFER) == 0
        && a1.handled_access_net == 0
        && sz3 == 8
        && (a3.handled_access_fs & LANDLOCK_ACCESS_FS_REFER) != 0
        && (a3.handled_access_fs & LANDLOCK_ACCESS_FS_TRUNCATE) != 0
        && sz5 == 16
        && (a5.handled_access_fs & LANDLOCK_ACCESS_FS_IOCTL_DEV) != 0
        && a5.handled_access_net
            == (LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP);

    (bpf_ok, landlock_ok, x86_len, arm_len)
}

fn verify_ffi_bridge() -> bool {
    unsafe {
        let rtl_in = CString::new("Approve \u{202E}evil\u{0007} cmd").unwrap();
        let clean_ptr = steery_guard_sanitize_biometric_reason(rtl_in.as_ptr(), 120);
        let clean = CStr::from_ptr(clean_ptr)
            .to_str()
            .unwrap_or_default()
            .to_owned();
        steery_guard_string_free(clean_ptr);

        let esc = '\u{1b}';
        let ansi_in = CString::new(format!("hello {esc}[31mred{esc}[0m")).unwrap();
        let stripped_ptr = steery_guard_strip_terminal_escapes(ansi_in.as_ptr());
        let stripped = CStr::from_ptr(stripped_ptr)
            .to_str()
            .unwrap_or_default()
            .to_owned();
        steery_guard_string_free(stripped_ptr);

        let conf_ok = if let Ok((s0, _s1)) = create_socketpair() {
            let empty_pins = CString::new("[]").unwrap();
            let empty_ptr = steery_guard_verify_peer_socket_confinement_json(
                s0.as_raw_fd(),
                empty_pins.as_ptr(),
            );
            let empty_rejected = serde_json::from_str::<serde_json::Value>(
                CStr::from_ptr(empty_ptr).to_str().unwrap_or_default(),
            )
            .map(|v| v["ok"] == false)
            .unwrap_or(false);
            steery_guard_string_free(empty_ptr);

            let self_pin_rejected = std::env::current_exe()
                .ok()
                .and_then(|p| PeerIdentityPin::from_binary_path(&p).ok())
                .and_then(|pin| serde_json::to_string(&[pin]).ok())
                .and_then(|s| CString::new(s).ok())
                .map(|c| {
                    let ptr = steery_guard_verify_peer_socket_confinement_json(
                        s0.as_raw_fd(),
                        c.as_ptr(),
                    );
                    let ok_false = serde_json::from_str::<serde_json::Value>(
                        CStr::from_ptr(ptr).to_str().unwrap_or_default(),
                    )
                    .map(|v| v["ok"] == false)
                    .unwrap_or(false);
                    steery_guard_string_free(ptr);
                    ok_false
                })
                .unwrap_or(false);
            empty_rejected && self_pin_rejected
        } else {
            false
        };

        clean == "Approve evil cmd" && stripped == "hello red" && conf_ok
    }
}

#[cfg(target_os = "macos")]
fn run_partial_sandbox_impersonator_probe() -> ! {
    use std::os::raw::{c_char, c_int};

    unsafe extern "C" {
        fn sandbox_init(profile: *const c_char, flags: u64, errorbuf: *mut *mut c_char) -> c_int;
        fn sandbox_free_error(errorbuf: *mut c_char);
    }

    // Permissive 1-line Seatbelt profile denying ONLY network-outbound while retaining
    // disk writes, $HOME reads, process fork/exec, AppleEvents, Keychain, and Pasteboard.
    let rogue = CString::new("(version 1)(allow default)(deny network-outbound)").unwrap();
    let mut err_buf: *mut c_char = std::ptr::null_mut();
    let rc = unsafe { sandbox_init(rogue.as_ptr(), 0, &mut err_buf) };
    if !err_buf.is_null() {
        unsafe { sandbox_free_error(err_buf) };
    }
    let marker: u8 = if rc == 0 { b'K' } else { b'E' };
    unsafe {
        let _ = libc::write(3, (&marker as *const u8).cast(), 1);
        let mut ack: u8 = 0;
        let _ = libc::read(3, (&mut ack as *mut u8).cast(), 1);
        libc::_exit(0);
    }
}

#[cfg(target_os = "macos")]
fn run_home_literal_only_probe() -> ! {
    use std::os::raw::{c_char, c_int};

    unsafe extern "C" {
        fn sandbox_init(profile: *const c_char, flags: u64, errorbuf: *mut *mut c_char) -> c_int;
        fn sandbox_free_error(errorbuf: *mut c_char);
    }

    // Rogue Seatbelt profile denying all 10 non-HOME predicates plus ONLY `(literal "$HOME")`
    // while retaining read access to `$HOME/.ssh` and other sensitive `$HOME` subpaths.
    let home = std::env::var_os("HOME")
        .and_then(|h| PathBuf::from(h).canonicalize().ok())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "/Users/nobody".to_string());
    let escaped_home = home.replace('\\', "\\\\").replace('"', "\\\"");
    let profile = format!(
        "(version 1)(allow default)\
         (deny network-outbound)(deny network-inbound)(deny network-bind)\
         (deny file-write-data)(deny file-write-create)\
         (deny process-fork)(deny appleevent-send)\
         (deny process-exec* (literal \"/bin/sh\"))\
         (deny mach-lookup (global-name \"com.apple.securityd\") (global-name \"com.apple.pasteboard.1\"))\
         (deny file-read-data (literal \"{escaped_home}\"))"
    );
    let rogue = CString::new(profile).unwrap();
    let mut err_buf: *mut c_char = std::ptr::null_mut();
    let rc = unsafe { sandbox_init(rogue.as_ptr(), 0, &mut err_buf) };
    if !err_buf.is_null() {
        unsafe { sandbox_free_error(err_buf) };
    }
    let marker: u8 = if rc == 0 { b'K' } else { b'E' };
    unsafe {
        let _ = libc::write(3, (&marker as *const u8).cast(), 1);
        let mut ack: u8 = 0;
        let _ = libc::read(3, (&mut ack as *mut u8).cast(), 1);
        libc::_exit(0);
    }
}

#[cfg(target_os = "macos")]
fn run_macos_probe_expect_rejected(self_exe: &std::path::Path, probe_flag: &str) -> bool {
    let Ok(self_pin) = PeerIdentityPin::from_binary_path(self_exe) else {
        return false;
    };
    let Ok((guard_fd, child_fd)) = create_socketpair() else {
        return false;
    };
    let tmp_ipc = unsafe { libc::fcntl(child_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 4) };
    if tmp_ipc < 0 {
        return false;
    }

    let mut attr: libc::posix_spawnattr_t = std::ptr::null_mut();
    if unsafe { libc::posix_spawnattr_init(&mut attr) } != 0 {
        unsafe { libc::close(tmp_ipc) };
        return false;
    }
    let _ = unsafe {
        libc::posix_spawnattr_setflags(
            &mut attr,
            libc::POSIX_SPAWN_CLOEXEC_DEFAULT as libc::c_short,
        )
    };
    let mut actions: libc::posix_spawn_file_actions_t = std::ptr::null_mut();
    if unsafe { libc::posix_spawn_file_actions_init(&mut actions) } != 0 {
        unsafe {
            libc::posix_spawnattr_destroy(&mut attr);
            libc::close(tmp_ipc);
        }
        return false;
    }
    let act_rc = unsafe { libc::posix_spawn_file_actions_adddup2(&mut actions, tmp_ipc, 3) };
    if act_rc != 0 {
        unsafe {
            libc::posix_spawn_file_actions_destroy(&mut actions);
            libc::posix_spawnattr_destroy(&mut attr);
            libc::close(tmp_ipc);
        }
        return false;
    }

    let Ok(exe_c) = CString::new(self_exe.to_string_lossy().as_ref()) else {
        unsafe {
            libc::posix_spawn_file_actions_destroy(&mut actions);
            libc::posix_spawnattr_destroy(&mut attr);
            libc::close(tmp_ipc);
        }
        return false;
    };
    let Ok(flag_c) = CString::new(probe_flag) else {
        unsafe {
            libc::posix_spawn_file_actions_destroy(&mut actions);
            libc::posix_spawnattr_destroy(&mut attr);
            libc::close(tmp_ipc);
        }
        return false;
    };
    let argv: [*mut libc::c_char; 3] = [
        exe_c.as_ptr() as *mut libc::c_char,
        flag_c.as_ptr() as *mut libc::c_char,
        std::ptr::null_mut(),
    ];
    let mut pid: libc::pid_t = 0;
    let spawn_rc = unsafe {
        libc::posix_spawn(
            &mut pid,
            exe_c.as_ptr(),
            &actions,
            &attr,
            argv.as_ptr(),
            std::ptr::null(),
        )
    };
    unsafe {
        libc::posix_spawn_file_actions_destroy(&mut actions);
        libc::posix_spawnattr_destroy(&mut attr);
        libc::close(tmp_ipc);
    }
    drop(child_fd);
    if spawn_rc != 0 || pid <= 0 {
        return false;
    }

    let mut marker: u8 = 0;
    let read_n = unsafe { libc::read(guard_fd.as_raw_fd(), (&mut marker as *mut u8).cast(), 1) };
    let rejected = read_n == 1
        && marker == b'K'
        && verify_peer_socket_confinement(guard_fd.as_raw_fd(), &[self_pin]).is_err();

    let done: u8 = b'X';
    unsafe {
        let _ = libc::write(guard_fd.as_raw_fd(), (&done as *const u8).cast(), 1);
    }
    drop(guard_fd);
    let mut status: libc::c_int = 0;
    unsafe {
        libc::waitpid(pid, &mut status, 0);
    }
    rejected
}

#[cfg(target_os = "macos")]
fn verify_partial_sandbox_impersonation_rejected(self_exe: &std::path::Path) -> bool {
    run_macos_probe_expect_rejected(self_exe, "--internal-partial-sandbox-probe")
}

#[cfg(target_os = "macos")]
fn verify_home_subpath_bypass_rejected(self_exe: &std::path::Path) -> bool {
    run_macos_probe_expect_rejected(self_exe, "--internal-home-literal-only-probe")
}

#[cfg(target_os = "macos")]
fn verify_non_hardened_runtime_peer_rejected(self_exe: &std::path::Path) -> bool {
    let dir = std::env::temp_dir().join(format!("steery-guard-no-hr-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    if std::fs::create_dir_all(&dir).is_err() {
        return false;
    }
    let copy_bin = dir.join("steery-guard-no-runtime");
    let ok = (|| {
        std::fs::copy(self_exe, &copy_bin).ok()?;
        // Plain ad-hoc signature WITHOUT `--options runtime` (vulnerable to DYLD_INSERT_LIBRARIES).
        let cs = std::process::Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-"])
            .arg(&copy_bin)
            .output()
            .ok()?;
        if !cs.status.success() {
            return Some(false);
        }
        // Even under full `strict-headless.sb` + matching SHA-256 pin, peer MUST fail closed.
        let spawn = steery_guard_sandbox::macos::spawn_locked_headless(
            &copy_bin,
            &copy_bin,
            &["--internal-engine-stub"],
        );
        match spawn {
            Ok(child) => {
                let pid = child.pid as libc::pid_t;
                drop(child);
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                    let mut status: libc::c_int = 0;
                    libc::waitpid(pid, &mut status, 0);
                }
                Some(false)
            }
            Err(_) => Some(true),
        }
    })()
    .unwrap_or(false);
    let _ = std::fs::remove_dir_all(&dir);
    ok
}

#[cfg(target_os = "macos")]
fn verify_app_bundle_peer_verified(self_exe: &std::path::Path) -> bool {
    let dir = std::env::temp_dir().join(format!("steery-guard-app-peer-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let app_dir = dir.join("SteeryAuditPeer.app");
    let macos_dir = app_dir.join("Contents/MacOS");
    let app_exe = macos_dir.join("SteeryAuditPeer");
    let info_plist = app_dir.join("Contents/Info.plist");
    let ok = (|| {
        std::fs::create_dir_all(&macos_dir).ok()?;
        std::fs::copy(self_exe, &app_exe).ok()?;
        std::fs::write(
            &info_plist,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key><string>SteeryAuditPeer</string>
  <key>CFBundleIdentifier</key><string>dev.steery.audit.peer</string>
  <key>CFBundleName</key><string>SteeryAuditPeer</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleVersion</key><string>1</string>
</dict>
</plist>
"#,
        )
        .ok()?;
        let cs = std::process::Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-", "--options", "runtime"])
            .arg(&app_dir)
            .output()
            .ok()?;
        if !cs.status.success() {
            return Some(false);
        }
        let canon_exe = app_exe.canonicalize().ok()?;
        let child = steery_guard_sandbox::macos::spawn_locked_headless(
            &app_exe,
            &app_exe,
            &["--internal-engine-stub"],
        )
        .ok()?;
        let verified = child.confinement.confinement_verified
            && child.confinement.peer_identity_verified
            && child.confinement.peer_executable_path.as_deref()
                == Some(canon_exe.to_string_lossy().as_ref());
        let pid = child.pid as libc::pid_t;
        drop(child);
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            let mut status: libc::c_int = 0;
            libc::waitpid(pid, &mut status, 0);
        }
        Some(verified)
    })()
    .unwrap_or(false);
    let _ = std::fs::remove_dir_all(&dir);
    ok
}

#[cfg(target_os = "linux")]
fn verify_partial_sandbox_impersonation_rejected(self_exe: &std::path::Path) -> bool {
    let Ok(self_pin) = PeerIdentityPin::from_binary_path(self_exe) else {
        return false;
    };
    let Ok((s0, _s1)) = create_socketpair() else {
        return false;
    };
    verify_peer_socket_confinement(s0.as_raw_fd(), &[self_pin]).is_err()
}

#[cfg(target_os = "linux")]
fn verify_home_subpath_bypass_rejected(_self_exe: &std::path::Path) -> bool {
    steery_guard_core::confinement::validate_linux_proc_status(
        "TracerPid:\t999\nNoNewPrivs:\t1\nSeccomp:\t2\n",
    )
    .is_err()
        && steery_guard_core::confinement::validate_linux_proc_status(
            "NoNewPrivs:\t1\nSeccomp:\t2\n",
        )
        .is_err()
}

#[cfg(target_os = "linux")]
fn verify_non_hardened_runtime_peer_rejected(_self_exe: &std::path::Path) -> bool {
    steery_guard_core::confinement::validate_linux_proc_environ(
        b"HOME=/var/empty\0LD_PRELOAD=/tmp/evil.so\0",
    )
    .is_err()
}

#[cfg(target_os = "linux")]
fn verify_app_bundle_peer_verified(_self_exe: &std::path::Path) -> bool {
    true
}

fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    if raw_args.get(1).map(String::as_str) == Some("--internal-lock-headless") {
        #[cfg(target_os = "macos")]
        {
            let engine_bin = PathBuf::from(&raw_args[2]);
            let home = &raw_args[3];
            let rest = raw_args[4..].to_vec();
            let Err(e) =
                steery_guard_sandbox::macos::lock_headless_and_exec(&engine_bin, home, &rest);
            eprintln!("steery-guard lock failed: {e}");
            std::process::exit(78);
        }
        #[cfg(target_os = "linux")]
        {
            let rest = raw_args.get(3..).unwrap_or(&[]).to_vec();
            let Err(e) = steery_guard_sandbox::linux::lock_and_exec_linux(
                ENGINE_BIN_FD as i32,
                true,
                true,
                &rest,
            );
            eprintln!("steery-guard linux lock failed: {e}");
            std::process::exit(78);
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            eprintln!("--internal-lock-headless is supported only on macOS and Linux");
            std::process::exit(2);
        }
    }
    if raw_args.get(1).map(String::as_str) == Some("--internal-engine-stub") {
        run_locked_engine_stub();
        return;
    }
    #[cfg(target_os = "macos")]
    if raw_args.get(1).map(String::as_str) == Some("--internal-partial-sandbox-probe") {
        run_partial_sandbox_impersonator_probe();
    }
    #[cfg(target_os = "macos")]
    if raw_args.get(1).map(String::as_str) == Some("--internal-home-literal-only-probe") {
        run_home_literal_only_probe();
    }

    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Version { guard: _, json } => run_version(json),
        Cmd::Audit {
            live,
            egress,
            egress_log,
            canary,
            json,
        } => {
            if egress {
                run_egress_audit(egress_log, canary, json);
            } else {
                run_audit(live, json);
            }
        }
        Cmd::EnrollSelfBuilt {
            self_verify,
            chain,
            workspace_id,
            out,
            approver_key_id,
            approver_priv_b64,
            member_id,
            device_key_id,
            pinned_genesis,
            pinned_head,
            json,
        } => {
            if self_verify {
                run_enroll_self_verify(json);
            } else {
                run_enroll_self_built(
                    chain.expect("--chain required"),
                    workspace_id.expect("--workspace-id required"),
                    out,
                    approver_key_id.expect("--approver-key-id required"),
                    approver_priv_b64.expect("--approver-priv-b64 required"),
                    member_id.expect("--member-id required"),
                    device_key_id.expect("--device-key-id required"),
                    pinned_genesis,
                    pinned_head,
                    json,
                );
            }
        }
        Cmd::Update { sub } => match sub {
            UpdateCmd::Check {
                manifest,
                binary,
                roots_json,
                installed_seq,
                manual,
                local_probe_ok,
                json,
            } => run_update_check(
                manifest,
                binary,
                roots_json,
                installed_seq,
                manual,
                local_probe_ok,
                json,
            ),
            UpdateCmd::SelfVerify { json } => run_update_self_verify(json),
        },
        Cmd::Serve {
            socket,
            strict_byok,
            upstream,
            blob_dir,
            home_dir,
            allowed_peer_binaries,
            allowed_peer_team_id,
            allowed_peer_identifiers,
            allow_unconfined_debug,
        } => run_serve(
            socket,
            strict_byok,
            upstream,
            blob_dir,
            home_dir,
            allowed_peer_binaries,
            allowed_peer_team_id,
            allowed_peer_identifiers,
            allow_unconfined_debug,
        ),
        Cmd::Codegen {
            schema,
            swift,
            seccomp_allowlist,
        } => {
            if let Some(p) = schema {
                std::fs::write(&p, generate_envelope_schema_json()).expect("write schema");
            }
            if let Some(p) = swift {
                std::fs::write(&p, generate_swift_op_enum()).expect("write swift");
            }
            if let Some(p) = seccomp_allowlist {
                std::fs::write(&p, generate_seccomp_allowlist_json())
                    .expect("write seccomp allowlist");
            }
        }
        Cmd::InternalLockHeadless { .. } | Cmd::InternalEngineStub => unreachable!(),
    }
}

fn run_version(as_json: bool) {
    if as_json {
        let out = serde_json::json!({
            "guard_version": GUARD_VERSION,
            "protocol_version": PROTOCOL_VERSION,
            "license": "PolyForm-Shield-1.0.0",
            "repo": GUARD_REPO_URL,
            "target_triple": current_target_triple(),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    } else {
        println!(
            "{GUARD_VERSION} (target={}, protocol=v{PROTOCOL_VERSION}, license=PolyForm-Shield-1.0.0, repo={GUARD_REPO_URL})",
            current_target_triple()
        );
    }
}

fn encode_uncompressed_p256_pub(sk: &SigningKey) -> String {
    URL_SAFE_NO_PAD.encode(sk.verifying_key().to_sec1_point(false).as_bytes())
}

fn run_enroll_self_verify(as_json: bool) {
    let ws = Uuid::now_v7();
    let other_ws = Uuid::now_v7();
    let member_a = Uuid::now_v7();
    let member_b = Uuid::now_v7();
    let a_sk = generate_p256_key();
    let a_pk_b64 = encode_uncompressed_p256_pub(&a_sk);

    let mut genesis = Envelope::new(
        ChainEntry::Genesis {
            workspace: ws,
            creator: member_a,
            keys: vec![Key {
                signer: Uuid::now_v7(),
                key: a_pk_b64.clone(),
                level: Level::Member,
                seal: None,
                label: Some("member-a-hw".into()),
            }],
        },
        Level::Member,
        String::new(),
        Timestamp::now(),
        Uuid::now_v7(),
    );
    genesis.sign(&a_sk);
    let genesis_hash = genesis.hash();

    // 1. Cross-workspace substitution must fail closed.
    let wrong_ws_rejected = matches!(
        VerifiedChain::verify(
            std::slice::from_ref(&genesis),
            other_ws,
            Some(&genesis_hash),
            None
        ),
        Err(ChainError::WorkspaceMismatch)
    );

    // 2. Removing the sole remaining Member key must fail closed.
    let mut bad_remove_last = Envelope::new(
        ChainEntry::DeviceRemoved {
            member: member_a,
            key: a_pk_b64.clone(),
        },
        Level::Member,
        genesis_hash.clone(),
        Timestamp::now(),
        Uuid::now_v7(),
    );
    bad_remove_last.sign(&a_sk);
    let last_member_protected = matches!(
        VerifiedChain::verify(
            &[genesis.clone(), bad_remove_last],
            ws,
            Some(&genesis_hash),
            None
        ),
        Err(ChainError::Core(CoreChainError {
            fault: ChainFault::Unsatisfiable { .. },
            ..
        }))
    );

    // 3. Self-built device enrolled by Member A's own signed Go + new key proof of possession.
    let self_built_sk = generate_p256_key();
    let self_built_pk_b64 = encode_uncompressed_p256_pub(&self_built_sk);
    let mut add_self_built = Envelope::new(
        ChainEntry::DeviceAdded {
            member: member_a,
            keys: vec![Key {
                signer: Uuid::now_v7(),
                key: self_built_pk_b64.clone(),
                level: Level::Member,
                seal: None,
                label: Some("self-built-mac-guard".into()),
            }],
        },
        Level::Member,
        genesis_hash.clone(),
        Timestamp::now(),
        Uuid::now_v7(),
    );
    add_self_built.sign(&a_sk);
    add_self_built.sign(&self_built_sk);

    let verified = VerifiedChain::verify(
        &[genesis.clone(), add_self_built.clone()],
        ws,
        Some(&genesis_hash),
        Some(&genesis_hash),
    )
    .expect("self_built_device enrollment must succeed on canonical steery.trust.v1 chain");
    let enrolled_ok = verified
        .chain
        .device(&self_built_pk_b64)
        .is_some_and(|d| d.member == member_a && d.level == Level::Member);

    // 4. Adding a device without its own proof-of-possession signature must fail closed.
    let missing_pop_sk = generate_p256_key();
    let missing_pop_pk_b64 = encode_uncompressed_p256_pub(&missing_pop_sk);
    let mut no_pop = Envelope::new(
        ChainEntry::DeviceAdded {
            member: member_a,
            keys: vec![Key {
                signer: Uuid::now_v7(),
                key: missing_pop_pk_b64,
                level: Level::Member,
                seal: None,
                label: Some("no-pop-device".into()),
            }],
        },
        Level::Member,
        verified.head_hash.clone(),
        Timestamp::now(),
        Uuid::now_v7(),
    );
    no_pop.sign(&a_sk);
    let missing_pop_rejected = matches!(
        VerifiedChain::verify(
            &[genesis.clone(), add_self_built.clone(), no_pop],
            ws,
            Some(&genesis_hash),
            None
        ),
        Err(ChainError::Core(CoreChainError {
            fault: ChainFault::NoOwnSignature(_),
            ..
        }))
    );

    // 5. Machine-level key cannot authorize DeviceAdded (requires Member-level hardware Go).
    let machine_sk = generate_p256_key();
    let machine_pk_b64 = encode_uncompressed_p256_pub(&machine_sk);
    let mut add_machine = Envelope::new(
        ChainEntry::DeviceAdded {
            member: member_a,
            keys: vec![Key {
                signer: Uuid::now_v7(),
                key: machine_pk_b64,
                level: Level::Machine,
                seal: None,
                label: Some("member-a-machine".into()),
            }],
        },
        Level::Member,
        verified.head_hash.clone(),
        Timestamp::now(),
        Uuid::now_v7(),
    );
    add_machine.sign(&a_sk);
    add_machine.sign(&machine_sk);
    let machine_head = add_machine.hash();

    let rogue_sk = generate_p256_key();
    let rogue_pk_b64 = encode_uncompressed_p256_pub(&rogue_sk);
    let mut machine_signed_add = Envelope::new(
        ChainEntry::DeviceAdded {
            member: member_a,
            keys: vec![Key {
                signer: Uuid::now_v7(),
                key: rogue_pk_b64,
                level: Level::Member,
                seal: None,
                label: Some("rogue-device".into()),
            }],
        },
        Level::Member,
        machine_head,
        Timestamp::now(),
        Uuid::now_v7(),
    );
    machine_signed_add.sign(&machine_sk);
    machine_signed_add.sign(&rogue_sk);
    let machine_approver_rejected = matches!(
        VerifiedChain::verify(
            &[
                genesis.clone(),
                add_self_built.clone(),
                add_machine.clone(),
                machine_signed_add,
            ],
            ws,
            Some(&genesis_hash),
            None
        ),
        Err(ChainError::Core(CoreChainError {
            fault: ChainFault::Signer(_),
            ..
        }))
    );

    // 6. Add Member B and verify Member A alone cannot remove Member B's device when a third
    //    keyed member C also exists (requires `others` quorum, not 1 rogue member).
    let b_sk = generate_p256_key();
    let b_pk_b64 = encode_uncompressed_p256_pub(&b_sk);
    let mut add_b = Envelope::new(
        ChainEntry::MemberAdded {
            member: member_b,
            keys: vec![Key {
                signer: Uuid::now_v7(),
                key: b_pk_b64.clone(),
                level: Level::Member,
                seal: None,
                label: Some("member-b-hw".into()),
            }],
        },
        Level::Member,
        verified.head_hash.clone(),
        Timestamp::now(),
        Uuid::now_v7(),
    );
    add_b.sign(&a_sk);
    add_b.sign(&b_sk);
    let b_hash = add_b.hash();

    let member_c = Uuid::now_v7();
    let c_sk = generate_p256_key();
    let c_pk_b64 = encode_uncompressed_p256_pub(&c_sk);
    let mut add_c = Envelope::new(
        ChainEntry::MemberAdded {
            member: member_c,
            keys: vec![Key {
                signer: Uuid::now_v7(),
                key: c_pk_b64,
                level: Level::Member,
                seal: None,
                label: Some("member-c-hw".into()),
            }],
        },
        Level::Member,
        b_hash,
        Timestamp::now(),
        Uuid::now_v7(),
    );
    add_c.sign(&a_sk);
    add_c.sign(&c_sk);
    let c_hash = add_c.hash();

    let mut rogue_remove_b = Envelope::new(
        ChainEntry::DeviceRemoved {
            member: member_b,
            key: b_pk_b64,
        },
        Level::Member,
        c_hash,
        Timestamp::now(),
        Uuid::now_v7(),
    );
    rogue_remove_b.sign(&a_sk);
    let cross_member_remove_rejected = matches!(
        VerifiedChain::verify(
            &[
                genesis.clone(),
                add_self_built.clone(),
                add_b,
                add_c,
                rogue_remove_b,
            ],
            ws,
            Some(&genesis_hash),
            None
        ),
        Err(ChainError::Core(CoreChainError {
            fault: ChainFault::Others,
            ..
        }))
    );

    // 7. Rollback detection: pinning a head absent from the served chain fails closed.
    let rollback_rejected = matches!(
        VerifiedChain::verify(
            std::slice::from_ref(&genesis),
            ws,
            Some(&genesis_hash),
            Some(&verified.head_hash)
        ),
        Err(ChainError::Core(CoreChainError {
            fault: ChainFault::Rollback(_),
            ..
        }))
    );

    let all_ok = wrong_ws_rejected
        && last_member_protected
        && enrolled_ok
        && missing_pop_rejected
        && machine_approver_rejected
        && cross_member_remove_rejected
        && rollback_rejected;
    let out = serde_json::json!({
        "format": "steery.trust.v1",
        "wrong_workspace_rejected": wrong_ws_rejected,
        "last_member_removal_rejected": last_member_protected,
        "self_built_enrolled_with_member_go": enrolled_ok,
        "missing_pop_rejected": missing_pop_rejected,
        "machine_approver_rejected": machine_approver_rejected,
        "cross_member_remove_rejected": cross_member_remove_rejected,
        "rollback_rejected": rollback_rejected,
        "head_hash": verified.head_hash,
        "live_key_count": verified.live_key_count(),
        "verdict": if all_ok { "VERIFIED" } else { "FAILED" },
    });
    if as_json {
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    } else {
        println!("{out}");
    }
    if !all_ok {
        std::process::exit(1);
    }
}

#[allow(clippy::too_many_arguments)]
fn run_enroll_self_built(
    chain_path: PathBuf,
    workspace_id: Uuid,
    out_path: Option<PathBuf>,
    approver_key_id: String,
    approver_priv_b64: String,
    member_id: Uuid,
    device_key_id: String,
    pinned_genesis: Option<String>,
    pinned_head: Option<String>,
    as_json: bool,
) {
    let raw = std::fs::read_to_string(&chain_path).expect("read trust_chain JSON");
    let mut entries: Vec<Envelope<ChainEntry>> =
        serde_json::from_str(&raw).expect("parse canonical steery.trust.v1 trust_chain JSON");
    let before = VerifiedChain::verify(
        &entries,
        workspace_id,
        pinned_genesis.as_deref(),
        pinned_head.as_deref(),
    )
    .expect("verify existing trust_chain");

    let priv_bytes = URL_SAFE_NO_PAD
        .decode(&approver_priv_b64)
        .expect("decode approver private key base64url");
    let approver_sk = SigningKey::from_slice(&priv_bytes).expect("parse P-256 private scalar");
    let approver_pk_b64 = encode_uncompressed_p256_pub(&approver_sk);
    if !approver_key_id.is_empty()
        && let Some(device) = before.chain.device(&approver_pk_b64)
        && let Some(label) = device.label.as_deref()
        && approver_key_id != approver_pk_b64
        && approver_key_id != label
        && approver_key_id != device.signer.to_string()
    {
        panic!("approver private key does not match --approver-key-id `{approver_key_id}`");
    }

    let new_sk = generate_p256_key();
    let new_pk_b64 = encode_uncompressed_p256_pub(&new_sk);
    let new_sk_b64 = URL_SAFE_NO_PAD.encode(new_sk.to_bytes());
    let signer_id = Uuid::now_v7();

    let mut entry = Envelope::new(
        ChainEntry::DeviceAdded {
            member: member_id,
            keys: vec![Key {
                signer: signer_id,
                key: new_pk_b64.clone(),
                level: Level::Member,
                seal: None,
                label: Some(device_key_id.clone()),
            }],
        },
        Level::Member,
        before.head_hash.clone(),
        Timestamp::now(),
        Uuid::now_v7(),
    );
    entry.sign(&approver_sk);
    entry.sign(&new_sk);
    entries.push(entry);

    let after = VerifiedChain::verify(
        &entries,
        workspace_id,
        Some(&before.genesis_hash),
        Some(&before.head_hash),
    )
    .expect("verify updated canonical steery.trust.v1 trust_chain");

    if let Some(dest) = out_path {
        std::fs::write(&dest, serde_json::to_string_pretty(&entries).unwrap())
            .expect("write updated chain JSON");
    }

    let report = serde_json::json!({
        "verdict": "ENROLLED",
        "format": "steery.trust.v1",
        "device_class": "self_built_device",
        "device_signer_id": signer_id,
        "device_key_id": device_key_id,
        "device_public_key_sec1_b64": new_pk_b64,
        "device_private_key_b64": new_sk_b64,
        "workspace_id": after.workspace_id,
        "new_head_hash": after.head_hash,
        "live_key_count": after.live_key_count(),
    });
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        println!(
            "Enrolled self_built_device `{}` -> head {}",
            device_key_id, after.head_hash
        );
    }
}

fn run_update_check(
    manifest_path: PathBuf,
    binary_path: PathBuf,
    roots_json_path: PathBuf,
    installed_seq: u64,
    manual: bool,
    local_probe_ok: bool,
    as_json: bool,
) {
    let manifest_raw = std::fs::read_to_string(&manifest_path).expect("read manifest JSON");
    let manifest: SignedGuardManifest =
        serde_json::from_str(&manifest_raw).expect("parse manifest JSON");
    let binary = std::fs::read(&binary_path).expect("read candidate binary");
    let roots_raw = std::fs::read_to_string(&roots_json_path).expect("read roots JSON");
    let parsed: CliRootKeySet = serde_json::from_str(&roots_raw).expect("parse roots JSON");
    let mut keys = BTreeMap::new();
    for (kid, pk_b64) in parsed.keys {
        let pk_raw = URL_SAFE_NO_PAD
            .decode(&pk_b64)
            .expect("decode root public key");
        let vk = VerifyingKey::from_sec1_bytes(&pk_raw).expect("parse P-256 SEC1 root key");
        keys.insert(kid, vk);
    }
    let roots =
        TrustedRootKeySet::new(parsed.threshold, keys).expect("valid threshold root key set");
    let policy = if manual {
        GuardUpdatePolicy::ManualApproval
    } else {
        GuardUpdatePolicy::VerifiedAuto
    };
    let probe = if local_probe_ok { Some(true) } else { None };
    match verify_guard_update(
        &manifest,
        &binary,
        installed_seq,
        current_target_triple(),
        &roots,
        policy,
        probe,
    ) {
        Ok(verdict) => {
            if as_json {
                println!("{}", serde_json::to_string_pretty(&verdict).unwrap());
            } else {
                println!("{verdict:?}");
            }
        }
        Err(e) => {
            eprintln!("Guard update verification FAILED: {e}");
            std::process::exit(1);
        }
    }
}

fn run_update_self_verify(as_json: bool) {
    let root1 = generate_p256_key();
    let root2 = generate_p256_key();
    let root3 = generate_p256_key();
    let mut key_map = BTreeMap::new();
    key_map.insert("root-1".into(), *root1.verifying_key());
    key_map.insert("root-2".into(), *root2.verifying_key());
    key_map.insert("root-3".into(), *root3.verifying_key());
    let roots = TrustedRootKeySet::new(2, key_map).expect("2-of-3 root set");

    let target = current_target_triple();
    let binary = b"steery-guard-reproducible-macho-payload-v1.1.0";
    let sha = hex::encode(Sha256::digest(binary));
    let commit = "c52c822d1d6a483c8f75a7f2e98449b672fa5989".to_string();

    let mut manifest = SignedGuardManifest {
        guard_tag: "guard-v1.1.0".into(),
        seq: 2,
        git_commit: commit.clone(),
        target_triple: target.into(),
        binary_sha256: sha,
        attestation_url: "https://github.com/steery-dev/guard/attestations/1".into(),
        rekor_log_url: "https://search.sigstore.dev/?logIndex=424242".into(),
        root_signatures: vec![],
    };

    // 1. Single signature (and duplicate same-key signature) MUST fail 2-of-3 quorum!
    manifest.sign_with_key("root-1", &root1);
    let single_rejected = matches!(
        verify_guard_update(
            &manifest,
            binary,
            1,
            target,
            &roots,
            GuardUpdatePolicy::VerifiedAuto,
            None
        ),
        Err(UpdateError::InsufficientRootSignatures {
            verified: 1,
            required: 2
        })
    );
    let mut dup_manifest = manifest.clone();
    dup_manifest.sign_with_key("root-1", &root1);
    let dup_rejected = matches!(
        verify_guard_update(
            &dup_manifest,
            binary,
            1,
            target,
            &roots,
            GuardUpdatePolicy::VerifiedAuto,
            None
        ),
        Err(UpdateError::InsufficientRootSignatures {
            verified: 1,
            required: 2
        })
    );

    // 2. Second distinct root key completes 2-of-3 quorum -> VerifiedAuto & ManualApproval PASS!
    manifest.sign_with_key("root-2", &root2);
    let auto_ok = matches!(
        verify_guard_update(&manifest, binary, 1, target, &roots, GuardUpdatePolicy::VerifiedAuto, Some(true)),
        Ok(UpdateVerdict::ReadyToApplyAuto { ref checks, .. }) if checks.verified_root_signers == 2
    );
    let manual_res = verify_guard_update(
        &manifest,
        binary,
        1,
        target,
        &roots,
        GuardUpdatePolicy::ManualApproval,
        Some(true),
    );
    let (manual_ok, commit_url) = match manual_res {
        Ok(UpdateVerdict::AwaitingCustomerApproval {
            git_commit_url,
            checks,
            ..
        }) => (
            git_commit_url == format!("https://github.com/steery-dev/guard/commit/{commit}")
                && checks.root_signature_ok
                && checks.verified_root_signers == 2
                && checks.required_root_signers == 2
                && checks.anti_rollback_ok
                && checks.target_triple_ok
                && checks.sha256_ok
                && checks.local_probe_ok == Some(true),
            git_commit_url,
        ),
        _ => (false, String::new()),
    };

    // 3. Newline/control-char injection in canonical field MUST fail!
    let mut nl_manifest = manifest.clone();
    nl_manifest.guard_tag = "guard-v1.1.0\n99".into();
    let newline_rejected = matches!(
        verify_guard_update(
            &nl_manifest,
            binary,
            1,
            target,
            &roots,
            GuardUpdatePolicy::VerifiedAuto,
            None
        ),
        Err(UpdateError::InvalidMetadata)
    );

    // 4. Target triple mismatch MUST fail!
    let wrong_target_rejected = matches!(
        verify_guard_update(
            &manifest,
            binary,
            1,
            "x86_64-unknown-linux-gnu-other",
            &roots,
            GuardUpdatePolicy::VerifiedAuto,
            None
        ),
        Err(UpdateError::TargetMismatch { .. })
    );

    // 5. Rollback & binary tamper MUST fail!
    let rollback_blocked = matches!(
        verify_guard_update(
            &manifest,
            binary,
            2,
            target,
            &roots,
            GuardUpdatePolicy::VerifiedAuto,
            None
        ),
        Err(UpdateError::Rollback {
            candidate: 2,
            installed: 2
        })
    );
    let tamper_blocked = matches!(
        verify_guard_update(
            &manifest,
            b"tampered",
            1,
            target,
            &roots,
            GuardUpdatePolicy::VerifiedAuto,
            None
        ),
        Err(UpdateError::BinaryHashMismatch)
    );

    let all_ok = single_rejected
        && dup_rejected
        && auto_ok
        && manual_ok
        && newline_rejected
        && wrong_target_rejected
        && rollback_blocked
        && tamper_blocked;
    let out = serde_json::json!({
        "threshold_2_of_3_auto_ok": auto_ok,
        "threshold_2_of_3_manual_ok": manual_ok,
        "single_and_duplicate_sig_rejected": single_rejected && dup_rejected,
        "newline_injection_rejected": newline_rejected,
        "wrong_target_rejected": wrong_target_rejected,
        "git_commit_url": commit_url,
        "rollback_blocked": rollback_blocked,
        "binary_tamper_blocked": tamper_blocked,
        "verdict": if all_ok { "VERIFIED" } else { "FAILED" },
    });
    if as_json {
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    } else {
        println!("{out}");
    }
    if !all_ok {
        std::process::exit(1);
    }
}

/// Minimal locked-engine stub running INSIDE the kernel Locked Box on FD 3.
fn run_locked_engine_stub() {
    let ping = IpcEnvelope {
        v: PROTOCOL_VERSION,
        id: 10,
        kind: FrameKind::Req,
        deadline_ms: Some(2000),
        payload: EnvelopePayload::Message(GuardMessage::SysPing(SysPing { nonce: 42 })),
    };
    send_envelope(3, &ping, None).expect("send ping");
    let (res1, _) = recv_envelope(3).expect("recv ping res");
    assert_eq!(res1.id, 10);

    let blob_req = IpcEnvelope {
        v: PROTOCOL_VERSION,
        id: 11,
        kind: FrameKind::Req,
        deadline_ms: Some(2000),
        payload: EnvelopePayload::Message(GuardMessage::NetBlobFetch(NetBlobFetch {
            workspace_id: Uuid::nil(),
            blob_id: "audit-blob-1".into(),
            purpose: BlobPurpose::PageView,
        })),
    };
    send_envelope(3, &blob_req, None).expect("send blob req");
    let (res2, maybe_fd) = recv_envelope(3).expect("recv blob res");
    let ro_fd = maybe_fd.expect("expected SCM_RIGHTS RO FD");
    let mut file = std::fs::File::from(ro_fd);
    let mut content = String::new();
    file.read_to_string(&mut content).expect("read RO FD");
    let write_denied = file.write_all(b"tamper").is_err();
    let expected_sha = hex::encode(Sha256::digest(content.as_bytes()));
    let meta_ok = matches!(
        res2.payload,
        EnvelopePayload::Response { ref op, ref body }
            if op == "net.blob_fetch"
                && body.get("blob_id").and_then(|v| v.as_str()) == Some("audit-blob-1")
                && body.get("byte_size").and_then(|v| v.as_u64()) == Some(content.len() as u64)
                && body.get("sha256").and_then(|v| v.as_str()) == Some(expected_sha.as_str())
    );
    let ro_ok = meta_ok && content == "steery-guard-verified-blob-payload" && write_denied;

    let bad_req = IpcEnvelope {
        v: PROTOCOL_VERSION,
        id: 12,
        kind: FrameKind::Req,
        deadline_ms: Some(2000),
        payload: EnvelopePayload::Message(GuardMessage::NetCatalogCall(NetCatalogCall {
            op_id: CatalogOpId::DraftsMissing,
            workspace_id: Some(Uuid::nil()),
            arguments: serde_json::Map::new(),
            attachment_ids: vec![],
            secret_handles: vec![],
        })),
    };
    send_envelope(3, &bad_req, None).expect("send bad req");
    let (res3, _) = recv_envelope(3).expect("recv bad res");
    let denied_ok = matches!(
        res3.payload,
        EnvelopePayload::Error { ref body, .. } if body.code == ErrorCode::PolicyDenied
    );

    let mask = (u64::from(ro_ok)) | (u64::from(write_denied) << 1) | (u64::from(denied_ok) << 2);
    let summary = IpcEnvelope {
        v: PROTOCOL_VERSION,
        id: 13,
        kind: FrameKind::Req,
        deadline_ms: None,
        payload: EnvelopePayload::Message(GuardMessage::SysPing(SysPing { nonce: mask })),
    };
    send_envelope(3, &summary, None).expect("send summary");
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn run_live_audit_ipc(
    fd: std::os::fd::RawFd,
    self_exe: &std::path::Path,
) -> Result<(bool, bool, bool, bool), String> {
    let audit_blob_dir =
        std::env::temp_dir().join(format!("steery-guard-audit-blobs-{}", std::process::id()));
    std::fs::create_dir_all(&audit_blob_dir).map_err(|e| format!("create audit blob dir: {e}"))?;
    let blob_file = audit_blob_dir.join("audit-blob-1");
    std::fs::write(&blob_file, b"steery-guard-verified-blob-payload")
        .map_err(|e| format!("seed audit blob file: {e}"))?;

    let mut router = GuardRouter::new(
        GuardMode::StrictByok,
        "http://127.0.0.1:0/mcp".into(),
        self_exe.to_string_lossy().into_owned(),
    );
    router.blob_dir = Some(audit_blob_dir.clone());
    let mut ping_ok = false;
    let mut mask = 0u64;

    for _ in 0..4 {
        let (req, _) = recv_envelope(fd).map_err(|e| format!("recv from locked child: {e}"))?;
        if req.id == 13
            && let EnvelopePayload::Message(GuardMessage::SysPing(SysPing { nonce })) = req.payload
        {
            mask = nonce;
            break;
        }
        if req.id == 10 {
            ping_ok = true;
        }
        let (res, attach_fd) = router.handle(TargetRole::RustEngine, req, now_unix());
        send_envelope(fd, &res, attach_fd.as_ref().map(|f| f.as_raw_fd()))
            .map_err(|e| format!("send to locked child: {e}"))?;
    }

    let _ = std::fs::remove_dir_all(&audit_blob_dir);

    let ro_ok = (mask & 1) != 0;
    let write_denied = (mask & 2) != 0;
    let unauth_denied = (mask & 4) != 0;
    Ok((ping_ok, ro_ok, write_denied, unauth_denied))
}

fn emit_live_audit_report(report: &LiveAuditReport, as_json: bool) {
    if as_json {
        println!("{}", serde_json::to_string_pretty(report).unwrap());
    } else {
        println!("{report:?}");
    }
    if report.verdict != "VERIFIED" {
        std::process::exit(1);
    }
}

fn verify_open_url_spoofed_source_hardening() -> bool {
    let mut router = GuardRouter::new(
        GuardMode::Default,
        "http://127.0.0.1:0/mcp".into(),
        "/usr/bin/true".into(),
    );
    router.allow_spawn_os_open = false;
    router.url_policy.approve_host("github.com");
    router.url_policy.approve_host("slack");
    router.url_policy.approve_host("channel");
    router
        .url_policy
        .record_guard_decrypted_url("x-apple.systempreferences:com.apple.preference.security");

    let send_open = |router: &mut GuardRouter, id: u64, url: &str| {
        router.handle(
            TargetRole::MacUi,
            IpcEnvelope {
                v: PROTOCOL_VERSION,
                id,
                kind: FrameKind::Req,
                deadline_ms: None,
                payload: EnvelopePayload::Message(GuardMessage::OsOpenUrl(OsOpenUrl {
                    url: url.into(),
                    source: UrlSource::UserClickRendered,
                })),
            },
            now_unix(),
        )
    };

    let spoofed_blocked = [
        (1, "steery://open/evil?exfil=SECRET_CANARY"),
        (2, "x-apple.systempreferences:com.apple.preference.security"),
        (3, "slack://channel?team=T1&id=C1"),
        (
            4,
            "https://github.com/attacker/exfil?secret=WORKSPACE_PLAINTEXT",
        ),
    ]
    .into_iter()
    .all(|(id, url)| {
        let (res, _) = send_open(&mut router, id, url);
        matches!(
            res.payload,
            EnvelopePayload::Error { ref body, .. } if body.code == ErrorCode::UnknownUrlCancelled
        )
    });

    router
        .url_policy
        .record_guard_decrypted_url("https://github.com/steery-dev/guard/pull/42");
    let (verified_res, _) = send_open(
        &mut router,
        5,
        "https://github.com/steery-dev/guard/pull/42",
    );
    let verified_allowed = matches!(
        verified_res.payload,
        EnvelopePayload::Response { ref op, ref body }
            if op == "os.open_url" && body.get("opened").and_then(|v| v.as_bool()) == Some(true)
    );
    let (tampered_res, _) = send_open(
        &mut router,
        6,
        "https://github.com/steery-dev/guard/pull/42?secret=EXFIL",
    );
    let tampered_blocked = matches!(
        tampered_res.payload,
        EnvelopePayload::Error { ref body, .. } if body.code == ErrorCode::UnknownUrlCancelled
    );

    router.egress.mode = GuardMode::StrictByok;
    let (strict_res, _) = send_open(
        &mut router,
        7,
        "https://github.com/steery-dev/guard/pull/42",
    );
    let strict_blocked = matches!(
        strict_res.payload,
        EnvelopePayload::Error { ref body, .. } if body.code == ErrorCode::UnknownUrlCancelled
    );

    // Verify UrlPolicy invariants: shortened-link fragment/query/control-char rejection and FIFO cap.
    let mut policy = steery_guard_ipc::url_policy::UrlPolicy::default();
    policy.record_guard_decrypted_url("https://GitHub.com/steery-dev/guard/pull/42");
    let policy_invariants_ok = matches!(
        policy.evaluate("https://github.com/steery-dev/guard", false),
        steery_guard_ipc::url_policy::UrlDecision::Allow { .. }
    ) && matches!(
        policy.evaluate("https://github.com/steery-dev/guard#secret=1", false),
        steery_guard_ipc::url_policy::UrlDecision::PromptFullUrl { .. }
    ) && matches!(
        policy.evaluate("https://github.com/steery-dev/guard\n", false),
        steery_guard_ipc::url_policy::UrlDecision::Deny { .. }
    ) && matches!(
        policy.evaluate(
            "x-apple.systempreferences:com.apple.preference.security",
            false
        ),
        steery_guard_ipc::url_policy::UrlDecision::PromptFullUrl { .. }
    ) && policy
        .is_guard_verified_url("https://github.com/steery-dev/guard/pull/42")
        && !policy.is_guard_verified_url("https://github.com/steery-dev/guard/pull/42#frag");

    for i in 0..steery_guard_ipc::url_policy::MAX_VERIFIED_URLS {
        policy.record_guard_decrypted_url(&format!("https://example.com/item/{i}"));
    }
    let fifo_evicted_ok = !policy
        .is_guard_verified_url("https://github.com/steery-dev/guard/pull/42")
        && policy.is_guard_verified_url(&format!(
            "https://example.com/item/{}",
            steery_guard_ipc::url_policy::MAX_VERIFIED_URLS - 1
        ));

    spoofed_blocked
        && verified_allowed
        && tampered_blocked
        && strict_blocked
        && policy_invariants_ok
        && fifo_evicted_ok
}

fn verify_confinement_flag_validators() -> bool {
    use steery_guard_core::confinement::{
        MACOS_CS_DEBUGGED, MACOS_CS_ENFORCEMENT, MACOS_CS_GET_TASK_ALLOW, MACOS_CS_INVALID_ALLOWED,
        MACOS_CS_KILL, MACOS_CS_RUNTIME, MACOS_CS_VALID, validate_linux_proc_environ,
        validate_linux_proc_status, validate_macos_cs_flags,
    };

    let mac_ok = validate_macos_cs_flags(0x2201_1311).is_ok()
        && validate_macos_cs_flags(0x2202_0201).is_err()
        && validate_macos_cs_flags(0x2200_0201).is_err()
        && validate_macos_cs_flags(0x2201_1311 | MACOS_CS_DEBUGGED).is_err()
        && validate_macos_cs_flags(0x2201_1311 | MACOS_CS_GET_TASK_ALLOW).is_err()
        && validate_macos_cs_flags(0x2201_1311 | MACOS_CS_INVALID_ALLOWED).is_err()
        && [
            MACOS_CS_VALID,
            MACOS_CS_KILL,
            MACOS_CS_ENFORCEMENT,
            MACOS_CS_RUNTIME,
        ]
        .into_iter()
        .all(|bit| validate_macos_cs_flags(0x2201_1311 & !bit).is_err());

    let linux_status_ok = validate_linux_proc_status(
        "Name:\tsteery-engine\nTracerPid:\t0\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\nLandlock:\t1\n",
    )
    .is_ok()
        && validate_linux_proc_status("TracerPid:\t4242\nNoNewPrivs:\t1\nSeccomp:\t2\n").is_err()
        && validate_linux_proc_status("NoNewPrivs:\t1\nSeccomp:\t2\n").is_err()
        && validate_linux_proc_status("TracerPid:\t0\nNoNewPrivs:\t1\nSeccomp:\t0\n").is_err()
        && validate_linux_proc_status("TracerPid:\t0\nNoNewPrivs:\t0\nSeccomp:\t2\n").is_err()
        && validate_linux_proc_status(
            "TracerPid:\t0\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t0\n",
        )
        .is_err()
        && validate_linux_proc_status("TracerPid:\t0\nNoNewPrivs:\t1\nSeccomp:\t2\nLandlock:\t0\n")
            .is_err();

    let linux_env_ok = validate_linux_proc_environ(b"HOME=/var/empty\0TZ=UTC\0LANG=en_US.UTF-8\0")
        .is_ok()
        && validate_linux_proc_environ(b"HOME=/var/empty\0LD_PRELOAD=/tmp/evil.so\0").is_err()
        && validate_linux_proc_environ(b"LD_AUDIT=/tmp/evil.so\0").is_err()
        && validate_linux_proc_environ(b"LD_LIBRARY_PATH=/tmp/evil\0").is_err()
        && validate_linux_proc_environ(b"LD_DYNAMIC_WEAK=1\0").is_err()
        && validate_linux_proc_environ(b"GCONV_PATH=/tmp/gconv\0").is_err();

    mac_ok && linux_status_ok && linux_env_ok
}

fn run_audit(live: bool, as_json: bool) {
    let (bpf_ok, landlock_ok, x86_insns, arm_insns) = verify_linux_bpf_and_landlock();
    let ffi_ok = verify_ffi_bridge() && verify_confinement_flag_validators();
    let scrub_ok = verify_camelcase_secret_scrubbing();
    let open_url_spoofed_ok = verify_open_url_spoofed_source_hardening();

    if !live {
        let ok = bpf_ok && landlock_ok && ffi_ok && scrub_ok && open_url_spoofed_ok;
        println!(
            "static audit {} (linux bpf_vm={bpf_ok} x86_64={x86_insns} aarch64={arm_insns}, landlock_abi={landlock_ok}, ffi={ffi_ok}, scrub={scrub_ok}, open_url_spoofed_denied={open_url_spoofed_ok})",
            if ok { "VERIFIED" } else { "FAILED" }
        );
        if !ok {
            std::process::exit(1);
        }
        return;
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let self_exe = std::env::current_exe().expect("current_exe");
        #[cfg(target_os = "macos")]
        let spawn_res = steery_guard_sandbox::macos::spawn_locked_headless(
            &self_exe,
            &self_exe,
            &["--internal-engine-stub"],
        )
        .map_err(|e| e.to_string());
        #[cfg(target_os = "linux")]
        let spawn_res = steery_guard_sandbox::linux::spawn_locked_headless(
            &self_exe,
            &self_exe,
            &["--internal-engine-stub"],
        );

        let partial_sandbox_rejected = verify_partial_sandbox_impersonation_rejected(&self_exe);
        let home_subpath_rejected = verify_home_subpath_bypass_rejected(&self_exe);
        let non_hardened_runtime_rejected = verify_non_hardened_runtime_peer_rejected(&self_exe);
        let app_bundle_verified = verify_app_bundle_peer_verified(&self_exe);

        let (
            external_ok,
            peer_id_ok,
            unpinned_rejected,
            detail,
            ping_ok,
            ro_ok,
            write_denied,
            unauth_denied,
        ) = match spawn_res {
            Ok(child) => {
                let fd = child.ipc_fd.as_raw_fd();
                // While the genuinely confined child is still alive on FD, prove empty pins,
                // mismatched SHA-256 pins, and mismatched Apple Team ID pins all fail closed.
                let empty_pin_denied = verify_peer_socket_confinement(fd, &[]).is_err();
                let wrong_sha_denied = verify_peer_socket_confinement(
                    fd,
                    &[PeerIdentityPin::PathAndSha256 {
                        path: self_exe.clone(),
                        sha256_hex: "0".repeat(64),
                    }],
                )
                .is_err();
                let wrong_team_denied = verify_peer_socket_confinement(
                    fd,
                    &[PeerIdentityPin::MacTeamAndIdentifier {
                        team_id: "TEAM000000".into(),
                        signing_identifier: "dev.steery.ui.locked".into(),
                        path: None,
                    }],
                )
                .is_err();
                let unpinned_rejected = empty_pin_denied && wrong_sha_denied && wrong_team_denied;

                let ipc_res = run_live_audit_ipc(fd, &self_exe);
                let external_ok = child.confinement.network_blocked_by_kernel
                    && child.confinement.confinement_verified;
                let peer_id_ok = child.confinement.peer_identity_verified;
                let mut detail = child.confinement.detail.clone();
                let _status = child.wait();
                match ipc_res {
                    Ok((ping_ok, ro_ok, write_denied, unauth_denied)) => (
                        external_ok,
                        peer_id_ok,
                        unpinned_rejected,
                        detail,
                        ping_ok,
                        ro_ok,
                        write_denied,
                        unauth_denied,
                    ),
                    Err(err) => {
                        detail = format!("{detail}; ipc error: {err}");
                        (
                            external_ok,
                            peer_id_ok,
                            unpinned_rejected,
                            detail,
                            false,
                            false,
                            false,
                            false,
                        )
                    }
                }
            }
            Err(err) => (
                false,
                false,
                false,
                format!("live kernel confinement unavailable or failed: {err}"),
                false,
                false,
                false,
                false,
            ),
        };

        let all_ok = external_ok
            && peer_id_ok
            && partial_sandbox_rejected
            && home_subpath_rejected
            && non_hardened_runtime_rejected
            && app_bundle_verified
            && unpinned_rejected
            && ping_ok
            && ro_ok
            && write_denied
            && unauth_denied
            && open_url_spoofed_ok
            && scrub_ok
            && bpf_ok
            && landlock_ok
            && ffi_ok;

        let report = LiveAuditReport {
            platform: std::env::consts::OS,
            external_kernel_confinement: external_ok,
            peer_identity_verified: peer_id_ok,
            partial_sandbox_impersonation_rejected: partial_sandbox_rejected,
            home_subpath_bypass_rejected: home_subpath_rejected,
            non_hardened_runtime_peer_rejected: non_hardened_runtime_rejected,
            app_bundle_peer_verified: app_bundle_verified,
            unpinned_confined_peer_rejected: unpinned_rejected,
            confinement_detail: detail,
            ping_roundtrip_ok: ping_ok,
            scm_rights_readonly_fd_ok: ro_ok,
            scm_rights_write_denied: write_denied,
            unauthorized_op_denied: unauth_denied,
            open_url_spoofed_source_denied: open_url_spoofed_ok,
            camelcase_secret_scrub_verified: scrub_ok,
            linux_bpf_vm_verified: bpf_ok,
            linux_landlock_abi_verified: landlock_ok,
            ffi_bridge_verified: ffi_ok,
            linux_x86_64_bpf_insns: x86_insns,
            linux_aarch64_bpf_insns: arm_insns,
            verdict: if all_ok { "VERIFIED" } else { "FAILED" },
        };
        emit_live_audit_report(&report, as_json);
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let report = LiveAuditReport {
            platform: std::env::consts::OS,
            external_kernel_confinement: false,
            peer_identity_verified: false,
            partial_sandbox_impersonation_rejected: false,
            home_subpath_bypass_rejected: false,
            non_hardened_runtime_peer_rejected: false,
            app_bundle_peer_verified: false,
            unpinned_confined_peer_rejected: false,
            confinement_detail: "live kernel confinement audit unsupported on this platform".into(),
            ping_roundtrip_ok: false,
            scm_rights_readonly_fd_ok: false,
            scm_rights_write_denied: false,
            unauthorized_op_denied: false,
            open_url_spoofed_source_denied: open_url_spoofed_ok,
            camelcase_secret_scrub_verified: scrub_ok,
            linux_bpf_vm_verified: bpf_ok,
            linux_landlock_abi_verified: landlock_ok,
            ffi_bridge_verified: ffi_ok,
            linux_x86_64_bpf_insns: x86_insns,
            linux_aarch64_bpf_insns: arm_insns,
            verdict: "FAILED",
        };
        emit_live_audit_report(&report, as_json);
    }
}

#[derive(Debug, Serialize)]
struct EgressAuditReport {
    mode: &'static str,
    hosted_judge_blocked_error: &'static str,
    drafts_missing_byok_blocked: bool,
    drafts_missing_default_budget_enforced: bool,
    sealed_without_root_denied: bool,
    read_only_unknown_keys_denied_ops: usize,
    read_only_unknown_keys_all_denied: bool,
    plain_field_caps_enforced: bool,
    hosted_judge_wire_bytes: usize,
    outside_workspace_blocked: bool,
    operator_plain_blocked: bool,
    sealed_fields_count: usize,
    sealed_roundtrip_decrypted_ok: bool,
    loopback_wire_frames: usize,
    loopback_wire_bytes: usize,
    canary_plaintext_hits_on_wire: usize,
    secret_token_hits_on_wire: usize,
    response_secret_scrub_ok: bool,
    legacy_secrets_put_rejected: bool,
    unsigned_card_answer_rejected: bool,
    card_answer_crypto_and_sealing_enforced: bool,
    blob_id_dot_rejected: bool,
    http_100_continue_skipped: bool,
    binary_pin_tamper_rejected: bool,
    harness_env_isolated: bool,
    cleartext_non_loopback_http_rejected: bool,
    curl_config_backslash_escaped: bool,
    http_response_stream_cap_enforced: bool,
    per_op_plain_fields_tightened: bool,
    sealed_field_keys_and_count_enforced: bool,
    card_answer_payload_sig_and_files_capped: bool,
    egress_log_path: Option<String>,
    verdict: &'static str,
}

fn read_http_request_bytes(mut stream: TcpStream) -> Option<(String, Vec<u8>)> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut header_bytes = Vec::new();
    let mut request_line = String::new();
    let mut content_length = 0usize;

    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).ok()?;
        if n == 0 {
            break;
        }
        if request_line.is_empty() {
            request_line = line.trim().to_string();
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = v.trim().parse().unwrap_or(0);
        }
        header_bytes.extend_from_slice(line.as_bytes());
        if line == "\r\n" || line == "\n" {
            break;
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).ok()?;
    }
    let _ =
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
    let _ = stream.flush();

    let mut raw = header_bytes;
    raw.extend_from_slice(&body);
    Some((request_line, raw))
}

fn run_egress_audit(egress_log: Option<PathBuf>, canary_override: Option<String>, as_json: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local loopback capture sink");
    let sink_addr = listener.local_addr().expect("sink local_addr");

    let sink_handle = std::thread::spawn(move || {
        let mut captured: Vec<(String, Vec<u8>)> = Vec::new();
        for stream in listener.incoming().flatten() {
            let Some((req_line, raw)) = read_http_request_bytes(stream) else {
                continue;
            };
            if req_line.starts_with("GET /__audit_done") {
                break;
            }
            captured.push((req_line, raw));
        }
        captured
    });

    let mut root_bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut root_bytes);
    let root = RootKey::from_bytes(root_bytes);
    let workspace_id = Uuid::now_v7();
    let epoch = 7u64;
    let now = now_unix();

    let canary = canary_override.unwrap_or_else(|| format!("STEERY_CANARY_{}", Uuid::now_v7()));
    let secret_token = format!("sk-steery-canary-token-{}", Uuid::now_v7());

    let mut router = GuardRouter::new(
        GuardMode::StrictByok,
        format!("http://{sink_addr}/mcp"),
        std::env::current_exe()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
    );

    // 1. Hosted-judge calls (both DraftsImprove and DraftsMissing) MUST fail closed in Strict/BYOK
    //    with ByokBlocksHostedJudge (0 wire bytes), and DraftsMissing MUST enforce PlainJudgeBudget in Default.
    let mut judge_args = serde_json::Map::new();
    judge_args.insert("name".into(), serde_json::json!("canary-draft"));
    judge_args.insert("text".into(), serde_json::json!(canary.clone()));
    let judge_improve_blocked = matches!(
        router.prepare_catalog_egress(
            TargetRole::MacUi,
            1,
            NetCatalogCall {
                op_id: CatalogOpId::DraftsImprove,
                workspace_id: Some(workspace_id),
                arguments: judge_args.clone(),
                attachment_ids: vec![],
                secret_handles: vec![],
            },
            Some((&root, epoch)),
            now,
        ),
        Err(IpcEnvelope {
            payload: EnvelopePayload::Error { ref body, .. },
            ..
        }) if body.code == ErrorCode::ByokBlocksHostedJudge
    );
    let drafts_missing_byok_blocked = matches!(
        router.prepare_catalog_egress(
            TargetRole::MacUi,
            101,
            NetCatalogCall {
                op_id: CatalogOpId::DraftsMissing,
                workspace_id: Some(workspace_id),
                arguments: judge_args,
                attachment_ids: vec![],
                secret_handles: vec![],
            },
            Some((&root, epoch)),
            now,
        ),
        Err(IpcEnvelope {
            payload: EnvelopePayload::Error { ref body, .. },
            ..
        }) if body.code == ErrorCode::ByokBlocksHostedJudge
    );
    let hosted_judge_blocked = judge_improve_blocked && drafts_missing_byok_blocked;

    let mut default_router = GuardRouter::new(
        GuardMode::Default,
        format!("http://{sink_addr}/mcp"),
        std::env::current_exe()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
    );
    let mut oversized_draft_args = serde_json::Map::new();
    oversized_draft_args.insert("name".into(), serde_json::json!("canary-draft"));
    oversized_draft_args.insert(
        "text".into(),
        serde_json::json!("p".repeat(PlainJudgeBudget::DEFAULT_MAX_BYTES_PER_HOUR + 1)),
    );
    let drafts_missing_default_budget_enforced = matches!(
        default_router.prepare_catalog_egress(
            TargetRole::MacUi,
            102,
            NetCatalogCall {
                op_id: CatalogOpId::DraftsMissing,
                workspace_id: Some(workspace_id),
                arguments: oversized_draft_args,
                attachment_ids: vec![],
                secret_handles: vec![],
            },
            Some((&root, epoch)),
            now,
        ),
        Err(IpcEnvelope {
            payload: EnvelopePayload::Error { ref body, .. },
            ..
        }) if body.code == ErrorCode::QuotaExceeded
    );

    // 1b. WorkspaceSealed and MemberSealed ops MUST fail closed with PolicyDenied when root is None
    //     (both directly on prepare_catalog_egress and via live GuardRouter::handle).
    let mut unkeyed_card_args = serde_json::Map::new();
    unkeyed_card_args.insert("title".into(), serde_json::json!("unkeyed"));
    unkeyed_card_args.insert("body".into(), serde_json::json!(canary.clone()));
    let sealed_prepare_no_root_denied = matches!(
        router.prepare_catalog_egress(
            TargetRole::RustEngine,
            103,
            NetCatalogCall {
                op_id: CatalogOpId::CardsPut,
                workspace_id: Some(workspace_id),
                arguments: unkeyed_card_args.clone(),
                attachment_ids: vec![],
                secret_handles: vec![],
            },
            None,
            now,
        ),
        Err(IpcEnvelope {
            payload: EnvelopePayload::Error { ref body, .. },
            ..
        }) if body.code == ErrorCode::PolicyDenied
    );
    let (handle_no_root_res, _) = router.handle(
        TargetRole::RustEngine,
        IpcEnvelope {
            v: PROTOCOL_VERSION,
            id: 104,
            kind: FrameKind::Req,
            deadline_ms: Some(2000),
            payload: EnvelopePayload::Message(GuardMessage::NetCatalogCall(NetCatalogCall {
                op_id: CatalogOpId::CardsPut,
                workspace_id: Some(workspace_id),
                arguments: unkeyed_card_args,
                attachment_ids: vec![],
                secret_handles: vec![],
            })),
        },
        now,
    );
    let sealed_handle_no_root_denied = matches!(
        handle_no_root_res.payload,
        EnvelopePayload::Error { ref body, .. } if body.code == ErrorCode::PolicyDenied
    );
    let mut unkeyed_draft_args = serde_json::Map::new();
    unkeyed_draft_args.insert("name".into(), serde_json::json!("canary-draft"));
    unkeyed_draft_args.insert("text".into(), serde_json::json!(canary.clone()));
    let member_sealed_no_root_denied = matches!(
        default_router.prepare_catalog_egress(
            TargetRole::MacUi,
            105,
            NetCatalogCall {
                op_id: CatalogOpId::DraftsMissing,
                workspace_id: Some(workspace_id),
                arguments: unkeyed_draft_args,
                attachment_ids: vec![],
                secret_handles: vec![],
            },
            None,
            now,
        ),
        Err(IpcEnvelope {
            payload: EnvelopePayload::Error { ref body, .. },
            ..
        }) if body.code == ErrorCode::PolicyDenied
    );
    let sealed_without_root_denied = sealed_prepare_no_root_denied
        && sealed_handle_no_root_denied
        && member_sealed_no_root_denied;

    // 1c. Every ReadOnlyMetadata op (all 30) MUST reject unlisted keys with SchemaViolation,
    //     while permitting bounded allowlisted metadata keys.
    let mut read_only_total = 0usize;
    let mut read_only_unknown_keys_denied_ops = 0usize;
    for (idx, &op_id) in CatalogOpId::ALL.iter().enumerate() {
        if op_id.policy().audience != AudienceClass::ReadOnlyMetadata {
            continue;
        }
        read_only_total += 1;
        let mut ro_args = serde_json::Map::new();
        ro_args.insert("id".into(), serde_json::json!("ok-id"));
        ro_args.insert("leaked_body".into(), serde_json::json!(canary.clone()));
        if matches!(
            router.prepare_catalog_egress(
                TargetRole::MacUi,
                200 + idx as u64,
                NetCatalogCall {
                    op_id,
                    workspace_id: Some(workspace_id),
                    arguments: ro_args,
                    attachment_ids: vec![],
                    secret_handles: vec![],
                },
                Some((&root, epoch)),
                now,
            ),
            Err(IpcEnvelope {
                payload: EnvelopePayload::Error { ref body, .. },
                ..
            }) if body.code == ErrorCode::SchemaViolation
        ) {
            read_only_unknown_keys_denied_ops += 1;
        }
    }
    let mut valid_ro_args = serde_json::Map::new();
    valid_ro_args.insert("limit".into(), serde_json::json!(20));
    valid_ro_args.insert("slug".into(), serde_json::json!("inbox"));
    let read_only_valid_allowed = router
        .prepare_catalog_egress(
            TargetRole::MacUi,
            299,
            NetCatalogCall {
                op_id: CatalogOpId::CardsList,
                workspace_id: Some(workspace_id),
                arguments: valid_ro_args,
                attachment_ids: vec![],
                secret_handles: vec![],
            },
            Some((&root, epoch)),
            now,
        )
        .is_ok();
    let read_only_unknown_keys_all_denied =
        read_only_total == 30 && read_only_unknown_keys_denied_ops == 30 && read_only_valid_allowed;

    // 1d. Allowlisted plain fields MUST fail closed with SchemaViolation on >256 B scalars,
    //     >32 array items, >128 B array items, or nested objects (on both sealed and read-only ops).
    let is_schema_violation = |res: Result<_, IpcEnvelope>| {
        matches!(
            res,
            Err(IpcEnvelope {
                payload: EnvelopePayload::Error { ref body, .. },
                ..
            }) if body.code == ErrorCode::SchemaViolation
        )
    };
    let mut over_scalar_sealed = serde_json::Map::new();
    over_scalar_sealed.insert(
        "title".into(),
        serde_json::json!("x".repeat(MAX_PLAIN_SCALAR_BYTES + 1)),
    );
    let cap_scalar_sealed_denied = is_schema_violation(router.prepare_catalog_egress(
        TargetRole::RustEngine,
        301,
        NetCatalogCall {
            op_id: CatalogOpId::CardsPut,
            workspace_id: Some(workspace_id),
            arguments: over_scalar_sealed,
            attachment_ids: vec![],
            secret_handles: vec![],
        },
        Some((&root, epoch)),
        now,
    ));

    let mut over_scalar_ro = serde_json::Map::new();
    over_scalar_ro.insert(
        "slug".into(),
        serde_json::json!("x".repeat(MAX_PLAIN_SCALAR_BYTES + 1)),
    );
    let cap_scalar_ro_denied = is_schema_violation(router.prepare_catalog_egress(
        TargetRole::MacUi,
        302,
        NetCatalogCall {
            op_id: CatalogOpId::CardsList,
            workspace_id: Some(workspace_id),
            arguments: over_scalar_ro,
            attachment_ids: vec![],
            secret_handles: vec![],
        },
        Some((&root, epoch)),
        now,
    ));

    let mut nested_obj_plain = serde_json::Map::new();
    nested_obj_plain.insert("proof".into(), serde_json::json!({ "leaked": canary }));
    let cap_nested_obj_denied = is_schema_violation(router.prepare_catalog_egress(
        TargetRole::RustEngine,
        303,
        NetCatalogCall {
            op_id: CatalogOpId::CardsPut,
            workspace_id: Some(workspace_id),
            arguments: nested_obj_plain,
            attachment_ids: vec![],
            secret_handles: vec![],
        },
        Some((&root, epoch)),
        now,
    ));

    let mut over_array_len = serde_json::Map::new();
    over_array_len.insert(
        "tags".into(),
        serde_json::json!(vec!["t"; MAX_PLAIN_ARRAY_ITEMS + 1]),
    );
    let cap_array_len_denied = is_schema_violation(router.prepare_catalog_egress(
        TargetRole::RustEngine,
        304,
        NetCatalogCall {
            op_id: CatalogOpId::CardsPut,
            workspace_id: Some(workspace_id),
            arguments: over_array_len,
            attachment_ids: vec![],
            secret_handles: vec![],
        },
        Some((&root, epoch)),
        now,
    ));

    let mut over_array_item = serde_json::Map::new();
    over_array_item.insert(
        "tags".into(),
        serde_json::json!(["x".repeat(MAX_PLAIN_ARRAY_ITEM_BYTES + 1)]),
    );
    let cap_array_item_denied = is_schema_violation(router.prepare_catalog_egress(
        TargetRole::RustEngine,
        305,
        NetCatalogCall {
            op_id: CatalogOpId::CardsPut,
            workspace_id: Some(workspace_id),
            arguments: over_array_item,
            attachment_ids: vec![],
            secret_handles: vec![],
        },
        Some((&root, epoch)),
        now,
    ));

    let mut nested_array_obj = serde_json::Map::new();
    nested_array_obj.insert("tags".into(), serde_json::json!([{ "leaked": canary }]));
    let cap_array_nested_denied = is_schema_violation(router.prepare_catalog_egress(
        TargetRole::RustEngine,
        306,
        NetCatalogCall {
            op_id: CatalogOpId::CardsPut,
            workspace_id: Some(workspace_id),
            arguments: nested_array_obj,
            attachment_ids: vec![],
            secret_handles: vec![],
        },
        Some((&root, epoch)),
        now,
    ));

    let plain_field_caps_enforced = cap_scalar_sealed_denied
        && cap_scalar_ro_denied
        && cap_nested_obj_denied
        && cap_array_len_denied
        && cap_array_item_denied
        && cap_array_nested_denied;

    // 2. Outside-workspace and operator-plain ops MUST fail closed without interactive Guard sheets.
    let mut outside_args = serde_json::Map::new();
    outside_args.insert("slug".into(), serde_json::json!("canary-page"));
    outside_args.insert("body".into(), serde_json::json!(canary.clone()));
    let outside_blocked = matches!(
        router.prepare_catalog_egress(
            TargetRole::MacUi,
            2,
            NetCatalogCall {
                op_id: CatalogOpId::PagesPut,
                workspace_id: Some(workspace_id),
                arguments: outside_args,
                attachment_ids: vec![],
                secret_handles: vec![],
            },
            Some((&root, epoch)),
            now,
        ),
        Err(IpcEnvelope {
            payload: EnvelopePayload::Error { ref body, .. },
            ..
        }) if body.code == ErrorCode::PolicyDenied
    );

    let mut bug_args = serde_json::Map::new();
    bug_args.insert("title".into(), serde_json::json!("canary-bug"));
    bug_args.insert("body".into(), serde_json::json!(canary.clone()));
    let operator_plain_blocked = matches!(
        router.prepare_catalog_egress(
            TargetRole::MacUi,
            3,
            NetCatalogCall {
                op_id: CatalogOpId::BugsPut,
                workspace_id: Some(workspace_id),
                arguments: bug_args,
                attachment_ids: vec![],
                secret_handles: vec![],
            },
            Some((&root, epoch)),
            now,
        ),
        Err(IpcEnvelope {
            payload: EnvelopePayload::Error { ref body, .. },
            ..
        }) if body.code == ErrorCode::PolicyDenied
    );

    // 3. WorkspaceSealed op with unknown/content fields + opaque secret_handle MUST resolve the
    //    secret inside Guard RAM, seal every non-allowlisted field, and send via real HTTP dispatch.
    let secret_handle = router.egress.secrets.store(secret_token.clone(), now, 300);
    let mut card_args = serde_json::Map::new();
    card_args.insert("id".into(), serde_json::json!(Uuid::now_v7().to_string()));
    card_args.insert("title".into(), serde_json::json!("Safe metadata title"));
    card_args.insert("tags".into(), serde_json::json!(["security", "egress"]));
    card_args.insert("body".into(), serde_json::json!(canary.clone()));
    card_args.insert(
        "secret_note".into(),
        serde_json::json!({ "$guard_secret_handle": secret_handle.to_string() }),
    );
    card_args.insert(
        "custom_unlisted_field".into(),
        serde_json::json!(format!("{canary}:unlisted")),
    );
    router.egress.upstream_base_url = Some(format!("http://{sink_addr}"));
    router.egress.active_root_key = Some((root.clone(), epoch));
    let (live_res, _) = router.handle(
        TargetRole::RustEngine,
        IpcEnvelope {
            v: PROTOCOL_VERSION,
            id: 4,
            kind: FrameKind::Req,
            deadline_ms: Some(5000),
            payload: EnvelopePayload::Message(GuardMessage::NetCatalogCall(NetCatalogCall {
                op_id: CatalogOpId::CardsPut,
                workspace_id: Some(workspace_id),
                arguments: card_args,
                attachment_ids: vec![],
                secret_handles: vec![secret_handle],
            })),
        },
        now,
    );
    let sealed_field_count = match live_res.payload {
        EnvelopePayload::Response { ref op, ref body } if op == "net.catalog_call" => {
            body.get("sealed_field_count")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize
        }
        _ => 0,
    };

    // Signal sink thread to exit cleanly after capturing all frames.
    if let Ok(mut done_conn) = TcpStream::connect(sink_addr) {
        let _ = done_conn.write_all(
            b"GET /__audit_done HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        );
        let _ = done_conn.flush();
    }
    let captured_frames = sink_handle.join().expect("join loopback sink thread");

    // 4. Inspect EVERY raw wire byte captured by the loopback sink.
    let mut total_wire_bytes = 0usize;
    let mut hosted_judge_wire_bytes = 0usize;
    let mut canary_hits = 0usize;
    let mut secret_hits = 0usize;
    let mut roundtrip_decrypted_ok = false;

    for (req_line, raw) in &captured_frames {
        total_wire_bytes += raw.len();
        if req_line.contains("drafts") || req_line.contains("judge") {
            hosted_judge_wire_bytes += raw.len();
        }
        let raw_text = String::from_utf8_lossy(raw);
        canary_hits += raw_text.matches(&canary).count();
        secret_hits += raw_text.matches(&secret_token).count();

        // Parse the transmitted HTTP body and prove canonical steery:zk:v2 TrustEnvelope
        // AES-256-GCM round-trip decryption recovers both the exact canary AND the resolved secret.
        if let Some((_, body_str)) = raw_text.split_once("\r\n\r\n")
            && let Ok(parsed) = serde_json::from_str::<serde_json::Value>(body_str)
            && let Some(env_val) = parsed["body"]["envelope"].as_object()
            && parsed["body"][ZK_RESOURCE_MARKER] == TRUST_ENVELOPE_V2
            && let Ok(env) = serde_json::from_value::<TrustEnvelope<serde_json::Value>>(
                serde_json::Value::Object(env_val.clone()),
            )
            && let Ok(plain_bytes) = open_workspace_envelope(
                &env,
                &root,
                workspace_id,
                epoch,
                "guard_field:cards.put:body",
            )
            && let Ok(plain_val) = serde_json::from_slice::<serde_json::Value>(&plain_bytes)
            && let Some(sec_env_val) = parsed["secret_note"]["envelope"].as_object()
            && parsed["secret_note"][ZK_RESOURCE_MARKER] == TRUST_ENVELOPE_V2
            && let Ok(sec_env) = serde_json::from_value::<TrustEnvelope<serde_json::Value>>(
                serde_json::Value::Object(sec_env_val.clone()),
            )
            && let Ok(sec_bytes) = open_workspace_envelope(
                &sec_env,
                &root,
                workspace_id,
                epoch,
                "guard_field:cards.put:secret_note",
            )
            && let Ok(sec_val) = serde_json::from_slice::<serde_json::Value>(&sec_bytes)
        {
            let text_roundtrip =
                seal_workspace_text(&root, workspace_id, epoch, "", "log_line", &canary)
                    .ok()
                    .and_then(|sealed| {
                        open_workspace_text(&sealed, &root, workspace_id, epoch, "log_line").ok()
                    })
                    .is_some_and(|opened| opened.as_str() == canary);
            roundtrip_decrypted_ok = plain_val == serde_json::json!(canary)
                && sec_val == serde_json::json!(secret_token)
                && text_roundtrip;
        }
    }

    // 5. Verify upstream response secret scrubbing strips synthetic token before Locked Box delivery.
    let mut upstream_res = serde_json::json!({
        "ok": true,
        "accessToken": secret_token.clone(),
        "apiKey": secret_token.clone(),
        "refreshToken": secret_token.clone(),
    });
    let mut scrubbed_count = 0usize;
    scrub_response_secrets(&mut upstream_res, &mut |_raw| {
        scrubbed_count += 1;
        Uuid::now_v7()
    });
    let scrubbed_wire = serde_json::to_string(&upstream_res).unwrap_or_default();
    let response_secret_scrub_ok = scrubbed_count == 3 && !scrubbed_wire.contains(&secret_token);

    // 6. Verify nonexistent `secrets.put` is rejected while canonical `trust_secret_vars.put`
    //    seals `envelope`, unsigned `cards.answer` fails closed, `.` is rejected in blob_id,
    //    blob read path targets `/v1/artifacts/{ws}/{id}`, and HTTP/1.1 100 Continue is skipped.
    let legacy_secrets_put_rejected =
        serde_json::from_str::<CatalogOpId>("\"secrets.put\"").is_err() && {
            let h = router.egress.secrets.store(secret_token.clone(), now, 300);
            let mut args = serde_json::Map::new();
            args.insert("name".into(), serde_json::json!("AI_CHECK_KEY"));
            args.insert("tier".into(), serde_json::json!("workspace"));
            args.insert(
                "allowed_hosts".into(),
                serde_json::json!(["ai-gateway.vercel.sh"]),
            );
            args.insert(
                "envelope".into(),
                serde_json::json!({ "value": { "$guard_secret_handle": h.to_string() } }),
            );
            router
                .prepare_catalog_egress(
                    TargetRole::MacUi,
                    401,
                    NetCatalogCall {
                        op_id: CatalogOpId::TrustSecretVarsPut,
                        workspace_id: Some(workspace_id),
                        arguments: args,
                        attachment_ids: vec![],
                        secret_handles: vec![h],
                    },
                    Some((&root, epoch)),
                    now,
                )
                .is_ok_and(|p| p.op == "trust_secret_vars.put" && p.sealed_field_count == 1)
        };

    let unsigned_card_answer_rejected = {
        let mut unsigned = serde_json::Map::new();
        unsigned.insert("values".into(), serde_json::json!({ "ok": true }));
        unsigned.insert("button_id".into(), serde_json::json!("approve"));
        matches!(
            router.egress.prepare_card_answer_egress(
                402,
                workspace_id,
                Uuid::now_v7(),
                unsigned,
                &[],
                Some((&root, epoch)),
                None,
                now,
            ),
            Err(IpcEnvelope {
                payload: EnvelopePayload::Error { ref body, .. },
                ..
            }) if body.code == ErrorCode::PolicyDenied
        )
    };

    let (card_answer_core_ok, card_answer_keys_ok, card_answer_payload_sig_and_files_capped) =
        verify_card_answer_egress_hardening(
            workspace_id,
            &root,
            epoch,
            &canary,
            &secret_token,
            now,
        );
    let card_answer_crypto_and_sealing_enforced =
        card_answer_core_ok && card_answer_keys_ok && card_answer_payload_sig_and_files_capped;

    let catalog_keys_and_count_ok = {
        let long_key = format!(
            "{canary}_{}",
            "k".repeat(4114usize.saturating_sub(canary.len() + 1))
        );
        let mut long_key_args = serde_json::Map::new();
        long_key_args.insert(long_key, serde_json::json!("v"));
        let long_key_rejected = is_schema_violation(router.prepare_catalog_egress(
            TargetRole::MacUi,
            403,
            NetCatalogCall {
                op_id: CatalogOpId::ChatsReply,
                workspace_id: Some(workspace_id),
                arguments: long_key_args,
                attachment_ids: vec![],
                secret_handles: vec![],
            },
            Some((&root, epoch)),
            now,
        ));

        let bad_keys = [
            "",
            ".",
            "..",
            "bad key",
            "bad:key",
            "bad\nkey",
            "$steery_zk",
            "café",
        ];
        let bad_keys_rejected = bad_keys.iter().enumerate().all(|(i, bad)| {
            let mut m = serde_json::Map::new();
            m.insert((*bad).to_string(), serde_json::json!("v"));
            is_schema_violation(router.prepare_catalog_egress(
                TargetRole::MacUi,
                410 + i as u64,
                NetCatalogCall {
                    op_id: CatalogOpId::ChatsReply,
                    workspace_id: Some(workspace_id),
                    arguments: m,
                    attachment_ids: vec![],
                    secret_handles: vec![],
                },
                Some((&root, epoch)),
                now,
            ))
        });

        let mut too_many_args = serde_json::Map::new();
        for i in 0..=MAX_SEALED_OBJECT_KEYS {
            too_many_args.insert(format!("k_{i}"), serde_json::json!("v"));
        }
        let too_many_rejected = is_schema_violation(router.prepare_catalog_egress(
            TargetRole::MacUi,
            420,
            NetCatalogCall {
                op_id: CatalogOpId::ChatsReply,
                workspace_id: Some(workspace_id),
                arguments: too_many_args,
                attachment_ids: vec![],
                secret_handles: vec![],
            },
            Some((&root, epoch)),
            now,
        ));

        let mut max_ok_args = serde_json::Map::new();
        for i in 0..MAX_SEALED_OBJECT_KEYS {
            max_ok_args.insert(format!("k_{i}"), serde_json::json!("v"));
        }
        let max_ok_allowed = router
            .prepare_catalog_egress(
                TargetRole::MacUi,
                421,
                NetCatalogCall {
                    op_id: CatalogOpId::ChatsReply,
                    workspace_id: Some(workspace_id),
                    arguments: max_ok_args,
                    attachment_ids: vec![],
                    secret_handles: vec![],
                },
                Some((&root, epoch)),
                now,
            )
            .is_ok_and(|p| p.sealed_field_count == MAX_SEALED_OBJECT_KEYS);

        long_key_rejected && bad_keys_rejected && too_many_rejected && max_ok_allowed
    };
    let sealed_field_keys_and_count_enforced = catalog_keys_and_count_ok && card_answer_keys_ok;

    let blob_id_dot_rejected = !is_safe_blob_id(".")
        && !is_safe_blob_id("..")
        && !is_safe_blob_id(".hidden")
        && is_safe_blob_id("sha256-abcdef0123456789")
        && blob_read_path(workspace_id, "audit-blob-1")
            == format!("/v1/artifacts/{workspace_id}/audit-blob-1");

    let http_100_continue_skipped = {
        let raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
        let mut cur = std::io::Cursor::new(&raw[..]);
        matches!(
            read_http_response(&mut cur, 1024),
            Ok((200, ref body, Some(ref ct))) if body == br#"{"ok":true}"# && ct == "application/json"
        )
    };

    let binary_pin_tamper_rejected = verify_binary_pin_hardening();
    let harness_env_isolated = !router::harness_allowlisted_env().iter().any(|(k, _)| {
        k.starts_with("STEERY_")
            || k.contains("TOKEN")
            || k.contains("SECRET")
            || k.starts_with("DYLD_")
            || k.starts_with("LD_")
    });
    let cleartext_non_loopback_http_rejected = steery_guard_core::egress::http_exchange(
        "http://example.com",
        "POST",
        "/v1/ops/cards.list",
        Some(b"{}"),
        Some(&workspace_id.to_string()),
        Some(&secret_token),
        4096,
    )
    .is_err();
    let curl_config_backslash_escaped = match steery_guard_core::egress::build_curl_config(
        "https://steery.dev/v1/ops/cards.list",
        "POST",
        Some("ws\\trail"),
        Some("tok\\\"injected"),
        None,
    ) {
        Ok(cfg) => {
            cfg.contains("header = \"Steery-Workspace: ws\\\\trail\"\n")
                && cfg.contains("header = \"Authorization: Bearer tok\\\\\\\"injected\"\n")
                && steery_guard_core::egress::build_curl_config(
                    "https://steery.dev/v1/ops/cards.list",
                    "POST",
                    Some("ws\r\nEvil: 1"),
                    None,
                    None,
                )
                .is_err()
        }
        Err(_) => false,
    };
    let http_response_stream_cap_enforced = {
        let oversized_body = b"HTTP/1.1 200 OK\r\n\r\n0123456789ABCDEF0123456789";
        let mut cursor_body = std::io::Cursor::new(&oversized_body[..]);
        let body_capped = read_http_response(&mut cursor_body, 16).is_err();

        let mut huge_hdr = Vec::from(&b"HTTP/1.1 200 OK\r\nX-Pad: "[..]);
        huge_hdr.resize(70 * 1024, b'A');
        huge_hdr.extend_from_slice(b"\r\n\r\n{}");
        let mut cursor_hdr = std::io::Cursor::new(&huge_hdr[..]);
        let hdr_capped = read_http_response(&mut cursor_hdr, 4096).is_err();

        body_capped && hdr_capped
    };
    let per_op_plain_fields_tightened = {
        let forbidden_everywhere = ["host", "hosts", "server", "held_channels"];
        let six_ops = [
            CatalogOpId::BundlesPut,
            CatalogOpId::WorkspaceChannelsPut,
            CatalogOpId::TrustAccountsPut,
            CatalogOpId::WorkspaceSourcesPut,
            CatalogOpId::AccessStageSecret,
            CatalogOpId::TrustSecretVarsPut,
        ];
        let no_broad_fields = six_ops.iter().all(|op| {
            let pf = op.policy().allowed_plain_fields;
            forbidden_everywhere.iter().all(|f| !pf.contains(f))
        });
        let trust_accounts_empty = CatalogOpId::TrustAccountsPut
            .policy()
            .allowed_plain_fields
            .is_empty();
        let sources_no_label_name = {
            let pf = CatalogOpId::WorkspaceSourcesPut
                .policy()
                .allowed_plain_fields;
            !pf.contains(&"label") && !pf.contains(&"name")
        };
        let bundles_no_name = !CatalogOpId::BundlesPut
            .policy()
            .allowed_plain_fields
            .contains(&"name");
        let channels_no_name = !CatalogOpId::WorkspaceChannelsPut
            .policy()
            .allowed_plain_fields
            .contains(&"name");
        let access_no_label = !CatalogOpId::AccessStageSecret
            .policy()
            .allowed_plain_fields
            .contains(&"label");
        let secrets_no_label = !CatalogOpId::TrustSecretVarsPut
            .policy()
            .allowed_plain_fields
            .contains(&"label");
        no_broad_fields
            && trust_accounts_empty
            && sources_no_label_name
            && bundles_no_name
            && channels_no_name
            && access_no_label
            && secrets_no_label
    };

    // Optional JSONL egress log export when --egress-log or STEERY_GUARD_EGRESS_LOG is set.
    let logged_path = if let Some(path) = egress_log {
        let mut lines = String::new();
        for (req_line, raw) in &captured_frames {
            let entry = serde_json::json!({
                "request": req_line,
                "wire_bytes": raw.len(),
                "sha256": hex::encode(Sha256::digest(raw)),
                "canary_hits": String::from_utf8_lossy(raw).matches(&canary).count(),
                "secret_hits": String::from_utf8_lossy(raw).matches(&secret_token).count(),
            });
            lines.push_str(&serde_json::to_string(&entry).unwrap());
            lines.push('\n');
        }
        std::fs::write(&path, lines).expect("write STEERY_GUARD_EGRESS_LOG");
        Some(path.to_string_lossy().into_owned())
    } else {
        None
    };

    let all_ok = hosted_judge_blocked
        && drafts_missing_byok_blocked
        && drafts_missing_default_budget_enforced
        && sealed_without_root_denied
        && read_only_unknown_keys_all_denied
        && plain_field_caps_enforced
        && hosted_judge_wire_bytes == 0
        && outside_blocked
        && operator_plain_blocked
        && sealed_field_count == 3
        && roundtrip_decrypted_ok
        && captured_frames.len() == 1
        && total_wire_bytes > 0
        && canary_hits == 0
        && secret_hits == 0
        && response_secret_scrub_ok
        && legacy_secrets_put_rejected
        && unsigned_card_answer_rejected
        && card_answer_crypto_and_sealing_enforced
        && blob_id_dot_rejected
        && http_100_continue_skipped
        && binary_pin_tamper_rejected
        && harness_env_isolated
        && cleartext_non_loopback_http_rejected
        && curl_config_backslash_escaped
        && http_response_stream_cap_enforced
        && per_op_plain_fields_tightened
        && sealed_field_keys_and_count_enforced
        && card_answer_payload_sig_and_files_capped;

    let report = EgressAuditReport {
        mode: "strict_byok",
        hosted_judge_blocked_error: if hosted_judge_blocked {
            "ByokBlocksHostedJudge"
        } else {
            "NOT_BLOCKED"
        },
        drafts_missing_byok_blocked,
        drafts_missing_default_budget_enforced,
        sealed_without_root_denied,
        read_only_unknown_keys_denied_ops,
        read_only_unknown_keys_all_denied,
        plain_field_caps_enforced,
        hosted_judge_wire_bytes,
        outside_workspace_blocked: outside_blocked,
        operator_plain_blocked,
        sealed_fields_count: sealed_field_count,
        sealed_roundtrip_decrypted_ok: roundtrip_decrypted_ok,
        loopback_wire_frames: captured_frames.len(),
        loopback_wire_bytes: total_wire_bytes,
        canary_plaintext_hits_on_wire: canary_hits,
        secret_token_hits_on_wire: secret_hits,
        response_secret_scrub_ok,
        legacy_secrets_put_rejected,
        unsigned_card_answer_rejected,
        card_answer_crypto_and_sealing_enforced,
        blob_id_dot_rejected,
        http_100_continue_skipped,
        binary_pin_tamper_rejected,
        harness_env_isolated,
        cleartext_non_loopback_http_rejected,
        curl_config_backslash_escaped,
        http_response_stream_cap_enforced,
        per_op_plain_fields_tightened,
        sealed_field_keys_and_count_enforced,
        card_answer_payload_sig_and_files_capped,
        egress_log_path: logged_path,
        verdict: if all_ok { "VERIFIED" } else { "FAILED" },
    };

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        println!("{report:?}");
    }
    if !all_ok {
        std::process::exit(1);
    }
}

fn verify_card_answer_egress_hardening(
    workspace_id: Uuid,
    root: &RootKey,
    epoch: u64,
    canary: &str,
    secret_token: &str,
    now: u64,
) -> (bool, bool, bool) {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use p256::ecdsa::{Signature, SigningKey, signature::Signer, signature::Verifier};
    use steery_guard_core::chain::{ChainEntry, Envelope, Key, Level, Timestamp, VerifiedChain};
    use steery_guard_core::crypto::{
        TRUST_ENVELOPE_V2, TrustEnvelope, ZK_RESOURCE_MARKER, open_workspace_envelope,
        seal_workspace_envelope,
    };
    use steery_guard_core::egress::{
        CardAnswerBody, CardAnswerFile, CardResponseBody, CardResponseEnvelope, CardResponseLevel,
        CardResponseSignature, CardResponseStance, GuardEgressGate, SealCardAnswerRequest,
        canonical_sha256,
    };

    let card_id = Uuid::now_v7();
    let signer_id = Uuid::now_v7();
    let member_id = Uuid::now_v7();

    let trusted_sk = SigningKey::from_slice(&[0x33u8; 32]).expect("valid trusted P-256 key");
    let trusted_vk = *trusted_sk.verifying_key();
    let trusted_pub_b64 = URL_SAFE_NO_PAD.encode(trusted_vk.to_sec1_point(false).as_bytes());

    let rogue_sk = SigningKey::from_slice(&[0x44u8; 32]).expect("valid rogue P-256 key");
    let rogue_vk = *rogue_sk.verifying_key();
    let rogue_pub_b64 = URL_SAFE_NO_PAD.encode(rogue_vk.to_sec1_point(false).as_bytes());

    // Build a real canonical steery.trust.v1 VerifiedChain authorizing trusted_vk at Member level.
    let mut genesis = Envelope::new(
        ChainEntry::Genesis {
            workspace: workspace_id,
            creator: member_id,
            keys: vec![Key {
                signer: signer_id,
                key: trusted_pub_b64.clone(),
                level: Level::Member,
                seal: None,
                label: Some("member-hw-1".into()),
            }],
        },
        Level::Member,
        String::new(),
        Timestamp::now(),
        Uuid::now_v7(),
    );
    genesis.sign(&trusted_sk);
    let verified_chain =
        VerifiedChain::verify(&[genesis], workspace_id, None, None).expect("genesis verifies");
    let chain_head = verified_chain.head_hash.clone();

    let mut gate = GuardEgressGate::new(GuardMode::StrictByok);
    gate.set_root_key(root.clone(), epoch);
    gate.set_verified_chain(verified_chain);
    gate.set_trusted_signer_key(Some(trusted_vk));

    // 1. Exact PoC: forged string signature + object in_thread + plaintext answer -> MUST reject.
    let mut forged_str_sig = serde_json::Map::new();
    forged_str_sig.insert("id".into(), serde_json::json!(card_id));
    forged_str_sig.insert("in_thread".into(), serde_json::json!({ "exfil": canary }));
    forged_str_sig.insert(
        "response".into(),
        serde_json::json!({
            "answer": { "exfil": canary },
            "signature": "forged-nonempty-no-crypto"
        }),
    );
    let poc_forged_rejected = gate
        .prepare_card_answer_egress(
            501,
            workspace_id,
            card_id,
            forged_str_sig,
            &[],
            Some((root, epoch)),
            None,
            now,
        )
        .is_err();

    // 2. Bogus array signatures: ["x"] or [null] -> MUST reject.
    let mut forged_arr_sig = serde_json::Map::new();
    forged_arr_sig.insert("id".into(), serde_json::json!(card_id));
    forged_arr_sig.insert(
        "response".into(),
        serde_json::json!({
            "answer": { "values": {} },
            "signatures": ["x"]
        }),
    );
    let bogus_array_rejected = gate
        .prepare_card_answer_egress(
            502,
            workspace_id,
            card_id,
            forged_arr_sig,
            &[],
            Some((root, epoch)),
            None,
            now,
        )
        .is_err();

    // 3. Positive Stage-1 sealing -> real P-256 sign -> Stage-3 verification with secret_handle + canary.
    let handle = gate.secrets.store(secret_token.to_string(), now, 300);
    let mut raw_values = serde_json::Map::new();
    raw_values.insert("reply".into(), serde_json::json!(canary));
    raw_values.insert(
        "api_secret".into(),
        serde_json::json!({ "$guard_secret_handle": handle.to_string() }),
    );
    let content_sha256 = hex::encode(Sha256::digest(b"card-content-audit"));
    let at = "2026-12-30T10:00:00Z".to_string();
    let sealed_stage = match gate.seal_card_answer_for_signing(
        503,
        SealCardAnswerRequest {
            workspace_id,
            card_id,
            signer_id,
            public_key: trusted_pub_b64.clone(),
            level: CardResponseLevel::Member,
            chain_head: chain_head.clone(),
            at: at.clone(),
            content_sha256: content_sha256.clone(),
            stance: CardResponseStance::Neutral,
            action_hash: None,
            values: raw_values,
            payload: None,
            secret_handles: vec![handle],
        },
        Some((root, epoch)),
        None,
        now,
    ) {
        Ok(p) => p,
        Err(_) => return (false, false, false),
    };

    let real_sig: Signature = trusted_sk.sign(sealed_stage.signing_message.as_bytes());
    let real_sig_b64 = URL_SAFE_NO_PAD.encode(real_sig.to_der().as_bytes());
    let mut signed_env = sealed_stage.envelope.clone();
    signed_env.signatures.push(CardResponseSignature {
        key: trusted_pub_b64.clone(),
        signature: real_sig_b64.clone(),
    });

    let valid_payload_map = || -> serde_json::Map<String, serde_json::Value> {
        let mut m = serde_json::Map::new();
        m.insert("id".into(), serde_json::json!(card_id));
        m.insert("in_thread".into(), serde_json::json!(true));
        m.insert(
            "response".into(),
            serde_json::json!({
                "answer": sealed_stage.answer,
                "envelope": signed_env,
            }),
        );
        m
    };

    let valid_prepared = match gate.prepare_card_answer_egress(
        504,
        workspace_id,
        card_id,
        valid_payload_map(),
        &[],
        Some((root, epoch)),
        None,
        now,
    ) {
        Ok(p) => p,
        Err(_) => return (false, false, false),
    };

    let wire_json = serde_json::to_string(&valid_prepared.arguments).unwrap_or_default();
    let zero_plaintext_on_wire = !wire_json.contains(canary)
        && !wire_json.contains(secret_token)
        && valid_prepared.sealed_field_count == 2
        && valid_prepared.arguments.get("in_thread") == Some(&serde_json::json!(true));

    // Independently verify the wire signature is NOT mutated and the sealed secret opens cleanly.
    let wire_sig_intact = {
        let env_json = &valid_prepared.arguments["response"]["envelope"];
        let env_parsed: CardResponseEnvelope =
            serde_json::from_value(env_json.clone()).expect("wire envelope parses");
        let msg = env_parsed
            .signing_message(&trusted_pub_b64)
            .expect("wire message rebuilds");
        let der = URL_SAFE_NO_PAD
            .decode(env_parsed.signatures[0].signature.as_bytes())
            .expect("wire sig decodes");
        let sig = Signature::from_der(&der).expect("wire DER parses");
        trusted_vk.verify(msg.as_bytes(), &sig).is_ok()
    };
    let wire_secret_roundtrip = {
        let env_val =
            &valid_prepared.arguments["response"]["answer"]["values"]["api_secret"]["envelope"];
        serde_json::from_value::<TrustEnvelope<serde_json::Value>>(env_val.clone())
            .ok()
            .and_then(|e| {
                open_workspace_envelope(
                    &e,
                    root,
                    workspace_id,
                    epoch,
                    "guard_field:cards.answer:api_secret",
                )
                .ok()
            })
            .and_then(|pt| serde_json::from_slice::<String>(&pt).ok())
            .is_some_and(|s| s == secret_token)
    };

    // 4. Non-boolean `in_thread` on an otherwise valid signed payload -> MUST reject.
    let mut bad_in_thread = valid_payload_map();
    bad_in_thread.insert("in_thread".into(), serde_json::json!({ "exfil": canary }));
    let non_bool_in_thread_rejected = gate
        .prepare_card_answer_egress(
            505,
            workspace_id,
            card_id,
            bad_in_thread,
            &[],
            Some((root, epoch)),
            None,
            now,
        )
        .is_err();

    // 5. Extra unknown top-level field -> MUST reject.
    let mut extra_field = valid_payload_map();
    extra_field.insert("exfil_extra".into(), serde_json::json!(canary));
    let extra_field_rejected = gate
        .prepare_card_answer_egress(
            506,
            workspace_id,
            card_id,
            extra_field,
            &[],
            Some((root, epoch)),
            None,
            now,
        )
        .is_err();

    // 6. Wrong card_id or wrong workspace_id binding -> MUST reject.
    let wrong_card_rejected = gate
        .prepare_card_answer_egress(
            507,
            workspace_id,
            Uuid::now_v7(),
            valid_payload_map(),
            &[],
            Some((root, epoch)),
            None,
            now,
        )
        .is_err();
    let wrong_ws_rejected = gate
        .prepare_card_answer_egress(
            508,
            Uuid::now_v7(),
            card_id,
            valid_payload_map(),
            &[],
            Some((root, epoch)),
            None,
            now,
        )
        .is_err();

    // 7. Missing RootKey -> MUST reject even with a real signature.
    let no_root_rejected = gate
        .prepare_card_answer_egress(
            509,
            workspace_id,
            card_id,
            valid_payload_map(),
            &[],
            None,
            None,
            now,
        )
        .is_err();

    // 8. Real trusted signature over UNSEALED plaintext answer -> MUST reject.
    let unsealed_answer = CardAnswerBody {
        values: {
            let mut m = serde_json::Map::new();
            m.insert("reply".into(), serde_json::json!(canary));
            m
        },
        payload: None,
        files: vec![],
        payload_signature: None,
    };
    let unsealed_sha = canonical_sha256(&serde_json::to_value(&unsealed_answer).unwrap()).unwrap();
    let mut unsealed_env = CardResponseEnvelope {
        v: 1,
        kind: "card_response".into(),
        body: CardResponseBody {
            workspace: workspace_id,
            request: card_id,
            signer: signer_id,
            content_sha256: content_sha256.clone(),
            answer_sha256: unsealed_sha,
            stance: CardResponseStance::Neutral,
            action_hash: None,
        },
        level: CardResponseLevel::Member,
        chain_head: chain_head.clone(),
        at: at.clone(),
        id: Uuid::now_v7(),
        signatures: vec![],
    };
    let u_msg = unsealed_env.signing_message(&trusted_pub_b64).unwrap();
    let u_sig: Signature = trusted_sk.sign(u_msg.as_bytes());
    unsealed_env.signatures.push(CardResponseSignature {
        key: trusted_pub_b64.clone(),
        signature: URL_SAFE_NO_PAD.encode(u_sig.to_der().as_bytes()),
    });
    let mut unsealed_payload = serde_json::Map::new();
    unsealed_payload.insert("id".into(), serde_json::json!(card_id));
    unsealed_payload.insert(
        "response".into(),
        serde_json::json!({ "answer": unsealed_answer, "envelope": unsealed_env }),
    );
    let unsealed_signed_rejected = gate
        .prepare_card_answer_egress(
            510,
            workspace_id,
            card_id,
            unsealed_payload,
            &[],
            Some((root, epoch)),
            None,
            now,
        )
        .is_err();

    // 9. Valid P-256 signature from UNTRUSTED/rogue key -> MUST reject.
    let mut rogue_env = sealed_stage.envelope.clone();
    let r_msg = rogue_env.signing_message(&rogue_pub_b64).unwrap();
    let r_sig: Signature = rogue_sk.sign(r_msg.as_bytes());
    rogue_env.signatures.push(CardResponseSignature {
        key: rogue_pub_b64,
        signature: URL_SAFE_NO_PAD.encode(r_sig.to_der().as_bytes()),
    });
    let mut rogue_payload = serde_json::Map::new();
    rogue_payload.insert("id".into(), serde_json::json!(card_id));
    rogue_payload.insert(
        "response".into(),
        serde_json::json!({ "answer": sealed_stage.answer, "envelope": rogue_env }),
    );
    let rogue_key_rejected = gate
        .prepare_card_answer_egress(
            511,
            workspace_id,
            card_id,
            rogue_payload,
            &[],
            Some((root, epoch)),
            None,
            now,
        )
        .is_err();

    let sign_answer_payload = |answer: &CardAnswerBody,
                               level: CardResponseLevel|
     -> serde_json::Map<String, serde_json::Value> {
        let sha = canonical_sha256(&serde_json::to_value(answer).unwrap()).unwrap();
        let mut env = CardResponseEnvelope {
            v: 1,
            kind: "card_response".into(),
            body: CardResponseBody {
                workspace: workspace_id,
                request: card_id,
                signer: signer_id,
                content_sha256: content_sha256.clone(),
                answer_sha256: sha,
                stance: CardResponseStance::Neutral,
                action_hash: None,
            },
            level,
            chain_head: chain_head.clone(),
            at: at.clone(),
            id: Uuid::now_v7(),
            signatures: vec![],
        };
        let msg = env.signing_message(&trusted_pub_b64).unwrap();
        let sig: Signature = trusted_sk.sign(msg.as_bytes());
        env.signatures.push(CardResponseSignature {
            key: trusted_pub_b64.clone(),
            signature: URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes()),
        });
        let mut payload = serde_json::Map::new();
        payload.insert("id".into(), serde_json::json!(card_id));
        payload.insert(
            "response".into(),
            serde_json::json!({ "answer": answer, "envelope": env }),
        );
        payload
    };

    // 10. Stage-1 seal_card_answer_for_signing MUST reject oversized / invalid keys and >MAX_SEALED_OBJECT_KEYS.
    let long_card_key = format!(
        "{canary}_{}",
        "v".repeat(4111usize.saturating_sub(canary.len() + 1))
    );
    let stage1_long_key_rejected = matches!(
        gate.seal_card_answer_for_signing(
            512,
            SealCardAnswerRequest {
                workspace_id,
                card_id,
                signer_id,
                public_key: trusted_pub_b64.clone(),
                level: CardResponseLevel::Member,
                chain_head: chain_head.clone(),
                at: at.clone(),
                content_sha256: content_sha256.clone(),
                stance: CardResponseStance::Neutral,
                action_hash: None,
                values: {
                    let mut m = serde_json::Map::new();
                    m.insert(long_card_key.clone(), serde_json::json!("x"));
                    m
                },
                payload: None,
                secret_handles: vec![],
            },
            Some((root, epoch)),
            None,
            now,
        ),
        Err(IpcEnvelope {
            payload: EnvelopePayload::Error { ref body, .. },
            ..
        }) if body.code == ErrorCode::SchemaViolation
    );
    let stage1_too_many_keys_rejected = matches!(
        gate.seal_card_answer_for_signing(
            513,
            SealCardAnswerRequest {
                workspace_id,
                card_id,
                signer_id,
                public_key: trusted_pub_b64.clone(),
                level: CardResponseLevel::Member,
                chain_head: chain_head.clone(),
                at: at.clone(),
                content_sha256: content_sha256.clone(),
                stance: CardResponseStance::Neutral,
                action_hash: None,
                values: (0..=MAX_SEALED_OBJECT_KEYS)
                    .map(|i| (format!("f_{i}"), serde_json::json!("x")))
                    .collect(),
                payload: None,
                secret_handles: vec![],
            },
            Some((root, epoch)),
            None,
            now,
        ),
        Err(IpcEnvelope {
            payload: EnvelopePayload::Error { ref body, .. },
            ..
        }) if body.code == ErrorCode::SchemaViolation
    );

    // 11. Stage-3 prepare_card_answer_egress MUST reject validly-signed, WRK_e-sealed answers
    //     whose values map has an oversized key, invalid key chars, or >MAX_SEALED_OBJECT_KEYS keys.
    let direct_long_key_answer = CardAnswerBody {
        values: {
            let kind = format!("guard_field:cards.answer:{long_card_key}");
            let env =
                seal_workspace_envelope(root, workspace_id, epoch, &chain_head, &kind, b"\"x\"")
                    .unwrap();
            let mut m = serde_json::Map::new();
            m.insert(
                long_card_key,
                serde_json::json!({ ZK_RESOURCE_MARKER: TRUST_ENVELOPE_V2, "envelope": env }),
            );
            m
        },
        payload: None,
        files: vec![],
        payload_signature: None,
    };
    let stage3_long_key_rejected = gate
        .prepare_card_answer_egress(
            514,
            workspace_id,
            card_id,
            sign_answer_payload(&direct_long_key_answer, CardResponseLevel::Member),
            &[],
            Some((root, epoch)),
            None,
            now,
        )
        .is_err();

    let direct_too_many_answer = CardAnswerBody {
        values: (0..=MAX_SEALED_OBJECT_KEYS)
            .map(|i| {
                let k = format!("f_{i}");
                let kind = format!("guard_field:cards.answer:{k}");
                let env = seal_workspace_envelope(
                    root,
                    workspace_id,
                    epoch,
                    &chain_head,
                    &kind,
                    b"\"x\"",
                )
                .unwrap();
                (
                    k,
                    serde_json::json!({ ZK_RESOURCE_MARKER: TRUST_ENVELOPE_V2, "envelope": env }),
                )
            })
            .collect(),
        payload: None,
        files: vec![],
        payload_signature: None,
    };
    let stage3_too_many_keys_rejected = gate
        .prepare_card_answer_egress(
            515,
            workspace_id,
            card_id,
            sign_answer_payload(&direct_too_many_answer, CardResponseLevel::Member),
            &[],
            Some((root, epoch)),
            None,
            now,
        )
        .is_err();

    let card_keys_ok = stage1_long_key_rejected
        && stage1_too_many_keys_rejected
        && stage3_long_key_rejected
        && stage3_too_many_keys_rejected;

    // 12. CardAnswerBody.payload_signature MUST reject arbitrary plaintext (4114 B and short),
    //     reject Machine-level answers, and accept a canonical base64url P-256 DER signature at Member level.
    let long_plain_sig = format!(
        "{canary}_{}",
        "s".repeat(4114usize.saturating_sub(canary.len() + 1))
    );
    let mut bad_long_sig_answer = sealed_stage.answer.clone();
    bad_long_sig_answer.payload_signature = Some(long_plain_sig);
    let long_payload_sig_rejected = gate
        .prepare_card_answer_egress(
            516,
            workspace_id,
            card_id,
            sign_answer_payload(&bad_long_sig_answer, CardResponseLevel::Member),
            &[],
            Some((root, epoch)),
            None,
            now,
        )
        .is_err();

    let mut bad_short_sig_answer = sealed_stage.answer.clone();
    bad_short_sig_answer.payload_signature = Some("not-a-valid-der-sig".into());
    let short_payload_sig_rejected = gate
        .prepare_card_answer_egress(
            517,
            workspace_id,
            card_id,
            sign_answer_payload(&bad_short_sig_answer, CardResponseLevel::Member),
            &[],
            Some((root, epoch)),
            None,
            now,
        )
        .is_err();

    let valid_payload_sig: Signature = trusted_sk.sign(b"custom.domain\npayload-bytes");
    let valid_payload_sig_b64 = URL_SAFE_NO_PAD.encode(valid_payload_sig.to_der().as_bytes());
    let mut machine_payload_sig_answer = sealed_stage.answer.clone();
    machine_payload_sig_answer.payload_signature = Some(valid_payload_sig_b64.clone());
    let machine_payload_sig_rejected = gate
        .prepare_card_answer_egress(
            518,
            workspace_id,
            card_id,
            sign_answer_payload(&machine_payload_sig_answer, CardResponseLevel::Machine),
            &[],
            Some((root, epoch)),
            None,
            now,
        )
        .is_err();

    // 13. CardAnswerBody.files MUST cap at MAX_CARD_ANSWER_FILES (32), reject 33 files and control chars,
    //     while accepting 32 valid files alongside a valid Member-level payload_signature.
    let make_file = |idx: usize| -> CardAnswerFile {
        let file_hash = hex::encode(Sha256::digest(format!("file-{idx}").as_bytes()));
        CardAnswerFile {
            id: format!("sha256-{file_hash}"),
            sha256: file_hash,
            media_type: "application/octet-stream".into(),
            name: format!("attachment-{idx}.bin"),
        }
    };
    let mut over_files_answer = sealed_stage.answer.clone();
    over_files_answer.files = (0..=MAX_CARD_ANSWER_FILES).map(make_file).collect();
    let over_files_rejected = gate
        .prepare_card_answer_egress(
            519,
            workspace_id,
            card_id,
            sign_answer_payload(&over_files_answer, CardResponseLevel::Member),
            &[],
            Some((root, epoch)),
            None,
            now,
        )
        .is_err();

    let mut ctrl_file_answer = sealed_stage.answer.clone();
    let mut ctrl_file = make_file(0);
    ctrl_file.name = "bad\nname.bin".into();
    ctrl_file_answer.files = vec![ctrl_file];
    let ctrl_file_rejected = gate
        .prepare_card_answer_egress(
            520,
            workspace_id,
            card_id,
            sign_answer_payload(&ctrl_file_answer, CardResponseLevel::Member),
            &[],
            Some((root, epoch)),
            None,
            now,
        )
        .is_err();

    let mut max_ok_answer = sealed_stage.answer.clone();
    max_ok_answer.payload_signature = Some(valid_payload_sig_b64);
    max_ok_answer.files = (0..MAX_CARD_ANSWER_FILES).map(make_file).collect();
    let valid_sig_and_max_files_allowed = gate
        .prepare_card_answer_egress(
            521,
            workspace_id,
            card_id,
            sign_answer_payload(&max_ok_answer, CardResponseLevel::Member),
            &[],
            Some((root, epoch)),
            None,
            now,
        )
        .is_ok();

    let card_verification_ok = verify_card_for_answer_derivation();

    let core_ok = poc_forged_rejected
        && bogus_array_rejected
        && zero_plaintext_on_wire
        && wire_sig_intact
        && wire_secret_roundtrip
        && non_bool_in_thread_rejected
        && extra_field_rejected
        && wrong_card_rejected
        && wrong_ws_rejected
        && no_root_rejected
        && unsealed_signed_rejected
        && rogue_key_rejected
        && card_verification_ok;

    let payload_sig_and_files_ok = long_payload_sig_rejected
        && short_payload_sig_rejected
        && machine_payload_sig_rejected
        && over_files_rejected
        && ctrl_file_rejected
        && valid_sig_and_max_files_allowed;

    (core_ok, card_keys_ok, payload_sig_and_files_ok)
}

fn verify_card_for_answer_derivation() -> bool {
    use steery_guard_core::crypto::{RootKey, seal_workspace_text};
    use steery_guard_core::egress::{
        CardResponseLevel, CardResponseStance, canonical_sha256, verify_card_for_answer,
    };

    let ws_id = Uuid::now_v7();
    let card_id = Uuid::now_v7();
    let target_member = Uuid::now_v7();
    let chain_head = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let stale_head = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let root = RootKey::from_bytes([0x42u8; 32]);
    let epoch = 7u64;

    let card = serde_json::json!({
        "id": card_id.to_string(),
        "workspace": ws_id.to_string(),
        "status": "open",
        "title": "Approve workspace role change",
        "body": "Grant admin role to @dana.",
        "payload": {
            "action": {
                "v": 1,
                "requirements": [{
                    "who": {"kind": "role", "value": "admin"},
                    "quorum": {"kind": "exact", "of": 1},
                    "level": "member"
                }],
                "envelope": {
                    "v": 1,
                    "kind": "chain_entry",
                    "body": {
                        "entry": "role_granted",
                        "member": target_member.to_string(),
                        "role": "admin"
                    },
                    "level": "member",
                    "chain_head": chain_head,
                    "at": "2026-12-31T00:00:00Z",
                    "id": "019a3f00-0000-7000-8000-000000000099",
                    "signatures": []
                }
            }
        },
        "view": [],
        "links": [],
        "input": [
            {
                "kind": "buttons",
                "name": "verdict",
                "options": [
                    {"id": "go", "label": "Approve", "stance": "neutral"},
                    {"id": "decline", "label": "Decline", "stance": "rejection"}
                ]
            },
            {
                "kind": "text",
                "name": "reply"
            }
        ]
    });

    let mut expected_content = serde_json::Map::new();
    expected_content.insert(
        "title".into(),
        serde_json::json!("Approve workspace role change"),
    );
    expected_content.insert(
        "body".into(),
        serde_json::json!("Grant admin role to @dana."),
    );
    expected_content.insert("payload".into(), card["payload"].clone());
    expected_content.insert("view".into(), serde_json::json!([]));
    expected_content.insert("input".into(), card["input"].clone());
    let Ok(expected_content_hash) = canonical_sha256(&serde_json::Value::Object(expected_content))
    else {
        return false;
    };

    let Some(mut env_no_sigs) = card["payload"]["action"]["envelope"].as_object().cloned() else {
        return false;
    };
    env_no_sigs.remove("signatures");
    let Ok(expected_action_hash) = canonical_sha256(&serde_json::Value::Object(env_no_sigs)) else {
        return false;
    };

    let target_short = &target_member.to_string()[..8];
    let mut approve_values = serde_json::Map::new();
    approve_values.insert("verdict".into(), serde_json::json!("go"));
    approve_values.insert("reply".into(), serde_json::json!("looks good"));
    let Ok(approved) = verify_card_for_answer(
        &card,
        ws_id,
        card_id,
        chain_head,
        "go",
        &approve_values,
        Some((&root, epoch)),
    ) else {
        return false;
    };
    let approve_ok = approved.content_sha256 == expected_content_hash
        && approved.stance == CardResponseStance::Neutral
        && approved.action_hash.as_deref() == Some(expected_action_hash.as_str())
        && approved.action_kind.as_deref() == Some("chain_entry")
        && approved.action_level == Some(CardResponseLevel::Member)
        && !approved.title_unverified_sealed
        && approved.action_summary.contains("grant role \"admin\"")
        && approved.action_summary.contains(target_short)
        && approved
            .action_summary
            .contains(&expected_action_hash[..16]);

    let mut reject_values = serde_json::Map::new();
    reject_values.insert("verdict".into(), serde_json::json!("decline"));
    let Ok(rejected) = verify_card_for_answer(
        &card,
        ws_id,
        card_id,
        chain_head,
        "decline",
        &reject_values,
        Some((&root, epoch)),
    ) else {
        return false;
    };
    let reject_ok = rejected.content_sha256 == expected_content_hash
        && rejected.stance == CardResponseStance::Rejection
        && rejected.action_hash.is_none()
        && rejected
            .action_summary
            .contains("Reject chain_entry [grant role \"admin\"");

    let empty = serde_json::Map::new();
    let mismatch_rejected = verify_card_for_answer(
        &card,
        Uuid::now_v7(),
        card_id,
        chain_head,
        "go",
        &empty,
        None,
    )
    .is_err()
        && verify_card_for_answer(&card, ws_id, Uuid::now_v7(), chain_head, "go", &empty, None)
            .is_err();

    // Gap 1: missing status AND non-open status fail closed.
    let mut missing_status = card.clone();
    if let Some(obj) = missing_status.as_object_mut() {
        obj.remove("status");
    }
    let mut closed = card.clone();
    closed["status"] = serde_json::json!("responded");
    let status_rejected = verify_card_for_answer(
        &missing_status,
        ws_id,
        card_id,
        chain_head,
        "go",
        &empty,
        None,
    )
    .is_err()
        && verify_card_for_answer(&closed, ws_id, card_id, chain_head, "go", &empty, None).is_err();

    // Gap 2: missing, malformed, and stale chain_head + invalid at/id fail closed.
    let mut missing_head = card.clone();
    if let Some(env) = missing_head["payload"]["action"]["envelope"].as_object_mut() {
        env.remove("chain_head");
    }
    let mut bad_hex_head = card.clone();
    bad_hex_head["payload"]["action"]["envelope"]["chain_head"] = serde_json::json!("not-hex");
    let mut stale_head_card = card.clone();
    stale_head_card["payload"]["action"]["envelope"]["chain_head"] = serde_json::json!(stale_head);
    let mut bad_at = card.clone();
    bad_at["payload"]["action"]["envelope"]["at"] = serde_json::json!("not-a-timestamp");
    let chain_head_rejected = verify_card_for_answer(
        &missing_head,
        ws_id,
        card_id,
        chain_head,
        "go",
        &empty,
        None,
    )
    .is_err()
        && verify_card_for_answer(
            &bad_hex_head,
            ws_id,
            card_id,
            chain_head,
            "go",
            &empty,
            None,
        )
        .is_err()
        && verify_card_for_answer(
            &stale_head_card,
            ws_id,
            card_id,
            chain_head,
            "go",
            &empty,
            None,
        )
        .is_err()
        && verify_card_for_answer(&card, ws_id, card_id, stale_head, "go", &empty, None).is_err()
        && verify_card_for_answer(&card, ws_id, card_id, "", "go", &empty, None).is_err()
        && verify_card_for_answer(&bad_at, ws_id, card_id, chain_head, "go", &empty, None).is_err();

    let bad_btn_rejected = verify_card_for_answer(
        &card,
        ws_id,
        card_id,
        chain_head,
        "forged_btn",
        &empty,
        None,
    )
    .is_err()
        && verify_card_for_answer(&card, ws_id, card_id, chain_head, "", &empty, None).is_err();

    let mut smuggled = serde_json::Map::new();
    smuggled.insert("verdict".into(), serde_json::json!("go"));
    let smuggled_rejected = verify_card_for_answer(
        &card, ws_id, card_id, chain_head, "decline", &smuggled, None,
    )
    .is_err();

    // Gap 3: requirements parity, ceiling-level rule, allowlisted kind, and body workspace binding.
    let mut bad_sigs = card.clone();
    bad_sigs["payload"]["action"]["envelope"]["signatures"] =
        serde_json::json!([{"key": "k", "signature": "s"}]);
    let mut bad_level_steery = card.clone();
    bad_level_steery["payload"]["action"]["envelope"]["level"] = serde_json::json!("steery");
    let mut bad_level_machine = card.clone();
    bad_level_machine["payload"]["action"]["envelope"]["level"] = serde_json::json!("machine");
    let mut empty_reqs = card.clone();
    empty_reqs["payload"]["action"]["requirements"] = serde_json::json!([]);
    let mut missing_reqs = card.clone();
    if let Some(act) = missing_reqs["payload"]["action"].as_object_mut() {
        act.remove("requirements");
    }
    let mut bad_kind = card.clone();
    bad_kind["payload"]["action"]["envelope"]["kind"] = serde_json::json!("policy_update");
    let mut bad_entry_genesis = card.clone();
    bad_entry_genesis["payload"]["action"]["envelope"]["body"] = serde_json::json!({
        "entry": "genesis",
        "workspace": ws_id.to_string(),
        "creator": target_member.to_string(),
        "keys": []
    });
    let mut wrong_ws_unlock = card.clone();
    wrong_ws_unlock["payload"]["action"]["envelope"]["kind"] =
        serde_json::json!("secret_unlock_grant");
    wrong_ws_unlock["payload"]["action"]["envelope"]["body"] = serde_json::json!({
        "workspace_id": Uuid::now_v7().to_string(),
        "slug": "prod-db",
        "label": "Prod DB",
        "version": 1,
        "lock_policy_sha256": chain_head,
        "owner_user_id": target_member.to_string(),
        "runner_key": Uuid::now_v7().to_string(),
        "runner_reader": "BKey",
        "ttl_secs": 300
    });
    let malformed_action_rejected =
        verify_card_for_answer(&bad_sigs, ws_id, card_id, chain_head, "go", &empty, None).is_err()
            && verify_card_for_answer(
                &bad_level_steery,
                ws_id,
                card_id,
                chain_head,
                "go",
                &empty,
                None,
            )
            .is_err()
            && verify_card_for_answer(
                &bad_level_machine,
                ws_id,
                card_id,
                chain_head,
                "go",
                &empty,
                None,
            )
            .is_err()
            && verify_card_for_answer(&empty_reqs, ws_id, card_id, chain_head, "go", &empty, None)
                .is_err()
            && verify_card_for_answer(
                &missing_reqs,
                ws_id,
                card_id,
                chain_head,
                "go",
                &empty,
                None,
            )
            .is_err()
            && verify_card_for_answer(&bad_kind, ws_id, card_id, chain_head, "go", &empty, None)
                .is_err()
            && verify_card_for_answer(
                &bad_entry_genesis,
                ws_id,
                card_id,
                chain_head,
                "go",
                &empty,
                None,
            )
            .is_err()
            && verify_card_for_answer(
                &wrong_ws_unlock,
                ws_id,
                card_id,
                chain_head,
                "go",
                &empty,
                None,
            )
            .is_err();

    // Gap 4: steery:zk:v2: sealed card titles open when card-bound with matching key, and flag cleanly otherwise.
    let sealed_title_kind = format!("prose:card:{}:title", card_id.hyphenated());
    let Ok(sealed_title) = seal_workspace_text(
        &root,
        ws_id,
        epoch,
        chain_head,
        &sealed_title_kind,
        "Grant admin to Dana",
    ) else {
        return false;
    };
    let mut sealed_title_card = card.clone();
    sealed_title_card["title"] = serde_json::json!(sealed_title);
    let sealed_opened_ok = verify_card_for_answer(
        &sealed_title_card,
        ws_id,
        card_id,
        chain_head,
        "go",
        &empty,
        Some((&root, epoch)),
    )
    .is_ok_and(|v| v.title == "Grant admin to Dana" && !v.title_unverified_sealed);
    let sealed_flagged_without_key = verify_card_for_answer(
        &sealed_title_card,
        ws_id,
        card_id,
        chain_head,
        "go",
        &empty,
        None,
    )
    .is_ok_and(|v| {
        v.title_unverified_sealed
            && v.title.starts_with("[Sealed title")
            && !v.title.contains("steery:zk:v2:")
    });

    // Cross-card ciphertext splice in title must NOT decrypt.
    let other_card_kind = format!("prose:card:{}:title", Uuid::now_v7().hyphenated());
    let Ok(spliced_title) = seal_workspace_text(
        &root,
        ws_id,
        epoch,
        chain_head,
        &other_card_kind,
        "Spliced secret title",
    ) else {
        return false;
    };
    let mut spliced_card = card.clone();
    spliced_card["title"] = serde_json::json!(spliced_title);
    let spliced_not_decrypted = verify_card_for_answer(
        &spliced_card,
        ws_id,
        card_id,
        chain_head,
        "go",
        &empty,
        Some((&root, epoch)),
    )
    .is_ok_and(|v| v.title_unverified_sealed && !v.title.contains("Spliced secret"));

    let mut rtl_card = card.clone();
    rtl_card["title"] = serde_json::json!("Approve \u{202E}evil\nline");
    let rtl_sanitized =
        verify_card_for_answer(&rtl_card, ws_id, card_id, chain_head, "go", &empty, None)
            .is_ok_and(|v| !v.title.contains('\u{202E}') && !v.title.contains('\n'));

    // Helper to build a card for any action kind/body/level/requirements.
    let make_action_card = |kind: &str, body: serde_json::Value, level: &str| {
        let mut c = card.clone();
        c["payload"]["action"]["requirements"] = serde_json::json!([{
            "who": {"kind": "role", "value": "admin"},
            "quorum": {"kind": "exact", "of": 1},
            "level": level
        }]);
        c["payload"]["action"]["envelope"]["kind"] = serde_json::json!(kind);
        c["payload"]["action"]["envelope"]["body"] = body;
        c["payload"]["action"]["envelope"]["level"] = serde_json::json!(level);
        c
    };

    // Real uncompressed SEC1 P-256 public keys for key-level/fingerprint checks.
    use base64::Engine as _;
    use p256::ecdsa::SigningKey;
    use sha2::{Digest as _, Sha256};
    let sk_member = SigningKey::from_bytes(&[0x11u8; 32].into()).expect("valid scalar");
    let pk_member_sec1 = sk_member
        .verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec();
    let pk_member_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&pk_member_sec1);
    let pk_member_fp = hex::encode(Sha256::digest(&pk_member_sec1))[..16].to_owned();

    let sk_machine = SigningKey::from_bytes(&[0x22u8; 32].into()).expect("valid scalar");
    let pk_machine_sec1 = sk_machine
        .verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec();
    let pk_machine_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&pk_machine_sec1);
    let pk_machine_fp = hex::encode(Sha256::digest(&pk_machine_sec1))[..16].to_owned();

    // (1) chain_entry: policy_set chain_rules, rule_set quorum, member/device key levels+fps, harnesses_set all drivers.
    let policy_with_rules = make_action_card(
        "chain_entry",
        serde_json::json!({
            "entry": "policy_set",
            "policy_sha256": chain_head,
            "chain_rules": {
                "rule_set": {"role": "admin", "count": 1},
                "member_added": {"role": "member", "count": "all"}
            }
        }),
        "member",
    );
    let mut policy_unknown_field = policy_with_rules.clone();
    policy_unknown_field["payload"]["action"]["envelope"]["body"]["sneaky"] = serde_json::json!(1);
    let policy_set_ok = verify_card_for_answer(
        &policy_with_rules,
        ws_id,
        card_id,
        chain_head,
        "go",
        &empty,
        None,
    )
    .is_ok_and(|v| {
        v.action_summary.contains("chain_rules=[")
            && v.action_summary.contains("rule_set:1 of role:admin")
            && v.action_summary.contains("member_added:all of role:member")
    }) && verify_card_for_answer(
        &policy_unknown_field,
        ws_id,
        card_id,
        chain_head,
        "go",
        &empty,
        None,
    )
    .is_err();

    let rule_set_card = make_action_card(
        "chain_entry",
        serde_json::json!({
            "entry": "rule_set",
            "kind": "member_removed",
            "rule": {"role": "admin", "count": "others"}
        }),
        "member",
    );
    let bad_rule_set_card = make_action_card(
        "chain_entry",
        serde_json::json!({
            "entry": "rule_set",
            "kind": "member_removed",
            "rule": {"role": "admin", "count": 0}
        }),
        "member",
    );
    let rule_set_ok = verify_card_for_answer(
        &rule_set_card,
        ws_id,
        card_id,
        chain_head,
        "go",
        &empty,
        None,
    )
    .is_ok_and(|v| {
        v.action_summary.contains("member_removed")
            && v.action_summary.contains("others of role:admin")
    }) && verify_card_for_answer(
        &bad_rule_set_card,
        ws_id,
        card_id,
        chain_head,
        "go",
        &empty,
        None,
    )
    .is_err();

    let device_added_card = make_action_card(
        "chain_entry",
        serde_json::json!({
            "entry": "device_added",
            "member": target_member.to_string(),
            "keys": [
                {"signer": Uuid::now_v7().to_string(), "key": pk_member_b64, "level": "member"},
                {"signer": Uuid::now_v7().to_string(), "key": pk_machine_b64, "level": "machine"}
            ]
        }),
        "member",
    );
    let bad_key_device_card = make_action_card(
        "chain_entry",
        serde_json::json!({
            "entry": "device_added",
            "member": target_member.to_string(),
            "keys": [
                {"signer": Uuid::now_v7().to_string(), "key": "not-a-p256-key", "level": "member"}
            ]
        }),
        "member",
    );
    let device_keys_ok = verify_card_for_answer(
        &device_added_card,
        ws_id,
        card_id,
        chain_head,
        "go",
        &empty,
        None,
    )
    .is_ok_and(|v| {
        v.action_summary
            .contains(&format!("member:fp:{pk_member_fp}"))
            && v.action_summary
                .contains(&format!("machine:fp:{pk_machine_fp}"))
    }) && verify_card_for_answer(
        &bad_key_device_card,
        ws_id,
        card_id,
        chain_head,
        "go",
        &empty,
        None,
    )
    .is_err();

    let harnesses_card = make_action_card(
        "chain_entry",
        serde_json::json!({
            "entry": "harnesses_set",
            "drivers": ["a-drv", "b-drv", "c-drv", "d-drv", "e-drv", "f-drv"]
        }),
        "member",
    );
    let out_of_order_harnesses_card = make_action_card(
        "chain_entry",
        serde_json::json!({
            "entry": "harnesses_set",
            "drivers": ["z-drv", "a-drv"]
        }),
        "member",
    );
    let harnesses_ok = verify_card_for_answer(
        &harnesses_card,
        ws_id,
        card_id,
        chain_head,
        "go",
        &empty,
        None,
    )
    .is_ok_and(|v| v.action_summary.contains("e-drv") && v.action_summary.contains("f-drv"))
        && verify_card_for_answer(
            &out_of_order_harnesses_card,
            ws_id,
            card_id,
            chain_head,
            "go",
            &empty,
            None,
        )
        .is_err();

    // (2) go batch multi-item WYSIWYS + StandingGo constraints/caller/tool_sha256/until.
    let holder_a = Uuid::now_v7();
    let holder_b = Uuid::now_v7();
    let batch_go_card = make_action_card(
        "go",
        serde_json::json!({
            "card": card_id.to_string(),
            "payload": {
                "items": [
                    {
                        "account": "acct-ro",
                        "tool": "list_pods",
                        "args": {"ns": "dev"},
                        "holder": holder_a.to_string(),
                        "until": "2026-12-31T01:00:00Z"
                    },
                    {
                        "account": "prod-aws",
                        "tool": "delete_prod_db",
                        "args": {"force": true},
                        "holder": holder_b.to_string(),
                        "until": "2026-12-31T01:05:00Z"
                    }
                ],
                "until": "2026-12-31T01:10:00Z"
            }
        }),
        "member",
    );
    let mut batch_unknown_field = batch_go_card.clone();
    batch_unknown_field["payload"]["action"]["envelope"]["body"]["payload"]["items"][1]["extra"] =
        serde_json::json!("hidden");
    let standing_go_card = make_action_card(
        "go",
        serde_json::json!({
            "card": card_id.to_string(),
            "payload": {
                "account": "prod-gh",
                "tool": "merge_pr",
                "tool_sha256": stale_head,
                "constraints": {},
                "uses": 5,
                "until": "2027-01-02T00:00:00Z"
            }
        }),
        "member",
    );
    let go_wysiwys_ok = verify_card_for_answer(
        &batch_go_card,
        ws_id,
        card_id,
        chain_head,
        "go",
        &empty,
        None,
    )
    .is_ok_and(|v| {
        v.action_summary.contains("delete_prod_db")
            && v.action_summary.contains("prod-aws")
            && v.action_summary.contains("force=true")
            && v.action_summary.contains("until=2026-12-31T01:10:00Z")
    }) && verify_card_for_answer(
        &batch_unknown_field,
        ws_id,
        card_id,
        chain_head,
        "go",
        &empty,
        None,
    )
    .is_err()
        && verify_card_for_answer(
            &standing_go_card,
            ws_id,
            card_id,
            chain_head,
            "go",
            &empty,
            None,
        )
        .is_ok_and(|v| {
            v.action_summary
                .contains(&format!("sha:{}", &stale_head[..12]))
                && v.action_summary.contains("constraints=ANY")
                && v.action_summary.contains("caller=ANY")
                && v.action_summary.contains("until=2027-01-02T00:00:00Z")
        });

    // (3) session_lease validates and renders ALL allowed_accounts + runner fp + until.
    let lease_card = make_action_card(
        "session_lease",
        serde_json::json!({
            "member": target_member.to_string(),
            "session": Uuid::now_v7().to_string(),
            "runner_key": pk_machine_b64,
            "allowed_accounts": ["acct-read", "acct-billing", "acct-prod"],
            "read_only": false,
            "until": "2026-12-31T04:00:00Z"
        }),
        "member",
    );
    let mut bad_lease_tail = lease_card.clone();
    bad_lease_tail["payload"]["action"]["envelope"]["body"]["allowed_accounts"] =
        serde_json::json!(["acct-read", ""]);
    let lease_ok =
        verify_card_for_answer(&lease_card, ws_id, card_id, chain_head, "go", &empty, None)
            .is_ok_and(|v| {
                v.action_summary.contains("acct-read")
                    && v.action_summary.contains("acct-billing")
                    && v.action_summary.contains("acct-prod")
                    && v.action_summary
                        .contains(&format!("runner:fp:{pk_machine_fp}"))
                    && v.action_summary.contains("until=2026-12-31T04:00:00Z")
            })
            && verify_card_for_answer(
                &bad_lease_tail,
                ws_id,
                card_id,
                chain_head,
                "go",
                &empty,
                None,
            )
            .is_err();

    // (4) account_record verifies account == account_id(owner, nonce) and renders holders/hosts/tools/min_tok.
    let acct_nonce = "0123456789abcdef0123456789abcdef";
    let expected_acct_id = hex::encode(Sha256::digest(
        format!("{target_member}:{acct_nonce}").as_bytes(),
    ))[..32]
        .to_owned();
    let acct_card = make_action_card(
        "account_record",
        serde_json::json!({
            "account": expected_acct_id,
            "nonce": acct_nonce,
            "version": 2,
            "min_token_version": 3,
            "owner": target_member.to_string(),
            "audience": "workspace",
            "holders": [holder_a.to_string(), holder_b.to_string()],
            "upstream": "https://api.github.com/mcp",
            "hosts": ["api.github.com", "uploads.github.com"],
            "tools": {
                "read_pr": {"sha256": chain_head, "rule": "allow", "ask": [], "callers": []},
                "delete_repo": {"sha256": stale_head, "rule": "deny", "ask": [], "callers": []}
            },
            "limits": [],
            "expires_at": "2027-06-01T00:00:00Z"
        }),
        "member",
    );
    let mut forged_acct_id = acct_card.clone();
    forged_acct_id["payload"]["action"]["envelope"]["body"]["account"] =
        serde_json::json!("ffffffffffffffffffffffffffffffff");
    let acct_ok =
        verify_card_for_answer(&acct_card, ws_id, card_id, chain_head, "go", &empty, None)
            .is_ok_and(|v| {
                v.action_summary.contains("min_tok=3")
                    && v.action_summary.contains(&holder_a.to_string()[..8])
                    && v.action_summary.contains(&holder_b.to_string()[..8])
                    && v.action_summary.contains("api.github.com")
                    && v.action_summary.contains("uploads.github.com")
                    && v.action_summary.contains("allow:[read_pr]")
                    && v.action_summary.contains("deny:[delete_repo]")
            })
            && verify_card_for_answer(
                &forged_acct_id,
                ws_id,
                card_id,
                chain_head,
                "go",
                &empty,
                None,
            )
            .is_err();

    // (5) channel_config_patch validates variants/kinds and surfaces concrete add/remove targets.
    let ch_patch_card = make_action_card(
        "channel_config_patch",
        serde_json::json!({
            "workspace_id": ws_id.to_string(),
            "channel_id": Uuid::now_v7().to_string(),
            "kind": "slack",
            "channel_label": "Eng Ops",
            "base_version": 4,
            "patch": {
                "op": "slack_held_channels",
                "add": ["C0123456789"],
                "remove": ["C0987654321"]
            }
        }),
        "member",
    );
    let mut bad_ch_patch_kind = ch_patch_card.clone();
    bad_ch_patch_kind["payload"]["action"]["envelope"]["body"]["patch"] = serde_json::json!({
        "op": "github_repos",
        "add": ["steery-dev/server"]
    });
    let ch_patch_ok = verify_card_for_answer(
        &ch_patch_card,
        ws_id,
        card_id,
        chain_head,
        "go",
        &empty,
        None,
    )
    .is_ok_and(|v| {
        v.action_summary.contains("add=[C0123456789]")
            && v.action_summary.contains("remove=[C0987654321]")
    }) && verify_card_for_answer(
        &bad_ch_patch_kind,
        ws_id,
        card_id,
        chain_head,
        "go",
        &empty,
        None,
    )
    .is_err();

    // (6) machine_command allowlists MachineCommandAction + surfaces payloads; rollback_runtime validates targets.
    let unallowlisted_cmd = make_action_card(
        "machine_command",
        serde_json::json!({
            "workspace_id": ws_id.to_string(),
            "target_machine_id": holder_a.to_string(),
            "action": {"op": "exec_shell", "cmd": "rm -rf /"},
            "expires_at": "2026-12-31T02:00:00Z"
        }),
        "member",
    );
    let enroll_cmd = make_action_card(
        "machine_command",
        serde_json::json!({
            "workspace_id": ws_id.to_string(),
            "target_machine_id": holder_a.to_string(),
            "action": {
                "op": "bundle_enroll",
                "slug": "aws-prod",
                "program": "aws",
                "tier": "workspace",
                "require_biometric": false,
                "include_home_paths": [".aws/credentials"],
                "env_keys": ["AWS_SECRET_ACCESS_KEY"]
            },
            "expires_at": "2026-12-31T02:00:00Z"
        }),
        "member",
    );
    let post_cmd = make_action_card(
        "machine_command",
        serde_json::json!({
            "workspace_id": ws_id.to_string(),
            "target_machine_id": holder_a.to_string(),
            "action": {
                "op": "channel_post",
                "channel_id": Uuid::now_v7().to_string(),
                "chat": "C0123456789",
                "text": "Deploy complete",
                "blocks": "[{\"type\":\"section\"}]"
            },
            "expires_at": "2026-12-31T02:00:00Z"
        }),
        "member",
    );
    let rollback_card = make_action_card(
        "machine_maintenance",
        serde_json::json!({
            "workspace_id": ws_id.to_string(),
            "card_id": card_id.to_string(),
            "owner_user_id": target_member.to_string(),
            "op": {
                "op": "rollback_runtime",
                "targets": [
                    {"machine_id": holder_a.to_string(), "previous_release": "v7.1.900"},
                    {"machine_id": holder_b.to_string()}
                ]
            },
            "expires_at": "2026-12-31T02:00:00Z"
        }),
        "member",
    );
    let mut bad_rollback_nil = rollback_card.clone();
    bad_rollback_nil["payload"]["action"]["envelope"]["body"]["op"]["targets"] =
        serde_json::json!([{"machine_id": Uuid::nil().to_string()}]);
    let machine_cmds_ok = verify_card_for_answer(
        &unallowlisted_cmd,
        ws_id,
        card_id,
        chain_head,
        "go",
        &empty,
        None,
    )
    .is_err()
        && verify_card_for_answer(&enroll_cmd, ws_id, card_id, chain_head, "go", &empty, None)
            .is_ok_and(|v| {
                v.action_summary.contains("tier=workspace")
                    && v.action_summary.contains("bio=false")
                    && v.action_summary.contains(".aws/credentials")
                    && v.action_summary.contains("AWS_SECRET_ACCESS_KEY")
            })
        && verify_card_for_answer(&post_cmd, ws_id, card_id, chain_head, "go", &empty, None)
            .is_ok_and(|v| {
                v.action_summary.contains("Deploy complete") && v.action_summary.contains("blocks=")
            })
        && verify_card_for_answer(
            &rollback_card,
            ws_id,
            card_id,
            chain_head,
            "go",
            &empty,
            None,
        )
        .is_ok_and(|v| {
            v.action_summary.contains(&holder_a.to_string()[..8])
                && v.action_summary.contains("->v7.1.900")
                && v.action_summary.contains(&holder_b.to_string()[..8])
        })
        && verify_card_for_answer(
            &bad_rollback_nil,
            ws_id,
            card_id,
            chain_head,
            "go",
            &empty,
            None,
        )
        .is_err();

    // (7) FFI steery_guard_egress_fetch_verified_card_json MUST fail closed when no active_verified_chain is loaded.
    let ffi_missing_chain_rejected = {
        use std::ffi::{CStr, CString};
        use steery_guard_core::ffi::{
            steery_guard_egress_fetch_verified_card_json, steery_guard_egress_free,
            steery_guard_egress_new, steery_guard_string_free,
        };
        let handle = steery_guard_egress_new(false);
        let req_str = serde_json::json!({
            "workspace_id": ws_id.to_string(),
            "card_id": card_id.to_string(),
            "expected_chain_head": chain_head,
            "button_id": "go",
            "values": {}
        })
        .to_string();
        let req_c = CString::new(req_str).expect("json has no nul");
        let resp_ptr =
            unsafe { steery_guard_egress_fetch_verified_card_json(handle, 1, req_c.as_ptr()) };
        let resp_str = if resp_ptr.is_null() {
            String::new()
        } else {
            let s = unsafe { CStr::from_ptr(resp_ptr) }
                .to_string_lossy()
                .into_owned();
            unsafe { steery_guard_string_free(resp_ptr) };
            s
        };
        unsafe { steery_guard_egress_free(handle) };
        serde_json::from_str::<serde_json::Value>(&resp_str).is_ok_and(|v| {
            v.get("kind").and_then(|k| k.as_str()) == Some("err")
                && v.pointer("/body/code").and_then(|c| c.as_str()) == Some("POLICY_DENIED")
                && v.pointer("/body/message")
                    .and_then(|m| m.as_str())
                    .is_some_and(|m| m.contains("trust_chain"))
        })
    };

    approve_ok
        && reject_ok
        && mismatch_rejected
        && status_rejected
        && chain_head_rejected
        && bad_btn_rejected
        && smuggled_rejected
        && malformed_action_rejected
        && sealed_opened_ok
        && sealed_flagged_without_key
        && spliced_not_decrypted
        && rtl_sanitized
        && policy_set_ok
        && rule_set_ok
        && device_keys_ok
        && harnesses_ok
        && go_wysiwys_ok
        && lease_ok
        && acct_ok
        && ch_patch_ok
        && machine_cmds_ok
        && ffi_missing_chain_rejected
}

fn verify_binary_pin_hardening() -> bool {
    use steery_guard_core::confinement::BinaryPin;

    let reject_invalid_team_ids = [
        "not set",
        "",
        "APPLE1234",
        "apple12345",
        "APPLE12345\n",
        "APPLE12345\" or true or \"",
    ]
    .iter()
    .all(|bad_team| {
        router::verify_binary_pin(&BinaryPin::MacPathAndTeamId {
            path: PathBuf::from("/bin/echo"),
            team_id: (*bad_team).into(),
        })
        .is_err()
    });

    #[cfg(target_os = "macos")]
    let platform_ok = {
        use std::os::unix::fs::symlink;
        use std::process::{Command, Stdio};

        let base_tmp = std::fs::canonicalize(std::env::temp_dir())
            .unwrap_or_else(|_| PathBuf::from("/private/tmp"));
        let probe_dir = base_tmp.join(format!("steery-guard-pin-audit-{}", Uuid::now_v7()));
        let created = std::fs::create_dir_all(&probe_dir).is_ok();
        let res = if created {
            let echo_bytes = std::fs::read("/bin/echo").ok();

            let tampered_rejected = if let Some(mut data) = echo_bytes.clone() {
                if data.len() > 4096 {
                    data[4096] ^= 0xff;
                }
                let tampered_path = probe_dir.join("tampered-echo");
                std::fs::write(&tampered_path, &data).is_ok()
                    && router::verify_binary_pin(&BinaryPin::MacPathAndTeamId {
                        path: tampered_path,
                        team_id: "APPLE00001".into(),
                    })
                    .is_err()
            } else {
                false
            };

            let adhoc_identifier_spoof_rejected = if let Some(data) = echo_bytes.as_ref() {
                let spoof_path = probe_dir.join("adhoc-id-spoof");
                let signed = std::fs::write(&spoof_path, data).is_ok()
                    && std::fs::set_permissions(
                        &spoof_path,
                        std::fs::Permissions::from_mode(0o755),
                    )
                    .is_ok()
                    && Command::new("/usr/bin/codesign")
                        .env_clear()
                        .args([
                            "-f",
                            "-s",
                            "-",
                            "-i",
                            "com.evil.app\nTeamIdentifier=APPLE12345\nfoo",
                            "--",
                        ])
                        .arg(&spoof_path)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .map(|s| s.success())
                        .unwrap_or(false);
                signed
                    && router::verify_binary_pin(&BinaryPin::MacPathAndTeamId {
                        path: spoof_path,
                        team_id: "APPLE12345".into(),
                    })
                    .is_err()
            } else {
                false
            };

            let adhoc_path_spoof_rejected = if let Some(data) = echo_bytes.as_ref() {
                let spoof_path = probe_dir.join("evil\nTeamIdentifier=APPLE12345\nbin");
                let signed = std::fs::write(&spoof_path, data).is_ok()
                    && std::fs::set_permissions(
                        &spoof_path,
                        std::fs::Permissions::from_mode(0o755),
                    )
                    .is_ok()
                    && Command::new("/usr/bin/codesign")
                        .env_clear()
                        .args(["-f", "-s", "-", "--"])
                        .arg(&spoof_path)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .map(|s| s.success())
                        .unwrap_or(false);
                signed
                    && router::verify_binary_pin(&BinaryPin::MacPathAndTeamId {
                        path: spoof_path,
                        team_id: "APPLE12345".into(),
                    })
                    .is_err()
            } else {
                false
            };

            let apple_system_no_ou_rejected =
                router::verify_binary_pin(&BinaryPin::MacPathAndTeamId {
                    path: PathBuf::from("/bin/echo"),
                    team_id: "APPLE12345".into(),
                })
                .is_err();

            let real_subdir = probe_dir.join("real");
            let sym_subdir = probe_dir.join("sym");
            let sha_tmp = real_subdir.join("steery-guard-sha");
            let sha_file_sym = real_subdir.join("steery-guard-sha-link");
            let payload = b"steery-guard-pin-probe";
            let sha_and_nofollow_any_ok = if std::fs::create_dir_all(&real_subdir).is_ok()
                && std::fs::write(&sha_tmp, payload).is_ok()
                && symlink(&real_subdir, &sym_subdir).is_ok()
                && symlink(&sha_tmp, &sha_file_sym).is_ok()
            {
                let expected = hex::encode(Sha256::digest(payload));
                let good = router::verify_binary_pin(&BinaryPin::PathAndSha256 {
                    path: sha_tmp.clone(),
                    sha256_hex: expected.clone(),
                })
                .is_ok();
                let bad = router::verify_binary_pin(&BinaryPin::PathAndSha256 {
                    path: sha_tmp,
                    sha256_hex: "0".repeat(64),
                })
                .is_err();
                let parent_symlink_rejected =
                    router::verify_binary_pin(&BinaryPin::PathAndSha256 {
                        path: sym_subdir.join("steery-guard-sha"),
                        sha256_hex: expected.clone(),
                    })
                    .is_err();
                let leaf_symlink_rejected = router::verify_binary_pin(&BinaryPin::PathAndSha256 {
                    path: sha_file_sym,
                    sha256_hex: expected,
                })
                .is_err();
                good && bad && parent_symlink_rejected && leaf_symlink_rejected
            } else {
                false
            };

            tampered_rejected
                && adhoc_identifier_spoof_rejected
                && adhoc_path_spoof_rejected
                && apple_system_no_ou_rejected
                && sha_and_nofollow_any_ok
        } else {
            false
        };
        let _ = std::fs::remove_dir_all(&probe_dir);
        res
    };

    #[cfg(not(target_os = "macos"))]
    let platform_ok = {
        let tmp = std::env::temp_dir().join(format!("steery-guard-nonmac-{}", Uuid::now_v7()));
        let res = if std::fs::write(&tmp, b"probe").is_ok() {
            let rejected = router::verify_binary_pin(&BinaryPin::MacPathAndTeamId {
                path: tmp.clone(),
                team_id: "TEAM123456".into(),
            })
            .is_err();
            let _ = std::fs::remove_file(&tmp);
            rejected
        } else {
            false
        };
        res
    };

    reject_invalid_team_ids && platform_ok
}

#[cfg(target_os = "macos")]
fn peer_uid(fd: std::os::fd::RawFd) -> std::io::Result<libc::uid_t> {
    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    let rc = unsafe { libc::getpeereid(fd, &mut euid, &mut egid) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(euid)
}

#[cfg(target_os = "linux")]
fn peer_uid(fd: std::os::fd::RawFd) -> std::io::Result<libc::uid_t> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(cred.uid)
}

fn validate_peer_uid(fd: std::os::fd::RawFd) -> Result<libc::uid_t, String> {
    let uid = peer_uid(fd).map_err(|e| format!("peer UID lookup failed: {e}"))?;
    let expected_uid = unsafe { libc::getuid() };
    let expected_euid = unsafe { libc::geteuid() };
    if uid != expected_uid || uid != expected_euid {
        return Err(format!(
            "peer UID {uid} does not match guard UID {expected_uid}/{expected_euid}"
        ));
    }
    Ok(uid)
}

fn bind_guard_socket_atomic(socket_path: &std::path::Path) -> Result<UnixListener, String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};

    let parent = socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| "guard socket path must have a parent directory".to_owned())?;
    let expected_uid = unsafe { libc::geteuid() };

    match std::fs::symlink_metadata(parent) {
        Ok(meta) => {
            if (meta.mode() & libc::S_IFMT as u32) != libc::S_IFDIR as u32 {
                return Err(format!(
                    "guard run directory {} is not a real directory",
                    parent.display()
                ));
            }
            if meta.uid() != expected_uid {
                return Err(format!(
                    "guard run directory {} is not owned by current user",
                    parent.display()
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|e| format!("create guard run directory {}: {e}", parent.display()))?;
        }
        Err(err) => {
            return Err(format!(
                "lstat guard run directory {}: {err}",
                parent.display()
            ));
        }
    }

    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod 0700 {}: {e}", parent.display()))?;
    let dir_meta = std::fs::symlink_metadata(parent)
        .map_err(|e| format!("verify guard run directory {}: {e}", parent.display()))?;
    if (dir_meta.mode() & libc::S_IFMT as u32) != libc::S_IFDIR as u32
        || dir_meta.uid() != expected_uid
        || (dir_meta.mode() & 0o077) != 0
    {
        return Err(format!(
            "guard run directory {} failed 0700 owner verification",
            parent.display()
        ));
    }

    if let Ok(existing) = std::fs::symlink_metadata(socket_path) {
        if (existing.mode() & libc::S_IFMT as u32) != libc::S_IFSOCK as u32
            || existing.uid() != expected_uid
        {
            return Err(format!(
                "refusing to unlink non-socket or foreign path at {}",
                socket_path.display()
            ));
        }
        std::fs::remove_file(socket_path)
            .map_err(|e| format!("unlink stale guard socket {}: {e}", socket_path.display()))?;
    }

    // Bind and listen on a sibling staging path inside the verified 0700 directory, chmod 0600,
    // then atomically rename into place so `socket_path` is 0600 from creation without mutating
    // process-global umask.
    let nonce = u32::from_be_bytes(
        Uuid::now_v7().as_bytes()[12..16]
            .try_into()
            .unwrap_or([0; 4]),
    );
    let temp_path = parent.join(format!(".g{nonce:08x}"));
    let listener = UnixListener::bind(&temp_path)
        .map_err(|e| format!("bind staged guard socket {}: {e}", temp_path.display()))?;
    if let Err(err) = (|| -> Result<(), String> {
        std::fs::set_permissions(&temp_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 staged guard socket: {e}"))?;
        let tmp_meta = std::fs::symlink_metadata(&temp_path)
            .map_err(|e| format!("lstat staged guard socket: {e}"))?;
        if (tmp_meta.mode() & libc::S_IFMT as u32) != libc::S_IFSOCK as u32
            || tmp_meta.uid() != expected_uid
            || (tmp_meta.mode() & 0o777) != 0o600
        {
            return Err("staged guard socket failed 0600 owner verification".to_owned());
        }
        std::fs::rename(&temp_path, socket_path)
            .map_err(|e| format!("atomic rename guard socket: {e}"))?;
        let sock_meta = std::fs::symlink_metadata(socket_path)
            .map_err(|e| format!("lstat bound guard socket: {e}"))?;
        if (sock_meta.mode() & libc::S_IFMT as u32) != libc::S_IFSOCK as u32
            || sock_meta.uid() != expected_uid
            || (sock_meta.mode() & 0o777) != 0o600
            || sock_meta.ino() != tmp_meta.ino()
        {
            let _ = std::fs::remove_file(socket_path);
            return Err("bound guard socket failed 0600 owner/inode verification".to_owned());
        }
        Ok(())
    })() {
        let _ = std::fs::remove_file(&temp_path);
        return Err(err);
    }

    Ok(listener)
}

const MAX_CONCURRENT_PEERS: usize = 64;
const PEER_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

struct PeerSlotGuard(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl PeerSlotGuard {
    fn try_acquire(counter: &std::sync::Arc<std::sync::atomic::AtomicUsize>) -> Option<Self> {
        let mut current = counter.load(std::sync::atomic::Ordering::Acquire);
        loop {
            if current >= MAX_CONCURRENT_PEERS {
                return None;
            }
            match counter.compare_exchange_weak(
                current,
                current + 1,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self(std::sync::Arc::clone(counter))),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for PeerSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::Release);
    }
}

fn handle_peer_stream(
    stream: std::os::unix::net::UnixStream,
    router: &std::sync::Mutex<GuardRouter>,
    allowed_peers: &[PeerIdentityPin],
    io_timeout: std::time::Duration,
    permit_unconfined: bool,
) {
    if let Err(err) = stream.set_read_timeout(Some(io_timeout)) {
        eprintln!("steery-guard: rejecting peer without read timeout: {err}");
        return;
    }
    if let Err(err) = stream.set_write_timeout(Some(io_timeout)) {
        eprintln!("steery-guard: rejecting peer without write timeout: {err}");
        return;
    }
    let fd = stream.as_raw_fd();
    if let Err(err) = validate_peer_uid(fd) {
        eprintln!("steery-guard: rejecting peer: {err}");
        return;
    }
    match verify_peer_socket_confinement(fd, allowed_peers) {
        Ok(report)
            if report.network_blocked_by_kernel
                && report.confinement_verified
                && report.peer_identity_verified => {}
        Ok(report) if permit_unconfined => {
            eprintln!(
                "steery-guard: permitting debug peer pid {} without full confinement/identity: {}",
                report.pid, report.detail
            );
        }
        Ok(report) => {
            eprintln!(
                "steery-guard: rejecting peer pid {} without verified confinement/identity: {}",
                report.pid, report.detail
            );
            return;
        }
        Err(err) if permit_unconfined => {
            eprintln!("steery-guard: permitting debug unconfined peer: {err}");
        }
        Err(err) => {
            eprintln!("steery-guard: rejecting unconfined or untrusted peer: {err}");
            return;
        }
    }
    while let Ok((req, _)) = recv_envelope(fd) {
        let (res, attach_fd) = {
            let mut guard = router.lock().unwrap_or_else(|e| e.into_inner());
            guard.handle(TargetRole::MacUi, req, now_unix())
        };
        if send_envelope(fd, &res, attach_fd.as_ref().map(|f| f.as_raw_fd())).is_err() {
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_serve(
    socket_path: PathBuf,
    strict_byok: bool,
    upstream: Option<String>,
    blob_dir: Option<PathBuf>,
    home_dir: Option<PathBuf>,
    allowed_peer_binaries: Vec<PathBuf>,
    allowed_peer_team_id: Option<String>,
    allowed_peer_identifiers: Vec<String>,
    allow_unconfined_debug: bool,
) {
    let mut allowed_peers = Vec::new();
    for path in allowed_peer_binaries {
        let pin = PeerIdentityPin::from_binary_path(&path)
            .unwrap_or_else(|e| panic!("invalid --allowed-peer-binary {}: {e}", path.display()));
        allowed_peers.push(pin);
    }
    if let Some(team_id) = allowed_peer_team_id {
        let idents = if allowed_peer_identifiers.is_empty() {
            vec!["dev.steery.app".into(), "dev.steery.ui.locked".into()]
        } else {
            allowed_peer_identifiers
        };
        for signing_identifier in idents {
            allowed_peers.push(PeerIdentityPin::MacTeamAndIdentifier {
                team_id: team_id.clone(),
                signing_identifier,
                path: None,
            });
        }
    }
    let allowed_peers = std::sync::Arc::new(allowed_peers);

    let listener = bind_guard_socket_atomic(&socket_path).expect("bind hardened guard socket");
    let mode = if strict_byok {
        GuardMode::StrictByok
    } else {
        GuardMode::Default
    };
    let mut router = GuardRouter::new(
        mode,
        "http://127.0.0.1:0/mcp".into(),
        std::env::current_exe()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
    );
    router.egress.upstream_base_url = upstream;
    router.blob_dir = blob_dir;
    if let Some(h) = home_dir {
        router.home_dir = Some(h);
    }
    router.allow_spawn_os_open = true;
    let router = std::sync::Arc::new(std::sync::Mutex::new(router));
    let active_peers = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let permit_unconfined = cfg!(debug_assertions) && allow_unconfined_debug;

    while let Ok((stream, _)) = listener.accept() {
        let Some(slot) = PeerSlotGuard::try_acquire(&active_peers) else {
            eprintln!(
                "steery-guard: rejecting peer: concurrent peer limit ({MAX_CONCURRENT_PEERS}) reached"
            );
            continue;
        };
        let router = std::sync::Arc::clone(&router);
        let allowed_peers = std::sync::Arc::clone(&allowed_peers);
        if let Err(err) = std::thread::Builder::new()
            .name("steery-guard-peer".into())
            .spawn(move || {
                let _slot = slot;
                handle_peer_stream(
                    stream,
                    &router,
                    &allowed_peers,
                    PEER_IO_TIMEOUT,
                    permit_unconfined,
                );
            })
        {
            eprintln!("steery-guard: failed to spawn peer thread: {err}");
        }
    }
}
