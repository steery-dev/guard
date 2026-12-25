//! `steery-guard`: Public Guard supervisor, live confinement auditor, codegen CLI,
//! `self_built_device` enrollment, opt-in manual update verification, and self-confining
//! headless engine launcher (`PolyForm-Shield-1.0.0`).

mod router;

use std::ffi::{CStr, CString};
use std::io::{Read, Write};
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
use serde::Serialize;
use sha2::{Digest, Sha256};
use steery_guard_core::chain::{
    CHAIN_VERSION, ChainEntry, ChainEntryBody, ChainError, DeviceClass, KeyLevel, VerifiedChain,
};
use steery_guard_core::ffi::{
    steery_guard_sanitize_biometric_reason, steery_guard_string_free,
    steery_guard_strip_terminal_escapes, steery_guard_verify_peer_confinement_json,
};
use steery_guard_core::update::{
    GuardUpdatePolicy, SignedGuardManifest, UpdateError, UpdateVerdict, verify_guard_update,
};
use steery_guard_ipc::codegen::{generate_envelope_schema_json, generate_swift_op_enum};
use steery_guard_ipc::policy::CatalogOpId;
use steery_guard_ipc::{
    BlobPurpose, EnvelopePayload, ErrorCode, FrameKind, GuardMessage, GuardMode, IpcEnvelope,
    NetBlobFetch, NetCatalogCall, PROTOCOL_VERSION, SysPing, TargetRole,
};
use steery_guard_sandbox::linux::{
    AT_EMPTY_PATH, ENGINE_BIN_FD, ENOSYS_U32, EPERM_U32, LANDLOCK_ACCESS_FS_IOCTL_DEV,
    LANDLOCK_ACCESS_FS_REFER, LANDLOCK_ACCESS_FS_TRUNCATE, LANDLOCK_ACCESS_NET_BIND_TCP,
    LANDLOCK_ACCESS_NET_CONNECT_TCP, LandlockPathBeneathAttr, LinuxArch, SECCOMP_RET_ALLOW,
    SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS, SeccompData, build_seccomp_allowlist_bpf,
    eval_seccomp_bpf, landlock_ruleset_attr_for_abi,
};
use steery_guard_sandbox::transport::{peer_pid, recv_envelope, send_envelope};
use uuid::Uuid;

use crate::router::GuardRouter;

const GUARD_VERSION: &str = "guard-v1.0.0";
const GUARD_REPO_URL: &str = "https://github.com/steery-dev/guard";

#[derive(Parser)]
#[command(name = "steery-guard", about = "Steery Public Guard (PolyForm Shield 1.0.0)")]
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
    /// Run live two-process OS confinement + IPC + SCM_RIGHTS + Linux BPF/Landlock + FFI audit.
    Audit {
        #[arg(long)]
        live: bool,
        #[arg(long)]
        json: bool,
    },
    /// Enroll a customer self-built Guard (`self_built_device`) approved by 1 live Member signed Go.
    EnrollSelfBuilt {
        /// Run an offline self-verification proving policy-enabled enrollment and disabled-policy rejection.
        #[arg(long)]
        self_verify: bool,
        /// Existing trust_chain entries JSON file to append the enrolled self-built device to.
        #[arg(long)]
        chain: Option<PathBuf>,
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
    /// Verify slow-track Public Guard updates (`VerifiedAuto` or opt-in `ManualApproval`).
    Update {
        #[command(subcommand)]
        sub: UpdateCmd,
    },
    /// Bind a 0600 Unix domain socket and serve the Guard IPC router for one peer session.
    Serve {
        #[arg(long)]
        socket: PathBuf,
        #[arg(long)]
        strict_byok: bool,
    },
    /// Generate JSON Schema and Swift IPC enum directly from `crates/steery-guard-ipc`.
    Codegen {
        #[arg(long)]
        schema: Option<PathBuf>,
        #[arg(long)]
        swift: Option<PathBuf>,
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
    /// Verify a signed slow-track Guard update manifest against an external pinned root key.
    Check {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        binary: PathBuf,
        #[arg(long)]
        root_pk_b64: String,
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
    /// Run offline verification of VerifiedAuto, ManualApproval, anti-rollback, and hash-mismatch checks.
    SelfVerify {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Serialize)]
struct LiveAuditReport {
    platform: &'static str,
    external_kernel_confinement: bool,
    confinement_detail: String,
    ping_roundtrip_ok: bool,
    scm_rights_readonly_fd_ok: bool,
    scm_rights_write_denied: bool,
    unauthorized_op_denied: bool,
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
        bpf_ok &= eval_seccomp_bpf(&prog, &SeccompData { nr: 0, arch: wrong, args: [0; 6] })
            == Ok(SECCOMP_RET_KILL_PROCESS);
        for nr in [arch.nr_clone3(), arch.nr_openat2()] {
            bpf_ok &= eval_seccomp_bpf(&prog, &SeccompData { nr, arch: good, args: [0; 6] })
                == Ok(SECCOMP_RET_ERRNO | ENOSYS_U32);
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
            [(1u64 << 32) | (ENGINE_BIN_FD as u64), 0, 0, 0, AT_EMPTY_PATH as u64, 0],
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
        for write_flag in [0x1u64, 0x2, 0x40, 0x200, 0x40_0000] {
            bpf_ok &= eval_seccomp_bpf(
                &prog,
                &SeccompData {
                    nr: arch.nr_openat(),
                    arch: good,
                    args: [0, 0, write_flag, 0, 0, 0],
                },
            ) == Ok(SECCOMP_RET_ERRNO | EPERM_U32);
        }
        let blocked: &[u32] = match arch {
            LinuxArch::X86_64 => &[41, 42, 49, 59, 101, 425],
            LinuxArch::Aarch64 => &[198, 203, 200, 221, 117, 425],
        };
        for &nr in blocked {
            bpf_ok &= eval_seccomp_bpf(&prog, &SeccompData { nr, arch: good, args: [0; 6] })
                == Ok(SECCOMP_RET_ERRNO | EPERM_U32);
        }
        for &nr in arch.unconditional_allowlist() {
            bpf_ok &= eval_seccomp_bpf(&prog, &SeccompData { nr, arch: good, args: [0; 6] })
                == Ok(SECCOMP_RET_ALLOW);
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
        && a5.handled_access_net == (LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP);

    (bpf_ok, landlock_ok, x86_len, arm_len)
}

fn verify_ffi_bridge() -> bool {
    unsafe {
        let rtl_in = CString::new("Approve \u{202E}evil\u{0007} cmd").unwrap();
        let clean_ptr = steery_guard_sanitize_biometric_reason(rtl_in.as_ptr(), 120);
        let clean = CStr::from_ptr(clean_ptr).to_str().unwrap_or_default().to_owned();
        steery_guard_string_free(clean_ptr);

        let esc = '\u{1b}';
        let ansi_in = CString::new(format!("hello {esc}[31mred{esc}[0m")).unwrap();
        let stripped_ptr = steery_guard_strip_terminal_escapes(ansi_in.as_ptr());
        let stripped = CStr::from_ptr(stripped_ptr).to_str().unwrap_or_default().to_owned();
        steery_guard_string_free(stripped_ptr);

        let conf_ptr = steery_guard_verify_peer_confinement_json(std::process::id());
        let conf_ok = serde_json::from_str::<serde_json::Value>(
            CStr::from_ptr(conf_ptr).to_str().unwrap_or_default(),
        )
        .map(|v| v["ok"] == false)
        .unwrap_or(false);
        steery_guard_string_free(conf_ptr);

        clean == "Approve evil cmd" && stripped == "hello red" && conf_ok
    }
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
        #[cfg(not(target_os = "macos"))]
        {
            eprintln!("--internal-lock-headless is macOS-only");
            std::process::exit(2);
        }
    }
    if raw_args.get(1).map(String::as_str) == Some("--internal-engine-stub") {
        run_locked_engine_stub();
        return;
    }

    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Version { guard: _, json } => run_version(json),
        Cmd::Audit { live, json } => run_audit(live, json),
        Cmd::EnrollSelfBuilt {
            self_verify,
            chain,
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
                root_pk_b64,
                installed_seq,
                manual,
                local_probe_ok,
                json,
            } => run_update_check(
                manifest,
                binary,
                root_pk_b64,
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
        } => run_serve(socket, strict_byok),
        Cmd::Codegen { schema, swift } => {
            if let Some(p) = schema {
                std::fs::write(&p, generate_envelope_schema_json()).expect("write schema");
            }
            if let Some(p) = swift {
                std::fs::write(&p, generate_swift_op_enum()).expect("write swift");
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
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    } else {
        println!(
            "{GUARD_VERSION} (protocol=v{PROTOCOL_VERSION}, license=PolyForm-Shield-1.0.0, repo={GUARD_REPO_URL})"
        );
    }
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

fn run_enroll_self_verify(as_json: bool) {
    let ws = Uuid::now_v7();
    let member = Uuid::now_v7();
    let existing_sk = generate_p256_key();
    let existing_pk_b64 = URL_SAFE_NO_PAD.encode(existing_sk.verifying_key().to_sec1_bytes());

    let mut genesis = ChainEntry {
        v: CHAIN_VERSION,
        prev_head: String::new(),
        body: ChainEntryBody::Genesis {
            workspace_id: ws,
            creator: member,
            key_id: "existing-hardware-key".into(),
            public_key_sec1_b64: existing_pk_b64,
            allow_self_built_devices: true,
        },
        signatures: vec![],
    };
    genesis.signatures.push(genesis.sign_for_key("existing-hardware-key", &existing_sk));
    let genesis_hash = genesis.entry_hash();

    let self_built_sk = generate_p256_key();
    let self_built_pk_b64 = URL_SAFE_NO_PAD.encode(self_built_sk.verifying_key().to_sec1_bytes());
    let mut add = ChainEntry {
        v: CHAIN_VERSION,
        prev_head: genesis_hash.clone(),
        body: ChainEntryBody::DeviceAdded {
            member,
            key_id: "self-built-mac-guard".into(),
            public_key_sec1_b64: self_built_pk_b64,
            level: KeyLevel::Member,
            class: DeviceClass::SelfBuiltDevice,
        },
        signatures: vec![],
    };
    // Enrolled via 1 live Member signed Go + proof-of-possession by the new device key (no Apple Team ID needed).
    add.signatures.push(add.sign_for_key("existing-hardware-key", &existing_sk));
    add.signatures.push(add.sign_for_key("self-built-mac-guard", &self_built_sk));

    let verified = VerifiedChain::verify(&[genesis.clone(), add.clone()], Some(&genesis_hash), Some(&genesis_hash))
        .expect("self_built_device enrollment must succeed when policy enabled");
    let enrolled_ok = verified.allow_self_built_devices
        && verified.live_keys.get("self-built-mac-guard").map(|k| k.class)
            == Some(DeviceClass::SelfBuiltDevice);

    // Now verify that when workspace policy disables self-built devices, enrollment fails closed.
    let mut disabled_genesis = genesis;
    if let ChainEntryBody::Genesis {
        ref mut allow_self_built_devices,
        ..
    } = disabled_genesis.body
    {
        *allow_self_built_devices = false;
    }
    disabled_genesis.signatures.clear();
    disabled_genesis
        .signatures
        .push(disabled_genesis.sign_for_key("existing-hardware-key", &existing_sk));
    let disabled_hash = disabled_genesis.entry_hash();
    let mut blocked_add = add;
    blocked_add.prev_head = disabled_hash.clone();
    blocked_add.signatures.clear();
    blocked_add
        .signatures
        .push(blocked_add.sign_for_key("existing-hardware-key", &existing_sk));
    blocked_add
        .signatures
        .push(blocked_add.sign_for_key("self-built-mac-guard", &self_built_sk));
    let policy_gate_ok = matches!(
        VerifiedChain::verify(&[disabled_genesis, blocked_add], Some(&disabled_hash), None),
        Err(ChainError::SelfBuiltDisabled)
    );

    let all_ok = enrolled_ok && policy_gate_ok;
    let out = serde_json::json!({
        "self_built_enrolled_with_member_go": enrolled_ok,
        "policy_disabled_rejected": policy_gate_ok,
        "head_hash": verified.head_hash,
        "live_key_count": verified.live_keys.len(),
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
    let mut entries: Vec<ChainEntry> = serde_json::from_str(&raw).expect("parse trust_chain JSON");
    let before = VerifiedChain::verify(&entries, pinned_genesis.as_deref(), pinned_head.as_deref())
        .expect("verify existing trust_chain");

    let priv_bytes = URL_SAFE_NO_PAD
        .decode(&approver_priv_b64)
        .expect("decode approver private key base64url");
    let approver_sk = SigningKey::from_slice(&priv_bytes).expect("parse P-256 private scalar");

    let new_sk = generate_p256_key();
    let new_pk_b64 = URL_SAFE_NO_PAD.encode(new_sk.verifying_key().to_sec1_bytes());
    let new_sk_b64 = URL_SAFE_NO_PAD.encode(new_sk.to_bytes());

    let mut entry = ChainEntry {
        v: CHAIN_VERSION,
        prev_head: before.head_hash.clone(),
        body: ChainEntryBody::DeviceAdded {
            member: member_id,
            key_id: device_key_id.clone(),
            public_key_sec1_b64: new_pk_b64.clone(),
            level: KeyLevel::Member,
            class: DeviceClass::SelfBuiltDevice,
        },
        signatures: vec![],
    };
    entry
        .signatures
        .push(entry.sign_for_key(&approver_key_id, &approver_sk));
    entry
        .signatures
        .push(entry.sign_for_key(&device_key_id, &new_sk));
    entries.push(entry);

    let after = VerifiedChain::verify(
        &entries,
        Some(&before.genesis_hash),
        Some(&before.head_hash),
    )
    .expect("verify updated trust_chain with self_built_device");

    if let Some(dest) = out_path {
        std::fs::write(&dest, serde_json::to_string_pretty(&entries).unwrap())
            .expect("write updated chain JSON");
    }

    let report = serde_json::json!({
        "verdict": "ENROLLED",
        "device_class": "self_built_device",
        "device_key_id": device_key_id,
        "device_public_key_sec1_b64": new_pk_b64,
        "device_private_key_b64": new_sk_b64,
        "workspace_id": after.workspace_id,
        "new_head_hash": after.head_hash,
        "live_key_count": after.live_keys.len(),
    });
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        println!("Enrolled self_built_device `{}` -> head {}", device_key_id, after.head_hash);
    }
}

fn run_update_check(
    manifest_path: PathBuf,
    binary_path: PathBuf,
    root_pk_b64: String,
    installed_seq: u64,
    manual: bool,
    local_probe_ok: bool,
    as_json: bool,
) {
    let manifest_raw = std::fs::read_to_string(&manifest_path).expect("read manifest JSON");
    let manifest: SignedGuardManifest =
        serde_json::from_str(&manifest_raw).expect("parse manifest JSON");
    let binary = std::fs::read(&binary_path).expect("read candidate binary");
    let pk_raw = URL_SAFE_NO_PAD
        .decode(&root_pk_b64)
        .expect("decode root public key");
    let root_vk = VerifyingKey::from_sec1_bytes(&pk_raw).expect("parse P-256 SEC1 root key");
    let policy = if manual {
        GuardUpdatePolicy::ManualApproval
    } else {
        GuardUpdatePolicy::VerifiedAuto
    };
    let probe = if local_probe_ok { Some(true) } else { None };
    match verify_guard_update(&manifest, &binary, installed_seq, &root_vk, policy, probe) {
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
    let root_sk = generate_p256_key();
    let root_vk = *root_sk.verifying_key();
    let binary = b"steery-guard-reproducible-macho-payload-v1.1.0";
    let sha = hex::encode(Sha256::digest(binary));
    let commit = "c52c822d1d6a483c8f75a7f2e98449b672fa5989".to_string();

    let mut manifest = SignedGuardManifest {
        guard_tag: "guard-v1.1.0".into(),
        seq: 2,
        git_commit: commit.clone(),
        target_triple: "aarch64-apple-darwin".into(),
        binary_sha256: sha,
        attestation_url: "https://github.com/steery-dev/guard/attestations/1".into(),
        rekor_log_url: "https://search.sigstore.dev/?logIndex=424242".into(),
        root_signature_der_b64: String::new(),
    };
    manifest.sign(&root_sk);

    let auto_ok = matches!(
        verify_guard_update(&manifest, binary, 1, &root_vk, GuardUpdatePolicy::VerifiedAuto, Some(true)),
        Ok(UpdateVerdict::ReadyToApplyAuto { .. })
    );
    let manual_res = verify_guard_update(
        &manifest,
        binary,
        1,
        &root_vk,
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
                && checks.anti_rollback_ok
                && checks.sha256_ok
                && checks.local_probe_ok == Some(true),
            git_commit_url,
        ),
        _ => (false, String::new()),
    };
    let rollback_blocked = matches!(
        verify_guard_update(&manifest, binary, 2, &root_vk, GuardUpdatePolicy::VerifiedAuto, None),
        Err(UpdateError::Rollback { candidate: 2, installed: 2 })
    );
    let tamper_blocked = matches!(
        verify_guard_update(&manifest, b"tampered", 1, &root_vk, GuardUpdatePolicy::VerifiedAuto, None),
        Err(UpdateError::BinaryHashMismatch)
    );

    let all_ok = auto_ok && manual_ok && rollback_blocked && tamper_blocked;
    let out = serde_json::json!({
        "verified_auto_ok": auto_ok,
        "manual_approval_ok": manual_ok,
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
    let (_res2, maybe_fd) = recv_envelope(3).expect("recv blob res");
    let ro_fd = maybe_fd.expect("expected SCM_RIGHTS RO FD");
    let mut file = std::fs::File::from(ro_fd);
    let mut content = String::new();
    file.read_to_string(&mut content).expect("read RO FD");
    let write_denied = file.write_all(b"tamper").is_err();
    let ro_ok = content.contains("steery-guard-ro-blob") && write_denied;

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

fn run_audit(live: bool, as_json: bool) {
    let (bpf_ok, landlock_ok, x86_insns, arm_insns) = verify_linux_bpf_and_landlock();
    let ffi_ok = verify_ffi_bridge();

    if !live {
        let ok = bpf_ok && landlock_ok && ffi_ok;
        println!(
            "static audit {} (linux bpf_vm={bpf_ok} x86_64={x86_insns} aarch64={arm_insns}, landlock_abi={landlock_ok}, ffi={ffi_ok})",
            if ok { "VERIFIED" } else { "FAILED" }
        );
        if !ok {
            std::process::exit(1);
        }
        return;
    }

    #[cfg(target_os = "macos")]
    {
        let self_exe = std::env::current_exe().expect("current_exe");
        let child = steery_guard_sandbox::macos::spawn_locked_headless(
            &self_exe,
            &self_exe,
            &["--internal-engine-stub"],
        )
        .expect("spawn_locked_headless");

        let mut router = GuardRouter::new(
            GuardMode::StrictByok,
            "http://127.0.0.1:0/mcp".into(),
            self_exe.to_string_lossy().into_owned(),
        );
        let fd = child.ipc_fd.as_raw_fd();
        let mut ping_ok = false;
        let mut mask = 0u64;

        for _ in 0..4 {
            let (req, _) = recv_envelope(fd).expect("recv from locked child");
            if req.id == 13
                && let EnvelopePayload::Message(GuardMessage::SysPing(SysPing { nonce })) =
                    req.payload
            {
                mask = nonce;
                break;
            }
            if req.id == 10 {
                ping_ok = true;
            }
            let (res, attach_fd) = router.handle(TargetRole::RustEngine, req, now_unix());
            send_envelope(fd, &res, attach_fd.as_ref().map(|f| f.as_raw_fd()))
                .expect("send to locked child");
        }
        let external_ok = child.confinement.network_blocked_by_kernel;
        let detail = child.confinement.detail.clone();
        let _status = child.wait();

        let ro_ok = (mask & 1) != 0;
        let write_denied = (mask & 2) != 0;
        let unauth_denied = (mask & 4) != 0;
        let all_ok = external_ok
            && ping_ok
            && ro_ok
            && write_denied
            && unauth_denied
            && bpf_ok
            && landlock_ok
            && ffi_ok;

        let report = LiveAuditReport {
            platform: "macos",
            external_kernel_confinement: external_ok,
            confinement_detail: detail,
            ping_roundtrip_ok: ping_ok,
            scm_rights_readonly_fd_ok: ro_ok,
            scm_rights_write_denied: write_denied,
            unauthorized_op_denied: unauth_denied,
            linux_bpf_vm_verified: bpf_ok,
            linux_landlock_abi_verified: landlock_ok,
            ffi_bridge_verified: ffi_ok,
            linux_x86_64_bpf_insns: x86_insns,
            linux_aarch64_bpf_insns: arm_insns,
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
    #[cfg(not(target_os = "macos"))]
    {
        let all_ok = bpf_ok && landlock_ok && ffi_ok;
        let report = LiveAuditReport {
            platform: std::env::consts::OS,
            external_kernel_confinement: false,
            confinement_detail: "live stub audit runs on macOS/Linux host".into(),
            ping_roundtrip_ok: false,
            scm_rights_readonly_fd_ok: false,
            scm_rights_write_denied: false,
            unauthorized_op_denied: false,
            linux_bpf_vm_verified: bpf_ok,
            linux_landlock_abi_verified: landlock_ok,
            ffi_bridge_verified: ffi_ok,
            linux_x86_64_bpf_insns: x86_insns,
            linux_aarch64_bpf_insns: arm_insns,
            verdict: if all_ok { "STATIC_VERIFIED" } else { "FAILED" },
        };
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
        if !all_ok {
            std::process::exit(1);
        }
    }
}

fn run_serve(socket_path: PathBuf, strict_byok: bool) {
    let _ = std::fs::remove_file(&socket_path);
    let listener = UnixListener::bind(&socket_path).expect("bind guard socket");
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod 0600 guard socket");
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
    if let Ok((stream, _)) = listener.accept() {
        let fd = stream.as_raw_fd();
        let pid = peer_pid(fd).expect("verify LOCAL_PEERPID/SO_PEERCRED");
        let _ = steery_guard_core::confinement::verify_peer_confinement(pid);
        while let Ok((req, _)) = recv_envelope(fd) {
            let (res, attach_fd) = router.handle(TargetRole::MacUi, req, now_unix());
            if send_envelope(fd, &res, attach_fd.as_ref().map(|f| f.as_raw_fd())).is_err() {
                break;
            }
        }
    }
}
