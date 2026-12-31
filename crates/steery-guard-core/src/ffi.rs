//! C-ABI / Swift FFI surface for `steery-guard-core` (matching `crates/steery-mls/src/ffi.rs`
//! so macOS, Linux, and iOS share ONE single Rust cryptographic and trust engine).

use std::collections::{BTreeMap, HashMap};
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::VerifyingKey;
use serde::Deserialize;
use serde_json::json;
use steery_guard_ipc::policy::{sanitize_biometric_reason, strip_terminal_escapes};
use steery_guard_ipc::{ErrorCode, GuardMode, NetCatalogCall, TargetRole};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::chain::{ChainEntry, Envelope, VerifiedChain};
use crate::confinement::{PeerIdentityPin, verify_peer_socket_confinement};
use crate::crypto::RootKey;
use crate::egress::{
    CardResponseLevel, CardResponseStance, GuardEgressGate, SealCardAnswerRequest, err_env,
    fetch_and_verify_card_for_answer, parse_uncompressed_sec1_p256,
};
use crate::update::{
    GuardUpdatePolicy, SignedGuardManifest, TrustedRootKeySet, current_target_triple,
    verify_guard_update,
};

/// Verifies a workspace `trust_chain` (including workspace ID binding, owner/quorum authz,
/// `self_built_device` enrollment, and rollback pin).
///
/// # Safety
/// `entries_json`, `expected_workspace_id`, `pinned_genesis`, and `pinned_head` must be valid
/// NUL-terminated UTF-8 strings (`pinned_genesis` and `pinned_head` may be null).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn steery_guard_verify_chain_json(
    entries_json: *const c_char,
    expected_workspace_id: *const c_char,
    pinned_genesis: *const c_char,
    pinned_head: *const c_char,
) -> *mut c_char {
    let res = (|| -> Result<serde_json::Value, String> {
        let raw = cstr_req(entries_json, "entries_json")?;
        let ws_raw = cstr_req(expected_workspace_id, "expected_workspace_id")?;
        let expected_ws =
            uuid::Uuid::parse_str(&ws_raw).map_err(|e| format!("invalid workspace UUID: {e}"))?;
        let genesis = cstr_opt(pinned_genesis)?;
        let head = cstr_opt(pinned_head)?;
        let entries: Vec<Envelope<ChainEntry>> =
            serde_json::from_str(&raw).map_err(|e| format!("invalid entries JSON: {e}"))?;
        let verified =
            VerifiedChain::verify(&entries, expected_ws, genesis.as_deref(), head.as_deref())
                .map_err(|e| e.to_string())?;
        Ok(json!({
            "ok": true,
            "workspace_id": verified.workspace_id,
            "genesis_hash": verified.genesis_hash,
            "head_hash": verified.head_hash,
            "live_key_count": verified.live_key_count(),
        }))
    })();
    into_c_string(match res {
        Ok(v) => v.to_string(),
        Err(e) => json!({ "ok": false, "error": e }).to_string(),
    })
}

#[derive(Deserialize)]
struct FfiRootKeySet {
    threshold: usize,
    keys: BTreeMap<String, String>,
}

/// Verifies a signed slow-track Guard update manifest (`VerifiedAuto` or `ManualApproval`)
/// against a 2-of-N threshold root key set JSON (`{"threshold":2,"keys":{"id":"<sec1-b64>"}}`).
///
/// # Safety
/// All non-null pointers must be valid NUL-terminated UTF-8 strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn steery_guard_verify_update_json(
    manifest_json: *const c_char,
    roots_json: *const c_char,
    binary_bytes_b64: *const c_char,
    installed_seq: u64,
    manual_approval: bool,
) -> *mut c_char {
    let res = (|| -> Result<serde_json::Value, String> {
        let m_raw = cstr_req(manifest_json, "manifest_json")?;
        let r_raw = cstr_req(roots_json, "roots_json")?;
        let bin_b64 = cstr_req(binary_bytes_b64, "binary_bytes_b64")?;
        let manifest: SignedGuardManifest =
            serde_json::from_str(&m_raw).map_err(|e| format!("manifest JSON: {e}"))?;
        let parsed_roots: FfiRootKeySet =
            serde_json::from_str(&r_raw).map_err(|e| format!("roots JSON: {e}"))?;
        let mut vk_map = BTreeMap::new();
        for (kid, pk_b64) in parsed_roots.keys {
            let pk_raw = URL_SAFE_NO_PAD
                .decode(pk_b64)
                .map_err(|_| format!("invalid base64 for root key '{kid}'"))?;
            let vk = VerifyingKey::from_sec1_bytes(&pk_raw)
                .map_err(|_| format!("invalid P-256 SEC1 key for '{kid}'"))?;
            vk_map.insert(kid, vk);
        }
        let roots =
            TrustedRootKeySet::new(parsed_roots.threshold, vk_map).map_err(|e| e.to_string())?;
        let bin = URL_SAFE_NO_PAD
            .decode(bin_b64)
            .map_err(|_| "invalid binary base64".to_string())?;
        let pol = if manual_approval {
            GuardUpdatePolicy::ManualApproval
        } else {
            GuardUpdatePolicy::VerifiedAuto
        };
        let verdict = verify_guard_update(
            &manifest,
            &bin,
            installed_seq,
            current_target_triple(),
            &roots,
            pol,
            None,
        )
        .map_err(|e| e.to_string())?;
        Ok(json!({ "ok": true, "verdict": verdict }))
    })();
    into_c_string(match res {
        Ok(v) => v.to_string(),
        Err(e) => json!({ "ok": false, "error": e }).to_string(),
    })
}

/// Sanitizes text for Apple `LAContext.localizedReason` (strips RTL bidi & control chars).
///
/// # Safety
/// `input` must be a valid NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn steery_guard_sanitize_biometric_reason(
    input: *const c_char,
    max_chars: usize,
) -> *mut c_char {
    let text = cstr_req(input, "input").unwrap_or_default();
    into_c_string(sanitize_biometric_reason(&text, max_chars))
}

/// Strips ANSI CSI/OSC escape sequences from text crossing Guard boundaries.
///
/// # Safety
/// `input` must be a valid NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn steery_guard_strip_terminal_escapes(input: *const c_char) -> *mut c_char {
    let text = cstr_req(input, "input").unwrap_or_default();
    into_c_string(strip_terminal_escapes(&text))
}

/// Externally verifies OS kernel confinement AND pinned peer binary/code-signature identity
/// bound atomically to a connected `AF_UNIX` socket (`LOCAL_PEERTOKEN`,
/// `sandbox_check_by_audit_token`, and `SecCode` on macOS; `SO_PEERCRED`, `Seccomp: 2`,
/// `NoNewPrivs: 1`, `ns/net`, and `/proc/<pid>/exe` SHA-256 on Linux).
///
/// # Safety
/// `allowed_peers_json` must be a valid NUL-terminated UTF-8 JSON array of `PeerIdentityPin` objects.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn steery_guard_verify_peer_socket_confinement_json(
    peer_fd: i32,
    allowed_peers_json: *const c_char,
) -> *mut c_char {
    let out = (|| -> Result<serde_json::Value, String> {
        let raw = cstr_req(allowed_peers_json, "allowed_peers_json")?;
        let pins: Vec<PeerIdentityPin> =
            serde_json::from_str(&raw).map_err(|e| format!("invalid allowed_peers_json: {e}"))?;
        let rep = verify_peer_socket_confinement(peer_fd, &pins).map_err(|e| e.to_string())?;
        Ok(json!({
            "ok": true,
            "pid": rep.pid,
            "network_blocked_by_kernel": rep.network_blocked_by_kernel,
            "confinement_verified": rep.confinement_verified,
            "peer_identity_verified": rep.peer_identity_verified,
            "peer_executable_path": rep.peer_executable_path,
            "detail": rep.detail,
        }))
    })();
    let val = match out {
        Ok(v) => v,
        Err(e) => json!({ "ok": false, "error": e }),
    };
    into_c_string(val.to_string())
}

/// Opaque thread-safe handle to a Rust `GuardEgressGate` shared by Swift `GuardDaemonHost`.
pub struct GuardEgressHandle(Mutex<GuardEgressGate>);

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Allocates a new Rust `GuardEgressGate` (strict_byok or default mode).
#[unsafe(no_mangle)]
pub extern "C" fn steery_guard_egress_new(strict_byok: bool) -> *mut GuardEgressHandle {
    let mode = if strict_byok {
        GuardMode::StrictByok
    } else {
        GuardMode::Default
    };
    Box::into_raw(Box::new(GuardEgressHandle(Mutex::new(
        GuardEgressGate::new(mode),
    ))))
}

/// Frees a `GuardEgressHandle` returned by `steery_guard_egress_new`.
///
/// # Safety
/// `handle` must be null or a valid pointer returned by `steery_guard_egress_new` and not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn steery_guard_egress_free(handle: *mut GuardEgressHandle) {
    if !handle.is_null() {
        unsafe {
            drop(Box::from_raw(handle));
        }
    }
}

/// Updates the upstream server URL and optional bearer token on a `GuardEgressHandle`.
///
/// # Safety
/// `handle` must be a valid pointer from `steery_guard_egress_new`; non-null strings must be NUL-terminated UTF-8.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn steery_guard_egress_set_upstream(
    handle: *mut GuardEgressHandle,
    base_url: *const c_char,
    bearer_token: *const c_char,
) -> *mut c_char {
    let res = (|| -> Result<serde_json::Value, String> {
        let h = unsafe { handle.as_ref() }.ok_or_else(|| "egress handle is null".to_string())?;
        let url = cstr_opt(base_url)?;
        let tok = cstr_opt(bearer_token)?;
        let mut gate = h.0.lock().unwrap_or_else(|e| e.into_inner());
        gate.set_upstream(url, tok);
        Ok(json!({ "ok": true }))
    })();
    into_c_string(match res {
        Ok(v) => v.to_string(),
        Err(e) => json!({ "ok": false, "error": e }).to_string(),
    })
}

/// Sets the active 32-byte workspace/member root key (base64url unpadded) and epoch on a `GuardEgressHandle`.
///
/// # Safety
/// `handle` must be a valid pointer from `steery_guard_egress_new`; `root_key_b64` must be NUL-terminated UTF-8 or null (clears key).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn steery_guard_egress_set_root_key(
    handle: *mut GuardEgressHandle,
    root_key_b64: *const c_char,
    epoch: u64,
) -> *mut c_char {
    let res = (|| -> Result<serde_json::Value, String> {
        let h = unsafe { handle.as_ref() }.ok_or_else(|| "egress handle is null".to_string())?;
        let mut gate = h.0.lock().unwrap_or_else(|e| e.into_inner());
        match cstr_opt(root_key_b64)? {
            None => {
                gate.active_root_key = None;
                Ok(json!({ "ok": true, "cleared": true }))
            }
            Some(b64) => {
                let raw = Zeroizing::new(
                    URL_SAFE_NO_PAD
                        .decode(b64.trim())
                        .map_err(|_| "invalid base64url root key".to_string())?,
                );
                if raw.len() != 32 {
                    return Err("root key must be 32 bytes".to_string());
                }
                let mut key_bytes = [0u8; 32];
                key_bytes.copy_from_slice(&raw);
                gate.set_root_key(RootKey::from_bytes(key_bytes), epoch);
                Ok(json!({ "ok": true, "epoch": epoch }))
            }
        }
    })();
    into_c_string(match res {
        Ok(v) => v.to_string(),
        Err(e) => json!({ "ok": false, "error": e }).to_string(),
    })
}

fn parse_resolved_secrets_map(
    ptr: *const c_char,
) -> Result<Option<HashMap<String, Zeroizing<String>>>, String> {
    let Some(raw) = cstr_opt(ptr)? else {
        return Ok(None);
    };
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let parsed: HashMap<String, String> =
        serde_json::from_str(&raw).map_err(|e| format!("invalid resolved_secrets_json: {e}"))?;
    let mut out = HashMap::with_capacity(parsed.len());
    for (k, v) in parsed {
        out.insert(k.to_ascii_lowercase(), Zeroizing::new(v));
    }
    Ok(Some(out))
}

/// Executes a `net.catalog_call` strictly through the shared Rust policy, CatalogOpId allowlist,
/// plain-field validation, AES-256-GCM ZK sealing, hardened HTTP/HTTPS transport, and response
/// secret scrubbing boundary. Returns a serialized `IpcEnvelope` JSON string.
///
/// # Safety
/// `handle` must be a valid pointer from `steery_guard_egress_new`; non-null strings must be NUL-terminated UTF-8.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn steery_guard_egress_execute_catalog_json(
    handle: *mut GuardEgressHandle,
    role: *const c_char,
    req_id: u64,
    request_json: *const c_char,
    resolved_secrets_json: *const c_char,
) -> *mut c_char {
    let env = (|| -> steery_guard_ipc::IpcEnvelope {
        let Some(h) = (unsafe { handle.as_ref() }) else {
            return err_env(
                req_id,
                "net.catalog_call",
                ErrorCode::Upstream,
                "egress handle is null",
            );
        };
        let target_role = match cstr_req(role, "role").as_deref() {
            Ok("mac_ui") => TargetRole::MacUi,
            Ok("rust_engine") => TargetRole::RustEngine,
            _ => {
                return err_env(
                    req_id,
                    "net.catalog_call",
                    ErrorCode::PolicyDenied,
                    "unknown target role",
                );
            }
        };
        let req_raw = match cstr_req(request_json, "request_json") {
            Ok(s) => s,
            Err(e) => return err_env(req_id, "net.catalog_call", ErrorCode::SchemaViolation, &e),
        };
        let call: NetCatalogCall = match serde_json::from_str(&req_raw) {
            Ok(c) => c,
            Err(e) => {
                let code = if e.to_string().contains("unknown variant") {
                    ErrorCode::PolicyDenied
                } else {
                    ErrorCode::SchemaViolation
                };
                return err_env(
                    req_id,
                    "net.catalog_call",
                    code,
                    &format!("invalid or disallowed net.catalog_call request: {e}"),
                );
            }
        };
        let mut extra = match parse_resolved_secrets_map(resolved_secrets_json) {
            Ok(m) => m,
            Err(e) => return err_env(req_id, "net.catalog_call", ErrorCode::SchemaViolation, &e),
        };
        let (prepared, base_url, bearer) = {
            let mut gate = h.0.lock().unwrap_or_else(|e| e.into_inner());
            let root_opt = gate
                .active_root_key
                .as_ref()
                .map(|(k, ep)| (k.clone(), *ep));
            let prepared = match gate.prepare_catalog_egress(
                target_role,
                req_id,
                call,
                root_opt.as_ref().map(|(k, ep)| (k, *ep)),
                extra.as_mut(),
                now_unix_secs(),
            ) {
                Ok(p) => p,
                Err(env) => return env,
            };
            (
                prepared,
                gate.upstream_base_url.clone(),
                gate.bearer_token.clone(),
            )
        };
        let mut resp = crate::egress::dispatch_http_egress(
            req_id,
            "net.catalog_call",
            &prepared,
            base_url.as_deref(),
            bearer.as_deref().map(String::as_str),
        );
        if let steery_guard_ipc::EnvelopePayload::Response { ref mut body, .. } = resp.payload
            && let Some(result_val) = body.get_mut("result")
        {
            let mut gate = h.0.lock().unwrap_or_else(|e| e.into_inner());
            gate.scrub_json_value(result_val, now_unix_secs());
        }
        resp
    })();
    into_c_string(serde_json::to_string(&env).unwrap_or_else(|_| {
        "{\"v\":1,\"id\":0,\"kind\":\"err\",\"op\":\"net.catalog_call\",\"body\":{\"code\":\"UPSTREAM\",\"message\":\"serialize failed\",\"retryable\":false}}".into()
    }))
}

/// Sets or clears the configured Guard hardware signer P-256 public key (65-byte uncompressed
/// SEC1, base64url unpadded) on a `GuardEgressHandle`.
///
/// # Safety
/// `handle` must be a valid pointer from `steery_guard_egress_new`; `public_key_b64` must be
/// NUL-terminated UTF-8 or null (clears key).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn steery_guard_egress_set_trusted_signer_key(
    handle: *mut GuardEgressHandle,
    public_key_b64: *const c_char,
) -> *mut c_char {
    let res = (|| -> Result<serde_json::Value, String> {
        let h = unsafe { handle.as_ref() }.ok_or_else(|| "egress handle is null".to_string())?;
        let mut gate = h.0.lock().unwrap_or_else(|e| e.into_inner());
        match cstr_opt(public_key_b64)? {
            None => {
                gate.set_trusted_signer_key(None);
                Ok(json!({ "ok": true, "cleared": true }))
            }
            Some(b64) if b64.trim().is_empty() => {
                gate.set_trusted_signer_key(None);
                Ok(json!({ "ok": true, "cleared": true }))
            }
            Some(b64) => {
                let vk = parse_uncompressed_sec1_p256(b64.trim())?;
                gate.set_trusted_signer_key(Some(vk));
                Ok(json!({ "ok": true }))
            }
        }
    })();
    into_c_string(match res {
        Ok(v) => v.to_string(),
        Err(e) => json!({ "ok": false, "error": e }).to_string(),
    })
}

/// Verifies a workspace `trust_chain` and binds the resulting `VerifiedChain` onto a
/// `GuardEgressHandle` so `cards.answer` signatures verify directly against live chain keys.
///
/// # Safety
/// `handle` must be a valid pointer from `steery_guard_egress_new`; non-null strings must be
/// NUL-terminated UTF-8.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn steery_guard_egress_set_verified_chain_json(
    handle: *mut GuardEgressHandle,
    entries_json: *const c_char,
    expected_workspace_id: *const c_char,
    pinned_genesis: *const c_char,
    pinned_head: *const c_char,
) -> *mut c_char {
    let res = (|| -> Result<serde_json::Value, String> {
        let h = unsafe { handle.as_ref() }.ok_or_else(|| "egress handle is null".to_string())?;
        let raw = cstr_req(entries_json, "entries_json")?;
        let ws_raw = cstr_req(expected_workspace_id, "expected_workspace_id")?;
        let expected_ws =
            Uuid::parse_str(&ws_raw).map_err(|e| format!("invalid workspace UUID: {e}"))?;
        let genesis = cstr_opt(pinned_genesis)?;
        let head = cstr_opt(pinned_head)?;
        let entries: Vec<Envelope<ChainEntry>> =
            serde_json::from_str(&raw).map_err(|e| format!("invalid entries JSON: {e}"))?;
        let verified =
            VerifiedChain::verify(&entries, expected_ws, genesis.as_deref(), head.as_deref())
                .map_err(|e| e.to_string())?;
        let summary = json!({
            "ok": true,
            "workspace_id": verified.workspace_id,
            "genesis_hash": verified.genesis_hash,
            "head_hash": verified.head_hash,
            "live_key_count": verified.live_key_count(),
        });
        let mut gate = h.0.lock().unwrap_or_else(|e| e.into_inner());
        gate.set_verified_chain(verified);
        Ok(summary)
    })();
    into_c_string(match res {
        Ok(v) => v.to_string(),
        Err(e) => json!({ "ok": false, "error": e }).to_string(),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FfiFetchVerifiedCardRequest {
    workspace_id: Uuid,
    card_id: Uuid,
    expected_chain_head: String,
    #[serde(default)]
    button_id: String,
    #[serde(default)]
    values: serde_json::Map<String, serde_json::Value>,
}

/// Fetches the target card directly through Guard's own hardened `/v1/ops/cards.get` egress
/// and derives `content_sha256`, `stance`, optional `action_hash`, and sanitized confirmation
/// metadata strictly inside Guard without holding the egress mutex across network I/O.
///
/// # Safety
/// `handle` must be a valid pointer from `steery_guard_egress_new`; `request_json` must be NUL-terminated UTF-8.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn steery_guard_egress_fetch_verified_card_json(
    handle: *mut GuardEgressHandle,
    req_id: u64,
    request_json: *const c_char,
) -> *mut c_char {
    let env = (|| -> steery_guard_ipc::IpcEnvelope {
        let Some(h) = (unsafe { handle.as_ref() }) else {
            return err_env(
                req_id,
                "trust.request_card_answer",
                ErrorCode::Upstream,
                "egress handle is null",
            );
        };
        let req_raw = match cstr_req(request_json, "request_json") {
            Ok(s) => s,
            Err(e) => {
                return err_env(
                    req_id,
                    "trust.request_card_answer",
                    ErrorCode::SchemaViolation,
                    &e,
                );
            }
        };
        let parsed: FfiFetchVerifiedCardRequest = match serde_json::from_str(&req_raw) {
            Ok(c) => c,
            Err(e) => {
                return err_env(
                    req_id,
                    "trust.request_card_answer",
                    ErrorCode::SchemaViolation,
                    &format!("invalid fetch verified card request: {e}"),
                );
            }
        };
        let (base_url, bearer, root_opt) = {
            let gate = h.0.lock().unwrap_or_else(|e| e.into_inner());
            let Some(ref chain) = gate.active_verified_chain else {
                return err_env(
                    req_id,
                    "trust.request_card_answer",
                    ErrorCode::PolicyDenied,
                    "verified workspace trust_chain is not loaded in Guard",
                );
            };
            if chain.workspace_id != parsed.workspace_id {
                return err_env(
                    req_id,
                    "trust.request_card_answer",
                    ErrorCode::PolicyDenied,
                    "verified workspace trust_chain does not match workspace_id",
                );
            }
            if chain.head_hash != parsed.expected_chain_head {
                return err_env(
                    req_id,
                    "trust.request_card_answer",
                    ErrorCode::PolicyDenied,
                    "expected_chain_head does not match Guard's verified workspace trust_chain head",
                );
            }
            (
                gate.upstream_base_url.clone(),
                gate.bearer_token.clone(),
                gate.active_root_key
                    .as_ref()
                    .map(|(k, ep)| (k.clone(), *ep)),
            )
        };
        match fetch_and_verify_card_for_answer(
            req_id,
            parsed.workspace_id,
            parsed.card_id,
            &parsed.expected_chain_head,
            &parsed.button_id,
            &parsed.values,
            root_opt.as_ref().map(|(k, ep)| (k, *ep)),
            base_url.as_deref(),
            bearer.as_deref().map(String::as_str),
        ) {
            Ok(verified) => crate::egress::ok_res(
                req_id,
                "trust.request_card_answer",
                json!({
                    "ok": true,
                    "card": verified,
                }),
            ),
            Err(env) => env,
        }
    })();
    into_c_string(serde_json::to_string(&env).unwrap_or_else(|_| {
        "{\"v\":1,\"id\":0,\"kind\":\"err\",\"op\":\"trust.request_card_answer\",\"body\":{\"code\":\"UPSTREAM\",\"message\":\"serialize failed\",\"retryable\":false}}".into()
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FfiSealCardAnswerRequest {
    workspace_id: Uuid,
    card_id: Uuid,
    signer_id: Uuid,
    public_key: String,
    level: CardResponseLevel,
    #[serde(default)]
    chain_head: String,
    at: String,
    content_sha256: String,
    stance: CardResponseStance,
    #[serde(default)]
    action_hash: Option<String>,
    values: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    payload: Option<serde_json::Value>,
    #[serde(default)]
    secret_handles: Vec<Uuid>,
}

/// Stage-1 pre-sign card answer preparation: resolves `secret_handles` in Guard RAM, WRK_e-seals
/// every answer field under the active workspace root key, and returns the sealed `answer`,
/// unsigned `steery.trust.v1` `envelope`, and exact `signing_message` for hardware signing.
///
/// # Safety
/// `handle` must be a valid pointer from `steery_guard_egress_new`; non-null strings must be NUL-terminated UTF-8.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn steery_guard_egress_seal_card_answer_json(
    handle: *mut GuardEgressHandle,
    req_id: u64,
    request_json: *const c_char,
    resolved_secrets_json: *const c_char,
) -> *mut c_char {
    let env = (|| -> steery_guard_ipc::IpcEnvelope {
        let Some(h) = (unsafe { handle.as_ref() }) else {
            return err_env(
                req_id,
                "trust.request_card_answer",
                ErrorCode::Upstream,
                "egress handle is null",
            );
        };
        let req_raw = match cstr_req(request_json, "request_json") {
            Ok(s) => s,
            Err(e) => {
                return err_env(
                    req_id,
                    "trust.request_card_answer",
                    ErrorCode::SchemaViolation,
                    &e,
                );
            }
        };
        let parsed: FfiSealCardAnswerRequest = match serde_json::from_str(&req_raw) {
            Ok(c) => c,
            Err(e) => {
                return err_env(
                    req_id,
                    "trust.request_card_answer",
                    ErrorCode::SchemaViolation,
                    &format!("invalid seal card answer request: {e}"),
                );
            }
        };
        let extra = match parse_resolved_secrets_map(resolved_secrets_json) {
            Ok(m) => m,
            Err(e) => {
                return err_env(
                    req_id,
                    "trust.request_card_answer",
                    ErrorCode::SchemaViolation,
                    &e,
                );
            }
        };
        let mut gate = h.0.lock().unwrap_or_else(|e| e.into_inner());
        let root_opt = gate
            .active_root_key
            .as_ref()
            .map(|(k, ep)| (k.clone(), *ep));
        match gate.seal_card_answer_for_signing(
            req_id,
            SealCardAnswerRequest {
                workspace_id: parsed.workspace_id,
                card_id: parsed.card_id,
                signer_id: parsed.signer_id,
                public_key: parsed.public_key,
                level: parsed.level,
                chain_head: parsed.chain_head,
                at: parsed.at,
                content_sha256: parsed.content_sha256,
                stance: parsed.stance,
                action_hash: parsed.action_hash,
                values: parsed.values,
                payload: parsed.payload,
                secret_handles: parsed.secret_handles,
            },
            root_opt.as_ref().map(|(k, ep)| (k, *ep)),
            extra.as_ref(),
            now_unix_secs(),
        ) {
            Ok(prepared) => crate::egress::ok_res(
                req_id,
                "trust.request_card_answer",
                json!({
                    "ok": true,
                    "answer": prepared.answer,
                    "envelope": prepared.envelope,
                    "signing_message": prepared.signing_message,
                    "sealed_field_count": prepared.sealed_field_count,
                }),
            ),
            Err(env) => env,
        }
    })();
    into_c_string(serde_json::to_string(&env).unwrap_or_else(|_| {
        "{\"v\":1,\"id\":0,\"kind\":\"err\",\"op\":\"trust.request_card_answer\",\"body\":{\"code\":\"UPSTREAM\",\"message\":\"serialize failed\",\"retryable\":false}}".into()
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FfiCardAnswerRequest {
    workspace_id: Uuid,
    card_id: Uuid,
    payload: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    secret_handles: Vec<Uuid>,
}

/// Validates and executes a hardware-signed `cards.answer` request through the shared Rust
/// policy, ZK sealing, hardened HTTP/HTTPS transport, and response secret scrubbing boundary.
/// Refuses any unsigned payload fail-closed.
///
/// # Safety
/// `handle` must be a valid pointer from `steery_guard_egress_new`; non-null strings must be NUL-terminated UTF-8.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn steery_guard_egress_execute_card_answer_json(
    handle: *mut GuardEgressHandle,
    req_id: u64,
    request_json: *const c_char,
    resolved_secrets_json: *const c_char,
) -> *mut c_char {
    let env = (|| -> steery_guard_ipc::IpcEnvelope {
        let Some(h) = (unsafe { handle.as_ref() }) else {
            return err_env(
                req_id,
                "trust.request_card_answer",
                ErrorCode::Upstream,
                "egress handle is null",
            );
        };
        let req_raw = match cstr_req(request_json, "request_json") {
            Ok(s) => s,
            Err(e) => {
                return err_env(
                    req_id,
                    "trust.request_card_answer",
                    ErrorCode::SchemaViolation,
                    &e,
                );
            }
        };
        let parsed: FfiCardAnswerRequest = match serde_json::from_str(&req_raw) {
            Ok(c) => c,
            Err(e) => {
                return err_env(
                    req_id,
                    "trust.request_card_answer",
                    ErrorCode::SchemaViolation,
                    &format!("invalid card answer request: {e}"),
                );
            }
        };
        let mut extra = match parse_resolved_secrets_map(resolved_secrets_json) {
            Ok(m) => m,
            Err(e) => {
                return err_env(
                    req_id,
                    "trust.request_card_answer",
                    ErrorCode::SchemaViolation,
                    &e,
                );
            }
        };
        let (prepared, base_url, bearer) = {
            let mut gate = h.0.lock().unwrap_or_else(|e| e.into_inner());
            let root_opt = gate
                .active_root_key
                .as_ref()
                .map(|(k, ep)| (k.clone(), *ep));
            let prepared = match gate.prepare_card_answer_egress(
                req_id,
                parsed.workspace_id,
                parsed.card_id,
                parsed.payload,
                &parsed.secret_handles,
                root_opt.as_ref().map(|(k, ep)| (k, *ep)),
                extra.as_mut(),
                now_unix_secs(),
            ) {
                Ok(p) => p,
                Err(env) => return env,
            };
            (
                prepared,
                gate.upstream_base_url.clone(),
                gate.bearer_token.clone(),
            )
        };
        let mut resp = crate::egress::dispatch_http_egress(
            req_id,
            "trust.request_card_answer",
            &prepared,
            base_url.as_deref(),
            bearer.as_deref().map(String::as_str),
        );
        if let steery_guard_ipc::EnvelopePayload::Response { ref mut body, .. } = resp.payload
            && let Some(result_val) = body.get_mut("result")
        {
            let mut gate = h.0.lock().unwrap_or_else(|e| e.into_inner());
            gate.scrub_json_value(result_val, now_unix_secs());
        }
        resp
    })();
    into_c_string(serde_json::to_string(&env).unwrap_or_else(|_| {
        "{\"v\":1,\"id\":0,\"kind\":\"err\",\"op\":\"trust.request_card_answer\",\"body\":{\"code\":\"UPSTREAM\",\"message\":\"serialize failed\",\"retryable\":false}}".into()
    }))
}

/// Scrubs sensitive response fields into opaque `$guard_secret_handle` UUIDs retained in Guard RAM.
///
/// # Safety
/// `handle` must be a valid pointer from `steery_guard_egress_new`; `response_json` must be NUL-terminated UTF-8.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn steery_guard_egress_scrub_response_json(
    handle: *mut GuardEgressHandle,
    response_json: *const c_char,
) -> *mut c_char {
    let res = (|| -> Result<serde_json::Value, String> {
        let h = unsafe { handle.as_ref() }.ok_or_else(|| "egress handle is null".to_string())?;
        let raw = cstr_req(response_json, "response_json")?;
        let mut val: serde_json::Value =
            serde_json::from_str(&raw).map_err(|e| format!("invalid response JSON: {e}"))?;
        let mut gate = h.0.lock().unwrap_or_else(|e| e.into_inner());
        gate.scrub_json_value(&mut val, now_unix_secs());
        Ok(val)
    })();
    into_c_string(match res {
        Ok(v) => v.to_string(),
        Err(e) => json!({ "ok": false, "error": e }).to_string(),
    })
}

/// Frees any string returned by `steery_guard_*`.
///
/// # Safety
/// `ptr` must be null or returned by a `steery_guard_*` function.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn steery_guard_string_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            drop(CString::from_raw(ptr));
        }
    }
}

fn cstr_req(ptr: *const c_char, name: &str) -> Result<String, String> {
    if ptr.is_null() {
        return Err(format!("{name} is null"));
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map(ToOwned::to_owned)
        .map_err(|_| format!("{name} is not valid UTF-8"))
}

fn cstr_opt(ptr: *const c_char) -> Result<Option<String>, String> {
    if ptr.is_null() {
        return Ok(None);
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map(|s| Some(s.to_owned()))
        .map_err(|_| "optional string is not valid UTF-8".to_string())
}

fn into_c_string(s: String) -> *mut c_char {
    CString::new(s)
        .unwrap_or_else(|_| CString::new("{\"ok\":false,\"error\":\"interior nul\"}").unwrap())
        .into_raw()
}
