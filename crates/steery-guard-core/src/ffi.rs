//! C-ABI / Swift FFI surface for `steery-guard-core` (matching `crates/steery-mls/src/ffi.rs`
//! so macOS, Linux, and iOS share ONE single Rust cryptographic and trust engine).

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::VerifyingKey;
use serde::Deserialize;
use serde_json::json;

use crate::chain::{ChainEntry, VerifiedChain};
use crate::confinement::verify_peer_confinement;
use crate::update::{
    GuardUpdatePolicy, SignedGuardManifest, TrustedRootKeySet, current_target_triple,
    verify_guard_update,
};
use steery_guard_ipc::policy::{sanitize_biometric_reason, strip_terminal_escapes};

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
        let entries: Vec<ChainEntry> =
            serde_json::from_str(&raw).map_err(|e| format!("invalid entries JSON: {e}"))?;
        let verified = VerifiedChain::verify(
            &entries,
            expected_ws,
            genesis.as_deref(),
            head.as_deref(),
        )
        .map_err(|e| e.to_string())?;
        Ok(json!({
            "ok": true,
            "workspace_id": verified.workspace_id,
            "genesis_hash": verified.genesis_hash,
            "head_hash": verified.head_hash,
            "allow_self_built_devices": verified.allow_self_built_devices,
            "live_key_count": verified.live_keys.len(),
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
        let roots = TrustedRootKeySet::new(parsed_roots.threshold, vk_map)
            .map_err(|e| e.to_string())?;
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

/// Externally checks OS kernel confinement (`sandbox_check` on macOS, `/proc/<pid>/status` on Linux).
#[unsafe(no_mangle)]
pub extern "C" fn steery_guard_verify_peer_confinement_json(pid: u32) -> *mut c_char {
    let out = match verify_peer_confinement(pid) {
        Ok(rep) => json!({
            "ok": true,
            "pid": rep.pid,
            "network_blocked_by_kernel": rep.network_blocked_by_kernel,
            "detail": rep.detail,
        }),
        Err(e) => json!({ "ok": false, "error": e.to_string() }),
    };
    into_c_string(out.to_string())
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
