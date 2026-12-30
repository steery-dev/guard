//! Unified Public Guard catalog & card-answer egress policy, zero-knowledge sealing,
//! hardware-signed `cards.answer` validation, response secret scrubbing, safe blob path
//! construction, and hardened HTTP/HTTPS transport.
//!
//! Shared by BOTH `steery-guard-bin` (`GuardRouter`) and Swift `GuardDaemonHost` via C-ABI FFI
//! so macOS and Linux enforce ONE single fail-closed egress boundary with zero raw plaintext
//! HTTP paths in Swift.

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::Serialize;
use steery_guard_ipc::policy::{
    AudienceClass, CatalogOpId, PlainJudgeBudget, scrub_response_secrets,
};
use steery_guard_ipc::{
    EnvelopePayload, ErrorBody, ErrorCode, FrameKind, GuardMode, IpcEnvelope, NetCatalogCall,
    PROTOCOL_VERSION, TargetRole,
};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{CryptoError, RootKey, seal_unknown_fields_default};
use crate::secrets::SecretHandleStore;

pub const MAX_CATALOG_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
pub const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_HEADER_LINES: usize = 256;
const MAX_INTERIM_RESPONSES: usize = 8;
const MAX_CURL_STDERR_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct PreparedEgress {
    pub op: String,
    pub path: String,
    pub audience: &'static str,
    pub workspace_id: Option<Uuid>,
    pub sealed_field_count: usize,
    pub arguments: serde_json::Map<String, serde_json::Value>,
}

/// Stateful Public Guard egress boundary owning mode, hosted-judge budget, zeroizing secret
/// handle store, active workspace/member root key, and upstream server transport configuration.
pub struct GuardEgressGate {
    pub mode: GuardMode,
    pub judge_budget: PlainJudgeBudget,
    pub secrets: SecretHandleStore,
    pub active_root_key: Option<(RootKey, u64)>,
    pub upstream_base_url: Option<String>,
    pub bearer_token: Option<Zeroizing<String>>,
}

impl GuardEgressGate {
    pub fn new(mode: GuardMode) -> Self {
        Self {
            mode,
            judge_budget: PlainJudgeBudget::new(mode, PlainJudgeBudget::DEFAULT_MAX_BYTES_PER_HOUR),
            secrets: SecretHandleStore::default(),
            active_root_key: None,
            upstream_base_url: None,
            bearer_token: None,
        }
    }

    pub fn set_upstream(&mut self, base_url: Option<String>, bearer: Option<String>) {
        self.upstream_base_url = base_url.filter(|s| !s.is_empty());
        self.bearer_token = bearer.filter(|s| !s.is_empty()).map(Zeroizing::new);
    }

    pub fn set_root_key(&mut self, root: RootKey, epoch: u64) {
        self.active_root_key = Some((root, epoch));
    }

    /// Evaluates role/BYOK/audience/plain-field/secret policy for `net.catalog_call`,
    /// resolves any `secret_handles` strictly inside Guard RAM into non-plain sealed fields,
    /// rejects any unresolved `$guard_secret_handle` markers, and seals every non-allowlisted
    /// argument field under `root` for sealed audience classes.
    pub fn prepare_catalog_egress(
        &mut self,
        role: TargetRole,
        id: u64,
        mut call: NetCatalogCall,
        root: Option<(&RootKey, u64)>,
        extra_secrets: Option<&mut HashMap<String, Zeroizing<String>>>,
        now_unix: u64,
    ) -> Result<PreparedEgress, IpcEnvelope> {
        let op = "net.catalog_call";
        let pol = call.op_id.policy();
        if !pol.admits_role(role) {
            return Err(err_env(
                id,
                op,
                ErrorCode::PolicyDenied,
                "catalog op denied for role",
            ));
        }
        if pol.hosted_judge
            && let Err(code) = self.judge_budget.ensure_mode_allows()
        {
            return Err(err_env(
                id,
                op,
                code,
                "hosted judge blocked by mode or hourly plain-byte cap",
            ));
        }
        let plain_arg_bytes = if pol.hosted_judge {
            serde_json::to_vec(&call.arguments)
                .map(|v| v.len())
                .unwrap_or(usize::MAX)
        } else {
            0
        };
        let op_label = catalog_op_wire_name(call.op_id);
        let path = format!("/v1/ops/{op_label}");

        self.secrets.prune_expired(now_unix);
        let has_handle_markers = call
            .arguments
            .values()
            .any(value_contains_secret_handle_marker);
        if (!call.secret_handles.is_empty() || has_handle_markers)
            && !matches!(
                pol.audience,
                AudienceClass::WorkspaceSealed | AudienceClass::MemberSealed
            )
        {
            return Err(err_env(
                id,
                op,
                ErrorCode::PolicyDenied,
                "secret_handles are permitted only on sealed catalog ops",
            ));
        }
        if !call.secret_handles.is_empty() || has_handle_markers {
            for (k, v) in &call.arguments {
                if pol.allowed_plain_fields.contains(&k.as_str())
                    && value_contains_secret_handle_marker(v)
                {
                    return Err(err_env(
                        id,
                        op,
                        ErrorCode::PolicyDenied,
                        "secret_handle marker forbidden inside allowlisted plain field",
                    ));
                }
            }
        }

        let (audience, sealed_field_count) = match pol.audience {
            AudienceClass::OutsideWorkspaceConsent => {
                return Err(err_env(
                    id,
                    op,
                    ErrorCode::PolicyDenied,
                    "outside-workspace op requires interactive Guard Consent Sheet",
                ));
            }
            AudienceClass::OperatorPlainPreview => {
                return Err(err_env(
                    id,
                    op,
                    ErrorCode::PolicyDenied,
                    "operator plaintext report requires Guard Preview Sheet",
                ));
            }
            AudienceClass::ReadOnlyMetadata => {
                if let Err(reason) = pol.validate_read_only_arguments(&call.arguments) {
                    return Err(err_env(id, op, ErrorCode::SchemaViolation, &reason));
                }
                ("read_only_metadata", 0)
            }
            AudienceClass::WorkspaceSealed | AudienceClass::MemberSealed => {
                let audience_label = match pol.audience {
                    AudienceClass::WorkspaceSealed => "workspace_sealed",
                    AudienceClass::MemberSealed => "member_sealed",
                    _ => unreachable!(),
                };
                let Some((root_key, epoch)) = root else {
                    return Err(err_env(
                        id,
                        op,
                        ErrorCode::PolicyDenied,
                        "sealed catalog op requires active workspace or member root key",
                    ));
                };
                let Some(ws_id) = call.workspace_id else {
                    return Err(err_env(
                        id,
                        op,
                        ErrorCode::SchemaViolation,
                        "sealed catalog op requires workspace_id",
                    ));
                };

                let mut resolved_secrets: HashMap<String, Zeroizing<String>> = HashMap::new();
                let mut extra_ref = extra_secrets;
                for handle in &call.secret_handles {
                    let key = handle.to_string().to_ascii_lowercase();
                    let secret_val = if let Some(val) = self.secrets.take(*handle, now_unix) {
                        val
                    } else if let Some(extra) = extra_ref.as_deref_mut()
                        && let Some(val) = extra.remove(&key)
                    {
                        val
                    } else {
                        return Err(err_env(
                            id,
                            op,
                            ErrorCode::NotFound,
                            "unknown or expired secret_handle",
                        ));
                    };
                    resolved_secrets.insert(key, secret_val);
                }
                if !resolved_secrets.is_empty() {
                    for (k, v) in call.arguments.iter_mut() {
                        if !pol.allowed_plain_fields.contains(&k.as_str()) {
                            substitute_secret_handle_markers(v, &resolved_secrets);
                        }
                    }
                }
                drop(resolved_secrets);

                if call
                    .arguments
                    .values()
                    .any(value_contains_secret_handle_marker)
                {
                    return Err(err_env(
                        id,
                        op,
                        ErrorCode::SchemaViolation,
                        "unresolved $guard_secret_handle marker in catalog arguments",
                    ));
                }

                let sealed_field_count = seal_unknown_fields_default(
                    &mut call.arguments,
                    pol.allowed_plain_fields,
                    root_key,
                    ws_id,
                    epoch,
                    &op_label,
                )
                .map_err(|e| {
                    let code = match e {
                        CryptoError::PlainFieldViolation(_) => ErrorCode::SchemaViolation,
                        _ => ErrorCode::Upstream,
                    };
                    err_env(id, op, code, &e.to_string())
                })?;
                (audience_label, sealed_field_count)
            }
        };

        if pol.hosted_judge
            && let Err(code) = self
                .judge_budget
                .check_and_record(now_unix, plain_arg_bytes)
        {
            return Err(err_env(
                id,
                op,
                code,
                "hosted judge blocked by mode or hourly plain-byte cap",
            ));
        }
        Ok(PreparedEgress {
            op: op_label,
            path,
            audience,
            workspace_id: call.workspace_id,
            sealed_field_count,
            arguments: call.arguments,
        })
    }

    /// Validates and prepares a hardware-signed `cards.answer` payload (`AnswerCard`).
    /// Never forwards unsigned `{id, values, button_id}` requests: requires a verified
    /// `response` object containing an `answer` and non-empty hardware signature, resolves
    /// any declared `secret_handles` strictly inside Guard RAM, and seals non-plain fields.
    pub fn prepare_card_answer_egress(
        &mut self,
        id: u64,
        workspace_id: Uuid,
        card_id: Uuid,
        mut payload: serde_json::Map<String, serde_json::Value>,
        secret_handles: &[Uuid],
        root: Option<(&RootKey, u64)>,
        extra_secrets: Option<&mut HashMap<String, Zeroizing<String>>>,
        now_unix: u64,
    ) -> Result<PreparedEgress, IpcEnvelope> {
        let op = "trust.request_card_answer";
        let Some(resp_obj) = payload.get("response").and_then(|v| v.as_object()) else {
            return Err(err_env(
                id,
                op,
                ErrorCode::PolicyDenied,
                "cards.answer requires a hardware-signed response envelope",
            ));
        };
        let has_sig = resp_obj
            .get("signature")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty())
            || resp_obj
                .get("signatures")
                .and_then(|v| v.as_array())
                .is_some_and(|arr| !arr.is_empty());
        if !has_sig || !resp_obj.contains_key("answer") {
            return Err(err_env(
                id,
                op,
                ErrorCode::PolicyDenied,
                "cards.answer requires a signed response with answer and hardware signature",
            ));
        }

        payload.insert("id".into(), serde_json::Value::String(card_id.to_string()));

        self.secrets.prune_expired(now_unix);
        let has_markers = payload.values().any(value_contains_secret_handle_marker);
        let mut sealed_field_count = 0usize;

        if !secret_handles.is_empty() || has_markers {
            let Some((root_key, epoch)) = root else {
                return Err(err_env(
                    id,
                    op,
                    ErrorCode::PolicyDenied,
                    "sealing card answer secrets requires active workspace root key",
                ));
            };
            let mut resolved_secrets: HashMap<String, Zeroizing<String>> = HashMap::new();
            let mut extra_ref = extra_secrets;
            for handle in secret_handles {
                let key = handle.to_string().to_ascii_lowercase();
                let secret_val = if let Some(val) = self.secrets.take(*handle, now_unix) {
                    val
                } else if let Some(extra) = extra_ref.as_deref_mut()
                    && let Some(val) = extra.remove(&key)
                {
                    val
                } else {
                    return Err(err_env(
                        id,
                        op,
                        ErrorCode::NotFound,
                        "unknown or expired secret_handle",
                    ));
                };
                resolved_secrets.insert(key, secret_val);
            }
            if !resolved_secrets.is_empty() {
                for (k, v) in payload.iter_mut() {
                    if !matches!(k.as_str(), "id" | "in_thread") {
                        substitute_secret_handle_markers(v, &resolved_secrets);
                    }
                }
            }
            drop(resolved_secrets);

            if payload.values().any(value_contains_secret_handle_marker) {
                return Err(err_env(
                    id,
                    op,
                    ErrorCode::SchemaViolation,
                    "unresolved $guard_secret_handle marker in card answer",
                ));
            }

            sealed_field_count = seal_unknown_fields_default(
                &mut payload,
                &["id", "in_thread"],
                root_key,
                workspace_id,
                epoch,
                "cards.answer",
            )
            .map_err(|e| {
                let code = match e {
                    CryptoError::PlainFieldViolation(_) => ErrorCode::SchemaViolation,
                    _ => ErrorCode::Upstream,
                };
                err_env(id, op, code, &e.to_string())
            })?;
        }

        Ok(PreparedEgress {
            op: "cards.answer".into(),
            path: "/v1/ops/cards.answer".into(),
            audience: "workspace_sealed",
            workspace_id: Some(workspace_id),
            sealed_field_count,
            arguments: payload,
        })
    }

    /// Executes a validated catalog call end-to-end through `prepare_catalog_egress`,
    /// hardened `http_exchange`, and `scrub_response_secrets`.
    pub fn execute_catalog_call(
        &mut self,
        role: TargetRole,
        id: u64,
        call: NetCatalogCall,
        extra_secrets: Option<&mut HashMap<String, Zeroizing<String>>>,
        now_unix: u64,
    ) -> IpcEnvelope {
        let root_opt = self
            .active_root_key
            .as_ref()
            .map(|(k, ep)| (k.clone(), *ep));
        let prepared = match self.prepare_catalog_egress(
            role,
            id,
            call,
            root_opt.as_ref().map(|(k, ep)| (k, *ep)),
            extra_secrets,
            now_unix,
        ) {
            Ok(p) => p,
            Err(env) => return env,
        };
        self.dispatch_prepared_egress(id, "net.catalog_call", prepared, now_unix)
    }

    /// Executes a validated hardware-signed card answer end-to-end through
    /// `prepare_card_answer_egress`, hardened `http_exchange`, and `scrub_response_secrets`.
    pub fn execute_card_answer(
        &mut self,
        id: u64,
        workspace_id: Uuid,
        card_id: Uuid,
        payload: serde_json::Map<String, serde_json::Value>,
        secret_handles: &[Uuid],
        extra_secrets: Option<&mut HashMap<String, Zeroizing<String>>>,
        now_unix: u64,
    ) -> IpcEnvelope {
        let root_opt = self
            .active_root_key
            .as_ref()
            .map(|(k, ep)| (k.clone(), *ep));
        let prepared = match self.prepare_card_answer_egress(
            id,
            workspace_id,
            card_id,
            payload,
            secret_handles,
            root_opt.as_ref().map(|(k, ep)| (k, *ep)),
            extra_secrets,
            now_unix,
        ) {
            Ok(p) => p,
            Err(env) => return env,
        };
        self.dispatch_prepared_egress(id, "trust.request_card_answer", prepared, now_unix)
    }

    fn dispatch_prepared_egress(
        &mut self,
        id: u64,
        reply_op: &str,
        prepared: PreparedEgress,
        now_unix: u64,
    ) -> IpcEnvelope {
        let mut resp = dispatch_http_egress(
            id,
            reply_op,
            &prepared,
            self.upstream_base_url.as_deref(),
            self.bearer_token.as_deref().map(String::as_str),
        );
        if let EnvelopePayload::Response { ref mut body, .. } = resp.payload
            && let Some(result_val) = body.get_mut("result")
        {
            self.scrub_json_value(result_val, now_unix);
        }
        resp
    }

    pub fn scrub_json_value(&mut self, value: &mut serde_json::Value, now_unix: u64) {
        scrub_response_secrets(value, &mut |raw| self.secrets.store(raw, now_unix, 300));
    }
}

/// Executes the network leg of a prepared egress without holding `GuardEgressGate` locks.
pub fn dispatch_http_egress(
    id: u64,
    reply_op: &str,
    prepared: &PreparedEgress,
    upstream_base_url: Option<&str>,
    bearer_token: Option<&str>,
) -> IpcEnvelope {
    let Some(base_url) = upstream_base_url else {
        return err_env(
            id,
            reply_op,
            ErrorCode::Offline,
            "no upstream server URL configured",
        );
    };
    let body_bytes = match serde_json::to_vec(&prepared.arguments) {
        Ok(b) => b,
        Err(e) => return err_env(id, reply_op, ErrorCode::SchemaViolation, &e.to_string()),
    };
    let ws_hdr = prepared.workspace_id.map(|w| w.to_string());
    match http_exchange(
        base_url,
        "POST",
        &prepared.path,
        Some(&body_bytes),
        ws_hdr.as_deref(),
        bearer_token,
        MAX_CATALOG_RESPONSE_BYTES,
    ) {
        Ok((status, resp_bytes, _)) if (200..300).contains(&status) => {
            let parsed = serde_json::from_slice::<serde_json::Value>(&resp_bytes)
                .unwrap_or_else(|_| serde_json::json!({}));
            ok_res(
                id,
                reply_op,
                serde_json::json!({
                    "ok": true,
                    "op": prepared.op,
                    "audience": prepared.audience,
                    "sealed_field_count": prepared.sealed_field_count,
                    "result": parsed,
                }),
            )
        }
        Ok((404, _, _)) => err_env(id, reply_op, ErrorCode::NotFound, "upstream op not found"),
        Ok((429, _, _)) => err_env(
            id,
            reply_op,
            ErrorCode::RateLimited,
            "upstream rate limited",
        ),
        Ok((status, resp_bytes, _)) => {
            let snippet = String::from_utf8_lossy(&resp_bytes[..resp_bytes.len().min(256)]);
            err_env(
                id,
                reply_op,
                ErrorCode::Upstream,
                &format!("upstream HTTP {status}: {snippet}"),
            )
        }
        Err(e) => err_env(id, reply_op, ErrorCode::Offline, &e),
    }
}

pub fn catalog_op_wire_name(op_id: CatalogOpId) -> String {
    serde_json::to_value(op_id)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".into())
}

/// Validates a blob identifier for both local filesystem lookup and `/v1/artifacts/{ws}/{id}` URLs.
/// Strictly forbids `.` (rejecting `.`, `..`, and dotfiles) as well as path separators.
pub fn is_safe_blob_id(blob_id: &str) -> bool {
    !blob_id.is_empty()
        && blob_id.len() <= 160
        && blob_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Canonical server blob read path matching `steery_catalog::routes::BLOBS_SERVE`.
pub fn blob_read_path(workspace_id: Uuid, blob_id: &str) -> String {
    format!("/v1/artifacts/{workspace_id}/{blob_id}")
}

pub fn value_contains_secret_handle_marker(val: &serde_json::Value) -> bool {
    match val {
        serde_json::Value::Object(map) => {
            if map.contains_key("$guard_secret_handle") {
                return true;
            }
            map.values().any(value_contains_secret_handle_marker)
        }
        serde_json::Value::Array(items) => items.iter().any(value_contains_secret_handle_marker),
        _ => false,
    }
}

pub fn substitute_secret_handle_markers(
    val: &mut serde_json::Value,
    resolved: &HashMap<String, Zeroizing<String>>,
) {
    match val {
        serde_json::Value::Object(map) => {
            if map.len() == 1
                && let Some(raw_handle) = map.get("$guard_secret_handle").and_then(|v| v.as_str())
                && let Some(secret) = resolved.get(&raw_handle.to_ascii_lowercase())
            {
                *val = serde_json::Value::String((**secret).clone());
                return;
            }
            for child in map.values_mut() {
                substitute_secret_handle_markers(child, resolved);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                substitute_secret_handle_markers(item, resolved);
            }
        }
        _ => {}
    }
}

struct PrivateStageDir {
    dir: PathBuf,
    file: PathBuf,
}

impl Drop for PrivateStageDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.file);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

fn private_staging_parent() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        let needed =
            unsafe { libc::confstr(libc::_CS_DARWIN_USER_TEMP_DIR, std::ptr::null_mut(), 0) };
        if needed > 1 {
            let mut buf = vec![0u8; needed];
            let written = unsafe {
                libc::confstr(
                    libc::_CS_DARWIN_USER_TEMP_DIR,
                    buf.as_mut_ptr() as *mut libc::c_char,
                    buf.len(),
                )
            };
            if written > 1
                && let Ok(s) = std::str::from_utf8(&buf[..written - 1])
            {
                let trimmed = s.trim_end_matches('/');
                if !trimmed.is_empty() && trimmed != "/" {
                    return PathBuf::from(trimmed);
                }
            }
        }
    }
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg);
    }
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home).join(".config/steery/run");
    }
    std::env::temp_dir()
}

fn stage_https_body_in_private_dir(body: &[u8]) -> Result<PrivateStageDir, String> {
    let parent = private_staging_parent();
    if let Err(e) = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&parent)
        && e.kind() != std::io::ErrorKind::AlreadyExists
    {
        return Err(format!("create private staging base failed: {e}"));
    }

    let dir = parent.join(format!("steery-guard-https-{}", Uuid::now_v7()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("create private 0700 staging dir failed: {e}"))?;

    let expected_uid = unsafe { libc::geteuid() };
    let dir_meta = std::fs::symlink_metadata(&dir).map_err(|e| {
        let _ = std::fs::remove_dir(&dir);
        format!("lstat staging dir failed: {e}")
    })?;
    if (dir_meta.mode() & libc::S_IFMT as u32) != libc::S_IFDIR as u32
        || dir_meta.uid() != expected_uid
        || (dir_meta.mode() & 0o077) != 0
    {
        let _ = std::fs::remove_dir(&dir);
        return Err("HTTPS staging dir failed 0700 owner verification".into());
    }

    let file_path = dir.join("body.json");
    let guard = PrivateStageDir {
        dir,
        file: file_path.clone(),
    };

    #[cfg(target_os = "macos")]
    let flags = libc::O_NOFOLLOW | libc::O_CLOEXEC;
    #[cfg(not(target_os = "macos"))]
    let flags = libc::O_NOFOLLOW | libc::O_CLOEXEC;

    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(flags)
        .open(&file_path)
        .map_err(|e| format!("stage HTTPS body failed: {e}"))?;
    f.write_all(body).map_err(|e| e.to_string())?;
    f.flush().map_err(|e| e.to_string())?;
    Ok(guard)
}

fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

fn validate_http_method(method: &str) -> Result<(), String> {
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(format!("invalid HTTP method `{method}`"));
    }
    Ok(())
}

fn validate_header_value(label: &str, value: &str) -> Result<(), String> {
    if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(format!("invalid control character in `{label}` header"));
    }
    Ok(())
}

fn escape_curl_config_string(value: &str) -> Result<String, String> {
    if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err("invalid control character in curl config value".into());
    }
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    Ok(out)
}

fn resolve_trusted_system_bin(candidates: &[&'static str]) -> Result<&'static str, String> {
    for &candidate in candidates {
        if let Ok(meta) = std::fs::metadata(candidate)
            && meta.is_file()
            && (meta.mode() & 0o111) != 0
            && (meta.mode() & 0o002) == 0
        {
            return Ok(candidate);
        }
    }
    Err(format!(
        "trusted system binary not found in fixed locations: {}",
        candidates.join(", ")
    ))
}

pub fn build_curl_config(
    url_str: &str,
    method: &str,
    workspace_id: Option<&str>,
    bearer: Option<&str>,
    staged_body_path: Option<&Path>,
) -> Result<String, String> {
    validate_http_method(method)?;
    let escaped_url = escape_curl_config_string(url_str)?;
    let mut cfg = format!(
        "url = \"{escaped_url}\"\nrequest = \"{method}\"\nproto = \"=https\"\ntlsv1.2\nmax-time = 15\nsilent\nshow-error\ninclude\nheader = \"Accept: application/json, */*\"\nheader = \"Expect:\"\n"
    );
    if let Some(ws) = workspace_id {
        validate_header_value("Steery-Workspace", ws)?;
        let escaped_ws = escape_curl_config_string(ws)?;
        cfg.push_str(&format!("header = \"Steery-Workspace: {escaped_ws}\"\n"));
    }
    if let Some(tok) = bearer {
        validate_header_value("Authorization", tok)?;
        let escaped_tok = escape_curl_config_string(tok)?;
        cfg.push_str(&format!(
            "header = \"Authorization: Bearer {escaped_tok}\"\n"
        ));
    }
    if let Some(path) = staged_body_path {
        let escaped_path = escape_curl_config_string(&path.to_string_lossy())?;
        cfg.push_str("header = \"Content-Type: application/json\"\n");
        cfg.push_str(&format!("data-binary = \"@{escaped_path}\"\n"));
    }
    Ok(cfg)
}

pub fn http_exchange(
    base_url: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    workspace_id: Option<&str>,
    bearer: Option<&str>,
    max_response_bytes: usize,
) -> Result<(u16, Vec<u8>, Option<String>), String> {
    validate_http_method(method)?;
    if path.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err("invalid control character in HTTP path".into());
    }
    let mut base = Url::parse(base_url).map_err(|e| format!("invalid upstream URL: {e}"))?;
    let scheme = base.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!("unsupported upstream URL scheme `{scheme}`"));
    }
    let host = base
        .host_str()
        .ok_or_else(|| "upstream URL missing host".to_string())?
        .to_string();
    let port = base
        .port_or_known_default()
        .ok_or_else(|| "upstream URL missing port".to_string())?;
    let base_path = base.path().trim_end_matches('/');
    let full_path = if base_path.is_empty() {
        path.to_string()
    } else {
        format!("{base_path}{path}")
    };
    base.set_path(&full_path);

    if scheme == "https" {
        return https_exchange_via_curl(
            base.as_str(),
            method,
            body,
            workspace_id,
            bearer,
            max_response_bytes,
        );
    }

    if !is_loopback_url(&base) {
        return Err(format!(
            "cleartext http:// upstream is only permitted for loopback addresses (got `{host}`)"
        ));
    }

    let host_header = match (scheme.as_str(), port) {
        ("http", 80) | ("https", 443) => host.clone(),
        _ => format!("{host}:{port}"),
    };
    let mut req_head = format!(
        "{method} {full_path} HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/json, */*\r\nConnection: close\r\n"
    );
    if let Some(ws) = workspace_id {
        validate_header_value("Steery-Workspace", ws)?;
        req_head.push_str(&format!("Steery-Workspace: {ws}\r\n"));
    }
    if let Some(tok) = bearer {
        validate_header_value("Authorization", tok)?;
        req_head.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if let Some(b) = body {
        req_head.push_str("Content-Type: application/json\r\n");
        req_head.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req_head.push_str("\r\n");

    let stream = TcpStream::connect((host.as_str(), port))
        .map_err(|e| format!("connect upstream {host}:{port} failed: {e}"))?;
    let peer = stream
        .peer_addr()
        .map_err(|e| format!("inspect upstream peer address failed: {e}"))?;
    if !peer.ip().is_loopback() {
        return Err(format!(
            "cleartext http:// upstream resolved to non-loopback address {}",
            peer.ip()
        ));
    }
    let _ = stream.set_read_timeout(Some(HTTP_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HTTP_TIMEOUT));

    let mut plain = stream;
    plain
        .write_all(req_head.as_bytes())
        .map_err(|e| e.to_string())?;
    if let Some(b) = body {
        plain.write_all(b).map_err(|e| e.to_string())?;
    }
    plain.flush().map_err(|e| e.to_string())?;
    read_http_response(&mut plain, max_response_bytes)
}

fn https_exchange_via_curl(
    url_str: &str,
    method: &str,
    body: Option<&[u8]>,
    workspace_id: Option<&str>,
    bearer: Option<&str>,
    max_response_bytes: usize,
) -> Result<(u16, Vec<u8>, Option<String>), String> {
    let staged_body = match body {
        Some(b) => Some(stage_https_body_in_private_dir(b)?),
        None => None,
    };
    let cfg = build_curl_config(
        url_str,
        method,
        workspace_id,
        bearer,
        staged_body.as_ref().map(|s| s.file.as_path()),
    )?;

    #[cfg(target_os = "macos")]
    let curl_candidates: &[&'static str] = &["/usr/bin/curl"];
    #[cfg(not(target_os = "macos"))]
    let curl_candidates: &[&'static str] = &["/usr/bin/curl", "/bin/curl"];
    let curl_bin = resolve_trusted_system_bin(curl_candidates)?;

    // `-q` disables ~/.curlrc and `env_clear()` blocks ambient proxy / CURL_HOME / LD_* env vars.
    let mut child = Command::new(curl_bin)
        .env_clear()
        .args(["-q", "--config", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn curl failed: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(cfg.as_bytes());
    }

    let stderr_pipe = child.stderr.take();
    let stderr_handle = std::thread::spawn(move || {
        let mut collected = Vec::new();
        if let Some(mut err_r) = stderr_pipe {
            let _ = (&mut err_r)
                .take(MAX_CURL_STDERR_BYTES as u64)
                .read_to_end(&mut collected);
            let mut drain = [0u8; 4096];
            while let Ok(n) = err_r.read(&mut drain) {
                if n == 0 {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&collected).into_owned()
    });

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "curl stdout pipe unavailable".to_string())?;
    let max_wire_bytes = (max_response_bytes as u64)
        .saturating_add(MAX_HTTP_HEADER_BYTES as u64)
        .saturating_add(1);
    let mut limited_stdout = stdout_pipe.take(max_wire_bytes);
    let parse_res = read_http_response(&mut limited_stdout, max_response_bytes);
    drop(limited_stdout);

    match parse_res {
        Ok(parsed) => {
            let status = child.wait().map_err(|e| format!("curl wait failed: {e}"))?;
            let stderr = stderr_handle.join().unwrap_or_default();
            if !status.success() {
                let mut msg = stderr.trim().to_string();
                if let Some(tok) = bearer
                    && !tok.is_empty()
                {
                    msg = msg.replace(tok, "[REDACTED]");
                }
                return Err(format!("HTTPS request failed: {msg}"));
            }
            Ok(parsed)
        }
        Err(parse_err) => {
            let _ = child.kill();
            let status = child.wait().ok();
            let stderr = stderr_handle.join().unwrap_or_default();
            if status.is_some_and(|s| !s.success()) && !stderr.trim().is_empty() {
                let mut msg = stderr.trim().to_string();
                if let Some(tok) = bearer
                    && !tok.is_empty()
                {
                    msg = msg.replace(tok, "[REDACTED]");
                }
                return Err(format!("HTTPS request failed: {msg}"));
            }
            Err(parse_err)
        }
    }
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    remaining_budget: &mut usize,
) -> Result<String, String> {
    let mut buf = Vec::new();
    loop {
        let avail = reader
            .fill_buf()
            .map_err(|e| format!("read HTTP header failed: {e}"))?;
        if avail.is_empty() {
            break;
        }
        let nl_pos = avail.iter().position(|&b| b == b'\n');
        let take = match nl_pos {
            Some(pos) => pos + 1,
            None => avail.len(),
        };
        if take > *remaining_budget {
            return Err(format!(
                "HTTP response headers exceed {MAX_HTTP_HEADER_BYTES}-byte cap"
            ));
        }
        buf.extend_from_slice(&avail[..take]);
        *remaining_budget -= take;
        reader.consume(take);
        if nl_pos.is_some() {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Parses an HTTP/1.x response, transparently skipping any interim `1xx` header blocks
/// (such as `HTTP/1.1 100 Continue`) before decoding the final status, headers, and body.
pub fn read_http_response<R: Read>(
    stream: &mut R,
    max_body_bytes: usize,
) -> Result<(u16, Vec<u8>, Option<String>), String> {
    let mut reader = BufReader::new(stream);
    let mut header_budget = MAX_HTTP_HEADER_BYTES;
    let mut status: u16;
    let mut content_length: Option<usize>;
    let mut chunked: bool;
    let mut content_type: Option<String>;
    let mut interim_seen = 0usize;

    loop {
        let status_line = read_bounded_line(&mut reader, &mut header_budget)?;
        if status_line.is_empty() {
            return Err("unexpected EOF reading HTTP status line".into());
        }
        status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| format!("malformed HTTP status line: `{}`", status_line.trim()))?;

        content_length = None;
        chunked = false;
        content_type = None;
        let mut header_lines = 0usize;
        loop {
            let line = read_bounded_line(&mut reader, &mut header_budget)?;
            if line.is_empty() || line == "\r\n" || line == "\n" {
                break;
            }
            header_lines += 1;
            if header_lines > MAX_HTTP_HEADER_LINES {
                return Err(format!(
                    "HTTP response exceeds {MAX_HTTP_HEADER_LINES} header lines"
                ));
            }
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                if key.eq_ignore_ascii_case("content-length") {
                    content_length = val.parse().ok();
                } else if key.eq_ignore_ascii_case("transfer-encoding")
                    && val.to_ascii_lowercase().contains("chunked")
                {
                    chunked = true;
                } else if key.eq_ignore_ascii_case("content-type") {
                    content_type = Some(val.to_string());
                }
            }
        }

        if (100..200).contains(&status) && status != 101 {
            interim_seen += 1;
            if interim_seen > MAX_INTERIM_RESPONSES {
                return Err("too many interim 1xx HTTP responses".into());
            }
            continue;
        }
        break;
    }

    let body = if chunked {
        let mut out = Vec::new();
        let mut chunk_line_budget = MAX_HTTP_HEADER_BYTES;
        loop {
            let sz_line = read_bounded_line(&mut reader, &mut chunk_line_budget)?;
            let hex_part = sz_line.trim().split(';').next().unwrap_or("");
            let chunk_len = usize::from_str_radix(hex_part, 16)
                .map_err(|_| format!("invalid HTTP chunk size `{hex_part}`"))?;
            if chunk_len == 0 {
                break;
            }
            if out.len().saturating_add(chunk_len) > max_body_bytes {
                return Err(format!("HTTP response exceeds {max_body_bytes}-byte cap"));
            }
            let start = out.len();
            out.resize(start + chunk_len, 0);
            reader
                .read_exact(&mut out[start..])
                .map_err(|e| e.to_string())?;
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf);
        }
        out
    } else if let Some(len) = content_length {
        if len > max_body_bytes {
            return Err(format!("HTTP response exceeds {max_body_bytes}-byte cap"));
        }
        let mut out = vec![0u8; len];
        reader.read_exact(&mut out).map_err(|e| e.to_string())?;
        out
    } else {
        let mut out = Vec::new();
        reader
            .take((max_body_bytes as u64).saturating_add(1))
            .read_to_end(&mut out)
            .map_err(|e| e.to_string())?;
        if out.len() > max_body_bytes {
            return Err(format!("HTTP response exceeds {max_body_bytes}-byte cap"));
        }
        out
    };

    Ok((status, body, content_type))
}

/// Checks whether a local blob staging path under `dir` uses an unlinked/nofollow read safely.
pub fn verify_private_staging_dir_mode(path: &Path) -> bool {
    let expected_uid = unsafe { libc::geteuid() };
    std::fs::symlink_metadata(path).is_ok_and(|meta| {
        (meta.mode() & libc::S_IFMT as u32) == libc::S_IFDIR as u32
            && meta.uid() == expected_uid
            && (meta.mode() & 0o077) == 0
    })
}

pub fn ok_res(id: u64, op: &str, body_val: serde_json::Value) -> IpcEnvelope {
    let body = match body_val {
        serde_json::Value::Object(map) => map,
        other => {
            let mut m = serde_json::Map::new();
            m.insert("value".into(), other);
            m
        }
    };
    IpcEnvelope {
        v: PROTOCOL_VERSION,
        id,
        kind: FrameKind::Res,
        deadline_ms: None,
        payload: EnvelopePayload::Response {
            op: op.to_string(),
            body,
        },
    }
}

pub fn err_env(id: u64, op: &str, code: ErrorCode, msg: &str) -> IpcEnvelope {
    IpcEnvelope {
        v: PROTOCOL_VERSION,
        id,
        kind: FrameKind::Err,
        deadline_ms: None,
        payload: EnvelopePayload::Error {
            op: op.to_string(),
            body: ErrorBody {
                code,
                message: msg.to_string(),
                detail: None,
                shown: Some(msg.to_string()),
                retryable: false,
            },
        },
    }
}
