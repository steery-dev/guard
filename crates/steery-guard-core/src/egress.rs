//! Unified Public Guard catalog & card-answer egress policy, zero-knowledge sealing,
//! hardware-signed `cards.answer` validation, response secret scrubbing, safe blob path
//! construction, and hardened HTTP/HTTPS transport.
//!
//! Shared by BOTH `steery-guard-bin` (`GuardRouter`) and Swift `GuardDaemonHost` via C-ABI FFI
//! so macOS and Linux enforce ONE single fail-closed egress boundary with zero raw plaintext
//! HTTP paths in Swift.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use steery_guard_ipc::policy::{
    AudienceClass, CatalogOpId, PlainJudgeBudget, sanitize_biometric_reason, scrub_response_secrets,
};
use steery_guard_ipc::{
    EnvelopePayload, ErrorBody, ErrorCode, FrameKind, GuardMode, IpcEnvelope, NetCatalogCall,
    PROTOCOL_VERSION, TargetRole,
};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::chain::{KeyLevel, VerifiedChain};
use crate::crypto::{CryptoError, GuardEnvelope, RootKey, seal_unknown_fields_default};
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

/// Strict file descriptor attached to a `CardAnswerBody`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CardAnswerFile {
    pub id: String,
    pub sha256: String,
    pub media_type: String,
    pub name: String,
}

/// Strict `Answer` payload embedded inside `SignedCardResponse`.
/// Every entry in `values` and any `payload` MUST be WRK_e-sealed (`$steery_zk: 2`)
/// BEFORE computing `answer_sha256` and signing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CardAnswerBody {
    pub values: serde_json::Map<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<CardAnswerFile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_signature: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CardResponseStance {
    Neutral,
    Rejection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CardResponseLevel {
    Machine,
    Member,
}

/// Canonical `card_response` body inside a `steery.trust.v1` envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CardResponseBody {
    pub workspace: Uuid,
    pub request: Uuid,
    pub signer: Uuid,
    pub content_sha256: String,
    pub answer_sha256: String,
    pub stance: CardResponseStance,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_hash: Option<String>,
}

/// Single P-256 ECDSA DER signature attached to a `steery.trust.v1` envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CardResponseSignature {
    pub key: String,
    pub signature: String,
}

/// Strict `steery.trust.v1` `Envelope<CardResponse>` verified by Guard before egress.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CardResponseEnvelope {
    pub v: u32,
    pub kind: String,
    pub body: CardResponseBody,
    pub level: CardResponseLevel,
    pub chain_head: String,
    pub at: String,
    pub id: Uuid,
    pub signatures: Vec<CardResponseSignature>,
}

impl CardResponseEnvelope {
    /// Reconstructs the exact `steery.trust.v1` message signed by `key`.
    pub fn signing_message(&self, key: &str) -> Result<String, String> {
        let body_val = serde_json::to_value(&self.body).map_err(|e| e.to_string())?;
        let body_sha256 = canonical_sha256(&body_val)?;
        let level_val = serde_json::to_value(self.level).map_err(|e| e.to_string())?;
        let level_str = level_val
            .as_str()
            .ok_or_else(|| "card response level must serialize as a string".to_string())?;
        Ok(format!(
            "steery.trust.v{}\n{}\n{body_sha256}\n{key}\n{level_str}\n{}\n{}\n{}\n",
            self.v, self.kind, self.chain_head, self.at, self.id
        ))
    }
}

/// Strict `SignedResponse` wire object (`AnswerCard.response`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCardResponse {
    pub answer: CardAnswerBody,
    pub envelope: CardResponseEnvelope,
}

/// Strict `AnswerCard` wire payload accepted by `prepare_card_answer_egress`.
/// Enforces `in_thread: Option<bool>` and forbids unknown top-level keys.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CardAnswerPayload {
    pub id: Uuid,
    pub response: SignedCardResponse,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_thread: Option<bool>,
}

/// Stage-1 sealed card answer and canonical `steery.trust.v1` signing message produced strictly
/// inside Guard BEFORE hardware Touch ID / Secure Enclave signing.
#[derive(Debug, Clone, Serialize)]
pub struct PreparedCardAnswerForSigning {
    pub answer: CardAnswerBody,
    pub envelope: CardResponseEnvelope,
    pub signing_message: String,
    pub sealed_field_count: usize,
}

/// Guard-verified card metadata and cryptographically derived signing fields obtained directly
/// from Guard's own `/v1/ops/cards.get` egress (never from untrusted locked-box peer claims).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedCardForAnswer {
    pub workspace_id: Uuid,
    pub card_id: Uuid,
    pub title: String,
    pub button_id: String,
    pub button_label: String,
    pub content_sha256: String,
    pub stance: CardResponseStance,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_kind: Option<String>,
    pub action_summary: String,
}

/// Verifies a raw `Card` JSON object fetched by Guard from `/v1/ops/cards.get` and strictly
/// derives `content_sha256`, `stance`, optional `action_hash`, and sanitized display metadata
/// inside Guard without trusting any peer-supplied hashes or stance.
pub fn verify_card_for_answer(
    card_val: &serde_json::Value,
    workspace_id: Uuid,
    card_id: Uuid,
    button_id: &str,
    values: &serde_json::Map<String, serde_json::Value>,
) -> Result<VerifiedCardForAnswer, (ErrorCode, String)> {
    let Some(card_obj) = card_val.as_object() else {
        return Err((
            ErrorCode::Upstream,
            "verified cards.get response must be a JSON object".into(),
        ));
    };

    let actual_id = card_obj
        .get("id")
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(|| {
            (
                ErrorCode::Upstream,
                "verified card missing valid UUID `id`".into(),
            )
        })?;
    if actual_id != card_id {
        return Err((
            ErrorCode::PolicyDenied,
            "verified card id does not match requested card_id".into(),
        ));
    }

    let actual_ws = card_obj
        .get("workspace")
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(|| {
            (
                ErrorCode::PolicyDenied,
                "verified card missing workspace binding".into(),
            )
        })?;
    if actual_ws != workspace_id {
        return Err((
            ErrorCode::PolicyDenied,
            "verified card workspace does not match requested workspace_id".into(),
        ));
    }

    if let Some(status) = card_obj.get("status") {
        let Some(status_str) = status.as_str() else {
            return Err((
                ErrorCode::Upstream,
                "verified card status must be a string".into(),
            ));
        };
        if status_str != "open" {
            return Err((
                ErrorCode::PolicyDenied,
                format!("cannot sign answer for card in status `{status_str}`"),
            ));
        }
    }

    let title_raw = card_obj
        .get("title")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            (
                ErrorCode::Upstream,
                "verified card missing string `title`".into(),
            )
        })?;
    let body_raw = card_obj
        .get("body")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            (
                ErrorCode::Upstream,
                "verified card missing string `body`".into(),
            )
        })?;
    let view_arr = card_obj
        .get("view")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            (
                ErrorCode::Upstream,
                "verified card missing array `view`".into(),
            )
        })?;
    let links_arr = match card_obj.get("links") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => Some(v.as_array().ok_or_else(|| {
            (
                ErrorCode::Upstream,
                "verified card `links` must be an array".into(),
            )
        })?),
    };
    let input_arr = match card_obj.get("input") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(v) => v
            .as_array()
            .ok_or_else(|| {
                (
                    ErrorCode::Upstream,
                    "verified card `input` must be an array".into(),
                )
            })?
            .clone(),
    };

    // Canonical card content hash matching `steery_types::signature::content_sha256` and
    // `SteeryKit::Request.content`: `{title, body, payload?, view, links?, input}`.
    let mut content = serde_json::Map::new();
    content.insert(
        "title".into(),
        serde_json::Value::String(title_raw.to_owned()),
    );
    content.insert(
        "body".into(),
        serde_json::Value::String(body_raw.to_owned()),
    );
    if let Some(payload) = card_obj.get("payload")
        && !payload.is_null()
    {
        content.insert("payload".into(), payload.clone());
    }
    content.insert("view".into(), serde_json::Value::Array(view_arr.clone()));
    if let Some(links) = links_arr
        && !links.is_empty()
    {
        content.insert("links".into(), serde_json::Value::Array(links.clone()));
    }
    content.insert("input".into(), serde_json::Value::Array(input_arr.clone()));
    let content_sha256 = canonical_sha256(&serde_json::Value::Object(content)).map_err(|e| {
        (
            ErrorCode::Upstream,
            format!("canonical card content hash failed: {e}"),
        )
    })?;

    // Inspect optional immutable `payload.action` (CardAction) fail-closed.
    let parsed_action: Option<(String, String)> = match card_obj.get("payload") {
        Some(serde_json::Value::Object(payload_obj)) => match payload_obj.get("action") {
            None | Some(serde_json::Value::Null) => None,
            Some(action_val) => {
                let Some(action_obj) = action_val.as_object() else {
                    return Err((
                        ErrorCode::PolicyDenied,
                        "verified card payload.action must be an object".into(),
                    ));
                };
                if action_obj.get("v").and_then(|v| v.as_u64()) != Some(1) {
                    return Err((
                        ErrorCode::PolicyDenied,
                        "verified card payload.action.v must be 1".into(),
                    ));
                }
                let Some(env_obj) = action_obj.get("envelope").and_then(|v| v.as_object()) else {
                    return Err((
                        ErrorCode::PolicyDenied,
                        "verified card payload.action missing envelope object".into(),
                    ));
                };
                if env_obj.get("v").and_then(|v| v.as_u64()) != Some(1) {
                    return Err((
                        ErrorCode::PolicyDenied,
                        "verified card payload.action.envelope.v must be 1".into(),
                    ));
                }
                let Some(action_kind) = env_obj
                    .get("kind")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                else {
                    return Err((
                        ErrorCode::PolicyDenied,
                        "verified card payload.action.envelope missing kind".into(),
                    ));
                };
                if env_obj.get("level").and_then(|v| v.as_str()) == Some("steery") {
                    return Err((
                        ErrorCode::PolicyDenied,
                        "verified card payload.action.envelope.level cannot be steery".into(),
                    ));
                }
                if let Some(sigs) = env_obj.get("signatures") {
                    let Some(arr) = sigs.as_array() else {
                        return Err((
                            ErrorCode::PolicyDenied,
                            "verified card payload.action.envelope.signatures must be an array"
                                .into(),
                        ));
                    };
                    if !arr.is_empty() {
                        return Err((
                            ErrorCode::PolicyDenied,
                            "verified card payload.action.envelope.signatures must be empty".into(),
                        ));
                    }
                }
                let mut hash_obj = env_obj.clone();
                hash_obj.remove("signatures");
                let env_hash =
                    canonical_sha256(&serde_json::Value::Object(hash_obj)).map_err(|e| {
                        (
                            ErrorCode::PolicyDenied,
                            format!("canonical action envelope hash failed: {e}"),
                        )
                    })?;
                Some((action_kind.to_owned(), env_hash))
            }
        },
        _ => None,
    };

    // Derive button match and stance strictly from the verified card's `input` controls.
    let mut button_controls: Vec<(&str, &Vec<serde_json::Value>)> = Vec::new();
    let mut has_non_button_controls = false;
    for ctrl in &input_arr {
        let Some(ctrl_obj) = ctrl.as_object() else {
            continue;
        };
        if ctrl_obj.get("kind").and_then(|v| v.as_str()) == Some("buttons") {
            let name = ctrl_obj
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    (
                        ErrorCode::Upstream,
                        "verified card buttons control missing name".into(),
                    )
                })?;
            let options = ctrl_obj
                .get("options")
                .and_then(|v| v.as_array())
                .ok_or_else(|| {
                    (
                        ErrorCode::Upstream,
                        "verified card buttons control missing options".into(),
                    )
                })?;
            button_controls.push((name, options));
        } else {
            has_non_button_controls = true;
        }
    }

    // Prevent cross-field smuggling where peer claims one `button_id` while placing another
    // button ID inside `values[button_control_name]`.
    for (ctrl_name, _) in &button_controls {
        if let Some(val) = values.get(*ctrl_name) {
            let Some(val_str) = val.as_str() else {
                return Err((
                    ErrorCode::PolicyDenied,
                    format!("card answer values.{ctrl_name} must be a string matching button_id"),
                ));
            };
            if button_id.is_empty() || val_str != button_id {
                return Err((
                    ErrorCode::PolicyDenied,
                    format!(
                        "card answer values.{ctrl_name} (`{val_str}`) does not match button_id (`{button_id}`)"
                    ),
                ));
            }
        }
    }

    let (stance, button_label) = if !button_id.is_empty() {
        let mut matched: Option<(CardResponseStance, String)> = None;
        for (_, options) in &button_controls {
            for opt in *options {
                let Some(opt_obj) = opt.as_object() else {
                    continue;
                };
                if opt_obj.get("id").and_then(|v| v.as_str()) != Some(button_id) {
                    continue;
                }
                let opt_stance = match opt_obj.get("stance").and_then(|v| v.as_str()) {
                    Some("neutral") => CardResponseStance::Neutral,
                    Some("rejection") => CardResponseStance::Rejection,
                    _ => {
                        return Err((
                            ErrorCode::Upstream,
                            format!("verified card button `{button_id}` has invalid stance"),
                        ));
                    }
                };
                let raw_label = opt_obj
                    .get("label")
                    .and_then(|v| v.as_str())
                    .unwrap_or(button_id);
                let clean_label = sanitize_biometric_reason(raw_label, 48);
                let effective_label = if clean_label.is_empty() {
                    sanitize_biometric_reason(button_id, 48)
                } else {
                    clean_label
                };
                if let Some((prev_stance, _)) = &matched
                    && *prev_stance != opt_stance
                {
                    return Err((
                        ErrorCode::PolicyDenied,
                        format!("verified card button `{button_id}` has conflicting stances"),
                    ));
                }
                matched = Some((opt_stance, effective_label));
            }
        }
        matched.ok_or_else(|| {
            (
                ErrorCode::PolicyDenied,
                format!("button_id `{button_id}` is not a valid button on the verified card"),
            )
        })?
    } else {
        if parsed_action.is_some() {
            return Err((
                ErrorCode::PolicyDenied,
                "action card requires selecting an explicit verified button_id".into(),
            ));
        }
        if !button_controls.is_empty() && !has_non_button_controls {
            return Err((
                ErrorCode::PolicyDenied,
                "card requires selecting an explicit verified button_id".into(),
            ));
        }
        (CardResponseStance::Neutral, "Submit".to_string())
    };

    let (action_hash, action_kind, raw_summary) = match parsed_action {
        Some((kind, env_hash)) => {
            let clean_kind = sanitize_biometric_reason(&kind, 48);
            match stance {
                CardResponseStance::Rejection => (
                    None,
                    Some(clean_kind.clone()),
                    format!(
                        "Reject {clean_kind} via \"{button_label}\" (content:{})",
                        &content_sha256[..16]
                    ),
                ),
                CardResponseStance::Neutral => (
                    Some(env_hash.clone()),
                    Some(clean_kind.clone()),
                    format!(
                        "Approve {clean_kind} via \"{button_label}\" (action:{})",
                        &env_hash[..16]
                    ),
                ),
            }
        }
        None => {
            let stance_word = match stance {
                CardResponseStance::Neutral => "neutral",
                CardResponseStance::Rejection => "rejection",
            };
            (
                None,
                None,
                format!(
                    "{button_label} [{stance_word}] (content:{})",
                    &content_sha256[..16]
                ),
            )
        }
    };

    let clean_title = sanitize_biometric_reason(title_raw, 120);
    let display_title = if clean_title.is_empty() {
        format!("Card {}", &card_id.to_string()[..8])
    } else {
        clean_title
    };
    let action_summary = sanitize_biometric_reason(&raw_summary, 140);

    Ok(VerifiedCardForAnswer {
        workspace_id,
        card_id,
        title: display_title,
        button_id: button_id.to_owned(),
        button_label,
        content_sha256,
        stance,
        action_hash,
        action_kind,
        action_summary,
    })
}

/// Fetches the target card directly through Guard's own hardened `/v1/ops/cards.get` egress
/// and derives `content_sha256`, `stance`, optional `action_hash`, and display metadata strictly
/// inside Guard. Never trusts peer-supplied hashes, stance, or titles.
pub fn fetch_and_verify_card_for_answer(
    id: u64,
    workspace_id: Uuid,
    card_id: Uuid,
    button_id: &str,
    values: &serde_json::Map<String, serde_json::Value>,
    upstream_base_url: Option<&str>,
    bearer_token: Option<&str>,
) -> Result<VerifiedCardForAnswer, IpcEnvelope> {
    let op = "trust.request_card_answer";
    let mut args = serde_json::Map::new();
    args.insert("id".into(), serde_json::Value::String(card_id.to_string()));
    let prepared = PreparedEgress {
        op: "cards.get".into(),
        path: "/v1/ops/cards.get".into(),
        audience: "read_only_metadata",
        workspace_id: Some(workspace_id),
        sealed_field_count: 0,
        arguments: args,
    };
    let resp = dispatch_http_egress(id, op, &prepared, upstream_base_url, bearer_token);
    match resp.payload {
        EnvelopePayload::Response { body, .. } => {
            let Some(card_val) = body.get("result") else {
                return Err(err_env(
                    id,
                    op,
                    ErrorCode::Upstream,
                    "cards.get response missing result object",
                ));
            };
            verify_card_for_answer(card_val, workspace_id, card_id, button_id, values)
                .map_err(|(code, msg)| err_env(id, op, code, &msg))
        }
        EnvelopePayload::Error { .. } => Err(resp),
        _ => Err(err_env(
            id,
            op,
            ErrorCode::Upstream,
            "unexpected cards.get reply frame",
        )),
    }
}

/// Parameters for Stage-1 pre-sign secret resolution and WRK_e sealing of a card answer.
pub struct SealCardAnswerRequest {
    pub workspace_id: Uuid,
    pub card_id: Uuid,
    pub signer_id: Uuid,
    pub public_key: String,
    pub level: CardResponseLevel,
    pub chain_head: String,
    pub at: String,
    pub content_sha256: String,
    pub stance: CardResponseStance,
    pub action_hash: Option<String>,
    pub values: serde_json::Map<String, serde_json::Value>,
    pub payload: Option<serde_json::Value>,
    pub secret_handles: Vec<Uuid>,
}

/// Stateful Public Guard egress boundary owning mode, hosted-judge budget, zeroizing secret
/// handle store, active workspace/member root key, verified trust chain / hardware signer key,
/// and upstream server transport configuration.
pub struct GuardEgressGate {
    pub mode: GuardMode,
    pub judge_budget: PlainJudgeBudget,
    pub secrets: SecretHandleStore,
    pub active_root_key: Option<(RootKey, u64)>,
    pub active_verified_chain: Option<VerifiedChain>,
    pub trusted_signer_key: Option<VerifyingKey>,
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
            active_verified_chain: None,
            trusted_signer_key: None,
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

    pub fn set_verified_chain(&mut self, chain: VerifiedChain) {
        self.active_verified_chain = Some(chain);
    }

    pub fn clear_verified_chain(&mut self) {
        self.active_verified_chain = None;
    }

    pub fn set_trusted_signer_key(&mut self, key: Option<VerifyingKey>) {
        self.trusted_signer_key = key;
    }

    fn validate_signer_authorization(
        &self,
        workspace_id: Uuid,
        verifying_key: &VerifyingKey,
        level: CardResponseLevel,
        chain_head: &str,
    ) -> Result<(), String> {
        if let Some(ref chain) = self.active_verified_chain {
            if chain.workspace_id != workspace_id {
                return Err("verified workspace trust_chain does not match workspace_id".into());
            }
            if chain_head.is_empty() || chain_head != chain.head_hash {
                return Err(
                    "card answer chain_head does not match verified workspace trust_chain head"
                        .into(),
                );
            }
            let Some(live) = chain
                .live_keys
                .values()
                .find(|k| &k.verifying_key == verifying_key)
            else {
                return Err(
                    "card answer signer key is not live on verified workspace trust_chain".into(),
                );
            };
            if level == CardResponseLevel::Member && live.level != KeyLevel::Member {
                return Err(
                    "card answer signer key lacks member biometric level on workspace trust_chain"
                        .into(),
                );
            }
            if let Some(ref trusted) = self.trusted_signer_key
                && trusted != verifying_key
            {
                return Err(
                    "card answer signer key does not match configured Guard hardware signer key"
                        .into(),
                );
            }
            return Ok(());
        }
        if let Some(ref trusted) = self.trusted_signer_key {
            if trusted != verifying_key {
                return Err(
                    "card answer signer key does not match configured Guard hardware signer key"
                        .into(),
                );
            }
            if !chain_head.is_empty() {
                return Err(
                    "non-empty chain_head requires a verified workspace trust_chain".into(),
                );
            }
            return Ok(());
        }
        Err(
            "cards.answer requires a verified workspace trust_chain or trusted Guard hardware signer key"
                .into(),
        )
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

    /// Stage 1 of hardware-signed `cards.answer`: resolves declared `secret_handles` strictly
    /// inside Guard RAM, WRK_e-seals EVERY answer value (and optional `payload`) under the active
    /// workspace root key, and builds the unsigned `steery.trust.v1` `Envelope<CardResponse>` plus
    /// exact signing message BEFORE Touch ID / Secure Enclave signing.
    pub fn seal_card_answer_for_signing(
        &mut self,
        id: u64,
        mut req: SealCardAnswerRequest,
        root: Option<(&RootKey, u64)>,
        extra_secrets: Option<&HashMap<String, Zeroizing<String>>>,
        now_unix: u64,
    ) -> Result<PreparedCardAnswerForSigning, IpcEnvelope> {
        let op = "trust.request_card_answer";
        let Some((root_key, epoch)) = root else {
            return Err(err_env(
                id,
                op,
                ErrorCode::PolicyDenied,
                "sealing card answer requires active workspace root key",
            ));
        };
        let vk = parse_uncompressed_sec1_p256(&req.public_key)
            .map_err(|e| err_env(id, op, ErrorCode::PolicyDenied, &e))?;
        self.validate_signer_authorization(req.workspace_id, &vk, req.level, &req.chain_head)
            .map_err(|e| err_env(id, op, ErrorCode::PolicyDenied, &e))?;

        if !is_hex_sha256(&req.content_sha256) {
            return Err(err_env(
                id,
                op,
                ErrorCode::SchemaViolation,
                "content_sha256 must be 64 lowercase hex characters",
            ));
        }
        if let Some(ref ah) = req.action_hash
            && !is_hex_sha256(ah)
        {
            return Err(err_env(
                id,
                op,
                ErrorCode::SchemaViolation,
                "action_hash must be 64 lowercase hex characters",
            ));
        }
        validate_rfc3339_single_line(&req.at)
            .map_err(|e| err_env(id, op, ErrorCode::SchemaViolation, &e))?;

        self.secrets.prune_expired(now_unix);
        let declared: HashSet<String> = req
            .secret_handles
            .iter()
            .map(|h| h.to_string().to_ascii_lowercase())
            .collect();
        for v in req.values.values() {
            validate_declared_secret_handle_markers(v, &declared)
                .map_err(|e| err_env(id, op, ErrorCode::SchemaViolation, &e))?;
        }
        if let Some(ref p) = req.payload {
            validate_declared_secret_handle_markers(p, &declared)
                .map_err(|e| err_env(id, op, ErrorCode::SchemaViolation, &e))?;
        }

        let mut resolved_secrets: HashMap<String, Zeroizing<String>> = HashMap::new();
        for handle in &req.secret_handles {
            let key = handle.to_string().to_ascii_lowercase();
            let secret_val = if let Some(val) = self.secrets.peek(*handle, now_unix) {
                val
            } else if let Some(extra) = extra_secrets
                && let Some(val) = extra.get(&key)
            {
                val.clone()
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
            for v in req.values.values_mut() {
                substitute_secret_handle_markers(v, &resolved_secrets);
            }
            if let Some(ref mut p) = req.payload {
                substitute_secret_handle_markers(p, &resolved_secrets);
            }
        }
        drop(resolved_secrets);

        if req.values.values().any(value_contains_secret_handle_marker)
            || req
                .payload
                .as_ref()
                .is_some_and(value_contains_secret_handle_marker)
        {
            return Err(err_env(
                id,
                op,
                ErrorCode::SchemaViolation,
                "unresolved $guard_secret_handle marker in card answer",
            ));
        }

        let mut sealed_field_count = seal_unknown_fields_default(
            &mut req.values,
            &[],
            root_key,
            req.workspace_id,
            epoch,
            "cards.answer",
        )
        .map_err(|e| err_env(id, op, ErrorCode::Upstream, &e.to_string()))?;

        let sealed_payload = match req.payload {
            Some(p) => {
                let raw = serde_json::to_vec(&p)
                    .map_err(|e| err_env(id, op, ErrorCode::SchemaViolation, &e.to_string()))?;
                let env = GuardEnvelope::seal(
                    root_key,
                    req.workspace_id,
                    epoch,
                    "guard_field:cards.answer:payload",
                    &raw,
                )
                .map_err(|e| err_env(id, op, ErrorCode::Upstream, &e.to_string()))?;
                sealed_field_count += 1;
                Some(serde_json::json!({
                    "$steery_zk": 2,
                    "envelope": env,
                }))
            }
            None => None,
        };

        let answer = CardAnswerBody {
            values: req.values,
            payload: sealed_payload,
            files: Vec::new(),
            payload_signature: None,
        };
        let answer_val = serde_json::to_value(&answer)
            .map_err(|e| err_env(id, op, ErrorCode::SchemaViolation, &e.to_string()))?;
        let answer_sha256 = canonical_sha256(&answer_val)
            .map_err(|e| err_env(id, op, ErrorCode::SchemaViolation, &e))?;

        let envelope = CardResponseEnvelope {
            v: 1,
            kind: "card_response".into(),
            body: CardResponseBody {
                workspace: req.workspace_id,
                request: req.card_id,
                signer: req.signer_id,
                content_sha256: req.content_sha256,
                answer_sha256,
                stance: req.stance,
                action_hash: req.action_hash,
            },
            level: req.level,
            chain_head: req.chain_head,
            at: req.at,
            id: Uuid::now_v7(),
            signatures: Vec::new(),
        };
        let signing_message = envelope
            .signing_message(&req.public_key)
            .map_err(|e| err_env(id, op, ErrorCode::SchemaViolation, &e))?;

        Ok(PreparedCardAnswerForSigning {
            answer,
            envelope,
            signing_message,
            sealed_field_count,
        })
    }

    /// Validates and prepares a hardware-signed `cards.answer` payload (`AnswerCard`).
    /// Enforces:
    /// - strict `CardAnswerPayload` schema (`id`, `response`, `in_thread: Option<bool>`, no unknown keys),
    /// - zero post-sign secret substitution or mutation (secrets MUST be resolved & WRK_e-sealed before signing),
    /// - active workspace `RootKey` and verified AEAD `$steery_zk` v2 sealing on every `answer.values` / `answer.payload` field,
    /// - exact `workspace_id`, `card_id`, `answer_sha256`, and `steery.trust.v1` P-256 ECDSA signature verification
    ///   against the verified workspace `trust_chain` or configured Guard hardware signer key.
    pub fn prepare_card_answer_egress(
        &mut self,
        id: u64,
        workspace_id: Uuid,
        card_id: Uuid,
        payload: serde_json::Map<String, serde_json::Value>,
        secret_handles: &[Uuid],
        root: Option<(&RootKey, u64)>,
        _extra_secrets: Option<&mut HashMap<String, Zeroizing<String>>>,
        _now_unix: u64,
    ) -> Result<PreparedEgress, IpcEnvelope> {
        let op = "trust.request_card_answer";

        if !secret_handles.is_empty() || payload.values().any(value_contains_secret_handle_marker) {
            return Err(err_env(
                id,
                op,
                ErrorCode::PolicyDenied,
                "secret_handles must be resolved and WRK_e-sealed inside Guard before hardware signing",
            ));
        }

        if !payload.contains_key("response") {
            return Err(err_env(
                id,
                op,
                ErrorCode::PolicyDenied,
                "cards.answer requires a hardware-signed response envelope",
            ));
        }

        for (k, v) in &payload {
            match k.as_str() {
                "id" | "response" => {}
                "in_thread" => {
                    if !v.is_boolean() {
                        return Err(err_env(
                            id,
                            op,
                            ErrorCode::SchemaViolation,
                            "cards.answer in_thread must be a boolean",
                        ));
                    }
                }
                other => {
                    return Err(err_env(
                        id,
                        op,
                        ErrorCode::SchemaViolation,
                        &format!("unexpected field `{other}` in AnswerCard payload"),
                    ));
                }
            }
        }

        let parsed: CardAnswerPayload = serde_json::from_value(serde_json::Value::Object(payload))
            .map_err(|e| {
                err_env(
                    id,
                    op,
                    ErrorCode::PolicyDenied,
                    &format!("invalid hardware-signed AnswerCard response envelope: {e}"),
                )
            })?;

        if parsed.id != card_id {
            return Err(err_env(
                id,
                op,
                ErrorCode::PolicyDenied,
                "AnswerCard id does not match card_id",
            ));
        }

        let Some((root_key, epoch)) = root else {
            return Err(err_env(
                id,
                op,
                ErrorCode::PolicyDenied,
                "cards.answer requires active workspace root key to verify WRK_e sealing",
            ));
        };

        let mut sealed_field_count = 0usize;
        for (k, v) in &parsed.response.answer.values {
            let expected_kind = format!("guard_field:cards.answer:{k}");
            validate_sealed_zk_field(v, root_key, workspace_id, epoch, &expected_kind).map_err(
                |e| {
                    err_env(
                        id,
                        op,
                        ErrorCode::PolicyDenied,
                        &format!(
                            "card answer field `{k}` must be WRK_e-sealed before signing: {e}"
                        ),
                    )
                },
            )?;
            sealed_field_count += 1;
        }
        if let Some(ref p) = parsed.response.answer.payload {
            validate_sealed_zk_field(
                p,
                root_key,
                workspace_id,
                epoch,
                "guard_field:cards.answer:payload",
            )
            .map_err(|e| {
                err_env(
                    id,
                    op,
                    ErrorCode::PolicyDenied,
                    &format!("card answer payload must be WRK_e-sealed before signing: {e}"),
                )
            })?;
            sealed_field_count += 1;
        }
        for file in &parsed.response.answer.files {
            validate_card_answer_file(file)
                .map_err(|e| err_env(id, op, ErrorCode::SchemaViolation, &e))?;
        }

        let env = &parsed.response.envelope;
        if env.v != 1 || env.kind != "card_response" {
            return Err(err_env(
                id,
                op,
                ErrorCode::PolicyDenied,
                "cards.answer envelope must be steery.trust.v1 card_response",
            ));
        }
        if env.body.workspace != workspace_id || env.body.request != card_id {
            return Err(err_env(
                id,
                op,
                ErrorCode::PolicyDenied,
                "cards.answer signed envelope workspace/request mismatch",
            ));
        }
        if !is_hex_sha256(&env.body.content_sha256) {
            return Err(err_env(
                id,
                op,
                ErrorCode::PolicyDenied,
                "cards.answer signed envelope content_sha256 is invalid",
            ));
        }
        if let Some(ref ah) = env.body.action_hash
            && !is_hex_sha256(ah)
        {
            return Err(err_env(
                id,
                op,
                ErrorCode::PolicyDenied,
                "cards.answer signed envelope action_hash is invalid",
            ));
        }
        validate_rfc3339_single_line(&env.at)
            .map_err(|e| err_env(id, op, ErrorCode::PolicyDenied, &e))?;

        let answer_val = serde_json::to_value(&parsed.response.answer)
            .map_err(|e| err_env(id, op, ErrorCode::SchemaViolation, &e.to_string()))?;
        let computed_answer_sha256 = canonical_sha256(&answer_val)
            .map_err(|e| err_env(id, op, ErrorCode::PolicyDenied, &e))?;
        if env.body.answer_sha256 != computed_answer_sha256 {
            return Err(err_env(
                id,
                op,
                ErrorCode::PolicyDenied,
                "cards.answer envelope answer_sha256 does not match sealed answer",
            ));
        }

        if env.signatures.len() != 1 {
            return Err(err_env(
                id,
                op,
                ErrorCode::PolicyDenied,
                "cards.answer requires exactly one hardware P-256 signature",
            ));
        }
        let sig = &env.signatures[0];
        let vk = parse_uncompressed_sec1_p256(&sig.key)
            .map_err(|e| err_env(id, op, ErrorCode::PolicyDenied, &e))?;
        self.validate_signer_authorization(workspace_id, &vk, env.level, &env.chain_head)
            .map_err(|e| err_env(id, op, ErrorCode::PolicyDenied, &e))?;

        let msg = env
            .signing_message(&sig.key)
            .map_err(|e| err_env(id, op, ErrorCode::PolicyDenied, &e))?;
        let der = URL_SAFE_NO_PAD
            .decode(sig.signature.as_bytes())
            .map_err(|_| {
                err_env(
                    id,
                    op,
                    ErrorCode::PolicyDenied,
                    "cards.answer signature is not valid base64url unpadded DER",
                )
            })?;
        let parsed_sig = Signature::from_der(&der).map_err(|_| {
            err_env(
                id,
                op,
                ErrorCode::PolicyDenied,
                "cards.answer signature is not valid ECDSA P-256 DER",
            )
        })?;
        vk.verify(msg.as_bytes(), &parsed_sig).map_err(|_| {
            err_env(
                id,
                op,
                ErrorCode::PolicyDenied,
                "cards.answer P-256 ECDSA signature verification failed",
            )
        })?;

        let serde_json::Value::Object(arguments) = serde_json::to_value(&parsed)
            .map_err(|e| err_env(id, op, ErrorCode::SchemaViolation, &e.to_string()))?
        else {
            return Err(err_env(
                id,
                op,
                ErrorCode::SchemaViolation,
                "failed to serialize AnswerCard payload",
            ));
        };

        Ok(PreparedEgress {
            op: "cards.answer".into(),
            path: "/v1/ops/cards.answer".into(),
            audience: "workspace_sealed",
            workspace_id: Some(workspace_id),
            sealed_field_count,
            arguments,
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

fn validate_declared_secret_handle_markers(
    val: &serde_json::Value,
    declared: &HashSet<String>,
) -> Result<(), String> {
    match val {
        serde_json::Value::Object(map) => {
            if let Some(raw) = map.get("$guard_secret_handle") {
                if map.len() != 1 {
                    return Err("$guard_secret_handle object must not contain sibling keys".into());
                }
                let Some(s) = raw.as_str() else {
                    return Err("$guard_secret_handle must be a UUID string".into());
                };
                let parsed = Uuid::parse_str(s)
                    .map_err(|_| "malformed UUID in $guard_secret_handle".to_string())?;
                let lower = parsed.to_string().to_ascii_lowercase();
                if !declared.contains(&lower) {
                    return Err(format!(
                        "undeclared $guard_secret_handle `{lower}` not present in secret_handles"
                    ));
                }
                return Ok(());
            }
            for child in map.values() {
                validate_declared_secret_handle_markers(child, declared)?;
            }
            Ok(())
        }
        serde_json::Value::Array(items) => {
            for item in items {
                validate_declared_secret_handle_markers(item, declared)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Parses an uncompressed 65-byte SEC1 P-256 public key encoded as unpadded base64url.
pub fn parse_uncompressed_sec1_p256(encoded: &str) -> Result<VerifyingKey, String> {
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded.as_bytes())
        .map_err(|_| "public key is not valid unpadded base64url".to_string())?;
    if decoded.len() != 65 || decoded[0] != 0x04 {
        return Err("public key must be an uncompressed 65-byte SEC1 P-256 point".to_string());
    }
    VerifyingKey::from_sec1_bytes(&decoded)
        .map_err(|_| "public key is not a valid P-256 curve point".to_string())
}

fn is_hex_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_rfc3339_single_line(at: &str) -> Result<(), String> {
    if at.is_empty()
        || at.len() > 64
        || !at.is_ascii()
        || at.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
    {
        return Err("timestamp must be a single-line ASCII RFC 3339 instant".into());
    }
    let bytes = at.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err("timestamp is not RFC 3339".into());
    }
    let all_digits = |r: std::ops::Range<usize>| bytes[r].iter().all(u8::is_ascii_digit);
    if !all_digits(0..4)
        || !all_digits(5..7)
        || !all_digits(8..10)
        || !all_digits(11..13)
        || !all_digits(14..16)
        || !all_digits(17..19)
    {
        return Err("timestamp date/time components must be numeric".into());
    }
    let mut idx = 19;
    if bytes.get(idx) == Some(&b'.') {
        idx += 1;
        let frac_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == frac_start {
            return Err("timestamp fractional seconds missing digits".into());
        }
    }
    let tz = &bytes[idx..];
    let tz_ok = tz == b"Z"
        || tz == b"z"
        || (tz.len() == 6
            && matches!(tz[0], b'+' | b'-')
            && tz[1].is_ascii_digit()
            && tz[2].is_ascii_digit()
            && tz[3] == b':'
            && tz[4].is_ascii_digit()
            && tz[5].is_ascii_digit());
    if !tz_ok {
        return Err("timestamp missing valid RFC 3339 timezone offset".into());
    }
    Ok(())
}

fn validate_card_answer_file(file: &CardAnswerFile) -> Result<(), String> {
    if !is_hex_sha256(&file.sha256) || file.id.strip_prefix("sha256-") != Some(file.sha256.as_str())
    {
        return Err("card answer file id/sha256 mismatch".into());
    }
    if file.media_type.is_empty() || file.media_type.len() > 128 {
        return Err("card answer file media_type invalid".into());
    }
    if file.name.is_empty()
        || file.name.len() > 128
        || file.name == "."
        || file.name == ".."
        || file.name.contains(['/', '\\', '\0'])
    {
        return Err("card answer file name invalid".into());
    }
    Ok(())
}

fn validate_sealed_zk_field(
    value: &serde_json::Value,
    root_key: &RootKey,
    workspace_id: Uuid,
    epoch: u64,
    expected_kind: &str,
) -> Result<(), String> {
    let Some(obj) = value.as_object() else {
        return Err("expected WRK_e $steery_zk v2 object".into());
    };
    if obj.len() != 2 || obj.get("$steery_zk").and_then(|v| v.as_u64()) != Some(2) {
        return Err("expected exact {$steery_zk: 2, envelope} wrapper".into());
    }
    let Some(env_val) = obj.get("envelope") else {
        return Err("missing GuardEnvelope inside $steery_zk wrapper".into());
    };
    let env: GuardEnvelope = serde_json::from_value(env_val.clone())
        .map_err(|e| format!("invalid GuardEnvelope: {e}"))?;
    if env.v != 2
        || env.workspace_id != workspace_id
        || env.epoch != epoch
        || env.kind != expected_kind
    {
        return Err("GuardEnvelope metadata mismatch (workspace/epoch/kind)".into());
    }
    let plaintext = Zeroizing::new(
        env.open(root_key, expected_kind)
            .map_err(|_| "AEAD verification failed for sealed field".to_string())?,
    );
    let decrypted: serde_json::Value = serde_json::from_slice(&plaintext)
        .map_err(|_| "sealed field does not contain valid JSON".to_string())?;
    if value_contains_secret_handle_marker(&decrypted) {
        return Err("unresolved $guard_secret_handle inside sealed field".into());
    }
    Ok(())
}

/// Deterministic canonical JSON (RFC 8785 UTF-16 key order, minimal string escapes, exact numbers).
pub fn canonical_json_string(value: &serde_json::Value) -> Result<String, String> {
    let mut out = String::new();
    write_canonical_json(&mut out, value)?;
    Ok(out)
}

/// Lowercase hex SHA-256 of `canonical_json_string(value)`.
pub fn canonical_sha256(value: &serde_json::Value) -> Result<String, String> {
    Ok(hex::encode(Sha256::digest(
        canonical_json_string(value)?.as_bytes(),
    )))
}

fn write_canonical_json(out: &mut String, value: &serde_json::Value) -> Result<(), String> {
    match value {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(true) => out.push_str("true"),
        serde_json::Value::Bool(false) => out.push_str("false"),
        serde_json::Value::Number(n) => {
            const MAX_SAFE_INT: u64 = 1u64 << 53;
            if let Some(u) = n.as_u64() {
                if u > MAX_SAFE_INT {
                    return Err("integer exceeds IEEE 754 safe integer range".into());
                }
                let _ = write!(out, "{u}");
            } else if let Some(i) = n.as_i64() {
                if i.unsigned_abs() > MAX_SAFE_INT {
                    return Err("integer exceeds IEEE 754 safe integer range".into());
                }
                let _ = write!(out, "{i}");
            } else {
                let f = n
                    .as_f64()
                    .ok_or_else(|| "non-representable JSON number".to_string())?;
                if !f.is_finite() {
                    return Err("non-finite JSON number".into());
                }
                if f == 0.0 {
                    out.push('0');
                } else {
                    let _ = write!(out, "{f}");
                }
            }
        }
        serde_json::Value::String(s) => write_canonical_string(out, s),
        serde_json::Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical_json(out, item)?;
            }
            out.push(']');
        }
        serde_json::Value::Object(members) => {
            let mut keys: Vec<&String> = members.keys().collect();
            keys.sort_unstable_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical_string(out, key);
                out.push(':');
                write_canonical_json(out, &members[key])?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_canonical_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{9}' => out.push_str("\\t"),
            '\u{a}' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\u{d}' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_action_card(ws_id: Uuid, card_id: Uuid) -> serde_json::Value {
        json!({
            "id": card_id.to_string(),
            "workspace": ws_id.to_string(),
            "status": "open",
            "title": "Approve workspace role change",
            "body": "Grant admin role to @dana.",
            "payload": {
                "action": {
                    "v": 1,
                    "requirements": [{"quorum": {"exact": 1}}],
                    "envelope": {
                        "v": 1,
                        "kind": "role_membership",
                        "body": {"role": "admin", "member": "@dana"},
                        "level": "member",
                        "chain_head": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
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
        })
    }

    #[test]
    fn verify_card_derives_content_hash_action_hash_and_stance() {
        let ws_id = Uuid::now_v7();
        let card_id = Uuid::now_v7();
        let card = sample_action_card(ws_id, card_id);

        let mut expected_content = serde_json::Map::new();
        expected_content.insert("title".into(), json!("Approve workspace role change"));
        expected_content.insert("body".into(), json!("Grant admin role to @dana."));
        expected_content.insert("payload".into(), card["payload"].clone());
        expected_content.insert("view".into(), json!([]));
        expected_content.insert("input".into(), card["input"].clone());
        let expected_content_hash =
            canonical_sha256(&serde_json::Value::Object(expected_content)).unwrap();

        let mut env_no_sigs = card["payload"]["action"]["envelope"]
            .as_object()
            .unwrap()
            .clone();
        env_no_sigs.remove("signatures");
        let expected_action_hash =
            canonical_sha256(&serde_json::Value::Object(env_no_sigs)).unwrap();

        let mut approve_values = serde_json::Map::new();
        approve_values.insert("verdict".into(), json!("go"));
        approve_values.insert("reply".into(), json!("looks good"));
        let approved =
            verify_card_for_answer(&card, ws_id, card_id, "go", &approve_values).unwrap();
        assert_eq!(approved.content_sha256, expected_content_hash);
        assert_eq!(approved.stance, CardResponseStance::Neutral);
        assert_eq!(
            approved.action_hash.as_deref(),
            Some(expected_action_hash.as_str())
        );
        assert_eq!(approved.action_kind.as_deref(), Some("role_membership"));
        assert!(approved.action_summary.contains("role_membership"));
        assert!(
            approved
                .action_summary
                .contains(&expected_action_hash[..16])
        );

        let mut reject_values = serde_json::Map::new();
        reject_values.insert("verdict".into(), json!("decline"));
        let rejected =
            verify_card_for_answer(&card, ws_id, card_id, "decline", &reject_values).unwrap();
        assert_eq!(rejected.content_sha256, expected_content_hash);
        assert_eq!(rejected.stance, CardResponseStance::Rejection);
        assert_eq!(rejected.action_hash, None);
        assert!(rejected.action_summary.contains("Reject role_membership"));
    }

    #[test]
    fn verify_card_rejects_mismatches_smuggling_and_malformed_actions() {
        let ws_id = Uuid::now_v7();
        let card_id = Uuid::now_v7();
        let card = sample_action_card(ws_id, card_id);

        let empty = serde_json::Map::new();
        assert!(verify_card_for_answer(&card, Uuid::now_v7(), card_id, "go", &empty).is_err());
        assert!(verify_card_for_answer(&card, ws_id, Uuid::now_v7(), "go", &empty).is_err());

        let mut closed = card.clone();
        closed["status"] = json!("responded");
        assert!(verify_card_for_answer(&closed, ws_id, card_id, "go", &empty).is_err());

        assert!(verify_card_for_answer(&card, ws_id, card_id, "forged_btn", &empty).is_err());
        assert!(verify_card_for_answer(&card, ws_id, card_id, "", &empty).is_err());

        let mut smuggled = serde_json::Map::new();
        smuggled.insert("verdict".into(), json!("go"));
        assert!(verify_card_for_answer(&card, ws_id, card_id, "decline", &smuggled).is_err());

        let mut bad_sigs = card.clone();
        bad_sigs["payload"]["action"]["envelope"]["signatures"] =
            json!([{"key": "k", "signature": "s"}]);
        assert!(verify_card_for_answer(&bad_sigs, ws_id, card_id, "go", &empty).is_err());

        let mut bad_level = card.clone();
        bad_level["payload"]["action"]["envelope"]["level"] = json!("steery");
        assert!(verify_card_for_answer(&bad_level, ws_id, card_id, "go", &empty).is_err());

        let mut rtl_card = card.clone();
        rtl_card["title"] = json!("Approve \u{202E}evil\nline");
        let verified = verify_card_for_answer(&rtl_card, ws_id, card_id, "go", &empty).unwrap();
        assert!(!verified.title.contains('\u{202E}'));
        assert!(!verified.title.contains('\n'));
    }
}
