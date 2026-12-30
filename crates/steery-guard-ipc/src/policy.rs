//! Deny-by-default per-role audience op allowlist, hosted-judge budget gate,
//! response secret scrubber, ANSI escape stripper, and biometric `localizedReason` sanitizer.

use std::collections::VecDeque;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{ErrorCode, GuardMode, TargetRole};

/// Audience classification for every allowlisted `net.catalog_call` op.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudienceClass {
    /// Read-only or non-content metadata (`workspaces.list`, `machines.list`, etc.).
    ReadOnlyMetadata,
    /// Sealed to workspace OpenMLS key `WRK_e` (unknown fields also sealed by default).
    WorkspaceSealed,
    /// Sealed to member OpenMLS key `MRK_m`.
    MemberSealed,
    /// Plaintext sent to Steery operators (`bugs.put`, `ideas.put`) — requires Guard preview sheet.
    OperatorPlainPreview,
    /// Publishes outside the workspace (`pages.put`, `shares.put`, `chats.post`) — requires Guard consent sheet.
    OutsideWorkspaceConsent,
}

/// Maximum UTF-8 byte length of a scalar Tier 0 allowlisted plaintext field.
pub const MAX_PLAIN_SCALAR_BYTES: usize = 256;

/// Maximum item count of a flat string array Tier 0 allowlisted plaintext field.
pub const MAX_PLAIN_ARRAY_ITEMS: usize = 32;

/// Maximum UTF-8 byte length of each string element in a flat string array plain field.
pub const MAX_PLAIN_ARRAY_ITEM_BYTES: usize = 128;

/// Reason an allowlisted Tier 0 plaintext field failed validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlainFieldError {
    #[error(
        "plain field `{key}` exceeds {MAX_PLAIN_SCALAR_BYTES}-byte scalar cap ({actual} bytes)"
    )]
    ScalarTooLarge { key: String, actual: usize },
    #[error("plain field `{key}` array exceeds {MAX_PLAIN_ARRAY_ITEMS}-item cap ({actual} items)")]
    ArrayTooLong { key: String, actual: usize },
    #[error(
        "plain field `{key}` array element {index} exceeds {MAX_PLAIN_ARRAY_ITEM_BYTES}-byte cap ({actual} bytes)"
    )]
    ArrayItemTooLarge {
        key: String,
        index: usize,
        actual: usize,
    },
    #[error("plain field `{key}` array element {index} must be a string")]
    ArrayItemNotString { key: String, index: usize },
    #[error(
        "plain field `{key}` must be a bounded scalar or flat string array (nested objects forbidden)"
    )]
    NestedObject { key: String },
}

/// Validates that an allowlisted Tier 0 plaintext argument value is either a bounded scalar
/// (`null`, `bool`, JSON `number` <= 256 bytes, or `string` <= 256 bytes) or a small flat
/// string array (<= 32 items, each a `string` <= 128 bytes; no nested objects or nested arrays).
pub fn validate_allowed_plain_field(
    key: &str,
    value: &serde_json::Value,
) -> Result<(), PlainFieldError> {
    match value {
        serde_json::Value::Null | serde_json::Value::Bool(_) => Ok(()),
        serde_json::Value::Number(n) => {
            let actual = n.to_string().len();
            if actual > MAX_PLAIN_SCALAR_BYTES {
                return Err(PlainFieldError::ScalarTooLarge {
                    key: key.to_owned(),
                    actual,
                });
            }
            Ok(())
        }
        serde_json::Value::String(s) => {
            if s.len() > MAX_PLAIN_SCALAR_BYTES {
                return Err(PlainFieldError::ScalarTooLarge {
                    key: key.to_owned(),
                    actual: s.len(),
                });
            }
            Ok(())
        }
        serde_json::Value::Array(items) => {
            if items.len() > MAX_PLAIN_ARRAY_ITEMS {
                return Err(PlainFieldError::ArrayTooLong {
                    key: key.to_owned(),
                    actual: items.len(),
                });
            }
            for (index, item) in items.iter().enumerate() {
                match item {
                    serde_json::Value::String(s) => {
                        if s.len() > MAX_PLAIN_ARRAY_ITEM_BYTES {
                            return Err(PlainFieldError::ArrayItemTooLarge {
                                key: key.to_owned(),
                                index,
                                actual: s.len(),
                            });
                        }
                    }
                    _ => {
                        return Err(PlainFieldError::ArrayItemNotString {
                            key: key.to_owned(),
                            index,
                        });
                    }
                }
            }
            Ok(())
        }
        serde_json::Value::Object(_) => Err(PlainFieldError::NestedObject {
            key: key.to_owned(),
        }),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogOpPolicy {
    pub allow_mac_ui: bool,
    pub allow_rust_engine: bool,
    pub audience: AudienceClass,
    /// True when the operation invokes a Steery-hosted judge on draft or prompt text.
    /// Blocked with `ByokBlocksHostedJudge` in `StrictByok` and metered by `PlainJudgeBudget` in `Default`.
    pub hosted_judge: bool,
    /// Known safe Tier 0 plaintext field names (bounded scalars <= 256 B or flat string arrays
    /// <= 32 x 128 B); unlisted keys reject on `ReadOnlyMetadata` and seal by default on sealed ops.
    pub allowed_plain_fields: &'static [&'static str],
}

impl CatalogOpPolicy {
    pub fn admits_role(self, role: TargetRole) -> bool {
        match role {
            TargetRole::MacUi => self.allow_mac_ui,
            TargetRole::RustEngine => self.allow_rust_engine,
        }
    }

    /// Validates that every argument key is in `allowed_plain_fields` and every value satisfies
    /// the Tier 0 plain-field scalar/small-flat-string-array cap.
    pub fn validate_read_only_arguments(
        self,
        arguments: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<(), String> {
        for (k, v) in arguments {
            if !self.allowed_plain_fields.contains(&k.as_str()) {
                return Err(format!(
                    "unlisted argument key `{k}` on read-only metadata op"
                ));
            }
            validate_allowed_plain_field(k, v).map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

/// Closed deny-by-default allowlist of `net.catalog_call` operations.
/// Note: `throws.put` is intentionally absent and routes through `trust.request_member_message`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum CatalogOpId {
    #[serde(rename = "cards.list")]
    CardsList,
    #[serde(rename = "cards.get")]
    CardsGet,
    #[serde(rename = "cards.put")]
    CardsPut,
    #[serde(rename = "cards.tag")]
    CardsTag,
    #[serde(rename = "sessions.list")]
    SessionsList,
    #[serde(rename = "sessions.get")]
    SessionsGet,
    #[serde(rename = "sessions.describe")]
    SessionsDescribe,
    #[serde(rename = "sessions.tag")]
    SessionsTag,
    #[serde(rename = "sessions.query")]
    SessionsQuery,
    #[serde(rename = "throws.get")]
    ThrowsGet,
    #[serde(rename = "throws.preview")]
    ThrowsPreview,
    #[serde(rename = "throws.withdraw")]
    ThrowsWithdraw,
    #[serde(rename = "chats.reply")]
    ChatsReply,
    #[serde(rename = "chats.post")]
    ChatsPost,
    #[serde(rename = "threads.list")]
    ThreadsList,
    #[serde(rename = "threads.get")]
    ThreadsGet,
    #[serde(rename = "threads.events")]
    ThreadsEvents,
    #[serde(rename = "pages.list")]
    PagesList,
    #[serde(rename = "pages.get")]
    PagesGet,
    #[serde(rename = "pages.put")]
    PagesPut,
    #[serde(rename = "shares.list")]
    SharesList,
    #[serde(rename = "shares.put")]
    SharesPut,
    #[serde(rename = "drafts.get")]
    DraftsGet,
    #[serde(rename = "drafts.missing")]
    DraftsMissing,
    #[serde(rename = "drafts.improve")]
    DraftsImprove,
    #[serde(rename = "instances.list")]
    InstancesList,
    #[serde(rename = "instances.get")]
    InstancesGet,
    #[serde(rename = "instances.history")]
    InstancesHistory,
    #[serde(rename = "weaves.list")]
    WeavesList,
    #[serde(rename = "weaves.get")]
    WeavesGet,
    #[serde(rename = "weaves.call")]
    WeavesCall,
    #[serde(rename = "topics.list")]
    TopicsList,
    #[serde(rename = "topics.get")]
    TopicsGet,
    #[serde(rename = "topics.items")]
    TopicsItems,
    #[serde(rename = "tags.list")]
    TagsList,
    #[serde(rename = "tags.put")]
    TagsPut,
    #[serde(rename = "intents.list")]
    IntentsList,
    #[serde(rename = "intents.put")]
    IntentsPut,
    #[serde(rename = "workspaces.list")]
    WorkspacesList,
    #[serde(rename = "workspaces.get")]
    WorkspacesGet,
    #[serde(rename = "machines.list")]
    MachinesList,
    #[serde(rename = "people.get")]
    PeopleGet,
    #[serde(rename = "usage.get")]
    UsageGet,
    #[serde(rename = "bugs.put")]
    BugsPut,
    #[serde(rename = "ideas.put")]
    IdeasPut,
    #[serde(rename = "canvases.list")]
    CanvasesList,
    #[serde(rename = "canvases.get")]
    CanvasesGet,
    #[serde(rename = "canvases.put")]
    CanvasesPut,
    #[serde(rename = "bundles.put")]
    BundlesPut,
    #[serde(rename = "workspace_channels.put")]
    WorkspaceChannelsPut,
    #[serde(rename = "trust_accounts.put")]
    TrustAccountsPut,
    #[serde(rename = "workspace_sources.put")]
    WorkspaceSourcesPut,
    #[serde(rename = "access.stage_secret")]
    AccessStageSecret,
    #[serde(rename = "trust_secret_vars.put")]
    TrustSecretVarsPut,
}

const READ_META: CatalogOpPolicy = CatalogOpPolicy {
    allow_mac_ui: true,
    allow_rust_engine: true,
    audience: AudienceClass::ReadOnlyMetadata,
    hosted_judge: false,
    allowed_plain_fields: &[
        "id", "limit", "after", "cursor", "parent", "field", "address", "slug",
    ],
};

impl CatalogOpId {
    /// Complete closed list of all 54 allowlisted `net.catalog_call` operations.
    pub const ALL: &'static [Self] = &[
        Self::CardsList,
        Self::CardsGet,
        Self::CardsPut,
        Self::CardsTag,
        Self::SessionsList,
        Self::SessionsGet,
        Self::SessionsDescribe,
        Self::SessionsTag,
        Self::SessionsQuery,
        Self::ThrowsGet,
        Self::ThrowsPreview,
        Self::ThrowsWithdraw,
        Self::ChatsReply,
        Self::ChatsPost,
        Self::ThreadsList,
        Self::ThreadsGet,
        Self::ThreadsEvents,
        Self::PagesList,
        Self::PagesGet,
        Self::PagesPut,
        Self::SharesList,
        Self::SharesPut,
        Self::DraftsGet,
        Self::DraftsMissing,
        Self::DraftsImprove,
        Self::InstancesList,
        Self::InstancesGet,
        Self::InstancesHistory,
        Self::WeavesList,
        Self::WeavesGet,
        Self::WeavesCall,
        Self::TopicsList,
        Self::TopicsGet,
        Self::TopicsItems,
        Self::TagsList,
        Self::TagsPut,
        Self::IntentsList,
        Self::IntentsPut,
        Self::WorkspacesList,
        Self::WorkspacesGet,
        Self::MachinesList,
        Self::PeopleGet,
        Self::UsageGet,
        Self::BugsPut,
        Self::IdeasPut,
        Self::CanvasesList,
        Self::CanvasesGet,
        Self::CanvasesPut,
        Self::BundlesPut,
        Self::WorkspaceChannelsPut,
        Self::TrustAccountsPut,
        Self::WorkspaceSourcesPut,
        Self::AccessStageSecret,
        Self::TrustSecretVarsPut,
    ];

    pub fn policy(self) -> CatalogOpPolicy {
        match self {
            Self::CardsList
            | Self::CardsGet
            | Self::SessionsList
            | Self::SessionsGet
            | Self::SessionsQuery
            | Self::ThrowsGet
            | Self::ThreadsList
            | Self::ThreadsGet
            | Self::ThreadsEvents
            | Self::PagesList
            | Self::PagesGet
            | Self::SharesList
            | Self::DraftsGet
            | Self::InstancesList
            | Self::InstancesGet
            | Self::InstancesHistory
            | Self::WeavesList
            | Self::WeavesGet
            | Self::TopicsList
            | Self::TopicsGet
            | Self::TopicsItems
            | Self::TagsList
            | Self::IntentsList
            | Self::WorkspacesList
            | Self::WorkspacesGet
            | Self::MachinesList
            | Self::PeopleGet
            | Self::UsageGet
            | Self::CanvasesList
            | Self::CanvasesGet => READ_META,

            Self::CardsPut => CatalogOpPolicy {
                allow_mac_ui: false,
                allow_rust_engine: true,
                audience: AudienceClass::WorkspaceSealed,
                hosted_judge: false,
                allowed_plain_fields: &["id", "title", "session", "tags", "assignees", "proof"],
            },
            Self::CardsTag | Self::SessionsTag | Self::TagsPut => CatalogOpPolicy {
                allow_mac_ui: true,
                allow_rust_engine: true,
                audience: AudienceClass::WorkspaceSealed,
                hosted_judge: false,
                allowed_plain_fields: &["id", "tags", "name"],
            },
            Self::SessionsDescribe => CatalogOpPolicy {
                allow_mac_ui: false,
                allow_rust_engine: true,
                audience: AudienceClass::WorkspaceSealed,
                hosted_judge: false,
                allowed_plain_fields: &[
                    "harness",
                    "external_id",
                    "topic",
                    "chapter",
                    "work",
                    "workstream",
                    "done",
                ],
            },
            Self::ThrowsPreview | Self::ThrowsWithdraw => CatalogOpPolicy {
                allow_mac_ui: true,
                allow_rust_engine: true,
                audience: AudienceClass::WorkspaceSealed,
                hosted_judge: false,
                allowed_plain_fields: &["id", "session"],
            },
            Self::ChatsReply | Self::WeavesCall | Self::IntentsPut | Self::CanvasesPut => {
                CatalogOpPolicy {
                    allow_mac_ui: true,
                    allow_rust_engine: true,
                    audience: AudienceClass::WorkspaceSealed,
                    hosted_judge: false,
                    allowed_plain_fields: &["id", "address", "action", "slug", "title", "area"],
                }
            }
            Self::TrustSecretVarsPut => CatalogOpPolicy {
                allow_mac_ui: true,
                allow_rust_engine: true,
                audience: AudienceClass::WorkspaceSealed,
                hosted_judge: false,
                allowed_plain_fields: &[
                    "name",
                    "tag",
                    "on",
                    "tier",
                    "min_tier",
                    "allowed_modules",
                    "allowed_hosts",
                ],
            },
            Self::AccessStageSecret => CatalogOpPolicy {
                allow_mac_ui: true,
                allow_rust_engine: true,
                audience: AudienceClass::WorkspaceSealed,
                hosted_judge: false,
                allowed_plain_fields: &[
                    "resolution_id",
                    "stage_id",
                    "system",
                    "name",
                    "tier",
                    "payload_sha256",
                ],
            },
            Self::WorkspaceChannelsPut => CatalogOpPolicy {
                allow_mac_ui: true,
                allow_rust_engine: true,
                audience: AudienceClass::WorkspaceSealed,
                hosted_judge: false,
                allowed_plain_fields: &[
                    "id",
                    "kind",
                    "label",
                    "status",
                    "config_version",
                    "config_sha256",
                    "card_id",
                ],
            },
            Self::WorkspaceSourcesPut => CatalogOpPolicy {
                allow_mac_ui: true,
                allow_rust_engine: true,
                audience: AudienceClass::WorkspaceSealed,
                hosted_judge: false,
                allowed_plain_fields: &[
                    "id",
                    "kind",
                    "scope",
                    "machine_id",
                    "account",
                    "bundle_slug",
                    "source_key_hmac",
                    "expected_version",
                ],
            },
            Self::BundlesPut => CatalogOpPolicy {
                allow_mac_ui: true,
                allow_rust_engine: true,
                audience: AudienceClass::WorkspaceSealed,
                hosted_judge: false,
                allowed_plain_fields: &[
                    "slug",
                    "label",
                    "tier",
                    "lease_mode",
                    "version",
                    "payload_sha256",
                    "system",
                    "medium",
                    "identity_kind",
                    "subject_user_id",
                    "traits",
                    "tags",
                ],
            },
            Self::TrustAccountsPut => CatalogOpPolicy {
                allow_mac_ui: true,
                allow_rust_engine: true,
                audience: AudienceClass::WorkspaceSealed,
                hosted_judge: false,
                allowed_plain_fields: &[],
            },
            Self::DraftsMissing | Self::DraftsImprove => CatalogOpPolicy {
                allow_mac_ui: true,
                allow_rust_engine: false,
                audience: AudienceClass::MemberSealed,
                hosted_judge: true,
                allowed_plain_fields: &["name"],
            },
            Self::BugsPut | Self::IdeasPut => CatalogOpPolicy {
                allow_mac_ui: true,
                allow_rust_engine: true,
                audience: AudienceClass::OperatorPlainPreview,
                hosted_judge: false,
                allowed_plain_fields: &["fingerprint", "title"],
            },
            Self::PagesPut | Self::SharesPut | Self::ChatsPost => CatalogOpPolicy {
                allow_mac_ui: true,
                allow_rust_engine: true,
                audience: AudienceClass::OutsideWorkspaceConsent,
                hosted_judge: false,
                allowed_plain_fields: &["slug", "title", "channel", "visibility"],
            },
        }
    }
}

/// Sliding 1-hour plain-text egress budget for hosted judge calls in `GuardMode::Default`.
/// Always returns `ByokBlocksHostedJudge` in `GuardMode::StrictByok`.
#[derive(Debug)]
pub struct PlainJudgeBudget {
    mode: GuardMode,
    max_bytes_per_hour: usize,
    window: VecDeque<(u64, usize)>,
    used_bytes: usize,
}

impl PlainJudgeBudget {
    /// Default cap: 512 KiB/hour of checked plaintext when running hosted judge mode.
    pub const DEFAULT_MAX_BYTES_PER_HOUR: usize = 512 * 1024;

    pub fn new(mode: GuardMode, max_bytes_per_hour: usize) -> Self {
        Self {
            mode,
            max_bytes_per_hour: if max_bytes_per_hour == 0 {
                Self::DEFAULT_MAX_BYTES_PER_HOUR
            } else {
                max_bytes_per_hour
            },
            window: VecDeque::new(),
            used_bytes: 0,
        }
    }

    pub fn ensure_mode_allows(&self) -> Result<(), ErrorCode> {
        if self.mode == GuardMode::StrictByok {
            return Err(ErrorCode::ByokBlocksHostedJudge);
        }
        Ok(())
    }

    pub fn check_and_record(
        &mut self,
        now_unix_secs: u64,
        plain_bytes: usize,
    ) -> Result<(), ErrorCode> {
        self.ensure_mode_allows()?;
        let cutoff = now_unix_secs.saturating_sub(3600);
        while let Some(&(ts, sz)) = self.window.front() {
            if ts < cutoff {
                self.window.pop_front();
                self.used_bytes = self.used_bytes.saturating_sub(sz);
            } else {
                break;
            }
        }
        if self.used_bytes.saturating_add(plain_bytes) > self.max_bytes_per_hour {
            return Err(ErrorCode::QuotaExceeded);
        }
        self.window.push_back((now_unix_secs, plain_bytes));
        self.used_bytes += plain_bytes;
        Ok(())
    }
}

/// Normalized (lowercase, `_` and `-` stripped) JSON response key names that may carry
/// sensitive credentials and must be replaced with opaque Guard handles before forwarding
/// to a Locked Box (covers snake_case, camelCase, PascalCase, and HTTP header spellings).
const NORMALIZED_SECRET_KEYS: &[&str] = &[
    "secret",
    "secretvalue",
    "token",
    "accesstoken",
    "refreshtoken",
    "idtoken",
    "sessiontoken",
    "bottoken",
    "apptoken",
    "bearertoken",
    "clientsecret",
    "oauthsecret",
    "apikey",
    "xapikey",
    "privatekey",
    "signingkey",
    "secretkey",
    "password",
    "passwd",
    "bearer",
    "sealedsecret",
    "authorization",
    "cookie",
    "setcookie",
    "jwt",
];

const NORMALIZED_SECRET_SUFFIXES: &[&str] = &[
    "secret",
    "token",
    "apikey",
    "privatekey",
    "signingkey",
    "password",
    "passwd",
    "jwt",
    "cookie",
];

fn normalize_response_key(key: &str) -> String {
    key.chars()
        .filter(|c| *c != '_' && *c != '-')
        .flat_map(char::to_lowercase)
        .collect()
}

pub fn is_sensitive_response_key(key: &str) -> bool {
    let norm = normalize_response_key(key);
    NORMALIZED_SECRET_KEYS.contains(&norm.as_str())
        || NORMALIZED_SECRET_SUFFIXES.iter().any(|s| norm.ends_with(s))
}

/// Recursively replaces secret-bearing string fields in a JSON response with opaque
/// `{"$guard_secret_handle": "<uuid>"}` placeholders, invoking `mint` to retain the raw secret
/// strictly inside Guard RAM.
pub fn scrub_response_secrets<F>(value: &mut serde_json::Value, mint: &mut F)
where
    F: FnMut(String) -> Uuid,
{
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_response_key(k)
                    && let serde_json::Value::String(raw) = v
                    && !raw.is_empty()
                {
                    let handle = mint(std::mem::take(raw));
                    *v = serde_json::json!({ "$guard_secret_handle": handle.to_string() });
                    continue;
                }
                scrub_response_secrets(v, mint);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                scrub_response_secrets(item, mint);
            }
        }
        _ => {}
    }
}

/// Strips ANSI CSI (`ESC [ ...`), OSC (`ESC ] ... BEL/ST`), and unsafe C0/DEL control characters
/// from logs, transcripts, and engine output before display or persistence.
pub fn strip_terminal_escapes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1B {
            i += 1;
            if i < bytes.len() && bytes[i] == b'[' {
                // CSI sequence: ends at 0x40..=0x7E
                i += 1;
                while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
            } else if i < bytes.len() && bytes[i] == b']' {
                // OSC sequence: ends at BEL (0x07) or ST (ESC \)
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
            }
            continue;
        }
        // Safe UTF-8 char step
        let ch = input[i..].chars().next().unwrap();
        let len = ch.len_utf8();
        let keep = ch == '\n' || ch == '\t' || (!ch.is_control() && ch != '\u{007F}');
        if keep {
            out.push(ch);
        }
        i += len;
    }
    out
}

/// Sanitizes text embedded into Apple's `LAContext.localizedReason`: removes all control chars
/// and Unicode bidirectional/RTL override characters (`U+200E`, `U+200F`, `U+202A..=U+202E`,
/// `U+2066..=U+2069`, `U+061C`) and truncates safely to `max_chars` (default 240).
pub fn sanitize_biometric_reason(input: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_chars));
    let mut count = 0usize;
    for ch in input.chars() {
        if count >= max_chars {
            break;
        }
        let is_bidi = matches!(
            ch,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        );
        if is_bidi || ch.is_control() || ch == '\u{007F}' {
            if ch == '\n' || ch == '\r' || ch == '\t' {
                out.push(' ');
                count += 1;
            }
            continue;
        }
        out.push(ch);
        count += 1;
    }
    out.trim().to_string()
}
