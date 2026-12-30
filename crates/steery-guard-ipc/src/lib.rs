//! Canonical `steery-guard-ipc/v1` wire protocol, deny-by-default audience firewall,
//! `SignedMemberMessage`, single-use destination-bound `WordsHandleStore`, public integration
//! templates, per-host URL policy, and deterministic JSON Schema / Swift codegen.
//!
//! Zero dependency on `steery-types`: this crate is the single border contract shared by
//! Public Guard (`steery-guard-core` + Swift `SteeryGuardBridge`) and Locked Box processes.

pub mod codegen;
pub mod integration_templates;
pub mod policy;
pub mod signed_message;
pub mod url_policy;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Wire protocol version. Mismatch terminates the IPC connection fail-closed.
pub const PROTOCOL_VERSION: u8 = 1;

/// Maximum UTF-8 JSON control frame size (64 KiB) so bulk payloads never head-of-line block UI.
pub const MAX_CONTROL_FRAME_BYTES: usize = 65_536;

/// Allowed range for `deadline_ms` on request envelopes.
pub const MIN_DEADLINE_MS: u32 = 50;
pub const MAX_DEADLINE_MS: u32 = 300_000;

#[derive(Debug, Error)]
pub enum CodecError {
    #[error("IPC frame size {0} exceeds 64 KiB cap ({MAX_CONTROL_FRAME_BYTES})")]
    FrameTooLarge(usize),
    #[error("IPC frame truncated: expected {expected} bytes, got {actual}")]
    Truncated { expected: usize, actual: usize },
    #[error("unsupported IPC protocol version {0} (expected {PROTOCOL_VERSION})")]
    UnsupportedVersion(u8),
    #[error("invalid deadline_ms {0} (must be {MIN_DEADLINE_MS}..={MAX_DEADLINE_MS})")]
    InvalidDeadline(u32),
    #[error("JSON wire error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Top-level IPC frame kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FrameKind {
    Req,
    Res,
    Evt,
    Chunk,
    End,
    Cancel,
    Err,
}

/// Standard IPC error codes (`specs/PUBLIC_GUARD.md` §5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    PolicyDenied,
    GestureRequired,
    UnknownUrlCancelled,
    BiometricCancelled,
    BiometricFailed,
    Undecryptable,
    ByokBlocksHostedJudge,
    SchemaViolation,
    QuotaExceeded,
    SandboxSelfTestFailed,
    Offline,
    RateLimited,
    Cancelled,
    Timeout,
    NotFound,
    Upstream,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ErrorBody {
    pub code: ErrorCode,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shown: Option<String>,
    pub retryable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StreamChunkBody {
    pub seq: u64,
    pub data_base64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StreamEndBody {
    pub total_chunks: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StreamCancelBody {
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Rect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SandboxMode {
    MacosSeatbeltGui,
    MacosSeatbeltHeadless,
    LinuxNetnsLandlockSeccomp,
    LinuxLandlockSeccomp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TargetRole {
    MacUi,
    RustEngine,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GuardMode {
    Default,
    StrictByok,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ThemePreference {
    System,
    Light,
    Dark,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum HarnessId {
    ClaudeCode,
    Codex,
    Omp,
    Pi,
    Antigravity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum IntegrationEntryId {
    McpConfig,
    HookLoader,
    PluginPointer,
    RemoveAll,
}

/// Complete closed set of 46 operations on `steery-guard-ipc/v1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "op", content = "body")]
pub enum GuardMessage {
    // ── sys.* (7) ────────────────────────────────────────────────────────────
    #[serde(rename = "sys.launcher_ready")]
    SysLauncherReady(SysLauncherReady),
    #[serde(rename = "sys.guard_ready")]
    SysGuardReady(SysGuardReady),
    #[serde(rename = "sys.ping")]
    SysPing(SysPing),
    #[serde(rename = "sys.shutdown")]
    SysShutdown(SysShutdown),
    #[serde(rename = "sys.ui_navigate")]
    SysUiNavigate(SysUiNavigate),
    #[serde(rename = "sys.log")]
    SysLog(SysLog),
    #[serde(rename = "sys.focus_yield")]
    SysFocusYield(SysFocusYield),

    // ── net.* (6) ────────────────────────────────────────────────────────────
    #[serde(rename = "net.catalog_call")]
    NetCatalogCall(NetCatalogCall),
    #[serde(rename = "net.sse_subscribe")]
    NetSseSubscribe(NetSseSubscribe),
    #[serde(rename = "net.sse_unsubscribe")]
    NetSseUnsubscribe(NetSseUnsubscribe),
    #[serde(rename = "net.sse_event")]
    NetSseEvent(NetSseEvent),
    #[serde(rename = "net.blob_fetch")]
    NetBlobFetch(NetBlobFetch),
    #[serde(rename = "net.auth_action")]
    NetAuthAction(NetAuthAction),

    // ── trust.* (8) ──────────────────────────────────────────────────────────
    #[serde(rename = "trust.request_go_sign")]
    TrustRequestGoSign(TrustCardRef),
    #[serde(rename = "trust.request_entry_cosign")]
    TrustRequestEntryCosign(TrustCardRef),
    #[serde(rename = "trust.request_card_answer")]
    TrustRequestCardAnswer(TrustRequestCardAnswer),
    #[serde(rename = "trust.request_onboard_sign")]
    TrustRequestOnboardSign(TrustRequestOnboardSign),
    #[serde(rename = "trust.request_sealed_reveal")]
    TrustRequestSealedReveal(TrustRequestSealedReveal),
    #[serde(rename = "trust.request_secret_input")]
    TrustRequestSecretInput(TrustRequestSecretInput),
    #[serde(rename = "trust.request_member_message")]
    TrustRequestMemberMessage(TrustRequestMemberMessage),
    #[serde(rename = "trust.chain_and_recovery")]
    TrustChainAndRecovery(TrustChainAndRecovery),

    // ── web.* (5) ────────────────────────────────────────────────────────────
    #[serde(rename = "web.window_open")]
    WebWindowOpen(WebWindowOpen),
    #[serde(rename = "web.window_close")]
    WebWindowClose(WebWindowClose),
    #[serde(rename = "web.surface_render")]
    WebSurfaceRender(WebSurfaceRender),
    #[serde(rename = "web.surface_hover")]
    WebSurfaceHover(WebSurfaceHover),
    #[serde(rename = "web.surface_event")]
    WebSurfaceEvent(WebSurfaceEvent),

    // ── os.* (13 — NO os.clipboard_read) ─────────────────────────────────────
    #[serde(rename = "os.paste_push")]
    OsPastePush(OsPastePush),
    #[serde(rename = "os.clipboard_write")]
    OsClipboardWrite(OsClipboardWrite),
    #[serde(rename = "os.open_url")]
    OsOpenUrl(OsOpenUrl),
    #[serde(rename = "os.pick_open_files")]
    OsPickOpenFiles(OsPickOpenFiles),
    #[serde(rename = "os.pick_save_file")]
    OsPickSaveFile(OsPickSaveFile),
    #[serde(rename = "os.open_terminal")]
    OsOpenTerminal(OsOpenTerminal),
    #[serde(rename = "os.full_control_toggle")]
    OsFullControlToggle(OsFullControlToggle),
    #[serde(rename = "os.audio_control")]
    OsAudioControl(OsAudioControl),
    #[serde(rename = "os.audio_event")]
    OsAudioEvent(OsAudioEvent),
    #[serde(rename = "os.gather_and_calendar")]
    OsGatherAndCalendar(OsGatherAndCalendar),
    #[serde(rename = "os.hotkey_event")]
    OsHotkeyEvent(OsHotkeyEvent),
    #[serde(rename = "os.kv_op")]
    OsKvOp(OsKvOp),
    #[serde(rename = "os.notify_badge")]
    OsNotifyBadge(OsNotifyBadge),

    // ── rt.* (7 — rust_engine only) ──────────────────────────────────────────
    #[serde(rename = "rt.spawn_harness")]
    RtSpawnHarness(RtSpawnHarness),
    #[serde(rename = "rt.door_deliver_words")]
    RtDoorDeliverWords(RtDoorDeliverWords),
    #[serde(rename = "rt.door_event")]
    RtDoorEvent(RtDoorEvent),
    #[serde(rename = "rt.fs_read_transcript")]
    RtFsReadTranscript(RtFsReadTranscript),
    #[serde(rename = "rt.fs_apply_integration")]
    RtFsApplyIntegration(RtFsApplyIntegration),
    #[serde(rename = "rt.local_mcp")]
    RtLocalMcp(RtLocalMcp),
    #[serde(rename = "rt.update_status")]
    RtUpdateStatus(RtUpdateStatus),
}

impl GuardMessage {
    /// Returns the wire `op` name for this variant.
    pub fn op_name(&self) -> &'static str {
        match self {
            Self::SysLauncherReady(_) => "sys.launcher_ready",
            Self::SysGuardReady(_) => "sys.guard_ready",
            Self::SysPing(_) => "sys.ping",
            Self::SysShutdown(_) => "sys.shutdown",
            Self::SysUiNavigate(_) => "sys.ui_navigate",
            Self::SysLog(_) => "sys.log",
            Self::SysFocusYield(_) => "sys.focus_yield",
            Self::NetCatalogCall(_) => "net.catalog_call",
            Self::NetSseSubscribe(_) => "net.sse_subscribe",
            Self::NetSseUnsubscribe(_) => "net.sse_unsubscribe",
            Self::NetSseEvent(_) => "net.sse_event",
            Self::NetBlobFetch(_) => "net.blob_fetch",
            Self::NetAuthAction(_) => "net.auth_action",
            Self::TrustRequestGoSign(_) => "trust.request_go_sign",
            Self::TrustRequestEntryCosign(_) => "trust.request_entry_cosign",
            Self::TrustRequestCardAnswer(_) => "trust.request_card_answer",
            Self::TrustRequestOnboardSign(_) => "trust.request_onboard_sign",
            Self::TrustRequestSealedReveal(_) => "trust.request_sealed_reveal",
            Self::TrustRequestSecretInput(_) => "trust.request_secret_input",
            Self::TrustRequestMemberMessage(_) => "trust.request_member_message",
            Self::TrustChainAndRecovery(_) => "trust.chain_and_recovery",
            Self::WebWindowOpen(_) => "web.window_open",
            Self::WebWindowClose(_) => "web.window_close",
            Self::WebSurfaceRender(_) => "web.surface_render",
            Self::WebSurfaceHover(_) => "web.surface_hover",
            Self::WebSurfaceEvent(_) => "web.surface_event",
            Self::OsPastePush(_) => "os.paste_push",
            Self::OsClipboardWrite(_) => "os.clipboard_write",
            Self::OsOpenUrl(_) => "os.open_url",
            Self::OsPickOpenFiles(_) => "os.pick_open_files",
            Self::OsPickSaveFile(_) => "os.pick_save_file",
            Self::OsOpenTerminal(_) => "os.open_terminal",
            Self::OsFullControlToggle(_) => "os.full_control_toggle",
            Self::OsAudioControl(_) => "os.audio_control",
            Self::OsAudioEvent(_) => "os.audio_event",
            Self::OsGatherAndCalendar(_) => "os.gather_and_calendar",
            Self::OsHotkeyEvent(_) => "os.hotkey_event",
            Self::OsKvOp(_) => "os.kv_op",
            Self::OsNotifyBadge(_) => "os.notify_badge",
            Self::RtSpawnHarness(_) => "rt.spawn_harness",
            Self::RtDoorDeliverWords(_) => "rt.door_deliver_words",
            Self::RtDoorEvent(_) => "rt.door_event",
            Self::RtFsReadTranscript(_) => "rt.fs_read_transcript",
            Self::RtFsApplyIntegration(_) => "rt.fs_apply_integration",
            Self::RtLocalMcp(_) => "rt.local_mcp",
            Self::RtUpdateStatus(_) => "rt.update_status",
        }
    }

    /// True if a Locked Box process with `role` is permitted to originate this message.
    pub fn allowed_from_locked(&self, role: TargetRole) -> bool {
        match self {
            // Launcher / Guard-only pushes: locked box may NEVER send these.
            Self::SysLauncherReady(_)
            | Self::SysGuardReady(_)
            | Self::SysUiNavigate(_)
            | Self::NetSseEvent(_)
            | Self::WebSurfaceEvent(_)
            | Self::OsPastePush(_)
            | Self::OsAudioEvent(_)
            | Self::OsHotkeyEvent(_)
            | Self::RtDoorEvent(_) => false,

            // Shared locked-box requests.
            Self::SysPing(_)
            | Self::SysShutdown(_)
            | Self::SysLog(_)
            | Self::NetCatalogCall(_)
            | Self::NetSseSubscribe(_)
            | Self::NetSseUnsubscribe(_)
            | Self::NetBlobFetch(_)
            | Self::NetAuthAction(_)
            | Self::TrustChainAndRecovery(_)
            | Self::OsKvOp(_) => true,

            // Mac UI-only requests.
            Self::SysFocusYield(_)
            | Self::TrustRequestGoSign(_)
            | Self::TrustRequestEntryCosign(_)
            | Self::TrustRequestCardAnswer(_)
            | Self::TrustRequestOnboardSign(_)
            | Self::TrustRequestSealedReveal(_)
            | Self::TrustRequestSecretInput(_)
            | Self::TrustRequestMemberMessage(_)
            | Self::WebWindowOpen(_)
            | Self::WebWindowClose(_)
            | Self::WebSurfaceRender(_)
            | Self::WebSurfaceHover(_)
            | Self::OsClipboardWrite(_)
            | Self::OsOpenUrl(_)
            | Self::OsPickOpenFiles(_)
            | Self::OsPickSaveFile(_)
            | Self::OsOpenTerminal(_)
            | Self::OsFullControlToggle(_)
            | Self::OsAudioControl(_)
            | Self::OsGatherAndCalendar(_)
            | Self::OsNotifyBadge(_) => role == TargetRole::MacUi,

            // Rust engine-only requests.
            Self::RtSpawnHarness(_)
            | Self::RtDoorDeliverWords(_)
            | Self::RtFsReadTranscript(_)
            | Self::RtFsApplyIntegration(_)
            | Self::RtLocalMcp(_)
            | Self::RtUpdateStatus(_) => role == TargetRole::RustEngine,
        }
    }
}

/// Complete typed wire envelope carrying a `GuardMessage`, stream frame, or error.
/// Top-level unknown fields are rejected explicitly by [`decode_frame`] because serde's
/// `deny_unknown_fields` cannot be combined with `#[serde(flatten)]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct IpcEnvelope {
    pub v: u8,
    pub id: u64,
    pub kind: FrameKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deadline_ms: Option<u32>,
    #[serde(flatten)]
    pub payload: EnvelopePayload,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum EnvelopePayload {
    Message(GuardMessage),
    Error {
        op: String,
        body: ErrorBody,
    },
    Chunk {
        op: String,
        body: StreamChunkBody,
    },
    End {
        op: String,
        body: StreamEndBody,
    },
    Cancel {
        op: String,
        body: StreamCancelBody,
    },
    Response {
        op: String,
        body: serde_json::Map<String, serde_json::Value>,
    },
}

/// Encode an `IpcEnvelope` into a `[u32 BE length][UTF-8 JSON]` wire frame enforcing the 64 KiB cap.
pub fn encode_frame(envelope: &IpcEnvelope) -> Result<Vec<u8>, CodecError> {
    if envelope.v != PROTOCOL_VERSION {
        return Err(CodecError::UnsupportedVersion(envelope.v));
    }
    if let Some(d) = envelope.deadline_ms
        && !(MIN_DEADLINE_MS..=MAX_DEADLINE_MS).contains(&d)
    {
        return Err(CodecError::InvalidDeadline(d));
    }
    let json = serde_json::to_vec(envelope)?;
    if json.len() > MAX_CONTROL_FRAME_BYTES {
        return Err(CodecError::FrameTooLarge(json.len()));
    }
    let mut out = Vec::with_capacity(4 + json.len());
    out.extend_from_slice(&(json.len() as u32).to_be_bytes());
    out.extend_from_slice(&json);
    Ok(out)
}

/// Decode a single length-prefixed wire frame strictly validating version, size cap, and schema.
pub fn decode_frame(bytes: &[u8]) -> Result<IpcEnvelope, CodecError> {
    if bytes.len() < 4 {
        return Err(CodecError::Truncated {
            expected: 4,
            actual: bytes.len(),
        });
    }
    let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if len > MAX_CONTROL_FRAME_BYTES {
        return Err(CodecError::FrameTooLarge(len));
    }
    if bytes.len() < 4 + len {
        return Err(CodecError::Truncated {
            expected: 4 + len,
            actual: bytes.len(),
        });
    }
    let raw: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(&bytes[4..4 + len])?;
    for k in raw.keys() {
        if !matches!(
            k.as_str(),
            "v" | "id" | "kind" | "deadline_ms" | "op" | "body"
        ) {
            return Err(CodecError::Json(serde::de::Error::custom(format!(
                "unknown top-level field `{k}`"
            ))));
        }
    }
    let env: IpcEnvelope = serde_json::from_slice(&bytes[4..4 + len])?;
    if env.v != PROTOCOL_VERSION {
        return Err(CodecError::UnsupportedVersion(env.v));
    }
    if let Some(d) = env.deadline_ms
        && !(MIN_DEADLINE_MS..=MAX_DEADLINE_MS).contains(&d)
    {
        return Err(CodecError::InvalidDeadline(d));
    }
    let kind_ok = match &env.payload {
        EnvelopePayload::Message(_) => {
            matches!(env.kind, FrameKind::Req | FrameKind::Res | FrameKind::Evt)
        }
        EnvelopePayload::Error { .. } => env.kind == FrameKind::Err,
        EnvelopePayload::Chunk { .. } => env.kind == FrameKind::Chunk,
        EnvelopePayload::End { .. } => env.kind == FrameKind::End,
        EnvelopePayload::Cancel { .. } => env.kind == FrameKind::Cancel,
        EnvelopePayload::Response { .. } => env.kind == FrameKind::Res,
    };
    if !kind_ok {
        return Err(CodecError::Json(serde::de::Error::custom(format!(
            "payload variant does not match frame kind `{:?}`",
            env.kind
        ))));
    }
    Ok(env)
}

// ── Concrete Operation Payload Structs (all #[serde(deny_unknown_fields)]) ──

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SysLauncherReady {
    pub target_role: TargetRole,
    pub sandbox_mode: SandboxMode,
    pub profile_sha256: String,
    pub launcher_probes_passed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SysGuardReady {
    pub guard_version: String,
    pub guard_tag: String,
    pub mode: GuardMode,
    pub tz: String,
    pub locale: String,
    pub languages: Vec<String>,
    pub theme: ThemePreference,
    pub saved_settings: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SysPing {
    pub nonce: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ShutdownReason {
    UserQuit,
    UpdateRestart,
    GuardExit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SysShutdown {
    pub reason: ShutdownReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SysUiNavigate {
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<Uuid>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Debug,
    Info,
    Notice,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SysLog {
    pub level: LogLevel,
    pub category: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SysFocusYield {
    pub anchor_rect: Rect,
    pub dimmed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetCatalogCall {
    pub op_id: policy::CatalogOpId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<Uuid>,
    pub arguments: serde_json::Map<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachment_ids: Vec<Uuid>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_handles: Vec<Uuid>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SseStream {
    Inbox,
    Sessions,
    Chats,
    Instances,
    LiveDoors,
    Canvases,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetSseSubscribe {
    pub workspace_id: Uuid,
    pub streams: Vec<SseStream>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetSseUnsubscribe {
    pub workspace_id: Uuid,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetSseEvent {
    pub workspace_id: Uuid,
    pub stream: String,
    pub event_type: String,
    pub payload: serde_json::Map<String, serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub words_handle: Option<Uuid>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BlobPurpose {
    ImageView,
    PageView,
    FilePreview,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetBlobFetch {
    pub workspace_id: Uuid,
    pub blob_id: String,
    pub purpose: BlobPurpose,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthActionKind {
    Status,
    StartOauth,
    SignOut,
    RuntimeSetup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetAuthAction {
    pub action: AuthActionKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustCardRef {
    pub workspace_id: Uuid,
    pub card_id: Uuid,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustRequestCardAnswer {
    pub workspace_id: Uuid,
    pub card_id: Uuid,
    pub button_id: String,
    pub values: serde_json::Map<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_handles: Vec<Uuid>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachment_ids: Vec<Uuid>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OnboardSignKind {
    Genesis,
    DeviceAdded,
    SelfBuiltDevice,
    HolderEnrolled,
    ConfirmChainWords,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustRequestOnboardSign {
    pub workspace_id: Uuid,
    pub kind: OnboardSignKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub words: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustRequestSealedReveal {
    pub workspace_id: Uuid,
    pub sealed_value_ref: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SecretInputKind {
    CardSecret,
    OauthClientSecret,
    SlackToken,
    ModelApiKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustRequestSecretInput {
    pub workspace_id: Uuid,
    pub kind: SecretInputKind,
    pub label: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub save_for_functions: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MemberMessageDestKind {
    Session,
    New,
    Workspace,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustRequestMemberMessage {
    pub workspace_id: Uuid,
    pub destination_kind: MemberMessageDestKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub draft_text: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachment_ids: Vec<Uuid>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChainRecoveryAction {
    Status,
    SyncNow,
    ExportRecoveryTouchId,
    HolderStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustChainAndRecovery {
    pub workspace_id: Uuid,
    pub action: ChainRecoveryAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WebWindowKind {
    Canvas,
    Page,
    AppDisplay,
    Conjure,
    UiLibrary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebWindowOpen {
    pub kind: WebWindowKind,
    pub workspace_id: Uuid,
    pub target: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebWindowClose {
    pub window_id: Uuid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WebSurfaceKind {
    Mermaid,
    Chart,
    VisualBlock,
    PageBlock,
    InstanceDisplay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ColorScheme {
    Light,
    Dark,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebSurfaceRender {
    pub surface_id: Uuid,
    pub kind: WebSurfaceKind,
    pub workspace_id: Uuid,
    #[serde(rename = "ref")]
    pub surface_ref: String,
    pub width: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tile_offset_y: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tile_height: Option<u32>,
    pub scale: f64,
    pub color_scheme: ColorScheme,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebSurfaceHover {
    pub surface_id: Uuid,
    pub x: f64,
    pub y: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WebBridgeOp {
    MeasureHeight,
    HoverHit,
    SelectExplain,
    ZipperDepth,
    FormValue,
    SessionAsk,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebSurfaceEvent {
    pub surface_id: Uuid,
    pub bridge_op: WebBridgeOp,
    pub payload: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PasteKind {
    Text,
    PngFd,
    Attachments,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OsPastePush {
    pub kind: PasteKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachment_ids: Vec<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OsClipboardWrite {
    pub text: String,
    #[serde(default)]
    pub as_secret: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UrlSource {
    UserClickRendered,
    SystemSettings,
    MeadowBrowser,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OsOpenUrl {
    pub url: String,
    pub source: UrlSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OsPickOpenFiles {
    pub allows_multiple: bool,
    pub allow_directories: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_utis: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OsPickSaveFile {
    pub workspace_id: Uuid,
    pub blob_ref: String,
    pub suggested_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OsOpenTerminal {
    pub command: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OsFullControlToggle {
    pub enable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AudioControlAction {
    StartDictation,
    StartMeeting,
    Stop,
    SetMute,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OsAudioControl {
    pub action: AudioControlAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub muted: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AudioEventKind {
    Transcript,
    Level,
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OsAudioEvent {
    pub kind: AudioEventKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GatherCalendarAction {
    GatherContext,
    ListMeetings,
    WindowShotsStatus,
    AccessStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OsGatherAndCalendar {
    pub action: GatherCalendarAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HotkeyAction {
    ToggleDock,
    HoldToTalkDown,
    HoldToTalkUp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OsHotkeyEvent {
    pub action: HotkeyAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum KvAction {
    Get,
    Set,
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OsKvOp {
    pub action: KvAction,
    pub namespace: String,
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_base64: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OsNotifyBadge {
    pub unread_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SpawnMode {
    New,
    Continue,
    Fork,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RtSpawnHarness {
    pub harness: HarnessId,
    pub mode: SpawnMode,
    pub workspace_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<Uuid>,
    pub folder_id: Uuid,
    pub words_handle: Uuid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DoorSayMode {
    Steer,
    FollowUp,
    Force,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RtDoorDeliverWords {
    pub session_id: Uuid,
    pub words_handle: Uuid,
    pub say_mode: DoorSayMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine_note: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DoorEventType {
    Hello,
    State,
    Moment,
    Settle,
    Live,
    Entries,
    Closed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RtDoorEvent {
    pub session_id: Uuid,
    pub event_type: DoorEventType,
    pub payload: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RtFsReadTranscript {
    pub harness: HarnessId,
    pub relative_path: String,
    pub offset_bytes: u64,
    pub max_bytes: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RtFsApplyIntegration {
    pub driver: HarnessId,
    pub entry_id: IntegrationEntryId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LocalMcpDirection {
    GuardToEngineReq,
    EngineToGuardRes,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RtLocalMcp {
    pub call_id: Uuid,
    pub direction: LocalMcpDirection,
    pub tool_name: String,
    pub payload: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStatusAction {
    Status,
    CheckEngine,
    CheckGuard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RtUpdateStatus {
    pub action: UpdateStatusAction,
}
