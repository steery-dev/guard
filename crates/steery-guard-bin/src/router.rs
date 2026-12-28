//! Guard IPC request router enforcing role isolation, deny-by-default audience op allowlist,
//! single-use destination-bound `words_handle`, `FolderRegistry`, `HarnessRegistry`,
//! `PlainJudgeBudget`, templated integrations, and `SCM_RIGHTS` read-only FD delivery.

use std::os::fd::OwnedFd;

use serde::Serialize;
use steery_guard_core::confinement::{FolderRegistry, HarnessRegistry};
use steery_guard_core::crypto::{CryptoError, RootKey, seal_unknown_fields_default};
use steery_guard_core::secrets::SecretHandleStore;
use steery_guard_ipc::integration_templates::render_integration;
use steery_guard_ipc::policy::{AudienceClass, PlainJudgeBudget, strip_terminal_escapes};
use steery_guard_ipc::signed_message::{WordsBinding, WordsHandleStore};
use steery_guard_ipc::url_policy::{UrlDecision, UrlPolicy};
use steery_guard_ipc::{
    EnvelopePayload, ErrorBody, ErrorCode, FrameKind, GuardMessage, GuardMode, IpcEnvelope,
    NetCatalogCall, PROTOCOL_VERSION, SysPing, TargetRole,
};
use steery_guard_sandbox::transport::make_readonly_mem_fd;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize)]
pub struct PreparedEgress {
    pub op: String,
    pub audience: &'static str,
    pub workspace_id: Option<Uuid>,
    pub sealed_field_count: usize,
    pub arguments: serde_json::Map<String, serde_json::Value>,
}

pub struct GuardRouter {
    pub mode: GuardMode,
    pub judge_budget: PlainJudgeBudget,
    pub words_handles: WordsHandleStore,
    pub folders: FolderRegistry,
    pub harnesses: HarnessRegistry,
    pub secrets: SecretHandleStore,
    pub url_policy: UrlPolicy,
    pub guard_mcp_url: String,
    pub guard_bin_path: String,
}

impl GuardRouter {
    pub fn new(mode: GuardMode, guard_mcp_url: String, guard_bin_path: String) -> Self {
        Self {
            mode,
            judge_budget: PlainJudgeBudget::new(mode, PlainJudgeBudget::DEFAULT_MAX_BYTES_PER_HOUR),
            words_handles: WordsHandleStore::default(),
            folders: FolderRegistry::default(),
            harnesses: HarnessRegistry::default(),
            secrets: SecretHandleStore::default(),
            url_policy: UrlPolicy::default(),
            guard_mcp_url,
            guard_bin_path,
        }
    }

    /// Evaluates role/BYOK/audience/plain-field/secret policy for `net.catalog_call` and seals
    /// every non-allowlisted argument field under `root` for sealed audience classes before egress.
    pub fn prepare_catalog_egress(
        &mut self,
        role: TargetRole,
        id: u64,
        mut call: NetCatalogCall,
        root: Option<(&RootKey, u64)>,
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
        let op_label = serde_json::to_value(call.op_id)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| "unknown".into());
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
        self.secrets.prune_expired(now_unix);
        for handle in &call.secret_handles {
            if self.secrets.take(*handle, now_unix).is_none() {
                return Err(err_env(
                    id,
                    op,
                    ErrorCode::NotFound,
                    "unknown or expired secret_handle",
                ));
            }
        }
        Ok(PreparedEgress {
            op: op_label,
            audience,
            workspace_id: call.workspace_id,
            sealed_field_count,
            arguments: call.arguments,
        })
    }

    pub fn handle(
        &mut self,
        role: TargetRole,
        req: IpcEnvelope,
        now_unix: u64,
    ) -> (IpcEnvelope, Option<OwnedFd>) {
        let id = req.id;
        let EnvelopePayload::Message(msg) = req.payload else {
            return (
                err_env(
                    id,
                    "sys.protocol",
                    ErrorCode::SchemaViolation,
                    "expected message request",
                ),
                None,
            );
        };
        let op = msg.op_name();
        if !msg.allowed_from_locked(role) {
            return (
                err_env(
                    id,
                    op,
                    ErrorCode::PolicyDenied,
                    &format!("op `{op}` is not permitted from role `{role:?}`"),
                ),
                None,
            );
        }

        match msg {
            GuardMessage::SysPing(SysPing { nonce }) => (
                IpcEnvelope {
                    v: PROTOCOL_VERSION,
                    id,
                    kind: FrameKind::Res,
                    deadline_ms: None,
                    payload: EnvelopePayload::Message(GuardMessage::SysPing(SysPing { nonce })),
                },
                None,
            ),
            GuardMessage::SysLog(log) => {
                let _clean = strip_terminal_escapes(&log.message);
                (
                    IpcEnvelope {
                        v: PROTOCOL_VERSION,
                        id,
                        kind: FrameKind::Res,
                        deadline_ms: None,
                        payload: EnvelopePayload::Message(GuardMessage::SysPing(SysPing {
                            nonce: 0,
                        })),
                    },
                    None,
                )
            }
            GuardMessage::NetCatalogCall(call) => {
                match self.prepare_catalog_egress(role, id, call, None, now_unix) {
                    Ok(_) => (
                        IpcEnvelope {
                            v: PROTOCOL_VERSION,
                            id,
                            kind: FrameKind::Res,
                            deadline_ms: None,
                            payload: EnvelopePayload::Message(GuardMessage::SysPing(SysPing {
                                nonce: 1,
                            })),
                        },
                        None,
                    ),
                    Err(env) => (env, None),
                }
            }
            GuardMessage::NetBlobFetch(req) => {
                // Demonstrate SCM_RIGHTS read-only FD handoff (zero base64 bloat, zero write permission).
                let payload = format!("steery-guard-ro-blob:{}:{}", req.workspace_id, req.blob_id);
                match make_readonly_mem_fd(payload.as_bytes()) {
                    Ok(fd) => (
                        IpcEnvelope {
                            v: PROTOCOL_VERSION,
                            id,
                            kind: FrameKind::Res,
                            deadline_ms: None,
                            payload: EnvelopePayload::Message(GuardMessage::SysPing(SysPing {
                                nonce: payload.len() as u64,
                            })),
                        },
                        Some(fd),
                    ),
                    Err(e) => (err_env(id, op, ErrorCode::Upstream, &e.to_string()), None),
                }
            }
            GuardMessage::RtFsApplyIntegration(req) => {
                let rendered = render_integration(
                    req.driver,
                    req.entry_id,
                    &self.guard_mcp_url,
                    &self.guard_bin_path,
                );
                let _ = rendered.home_relative_path;
                (
                    IpcEnvelope {
                        v: PROTOCOL_VERSION,
                        id,
                        kind: FrameKind::Res,
                        deadline_ms: None,
                        payload: EnvelopePayload::Message(GuardMessage::SysPing(SysPing {
                            nonce: 1,
                        })),
                    },
                    None,
                )
            }
            GuardMessage::RtSpawnHarness(req) => {
                if self.folders.resolve(req.folder_id).is_err() {
                    return (
                        err_env(
                            id,
                            op,
                            ErrorCode::PolicyDenied,
                            "unknown or unapproved folder_id",
                        ),
                        None,
                    );
                }
                if self.harnesses.lookup(req.harness).is_err() {
                    return (
                        err_env(
                            id,
                            op,
                            ErrorCode::PolicyDenied,
                            "harness not registered or pin mismatch",
                        ),
                        None,
                    );
                }
                let binding = WordsBinding {
                    workspace_id: req.workspace_id,
                    session_id: req.session_id,
                    harness: req.harness,
                    folder_id: req.folder_id,
                };
                match self
                    .words_handles
                    .consume(req.words_handle, binding, now_unix)
                {
                    Ok(_) => (
                        IpcEnvelope {
                            v: PROTOCOL_VERSION,
                            id,
                            kind: FrameKind::Res,
                            deadline_ms: None,
                            payload: EnvelopePayload::Message(GuardMessage::SysPing(SysPing {
                                nonce: 1,
                            })),
                        },
                        None,
                    ),
                    Err(_) => (
                        err_env(
                            id,
                            op,
                            ErrorCode::PolicyDenied,
                            "invalid, expired, or misbound words_handle",
                        ),
                        None,
                    ),
                }
            }
            GuardMessage::OsOpenUrl(req) => match self
                .url_policy
                .evaluate(&req.url, self.mode == GuardMode::StrictByok)
            {
                UrlDecision::Allow { .. } => (
                    IpcEnvelope {
                        v: PROTOCOL_VERSION,
                        id,
                        kind: FrameKind::Res,
                        deadline_ms: None,
                        payload: EnvelopePayload::Message(GuardMessage::SysPing(SysPing {
                            nonce: 1,
                        })),
                    },
                    None,
                ),
                UrlDecision::PromptFullUrl { .. } => (
                    err_env(
                        id,
                        op,
                        ErrorCode::UnknownUrlCancelled,
                        "host requires per-host Guard URL consent",
                    ),
                    None,
                ),
                UrlDecision::Deny { reason } => {
                    (err_env(id, op, ErrorCode::PolicyDenied, reason), None)
                }
            },
            _ => (
                err_env(
                    id,
                    op,
                    ErrorCode::PolicyDenied,
                    "operation requires live host handler",
                ),
                None,
            ),
        }
    }
}

fn err_env(id: u64, op: &str, code: ErrorCode, msg: &str) -> IpcEnvelope {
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
