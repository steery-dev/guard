//! Guard IPC request router enforcing role isolation, deny-by-default audience op allowlist,
//! single-use destination-bound `words_handle`, `FolderRegistry`, `HarnessRegistry`,
//! `PlainJudgeBudget`, templated integrations, real HTTP/TLS catalog+blob execution via the
//! shared `steery_guard_core::egress` boundary, verified pinned harness spawning with child
//! reaping, OS URL launching, and `SCM_RIGHTS` read-only FD delivery.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::sync::mpsc;
use std::time::Duration;

use sha2::{Digest, Sha256};
use steery_guard_core::confinement::{BinaryPin, FolderRegistry, HarnessRegistry};
use steery_guard_core::crypto::RootKey;
use steery_guard_core::egress::{
    GuardEgressGate, PreparedEgress, blob_read_path, err_env, http_exchange, is_safe_blob_id,
    ok_res,
};
use steery_guard_ipc::integration_templates::render_integration;
use steery_guard_ipc::policy::strip_terminal_escapes;
use steery_guard_ipc::signed_message::{WordsBinding, WordsHandleStore};
use steery_guard_ipc::url_policy::{UrlDecision, UrlPolicy};
use steery_guard_ipc::{
    BlobPurpose, EnvelopePayload, ErrorCode, FrameKind, GuardMessage, GuardMode, IpcEnvelope,
    NetCatalogCall, PROTOCOL_VERSION, SysPing, TargetRole,
};
use steery_guard_sandbox::transport::make_readonly_mem_fd;
use uuid::Uuid;

const MAX_IMAGE_BLOB_BYTES: usize = 12 * 1024 * 1024;
const MAX_PAGE_BLOB_BYTES: usize = 16 * 1024 * 1024;

pub struct GuardRouter {
    pub egress: GuardEgressGate,
    pub words_handles: WordsHandleStore,
    pub folders: FolderRegistry,
    pub harnesses: HarnessRegistry,
    pub url_policy: UrlPolicy,
    pub guard_mcp_url: String,
    pub guard_bin_path: String,
    pub home_dir: Option<PathBuf>,
    pub blob_dir: Option<PathBuf>,
    pub allow_spawn_os_open: bool,
}

impl GuardRouter {
    pub fn new(mode: GuardMode, guard_mcp_url: String, guard_bin_path: String) -> Self {
        Self {
            egress: GuardEgressGate::new(mode),
            words_handles: WordsHandleStore::default(),
            folders: FolderRegistry::default(),
            harnesses: HarnessRegistry::default(),
            url_policy: UrlPolicy::default(),
            guard_mcp_url,
            guard_bin_path,
            home_dir: std::env::var_os("HOME").map(PathBuf::from),
            blob_dir: None,
            allow_spawn_os_open: false,
        }
    }

    /// Evaluates role/BYOK/audience/plain-field/secret policy for `net.catalog_call`
    /// via the shared `steery_guard_core::egress::GuardEgressGate`.
    pub fn prepare_catalog_egress(
        &mut self,
        role: TargetRole,
        id: u64,
        call: NetCatalogCall,
        root: Option<(&RootKey, u64)>,
        now_unix: u64,
    ) -> Result<PreparedEgress, IpcEnvelope> {
        self.egress
            .prepare_catalog_egress(role, id, call, root, None, now_unix)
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
                let clean_cat = strip_terminal_escapes(&log.category);
                let clean_msg = strip_terminal_escapes(&log.message);
                eprintln!("[guard:{clean_cat}:{:?}] {clean_msg}", log.level);
                (
                    ok_res(
                        id,
                        op,
                        serde_json::json!({
                            "logged": true,
                            "bytes": clean_msg.len(),
                        }),
                    ),
                    None,
                )
            }
            GuardMessage::NetCatalogCall(call) => (
                self.egress
                    .execute_catalog_call(role, id, call, None, now_unix),
                None,
            ),
            GuardMessage::NetBlobFetch(req) => {
                if !is_safe_blob_id(&req.blob_id) {
                    return (
                        err_env(id, op, ErrorCode::SchemaViolation, "invalid blob_id"),
                        None,
                    );
                }
                let max_bytes = match req.purpose {
                    BlobPurpose::ImageView => MAX_IMAGE_BLOB_BYTES,
                    BlobPurpose::PageView | BlobPurpose::FilePreview => MAX_PAGE_BLOB_BYTES,
                };
                let fetched = self.fetch_blob_bytes(&req.blob_id, req.workspace_id, max_bytes);
                match fetched {
                    Ok((bytes, mime)) => {
                        let sha256 = hex::encode(Sha256::digest(&bytes));
                        match make_readonly_mem_fd(&bytes) {
                            Ok(fd) => (
                                ok_res(
                                    id,
                                    op,
                                    serde_json::json!({
                                        "blob_id": req.blob_id,
                                        "byte_size": bytes.len(),
                                        "sha256": sha256,
                                        "mime": mime,
                                    }),
                                ),
                                Some(fd),
                            ),
                            Err(e) => (err_env(id, op, ErrorCode::Upstream, &e.to_string()), None),
                        }
                    }
                    Err((code, msg)) => (err_env(id, op, code, &msg), None),
                }
            }
            GuardMessage::RtFsApplyIntegration(req) => {
                let rendered = render_integration(
                    req.driver,
                    req.entry_id,
                    &self.guard_mcp_url,
                    &self.guard_bin_path,
                );
                let Some(home) = self.home_dir.clone() else {
                    return (
                        err_env(
                            id,
                            op,
                            ErrorCode::PolicyDenied,
                            "home directory unavailable",
                        ),
                        None,
                    );
                };
                match apply_integration_safely(
                    &home,
                    rendered.home_relative_path,
                    rendered.content.as_deref(),
                ) {
                    Ok(removed) => (
                        ok_res(
                            id,
                            op,
                            serde_json::json!({
                                "applied": true,
                                "path": rendered.home_relative_path,
                                "removed": removed,
                            }),
                        ),
                        None,
                    ),
                    Err(e) => (err_env(id, op, ErrorCode::PolicyDenied, &e), None),
                }
            }
            GuardMessage::RtSpawnHarness(req) => {
                let folder_path = match self.folders.resolve(req.folder_id) {
                    Ok(p) => p.to_path_buf(),
                    Err(_) => {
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
                };
                let pin = match self.harnesses.lookup(req.harness) {
                    Ok(p) => p.clone(),
                    Err(_) => {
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
                };
                let verified = match verify_binary_pin(&pin) {
                    Ok(v) => v,
                    Err(reason) => {
                        return (err_env(id, op, ErrorCode::PolicyDenied, &reason), None);
                    }
                };
                let binding = WordsBinding {
                    workspace_id: req.workspace_id,
                    session_id: req.session_id,
                    harness: req.harness,
                    folder_id: req.folder_id,
                };
                let (author, words) =
                    match self
                        .words_handles
                        .consume(req.words_handle, binding, now_unix)
                    {
                        Ok(v) => v,
                        Err(_) => {
                            return (
                                err_env(
                                    id,
                                    op,
                                    ErrorCode::PolicyDenied,
                                    "invalid, expired, or misbound words_handle",
                                ),
                                None,
                            );
                        }
                    };
                if let Err(reason) = verified.verify_unchanged() {
                    return (err_env(id, op, ErrorCode::PolicyDenied, &reason), None);
                }
                let mut cmd = Command::new(&verified.path);
                cmd.env_clear()
                    .envs(harness_allowlisted_env())
                    .current_dir(&folder_path)
                    .env("STEERY_GUARD_WORKSPACE", req.workspace_id.to_string())
                    .env("STEERY_GUARD_AUTHOR", author.to_string())
                    .env(
                        "STEERY_GUARD_SPAWN_MODE",
                        serde_json::to_string(&req.mode)
                            .unwrap_or_default()
                            .trim_matches('"'),
                    )
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                if let Some(sid) = req.session_id {
                    cmd.env("STEERY_GUARD_SESSION", sid.to_string());
                }
                match cmd.spawn() {
                    Ok(mut child) => {
                        if let Some(mut stdin) = child.stdin.take() {
                            let _ = stdin.write_all(words.as_bytes());
                            let _ = stdin.flush();
                        }
                        let pid = child.id();
                        reap_child(child);
                        (
                            ok_res(
                                id,
                                op,
                                serde_json::json!({
                                    "spawned": true,
                                    "pid": pid,
                                    "folder_id": req.folder_id.to_string(),
                                }),
                            ),
                            None,
                        )
                    }
                    Err(e) => (
                        err_env(
                            id,
                            op,
                            ErrorCode::Upstream,
                            &format!("failed to spawn verified harness: {e}"),
                        ),
                        None,
                    ),
                }
            }
            GuardMessage::OsOpenUrl(req) => {
                // ADV-BOX: Never derive `synthesized_by_box` from untrusted peer `req.source`.
                // Every closed-box `os.open_url` is treated as synthesized unless Guard itself
                // verified exact canonical URL membership in Guard-decrypted payloads.
                let _ = req.source;
                let synthesized = self.egress.mode == GuardMode::StrictByok
                    || !self.url_policy.is_guard_verified_url(&req.url);
                match self.url_policy.evaluate(&req.url, synthesized) {
                    UrlDecision::Allow { normalized_url } => {
                        if self.allow_spawn_os_open
                            && let Err(e) = spawn_os_open_url(&normalized_url)
                        {
                            return (err_env(id, op, ErrorCode::Upstream, &e), None);
                        }
                        (
                            ok_res(
                                id,
                                op,
                                serde_json::json!({
                                    "opened": true,
                                    "url": normalized_url,
                                }),
                            ),
                            None,
                        )
                    }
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
                }
            }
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

    fn fetch_blob_bytes(
        &self,
        blob_id: &str,
        workspace_id: Uuid,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, String), (ErrorCode, String)> {
        if let Some(ref dir) = self.blob_dir
            && let Ok(bytes) = read_blob_from_dir_nofollow(dir, blob_id, max_bytes)
        {
            return Ok((bytes, "application/octet-stream".into()));
        }
        let Some(ref base_url) = self.egress.upstream_base_url else {
            return Err((
                if self.blob_dir.is_some() {
                    ErrorCode::NotFound
                } else {
                    ErrorCode::Offline
                },
                format!("blob `{blob_id}` not found and no upstream server configured"),
            ));
        };
        let path = blob_read_path(workspace_id, blob_id);
        let ws_hdr = workspace_id.to_string();
        match http_exchange(
            base_url,
            "GET",
            &path,
            None,
            Some(&ws_hdr),
            self.egress.bearer_token.as_deref().map(String::as_str),
            max_bytes,
        ) {
            Ok((status, bytes, content_type)) if (200..300).contains(&status) => {
                let mime = content_type.unwrap_or_else(|| "application/octet-stream".into());
                Ok((bytes, mime))
            }
            Ok((404, _, _)) => Err((ErrorCode::NotFound, format!("blob `{blob_id}` not found"))),
            Ok((429, _, _)) => Err((ErrorCode::RateLimited, "blob fetch rate limited".into())),
            Ok((status, _, _)) => Err((
                ErrorCode::Upstream,
                format!("upstream blob fetch returned HTTP {status}"),
            )),
            Err(e) => Err((ErrorCode::Offline, e)),
        }
    }
}

/// Hands a spawned child process to one shared background reaper thread so neither
/// `rt.spawn_harness` nor `os.open_url` ever leaks unreaped zombie processes.
fn reap_child(child: Child) {
    static REAPER: OnceLock<mpsc::Sender<Child>> = OnceLock::new();
    let tx = REAPER.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<Child>();
        let _ = std::thread::Builder::new()
            .name("steery-guard-reaper".into())
            .spawn(move || {
                let mut children: Vec<Child> = Vec::new();
                loop {
                    if children.is_empty() {
                        match rx.recv() {
                            Ok(c) => children.push(c),
                            Err(_) => break,
                        }
                    } else {
                        match rx.recv_timeout(Duration::from_millis(250)) {
                            Ok(c) => children.push(c),
                            Err(mpsc::RecvTimeoutError::Timeout) => {}
                            Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        }
                    }
                    children.retain_mut(|c| !matches!(c.try_wait(), Ok(Some(_)) | Err(_)));
                }
            });
        tx
    });
    let _ = tx.send(child);
}

fn read_blob_from_dir_nofollow(
    dir: &Path,
    blob_id: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let real_dir = dir
        .canonicalize()
        .map_err(|e| format!("canonicalize blob_dir failed: {e}"))?;
    let target = real_dir.join(blob_id);
    #[cfg(target_os = "macos")]
    let flags = 0x2000_0000 | libc::O_CLOEXEC; // O_NOFOLLOW_ANY
    #[cfg(not(target_os = "macos"))]
    let flags = libc::O_NOFOLLOW | libc::O_CLOEXEC;

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(&target)
        .map_err(|e| format!("open blob `{blob_id}` failed: {e}"))?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("blob target is not a regular file".into());
    }
    if meta.len() as usize > max_bytes {
        return Err(format!("blob `{blob_id}` exceeds {max_bytes}-byte cap"));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() > max_bytes {
        return Err(format!("blob `{blob_id}` exceeds {max_bytes}-byte cap"));
    }
    Ok(buf)
}

fn apply_integration_safely(
    home_dir: &Path,
    rel_path: &str,
    content: Option<&str>,
) -> Result<bool, String> {
    let rel = Path::new(rel_path);
    if rel.is_absolute() || rel.as_os_str().is_empty() {
        return Err("integration path must be relative".into());
    }
    for comp in rel.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err("integration path traversal rejected".into());
        }
    }
    let root = home_dir
        .canonicalize()
        .map_err(|e| format!("canonicalize home_dir failed: {e}"))?;
    let target = root.join(rel);

    // Refuse symlinked parent components or symlinked leaf target.
    let mut cur = root.clone();
    if let Some(parent) = rel.parent() {
        for comp in parent.components() {
            if let Component::Normal(name) = comp {
                cur.push(name);
                if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(
                            "integration parent directory is a symlink or non-directory".into()
                        );
                    }
                } else if content.is_some() {
                    std::fs::create_dir(&cur)
                        .map_err(|e| format!("create integration dir failed: {e}"))?;
                }
            }
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(&target)
        && meta.file_type().is_symlink()
    {
        return Err("integration target is a symlink".into());
    }

    match content {
        None => match std::fs::remove_file(&target) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(format!("remove integration file failed: {e}")),
        },
        Some(text) => {
            #[cfg(target_os = "macos")]
            let flags = 0x2000_0000 | libc::O_CLOEXEC; // O_NOFOLLOW_ANY
            #[cfg(not(target_os = "macos"))]
            let flags = libc::O_NOFOLLOW | libc::O_CLOEXEC;

            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .custom_flags(flags)
                .open(&target)
                .map_err(|e| format!("open integration target failed: {e}"))?;
            file.write_all(text.as_bytes())
                .map_err(|e| format!("write integration target failed: {e}"))?;
            file.flush().map_err(|e| e.to_string())?;
            Ok(false)
        }
    }
}

/// Minimal non-sensitive runtime environment allowlist passed to verified spawned harnesses
/// after `env_clear()`, preventing inherited Guard secrets, tokens, proxies, or `DYLD_*`/`LD_*`
/// variables from leaking to child processes.
pub(crate) fn harness_allowlisted_env() -> Vec<(String, String)> {
    const SAFE_KEYS: &[&str] = &[
        "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL", "TERM",
    ];
    let mut env = Vec::new();
    for key in SAFE_KEYS {
        if let Ok(val) = std::env::var(key)
            && !val.is_empty()
        {
            env.push(((*key).to_owned(), val));
        }
    }
    let safe_path = std::env::var("PATH")
        .ok()
        .map(|raw| {
            raw.split(':')
                .filter(|seg| seg.starts_with('/') && !seg.is_empty())
                .collect::<Vec<_>>()
                .join(":")
        })
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| "/usr/bin:/bin:/usr/sbin:/sbin".to_owned());
    env.push(("PATH".to_owned(), safe_path));
    env
}

/// Verified regular binary pinned by SHA-256 or macOS verified code signature, holding an open
/// `O_NOFOLLOW` descriptor and `(st_dev, st_ino)` identity until immediately before `exec`.
pub(crate) struct VerifiedBinary {
    pub(crate) path: PathBuf,
    _fd: File,
    dev: u64,
    ino: u64,
}

impl VerifiedBinary {
    pub(crate) fn verify_unchanged(&self) -> Result<(), String> {
        let meta = std::fs::symlink_metadata(&self.path)
            .map_err(|e| format!("re-stat pinned harness failed: {e}"))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("pinned harness changed to symlink or non-regular file".into());
        }
        if meta.dev() != self.dev || meta.ino() != self.ino {
            return Err("pinned harness inode changed between verification and spawn".into());
        }
        Ok(())
    }
}

fn open_verified_regular_file(path: &Path) -> Result<(File, u64, u64), String> {
    if !path.is_absolute() {
        return Err("pinned harness path must be absolute".into());
    }
    let lmeta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("pinned harness path unavailable: {e}"))?;
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Err("pinned harness path must be a regular non-symlink file".into());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("cannot open pinned harness: {e}"))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("cannot stat pinned harness: {e}"))?;
    if !fmeta.is_file() {
        return Err("pinned harness is not a regular file".into());
    }
    if fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
        return Err("pinned harness changed during open".into());
    }
    Ok((file, fmeta.dev(), fmeta.ino()))
}

pub(crate) fn verify_binary_pin(pin: &BinaryPin) -> Result<VerifiedBinary, String> {
    match pin {
        BinaryPin::PathAndSha256 { path, sha256_hex } => {
            let (mut file, dev, ino) = open_verified_regular_file(path)?;
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = file
                    .read(&mut buf)
                    .map_err(|e| format!("cannot read pinned harness: {e}"))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            let actual = hex::encode(hasher.finalize());
            if !actual.eq_ignore_ascii_case(sha256_hex) {
                return Err(format!(
                    "harness SHA-256 pin mismatch (expected {sha256_hex}, got {actual})"
                ));
            }
            let verified = VerifiedBinary {
                path: path.clone(),
                _fd: file,
                dev,
                ino,
            };
            verified.verify_unchanged()?;
            Ok(verified)
        }
        BinaryPin::MacPathAndTeamId { path, team_id } => {
            let trimmed_team = team_id.trim();
            if trimmed_team.is_empty() || trimmed_team.eq_ignore_ascii_case("not set") {
                return Err("harness Apple Team ID must be a non-empty team identifier".into());
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = path;
                Err(
                    "MacPathAndTeamId binary pin is only supported on macOS; use PathAndSha256 on non-macOS"
                        .into(),
                )
            }
            #[cfg(target_os = "macos")]
            {
                let (file, dev, ino) = open_verified_regular_file(path)?;
                let verify_out = Command::new("/usr/bin/codesign")
                    .env_clear()
                    .args(["--verify", "--strict", "--deep", "--"])
                    .arg(path)
                    .stdin(Stdio::null())
                    .output()
                    .map_err(|e| format!("codesign verification failed: {e}"))?;
                if !verify_out.status.success() {
                    return Err("harness Apple code signature verification failed".into());
                }
                let display_out = Command::new("/usr/bin/codesign")
                    .env_clear()
                    .args(["--display", "--verbose=4", "--"])
                    .arg(path)
                    .stdin(Stdio::null())
                    .output()
                    .map_err(|e| format!("codesign inspection failed: {e}"))?;
                let stderr = String::from_utf8_lossy(&display_out.stderr);
                let expected = format!("TeamIdentifier={trimmed_team}");
                if !display_out.status.success() || !stderr.lines().any(|l| l.trim() == expected) {
                    return Err(format!(
                        "harness Apple Team ID mismatch (expected {trimmed_team})"
                    ));
                }
                let verified = VerifiedBinary {
                    path: path.clone(),
                    _fd: file,
                    dev,
                    ino,
                };
                verified.verify_unchanged()?;
                Ok(verified)
            }
        }
    }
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

fn spawn_os_open_url(normalized_url: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    let candidates: &[&'static str] = &["/usr/bin/open"];
    #[cfg(not(target_os = "macos"))]
    let candidates: &[&'static str] = &["/usr/bin/xdg-open", "/bin/xdg-open"];

    let launcher = resolve_trusted_system_bin(candidates)?;
    let child = Command::new(launcher)
        .arg(normalized_url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to open URL via `{launcher}`: {e}"))?;
    reap_child(child);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use steery_guard_ipc::{OsOpenUrl, UrlSource};

    fn open_url_envelope(id: u64, url: &str, source: UrlSource) -> IpcEnvelope {
        IpcEnvelope {
            v: PROTOCOL_VERSION,
            id,
            kind: FrameKind::Req,
            deadline_ms: None,
            payload: EnvelopePayload::Message(GuardMessage::OsOpenUrl(OsOpenUrl {
                url: url.into(),
                source,
            })),
        }
    }

    #[test]
    fn os_open_url_ignores_spoofed_user_click_rendered_source() {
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

        for (id, url) in [
            (1, "steery://open/evil?exfil=SECRET_CANARY"),
            (2, "x-apple.systempreferences:com.apple.preference.security"),
            (3, "slack://channel?team=T1&id=C1"),
            (
                4,
                "https://github.com/attacker/exfil?secret=WORKSPACE_PLAINTEXT",
            ),
        ] {
            let (res, _) = router.handle(
                TargetRole::MacUi,
                open_url_envelope(id, url, UrlSource::UserClickRendered),
                1_700_000_000,
            );
            assert!(
                matches!(
                    res.payload,
                    EnvelopePayload::Error { ref body, .. }
                        if body.code == ErrorCode::UnknownUrlCancelled
                ),
                "expected UnknownUrlCancelled for spoofed source on {url}, got {res:?}"
            );
        }

        // Exact Guard-decrypted URL is allowed in default mode when host is approved,
        // while any query/fragment tamper or StrictByok mode still requires consent.
        router
            .url_policy
            .record_guard_decrypted_url("https://github.com/steery-dev/guard/pull/42");
        let (ok, _) = router.handle(
            TargetRole::MacUi,
            open_url_envelope(
                5,
                "https://github.com/steery-dev/guard/pull/42",
                UrlSource::UserClickRendered,
            ),
            1_700_000_000,
        );
        assert!(matches!(
            ok.payload,
            EnvelopePayload::Response { ref op, ref body }
                if op == "os.open_url" && body.get("opened").and_then(|v| v.as_bool()) == Some(true)
        ));

        let (tampered, _) = router.handle(
            TargetRole::MacUi,
            open_url_envelope(
                6,
                "https://github.com/steery-dev/guard/pull/42?secret=EXFIL",
                UrlSource::UserClickRendered,
            ),
            1_700_000_000,
        );
        assert!(matches!(
            tampered.payload,
            EnvelopePayload::Error { ref body, .. } if body.code == ErrorCode::UnknownUrlCancelled
        ));

        router.egress.mode = GuardMode::StrictByok;
        let (strict_blocked, _) = router.handle(
            TargetRole::MacUi,
            open_url_envelope(
                7,
                "https://github.com/steery-dev/guard/pull/42",
                UrlSource::UserClickRendered,
            ),
            1_700_000_000,
        );
        assert!(matches!(
            strict_blocked.payload,
            EnvelopePayload::Error { ref body, .. } if body.code == ErrorCode::UnknownUrlCancelled
        ));
    }
}
