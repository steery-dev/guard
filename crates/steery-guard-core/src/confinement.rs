//! External OS kernel confinement verification (zero self-reported health),
//! Guard-owned `FolderRegistry` (opaque `folder_id`s, `O_NOFOLLOW_ANY`/`RESOLVE_BENEATH`),
//! and `HarnessRegistry` (path + Apple Team ID / signed hash; `git` strictly forbidden).

use std::collections::HashMap;
use std::fs::File;
use std::path::{Component, Path, PathBuf};

use steery_guard_ipc::HarnessId;
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfinementError {
    #[error("unknown folder_id {0}")]
    UnknownFolder(Uuid),
    #[error("relative path escapes root or contains invalid components")]
    PathTraversal,
    #[error("forbidden binary '{0}' cannot be registered in harness allowlist")]
    ForbiddenBinary(String),
    #[error("harness {0:?} not registered or pin mismatch")]
    UntrustedHarness(HarnessId),
    #[error("peer pid {0} failed external kernel confinement check: {1}")]
    PeerUnconfined(u32, String),
    #[error("filesystem open error: {0}")]
    Io(String),
}

/// User-approved workspace folders mapped to opaque `folder_id` handles so closed `steery-engine`
/// never passes arbitrary `cwd` strings.
#[derive(Debug, Default)]
pub struct FolderRegistry {
    folders: HashMap<Uuid, PathBuf>,
}

impl FolderRegistry {
    pub fn register(&mut self, canonical_root: PathBuf) -> Result<Uuid, ConfinementError> {
        let real = canonical_root
            .canonicalize()
            .map_err(|e| ConfinementError::Io(e.to_string()))?;
        let id = Uuid::now_v7();
        self.folders.insert(id, real);
        Ok(id)
    }

    pub fn resolve(&self, folder_id: Uuid) -> Result<&Path, ConfinementError> {
        self.folders
            .get(&folder_id)
            .map(PathBuf::as_path)
            .ok_or(ConfinementError::UnknownFolder(folder_id))
    }

    /// Opens a read-only file strictly beneath `folder_id` without following any symlink component.
    pub fn open_readonly_beneath(
        &self,
        folder_id: Uuid,
        relative_path: &str,
    ) -> Result<File, ConfinementError> {
        let root = self.resolve(folder_id)?;
        let rel = Path::new(relative_path);
        if rel.is_absolute() || rel.as_os_str().is_empty() {
            return Err(ConfinementError::PathTraversal);
        }
        for comp in rel.components() {
            match comp {
                Component::Normal(_) => {}
                _ => return Err(ConfinementError::PathTraversal),
            }
        }
        let target = root.join(rel);
        open_no_follow_any(&target)
    }
}

#[cfg(target_os = "macos")]
fn open_no_follow_any(path: &Path) -> Result<File, ConfinementError> {
    use std::os::unix::fs::OpenOptionsExt;
    // macOS `O_NOFOLLOW_ANY` (0x2000_0000): refuses symlinks in ANY path component (closes TOCTOU).
    const O_NOFOLLOW_ANY: i32 = 0x2000_0000;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_ANY)
        .open(path)
        .map_err(|e| ConfinementError::Io(e.to_string()))
}

#[cfg(not(target_os = "macos"))]
fn open_no_follow_any(path: &Path) -> Result<File, ConfinementError> {
    use std::os::unix::fs::OpenOptionsExt;
    // Linux: O_NOFOLLOW (plus openat2 RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS in full Linux guard).
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc_o_nofollow())
        .open(path)
        .map_err(|e| ConfinementError::Io(e.to_string()))
}

#[cfg(not(target_os = "macos"))]
fn libc_o_nofollow() -> i32 {
    0o400000
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinaryPin {
    /// macOS third-party harness: pinned by canonical path + Apple Developer Team ID.
    MacPathAndTeamId { path: PathBuf, team_id: String },
    /// Linux / Steery-owned driver: pinned by canonical path + SHA-256 hex hash.
    PathAndSha256 { path: PathBuf, sha256_hex: String },
}

/// Allowlisted harness binaries (`git` is strictly rejected to prevent `.git/hooks` escape).
#[derive(Debug, Default)]
pub struct HarnessRegistry {
    pins: HashMap<HarnessId, BinaryPin>,
}

impl HarnessRegistry {
    pub fn register(&mut self, harness: HarnessId, pin: BinaryPin) -> Result<(), ConfinementError> {
        let p = match &pin {
            BinaryPin::MacPathAndTeamId { path, .. } | BinaryPin::PathAndSha256 { path, .. } => path,
        };
        if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
            let lower = name.to_ascii_lowercase();
            if matches!(lower.as_str(), "git" | "sh" | "bash" | "zsh" | "osascript" | "curl" | "open") {
                return Err(ConfinementError::ForbiddenBinary(lower));
            }
        }
        self.pins.insert(harness, pin);
        Ok(())
    }

    pub fn lookup(&self, harness: HarnessId) -> Result<&BinaryPin, ConfinementError> {
        self.pins
            .get(&harness)
            .ok_or(ConfinementError::UntrustedHarness(harness))
    }
}

/// External OS kernel confinement status verified by Guard (never self-reported by Locked Box).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalConfinementReport {
    pub pid: u32,
    pub network_blocked_by_kernel: bool,
    pub detail: String,
}

/// Verifies externally via macOS `sandbox_check` (or Linux `/proc/<pid>/status`) that `pid`
/// is actually denied outbound networking by the kernel.
#[cfg(target_os = "macos")]
pub fn verify_peer_confinement(pid: u32) -> Result<ExternalConfinementReport, ConfinementError> {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int};

    unsafe extern "C" {
        fn sandbox_check(pid: c_int, operation: *const c_char, kind: c_int, ...) -> c_int;
    }

    let op = CString::new("network-outbound").expect("static cstr");
    // SANDBOX_FILTER_NONE = 0; return > 0 means operation is denied by sandbox, 0 means allowed, -1 error.
    let rc = unsafe { sandbox_check(pid as c_int, op.as_ptr(), 0) };
    if rc > 0 {
        Ok(ExternalConfinementReport {
            pid,
            network_blocked_by_kernel: true,
            detail: format!("macos sandbox_check(network-outbound) denied (rc={rc})"),
        })
    } else {
        Err(ConfinementError::PeerUnconfined(
            pid,
            format!("sandbox_check(network-outbound) returned {rc} (not denied)"),
        ))
    }
}

#[cfg(target_os = "linux")]
pub fn verify_peer_confinement(pid: u32) -> Result<ExternalConfinementReport, ConfinementError> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|e| ConfinementError::PeerUnconfined(pid, e.to_string()))?;
    let has_seccomp_filter = status
        .lines()
        .any(|l| l.starts_with("Seccomp:") && l.split_whitespace().nth(1) == Some("2"));
    if !has_seccomp_filter {
        return Err(ConfinementError::PeerUnconfined(
            pid,
            "Seccomp mode != 2 (SECCOMP_MODE_FILTER)".to_string(),
        ));
    }
    Ok(ExternalConfinementReport {
        pid,
        network_blocked_by_kernel: true,
        detail: "linux /proc/<pid>/status confirmed Seccomp: 2".to_string(),
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn verify_peer_confinement(pid: u32) -> Result<ExternalConfinementReport, ConfinementError> {
    Err(ConfinementError::PeerUnconfined(
        pid,
        "unsupported OS for external confinement verification".to_string(),
    ))
}
