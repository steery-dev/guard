//! External OS kernel confinement verification (zero self-reported health),
//! Guard-owned `FolderRegistry` (opaque `folder_id`s, `O_NOFOLLOW_ANY` / Linux `openat2`
//! `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` + `libc::O_NOFOLLOW`), and `HarnessRegistry`
//! (path + Apple Team ID / signed hash; `git` strictly forbidden).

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
        open_readonly_beneath_root(root, rel)
    }
}

#[cfg(target_os = "macos")]
fn open_readonly_beneath_root(root: &Path, rel: &Path) -> Result<File, ConfinementError> {
    use std::os::unix::fs::OpenOptionsExt;
    // macOS `O_NOFOLLOW_ANY` (0x2000_0000): refuses symlinks in ANY path component (closes TOCTOU).
    const O_NOFOLLOW_ANY: i32 = 0x2000_0000;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_ANY | libc::O_CLOEXEC)
        .open(root.join(rel))
        .map_err(|e| ConfinementError::Io(e.to_string()))
}

#[cfg(target_os = "linux")]
fn open_readonly_beneath_root(root: &Path, rel: &Path) -> Result<File, ConfinementError> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;

    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    const SYS_OPENAT2: libc::c_long = 437; // identical on x86_64 and aarch64 Linux
    const RESOLVE_BENEATH: u64 = 0x08;
    const RESOLVE_NO_SYMLINKS: u64 = 0x10;

    let root_c =
        CString::new(root.as_os_str().as_bytes()).map_err(|_| ConfinementError::PathTraversal)?;
    let dir_fd = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if dir_fd < 0 {
        return Err(ConfinementError::Io(
            std::io::Error::last_os_error().to_string(),
        ));
    }

    let rel_c =
        CString::new(rel.as_os_str().as_bytes()).map_err(|_| ConfinementError::PathTraversal)?;
    let how = OpenHow {
        flags: (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW) as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
    };
    let fd = unsafe {
        libc::syscall(
            SYS_OPENAT2,
            dir_fd,
            rel_c.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd >= 0 {
        unsafe { libc::close(dir_fd) };
        return Ok(unsafe { File::from_raw_fd(fd as i32) });
    }

    let openat2_err = std::io::Error::last_os_error();
    if openat2_err.raw_os_error() != Some(libc::ENOSYS) {
        unsafe { libc::close(dir_fd) };
        return Err(ConfinementError::Io(openat2_err.to_string()));
    }

    // Kernel < 5.6 fallback: step component-by-component with arch-correct `libc::O_NOFOLLOW`.
    let comps: Vec<_> = rel.components().collect();
    let mut cur_fd = dir_fd;
    for (idx, comp) in comps.iter().enumerate() {
        let Component::Normal(name) = comp else {
            unsafe { libc::close(cur_fd) };
            return Err(ConfinementError::PathTraversal);
        };
        let seg_c = CString::new(name.as_bytes()).map_err(|_| {
            unsafe { libc::close(cur_fd) };
            ConfinementError::PathTraversal
        })?;
        let is_last = idx + 1 == comps.len();
        let mut flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        if !is_last {
            flags |= libc::O_DIRECTORY;
        }
        let next_fd = unsafe { libc::openat(cur_fd, seg_c.as_ptr(), flags) };
        unsafe { libc::close(cur_fd) };
        if next_fd < 0 {
            return Err(ConfinementError::Io(
                std::io::Error::last_os_error().to_string(),
            ));
        }
        cur_fd = next_fd;
    }
    Ok(unsafe { File::from_raw_fd(cur_fd) })
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn open_readonly_beneath_root(root: &Path, rel: &Path) -> Result<File, ConfinementError> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root.join(rel))
        .map_err(|e| ConfinementError::Io(e.to_string()))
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
            BinaryPin::MacPathAndTeamId { path, .. } | BinaryPin::PathAndSha256 { path, .. } => {
                path
            }
        };
        if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
            let lower = name.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "git" | "sh" | "bash" | "zsh" | "osascript" | "curl" | "open"
            ) {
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

/// Verifies externally via macOS `sandbox_check` (or Linux `/proc/<pid>/status` + `/proc/<pid>/ns/net`)
/// that `pid` is actually confined by the kernel.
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

    // Verify independent network namespace isolation via `/proc/<pid>/ns/net` rather than
    // inferring kernel network isolation solely from `Seccomp: 2`.
    let self_netns = std::fs::read_link("/proc/self/ns/net")
        .map_err(|e| ConfinementError::PeerUnconfined(pid, format!("read self ns/net: {e}")))?;
    let peer_netns = std::fs::read_link(format!("/proc/{pid}/ns/net"))
        .map_err(|e| ConfinementError::PeerUnconfined(pid, format!("read peer ns/net: {e}")))?;
    let netns_isolated = peer_netns != self_netns;

    if !netns_isolated {
        return Err(ConfinementError::PeerUnconfined(
            pid,
            format!(
                "Seccomp: 2 present but /proc/{pid}/ns/net ({}) matches host netns",
                peer_netns.display()
            ),
        ));
    }

    Ok(ExternalConfinementReport {
        pid,
        network_blocked_by_kernel: true,
        detail: format!(
            "linux Seccomp: 2 + isolated /proc/{pid}/ns/net ({} != {})",
            peer_netns.display(),
            self_netns.display()
        ),
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn verify_peer_confinement(pid: u32) -> Result<ExternalConfinementReport, ConfinementError> {
    Err(ConfinementError::PeerUnconfined(
        pid,
        "unsupported OS for external confinement verification".to_string(),
    ))
}
