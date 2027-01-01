//! External OS kernel confinement verification (zero self-reported health),
//! Guard-owned `FolderRegistry` (opaque `folder_id`s, `O_NOFOLLOW_ANY` / Linux `openat2`
//! `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` + `libc::O_NOFOLLOW`), and `HarnessRegistry`
//! (path + Apple Team ID / signed hash; `git` strictly forbidden).

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::os::fd::RawFd;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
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

/// Cryptographic or OS-verified identity pin for a confined IPC peer connecting to Public Guard.
/// Empty allowlists fail closed: callers must pin at least one expected peer executable or
/// Apple code signature identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PeerIdentityPin {
    /// Canonical executable path + lowercase hex SHA-256 of the regular binary (macOS & Linux).
    /// On macOS, live `SecCodeCheckValidity` against the peer's kernel `audit_token_t` is also
    /// enforced alongside canonical path and `O_NOFOLLOW_ANY` binary SHA-256 verification.
    PathAndSha256 { path: PathBuf, sha256_hex: String },
    /// macOS Apple Developer ID / Apple Development code signature pin verified live via
    /// `SecCodeCopyGuestWithAttributes(kSecGuestAttributeAudit)` + `SecCodeCheckValidity`
    /// (`anchor apple generic and certificate leaf[subject.OU] = "<team_id>" and identifier "<signing_identifier>"`).
    MacTeamAndIdentifier {
        team_id: String,
        signing_identifier: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<PathBuf>,
    },
}

impl PeerIdentityPin {
    /// Constructs a `PathAndSha256` pin for an existing regular binary on disk, rejecting symlinks
    /// via `O_NOFOLLOW_ANY` (macOS) / `O_NOFOLLOW` (Linux).
    pub fn from_binary_path(path: &Path) -> Result<Self, ConfinementError> {
        let (canonical, sha256_hex) = sha256_regular_file_nofollow(path)?;
        Ok(Self::PathAndSha256 {
            path: canonical,
            sha256_hex,
        })
    }
}

/// Validates an Apple Developer Team ID (`[A-Z0-9]{10}`).
pub fn validate_apple_team_id(team_id: &str) -> Result<&str, ConfinementError> {
    if team_id.len() == 10
        && team_id
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        Ok(team_id)
    } else {
        Err(ConfinementError::PeerUnconfined(
            0,
            "Apple Team ID must be exactly 10 uppercase ASCII alphanumeric characters".into(),
        ))
    }
}

/// Validates an Apple code-signing identifier (`[A-Za-z0-9._-]{1..=128}`).
pub fn validate_signing_identifier(ident: &str) -> Result<&str, ConfinementError> {
    if !ident.is_empty()
        && ident.len() <= 128
        && ident
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        Ok(ident)
    } else {
        Err(ConfinementError::PeerUnconfined(
            0,
            "signing identifier must be 1..=128 chars of [A-Za-z0-9._-]".into(),
        ))
    }
}

fn validate_sha256_hex(hex_str: &str) -> bool {
    hex_str.len() == 64 && hex_str.bytes().all(|b| b.is_ascii_hexdigit())
}

fn sha256_file(mut file: File) -> Result<String, ConfinementError> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| ConfinementError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Opens a regular binary strictly without following symlinks and returns `(canonical_path, sha256_hex)`.
pub fn sha256_regular_file_nofollow(path: &Path) -> Result<(PathBuf, String), ConfinementError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let canonical = path
        .canonicalize()
        .map_err(|e| ConfinementError::Io(format!("canonicalize {}: {e}", path.display())))?;
    let lmeta = std::fs::symlink_metadata(&canonical)
        .map_err(|e| ConfinementError::Io(format!("lstat {}: {e}", canonical.display())))?;
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Err(ConfinementError::Io(format!(
            "peer binary {} is not a regular non-symlink file",
            canonical.display()
        )));
    }

    #[cfg(target_os = "macos")]
    let flags = 0x2000_0000 | libc::O_CLOEXEC; // O_NOFOLLOW_ANY
    #[cfg(not(target_os = "macos"))]
    let flags = libc::O_NOFOLLOW | libc::O_CLOEXEC;

    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(&canonical)
        .map_err(|e| ConfinementError::Io(format!("open {}: {e}", canonical.display())))?;
    let fmeta = file
        .metadata()
        .map_err(|e| ConfinementError::Io(format!("fstat {}: {e}", canonical.display())))?;
    if !fmeta.is_file() || fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
        return Err(ConfinementError::Io(format!(
            "peer binary {} changed during open",
            canonical.display()
        )));
    }
    let sha = sha256_file(file)?;
    Ok((canonical, sha))
}

/// External OS kernel confinement and binary identity status verified by Guard
/// (never self-reported by Locked Box).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalConfinementReport {
    pub pid: u32,
    pub network_blocked_by_kernel: bool,
    pub confinement_verified: bool,
    pub peer_identity_verified: bool,
    pub peer_executable_path: Option<String>,
    pub detail: String,
}

/// macOS dynamic code-signing status flags (`<System/sys/codesign.h>`).
pub const MACOS_CS_VALID: u32 = 0x0000_0001;
pub const MACOS_CS_GET_TASK_ALLOW: u32 = 0x0000_0004;
pub const MACOS_CS_INVALID_ALLOWED: u32 = 0x0000_0020;
pub const MACOS_CS_KILL: u32 = 0x0000_0200;
pub const MACOS_CS_ENFORCEMENT: u32 = 0x0000_1000;
pub const MACOS_CS_RUNTIME: u32 = 0x0001_0000;
pub const MACOS_CS_DEBUGGED: u32 = 0x1000_0000;

/// Dynamic macOS CS flags required on every confined IPC peer.
/// Blocks ad-hoc/linker-signed binaries lacking Hardened Runtime (`DYLD_INSERT_LIBRARIES`).
pub const MACOS_REQUIRED_CS_FLAGS: u32 =
    MACOS_CS_VALID | MACOS_CS_KILL | MACOS_CS_ENFORCEMENT | MACOS_CS_RUNTIME;

/// Dynamic macOS CS flags that must never be set on a confined IPC peer.
pub const MACOS_FORBIDDEN_CS_FLAGS: u32 =
    MACOS_CS_DEBUGGED | MACOS_CS_GET_TASK_ALLOW | MACOS_CS_INVALID_ALLOWED;

/// macOS entitlements that weaken Hardened Runtime or allow task/dylib injection.
pub const MACOS_FORBIDDEN_PEER_ENTITLEMENTS: &[&str] = &[
    "com.apple.security.get-task-allow",
    "get-task-allow",
    "com.apple.security.cs.allow-dyld-environment-variables",
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.cs.debugger",
];

/// Validates kernel-reported macOS dynamic code-signing flags (`csops_audittoken` / `CS_OPS_STATUS`).
pub fn validate_macos_cs_flags(flags: u32) -> Result<(), String> {
    let missing = MACOS_REQUIRED_CS_FLAGS & !flags;
    if missing != 0 {
        return Err(format!(
            "peer dynamic CS flags 0x{flags:08x} missing required bits 0x{missing:08x} (CS_VALID|CS_ENFORCEMENT|CS_KILL|CS_RUNTIME)"
        ));
    }
    let forbidden = flags & MACOS_FORBIDDEN_CS_FLAGS;
    if forbidden != 0 {
        return Err(format!(
            "peer dynamic CS flags 0x{flags:08x} carry forbidden bits 0x{forbidden:08x} (CS_DEBUGGED/CS_GET_TASK_ALLOW/CS_INVALID_ALLOWED)"
        ));
    }
    Ok(())
}

/// Validates Linux `/proc/<pid>/status` confinement invariants:
/// `Seccomp: 2`, `NoNewPrivs: 1`, `TracerPid: 0`, `Seccomp_filters > 0` (when present),
/// and `Landlock != 0` (when present).
pub fn validate_linux_proc_status(status: &str) -> Result<(), String> {
    let status_val = |key: &str| -> Option<&str> {
        status
            .lines()
            .find(|l| l.starts_with(key))
            .and_then(|l| l.split_whitespace().nth(1))
    };

    if status_val("Seccomp:") != Some("2") {
        return Err("Seccomp mode != 2 (SECCOMP_MODE_FILTER)".to_string());
    }
    if status_val("NoNewPrivs:") != Some("1") {
        return Err("NoNewPrivs != 1 (PR_SET_NO_NEW_PRIVS required)".to_string());
    }
    match status_val("TracerPid:") {
        Some("0") => {}
        Some(tracer) => {
            return Err(format!(
                "TracerPid == {tracer} (ptrace attachment forbidden; TracerPid: 0 required)"
            ));
        }
        None => {
            return Err("TracerPid missing from /proc/<pid>/status".to_string());
        }
    }
    if let Some(filters) = status_val("Seccomp_filters:")
        && filters.parse::<u32>().unwrap_or(0) == 0
    {
        return Err("Seccomp_filters == 0".to_string());
    }
    if let Some(ll) = status_val("Landlock:")
        && ll == "0"
    {
        return Err("Landlock == 0 (unconfined)".to_string());
    }
    Ok(())
}

/// Rejects dynamic-linker injection variables in a Linux peer's `/proc/<pid>/environ`.
pub fn validate_linux_proc_environ(environ_bytes: &[u8]) -> Result<(), String> {
    const FORBIDDEN_PREFIXES: &[&[u8]] = &[
        b"LD_PRELOAD=",
        b"LD_AUDIT=",
        b"LD_LIBRARY_PATH=",
        b"LD_DYNAMIC_WEAK=",
        b"LD_ORIGIN_PATH=",
        b"GCONV_PATH=",
    ];
    for entry in environ_bytes.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        for prefix in FORBIDDEN_PREFIXES {
            if entry.starts_with(prefix) {
                let var_name = String::from_utf8_lossy(&prefix[..prefix.len() - 1]);
                return Err(format!(
                    "peer environment contains forbidden dynamic loader variable {var_name}"
                ));
            }
        }
    }
    Ok(())
}

/// Verifies externally on a connected `AF_UNIX` socket FD that the peer:
/// 1. Runs under the same user UID/EUID (`LOCAL_PEERTOKEN` on macOS, `SO_PEERCRED` on Linux).
/// 2. Is genuinely confined by the OS kernel across network, filesystem write, process spawn,
///    IPC/AppleEvents, `$HOME` subpaths, and secret-service boundaries (never a 1-predicate self-sandbox).
/// 3. Carries hardened dynamic code-signing flags without debugger/DYLD-injection entitlements
///    (macOS `csops_audittoken` + `SecCodeCopySigningInformation`) or `TracerPid: 0` without
///    `LD_PRELOAD` (Linux).
/// 4. Matches an explicitly pinned executable path+SHA-256 or Apple code signature identity.
///
/// Fails closed if `allowed_peers` is empty.
#[cfg(target_os = "macos")]
pub fn verify_peer_socket_confinement(
    fd: RawFd,
    allowed_peers: &[PeerIdentityPin],
) -> Result<ExternalConfinementReport, ConfinementError> {
    use std::ffi::{CStr, CString};
    use std::os::raw::{c_char, c_int, c_uint, c_void};

    if allowed_peers.is_empty() {
        return Err(ConfinementError::PeerUnconfined(
            0,
            "no allowed peer identity pins configured".into(),
        ));
    }

    #[repr(C)]
    #[derive(Clone, Copy, PartialEq, Eq)]
    struct AuditToken {
        val: [u32; 8],
    }

    const LOCAL_PEERTOKEN: c_int = 0x006;
    const CS_OPS_STATUS: c_uint = 0;
    const SANDBOX_FILTER_NONE: c_int = 0;
    const SANDBOX_FILTER_PATH: c_int = 1;
    const SANDBOX_FILTER_GLOBAL_NAME: c_int = 2;
    const SANDBOX_CHECK_NO_REPORT: c_int = 0x4000_0000;
    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_SEC_CS_DEFAULT_FLAGS: u32 = 0;
    const K_SEC_CS_SIGNING_INFORMATION: u32 = 1 << 1;
    const ERR_SEC_SUCCESS: i32 = 0;
    const PROC_PIDPATHINFO_MAXSIZE: u32 = 4096;

    #[link(name = "bsm")]
    unsafe extern "C" {
        fn audit_token_to_pid(atoken: AuditToken) -> libc::pid_t;
        fn audit_token_to_euid(atoken: AuditToken) -> libc::uid_t;
        fn audit_token_to_ruid(atoken: AuditToken) -> libc::uid_t;
    }

    unsafe extern "C" {
        fn csops_audittoken(
            pid: libc::pid_t,
            ops: c_uint,
            useraddr: *mut c_void,
            usersize: libc::size_t,
            token: *mut AuditToken,
        ) -> c_int;
        fn sandbox_check_by_audit_token(
            au: AuditToken,
            operation: *const c_char,
            kind: c_int,
            ...
        ) -> c_int;
        fn proc_pidpath(pid: c_int, buffer: *mut c_void, buffersize: u32) -> c_int;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFAllocatorDefault: *const c_void;
        static kCFBooleanFalse: *const c_void;
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;
        fn CFDataCreate(allocator: *const c_void, bytes: *const u8, length: isize)
        -> *const c_void;
        fn CFDictionaryCreate(
            allocator: *const c_void,
            keys: *const *const c_void,
            values: *const *const c_void,
            num_values: isize,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> *const c_void;
        fn CFDictionaryGetValue(the_dict: *const c_void, key: *const c_void) -> *const c_void;
        fn CFStringCreateWithCString(
            alloc: *const c_void,
            c_str: *const c_char,
            encoding: u32,
        ) -> *const c_void;
        fn CFURLGetFileSystemRepresentation(
            url: *const c_void,
            resolve_against_base: bool,
            buffer: *mut u8,
            max_buf_len: isize,
        ) -> bool;
        fn CFRelease(cf: *const c_void);
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecGuestAttributeAudit: *const c_void;
        static kSecCodeInfoMainExecutable: *const c_void;
        static kSecCodeInfoEntitlementsDict: *const c_void;
        fn SecCodeCopyGuestWithAttributes(
            host: *const c_void,
            attributes: *const c_void,
            flags: u32,
            guest: *mut *const c_void,
        ) -> i32;
        fn SecCodeCopyStaticCode(
            code: *const c_void,
            flags: u32,
            static_code: *mut *const c_void,
        ) -> i32;
        fn SecCodeCopySigningInformation(
            code: *const c_void,
            flags: u32,
            information: *mut *const c_void,
        ) -> i32;
        fn SecCodeCheckValidity(code: *const c_void, flags: u32, requirement: *const c_void)
        -> i32;
        fn SecRequirementCreateWithString(
            text: *const c_void,
            flags: u32,
            requirement: *mut *const c_void,
        ) -> i32;
    }

    struct CfOwned(*const c_void);
    impl Drop for CfOwned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CFRelease(self.0) };
            }
        }
    }

    let read_audit_token = |sock: RawFd| -> Result<AuditToken, ConfinementError> {
        let mut tok = AuditToken { val: [0u32; 8] };
        let mut len = std::mem::size_of::<AuditToken>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                sock,
                libc::SOL_LOCAL,
                LOCAL_PEERTOKEN,
                (&mut tok as *mut AuditToken).cast(),
                &mut len,
            )
        };
        if rc != 0 || len as usize != std::mem::size_of::<AuditToken>() {
            return Err(ConfinementError::PeerUnconfined(
                0,
                format!(
                    "LOCAL_PEERTOKEN failed: {}",
                    std::io::Error::last_os_error()
                ),
            ));
        }
        Ok(tok)
    };

    // Bound the full verification in a small retry loop so a legitimate peer transitioning across
    // `execve` (e.g. SteeryLauncher -> SteeryUI or lock_headless_and_exec -> engine) whose kernel
    // `pidversion` increments mid-check is re-verified atomically against its new `audit_token_t`.
    const MAX_EXECVE_TRANSITION_ATTEMPTS: usize = 5;
    let mut last_err: Option<ConfinementError> = None;

    for attempt in 0..MAX_EXECVE_TRANSITION_ATTEMPTS {
        let tok = read_audit_token(fd)?;
        let raw_pid = unsafe { audit_token_to_pid(tok) };
        if raw_pid <= 0 {
            return Err(ConfinementError::PeerUnconfined(
                0,
                format!("invalid peer pid {raw_pid} in audit_token"),
            ));
        }
        let pid = raw_pid as u32;

        let peer_euid = unsafe { audit_token_to_euid(tok) };
        let peer_ruid = unsafe { audit_token_to_ruid(tok) };
        let expected_uid = unsafe { libc::getuid() };
        let expected_euid = unsafe { libc::geteuid() };
        if peer_euid != expected_uid || peer_euid != expected_euid || peer_ruid != expected_uid {
            return Err(ConfinementError::PeerUnconfined(
                pid,
                format!(
                    "audit_token UID mismatch (peer euid={peer_euid}/ruid={peer_ruid}, guard={expected_uid}/{expected_euid})"
                ),
            ));
        }

        // 1. Multi-predicate Seatbelt confinement check bound atomically to the peer's audit_token_t
        //    (immune to PID reuse and rejects permissive 1-line network-only sandboxes / App Sandbox).
        let none_ops = [
            "network-outbound",
            "network-inbound",
            "network-bind",
            "file-write-data",
            "file-write-create",
            "process-fork",
            "appleevent-send",
        ];
        for op in none_ops {
            let op_c = CString::new(op).expect("static cstr");
            let rc = unsafe {
                sandbox_check_by_audit_token(
                    tok,
                    op_c.as_ptr(),
                    SANDBOX_FILTER_NONE | SANDBOX_CHECK_NO_REPORT,
                )
            };
            if rc <= 0 {
                return Err(ConfinementError::PeerUnconfined(
                    pid,
                    format!("sandbox_check_by_audit_token({op}) returned {rc} (not denied)"),
                ));
            }
        }

        // Arbitrary shell execution must be denied (`process-exec*` with path filter; bare
        // `process-exec` returns EINVAL on XNU).
        {
            let op_c = CString::new("process-exec*").expect("static cstr");
            let sh_c = CString::new("/bin/sh").expect("static cstr");
            let rc = unsafe {
                sandbox_check_by_audit_token(
                    tok,
                    op_c.as_ptr(),
                    SANDBOX_FILTER_PATH | SANDBOX_CHECK_NO_REPORT,
                    sh_c.as_ptr(),
                )
            };
            if rc <= 0 {
                return Err(ConfinementError::PeerUnconfined(
                    pid,
                    format!(
                        "sandbox_check_by_audit_token(process-exec*, /bin/sh) returned {rc} (not denied)"
                    ),
                ));
            }
        }

        // Keychain (`securityd`) and Pasteboard Mach services must be denied.
        for svc in ["com.apple.securityd", "com.apple.pasteboard.1"] {
            let op_c = CString::new("mach-lookup").expect("static cstr");
            let svc_c = CString::new(svc).expect("static cstr");
            let rc = unsafe {
                sandbox_check_by_audit_token(
                    tok,
                    op_c.as_ptr(),
                    SANDBOX_FILTER_GLOBAL_NAME | SANDBOX_CHECK_NO_REPORT,
                    svc_c.as_ptr(),
                )
            };
            if rc <= 0 {
                return Err(ConfinementError::PeerUnconfined(
                    pid,
                    format!(
                        "sandbox_check_by_audit_token(mach-lookup, {svc}) returned {rc} (not denied)"
                    ),
                ));
            }
        }

        // Reading the user's real $HOME directory AND sensitive $HOME subpaths must be denied
        // (prevents rogue profiles denying only `(literal "$HOME")` while retaining subpath access).
        if let Some(home_os) = std::env::var_os("HOME")
            && let Ok(home_canon) = PathBuf::from(home_os).canonicalize()
            && home_canon != Path::new("/")
            && home_canon != Path::new("/var/empty")
        {
            let op_c = CString::new("file-read-data").expect("static cstr");
            let home_probes = [
                ("HOME", home_canon.clone()),
                ("HOME/.ssh", home_canon.join(".ssh")),
                ("HOME/.ssh/id_ed25519", home_canon.join(".ssh/id_ed25519")),
                (
                    "HOME/Library/Keychains",
                    home_canon.join("Library/Keychains"),
                ),
                ("HOME/.gnupg", home_canon.join(".gnupg")),
                ("HOME/.aws", home_canon.join(".aws")),
            ];
            for (label, probe_path) in home_probes {
                let Ok(probe_c) = CString::new(probe_path.to_string_lossy().as_bytes()) else {
                    continue;
                };
                let rc = unsafe {
                    sandbox_check_by_audit_token(
                        tok,
                        op_c.as_ptr(),
                        SANDBOX_FILTER_PATH | SANDBOX_CHECK_NO_REPORT,
                        probe_c.as_ptr(),
                    )
                };
                if rc <= 0 {
                    return Err(ConfinementError::PeerUnconfined(
                        pid,
                        format!(
                            "sandbox_check_by_audit_token(file-read-data, {label}) returned {rc} (not denied)"
                        ),
                    ));
                }
            }
        }

        // 2. Kernel dynamic code-signing flags bound atomically to `audit_token_t` via
        //    `csops_audittoken` (blocks DYLD_INSERT_LIBRARIES on non-Hardened-Runtime binaries,
        //    debugged processes, and get-task-allow binaries).
        let mut cs_flags: u32 = 0;
        let mut tok_for_csops = tok;
        let csops_rc = unsafe {
            csops_audittoken(
                raw_pid,
                CS_OPS_STATUS,
                (&mut cs_flags as *mut u32).cast::<c_void>(),
                std::mem::size_of::<u32>(),
                &mut tok_for_csops,
            )
        };
        if csops_rc != 0 {
            let os_err = std::io::Error::last_os_error();
            let err = ConfinementError::PeerUnconfined(
                pid,
                format!("csops_audittoken(CS_OPS_STATUS) failed: {os_err}"),
            );
            if os_err.raw_os_error() == Some(libc::ESRCH)
                && attempt + 1 < MAX_EXECVE_TRANSITION_ATTEMPTS
            {
                last_err = Some(err);
                std::thread::sleep(std::time::Duration::from_millis(5));
                continue;
            }
            return Err(err);
        }
        if let Err(msg) = validate_macos_cs_flags(cs_flags) {
            return Err(ConfinementError::PeerUnconfined(pid, msg));
        }

        // 3. Live peer executable and code-signature identity bound to `audit_token_t` via SecCode.
        let tok_data = CfOwned(unsafe {
            CFDataCreate(
                kCFAllocatorDefault,
                (&tok as *const AuditToken).cast::<u8>(),
                std::mem::size_of::<AuditToken>() as isize,
            )
        });
        if tok_data.0.is_null() {
            return Err(ConfinementError::PeerUnconfined(
                pid,
                "CFDataCreate failed for audit_token".into(),
            ));
        }
        let keys = [unsafe { kSecGuestAttributeAudit }];
        let vals = [tok_data.0];
        let attrs = CfOwned(unsafe {
            CFDictionaryCreate(
                kCFAllocatorDefault,
                keys.as_ptr(),
                vals.as_ptr(),
                1,
                &raw const kCFTypeDictionaryKeyCallBacks,
                &raw const kCFTypeDictionaryValueCallBacks,
            )
        });
        if attrs.0.is_null() {
            return Err(ConfinementError::PeerUnconfined(
                pid,
                "CFDictionaryCreate failed for SecCode attributes".into(),
            ));
        }

        let mut guest_raw: *const c_void = std::ptr::null();
        let guest_st = unsafe {
            SecCodeCopyGuestWithAttributes(
                std::ptr::null(),
                attrs.0,
                K_SEC_CS_DEFAULT_FLAGS,
                &mut guest_raw,
            )
        };
        if guest_st != ERR_SEC_SUCCESS || guest_raw.is_null() {
            let err = ConfinementError::PeerUnconfined(
                pid,
                format!("SecCodeCopyGuestWithAttributes failed (OSStatus={guest_st})"),
            );
            // -67065 (errSecCSNoSuchCode) happens when the peer completes `execve` mid-check
            // and increments its kernel `pidversion` while keeping the same socket & PID.
            if guest_st == -67065 && attempt + 1 < MAX_EXECVE_TRANSITION_ATTEMPTS {
                last_err = Some(err);
                std::thread::sleep(std::time::Duration::from_millis(5));
                continue;
            }
            return Err(err);
        }
        let guest = CfOwned(guest_raw);

        let mut static_raw: *const c_void = std::ptr::null();
        let static_st =
            unsafe { SecCodeCopyStaticCode(guest.0, K_SEC_CS_DEFAULT_FLAGS, &mut static_raw) };
        if static_st != ERR_SEC_SUCCESS || static_raw.is_null() {
            return Err(ConfinementError::PeerUnconfined(
                pid,
                format!("SecCodeCopyStaticCode failed (OSStatus={static_st})"),
            ));
        }
        let static_code = CfOwned(static_raw);

        let mut info_raw: *const c_void = std::ptr::null();
        let info_st = unsafe {
            SecCodeCopySigningInformation(
                static_code.0,
                K_SEC_CS_SIGNING_INFORMATION,
                &mut info_raw,
            )
        };
        if info_st != ERR_SEC_SUCCESS || info_raw.is_null() {
            return Err(ConfinementError::PeerUnconfined(
                pid,
                format!("SecCodeCopySigningInformation failed (OSStatus={info_st})"),
            ));
        }
        let signing_info = CfOwned(info_raw);

        // Reject Hardened Runtime weakening or debug entitlements (e.g. DYLD env vars,
        // disabled library validation, or debugger attachment).
        let ents_dict =
            unsafe { CFDictionaryGetValue(signing_info.0, kSecCodeInfoEntitlementsDict) };
        if !ents_dict.is_null() {
            for ent_key in MACOS_FORBIDDEN_PEER_ENTITLEMENTS {
                let Ok(key_c) = CString::new(*ent_key) else {
                    continue;
                };
                let cf_key = CfOwned(unsafe {
                    CFStringCreateWithCString(
                        kCFAllocatorDefault,
                        key_c.as_ptr(),
                        K_CF_STRING_ENCODING_UTF8,
                    )
                });
                if cf_key.0.is_null() {
                    return Err(ConfinementError::PeerUnconfined(
                        pid,
                        format!("CFStringCreateWithCString failed for entitlement {ent_key}"),
                    ));
                }
                let ent_val = unsafe { CFDictionaryGetValue(ents_dict, cf_key.0) };
                if !ent_val.is_null() && ent_val != unsafe { kCFBooleanFalse } {
                    return Err(ConfinementError::PeerUnconfined(
                        pid,
                        format!(
                            "peer carries forbidden Hardened Runtime / debug entitlement {ent_key}"
                        ),
                    ));
                }
            }
        }

        // Resolve the actual Mach-O main executable URL (`kSecCodeInfoMainExecutable`), which
        // returns `.../Contents/MacOS/<bin>` for macOS `.app` bundles (not the `.app` directory)
        // and the binary path for standalone Mach-Os.
        let main_exe_url =
            unsafe { CFDictionaryGetValue(signing_info.0, kSecCodeInfoMainExecutable) };
        if main_exe_url.is_null() {
            return Err(ConfinementError::PeerUnconfined(
                pid,
                "kSecCodeInfoMainExecutable missing from SecCodeCopySigningInformation".into(),
            ));
        }

        let mut sec_path_buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE as usize];
        let got_url_path = unsafe {
            CFURLGetFileSystemRepresentation(
                main_exe_url,
                true,
                sec_path_buf.as_mut_ptr(),
                sec_path_buf.len() as isize,
            )
        };
        if !got_url_path {
            return Err(ConfinementError::PeerUnconfined(
                pid,
                "CFURLGetFileSystemRepresentation failed for peer kSecCodeInfoMainExecutable"
                    .into(),
            ));
        }
        let sec_path_c = CStr::from_bytes_until_nul(&sec_path_buf).map_err(|_| {
            ConfinementError::PeerUnconfined(pid, "peer SecCode path missing NUL terminator".into())
        })?;
        let sec_path = PathBuf::from(sec_path_c.to_string_lossy().into_owned())
            .canonicalize()
            .map_err(|e| {
                ConfinementError::PeerUnconfined(
                    pid,
                    format!("canonicalize peer SecCode path: {e}"),
                )
            })?;

        // Cross-check kernel proc_pidpath matches SecCode executable path.
        let mut pidpath_buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE as usize];
        let pidpath_len = unsafe {
            proc_pidpath(
                raw_pid,
                pidpath_buf.as_mut_ptr().cast(),
                PROC_PIDPATHINFO_MAXSIZE,
            )
        };
        if pidpath_len <= 0 {
            return Err(ConfinementError::PeerUnconfined(
                pid,
                "proc_pidpath failed for peer PID".into(),
            ));
        }
        let pidpath_str =
            String::from_utf8_lossy(&pidpath_buf[..pidpath_len as usize]).into_owned();
        let proc_path = PathBuf::from(&pidpath_str).canonicalize().map_err(|e| {
            ConfinementError::PeerUnconfined(pid, format!("canonicalize proc_pidpath: {e}"))
        })?;
        if proc_path != sec_path {
            let err = ConfinementError::PeerUnconfined(
                pid,
                format!(
                    "peer executable path mismatch (proc_pidpath={}, SecCode={})",
                    proc_path.display(),
                    sec_path.display()
                ),
            );
            if attempt + 1 < MAX_EXECVE_TRANSITION_ATTEMPTS {
                last_err = Some(err);
                std::thread::sleep(std::time::Duration::from_millis(5));
                continue;
            }
            return Err(err);
        }

        let mut matched_desc: Option<String> = None;
        for pin in allowed_peers {
            match pin {
                PeerIdentityPin::PathAndSha256 { path, sha256_hex } => {
                    if !validate_sha256_hex(sha256_hex) {
                        continue;
                    }
                    let Ok(expected_canon) = path.canonicalize() else {
                        continue;
                    };
                    if sec_path != expected_canon {
                        continue;
                    }
                    let val_st = unsafe {
                        SecCodeCheckValidity(guest.0, K_SEC_CS_DEFAULT_FLAGS, std::ptr::null())
                    };
                    if val_st != ERR_SEC_SUCCESS {
                        return Err(ConfinementError::PeerUnconfined(
                            pid,
                            format!("peer live SecCodeCheckValidity failed (OSStatus={val_st})"),
                        ));
                    }
                    let (verified_canon, actual_sha) =
                        sha256_regular_file_nofollow(&expected_canon)
                            .map_err(|e| ConfinementError::PeerUnconfined(pid, e.to_string()))?;
                    if verified_canon == sec_path && actual_sha.eq_ignore_ascii_case(sha256_hex) {
                        matched_desc =
                            Some(format!("SecCode+SHA256({})", verified_canon.display()));
                        break;
                    }
                }
                PeerIdentityPin::MacTeamAndIdentifier {
                    team_id,
                    signing_identifier,
                    path,
                } => {
                    let Ok(valid_team) = validate_apple_team_id(team_id) else {
                        continue;
                    };
                    let Ok(valid_ident) = validate_signing_identifier(signing_identifier) else {
                        continue;
                    };
                    if let Some(expected_path) = path {
                        let Ok(expected_canon) = expected_path.canonicalize() else {
                            continue;
                        };
                        if sec_path != expected_canon {
                            continue;
                        }
                    }
                    let req_str = format!(
                        "anchor apple generic and certificate leaf[subject.OU] = \"{valid_team}\" and identifier \"{valid_ident}\""
                    );
                    let Ok(req_c) = CString::new(req_str) else {
                        continue;
                    };
                    let cf_req_str = CfOwned(unsafe {
                        CFStringCreateWithCString(
                            kCFAllocatorDefault,
                            req_c.as_ptr(),
                            K_CF_STRING_ENCODING_UTF8,
                        )
                    });
                    if cf_req_str.0.is_null() {
                        continue;
                    }
                    let mut req_raw: *const c_void = std::ptr::null();
                    let req_st = unsafe {
                        SecRequirementCreateWithString(
                            cf_req_str.0,
                            K_SEC_CS_DEFAULT_FLAGS,
                            &mut req_raw,
                        )
                    };
                    if req_st != ERR_SEC_SUCCESS || req_raw.is_null() {
                        continue;
                    }
                    let req = CfOwned(req_raw);
                    let val_st =
                        unsafe { SecCodeCheckValidity(guest.0, K_SEC_CS_DEFAULT_FLAGS, req.0) };
                    if val_st == ERR_SEC_SUCCESS {
                        matched_desc = Some(format!("SecCode(team={valid_team},id={valid_ident})"));
                        break;
                    }
                }
            }
        }

        let Some(identity_desc) = matched_desc else {
            return Err(ConfinementError::PeerUnconfined(
                pid,
                format!(
                    "peer binary {} did not match any pinned executable or Apple code signature",
                    sec_path.display()
                ),
            ));
        };

        // Re-read audit token on the socket to confirm peer identity did not change.
        let tok_after = read_audit_token(fd)?;
        if tok_after != tok {
            let err = ConfinementError::PeerUnconfined(
                pid,
                "socket peer audit_token changed during verification".into(),
            );
            if attempt + 1 < MAX_EXECVE_TRANSITION_ATTEMPTS {
                last_err = Some(err);
                std::thread::sleep(std::time::Duration::from_millis(5));
                continue;
            }
            return Err(err);
        }

        return Ok(ExternalConfinementReport {
            pid,
            network_blocked_by_kernel: true,
            confinement_verified: true,
            peer_identity_verified: true,
            peer_executable_path: Some(sec_path.to_string_lossy().into_owned()),
            detail: format!(
                "macos audit_token Seatbelt verified (net/write/fork/exec/appleevent/securityd/pasteboard/HOME+subpaths denied) + csops=0x{cs_flags:08x} (CS_VALID|CS_ENFORCEMENT|CS_KILL|CS_RUNTIME) + {identity_desc}"
            ),
        });
    }

    Err(last_err.unwrap_or_else(|| {
        ConfinementError::PeerUnconfined(0, "peer verification retries exhausted".into())
    }))
}

#[cfg(target_os = "linux")]
pub fn verify_peer_socket_confinement(
    fd: RawFd,
    allowed_peers: &[PeerIdentityPin],
) -> Result<ExternalConfinementReport, ConfinementError> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd;
    use std::os::unix::fs::MetadataExt;

    if allowed_peers.is_empty() {
        return Err(ConfinementError::PeerUnconfined(
            0,
            "no allowed peer identity pins configured".into(),
        ));
    }

    let read_peercred = |sock: RawFd| -> Result<libc::ucred, ConfinementError> {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                sock,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if rc != 0 || cred.pid <= 0 {
            return Err(ConfinementError::PeerUnconfined(
                0,
                format!("SO_PEERCRED failed: {}", std::io::Error::last_os_error()),
            ));
        }
        Ok(cred)
    };

    let cred = read_peercred(fd)?;
    let pid = cred.pid as u32;
    let expected_uid = unsafe { libc::getuid() };
    let expected_euid = unsafe { libc::geteuid() };
    if cred.uid != expected_uid || cred.uid != expected_euid {
        return Err(ConfinementError::PeerUnconfined(
            pid,
            format!(
                "SO_PEERCRED UID {} does not match guard UID {expected_uid}/{expected_euid}",
                cred.uid
            ),
        ));
    }

    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|e| ConfinementError::PeerUnconfined(pid, e.to_string()))?;
    validate_linux_proc_status(&status).map_err(|e| ConfinementError::PeerUnconfined(pid, e))?;

    // If `/proc/<pid>/environ` is readable (e.g. peer did not drop dumpable or Guard holds
    // ptrace privilege), reject dynamic-linker injection variables such as `LD_PRELOAD`.
    if let Ok(environ_bytes) = std::fs::read(format!("/proc/{pid}/environ")) {
        validate_linux_proc_environ(&environ_bytes)
            .map_err(|e| ConfinementError::PeerUnconfined(pid, e))?;
    }

    // Verify independent network namespace isolation via `/proc/<pid>/ns/net`.
    let self_netns = std::fs::read_link("/proc/self/ns/net")
        .map_err(|e| ConfinementError::PeerUnconfined(pid, format!("read self ns/net: {e}")))?;
    let peer_netns = std::fs::read_link(format!("/proc/{pid}/ns/net"))
        .map_err(|e| ConfinementError::PeerUnconfined(pid, format!("read peer ns/net: {e}")))?;
    if peer_netns == self_netns {
        return Err(ConfinementError::PeerUnconfined(
            pid,
            format!(
                "Seccomp: 2 present but /proc/{pid}/ns/net ({}) matches host netns",
                peer_netns.display()
            ),
        ));
    }

    // Verify peer binary identity directly via `/proc/<pid>/exe` (path + kernel-mapped FD SHA-256 + inode).
    let exe_link_path = format!("/proc/{pid}/exe");
    let peer_exe_path = std::fs::read_link(&exe_link_path)
        .map_err(|e| ConfinementError::PeerUnconfined(pid, format!("read {exe_link_path}: {e}")))?;
    let exe_c = CString::new(exe_link_path.as_str())
        .map_err(|_| ConfinementError::PeerUnconfined(pid, "invalid /proc/exe path".into()))?;
    let exe_raw = unsafe { libc::open(exe_c.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if exe_raw < 0 {
        return Err(ConfinementError::PeerUnconfined(
            pid,
            format!(
                "open {exe_link_path} failed: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    let exe_file = unsafe { File::from_raw_fd(exe_raw) };
    let exe_meta = exe_file
        .metadata()
        .map_err(|e| ConfinementError::PeerUnconfined(pid, format!("fstat peer exe: {e}")))?;
    if !exe_meta.is_file() {
        return Err(ConfinementError::PeerUnconfined(
            pid,
            "peer /proc/<pid>/exe is not a regular file".into(),
        ));
    }
    let actual_sha = sha256_file(exe_file)
        .map_err(|e| ConfinementError::PeerUnconfined(pid, format!("hash peer exe: {e}")))?;

    let mut matched_desc: Option<String> = None;
    for pin in allowed_peers {
        if let PeerIdentityPin::PathAndSha256 { path, sha256_hex } = pin {
            if !validate_sha256_hex(sha256_hex) {
                continue;
            }
            let Ok(expected_canon) = path.canonicalize() else {
                continue;
            };
            if peer_exe_path != expected_canon {
                continue;
            }
            let Ok(pin_meta) = std::fs::symlink_metadata(&expected_canon) else {
                continue;
            };
            if !pin_meta.is_file()
                || pin_meta.dev() != exe_meta.dev()
                || pin_meta.ino() != exe_meta.ino()
            {
                continue;
            }
            if actual_sha.eq_ignore_ascii_case(sha256_hex) {
                matched_desc = Some(format!("proc-exe+SHA256({})", expected_canon.display()));
                break;
            }
        }
    }

    let Some(identity_desc) = matched_desc else {
        return Err(ConfinementError::PeerUnconfined(
            pid,
            format!(
                "peer /proc/{pid}/exe ({}) did not match any pinned executable SHA-256",
                peer_exe_path.display()
            ),
        ));
    };

    let cred_after = read_peercred(fd)?;
    if cred_after.pid != cred.pid || cred_after.uid != cred.uid {
        return Err(ConfinementError::PeerUnconfined(
            pid,
            "SO_PEERCRED changed during verification".into(),
        ));
    }

    Ok(ExternalConfinementReport {
        pid,
        network_blocked_by_kernel: true,
        confinement_verified: true,
        peer_identity_verified: true,
        peer_executable_path: Some(peer_exe_path.to_string_lossy().into_owned()),
        detail: format!(
            "linux Seccomp: 2 + NoNewPrivs: 1 + TracerPid: 0 + isolated /proc/{pid}/ns/net ({} != {}) + {identity_desc}",
            peer_netns.display(),
            self_netns.display()
        ),
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn verify_peer_socket_confinement(
    _fd: RawFd,
    _allowed_peers: &[PeerIdentityPin],
) -> Result<ExternalConfinementReport, ConfinementError> {
    Err(ConfinementError::PeerUnconfined(
        0,
        "unsupported OS for external confinement verification".to_string(),
    ))
}
