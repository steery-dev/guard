//! OS kernel confinement launchers and framed `AF_UNIX` + `SCM_RIGHTS` IPC transport
//! for Steery Public Guard on macOS (`strict-headless.sb` / `gui-windowserver.sb`) and Linux
//! (`PR_SET_DUMPABLE=0`, `CLONE_NEWNET`, Landlock LSM, strict allowlist `seccomp-bpf`, `execveat`).

pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
pub mod transport;

use sha2::{Digest, Sha256};

pub const STRICT_HEADLESS_SB: &str = include_str!("../profiles/macos/strict-headless.sb");
pub const GUI_WINDOWSERVER_SB: &str = include_str!("../profiles/macos/gui-windowserver.sb");

pub fn strict_headless_profile_sha256() -> String {
    hex::encode(Sha256::digest(STRICT_HEADLESS_SB.as_bytes()))
}

pub fn gui_windowserver_profile_sha256() -> String {
    hex::encode(Sha256::digest(GUI_WINDOWSERVER_SB.as_bytes()))
}

pub fn linux_seccomp_allowlist_sha256() -> String {
    hex::encode(Sha256::digest(
        linux::generate_seccomp_allowlist_json().as_bytes(),
    ))
}
