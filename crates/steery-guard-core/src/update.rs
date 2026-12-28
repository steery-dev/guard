//! Decoupled slow Guard update verifier (`guard-vX.Y.Z`) with 2-of-N threshold external-root
//! signing, canonical field newline/control-character rejection, target-triple binding,
//! strict monotonic anti-rollback, and opt-in Manual Guard Update Approval carrying clickable
//! git commit and Cosign/SLSA/Rekor links.

use std::collections::{BTreeMap, HashSet};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey, signature::Signer, signature::Verifier};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardUpdatePolicy {
    /// Convenient everyday updates: auto-apply ONLY after 2-of-N root quorum + anti-rollback + target + SHA-256 pass.
    VerifiedAuto,
    /// Strict customer-approved updates: show git commit + Rekor attestation links + local checks and wait for user Approve.
    ManualApproval,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum UpdateError {
    #[error("update rollback refused: candidate seq {candidate} <= installed seq {installed}")]
    Rollback { candidate: u64, installed: u64 },
    #[error("insufficient valid root signatures: verified {verified}, required {required}")]
    InsufficientRootSignatures { verified: usize, required: usize },
    #[error("invalid threshold root key set configuration")]
    InvalidRootKeySet,
    #[error("binary sha256 mismatch")]
    BinaryHashMismatch,
    #[error("target triple mismatch: expected '{expected}', manifest targeted '{actual}'")]
    TargetMismatch { expected: String, actual: String },
    #[error("invalid git commit hash, attestation URL, or forbidden control character in manifest")]
    InvalidMetadata,
}

/// Returns the compile-time target triple of the running Public Guard binary.
pub fn current_target_triple() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "aarch64-apple-darwin"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "x86_64-apple-darwin"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "x86_64-unknown-linux-gnu"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        "aarch64-unknown-linux-gnu"
    }
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64")
    )))]
    {
        "unknown-target"
    }
}

/// Pinned external root key set enforcing M-of-N (default 2-of-N) threshold release signing.
#[derive(Debug, Clone)]
pub struct TrustedRootKeySet {
    pub threshold: usize,
    pub keys: BTreeMap<String, VerifyingKey>,
}

impl TrustedRootKeySet {
    pub fn new(
        threshold: usize,
        keys: BTreeMap<String, VerifyingKey>,
    ) -> Result<Self, UpdateError> {
        if threshold == 0 || threshold > keys.len() {
            return Err(UpdateError::InvalidRootKeySet);
        }
        Ok(Self { threshold, keys })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootKeySignature {
    pub key_id: String,
    pub sig_der_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedGuardManifest {
    pub guard_tag: String,
    pub seq: u64,
    pub git_commit: String,
    pub target_triple: String,
    pub binary_sha256: String,
    pub attestation_url: String,
    pub rekor_log_url: String,
    pub root_signatures: Vec<RootKeySignature>,
}

fn contains_control_or_newline(s: &str) -> bool {
    s.is_empty() || s.bytes().any(|b| b < 0x20 || b == 0x7F)
}

impl SignedGuardManifest {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        format!(
            "steery.guard.release.v2\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
            self.guard_tag,
            self.seq,
            self.git_commit,
            self.target_triple,
            self.binary_sha256,
            self.attestation_url,
            self.rekor_log_url
        )
        .into_bytes()
    }

    pub fn sign_with_key(&mut self, key_id: &str, root_key: &SigningKey) {
        let sig: Signature = root_key.sign(&self.canonical_bytes());
        self.root_signatures.push(RootKeySignature {
            key_id: key_id.to_string(),
            sig_der_b64: URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes()),
        });
    }

    pub fn git_commit_url(&self) -> String {
        format!(
            "https://github.com/steery-dev/guard/commit/{}",
            self.git_commit
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalUpdateChecks {
    pub root_signature_ok: bool,
    pub verified_root_signers: usize,
    pub required_root_signers: usize,
    pub anti_rollback_ok: bool,
    pub target_triple_ok: bool,
    pub sha256_ok: bool,
    pub local_probe_ok: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpdateVerdict {
    ReadyToApplyAuto {
        manifest: SignedGuardManifest,
        checks: LocalUpdateChecks,
    },
    AwaitingCustomerApproval {
        manifest: SignedGuardManifest,
        git_commit_url: String,
        attestation_url: String,
        rekor_log_url: String,
        checks: LocalUpdateChecks,
    },
}

pub fn verify_guard_update(
    manifest: &SignedGuardManifest,
    downloaded_binary: &[u8],
    installed_seq: u64,
    expected_target: &str,
    pinned_roots: &TrustedRootKeySet,
    policy: GuardUpdatePolicy,
    local_probe_ok: Option<bool>,
) -> Result<UpdateVerdict, UpdateError> {
    if pinned_roots.threshold == 0 || pinned_roots.threshold > pinned_roots.keys.len() {
        return Err(UpdateError::InvalidRootKeySet);
    }

    // Reject newlines, NULs, and any ASCII control char across all canonical fields.
    if contains_control_or_newline(&manifest.guard_tag)
        || contains_control_or_newline(&manifest.git_commit)
        || contains_control_or_newline(&manifest.target_triple)
        || contains_control_or_newline(&manifest.binary_sha256)
        || contains_control_or_newline(&manifest.attestation_url)
        || contains_control_or_newline(&manifest.rekor_log_url)
    {
        return Err(UpdateError::InvalidMetadata);
    }

    if manifest.git_commit.len() != 40
        || !manifest.git_commit.bytes().all(|b| b.is_ascii_hexdigit())
        || manifest.binary_sha256.len() != 64
        || !manifest
            .binary_sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
        || !manifest.attestation_url.starts_with("https://")
        || !manifest.rekor_log_url.starts_with("https://")
    {
        return Err(UpdateError::InvalidMetadata);
    }

    if manifest.target_triple != expected_target {
        return Err(UpdateError::TargetMismatch {
            expected: expected_target.to_string(),
            actual: manifest.target_triple.clone(),
        });
    }

    if manifest.seq <= installed_seq {
        return Err(UpdateError::Rollback {
            candidate: manifest.seq,
            installed: installed_seq,
        });
    }

    // Verify at least `pinned_roots.threshold` distinct pinned external root keys signed canonical_bytes.
    let canonical = manifest.canonical_bytes();
    let mut verified_keys = HashSet::new();
    for entry in &manifest.root_signatures {
        if verified_keys.contains(&entry.key_id) {
            continue;
        }
        let Some(vk) = pinned_roots.keys.get(&entry.key_id) else {
            continue;
        };
        let Ok(der) = URL_SAFE_NO_PAD.decode(&entry.sig_der_b64) else {
            continue;
        };
        let Ok(sig) = Signature::from_der(&der) else {
            continue;
        };
        if vk.verify(&canonical, &sig).is_ok() {
            verified_keys.insert(entry.key_id.clone());
        }
    }
    if verified_keys.len() < pinned_roots.threshold {
        return Err(UpdateError::InsufficientRootSignatures {
            verified: verified_keys.len(),
            required: pinned_roots.threshold,
        });
    }

    let actual_sha = hex::encode(Sha256::digest(downloaded_binary));
    if actual_sha != manifest.binary_sha256.to_ascii_lowercase() {
        return Err(UpdateError::BinaryHashMismatch);
    }

    let checks = LocalUpdateChecks {
        root_signature_ok: true,
        verified_root_signers: verified_keys.len(),
        required_root_signers: pinned_roots.threshold,
        anti_rollback_ok: true,
        target_triple_ok: true,
        sha256_ok: true,
        local_probe_ok,
    };

    match policy {
        GuardUpdatePolicy::VerifiedAuto => Ok(UpdateVerdict::ReadyToApplyAuto {
            manifest: manifest.clone(),
            checks,
        }),
        GuardUpdatePolicy::ManualApproval => Ok(UpdateVerdict::AwaitingCustomerApproval {
            git_commit_url: manifest.git_commit_url(),
            attestation_url: manifest.attestation_url.clone(),
            rekor_log_url: manifest.rekor_log_url.clone(),
            manifest: manifest.clone(),
            checks,
        }),
    }
}
