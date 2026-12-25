//! Decoupled slow Guard update verifier (`guard-vX.Y.Z`) with external-root signature,
//! strict monotonic anti-rollback, and opt-in Manual Guard Update Approval carrying clickable
//! git commit and Cosign/SLSA/Rekor links (@alex approved scope `customer_approved_guard_updates`).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey, signature::Signer, signature::Verifier};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardUpdatePolicy {
    /// Convenient everyday updates: auto-apply ONLY after external root sig + anti-rollback + SHA-256 pass.
    VerifiedAuto,
    /// Strict customer-approved updates: show git commit + Rekor attestation links + local checks and wait for user Approve.
    ManualApproval,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum UpdateError {
    #[error("update rollback refused: candidate seq {candidate} <= installed seq {installed}")]
    Rollback { candidate: u64, installed: u64 },
    #[error("external root signature invalid")]
    InvalidRootSignature,
    #[error("binary sha256 mismatch")]
    BinaryHashMismatch,
    #[error("invalid git commit hash or attestation URL")]
    InvalidMetadata,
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
    pub root_signature_der_b64: String,
}

impl SignedGuardManifest {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        format!(
            "steery.guard.release.v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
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

    pub fn sign(&mut self, root_key: &SigningKey) {
        let sig: Signature = root_key.sign(&self.canonical_bytes());
        self.root_signature_der_b64 = URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes());
    }

    pub fn git_commit_url(&self) -> String {
        format!(
            "https://github.com/steery-dev/steery-guard/commit/{}",
            self.git_commit
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalUpdateChecks {
    pub root_signature_ok: bool,
    pub anti_rollback_ok: bool,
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
    pinned_external_root: &VerifyingKey,
    policy: GuardUpdatePolicy,
    local_probe_ok: Option<bool>,
) -> Result<UpdateVerdict, UpdateError> {
    if manifest.git_commit.len() != 40
        || !manifest.git_commit.bytes().all(|b| b.is_ascii_hexdigit())
        || !manifest.attestation_url.starts_with("https://")
        || !manifest.rekor_log_url.starts_with("https://")
    {
        return Err(UpdateError::InvalidMetadata);
    }
    if manifest.seq <= installed_seq {
        return Err(UpdateError::Rollback {
            candidate: manifest.seq,
            installed: installed_seq,
        });
    }
    let der = URL_SAFE_NO_PAD
        .decode(&manifest.root_signature_der_b64)
        .map_err(|_| UpdateError::InvalidRootSignature)?;
    let sig = Signature::from_der(&der).map_err(|_| UpdateError::InvalidRootSignature)?;
    pinned_external_root
        .verify(&manifest.canonical_bytes(), &sig)
        .map_err(|_| UpdateError::InvalidRootSignature)?;

    let actual_sha = hex::encode(Sha256::digest(downloaded_binary));
    if actual_sha != manifest.binary_sha256 {
        return Err(UpdateError::BinaryHashMismatch);
    }

    let checks = LocalUpdateChecks {
        root_signature_ok: true,
        anti_rollback_ok: true,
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
