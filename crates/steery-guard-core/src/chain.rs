//! Canonical `steery.trust.v1` workspace `trust_chain` verification backed directly by
//! [`steery_trust_core::chain`] so Public Guard verifies the exact same signed chains as the
//! Steery server, CLI, Apple apps, and browser WebAssembly verifier.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::VerifyingKey;
use thiserror::Error;
use uuid::Uuid;

pub use steery_trust_core::Timestamp;
pub use steery_trust_core::chain::{
    Chain, ChainEntry, ChainError as CoreChainError, ChainFault, Device, Envelope, Key, Level,
    Signed, VERSION as CHAIN_VERSION,
};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ChainError {
    #[error("genesis workspace does not match expected workspace")]
    WorkspaceMismatch,
    #[error(transparent)]
    Core(#[from] CoreChainError),
}

#[derive(Debug, Clone)]
pub struct VerifiedChain {
    pub workspace_id: Uuid,
    pub genesis_hash: String,
    pub head_hash: String,
    pub chain: Chain,
}

impl VerifiedChain {
    /// Verifies a canonical `steery.trust.v1` `Envelope<ChainEntry>` slice against the expected
    /// workspace UUID and optional pinned genesis fingerprint and rollback-protection head hash.
    pub fn verify(
        entries: &[Envelope<ChainEntry>],
        expected_workspace_id: Uuid,
        pinned_genesis: Option<&str>,
        pinned_head: Option<&str>,
    ) -> Result<Self, ChainError> {
        let chain = Chain::verify(entries, pinned_genesis, pinned_head)?;
        if chain.workspace() != expected_workspace_id {
            return Err(ChainError::WorkspaceMismatch);
        }
        Ok(Self {
            workspace_id: chain.workspace(),
            genesis_hash: chain.fingerprint().to_owned(),
            head_hash: chain.head().to_owned(),
            chain,
        })
    }

    /// Count of currently live device keys on this verified workspace chain.
    pub fn live_key_count(&self) -> usize {
        self.chain.devices().count()
    }

    /// Look up the live trust level of a P-256 verifying key on this verified workspace chain.
    pub fn live_device_level(&self, verifying_key: &VerifyingKey) -> Option<Level> {
        let encoded = URL_SAFE_NO_PAD.encode(verifying_key.to_sec1_point(false).as_bytes());
        self.chain.device(&encoded).map(|device| device.level)
    }
}
