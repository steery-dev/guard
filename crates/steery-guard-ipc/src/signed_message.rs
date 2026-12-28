//! `SignedMemberMessage` ("sent from a member's trusted device") and single-use,
//! destination-bound `WordsHandleStore`.

use std::collections::{HashMap, HashSet};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey, signature::Signer, signature::Verifier};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::HarnessId;

pub const SIGNED_MESSAGE_VERSION: u8 = 1;
pub const MAX_FUTURE_SKEW_SECS: u64 = 120;
pub const DEFAULT_WORDS_HANDLE_TTL_SECS: u64 = 300;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SignedMessageError {
    #[error("unsupported signed message version {0}")]
    UnsupportedVersion(u8),
    #[error("body sha256 mismatch")]
    BodyHashMismatch,
    #[error("message expired at {expires_at} (now {now})")]
    Expired { expires_at: u64, now: u64 },
    #[error("message expiry too far in the future")]
    ExcessiveLifetime,
    #[error("replay nonce already seen")]
    ReplayNonce,
    #[error("invalid nonce or chain_head format")]
    InvalidFieldFormat,
    #[error("invalid ECDSA signature encoding or verification failed")]
    InvalidSignature,
    #[error("words_handle unknown, expired, already consumed, or destination mismatch")]
    InvalidWordsHandle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum MessageDestination {
    Session(Uuid),
    New,
    Workspace,
}

impl MessageDestination {
    fn canonical_str(self) -> String {
        match self {
            Self::Session(id) => format!("session:{id}"),
            Self::New => "new:".to_string(),
            Self::Workspace => "workspace:".to_string(),
        }
    }
}

/// Cryptographic proof that a member message / throw was sent from a trusted device on the
/// workspace `trust_chain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SignedMemberMessage {
    pub v: u8,
    pub author: Uuid,
    pub workspace_id: Uuid,
    pub destination: MessageDestination,
    pub body_sha256: String,
    pub nonce: String,
    pub expires_at_unix: u64,
    pub chain_head: String,
    pub signature: String,
}

impl SignedMemberMessage {
    pub fn sha256_hex(body: &[u8]) -> String {
        hex::encode(Sha256::digest(body))
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, SignedMessageError> {
        if self.v != SIGNED_MESSAGE_VERSION {
            return Err(SignedMessageError::UnsupportedVersion(self.v));
        }
        if self.body_sha256.len() != 64
            || !self
                .body_sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            || self.chain_head.len() != 64
            || !self
                .chain_head
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            || self.nonce.len() != 32
            || !self
                .nonce
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(SignedMessageError::InvalidFieldFormat);
        }
        let s = format!(
            "steery.msg.v{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
            self.v,
            self.author,
            self.workspace_id,
            self.destination.canonical_str(),
            self.body_sha256,
            self.nonce,
            self.expires_at_unix,
            self.chain_head
        );
        Ok(s.into_bytes())
    }

    pub fn sign(
        signing_key: &SigningKey,
        author: Uuid,
        workspace_id: Uuid,
        destination: MessageDestination,
        body: &[u8],
        nonce_hex_32: String,
        expires_at_unix: u64,
        chain_head_hex_64: String,
    ) -> Result<Self, SignedMessageError> {
        let mut msg = Self {
            v: SIGNED_MESSAGE_VERSION,
            author,
            workspace_id,
            destination,
            body_sha256: Self::sha256_hex(body),
            nonce: nonce_hex_32,
            expires_at_unix,
            chain_head: chain_head_hex_64,
            signature: String::new(),
        };
        let bytes = msg.canonical_bytes()?;
        let sig: Signature = signing_key.sign(&bytes);
        msg.signature = URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes());
        Ok(msg)
    }

    pub fn verify(
        &self,
        verifying_key: &VerifyingKey,
        body: &[u8],
        now_unix: u64,
        seen_nonces: &mut HashSet<String>,
    ) -> Result<(), SignedMessageError> {
        if self.v != SIGNED_MESSAGE_VERSION {
            return Err(SignedMessageError::UnsupportedVersion(self.v));
        }
        if now_unix > self.expires_at_unix {
            return Err(SignedMessageError::Expired {
                expires_at: self.expires_at_unix,
                now: now_unix,
            });
        }
        if self.expires_at_unix > now_unix.saturating_add(86_400 + MAX_FUTURE_SKEW_SECS) {
            return Err(SignedMessageError::ExcessiveLifetime);
        }
        if Self::sha256_hex(body) != self.body_sha256 {
            return Err(SignedMessageError::BodyHashMismatch);
        }
        let canonical = self.canonical_bytes()?;
        let der = URL_SAFE_NO_PAD
            .decode(&self.signature)
            .map_err(|_| SignedMessageError::InvalidSignature)?;
        let sig = Signature::from_der(&der).map_err(|_| SignedMessageError::InvalidSignature)?;
        verifying_key
            .verify(&canonical, &sig)
            .map_err(|_| SignedMessageError::InvalidSignature)?;
        if !seen_nonces.insert(self.nonce.clone()) {
            return Err(SignedMessageError::ReplayNonce);
        }
        Ok(())
    }
}

/// Exact destination binding enforced when consuming a single-use `words_handle`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WordsBinding {
    pub workspace_id: Uuid,
    pub session_id: Option<Uuid>,
    pub harness: HarnessId,
    pub folder_id: Uuid,
}

#[derive(Debug, Clone)]
struct BoundWords {
    author: Uuid,
    words: String,
    binding: WordsBinding,
    expires_at_unix: u64,
}

/// Guard RAM store of single-use, TTL-bounded, destination-bound verified human words.
#[derive(Debug, Default)]
pub struct WordsHandleStore {
    entries: HashMap<Uuid, BoundWords>,
}

impl WordsHandleStore {
    pub fn mint(
        &mut self,
        author: Uuid,
        words: String,
        binding: WordsBinding,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Uuid {
        let handle = Uuid::now_v7();
        let ttl = if ttl_secs == 0 {
            DEFAULT_WORDS_HANDLE_TTL_SECS
        } else {
            ttl_secs
        };
        self.entries.insert(
            handle,
            BoundWords {
                author,
                words,
                binding,
                expires_at_unix: now_unix.saturating_add(ttl),
            },
        );
        handle
    }

    /// Consumes `handle` exactly once, requiring exact destination binding and non-expiry.
    pub fn consume(
        &mut self,
        handle: Uuid,
        expected_binding: WordsBinding,
        now_unix: u64,
    ) -> Result<(Uuid, String), SignedMessageError> {
        let Some(entry) = self.entries.remove(&handle) else {
            return Err(SignedMessageError::InvalidWordsHandle);
        };
        if now_unix > entry.expires_at_unix || entry.binding != expected_binding {
            return Err(SignedMessageError::InvalidWordsHandle);
        }
        Ok((entry.author, entry.words))
    }

    pub fn prune_expired(&mut self, now_unix: u64) {
        self.entries.retain(|_, v| now_unix <= v.expires_at_unix);
    }
}
