//! Zero-cycle `trust_chain` verifier with explicit `self_built_device` enrollment class
//! (closing Opus Flaw #11 & #14).

use std::collections::{HashMap, HashSet};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey, signature::Signer, signature::Verifier};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const CHAIN_VERSION: u8 = 1;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ChainError {
    #[error("empty trust chain")]
    Empty,
    #[error("unsupported chain version {0}; update Steery Guard")]
    UnsupportedVersion(u8),
    #[error("genesis mismatch against pinned workspace fingerprint")]
    GenesisMismatch,
    #[error("chain rollback: pinned head missing from served chain")]
    RollbackDetected,
    #[error("broken chain_head hash link at index {0}")]
    BrokenHashLink(usize),
    #[error("invalid signature or proof of possession")]
    InvalidSignature,
    #[error("signer is not a live member-level key")]
    UntrustedSigner,
    #[error("self_built_device class is disabled by workspace policy")]
    SelfBuiltDisabled,
    #[error("duplicate or retired member/key id")]
    DuplicateOrRetired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceClass {
    /// Apple-notarized Steery official build (or hardware-attested iPhone).
    OfficialHardware,
    /// Customer self-built Public Guard enrolled via 1 signed Go from an existing live device.
    SelfBuiltDevice,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyLevel {
    Machine,
    Member,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ChainEntryBody {
    Genesis {
        workspace_id: Uuid,
        creator: Uuid,
        key_id: String,
        public_key_sec1_b64: String,
        allow_self_built_devices: bool,
    },
    DeviceAdded {
        member: Uuid,
        key_id: String,
        public_key_sec1_b64: String,
        level: KeyLevel,
        class: DeviceClass,
    },
    DeviceRemoved {
        member: Uuid,
        key_id: String,
    },
    SetSelfBuiltPolicy {
        allow_self_built_devices: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainSignature {
    pub key_id: String,
    pub sig_der_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainEntry {
    pub v: u8,
    pub prev_head: String,
    pub body: ChainEntryBody,
    pub signatures: Vec<ChainSignature>,
}

impl ChainEntry {
    pub fn canonical_body_bytes(&self) -> Vec<u8> {
        // Stable JSON serialization of tag+fields for deterministic hashing/signing.
        serde_json::to_vec(&(&self.v, &self.prev_head, &self.body))
            .expect("chain entry serializes")
    }

    pub fn entry_hash(&self) -> String {
        hex::encode(Sha256::digest(self.canonical_body_bytes()))
    }

    pub fn sign_for_key(&self, key_id: &str, signing_key: &SigningKey) -> ChainSignature {
        let mut msg = format!("steery.chain.v{}\n{}\n", self.v, key_id).into_bytes();
        msg.extend_from_slice(&self.canonical_body_bytes());
        let sig: Signature = signing_key.sign(&msg);
        ChainSignature {
            key_id: key_id.to_string(),
            sig_der_b64: URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes()),
        }
    }

    fn verify_sig(&self, sig: &ChainSignature, vk: &VerifyingKey) -> Result<(), ChainError> {
        let mut msg = format!("steery.chain.v{}\n{}\n", self.v, sig.key_id).into_bytes();
        msg.extend_from_slice(&self.canonical_body_bytes());
        let der = URL_SAFE_NO_PAD
            .decode(&sig.sig_der_b64)
            .map_err(|_| ChainError::InvalidSignature)?;
        let parsed = Signature::from_der(&der).map_err(|_| ChainError::InvalidSignature)?;
        vk.verify(&msg, &parsed)
            .map_err(|_| ChainError::InvalidSignature)
    }
}

#[derive(Debug, Clone)]
pub struct LiveDeviceKey {
    pub member: Uuid,
    pub key_id: String,
    pub verifying_key: VerifyingKey,
    pub level: KeyLevel,
    pub class: DeviceClass,
}

#[derive(Debug, Clone)]
pub struct VerifiedChain {
    pub workspace_id: Uuid,
    pub genesis_hash: String,
    pub head_hash: String,
    pub allow_self_built_devices: bool,
    pub live_keys: HashMap<String, LiveDeviceKey>,
}

fn decode_verifying_key(b64: &str) -> Result<VerifyingKey, ChainError> {
    let raw = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|_| ChainError::InvalidSignature)?;
    VerifyingKey::from_sec1_bytes(&raw).map_err(|_| ChainError::InvalidSignature)
}

impl VerifiedChain {
    pub fn verify(
        entries: &[ChainEntry],
        pinned_genesis: Option<&str>,
        pinned_head: Option<&str>,
    ) -> Result<Self, ChainError> {
        if entries.is_empty() {
            return Err(ChainError::Empty);
        }
        let mut workspace_id = Uuid::nil();
        let mut genesis_hash = String::new();
        let mut prev_hash = String::new();
        let mut allow_self_built = false;
        let mut live_keys: HashMap<String, LiveDeviceKey> = HashMap::new();
        let mut retired_keys: HashSet<String> = HashSet::new();
        let mut saw_pinned_head = pinned_head.is_none();

        for (idx, entry) in entries.iter().enumerate() {
            if entry.v != CHAIN_VERSION {
                return Err(ChainError::UnsupportedVersion(entry.v));
            }
            if entry.prev_head != prev_hash {
                return Err(ChainError::BrokenHashLink(idx));
            }
            let h = entry.entry_hash();

            match &entry.body {
                ChainEntryBody::Genesis {
                    workspace_id: ws,
                    creator,
                    key_id,
                    public_key_sec1_b64,
                    allow_self_built_devices,
                } => {
                    if idx != 0 {
                        return Err(ChainError::GenesisMismatch);
                    }
                    let vk = decode_verifying_key(public_key_sec1_b64)?;
                    let sig = entry
                        .signatures
                        .iter()
                        .find(|s| s.key_id == *key_id)
                        .ok_or(ChainError::InvalidSignature)?;
                    entry.verify_sig(sig, &vk)?;
                    workspace_id = *ws;
                    genesis_hash = h.clone();
                    if let Some(pin) = pinned_genesis
                        && pin != genesis_hash
                    {
                        return Err(ChainError::GenesisMismatch);
                    }
                    allow_self_built = *allow_self_built_devices;
                    live_keys.insert(
                        key_id.clone(),
                        LiveDeviceKey {
                            member: *creator,
                            key_id: key_id.clone(),
                            verifying_key: vk,
                            level: KeyLevel::Member,
                            class: DeviceClass::OfficialHardware,
                        },
                    );
                }
                ChainEntryBody::DeviceAdded {
                    member,
                    key_id,
                    public_key_sec1_b64,
                    level,
                    class,
                } => {
                    if live_keys.contains_key(key_id) || retired_keys.contains(key_id) {
                        return Err(ChainError::DuplicateOrRetired);
                    }
                    if *class == DeviceClass::SelfBuiltDevice && !allow_self_built {
                        return Err(ChainError::SelfBuiltDisabled);
                    }
                    // Proof of possession from the new key itself.
                    let new_vk = decode_verifying_key(public_key_sec1_b64)?;
                    let pop_sig = entry
                        .signatures
                        .iter()
                        .find(|s| s.key_id == *key_id)
                        .ok_or(ChainError::InvalidSignature)?;
                    entry.verify_sig(pop_sig, &new_vk)?;

                    // Plus 1 hard Member-level signature from an already-live device.
                    let approver_ok = entry.signatures.iter().any(|s| {
                        s.key_id != *key_id
                            && live_keys.get(&s.key_id).is_some_and(|k| {
                                k.level == KeyLevel::Member
                                    && entry.verify_sig(s, &k.verifying_key).is_ok()
                            })
                    });
                    if !approver_ok {
                        return Err(ChainError::UntrustedSigner);
                    }
                    live_keys.insert(
                        key_id.clone(),
                        LiveDeviceKey {
                            member: *member,
                            key_id: key_id.clone(),
                            verifying_key: new_vk,
                            level: *level,
                            class: *class,
                        },
                    );
                }
                ChainEntryBody::DeviceRemoved { key_id, .. } => {
                    let approver_ok = entry.signatures.iter().any(|s| {
                        live_keys.get(&s.key_id).is_some_and(|k| {
                            k.level == KeyLevel::Member
                                && entry.verify_sig(s, &k.verifying_key).is_ok()
                        })
                    });
                    if !approver_ok {
                        return Err(ChainError::UntrustedSigner);
                    }
                    live_keys.remove(key_id);
                    retired_keys.insert(key_id.clone());
                }
                ChainEntryBody::SetSelfBuiltPolicy {
                    allow_self_built_devices,
                } => {
                    let approver_ok = entry.signatures.iter().any(|s| {
                        live_keys.get(&s.key_id).is_some_and(|k| {
                            k.level == KeyLevel::Member
                                && entry.verify_sig(s, &k.verifying_key).is_ok()
                        })
                    });
                    if !approver_ok {
                        return Err(ChainError::UntrustedSigner);
                    }
                    allow_self_built = *allow_self_built_devices;
                }
            }

            if pinned_head == Some(h.as_str()) {
                saw_pinned_head = true;
            }
            prev_hash = h;
        }

        if !saw_pinned_head {
            return Err(ChainError::RollbackDetected);
        }
        Ok(Self {
            workspace_id,
            genesis_hash,
            head_hash: prev_hash,
            allow_self_built_devices: allow_self_built,
            live_keys,
        })
    }
}
