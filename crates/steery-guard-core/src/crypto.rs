//! Self-contained HKDF-SHA256 + AES-256-GCM envelope crypto and default unknown-field sealing.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use steery_guard_ipc::policy::{PlainFieldError, validate_allowed_plain_field};
use thiserror::Error;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

const DATA_SALT: &[u8] = b"steery.data.salt.v1";
const ENVELOPE_SALT_V2: &[u8] = b"steery.envelope.salt.v2";

/// Compact prefix marking an encrypted `TrustEnvelope` v2 string payload.
pub const ZK_LOG_PREFIX: &str = "steery:zk:v2:";

/// Maximum UTF-8 byte length of any JSON object key passing through Guard field sealing.
pub const MAX_SEALED_FIELD_KEY_BYTES: usize = 64;

/// Maximum number of top-level keys permitted in an object sealed by `seal_unknown_fields_default`
/// or verified by `prepare_card_answer_egress`.
pub const MAX_SEALED_OBJECT_KEYS: usize = 64;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("HKDF expansion failed")]
    Hkdf,
    #[error("AEAD seal or open failed")]
    Aead,
    #[error("invalid base64 or nonce length")]
    Encoding,
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("allowlisted plain field violation: {0}")]
    PlainFieldViolation(#[from] PlainFieldError),
    #[error(
        "sealed field key must be a 1..={MAX_SEALED_FIELD_KEY_BYTES}-byte ASCII identifier [A-Za-z0-9_.-] (got {len} bytes)"
    )]
    InvalidFieldKey { len: usize },
    #[error("sealed object exceeds {max}-key cap ({actual} keys)")]
    TooManyFields { actual: usize, max: usize },
}

/// Validates that a JSON object key is a bounded ASCII identifier (`1..=64` bytes,
/// `[A-Za-z0-9_.-]`, rejecting `.` and `..` as well as whitespace, control characters,
/// delimiter characters, and unbounded plaintext).
pub fn validate_field_key(key: &str) -> Result<(), CryptoError> {
    if key.is_empty()
        || key.len() > MAX_SEALED_FIELD_KEY_BYTES
        || key == "."
        || key == ".."
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(CryptoError::InvalidFieldKey { len: key.len() });
    }
    Ok(())
}

/// 32-byte workspace or member root key zeroized on drop.
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct RootKey([u8; 32]);

impl RootKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn derive_data_key(
        &self,
        workspace_id: Uuid,
        epoch: u64,
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let hk = Hkdf::<Sha256>::new(Some(DATA_SALT), &self.0);
        let info = format!("data\n{workspace_id}\n{epoch}");
        let mut out = Zeroizing::new([0u8; 32]);
        hk.expand(info.as_bytes(), out.as_mut())
            .map_err(|_| CryptoError::Hkdf)?;
        Ok(out)
    }
}

/// Compact authenticated ciphertext envelope matching `TrustEnvelope` v2 semantics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardEnvelope {
    pub v: u8,
    pub workspace_id: Uuid,
    pub epoch: u64,
    pub kind: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

impl GuardEnvelope {
    pub fn seal(
        root: &RootKey,
        workspace_id: Uuid,
        epoch: u64,
        kind: &str,
        plaintext: &[u8],
    ) -> Result<Self, CryptoError> {
        let key = root.derive_data_key(workspace_id, epoch)?;
        let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| CryptoError::Aead)?;
        let mut nonce_bytes = [0u8; 12];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let aad = format!("steery.guard.v2\n{workspace_id}\n{epoch}\n{kind}");
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| CryptoError::Aead)?;
        Ok(Self {
            v: 2,
            workspace_id,
            epoch,
            kind: kind.to_string(),
            nonce_b64: URL_SAFE_NO_PAD.encode(nonce_bytes),
            ciphertext_b64: URL_SAFE_NO_PAD.encode(ct),
        })
    }

    pub fn open(&self, root: &RootKey, expected_kind: &str) -> Result<Vec<u8>, CryptoError> {
        if self.v != 2 || self.kind != expected_kind {
            return Err(CryptoError::Aead);
        }
        let key = root.derive_data_key(self.workspace_id, self.epoch)?;
        let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| CryptoError::Aead)?;
        let nonce_vec = URL_SAFE_NO_PAD
            .decode(&self.nonce_b64)
            .map_err(|_| CryptoError::Encoding)?;
        if nonce_vec.len() != 12 {
            return Err(CryptoError::Encoding);
        }
        let ct = URL_SAFE_NO_PAD
            .decode(&self.ciphertext_b64)
            .map_err(|_| CryptoError::Encoding)?;
        let aad = format!(
            "steery.guard.v2\n{}\n{}\n{}",
            self.workspace_id, self.epoch, self.kind
        );
        cipher
            .decrypt(
                Nonce::from_slice(&nonce_vec),
                Payload {
                    msg: &ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| CryptoError::Aead)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ZkKeyLayerV2 {
    WorkspaceMls { epoch: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ZkEncryptionSpecV2 {
    layers: Vec<ZkKeyLayerV2>,
    wrapped_dek: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ZkTrustEnvelopeV2 {
    v: u8,
    kind: String,
    workspace: Uuid,
    #[serde(default)]
    chain_head: String,
    #[serde(default)]
    at: String,
    id: Uuid,
    #[serde(default)]
    encryption: Option<ZkEncryptionSpecV2>,
    #[serde(default)]
    ciphertext: Option<String>,
    #[serde(default)]
    body: Option<serde_json::Value>,
}

fn derive_v2_kek(
    workspace: Uuid,
    kind: &str,
    data_key: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let info = format!(
        "steery.trust.envelope.v2.kek\n{}\n{kind}\n",
        workspace.hyphenated()
    );
    let hk = Hkdf::<Sha256>::new(Some(ENVELOPE_SALT_V2), data_key);
    let mut kek = Zeroizing::new([0u8; 32]);
    hk.expand(info.as_bytes(), kek.as_mut())
        .map_err(|_| CryptoError::Hkdf)?;
    Ok(kek)
}

fn aead_v2_seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<String, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::Aead)?;
    let mut nonce_bytes = [0u8; 12];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Aead)?;
    let mut blob = Vec::with_capacity(12 + ct.len());
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ct);
    Ok(URL_SAFE_NO_PAD.encode(blob))
}

fn aead_v2_open(
    key: &[u8; 32],
    aad: &[u8],
    encoded: &str,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let blob = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| CryptoError::Encoding)?;
    if blob.len() < 12 + 16 {
        return Err(CryptoError::Encoding);
    }
    let (nonce, ct) = blob.split_at(12);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::Aead)?;
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Aead)
}

/// Encode `plaintext` UTF-8 text as a canonical `steery:zk:v2:<base64url>` string envelope
/// matching `steery_trust_core::envelope` (`KeyLayer::WorkspaceMls { epoch }`).
pub fn seal_workspace_text(
    root: &RootKey,
    workspace_id: Uuid,
    epoch: u64,
    chain_head: &str,
    kind: &str,
    plaintext: &str,
) -> Result<String, CryptoError> {
    let data_key = root.derive_data_key(workspace_id, epoch)?;
    let kek = derive_v2_kek(workspace_id, kind, &data_key)?;
    let mut dek = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(dek.as_mut());
    let wrapped_dek = aead_v2_seal(&kek, b"steery.envelope.v2.dek", dek.as_ref())?;
    let ct_aad = format!(
        "steery.trust.envelope.v2.ct\n{}\n{kind}\n1",
        workspace_id.hyphenated()
    );
    let ciphertext = aead_v2_seal(&dek, ct_aad.as_bytes(), plaintext.as_bytes())?;
    let env = ZkTrustEnvelopeV2 {
        v: 2,
        kind: kind.to_owned(),
        workspace: workspace_id,
        chain_head: chain_head.to_owned(),
        at: "2026-01-01T00:00:00Z".to_owned(),
        id: Uuid::now_v7(),
        encryption: Some(ZkEncryptionSpecV2 {
            layers: vec![ZkKeyLayerV2::WorkspaceMls { epoch }],
            wrapped_dek,
        }),
        ciphertext: Some(ciphertext),
        body: None,
    };
    let encoded = serde_json::to_vec(&env)?;
    Ok(format!(
        "{ZK_LOG_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(encoded)
    ))
}

/// Decode and authenticate a canonical single-layer `workspace_mls` `steery:zk:v2:<base64url>`
/// string envelope bound strictly to `(expected_workspace_id, expected_epoch, expected_kind)`.
pub fn open_workspace_text(
    text: &str,
    root: &RootKey,
    expected_workspace_id: Uuid,
    expected_epoch: u64,
    expected_kind: &str,
) -> Result<Zeroizing<String>, CryptoError> {
    let b64 = text
        .strip_prefix(ZK_LOG_PREFIX)
        .ok_or(CryptoError::Encoding)?;
    let raw = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|_| CryptoError::Encoding)?;
    let env: ZkTrustEnvelopeV2 = serde_json::from_slice(&raw)?;
    if env.v != 2
        || env.workspace != expected_workspace_id
        || env.kind != expected_kind
        || env.body.is_some()
    {
        return Err(CryptoError::Aead);
    }
    let Some(spec) = env.encryption.as_ref() else {
        return Err(CryptoError::Aead);
    };
    if spec.layers.as_slice()
        != [ZkKeyLayerV2::WorkspaceMls {
            epoch: expected_epoch,
        }]
    {
        return Err(CryptoError::Aead);
    }
    let Some(ciphertext) = env.ciphertext.as_deref() else {
        return Err(CryptoError::Aead);
    };
    let data_key = root.derive_data_key(expected_workspace_id, expected_epoch)?;
    let kek = derive_v2_kek(expected_workspace_id, expected_kind, &data_key)?;
    let dek_vec = aead_v2_open(&kek, b"steery.envelope.v2.dek", &spec.wrapped_dek)?;
    if dek_vec.len() != 32 {
        return Err(CryptoError::Aead);
    }
    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&dek_vec);
    let ct_aad = format!(
        "steery.trust.envelope.v2.ct\n{}\n{expected_kind}\n1",
        expected_workspace_id.hyphenated()
    );
    let bytes = aead_v2_open(&dek, ct_aad.as_bytes(), ciphertext)?;
    String::from_utf8(bytes.to_vec())
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Encoding)
}

/// Fail-closed default field sealer:
/// - Total object keys MUST NOT exceed `MAX_SEALED_OBJECT_KEYS`.
/// - Every key MUST satisfy `validate_field_key` (`1..=64`-byte ASCII `[A-Za-z0-9_.-]`) so
///   neither wire object keys nor `GuardEnvelope.kind` can carry arbitrary plaintext.
/// - Every key listed in `allowed_plain_fields` MUST satisfy `validate_allowed_plain_field`
///   (bounded scalar <= 256 B or flat string array <= 32 items <= 128 B, no nested objects).
/// - Every other key is encrypted under `root` before egress.
pub fn seal_unknown_fields_default(
    arguments: &mut serde_json::Map<String, serde_json::Value>,
    allowed_plain_fields: &[&str],
    root: &RootKey,
    workspace_id: Uuid,
    epoch: u64,
    op_label: &str,
) -> Result<usize, CryptoError> {
    if arguments.len() > MAX_SEALED_OBJECT_KEYS {
        return Err(CryptoError::TooManyFields {
            actual: arguments.len(),
            max: MAX_SEALED_OBJECT_KEYS,
        });
    }
    // Validate every key name and allowlisted plain field first so failures leave arguments untouched.
    for (k, v) in arguments.iter() {
        validate_field_key(k)?;
        if allowed_plain_fields.contains(&k.as_str()) {
            validate_allowed_plain_field(k, v)?;
        }
    }
    let mut sealed_count = 0usize;
    for (k, v) in arguments.iter_mut() {
        if allowed_plain_fields.contains(&k.as_str()) {
            continue;
        }
        let raw = serde_json::to_vec(v)?;
        let kind = format!("guard_field:{op_label}:{k}");
        let env = GuardEnvelope::seal(root, workspace_id, epoch, &kind, &raw)?;
        *v = serde_json::json!({
            "$steery_zk": 2,
            "envelope": env
        });
        sealed_count += 1;
    }
    Ok(sealed_count)
}
