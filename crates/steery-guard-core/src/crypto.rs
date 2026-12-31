//! Canonical `steery:zk:v2` `TrustEnvelope` AEAD crypto (backed by [`steery_trust_core::envelope`])
//! and fail-closed default unknown-field sealing for Public Guard egress.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use steery_guard_ipc::policy::{PlainFieldError, validate_allowed_plain_field};
use steery_trust_core::Timestamp;
use thiserror::Error;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

pub use steery_trust_core::envelope::{
    EncryptionSpec, KeyLayer, TRUST_ENVELOPE_V2, TrustEnvelope, ZK_DATA_SALT, ZK_LOG_PREFIX,
    ZK_RESOURCE_MARKER, combine_layer_keys, derive_data_key, open_multi_layer, seal_multi_layer,
};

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
    #[error("invalid base64 or envelope encoding")]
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
        derive_data_key(&self.0, workspace_id, epoch).map_err(|_| CryptoError::Hkdf)
    }
}

/// Seal `plaintext` bytes into a canonical `steery:zk:v2` [`TrustEnvelope`] bound to
/// `(workspace_id, epoch, kind)` under the workspace `DATA_K(e)` key layer.
pub fn seal_workspace_envelope(
    root: &RootKey,
    workspace_id: Uuid,
    epoch: u64,
    chain_head: &str,
    kind: &str,
    plaintext: &[u8],
) -> Result<TrustEnvelope<serde_json::Value>, CryptoError> {
    let data_key = root.derive_data_key(workspace_id, epoch)?;
    let (spec, ciphertext) = seal_multi_layer(
        workspace_id,
        kind,
        vec![KeyLayer::WorkspaceMls { epoch }],
        &[*data_key],
        plaintext,
    )
    .map_err(|_| CryptoError::Aead)?;
    Ok(TrustEnvelope {
        v: TRUST_ENVELOPE_V2,
        kind: kind.to_string(),
        workspace: workspace_id,
        chain_head: chain_head.to_string(),
        at: Timestamp::now(),
        id: Uuid::now_v7(),
        encryption: Some(spec),
        ciphertext: Some(ciphertext),
        body: None,
    })
}

/// Verify metadata and decrypt a canonical `steery:zk:v2` [`TrustEnvelope`] sealed under
/// `KeyLayer::WorkspaceMls { epoch }` into a [`Zeroizing`] plaintext buffer.
pub fn open_workspace_envelope<T>(
    envelope: &TrustEnvelope<T>,
    root: &RootKey,
    expected_workspace_id: Uuid,
    expected_epoch: u64,
    expected_kind: &str,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if envelope.v != TRUST_ENVELOPE_V2
        || envelope.workspace != expected_workspace_id
        || envelope.kind != expected_kind
        || envelope.body.is_some()
    {
        return Err(CryptoError::Aead);
    }
    let Some(spec) = envelope.encryption.as_ref() else {
        return Err(CryptoError::Aead);
    };
    if spec.layers.as_slice()
        != [KeyLayer::WorkspaceMls {
            epoch: expected_epoch,
        }]
    {
        return Err(CryptoError::Aead);
    }
    let Some(ciphertext) = envelope.ciphertext.as_deref() else {
        return Err(CryptoError::Aead);
    };
    let data_key = root.derive_data_key(expected_workspace_id, expected_epoch)?;
    open_multi_layer(
        expected_workspace_id,
        expected_kind,
        spec,
        &[*data_key],
        ciphertext,
    )
    .map_err(|_| CryptoError::Aead)
}

/// Encode `plaintext` UTF-8 text as a canonical `steery:zk:v2:<base64url>` string envelope.
pub fn seal_workspace_text(
    root: &RootKey,
    workspace_id: Uuid,
    epoch: u64,
    chain_head: &str,
    kind: &str,
    plaintext: &str,
) -> Result<String, CryptoError> {
    let env = seal_workspace_envelope(
        root,
        workspace_id,
        epoch,
        chain_head,
        kind,
        plaintext.as_bytes(),
    )?;
    let encoded = serde_json::to_vec(&env)?;
    Ok(format!(
        "{ZK_LOG_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(encoded)
    ))
}

/// Decode and authenticate a canonical `steery:zk:v2:<base64url>` string envelope.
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
    let env: TrustEnvelope<serde_json::Value> = serde_json::from_slice(&raw)?;
    let bytes = open_workspace_envelope(
        &env,
        root,
        expected_workspace_id,
        expected_epoch,
        expected_kind,
    )?;
    String::from_utf8(bytes.to_vec())
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Encoding)
}

/// Fail-closed default field sealer:
/// - Total object keys MUST NOT exceed `MAX_SEALED_OBJECT_KEYS`.
/// - Every key MUST satisfy `validate_field_key` (`1..=64`-byte ASCII `[A-Za-z0-9_.-]`) so
///   neither wire object keys nor `TrustEnvelope.kind` can carry arbitrary plaintext.
/// - Every key listed in `allowed_plain_fields` MUST satisfy `validate_allowed_plain_field`
///   (bounded scalar <= 256 B or flat string array <= 32 items <= 128 B, no nested objects).
/// - Every other key is encrypted as a canonical `steery:zk:v2` `TrustEnvelope` under `root`
///   before egress.
pub fn seal_unknown_fields_default(
    arguments: &mut serde_json::Map<String, serde_json::Value>,
    allowed_plain_fields: &[&str],
    root: &RootKey,
    workspace_id: Uuid,
    epoch: u64,
    chain_head: &str,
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
        let raw = Zeroizing::new(serde_json::to_vec(v)?);
        let kind = format!("guard_field:{op_label}:{k}");
        let env = seal_workspace_envelope(root, workspace_id, epoch, chain_head, &kind, &raw)?;
        *v = serde_json::json!({
            ZK_RESOURCE_MARKER: TRUST_ENVELOPE_V2,
            "envelope": env
        });
        sealed_count += 1;
    }
    Ok(sealed_count)
}
