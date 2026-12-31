//! Canonical `steery:zk:v2` `TrustEnvelope` v2 AEAD primitives and HKDF key derivation
//! shared verbatim by server, CLI, and Public Guard.
//!
//! Each encrypted object specifies which key layers encrypt it (`encryption.layers`:
//! `workspace_mls`, `member_mls`, `machine_reader`, `touch_required`), combining one or more
//! layer keys to wrap a random per-object 256-bit DEK (`Zeroizing<[u8; 32]>`). Signatures travel
//! on [`crate::chain::Envelope`] (`steery.trust.v1`).

use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use p256::elliptic_curve::Generate as _;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::Timestamp;

/// Current version of [`TrustEnvelope`].
pub const TRUST_ENVELOPE_V2: u8 = 2;
/// Compact prefix marking an encrypted `TrustEnvelope` v2 string payload.
pub const ZK_LOG_PREFIX: &str = "steery:zk:v2:";
/// JSON object marker for an encrypted `TrustEnvelope` v2 structured value.
pub const ZK_RESOURCE_MARKER: &str = "$steery_zk";
/// HKDF salt for deriving per-epoch workspace `DATA_K(e)` from OpenMLS `WRK_e`.
pub const ZK_DATA_SALT: &[u8] = b"steery.data.salt.v1";
/// HKDF salt for deriving per-epoch member `MEM_K(m, e)` from OpenMLS `MRK_m`.
pub const ZK_MEMBER_SALT: &[u8] = b"steery.member.salt.v1";
/// HKDF salt for deriving machine-exclusive `MACH_K(d)` from a machine's local-only secret.
pub const ZK_MACHINE_SALT: &[u8] = b"steery.machine.salt.v1";
/// HKDF salt for deriving per-session volume key `FS_K(session, e)` from OpenMLS `WRK_e`.
pub const ZK_FS_SALT: &[u8] = b"steery.fs.salt.v1";
/// Associated-data prefix for P-256 ECDH-sealed versioned workspace/member key sync envelopes.
pub const ZK_SYNC_AAD_PREFIX: &str = "steery.zk.sync.v1";

/// One encryption key layer required to unwrap a `TrustEnvelope` v2 payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum KeyLayer {
    /// OpenMLS Workspace Key (`WRK_e`) at the named epoch.
    WorkspaceMls { epoch: u64 },
    /// OpenMLS Member Key (`MRK_m`) for `member` at the named epoch.
    MemberMls { member: Uuid, epoch: u64 },
    /// Machine hardware P-256 reader key (ECDH + HKDF-SHA256 + AES-256-GCM).
    MachineReader { machine: Uuid, reader: String },
    /// Hardware biometric unlock required by `owner` (optionally citing `card_id`).
    TouchRequired {
        owner: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        card_id: Option<Uuid>,
    },
}

/// Multi-layer encryption header on a `TrustEnvelope` v2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct EncryptionSpec {
    /// Ordered list of key layers combined to wrap the per-object 256-bit DEK.
    pub layers: Vec<KeyLayer>,
    /// Per-object 256-bit DEK wrapped under the combined layer key (`base64url(nonce || ct || tag)`).
    pub wrapped_dek: String,
}

/// Encryption-only v2 envelope carrying single- or multi-layer AEAD encryption.
/// Every cryptographic signature travels in [`crate::chain::Envelope`] (`steery.trust.v1`).
// Historical stored rows sealed by older clients may carry an empty `"signers": []` field, so
// serde tolerates ignored legacy keys while AEAD authenticates `(workspace, kind, layers, ct)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TrustEnvelope<T> {
    /// Envelope schema version (2).
    pub v: u8,
    /// Payload kind tag (for example `"secret_var"`).
    pub kind: String,
    /// Workspace id bound into associated data.
    pub workspace: Uuid,
    /// Workspace key chain head when this envelope was created.
    pub chain_head: String,
    /// Creation timestamp (RFC 3339).
    pub at: Timestamp,
    /// Unique envelope id.
    pub id: Uuid,
    /// Present when payload bytes are encrypted; absent for plaintext Tier-1 metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<EncryptionSpec>,
    /// Base64url `nonce || ciphertext || tag` encrypted with the per-object DEK.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ciphertext: Option<String>,
    /// Plaintext body (only populated when `encryption` is absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<T>,
}

/// Combine 1..N 32-byte layer keys into a single 256-bit KEK using HKDF-SHA256 over their
/// concatenation so multi-layer encryption (for example Workspace + Member) requires every layer
/// key to unwrap the DEK.
pub fn combine_layer_keys(
    workspace: Uuid,
    kind: &str,
    layer_keys: &[[u8; 32]],
) -> Result<Zeroizing<[u8; 32]>, String> {
    if layer_keys.is_empty() {
        return Err("at least one encryption layer key is required".to_owned());
    }
    let mut ikm = Zeroizing::new(Vec::with_capacity(layer_keys.len() * 32));
    for key in layer_keys {
        ikm.extend_from_slice(key);
    }
    let info = format!(
        "steery.trust.envelope.v2.kek\n{}\n{kind}\n",
        workspace.hyphenated()
    );
    let hk = Hkdf::<Sha256>::new(Some(b"steery.envelope.salt.v2"), &ikm);
    let mut kek = Zeroizing::new([0u8; 32]);
    hk.expand(info.as_bytes(), &mut *kek)
        .map_err(|_| "failed to derive multi-layer KEK".to_owned())?;
    Ok(kek)
}

/// Encrypt `plaintext` with a fresh random 256-bit DEK and wrap that DEK under `layer_keys`
/// (single or multi-layer), returning `(EncryptionSpec, ciphertext_b64)`.
pub fn seal_multi_layer(
    workspace: Uuid,
    kind: &str,
    layers: Vec<KeyLayer>,
    layer_keys: &[[u8; 32]],
    plaintext: &[u8],
) -> Result<(EncryptionSpec, String), String> {
    if layers.len() != layer_keys.len() {
        return Err("layer metadata count must match layer key count".to_owned());
    }
    let kek = combine_layer_keys(workspace, kind, layer_keys)?;
    let dek = Zeroizing::new(p256::SecretKey::generate().to_bytes());
    let mut dek_bytes = Zeroizing::new([0u8; 32]);
    dek_bytes.copy_from_slice(&dek[..32]);

    let aad = format!(
        "steery.trust.envelope.v2.ct\n{}\n{kind}\n{}",
        workspace.hyphenated(),
        layers.len()
    );
    let wrapped_dek = aead_seal(&kek, b"steery.envelope.v2.dek", &*dek_bytes)?;
    let ciphertext = aead_seal(&dek_bytes, aad.as_bytes(), plaintext)?;
    Ok((
        EncryptionSpec {
            layers,
            wrapped_dek,
        },
        ciphertext,
    ))
}

/// Deterministic variant of [`seal_multi_layer`] using caller-supplied DEK and nonces so
/// cross-language test vectors remain byte-identical across runs.
pub fn seal_multi_layer_deterministic(
    workspace: Uuid,
    kind: &str,
    layers: Vec<KeyLayer>,
    layer_keys: &[[u8; 32]],
    dek: [u8; 32],
    dek_nonce: [u8; 12],
    ct_nonce: [u8; 12],
    plaintext: &[u8],
) -> Result<(EncryptionSpec, String), String> {
    if layers.len() != layer_keys.len() {
        return Err("layer metadata count must match layer key count".to_owned());
    }
    let kek = combine_layer_keys(workspace, kind, layer_keys)?;
    let aad = format!(
        "steery.trust.envelope.v2.ct\n{}\n{kind}\n{}",
        workspace.hyphenated(),
        layers.len()
    );
    let wrapped_dek = aead_seal_with_nonce(&kek, dek_nonce, b"steery.envelope.v2.dek", &dek)?;
    let ciphertext = aead_seal_with_nonce(&dek, ct_nonce, aad.as_bytes(), plaintext)?;
    Ok((
        EncryptionSpec {
            layers,
            wrapped_dek,
        },
        ciphertext,
    ))
}

/// Unwrap the per-object DEK using `layer_keys` and decrypt `ciphertext` into a [`Zeroizing`]
/// RAM buffer.
pub fn open_multi_layer(
    workspace: Uuid,
    kind: &str,
    spec: &EncryptionSpec,
    layer_keys: &[[u8; 32]],
    ciphertext: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if spec.layers.len() != layer_keys.len() {
        return Err("layer key count does not match envelope encryption layers".to_owned());
    }
    let kek = combine_layer_keys(workspace, kind, layer_keys)?;
    let dek_vec = aead_open(&kek, b"steery.envelope.v2.dek", &spec.wrapped_dek)?;
    if dek_vec.len() != 32 {
        return Err("unwrapped DEK has invalid length".to_owned());
    }
    let mut dek_bytes = Zeroizing::new([0u8; 32]);
    dek_bytes.copy_from_slice(&dek_vec);
    let aad = format!(
        "steery.trust.envelope.v2.ct\n{}\n{kind}\n{}",
        workspace.hyphenated(),
        spec.layers.len()
    );
    aead_open(&dek_bytes, aad.as_bytes(), ciphertext)
}

/// Encrypt `plaintext` under `key` with a random 96-bit nonce and `aad`, returning unpadded
/// base64url(`nonce || ciphertext || tag`).
pub fn aead_seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<String, String> {
    let nonce_seed = Zeroizing::new(p256::SecretKey::generate().to_bytes());
    let nonce: [u8; 12] = nonce_seed[..12].try_into().expect("12 bytes");
    aead_seal_with_nonce(key, nonce, aad, plaintext)
}

/// Encrypt `plaintext` under `key` with an explicit 96-bit `nonce` and `aad`, returning unpadded
/// base64url(`nonce || ciphertext || tag`).
pub fn aead_seal_with_nonce(
    key: &[u8; 32],
    nonce: [u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<String, String> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "invalid AES-256 key".to_owned())?;
    let sealed = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| "AES-256-GCM encryption failed".to_owned())?;
    let mut out = Vec::with_capacity(12 + sealed.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(URL_SAFE_NO_PAD.encode(out))
}

/// Decrypt an unpadded base64url(`nonce || ciphertext || tag`) blob under `key` and `aad`.
pub fn aead_open(key: &[u8; 32], aad: &[u8], encoded: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let blob = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| "ciphertext is not valid base64url".to_owned())?;
    if blob.len() < 12 + 16 {
        return Err("ciphertext is too short".to_owned());
    }
    let (nonce, ct) = blob.split_at(12);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "invalid AES-256 key".to_owned())?;
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| "ciphertext failed authentication under these layer keys".to_owned())
}

/// Derive per-epoch workspace data key `DATA_K(e)` from OpenMLS workspace root key `WRK_e`
/// (`HKDF-SHA256(salt="steery.data.salt.v1", ikm=WRK_e, info="data\n{workspace}\n{epoch}")`).
pub fn derive_data_key(
    workspace_root: &[u8; 32],
    workspace: Uuid,
    epoch: u64,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let info = format!("data\n{}\n{epoch}", workspace.hyphenated());
    let hk = Hkdf::<Sha256>::new(Some(ZK_DATA_SALT), workspace_root);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info.as_bytes(), &mut *out)
        .map_err(|_| "failed to derive workspace DATA_K".to_owned())?;
    Ok(out)
}

/// Derive per-epoch member data key `MEM_K(m, e)` from OpenMLS per-member root key `MRK_m`.
pub fn derive_member_key(
    member_root: &[u8; 32],
    workspace: Uuid,
    member: Uuid,
    epoch: u64,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let info = format!(
        "member\n{}\n{}\n{epoch}",
        workspace.hyphenated(),
        member.hyphenated()
    );
    let hk = Hkdf::<Sha256>::new(Some(ZK_MEMBER_SALT), member_root);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info.as_bytes(), &mut *out)
        .map_err(|_| "failed to derive member MEM_K".to_owned())?;
    Ok(out)
}

/// Derive a machine-exclusive 256-bit key `MACH_K(d)` bound to `(workspace, machine_id, key_id)`.
/// The input `machine_secret` never leaves this physical machine.
pub fn derive_machine_key(
    machine_secret: &[u8; 32],
    workspace: Uuid,
    machine: Uuid,
    key_id: &str,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let info = format!(
        "machine\n{}\n{}\n{key_id}",
        workspace.hyphenated(),
        machine.hyphenated()
    );
    let hk = Hkdf::<Sha256>::new(Some(ZK_MACHINE_SALT), machine_secret);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info.as_bytes(), &mut *out)
        .map_err(|_| "failed to derive machine MACH_K".to_owned())?;
    Ok(out)
}

/// Canonical associated data / HKDF info binding a P-256 ECDH-sealed key sync envelope to one
/// exact `(workspace, group_kind, epoch, target_device_key)` tuple so epochs never overlap or
/// replay across workspaces or devices.
pub fn zk_sync_aad(
    workspace: Uuid,
    group_kind: &str,
    epoch: u64,
    target_device_key: Uuid,
) -> String {
    format!(
        "{ZK_SYNC_AAD_PREFIX}\n{}\n{group_kind}\n{epoch}\n{}",
        workspace.hyphenated(),
        target_device_key.hyphenated()
    )
}
