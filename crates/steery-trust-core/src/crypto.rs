//! Uncompressed SEC1 P-256 key parsing, fingerprinting, and ECDSA-SHA256 verification.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

/// Why a signature, or the key behind it, was not accepted.
///
/// Deliberately coarse: a caller learns that verification failed, not which step of it
/// did.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The public key is not an uncompressed SEC1 P-256 point in base64url unpadded
    /// form, or is not on the curve.
    #[error("public key is not an uncompressed SEC1 P-256 point")]
    PublicKey,
    /// The signature is not base64url unpadded DER, or not a P-256 signature.
    #[error("signature is malformed")]
    Malformed,
    /// The signature does not cover this message under this key.
    #[error("signature does not verify")]
    Unverified,
}

/// An uncompressed SEC1 P-256 point, kept alongside the bytes it was parsed from
/// because the fingerprint is taken over exactly those.
#[derive(Debug, Clone)]
pub struct PublicKey {
    bytes: [u8; UNCOMPRESSED_LEN],
    key: VerifyingKey,
}

/// `0x04 ‖ X ‖ Y`, the only encoding accepted.
const UNCOMPRESSED_LEN: usize = 65;

impl PublicKey {
    /// The SEC1 bytes, for the fingerprint and for re-encoding.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The wire form: base64url, unpadded.
    pub fn encode(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.bytes)
    }

    /// What a person compares when pinning: the first 16 hex characters of
    /// sha256(public key bytes).
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.bytes)
    }
}

/// Parse the wire form of a public key.
///
/// Only the uncompressed SEC1 encoding is accepted, and only unpadded base64url.
/// Compressed points would give the same key two spellings, which would give a signer
/// two fingerprints and a person two things to compare; padding would do the same to
/// the string. Off-curve points are rejected by the curve arithmetic.
pub fn parse_public_key(encoded: &str) -> Result<PublicKey, Error> {
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded.as_bytes())
        .map_err(|_| Error::PublicKey)?;
    public_key_of(&decoded)
}

/// A public key from its SEC1 bytes, under the same rule as [`parse_public_key`]: only
/// the uncompressed point, on the curve.
pub fn public_key_of(sec1: &[u8]) -> Result<PublicKey, Error> {
    let bytes: [u8; UNCOMPRESSED_LEN] = sec1.try_into().map_err(|_| Error::PublicKey)?;
    if bytes[0] != 0x04 {
        return Err(Error::PublicKey);
    }
    let key = VerifyingKey::from_sec1_bytes(&bytes).map_err(|_| Error::PublicKey)?;
    Ok(PublicKey { bytes, key })
}

/// The first 16 hex characters of sha256(`key_bytes`).
pub fn fingerprint(key_bytes: &[u8]) -> String {
    let mut hex = hex::encode(Sha256::digest(key_bytes));
    hex.truncate(16);
    hex
}

/// Check that `signature` covers `message` under `key`.
fn verify(key: &PublicKey, message: &[u8], signature: &str) -> Result<(), Error> {
    let der = URL_SAFE_NO_PAD
        .decode(signature.as_bytes())
        .map_err(|_| Error::Malformed)?;
    let parsed = Signature::from_der(&der).map_err(|_| Error::Malformed)?;
    key.key
        .verify(message, &parsed)
        .map_err(|_| Error::Unverified)
}

/// Check a response's signature against the message the verifier rebuilt from its own
/// copy of the request: the one check every verifier makes.
pub fn verify_response(key: &PublicKey, message: &[u8], signature: &str) -> Result<(), Error> {
    verify(key, message, signature)
}

/// Sign `message`, producing the wire form.
pub fn sign(key: &SigningKey, message: &[u8]) -> String {
    let signature: Signature = key.sign(message);
    URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes())
}
