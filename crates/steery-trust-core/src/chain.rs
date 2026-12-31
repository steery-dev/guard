//! What a holder checks before it uses a credential (specs/TRUST.md), and the signed data it
//! reads: the envelope, the key chain, the account record, the act, the signed Go, the verdict
//! and the receipt.
//!
//! Pure: no I/O and no clock. The caller gives `now` and keeps `HolderMemory` on its disk.
//!
//! Decisions that the specs leave open:
//! - **Level.** An envelope names its `level`. Each signature signs the message with its own
//!   public key as `{signer}`. An entry that a rule of `count` > 1 governs holds one signature
//!   for each member, each by a `member`-level key, at level `member`.
//! - **Hashes.** An envelope's hash is the SHA-256 of the canonical JSON of the envelope without
//!   its signatures, which only verify it: re-spelling a signature changes no hash. It names a
//!   chain entry (the next entry's `chain_head`), an act (a Go's `act`) and a receipt (the next
//!   receipt's `prev`).
//! - **Body hash.** The hash covers the typed body as this module writes it again. An absent
//!   `Option` is absent, never `null`. Times keep the bytes their author wrote ([`Timestamp`]).
//!   A signer that writes otherwise gets a signature that does not verify: it fails closed.
//! - **Chain link.** A chain entry's `chain_head` is the hash of the entry before it, empty for
//!   genesis.
//! - **Keys.** The chain lists signer keys, each with its signer id and its level (`machine` or
//!   `member`). A Mac adds its signing key and its Touch ID key as two keys. A key enters only
//!   with its own signature (every key an entry brings in signs it), and a key once listed never
//!   enters again.
//! - **Signing rules: 1 hard member signature after genesis; membership by a keyed non-minority.**
//!   Only genesis trusts Steery once (TOFU, single-device). After genesis, adding a new member
//!   (`member_added`) defaults to `{member, 1}` (overridable via `rule_set`), and adding a new
//!   device (`device_added`) requires 1 hard `member`-level signature from any live workspace
//!   member (self or teammate), fixed in code, plus proof of possession from every new key.
//!   Enrolling a holder (`holder_enrolled`) stays strictly self-only (`member`-level key of that
//!   member alone). Every other kind has a rule `{role, count}` in the chain, `count` a number,
//!   `all` (every keyed live member who holds the role) or `others` (all of them but the members
//!   the entry is about, [`Chain::about`]); a member with no `member`-level key signs nothing and
//!   is not asked. Genesis sets `member_added` to `{member, 1}`, `rule_set` to `{member, all}`,
//!   and every other rule to `{member, others}`. A member's device removed, holder retired or
//!   account suspended is also theirs to sign alone. A `member_removed` names no more keyed
//!   members than it leaves. The role `member` comes and goes only with membership. No entry may
//!   leave a rule that the members with a `member`-level key cannot meet.
//! - **Members.** Genesis lists the creator alone. A member comes in with the role `member`
//!   and at least one key, each signing. Its holders go with it, and a removed member's id
//!   never comes in again.
//! - **Tools.** The account record holds each tool's definition hash ([`tool_sha256`]), not the
//!   definition, and for `ask` whose Gos it owes (`Tool::ask`). A definition the owner did not
//!   sign reads as `ask` of the owner: the evaluator gives that floor, and the upstream row
//!   checks hosts only.
//! - **Act.** The envelope's `id` and `at` are the act's. The act names the record version it
//!   was made for, and the holder refuses another version. A `steery`-level act has no key in the
//!   chain: a holder runs it only for a tool whose callers name `steery`.
//! - **Act time.** An act more than 2 minutes old or ahead is refused, so `HolderMemory` keeps
//!   act ids for 2 minutes only.
//! - **Go.** A Go is a `go` envelope (`GoBody`) that one live device key of the member signs;
//!   the card that carried it is only transport, and its answer counts for nothing. A once-Go
//!   names the one holder that asked for it and lifts one act there. The holder counts uses for
//!   each card id, and forgets them after the Go's `until`. A standing Go's `constraints` name arguments, each of
//!   which must equal the given value in canonical form. An `Owed` with `touch` takes a
//!   `member`-level key; one without takes any live key of the member.
//! - **Asks.** An ask lists what it is owed: `count` distinct members of a member set or a
//!   role, for each `Owed`. One Go may meet several. Two asks owe everything either owes. An
//!   ask that owes nothing cannot be lifted.
//! - **Limits.** A limit names a caller (member, session or `steery`), a tool, and `calls` (one
//!   or more) in `per_secs` seconds (one or more). Each holder counts only the calls it ran.
//! - **Upstream.** `check` refuses a record whose upstream host is not in its hosts. The
//!   runtime calls `Allowed::upstream` on each request it sends.
//! - **Owner.** An account's id derives from its owner and a nonce ([`account_id`]), so no
//!   member can sign a record for another's account. A token is sealed with
//!   [`seal_associated_data`], which names the account and its owner. A transfer is a new
//!   account id. A chain entry `account_suspended` stops an account for every holder.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::SignedDuration;
use p256::ecdsa::SigningKey;
#[cfg(feature = "schema")]
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::crypto::{self, parse_public_key, verify_response};
use crate::{Timestamp, canonical};

/// The envelope version this module writes and reads. A change to the envelope itself raises
/// it, so an older runtime refuses the newer envelope with "update Steery"
/// ([`EnvelopeError::Newer`]) and never misreads it. A new entry kind, count word or field does
/// not: its release raises the app and runtime minimums, so no older client reads the chain.
pub const VERSION: u32 = 1;

/// How far an act's `at` may be from the holder's clock.
pub const ACT_WINDOW: SignedDuration = SignedDuration::from_mins(2);

/// How long a record, or a renewal of it, may last from the time its envelope was signed: a
/// frozen sync fails closed within it (GATEWAY.md §5).
pub const RECORD_LIFETIME: SignedDuration = SignedDuration::from_hours(7 * 24);

/// Hard maximum lifetime a holder accepts on any cross-machine session lease.
pub const LEASE_MAX_LIFETIME: SignedDuration = SignedDuration::from_hours(24);

/// Maximum age accepted on a holder-signed [`ChatSighting`] (`envelope.at` and `body.at`).
pub const CHAT_SIGHTING_MAX_AGE: SignedDuration = SignedDuration::from_hours(24);

/// Maximum character count for an owner-signed account profile label.
pub const ACCOUNT_LABEL_MAX: usize = 64;

crate::spelled! {
    // specs/TRUST.md §4.
    /// What a signature proves.
    #[cfg_attr(feature = "schema", derive(JsonSchema))]
    #[cfg_attr(feature = "schema", schemars(rename = "TrustLevel"))]
    pub enum Level {
        /// Retired: unsigned server words are no longer accepted.
        Steery = "steery",
        /// A device or a holder in the chain sent it, with its signing key.
        Machine = "machine",
        /// That person was present: a Touch ID or iPhone key. An envelope that several members
        /// sign (a chain entry under a rule of `count` > 1) is at this level too.
        Member = "member",
    }
}

crate::spelled! {
    /// What an envelope carries. Line two of the signed bytes.
    #[cfg_attr(feature = "schema", derive(JsonSchema))]
    #[cfg_attr(feature = "schema", schemars(rename = "TrustKind"))]
    pub enum Kind {
        ChainEntry = "chain_entry",
        AccountRecord = "account_record",
        RecordRenewal = "record_renewal",
        Act = "act",
        Go = "go",
        SessionLease = "session_lease",
        CardResponse = "card_response",
        ChannelConfigPatch = "channel_config_patch",
        SecretUnlockGrant = "secret_unlock_grant",
        BundleShare = "bundle_share",
        MachineMaintenance = "machine_maintenance",
        TokenSeal = "token_seal",
        PolicyGrant = "policy_grant",
        PolicyDecision = "policy_decision",
        GrantRevocation = "grant_revocation",
        EphemeralSecret = "ephemeral_secret",
        Receipt = "receipt",
        MachineCommand = "machine_command",
        MachineCommandReceipt = "machine_command_receipt",
        Standing = "standing",
        CastOrder = "cast_order",
        ChatSighting = "chat_sighting",
        Order = "order",
        Session = "session",
        OrderReceipt = "order_receipt",
        Handover = "handover",
        HeadSeen = "head_seen",
        Quote = "quote",
        CanvasStroke = "canvas_stroke",
        SlackAction = "slack_action",
        FunctionRelease = "function_release",
        ZkDevice = "zk_device",
        ZkHeldProof = "zk_held_proof",
        ZkKeyEnvelope = "zk_key_envelope",
        ToolCatalog = "tool_catalog",
    }
}

crate::spelled! {
    /// An owner's rule for one tool.
    #[cfg_attr(feature = "schema", derive(JsonSchema))]
    #[cfg_attr(feature = "schema", schemars(rename = "TrustRule"))]
    pub enum Rule {
        Allow = "allow",
        Ask = "ask",
        Deny = "deny",
    }
}

crate::spelled! {
    /// Who an account is for: the workspace, or only its owner.
    #[cfg_attr(feature = "schema", derive(JsonSchema))]
    #[cfg_attr(feature = "schema", schemars(rename = "TrustAudience"))]
    pub enum Audience {
        Workspace = "workspace",
        Personal = "personal",
    }
}

// ── envelope ─────────────────────────────────────────────────────────────

/// A body that travels in an [`Envelope`]. Each body type names its kind once.
pub trait Body: Serialize {
    const KIND: Kind;
}

// specs/TRUST.md §4.
/// One signed message across a trust boundary.
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "{B}Envelope"))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope<B> {
    /// [`VERSION`].
    pub v: u32,
    pub kind: Kind,
    pub body: B,
    /// What the signatures prove.
    pub level: Level,
    /// The chain head the signer verified. For a chain entry, the hash of the entry before it.
    pub chain_head: String,
    /// When the signer signed, as the signer wrote it.
    pub at: Timestamp,
    pub id: Uuid,
    pub signatures: Vec<Signed>,
}

/// One signature of an envelope.
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "TrustSigned"))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    /// The signer's public key: uncompressed SEC1 P-256, base64url unpadded.
    pub key: String,
    // The signed message: `Envelope::message`.
    /// ECDSA P-256 over SHA-256, DER, base64url unpadded. The signed text is one line each of
    /// `steery.trust.v` with `v`, `kind`, the SHA-256 of `body`, this `key`, `level`,
    /// `chain_head`, `at` and `id`.
    pub signature: String,
}

/// Why an envelope's signatures were not accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeError {
    #[error("the envelope is version {0}, newer than the version {version} this Steery reads: update Steery", version = VERSION)]
    Newer(u64),
    #[error("the envelope is version {0}, not {version}", version = VERSION)]
    Version(u32),
    #[error("the envelope is a {}, not a {}", .got.as_str(), .want.as_str())]
    Kind { want: Kind, got: Kind },
    #[error("the envelope has no signature")]
    Unsigned,
    #[error("the body holds a number that an f64 cannot hold exactly")]
    Number,
    #[error("the chain head {0:?} is not a hex SHA-256")]
    Head(String),
    #[error("the time {0:?} is not an RFC 3339 instant on one line")]
    At(String),
    #[error("the key {0} signed the envelope twice")]
    Twice(String),
    #[error("the signature of {key} is not accepted: {error}")]
    Signature { key: String, error: crypto::Error },
}

impl<B: Serialize> Envelope<B> {
    fn message_over(&self, body_sha256: &str, key: &str) -> String {
        format!(
            "steery.trust.v{}\n{}\n{body_sha256}\n{key}\n{}\n{}\n{}\n{}\n",
            self.v,
            self.kind.as_str(),
            self.level.as_str(),
            self.chain_head,
            self.at.as_str(),
            self.id,
        )
    }

    /// Checks the version, expected `want` kind, chain head and time format, body numbers, and
    /// every signature. Gives the keys that signed, each once. Refuses `Level::Steery`
    /// unconditionally (`EnvelopeError::Unsigned`).
    pub fn verify_kind(&self, want: Kind) -> Result<Vec<&str>, EnvelopeError> {
        if u64::from(self.v) > u64::from(VERSION) {
            return Err(EnvelopeError::Newer(u64::from(self.v)));
        }
        if self.v != VERSION {
            return Err(EnvelopeError::Version(self.v));
        }
        if self.kind != want {
            return Err(EnvelopeError::Kind {
                want,
                got: self.kind,
            });
        }
        if !(self.chain_head.is_empty() || is_sha256(&self.chain_head)) {
            return Err(EnvelopeError::Head(self.chain_head.clone()));
        }
        if self.at.as_str().contains(['\n', '\r']) || self.at.parse::<jiff::Timestamp>().is_err() {
            return Err(EnvelopeError::At(self.at.as_str().to_owned()));
        }
        let body = serde_json::to_value(&self.body).expect("trust types serialize");
        if !exact_numbers(&body) {
            return Err(EnvelopeError::Number);
        }
        if self.level == Level::Steery || self.signatures.is_empty() {
            return Err(EnvelopeError::Unsigned);
        }
        let body_sha256 = canonical::sha256(&body).expect("JSON values hold no non-finite number");
        let mut keys = Vec::with_capacity(self.signatures.len());
        for signed in &self.signatures {
            if keys.contains(&signed.key.as_str()) {
                return Err(EnvelopeError::Twice(signed.key.clone()));
            }
            let refused = |error| EnvelopeError::Signature {
                key: signed.key.clone(),
                error,
            };
            let key = parse_public_key(&signed.key).map_err(refused)?;
            let message = self.message_over(&body_sha256, &signed.key);
            verify_response(&key, message.as_bytes(), &signed.signature).map_err(refused)?;
            keys.push(signed.key.as_str());
        }
        Ok(keys)
    }

    /// The hash that names this envelope: canonical JSON of all of it but its signatures.
    pub fn hash(&self) -> String {
        let mut value = serde_json::to_value(self).expect("trust types serialize");
        if let Value::Object(members) = &mut value {
            members.remove("signatures");
        }
        canonical::sha256(&value).expect("JSON values hold no non-finite number")
    }

    /// The bytes that `key` signs (TRUST.md §4).
    pub fn message(&self, key: &str) -> String {
        self.message_over(&sha256_of(&self.body), key)
    }
}

impl<B: Body> Envelope<B> {
    /// An envelope with no signature yet.
    pub fn new(body: B, level: Level, chain_head: String, at: Timestamp, id: Uuid) -> Self {
        Self {
            v: VERSION,
            kind: B::KIND,
            body,
            level,
            chain_head,
            at,
            id,
            signatures: Vec::new(),
        }
    }

    /// Adds the signature of `key`.
    pub fn sign(&mut self, key: &SigningKey) {
        let public = public_key(key);
        let signature = crypto::sign(key, self.message(&public).as_bytes());
        self.signatures.push(Signed {
            key: public,
            signature,
        });
    }

    /// Checks the version, the kind, the chain head's and the time's form (so no line of the
    /// signed bytes can hold a newline), the numbers of the body and every signature. Gives the
    /// keys that signed, each once. Whether the chain lists them at the envelope's level is the
    /// chain's check. Refuses `Level::Steery` unconditionally (`EnvelopeError::Unsigned`).
    pub fn verify(&self) -> Result<Vec<&str>, EnvelopeError> {
        self.verify_kind(B::KIND)
    }
}

impl<'de, B: serde::de::DeserializeOwned> Deserialize<'de> for Envelope<B> {
    // `v` is read before the rest: a newer envelope may carry an entry kind or a field this
    // runtime cannot parse, and its reader must hear "update Steery", not a parse error.
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire<B> {
            v: u32,
            kind: Kind,
            body: B,
            level: Level,
            chain_head: String,
            at: Timestamp,
            id: Uuid,
            signatures: Vec<Signed>,
        }
        let value = Value::deserialize(deserializer)?;
        if let Some(v) = value
            .get("v")
            .and_then(Value::as_u64)
            .filter(|v| *v > u64::from(VERSION))
        {
            return Err(serde::de::Error::custom(EnvelopeError::Newer(v)));
        }
        let Wire {
            v,
            kind,
            body,
            level,
            chain_head,
            at,
            id,
            signatures,
        } = Wire::<B>::deserialize(value).map_err(serde::de::Error::custom)?;
        Ok(Self {
            v,
            kind,
            body,
            level,
            chain_head,
            at,
            id,
            signatures,
        })
    }
}

fn sha256_of<T: Serialize + ?Sized>(value: &T) -> String {
    let value = serde_json::to_value(value).expect("trust types serialize");
    canonical::sha256(&value).expect("JSON values hold no non-finite number")
}

/// The wire form of `key`'s public key: uncompressed SEC1, base64url unpadded.
pub fn public_key(key: &SigningKey) -> String {
    URL_SAFE_NO_PAD.encode(key.verifying_key().to_sec1_point(false).as_bytes())
}

/// Every number in `value` is one an f64 holds exactly. Canonical JSON writes numbers as f64
/// (`canonical.rs`), so two integers past 2^53 can share one hash: a signed body refuses them.
fn exact_numbers(value: &Value) -> bool {
    match value {
        Value::Number(number) => match (number.as_u64(), number.as_i64()) {
            (Some(whole), _) => {
                let near = whole as f64;
                near < 18_446_744_073_709_551_616.0 && near as u64 == whole
            }
            (None, Some(whole)) => (whole as f64) as i64 == whole,
            (None, None) => true,
        },
        Value::Array(items) => items.iter().all(exact_numbers),
        Value::Object(members) => members.values().all(exact_numbers),
        Value::Null | Value::Bool(_) | Value::String(_) => true,
    }
}

/// The hash an account record keeps for a tool: canonical JSON of the MCP tool object exactly as
/// the upstream's `tools/list` carried it, parsed once, never a typed tool written out again
/// (which drops what its type does not model). Every device hashes this one form
/// (`cases_json` holds the Swift code to it).
pub fn tool_sha256(definition: &Value) -> String {
    sha256_of(definition)
}

/// The associated data of a token sealed to a holder: the workspace fingerprint, the account,
/// its owner (lowercase uuid text) and the seal's own token version. A seal opens only under the
/// owner it was made for and the version it names, so no seal passes as another version.
pub fn seal_associated_data(
    fingerprint: &str,
    account: &str,
    owner: &str,
    token_version: u64,
) -> Vec<u8> {
    format!("steery.trust.seal.v1\n{fingerprint}\n{account}\n{owner}\n{token_version}\n")
        .into_bytes()
}

/// An account's id: the first 32 hex characters of `sha256(owner + ":" + nonce)`, where
/// `owner` is the member's lowercase uuid text. A record whose account does not derive from its
/// owner and nonce is refused, so the owner is bound to the account with no first-use pin.
pub fn account_id(owner: &str, nonce: &str) -> String {
    let mut id = canonical::sha256_hex(format!("{owner}:{nonce}").as_bytes());
    id.truncate(32);
    id
}

/// 32 lowercase hex characters: an account nonce.
pub fn is_nonce(text: &str) -> bool {
    text.len() == 32 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_sha256(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Parse a canonical unpadded base64url 32-byte raw Ed25519 public key.
fn parse_ed25519_key(key: &str) -> Result<[u8; 32], ChainFault> {
    let decoded = URL_SAFE_NO_PAD
        .decode(key)
        .map_err(|_| ChainFault::BadEd25519Key(key.to_owned()))?;
    decoded
        .try_into()
        .map_err(|_| ChainFault::BadEd25519Key(key.to_owned()))
}

/// Domain-separation word covered by [`workspace_key_sha256`].
pub const WORKSPACE_KEY_HASH_DOMAIN: &str = "steery.workspace_key.v1";

/// Domain-separated SHA-256 hex hash committed in [`ChainEntry::WorkspaceKey::key_sha256`].
/// Covers [`WORKSPACE_KEY_HASH_DOMAIN`], the lowercase workspace UUID, the key epoch number, and
/// the raw 32 random bytes of the workspace root key (`WRK_e`).
pub fn workspace_key_sha256(workspace: Uuid, epoch: u64, key: &[u8; 32]) -> String {
    let prefix = format!("{WORKSPACE_KEY_HASH_DOMAIN}\n{workspace}\n{epoch}\n");
    let mut input = Vec::with_capacity(prefix.len() + key.len());
    input.extend_from_slice(prefix.as_bytes());
    input.extend_from_slice(key);
    canonical::sha256_hex(&input)
}

// ── key chain ────────────────────────────────────────────────────────────

/// The role genesis gives the creator, that `member_added` gives each member, and that every
/// rule of genesis names.
pub const MEMBER_ROLE: &str = "member";

/// Maximum characters in a device label stored on the workspace key chain.
pub const DEVICE_LABEL_MAX: usize = 64;

/// Maximum characters in an external chat team or account identifier on the workspace key chain.
pub const CHAT_ID_MAX: usize = 128;

/// Maximum characters in a display name or email carried inside a holder-signed [`ChatSighting`].
pub const CHAT_SIGHTING_TEXT_MAX: usize = 256;

/// Maximum number of standing harness driver declarations anchored in one `HarnessesSet` entry.
pub const HARNESS_DECLARATIONS_MAX: usize = 64;

const HARNESS_DRIVER_ID_MAX: usize = 64;

fn validate_declared_drivers(drivers: &[String]) -> Result<(), ChainFault> {
    if drivers.len() > HARNESS_DECLARATIONS_MAX {
        return Err(ChainFault::BadHarnesses);
    }
    let mut prev: Option<&str> = None;
    for driver in drivers {
        let bytes = driver.as_bytes();
        if bytes.is_empty()
            || bytes.len() > HARNESS_DRIVER_ID_MAX
            || !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9')
            || !bytes
                .iter()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_'))
        {
            return Err(ChainFault::BadHarnesses);
        }
        if prev.is_some_and(|p| p >= driver.as_str()) {
            return Err(ChainFault::BadHarnesses);
        }
        prev = Some(driver.as_str());
    }
    Ok(())
}

crate::spelled! {
    /// An external chat service whose account a member links on the workspace key chain.
    #[cfg_attr(feature = "schema", derive(JsonSchema))]
    #[cfg_attr(feature = "schema", schemars(rename = "TrustChatProvider"))]
    #[derive(PartialOrd, Ord, Hash)]
    pub enum ChatProvider {
        Slack = "slack",
        Telegram = "telegram",
    }
}

/// One external chat account identified by provider, team, and account id.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChatAccountKey {
    pub provider: ChatProvider,
    pub team: String,
    pub account: String,
}

/// What a live holder machine itself read directly from Slack or Telegram about a chat account
/// (specs/TRUST.md §3, specs/CHANNELS.md §5).
///
/// Signed by the holder's enrolled P-256 key (`Envelope<ChatSighting>`, `kind = "chat_sighting"`,
/// `level = Level::Machine`) and sealed under the workspace key (`WRK_e`, kind `"chat_sighting"`)
/// so the Steery server sees neither the display name nor the email, and a compromised server
/// cannot show a member's own name beside a stranger's account id. The member's device opens the
/// sealed envelope, verifies the holder's signature against the device's own confirmed key chain,
/// and draws the linking question strictly from this record.
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "TrustChatSighting"))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatSighting {
    pub provider: ChatProvider,
    pub team: String,
    pub account: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
    pub at: Timestamp,
}

impl Body for ChatSighting {
    const KIND: Kind = Kind::ChatSighting;
}

/// One signer key in the chain.
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "TrustKey"))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Key {
    /// The device's signer id.
    pub signer: Uuid,
    /// Uncompressed SEC1 P-256, base64url unpadded.
    pub key: String,
    /// `machine` for a signing key, `member` for a Touch ID or iPhone key.
    pub level: Level,
    /// Optional biometric sealed-value P-256 key (uncompressed SEC1, base64url unpadded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal: Option<String>,
    /// Optional device name shown on sealed-value cards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

crate::spelled! {
    /// The kinds of chain entry that a [`SigningRule`] governs. A rule governs every kind but
    /// genesis and the member's identity kinds. The identity kinds are a device added, a device
    /// removed and a holder enrolled. Steery fixes the rule of the identity kinds. So no
    /// `rule_set` can change who holds a member's keys.
    #[cfg_attr(feature = "schema", derive(JsonSchema))]
    #[cfg_attr(feature = "schema", schemars(rename = "TrustEntryKind"))]
    #[derive(PartialOrd, Ord, Hash)]
    pub enum EntryKind {
        MemberAdded = "member_added",
        MemberRemoved = "member_removed",
        HolderRetired = "holder_retired",
        RoleGranted = "role_granted",
        RoleRemoved = "role_removed",
        RuleSet = "rule_set",
        AccountSuspended = "account_suspended",
        PolicySet = "policy_set",
    }
}

crate::spelled! {
    // The words of `Count::Every`; `others` leaves out `Chain::about`.
    /// Which members with the role sign an entry. `all` means every keyed live member who holds
    /// the role. `others` means the same members, but not the members the entry is about.
    /// Steery never asks a member to sign the member's own removal or role.
    #[cfg_attr(feature = "schema", derive(JsonSchema))]
    #[cfg_attr(feature = "schema", schemars(rename = "TrustEvery"))]
    pub enum Every {
        All = "all",
        Others = "others",
    }
}

/// How many distinct members who hold a rule's role sign an entry: a number, `all` or
/// `others`.
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "TrustCount"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Count {
    /// At least this many, one or more.
    Least(u32),
    /// Every live member who holds the role and has a `member`-level key signs. With `others`,
    /// the members the entry is about do not sign. At least one member must sign. A member with
    /// no such key signs nothing, so the rule does not wait for that member.
    Every(Every),
}

/// Who signs an entry of one kind: [`Count`] distinct members who hold `role`, each with a
/// `member`-level key.
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "TrustSigningRule"))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigningRule {
    pub role: String,
    pub count: Count,
}

impl std::fmt::Display for SigningRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.count {
            Count::Least(count) => write!(f, "{count} of the role {}", self.role),
            Count::Every(Every::All) => write!(f, "every member with the role {}", self.role),
            Count::Every(Every::Others) => {
                write!(
                    f,
                    "every member with the role {} but those it is about",
                    self.role
                )
            }
        }
    }
}

/// The rule genesis sets for `kind`: `member_added` needs 1 hard `member`-level signature (so
/// any trusted member can approve a new teammate with Face ID or Touch ID; workspaces can raise
/// it with `rule_set`), `rule_set` binds every member (`all`), and every other entry is about
/// some members so every other member signs it (a device, holder or account of one member also
/// needs only that member's own key, [`Chain::apply`]).
fn genesis_rule(kind: EntryKind) -> SigningRule {
    let count = match kind {
        EntryKind::MemberAdded | EntryKind::PolicySet => Count::Least(1),
        EntryKind::RuleSet => Count::Every(Every::All),
        EntryKind::MemberRemoved
        | EntryKind::HolderRetired
        | EntryKind::RoleGranted
        | EntryKind::RoleRemoved
        | EntryKind::AccountSuspended => Count::Every(Every::Others),
    };
    SigningRule {
        role: MEMBER_ROLE.to_owned(),
        count,
    }
}

/// The rule in code for adding a device key (`device_added`): 1 hard `member`-level signature
/// from any live workspace member (self or teammate). Out of [`EntryKind`], so `EntryKind`
/// stays unchanged.
fn one_member_rule() -> SigningRule {
    SigningRule {
        role: MEMBER_ROLE.to_owned(),
        count: Count::Least(1),
    }
}

/// The rule in code for another member's device key removed (a lost device): every other
/// keyed member. Out of [`EntryKind`], so no `rule_set` can let fewer members strip keys.
fn others_rule() -> SigningRule {
    SigningRule {
        role: MEMBER_ROLE.to_owned(),
        count: Count::Every(Every::Others),
    }
}

// specs/TRUST.md §3.
/// One entry of the key chain, the body of a `chain_entry` envelope. One `member`-level key of
/// a member alone signs an entry for the member's own devices and holders. Every other entry is
/// signed under the chain's current rule for the entry's kind. A member alone can also sign an
/// entry about a holder or an account of that member. Every key an entry brings in signs it too.
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "TrustChainEntry"))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "entry", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChainEntry {
    /// The first entry. Its hash is the workspace fingerprint. It lists the creator alone,
    /// with the keys of the creator's device, and every one of them signs it.
    Genesis {
        workspace: Uuid,
        creator: Uuid,
        keys: Vec<Key>,
    },
    /// The member comes in with the role `member` and at least one key. Signed under its rule
    /// (default: 1 hard `member`-level signature) and by every one of `keys`.
    MemberAdded { member: Uuid, keys: Vec<Key> },
    /// Each member's keys, roles and holders go with it; no id of them comes in again. One
    /// entry names several members, so two members who stopped answering never block each
    /// other's removal, but never more keyed members than it leaves keyed.
    MemberRemoved { members: Vec<Uuid> },
    /// A device's keys, each signing for proof of possession, plus 1 hard `member`-level
    /// signature from any live workspace member (self or teammate).
    DeviceAdded { member: Uuid, keys: Vec<Key> },
    /// A `member`-level key of the same member signs the entry. For a lost device, every other
    /// member signs the entry instead. Removing a key can at most deny service. Keys come only
    /// from their own member.
    DeviceRemoved { member: Uuid, key: String },
    /// Publish, replace, or clear (`seal: None`) the biometric sealed-value P-256 key and
    /// optional label for one live device signer of `member`. Signed by a `member`-level key of
    /// `member`.
    DeviceSealSet {
        member: Uuid,
        signer: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        seal: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
    },
    /// One of `member`'s machines becomes a holder. `key` signs receipts at level `machine`.
    /// `reader` is the P-256 key that owners seal tokens to. Optional `touch` is the machine's
    /// hardware biometric key (`dev.steery.touch`) for biometric bundle locks. Signed by a
    /// `member`-level key of `member` and by `key` itself (proof of possession).
    HolderEnrolled {
        holder: Uuid,
        member: Uuid,
        key: String,
        reader: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        touch: Option<String>,
    },
    /// Replace a live holder's reader, biometric touch, or signing key in one entry. The current
    /// owner and the resulting signing key both sign. A replaced signing key can never return.
    HolderRotated {
        holder: Uuid,
        member: Uuid,
        key: String,
        reader: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        touch: Option<String>,
    },
    /// A `member`-level key of the holder's member signs it, or the signers its rule names.
    HolderRetired { holder: Uuid },
    /// The member gets the named role, never `member`: membership comes only with
    /// `member_added`.
    RoleGranted { member: Uuid, role: String },
    /// The member loses the named role, never `member`: membership goes only with
    /// `member_removed`.
    RoleRemoved { member: Uuid, role: String },
    /// The rule for entries of `kind` changes, `rule_set` itself too.
    RuleSet { kind: EntryKind, rule: SigningRule },
    /// No holder uses the account [`account_id`]`(owner, nonce)` again: its id is dead. A
    /// `member`-level key of `owner` signs it, or the signers its rule names.
    AccountSuspended { owner: Uuid, nonce: String },
    // Fork 1B, specs/UNIFIED_POLICY.md §2.4:
    // - Changing any effective EntryKind rule requires the prior EntryKind::RuleSet quorum.
    // - Unchanged chain_rules stays at EntryKind::PolicySet (default: 1 biometric member).
    // - Any omitted kind inherits its genesis rule.
    /// Pins the SHA-256 hash of the workspace policy weave text.
    /// May also carry a compiled bundle hash and deterministic key-chain governance rules.
    PolicySet {
        policy_sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bundle_sha256: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        chain_rules: Option<BTreeMap<EntryKind, SigningRule>>,
    },
    /// Pins the Ed25519 TLS 1.3 control public key (`ctrl_pk`, 32 B raw, base64url unpadded)
    /// for a joined host fleet (`machine`). Signed by one live `member`-level hardware key of
    /// `owner`. While `machine` has a live entry, only the same `owner` may replace it. A
    /// `ctrl_pk` once listed never enters again, and `member_removed` drops every entry owned by
    /// a removed member.
    JoinedControlSet {
        machine: Uuid,
        owner: Uuid,
        ctrl_pk: String,
    },
    /// Links an external chat account to live `member`. Signed at level `member` by a
    /// `member`-level key of `member` and the key of 1 live holder. Kept out of [`EntryKind`]
    /// so no `rule_set` can loosen it.
    ChatLinked {
        member: Uuid,
        provider: ChatProvider,
        team: String,
        account: String,
    },
    /// Ends the link of an external chat account. Signed at level `member` by a `member`-level
    /// key of the linked member, or every other keyed member (`others`, fixed in code like
    /// `device_removed`). Kept out of [`EntryKind`] so no `rule_set` can loosen it.
    ChatUnlinked {
        provider: ChatProvider,
        team: String,
        account: String,
    },
    /// Commits a fresh workspace encryption key epoch onto the workspace key chain.
    /// One live device or holder key signs it at level `machine`.
    /// The first named key has epoch `1`, and each later key takes `prev + 1`.
    /// An entry is accepted when no key is named yet, or after a removal.
    /// Kept out of [`EntryKind`] so no `rule_set` can loosen it.
    WorkspaceKey { epoch: u64, key_sha256: String },
    /// Sets the workspace's active standing harness driver declarations (`drivers`, canonical
    /// sorted unique lowercase driver ids) reconciled by explicitly opted-in machines.
    /// Signed at level `member` under the workspace's `PolicySet` rule (or `"admin"` when
    /// `PolicySet` uses the default `member` role). Omitting a previously declared driver revokes
    /// it across all current and future machines, preventing server replay of deleted declarations.
    HarnessesSet { drivers: Vec<String> },
}

impl Body for ChainEntry {
    const KIND: Kind = Kind::ChainEntry;
}

impl ChainEntry {
    /// The machine, member and proof-of-possession key for a holder change.
    pub fn holder_binding(&self) -> Option<(Uuid, Uuid, &str)> {
        match self {
            Self::HolderEnrolled {
                holder,
                member,
                key,
                ..
            }
            | Self::HolderRotated {
                holder,
                member,
                key,
                ..
            } => Some((*holder, *member, key)),
            _ => None,
        }
    }
}

/// A live key of a member's device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub member: Uuid,
    pub signer: Uuid,
    pub level: Level,
    pub seal: Option<String>,
    pub label: Option<String>,
}

/// One live device biometric key published on the verified workspace key chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedDevice {
    pub signer: Uuid,
    pub seal: String,
    pub label: Option<String>,
}

/// Whose signatures a chain entry still needs ([`Chain::owed`]): the members it may still ask,
/// and how many of them must sign (all of them, but for a rule of a number).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwedSigners {
    pub members: Vec<Uuid>,
    pub needed: usize,
}

/// A live holder: a machine of `member`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holder {
    pub member: Uuid,
    pub key: String,
    pub reader: String,
    pub touch: Option<String>,
}

/// One live signing key resolved from a workspace [`Chain`], unifying enrolled device keys
/// (`Chain::keys`) and enrolled holder machine keys (`Chain::holders`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainSigner {
    /// Live workspace member who owns this device or holder key.
    pub member: Uuid,
    /// Enrolled device signer id (`Device::signer`) or holder machine id.
    pub id: Uuid,
    /// Proof strength on the chain: [`Level::Machine`] (everyday device key or holder key) or
    /// [`Level::Member`] (biometric presence key). Never [`Level::Steery`].
    pub level: Level,
    /// `true` when resolved from `Chain::holders`, `false` when resolved from `Chain::keys`.
    pub is_holder: bool,
}

/// A live joined-fleet TLS 1.3 control public key anchored on the key chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinedControl {
    pub owner: Uuid,
    pub ctrl_pk: String,
}

crate::spelled! {
    /// Kind of removal recorded on the workspace key chain.
    #[cfg_attr(feature = "schema", derive(JsonSchema))]
    #[cfg_attr(feature = "schema", schemars(rename = "TrustRemovalKind"))]
    pub enum RemovalKind {
        MemberRemoved = "member_removed",
        DeviceRemoved = "device_removed",
        HolderRetired = "holder_retired",
        HolderRotated = "holder_rotated",
    }
}

/// One removal entry replayed on a verified [`Chain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainRemoval {
    /// 0-based position in the chain (genesis is 0).
    pub index: usize,
    /// Lowercase hex SHA-256 hash of this removal entry.
    pub entry_hash: String,
    /// Removal entry kind (`member_removed`, `device_removed`, `holder_retired`, or
    /// `holder_rotated` when `key` or `reader` changed).
    pub kind: RemovalKind,
    /// Members removed (`member_removed`), or the owning member (`device_removed`, `holder_retired`,
    /// `holder_rotated`).
    pub members: Vec<Uuid>,
    /// Removed device public key (`device_removed`), when applicable.
    pub device_key: Option<String>,
    /// Retired or key-rotated holder machine id (`holder_retired`, `holder_rotated`), when
    /// applicable.
    pub holder: Option<Uuid>,
}

/// A chain that [`Chain::verify`] replayed: what it says now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    workspace: Uuid,
    fingerprint: String,
    head: String,
    /// The hash of every entry, in order: genesis first, `head` last.
    hashes: Vec<String>,
    /// Live members, with the roles each holds.
    members: BTreeMap<Uuid, BTreeSet<String>>,
    /// Standard workspace roles (`architect`, `designer`, `operations`, `admin`) that have been
    /// explicitly narrowed or updated via `RoleGranted` / `RoleRemoved` on this chain. Standard
    /// roles outside this set default to every live workspace member so existing chains work
    /// without a migration ceremony and lock cryptographically on first role edit.
    customized_roles: BTreeSet<String>,
    /// Members removed: none comes in again.
    removed: BTreeSet<Uuid>,
    /// Live device keys, by public key.
    keys: BTreeMap<String, Device>,
    /// Every device and holder signing key enrolled on this chain that has not been revoked
    /// (`MemberRemoved`, `DeviceRemoved`, or forced `HolderRetired`), mapped to its owning member
    /// UUID. Routine `HolderRotated` and owner self-`HolderRetired` keys stay verifiable here.
    enrolled_signers: BTreeMap<String, Uuid>,
    /// All signing keys ever enrolled per holder UUID, so forced `HolderRetired` evicts both the
    /// live holder key and every earlier rotated key of that holder.
    holder_key_history: BTreeMap<Uuid, BTreeSet<String>>,
    /// Every device, holder, and joined-fleet control key ever listed: none is listed again.
    listed: BTreeSet<String>,
    holders: BTreeMap<Uuid, Holder>,
    /// Live joined-fleet control keys, by fleet machine id.
    joined_controls: BTreeMap<Uuid, JoinedControl>,
    /// Who signs each kind of entry.
    rules: BTreeMap<EntryKind, SigningRule>,
    /// Accounts no holder uses.
    suspended: BTreeSet<String>,
    /// Live linked external chat accounts (`(provider, team, account) -> member`).
    chats: BTreeMap<ChatAccountKey, Uuid>,
    /// Newest signed SHA-256 hex hash of the workspace's escalation policy weave text, if set.
    policy_sha256: Option<String>,
    /// Newest signed SHA-256 hex hash of the compiled policy weave bundle, if set.
    bundle_sha256: Option<String>,
    /// Named workspace keys (`epoch -> key_sha256`), starting at epoch 1.
    workspace_keys: BTreeMap<u64, String>,
    /// Whether the chain needs a new workspace key: true at genesis (no key named yet) and after
    /// any `member_removed`, `device_removed`, `holder_retired`, or `holder_rotated` that changes
    /// `key` or `reader`; cleared by `workspace_key`.
    workspace_key_needed: bool,
    /// Removals replayed on this chain, in chain order.
    removals: Vec<ChainRemoval>,
    /// Active standing harness driver ids anchored by `HarnessesSet`, mapped to the chain entry
    /// index at which each driver most recently entered the active set.
    declared_harnesses: BTreeMap<String, usize>,
    /// Distinct live workspace members who signed the newest `HarnessesSet` entry.
    declared_harnesses_signers: BTreeSet<Uuid>,
    /// Hash of the newest `HarnessesSet` entry, if any.
    declared_harnesses_entry: Option<String>,
}

/// The entry of the chain that failed, from 0, and why.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("chain entry {entry}: {fault}")]
pub struct ChainError {
    pub entry: usize,
    pub fault: ChainFault,
}

/// Why a chain entry is not accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainFault {
    #[error("the chain has no entry")]
    Empty,
    #[error("the first entry is not genesis")]
    NoGenesis,
    #[error("genesis comes only first")]
    SecondGenesis,
    #[error("it links {got:?}, not the entry before it, {want:?}")]
    Link { want: String, got: String },
    #[error("{0}")]
    Envelope(EnvelopeError),
    #[error("it is signed at level {}, not {}", .got.as_str(), .want.as_str())]
    Level { want: Level, got: Level },
    #[error("the key {0} may not sign it")]
    Signer(String),
    #[error("too few members signed this {}: it needs {rule}", .kind.as_str())]
    Count { kind: EntryKind, rule: SigningRule },
    #[error("the key {0} is not an uncompressed P-256 key")]
    BadKey(String),
    #[error("the key {0} is not a 32-byte raw Ed25519 key in unpadded base64url")]
    BadEd25519Key(String),
    #[error("the device label is empty, too long, or holds control characters")]
    BadLabel,
    #[error("a key of a device is at level machine or member, not {}", .0.as_str())]
    KeyLevel(Level),
    #[error("the key {0} is or was listed already")]
    KeyTaken(String),
    #[error("the signer {0} already has a key")]
    SignerTaken(Uuid),
    #[error("the member {0} is not live")]
    NoMember(Uuid),
    #[error("the member {0} is already live")]
    MemberTaken(Uuid),
    #[error("the member {0} was removed, and never comes in again")]
    Removed(Uuid),
    #[error("keys come in at least one at a time")]
    NoKeys,
    #[error("the key {0} it brings in did not sign it")]
    NoOwnSignature(String),
    #[error("it removes no member")]
    NoMembers,
    #[error("it names the member {0} twice")]
    NamedTwice(Uuid),
    #[error("the key {0} is not a live key of that member")]
    NoDevice(String),
    #[error("the holder {0} is not live")]
    NoHolder(Uuid),
    #[error("the holder {0} is already live")]
    HolderTaken(Uuid),
    #[error("the joined fleet {0} is already owned by another member")]
    JoinedControlTaken(Uuid),
    #[error("the replacement must change a key on a live holder of the same member")]
    InvalidRotation,
    #[error("the member {member} does not hold the role {role}")]
    NoRole { member: Uuid, role: String },
    #[error("the member {member} already holds the role {role}")]
    RoleHeld { member: Uuid, role: String },
    #[error("no member with a member-level key could meet the rule for {}: {rule}", .kind.as_str())]
    Unsatisfiable { kind: EntryKind, rule: SigningRule },
    #[error("{0} is not a hex SHA-256")]
    Hash(String),
    #[error("{0} is not an account nonce: 32 lowercase hex characters")]
    AccountId(String),
    #[error("the account {0} is suspended already")]
    Suspended(String),
    #[error(
        "it names {named} members and leaves {left}: a removal never names more than it leaves"
    )]
    Minority { named: usize, left: usize },
    #[error("the role member comes and goes only with membership")]
    MemberRole,
    #[error("another member's device key goes only with every other keyed member's signature")]
    Others,
    #[error("genesis is {got}, not the pinned fingerprint {pinned}")]
    Fingerprint { pinned: String, got: String },
    #[error("the chain does not hold the head {0} verified before: a rollback or a fork")]
    Rollback(String),
    #[error("the holder's own key did not sign its enrollment")]
    Possession,
    #[error("no member-level key of {0} signed it")]
    MemberKey(Uuid),
    #[error("the chat account or team is empty, too long, or holds spaces or control characters")]
    BadChat,
    #[error("the {} account {account} is linked already", .provider.as_str())]
    ChatTaken {
        provider: ChatProvider,
        team: String,
        account: String,
    },
    #[error("the {} account {account} is not linked", .provider.as_str())]
    NoChat {
        provider: ChatProvider,
        team: String,
        account: String,
    },
    #[error("no live holder signed this chat link")]
    HolderSignature,
    #[error("the chat sighting chain head {0:?} is not on this workspace's key chain")]
    SightingHead(String),
    #[error("the chat sighting timestamp is expired or too far in the future")]
    SightingTime,
    #[error("a workspace_key entry needs 1 signer, not {0}")]
    WorkspaceKeySigners(usize),
    #[error("the key chain does not need a new workspace key now")]
    WorkspaceKeyNotNeeded,
    #[error("workspace key epoch must be {want}, not {got}")]
    WorkspaceKeyEpoch { want: u64, got: u64 },
    #[error(
        "declared harness drivers must be sorted, unique, valid lowercase identifiers (at most {HARNESS_DECLARATIONS_MAX})"
    )]
    BadHarnesses,
}

impl Chain {
    /// Replays every entry from genesis and checks its link, its signatures and who must sign
    /// it (TRUST.md §3). Once a device or holder has pinned a `fingerprint` (its first use,
    /// which its person confirms with the chain's words), genesis must hash to it; a
    /// `known_head` it verified before must be in the chain, so a server can serve no older or
    /// forked chain.
    pub fn verify(
        entries: &[Envelope<ChainEntry>],
        fingerprint: Option<&str>,
        known_head: Option<&str>,
    ) -> Result<Chain, ChainError> {
        let at = |entry: usize| move |fault: ChainFault| ChainError { entry, fault };
        let (first, rest) = entries.split_first().ok_or(ChainError {
            entry: 0,
            fault: ChainFault::Empty,
        })?;
        let mut chain = Self::genesis(first).map_err(at(0))?;
        if let Some(pinned) = fingerprint.filter(|pinned| *pinned != chain.fingerprint) {
            return Err(at(0)(ChainFault::Fingerprint {
                pinned: pinned.to_owned(),
                got: chain.fingerprint.clone(),
            }));
        }
        for (index, entry) in rest.iter().enumerate() {
            chain.apply(entry).map_err(at(index + 1))?;
        }
        if let Some(known) = known_head.filter(|known| !chain.has(known)) {
            return Err(at(entries.len())(ChainFault::Rollback(known.to_owned())));
        }
        Ok(chain)
    }

    fn genesis(entry: &Envelope<ChainEntry>) -> Result<Chain, ChainFault> {
        let signers = entry.verify().map_err(ChainFault::Envelope)?;
        let ChainEntry::Genesis {
            workspace,
            creator,
            keys,
        } = &entry.body
        else {
            return Err(ChainFault::NoGenesis);
        };
        if !entry.chain_head.is_empty() {
            return Err(ChainFault::Link {
                want: String::new(),
                got: entry.chain_head.clone(),
            });
        }
        level(entry, Level::Member)?;
        let fingerprint = entry.hash();
        let mut chain = Chain {
            workspace: *workspace,
            head: fingerprint.clone(),
            hashes: vec![fingerprint.clone()],
            fingerprint,
            members: BTreeMap::new(),
            customized_roles: BTreeSet::new(),
            removed: BTreeSet::new(),
            keys: BTreeMap::new(),
            enrolled_signers: BTreeMap::new(),
            holder_key_history: BTreeMap::new(),
            listed: BTreeSet::new(),
            holders: BTreeMap::new(),
            joined_controls: BTreeMap::new(),
            rules: EntryKind::ALL
                .into_iter()
                .map(|kind| (kind, genesis_rule(kind)))
                .collect(),
            suspended: BTreeSet::new(),
            chats: BTreeMap::new(),
            policy_sha256: None,
            bundle_sha256: None,
            workspace_keys: BTreeMap::new(),
            workspace_key_needed: true,
            removals: Vec::new(),
            declared_harnesses: BTreeMap::new(),
            declared_harnesses_signers: BTreeSet::new(),
            declared_harnesses_entry: None,
        };
        // Every key genesis lists proves possession by signing; no other key signs it.
        let others = brought_in(&signers, keys)?;
        if let Some(key) = others.first() {
            return Err(ChainFault::Signer((*key).to_owned()));
        }
        chain.add_member(*creator, keys)?;
        chain.satisfiable()?;
        Ok(chain)
    }

    fn apply(&mut self, entry: &Envelope<ChainEntry>) -> Result<(), ChainFault> {
        let keys = entry.verify().map_err(ChainFault::Envelope)?;
        if entry.chain_head != self.head {
            return Err(ChainFault::Link {
                want: self.head.clone(),
                got: entry.chain_head.clone(),
            });
        }
        let about = self.about(&entry.body);
        let next_index = self.hashes.len();
        let mut pending_removal: Option<ChainRemoval> = None;
        let mut updated_harnesses = false;
        match &entry.body {
            ChainEntry::Genesis { .. } => return Err(ChainFault::SecondGenesis),
            ChainEntry::DeviceAdded {
                member,
                keys: added,
            } => {
                self.live(*member)?;
                // Each new key proves possession; 1 hard `member`-level signature from any live
                // workspace member (the member's older device or a teammate) admits it.
                let others = brought_in(&keys, added)?;
                if !self.meets(&one_member_rule(), entry, &others, &about)? {
                    return Err(ChainFault::MemberKey(*member));
                }
                added
                    .iter()
                    .try_for_each(|key| self.add_key(*member, key))?;
            }
            ChainEntry::DeviceRemoved { member, key } => {
                let by_self = self.by_member(entry, &keys, *member).is_ok();
                if !by_self && !self.meets(&others_rule(), entry, &keys, &about)? {
                    return Err(ChainFault::Others);
                }
                if self.keys.get(key).map(|device| device.member) != Some(*member) {
                    return Err(ChainFault::NoDevice(key.clone()));
                }
                self.keys.remove(key);
                self.workspace_key_needed = true;
                pending_removal = Some(ChainRemoval {
                    index: next_index,
                    entry_hash: String::new(),
                    kind: RemovalKind::DeviceRemoved,
                    members: vec![*member],
                    device_key: Some(key.clone()),
                    holder: None,
                });
                // Evict the removed key whether removed by the owner (lost/stolen Mac) or forced
                // by other members (`add_key` guarantees at most one live key per signer).
                self.enrolled_signers.remove(key);
            }
            ChainEntry::DeviceSealSet {
                member,
                signer,
                seal,
                label,
            } => {
                self.by_member(entry, &keys, *member)?;
                if let Some(seal_key) = seal {
                    parse_public_key(seal_key).map_err(|_| ChainFault::BadKey(seal_key.clone()))?;
                }
                let cleaned_label = match label.as_deref() {
                    Some(raw) => Some(validate_device_label(raw)?),
                    None => None,
                };
                let mut updated = false;
                for device in self.keys.values_mut() {
                    if device.member == *member && device.signer == *signer {
                        device.seal = seal.clone();
                        if let Some(ref clean) = cleaned_label {
                            device.label = Some(clean.clone());
                        }
                        updated = true;
                    }
                }
                if !updated {
                    return Err(ChainFault::NoDevice(signer.to_string()));
                }
            }
            ChainEntry::MemberAdded {
                member,
                keys: added,
            } => {
                let others = brought_in(&keys, added)?;
                self.by_rule(EntryKind::MemberAdded, entry, &others, &about)?;
                self.add_member(*member, added)?;
            }
            ChainEntry::MemberRemoved { members } => {
                if members.is_empty() {
                    return Err(ChainFault::NoMembers);
                }
                for (at, member) in members.iter().enumerate() {
                    if members[..at].contains(member) {
                        return Err(ChainFault::NamedTwice(*member));
                    }
                    self.live(*member)?;
                }
                // A non-minority removes: the keyed members it leaves are at least as many as the
                // keyed members it names, so no one member removes every other. A keyless member
                // signs nothing and counts on neither side.
                let named = members
                    .iter()
                    .filter(|member| self.has_member_key(**member))
                    .count();
                let left = self
                    .members
                    .keys()
                    .filter(|member| !members.contains(member) && self.has_member_key(**member))
                    .count();
                if left < named {
                    return Err(ChainFault::Minority { named, left });
                }
                self.by_rule(EntryKind::MemberRemoved, entry, &keys, &about)?;
                for member in members {
                    self.members.remove(member);
                    self.removed.insert(*member);
                }
                self.keys
                    .retain(|_, device| !members.contains(&device.member));
                self.holders
                    .retain(|_, holder| !members.contains(&holder.member));
                self.joined_controls
                    .retain(|_, control| !members.contains(&control.owner));
                self.enrolled_signers
                    .retain(|_, member| !members.contains(member));
                self.chats.retain(|_, owner| !members.contains(owner));
                self.declared_harnesses_signers
                    .retain(|member| !members.contains(member));
                self.workspace_key_needed = true;
                pending_removal = Some(ChainRemoval {
                    index: next_index,
                    entry_hash: String::new(),
                    kind: RemovalKind::MemberRemoved,
                    members: members.clone(),
                    device_key: None,
                    holder: None,
                });
            }
            ChainEntry::HolderEnrolled {
                holder,
                member,
                key,
                reader,
                touch,
            }
            | ChainEntry::HolderRotated {
                holder,
                member,
                key,
                reader,
                touch,
            } => {
                // The machine proves it holds its key; its member proves it is theirs.
                let (machine, people): (Vec<&str>, Vec<&str>) = keys
                    .iter()
                    .copied()
                    .partition(|signed| *signed == key.as_str());
                if machine.is_empty() {
                    return Err(ChainFault::Possession);
                }
                let rotating = matches!(&entry.body, ChainEntry::HolderRotated { .. });
                let current = self.holders.get(holder);
                let mut rotated_keys = false;
                match (rotating, current) {
                    (true, Some(old))
                        if old.member == *member
                            && (old.key != *key
                                || old.reader != *reader
                                || old.touch != *touch) =>
                    {
                        rotated_keys = old.key != *key || old.reader != *reader;
                    }
                    (true, _) => return Err(ChainFault::InvalidRotation),
                    (false, Some(_)) => return Err(ChainFault::HolderTaken(*holder)),
                    (false, None) => {}
                }
                if current.is_none_or(|old| old.key != *key) {
                    self.fresh_key(key)?;
                }
                parse_public_key(reader).map_err(|_| ChainFault::BadKey(reader.clone()))?;
                if let Some(touch_key) = touch {
                    parse_public_key(touch_key)
                        .map_err(|_| ChainFault::BadKey(touch_key.clone()))?;
                }
                self.by_member(entry, &people, *member)?;
                self.listed.insert(key.clone());
                self.enrolled_signers.insert(key.clone(), *member);
                self.holder_key_history
                    .entry(*holder)
                    .or_default()
                    .insert(key.clone());
                self.holders.insert(
                    *holder,
                    Holder {
                        member: *member,
                        key: key.clone(),
                        reader: reader.clone(),
                        touch: touch.clone(),
                    },
                );
                if rotated_keys {
                    self.workspace_key_needed = true;
                    pending_removal = Some(ChainRemoval {
                        index: next_index,
                        entry_hash: String::new(),
                        kind: RemovalKind::HolderRotated,
                        members: vec![*member],
                        device_key: None,
                        holder: Some(*holder),
                    });
                }
            }
            ChainEntry::HolderRetired { holder } => {
                let Some(old) = self.holders.get(holder) else {
                    return Err(ChainFault::NoHolder(*holder));
                };
                let owner = old.member;
                let old_key = old.key.clone();
                let by_self = matches!(
                    about.as_slice(),
                    [member] if self.by_member(entry, &keys, *member).is_ok()
                );
                if !by_self {
                    self.by_rule(EntryKind::HolderRetired, entry, &keys, &about)?;
                }
                self.holders.remove(holder);
                if !by_self {
                    self.enrolled_signers.remove(&old_key);
                    if let Some(all_holder_keys) = self.holder_key_history.remove(holder) {
                        for k in all_holder_keys {
                            self.enrolled_signers.remove(&k);
                        }
                    }
                }
                self.workspace_key_needed = true;
                pending_removal = Some(ChainRemoval {
                    index: next_index,
                    entry_hash: String::new(),
                    kind: RemovalKind::HolderRetired,
                    members: vec![owner],
                    device_key: None,
                    holder: Some(*holder),
                });
            }
            ChainEntry::RoleGranted { member, role } => {
                no_member_role(role)?;
                self.by_rule(EntryKind::RoleGranted, entry, &keys, &about)?;
                if !self.members.contains_key(member) {
                    return Err(ChainFault::NoMember(*member));
                }
                if self.holds(*member, role) {
                    return Err(ChainFault::RoleHeld {
                        member: *member,
                        role: role.clone(),
                    });
                }
                let roles = self
                    .members
                    .get_mut(member)
                    .ok_or(ChainFault::NoMember(*member))?;
                roles.insert(role.clone());
            }
            ChainEntry::RoleRemoved { member, role } => {
                no_member_role(role)?;
                self.by_rule(EntryKind::RoleRemoved, entry, &keys, &about)?;
                if !self.members.contains_key(member) {
                    return Err(ChainFault::NoMember(*member));
                }
                if self.is_default_standard_role(role) {
                    for member_roles in self.members.values_mut() {
                        member_roles.insert(role.clone());
                    }
                    self.customized_roles.insert(role.clone());
                }
                let roles = self
                    .members
                    .get_mut(member)
                    .ok_or(ChainFault::NoMember(*member))?;
                if !roles.remove(role) {
                    return Err(ChainFault::NoRole {
                        member: *member,
                        role: role.clone(),
                    });
                }
            }
            ChainEntry::RuleSet { kind, rule } => {
                self.by_rule(EntryKind::RuleSet, entry, &keys, &about)?;
                self.rules.insert(*kind, rule.clone());
            }
            ChainEntry::AccountSuspended { owner, nonce } => {
                if !is_nonce(nonce) {
                    return Err(ChainFault::AccountId(nonce.clone()));
                }
                self.by_self_or_rule(EntryKind::AccountSuspended, entry, &keys, &about)?;
                let account = account_id(&owner.to_string(), nonce);
                if !self.suspended.insert(account.clone()) {
                    return Err(ChainFault::Suspended(account));
                }
            }
            ChainEntry::PolicySet {
                policy_sha256,
                bundle_sha256,
                chain_rules,
            } => {
                if !is_sha256(policy_sha256) {
                    return Err(ChainFault::Hash(policy_sha256.clone()));
                }
                if let Some(bundle) = bundle_sha256
                    && !is_sha256(bundle)
                {
                    return Err(ChainFault::Hash(bundle.clone()));
                }
                if let Some(rules) = chain_rules {
                    for (&kind, rule) in rules {
                        self.validate_chain_rule(kind, rule)?;
                    }
                }
                if self.policy_set_changes_chain_rules(chain_rules.as_ref()) {
                    self.by_rule(EntryKind::RuleSet, entry, &keys, &about)?;
                } else {
                    self.by_rule(EntryKind::PolicySet, entry, &keys, &about)?;
                }
                self.policy_sha256 = Some(policy_sha256.clone());
                self.bundle_sha256 = bundle_sha256.clone();
                if chain_rules.is_some() {
                    self.rules = Self::effective_chain_rules(chain_rules.as_ref());
                }
            }
            ChainEntry::JoinedControlSet {
                machine,
                owner,
                ctrl_pk,
            } => {
                parse_ed25519_key(ctrl_pk)?;
                if self.listed.contains(ctrl_pk) {
                    return Err(ChainFault::KeyTaken(ctrl_pk.clone()));
                }
                if let Some(current) = self.joined_controls.get(machine)
                    && current.owner != *owner
                {
                    return Err(ChainFault::JoinedControlTaken(*machine));
                }
                self.by_member(entry, &keys, *owner)?;
                self.listed.insert(ctrl_pk.clone());
                self.joined_controls.insert(
                    *machine,
                    JoinedControl {
                        owner: *owner,
                        ctrl_pk: ctrl_pk.clone(),
                    },
                );
            }
            ChainEntry::ChatLinked {
                member,
                provider,
                team,
                account,
            } => {
                validate_chat_account(*provider, team, account)?;
                self.live(*member)?;
                let chat_key = ChatAccountKey {
                    provider: *provider,
                    team: team.clone(),
                    account: account.clone(),
                };
                if self.chats.contains_key(&chat_key) {
                    return Err(ChainFault::ChatTaken {
                        provider: *provider,
                        team: team.clone(),
                        account: account.clone(),
                    });
                }
                let (holder_sigs, people_sigs): (Vec<&str>, Vec<&str>) = keys
                    .iter()
                    .copied()
                    .partition(|signed| self.holders.values().any(|holder| holder.key == *signed));
                self.by_member(entry, &people_sigs, *member)?;
                match holder_sigs.as_slice() {
                    [] => return Err(ChainFault::HolderSignature),
                    [_one] => {}
                    [_, extra, ..] => return Err(ChainFault::Signer((*extra).to_owned())),
                }
                self.chats.insert(chat_key, *member);
            }
            ChainEntry::ChatUnlinked {
                provider,
                team,
                account,
            } => {
                validate_chat_account(*provider, team, account)?;
                let chat_key = ChatAccountKey {
                    provider: *provider,
                    team: team.clone(),
                    account: account.clone(),
                };
                let Some(&member) = self.chats.get(&chat_key) else {
                    return Err(ChainFault::NoChat {
                        provider: *provider,
                        team: team.clone(),
                        account: account.clone(),
                    });
                };
                if self.by_member(entry, &keys, member).is_err()
                    && !self.meets(&others_rule(), entry, &keys, &about)?
                {
                    return Err(ChainFault::Others);
                }
                self.chats.remove(&chat_key);
            }
            ChainEntry::WorkspaceKey { epoch, key_sha256 } => {
                level(entry, Level::Machine)?;
                let [signer] = keys.as_slice() else {
                    return Err(ChainFault::WorkspaceKeySigners(keys.len()));
                };
                if !self
                    .signer_for_key(signer)
                    .is_some_and(|s| s.level == Level::Machine)
                {
                    return Err(ChainFault::Signer((*signer).to_owned()));
                }
                if !is_sha256(key_sha256) {
                    return Err(ChainFault::Hash(key_sha256.clone()));
                }
                if !self.workspace_key_needed {
                    return Err(ChainFault::WorkspaceKeyNotNeeded);
                }
                let want = self.next_workspace_key_epoch();
                if *epoch != want {
                    return Err(ChainFault::WorkspaceKeyEpoch { want, got: *epoch });
                }
                self.workspace_keys.insert(*epoch, key_sha256.clone());
                self.workspace_key_needed = false;
            }
            ChainEntry::HarnessesSet { drivers } => {
                validate_declared_drivers(drivers)?;
                let rule = self.harness_declaration_rule();
                if !self.meets(&rule, entry, &keys, &about)? {
                    return Err(ChainFault::Count {
                        kind: EntryKind::PolicySet,
                        rule,
                    });
                }
                let signed_members: BTreeSet<Uuid> = keys
                    .iter()
                    .filter_map(|key| self.member_of(key, Level::Member))
                    .collect();
                let mut next = BTreeMap::new();
                for driver in drivers {
                    let added_at = self
                        .declared_harnesses
                        .get(driver)
                        .copied()
                        .unwrap_or(next_index);
                    next.insert(driver.clone(), added_at);
                }
                self.declared_harnesses = next;
                self.declared_harnesses_signers = signed_members;
                updated_harnesses = true;
            }
        }
        self.satisfiable()?;
        self.head = entry.hash();
        self.hashes.push(self.head.clone());
        if updated_harnesses {
            self.declared_harnesses_entry = Some(self.head.clone());
        }
        if let Some(mut removal) = pending_removal {
            removal.entry_hash = self.head.clone();
            self.removals.push(removal);
        }
        Ok(())
    }

    /// Adds a live member with the role `member` and its first keys.
    fn add_member(&mut self, member: Uuid, keys: &[Key]) -> Result<(), ChainFault> {
        if self.removed.contains(&member) {
            return Err(ChainFault::Removed(member));
        }
        if self.members.contains_key(&member) {
            return Err(ChainFault::MemberTaken(member));
        }
        if keys.is_empty() {
            return Err(ChainFault::NoKeys);
        }
        keys.iter().try_for_each(|key| self.add_key(member, key))?;
        self.members
            .insert(member, BTreeSet::from([MEMBER_ROLE.to_owned()]));
        Ok(())
    }

    fn add_key(&mut self, member: Uuid, key: &Key) -> Result<(), ChainFault> {
        if !matches!(key.level, Level::Machine | Level::Member) {
            return Err(ChainFault::KeyLevel(key.level));
        }
        if self.keys.values().any(|device| device.signer == key.signer) {
            return Err(ChainFault::SignerTaken(key.signer));
        }
        if let Some(ref seal) = key.seal {
            parse_public_key(seal).map_err(|_| ChainFault::BadKey(seal.clone()))?;
        }
        let cleaned_label = match key.label.as_deref() {
            Some(raw) => Some(validate_device_label(raw)?),
            None => None,
        };
        self.fresh_key(&key.key)?;
        self.listed.insert(key.key.clone());
        self.enrolled_signers.insert(key.key.clone(), member);
        self.keys.insert(
            key.key.clone(),
            Device {
                member,
                signer: key.signer,
                level: key.level,
                seal: key.seal.clone(),
                label: cleaned_label,
            },
        );
        Ok(())
    }

    /// A key that parses, and that no device or holder was ever listed with.
    fn fresh_key(&self, key: &str) -> Result<(), ChainFault> {
        parse_public_key(key).map_err(|_| ChainFault::BadKey(key.to_owned()))?;
        if self.listed.contains(key) {
            return Err(ChainFault::KeyTaken(key.to_owned()));
        }
        Ok(())
    }

    fn live(&self, member: Uuid) -> Result<(), ChainFault> {
        if self.members.contains_key(&member) {
            Ok(())
        } else {
            Err(ChainFault::NoMember(member))
        }
    }

    /// True when `role` is a built-in standard workspace role that has not been explicitly
    /// customized on this chain yet, so every live member holds it by default.
    fn is_default_standard_role(&self, role: &str) -> bool {
        crate::roles::is_standard_role(role) && !self.customized_roles.contains(role)
    }

    /// The live members who hold `role` and have a `member`-level key: those a rule can ask. A
    /// member with none signs nothing, so `all` and `others` do not wait for them.
    pub fn keyed<'a>(&'a self, role: &'a str) -> impl Iterator<Item = Uuid> + 'a {
        let default_standard = self.is_default_standard_role(role);
        self.members
            .iter()
            .filter(move |(_, roles)| default_standard || roles.contains(role))
            .map(|(member, _)| *member)
            .filter(|member| self.has_member_key(*member))
    }

    /// `member` has a live `member`-level key: they can sign for themselves and under a rule.
    pub fn has_member_key(&self, member: Uuid) -> bool {
        self.keys
            .values()
            .any(|device| device.member == member && device.level == Level::Member)
    }

    /// Every rule can still be met by members who hold its role and have a `member`-level
    /// key. An entry that breaks this would lock its kind forever.
    fn satisfiable(&self) -> Result<(), ChainFault> {
        for (kind, rule) in &self.rules {
            let keyed = self.keyed(&rule.role).count() as u64;
            let met = match rule.count {
                Count::Least(count) => count > 0 && keyed >= u64::from(count),
                Count::Every(_) => keyed > 0,
            };
            if !met {
                return Err(ChainFault::Unsatisfiable {
                    kind: *kind,
                    rule: rule.clone(),
                });
            }
        }
        Ok(())
    }

    /// At least one key signed, and every key is a `member`-level key of the live `member`.
    fn by_member(
        &self,
        entry: &Envelope<ChainEntry>,
        keys: &[&str],
        member: Uuid,
    ) -> Result<(), ChainFault> {
        level(entry, Level::Member)?;
        self.live(member)?;
        if keys.is_empty() {
            return Err(ChainFault::MemberKey(member));
        }
        for key in keys {
            if self.member_of(key, Level::Member) != Some(member) {
                return Err(ChainFault::Signer((*key).to_owned()));
            }
        }
        Ok(())
    }

    /// An entry about one member alone ([`Chain::about`]) is theirs to sign with their own
    /// key; else it is under the rule of `kind`.
    fn by_self_or_rule(
        &self,
        kind: EntryKind,
        entry: &Envelope<ChainEntry>,
        keys: &[&str],
        about: &[Uuid],
    ) -> Result<(), ChainFault> {
        if let [member] = about
            && self.by_member(entry, keys, *member).is_ok()
        {
            return Ok(());
        }
        self.by_rule(kind, entry, keys, about)
    }

    /// Every key is a `member`-level key of a member who holds the rule's role, and the
    /// distinct members who signed meet the rule's count. `others` asks no member of `about`.
    fn by_rule(
        &self,
        kind: EntryKind,
        entry: &Envelope<ChainEntry>,
        keys: &[&str],
        about: &[Uuid],
    ) -> Result<(), ChainFault> {
        let rule = self.rule(kind);
        if !self.meets(rule, entry, keys, about)? {
            return Err(ChainFault::Count {
                kind,
                rule: rule.clone(),
            });
        }
        Ok(())
    }

    /// Whether the distinct members who signed with `keys` meet `rule`; an error where a key is
    /// no `member`-level key of a member who holds its role.
    fn meets(
        &self,
        rule: &SigningRule,
        entry: &Envelope<ChainEntry>,
        keys: &[&str],
        about: &[Uuid],
    ) -> Result<bool, ChainFault> {
        level(entry, Level::Member)?;
        let mut signed = BTreeSet::new();
        for key in keys {
            match self.member_of(key, Level::Member) {
                Some(member) if self.holds(member, &rule.role) => {
                    signed.insert(member);
                }
                _ => return Err(ChainFault::Signer((*key).to_owned())),
            }
        }
        Ok(match rule.count {
            Count::Least(count) => signed.len() as u64 >= u64::from(count),
            Count::Every(every) => {
                let asked = |member: &Uuid| every == Every::All || !about.contains(member);
                !signed.is_empty()
                    && self
                        .keyed(&rule.role)
                        .filter(asked)
                        .all(|member| signed.contains(&member))
            }
        })
    }

    /// The live members whose signature `entry` still needs and who have not signed it, and how
    /// many of them must still sign: for a holder enrolled, that member; for a device added, any
    /// 1 keyed live member (self or teammate); under its kind's rule, the keyed members the rule
    /// asks, every one of them for `all` and `others`, and for a number what it still lacks of
    /// the keyed role holders. Whom a `trust_entry` card goes to. The signatures are read, not
    /// verified: only the chain's check of the entry decides.
    pub fn owed(&self, entry: &Envelope<ChainEntry>) -> OwedSigners {
        let signed: BTreeSet<Uuid> = entry
            .signatures
            .iter()
            .filter_map(|signed| self.member_of(&signed.key, Level::Member))
            .collect();
        let rule = match &entry.body {
            ChainEntry::Genesis { .. } | ChainEntry::WorkspaceKey { .. } => {
                return OwedSigners {
                    members: Vec::new(),
                    needed: 0,
                };
            }
            ChainEntry::HolderEnrolled { member, .. }
            | ChainEntry::HolderRotated { member, .. }
            | ChainEntry::DeviceSealSet { member, .. }
            | ChainEntry::JoinedControlSet { owner: member, .. }
            | ChainEntry::ChatLinked { member, .. } => {
                let members = if signed.contains(member) {
                    Vec::new()
                } else {
                    vec![*member]
                };
                let needed = members.len();
                return OwedSigners { members, needed };
            }
            ChainEntry::DeviceAdded { .. } => one_member_rule(),
            ChainEntry::DeviceRemoved { .. } | ChainEntry::ChatUnlinked { .. } => others_rule(),
            ChainEntry::MemberAdded { .. } => self.rule(EntryKind::MemberAdded).clone(),
            ChainEntry::MemberRemoved { .. } => self.rule(EntryKind::MemberRemoved).clone(),
            ChainEntry::HolderRetired { .. } => self.rule(EntryKind::HolderRetired).clone(),
            ChainEntry::RoleGranted { .. } => self.rule(EntryKind::RoleGranted).clone(),
            ChainEntry::RoleRemoved { .. } => self.rule(EntryKind::RoleRemoved).clone(),
            ChainEntry::RuleSet { .. } => self.rule(EntryKind::RuleSet).clone(),
            ChainEntry::AccountSuspended { .. } => self.rule(EntryKind::AccountSuspended).clone(),
            ChainEntry::PolicySet { chain_rules, .. } => {
                if self.policy_set_changes_chain_rules(chain_rules.as_ref()) {
                    self.rule(EntryKind::RuleSet).clone()
                } else {
                    self.rule(EntryKind::PolicySet).clone()
                }
            }
            ChainEntry::HarnessesSet { .. } => self.harness_declaration_rule(),
        };
        let about = self.about(&entry.body);
        let others = rule.count == Count::Every(Every::Others);
        let members: Vec<Uuid> = self
            .keyed(&rule.role)
            .filter(|member| !(others && about.contains(member)) && !signed.contains(member))
            .collect();
        let needed = match rule.count {
            Count::Least(count) => {
                let have = self
                    .keyed(&rule.role)
                    .filter(|member| signed.contains(member))
                    .count();
                (count as usize).saturating_sub(have)
            }
            Count::Every(_) => members.len(),
        };
        let members = if needed == 0 { Vec::new() } else { members };
        OwedSigners { members, needed }
    }

    /// The member who can sign `entry` alone as self-authorization (`Chain::apply`'s self-path),
    /// when that member currently holds a live `member`-level key able to sign the entry.
    ///
    /// Covers `AccountSuspended`, `HolderRetired`, `DeviceRemoved` (only when the member holds at
    /// least one other live `member`-level key besides the key being removed), and `ChatUnlinked`.
    pub fn self_signer(&self, entry: &ChainEntry) -> Option<Uuid> {
        match entry {
            ChainEntry::AccountSuspended { owner, .. } => {
                self.has_member_key(*owner).then_some(*owner)
            }
            ChainEntry::HolderRetired { holder } => self
                .holders
                .get(holder)
                .map(|live| live.member)
                .filter(|member| self.has_member_key(*member)),
            ChainEntry::DeviceRemoved { member, key } => self
                .keys
                .iter()
                .any(|(live_key, device)| {
                    device.member == *member && device.level == Level::Member && live_key != key
                })
                .then_some(*member),
            ChainEntry::ChatUnlinked {
                provider,
                team,
                account,
            } => self
                .chat_member(*provider, team, account)
                .filter(|member| self.has_member_key(*member)),
            _ => None,
        }
    }

    /// The members `entry` is about (TRUST.md §3): whom `others` does not ask, and, for a
    /// device, holder or account of one member, the member who signs it alone. A holder the
    /// chain does not list is about no one.
    pub fn about(&self, entry: &ChainEntry) -> Vec<Uuid> {
        match entry {
            ChainEntry::Genesis { .. }
            | ChainEntry::MemberAdded { .. }
            | ChainEntry::RuleSet { .. }
            | ChainEntry::PolicySet { .. }
            | ChainEntry::WorkspaceKey { .. }
            | ChainEntry::HarnessesSet { .. } => Vec::new(),
            ChainEntry::MemberRemoved { members } => members.clone(),
            ChainEntry::DeviceAdded { member, .. }
            | ChainEntry::DeviceRemoved { member, .. }
            | ChainEntry::DeviceSealSet { member, .. }
            | ChainEntry::HolderEnrolled { member, .. }
            | ChainEntry::HolderRotated { member, .. }
            | ChainEntry::RoleGranted { member, .. }
            | ChainEntry::RoleRemoved { member, .. }
            | ChainEntry::AccountSuspended { owner: member, .. }
            | ChainEntry::JoinedControlSet { owner: member, .. }
            | ChainEntry::ChatLinked { member, .. } => vec![*member],
            ChainEntry::HolderRetired { holder } => self
                .holders
                .get(holder)
                .map(|live| live.member)
                .into_iter()
                .collect(),
            ChainEntry::ChatUnlinked {
                provider,
                team,
                account,
            } => self
                .chat_member(*provider, team, account)
                .into_iter()
                .collect(),
        }
    }

    fn member_of(&self, key: &str, level: Level) -> Option<Uuid> {
        self.keys
            .get(key)
            .filter(|device| device.level == level)
            .map(|device| device.member)
    }

    /// The workspace that genesis names.
    pub fn workspace(&self) -> Uuid {
        self.workspace
    }

    /// The hash of genesis.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// The hash of the newest entry.
    pub fn head(&self) -> &str {
        &self.head
    }

    /// The words two members compare out of band, to confirm one chain (§3): [`hash_words`]
    /// of the head.
    pub fn words(&self) -> String {
        hash_words(&self.head)
    }

    /// The hash of every entry, in order: genesis first, `head` last.
    pub fn hashes(&self) -> &[String] {
        &self.hashes
    }

    /// `hash` is the hash of an entry of this chain: an envelope whose `chain_head` it is was
    /// signed in this workspace.
    pub fn has(&self, hash: &str) -> bool {
        self.hashes.iter().any(|known| known == hash)
    }

    /// 0-based index of `hash` on this chain (genesis is `0`), if present.
    pub fn index_of(&self, hash: &str) -> Option<usize> {
        self.hashes.iter().position(|known| known == hash)
    }

    /// `member` is live in the chain.
    pub fn is_member(&self, member: Uuid) -> bool {
        self.members.contains_key(&member)
    }

    /// `key` is a live key of a device of `member` at `level`.
    pub fn is_device(&self, key: &str, member: Uuid, level: Level) -> bool {
        self.member_of(key, level) == Some(member)
    }

    /// The live device key `key`.
    pub fn device(&self, key: &str) -> Option<&Device> {
        self.keys.get(key)
    }

    /// Resolve any live signing key on this chain — either an enrolled device key (`self.keys`)
    /// or an enrolled holder machine key (`self.holders`) — whose owning member is still live.
    pub fn signer_for_key(&self, key: &str) -> Option<ChainSigner> {
        if let Some(device) = self.keys.get(key)
            && device.level != Level::Steery
            && self.is_member(device.member)
        {
            return Some(ChainSigner {
                member: device.member,
                id: device.signer,
                level: device.level,
                is_holder: false,
            });
        }
        self.holders
            .iter()
            .find(|(_, holder)| holder.key == key && self.is_member(holder.member))
            .map(|(&holder_id, holder)| ChainSigner {
                member: holder.member,
                id: holder_id,
                level: Level::Machine,
                is_holder: true,
            })
    }

    /// Whether `member` is live and holds at least one live device or holder signing key.
    pub fn has_any_signer(&self, member: Uuid) -> bool {
        self.is_member(member)
            && (self
                .keys
                .values()
                .any(|device| device.member == member && device.level != Level::Steery)
                || self.holders.values().any(|holder| holder.member == member))
    }

    /// Every live device key on this chain (`public_key -> Device`).
    pub fn devices(&self) -> impl Iterator<Item = (&str, &Device)> {
        self.keys.iter().map(|(k, d)| (k.as_str(), d))
    }

    /// Every device, holder, and joined-fleet control key ever listed on the chain.
    pub fn listed_keys(&self) -> &BTreeSet<String> {
        &self.listed
    }

    /// Every removed member UUID on the chain (none may re-enter).
    pub fn removed_members(&self) -> &BTreeSet<Uuid> {
        &self.removed
    }

    /// `key` was listed on the chain at some point (whether still live or since removed).
    pub fn was_listed(&self, key: &str) -> bool {
        self.listed.contains(key)
    }

    /// Every live device signing key currently enrolled in the chain.
    pub fn device_keys(&self) -> impl Iterator<Item = (&str, &Device)> {
        self.keys.iter().map(|(k, d)| (k.as_str(), d))
    }

    /// Every device and holder signing public key enrolled on this chain that has not been
    /// revoked (`MemberRemoved`, `DeviceRemoved`, or forced `HolderRetired`), paired with its
    /// owning member UUID. Allows verifying historical signatures across routine key rotation and
    /// owner self-retirement while rejecting revoked members, removed devices, and forcibly
    /// retired holders (including all earlier rotated keys of that holder/device).
    pub fn historical_signers(&self) -> impl Iterator<Item = (&str, Uuid)> {
        self.enrolled_signers
            .iter()
            .map(|(k, member)| (k.as_str(), *member))
    }

    /// The live member owning the enrolled device signer `signer`, if any.
    pub fn device_owner(&self, signer: Uuid) -> Option<Uuid> {
        self.keys
            .values()
            .find(|device| device.signer == signer)
            .map(|device| device.member)
    }

    /// The live signing public key for `member`'s enrolled device `signer`, if any.
    pub fn device_key_for(&self, member: Uuid, signer: Uuid) -> Option<&str> {
        self.keys
            .iter()
            .find(|(_, device)| device.member == member && device.signer == signer)
            .map(|(key, _)| key.as_str())
    }

    /// All live public keys registered under `signer` on this chain (a device signer id may hold
    /// both a `Level::Machine` key and a `Level::Member` key).
    pub fn signer_public_keys(&self, signer: Uuid) -> Vec<(&str, &Device)> {
        self.keys
            .iter()
            .filter(|(_, device)| device.signer == signer)
            .map(|(pub_key, device)| (pub_key.as_str(), device))
            .collect()
    }

    /// Whether `member` owns at least one live enrolled device signer in `machines`.
    pub fn owns_any_machine(&self, member: Uuid, machines: &BTreeSet<Uuid>) -> bool {
        self.keys
            .values()
            .any(|device| device.member == member && machines.contains(&device.signer))
    }

    /// Whether `member` has at least one live enrolled device key in the chain.
    pub fn has_any_device(&self, member: Uuid) -> bool {
        self.keys.values().any(|device| device.member == member)
    }

    /// All live devices of `member` that published a biometric sealed-value key, deduplicated by
    /// public key and sorted deterministically by label then signer.
    pub fn sealed_devices(&self, member: Uuid) -> Vec<SealedDevice> {
        let mut by_seal: BTreeMap<&str, SealedDevice> = BTreeMap::new();
        for device in self.keys.values() {
            if device.member != member {
                continue;
            }
            let Some(ref seal) = device.seal else {
                continue;
            };
            by_seal
                .entry(seal.as_str())
                .and_modify(|existing| {
                    if existing.label.is_none() && device.label.is_some() {
                        existing.label = device.label.clone();
                    }
                })
                .or_insert_with(|| SealedDevice {
                    signer: device.signer,
                    seal: seal.clone(),
                    label: device.label.clone(),
                });
        }
        let mut out: Vec<SealedDevice> = by_seal.into_values().collect();
        out.sort_by(|a, b| a.label.cmp(&b.label).then_with(|| a.signer.cmp(&b.signer)));
        out
    }

    /// Every live member currently listed in the chain.
    pub fn live_members(&self) -> Vec<Uuid> {
        self.members.keys().copied().collect()
    }

    /// The live holder `holder`.
    pub fn holder(&self, holder: Uuid) -> Option<&Holder> {
        self.holders.get(&holder)
    }

    /// Every live enrolled holder machine belonging to `member`, in deterministic order.
    pub fn holders_for_member(&self, member: Uuid) -> Vec<(Uuid, &Holder)> {
        self.holders
            .iter()
            .filter(|(_, holder)| holder.member == member)
            .map(|(id, holder)| (*id, holder))
            .collect()
    }

    /// Every live holder currently enrolled in the chain.
    pub fn holders(&self) -> impl Iterator<Item = (Uuid, &Holder)> {
        self.holders.iter().map(|(&id, holder)| (id, holder))
    }

    /// Whether the chain has at least one live holder enrolled.
    pub fn has_holders(&self) -> bool {
        !self.holders.is_empty()
    }

    /// The live joined-fleet TLS 1.3 control key anchored for `machine`, if any.
    pub fn joined_control(&self, machine: Uuid) -> Option<&JoinedControl> {
        self.joined_controls.get(&machine)
    }

    /// Every live joined-fleet TLS 1.3 control key anchored on this chain.
    pub fn joined_controls(&self) -> impl Iterator<Item = (Uuid, &JoinedControl)> {
        self.joined_controls
            .iter()
            .map(|(&machine, control)| (machine, control))
    }

    /// Verify a holder-signed [`ChatSighting`] envelope against this verified key chain at `now`.
    ///
    /// Checks cryptographic P-256 signature validity (`Envelope::verify`), `Level::Machine`,
    /// non-empty `envelope.chain_head` present on this chain (`self.has`), bounded freshness
    /// (`<= CHAT_SIGHTING_MAX_AGE` old, `<= ACT_WINDOW` ahead) on both `envelope.at` and
    /// `body.at`, valid `(provider, team, account)`, bounded non-control optional text fields,
    /// and exact 1 signature from a live holder currently enrolled on this chain. Returns that
    /// live holder's machine id.
    pub fn verify_chat_sighting(
        &self,
        envelope: &Envelope<ChatSighting>,
        now: impl Into<jiff::Timestamp>,
    ) -> Result<Uuid, ChainFault> {
        let now = now.into();
        let signers = envelope.verify().map_err(ChainFault::Envelope)?;
        if envelope.level != Level::Machine {
            return Err(ChainFault::Level {
                want: Level::Machine,
                got: envelope.level,
            });
        }
        if envelope.chain_head.is_empty() || !self.has(&envelope.chain_head) {
            return Err(ChainFault::SightingHead(envelope.chain_head.clone()));
        }
        let check_fresh = |ts: &Timestamp| -> Result<(), ChainFault> {
            let instant: jiff::Timestamp = ts
                .parse()
                .map_err(|_| ChainFault::Envelope(EnvelopeError::At(ts.as_str().to_owned())))?;
            if instant.duration_since(now) > ACT_WINDOW
                || now.duration_since(instant) > CHAT_SIGHTING_MAX_AGE
            {
                return Err(ChainFault::SightingTime);
            }
            Ok(())
        };
        check_fresh(&envelope.at)?;
        check_fresh(&envelope.body.at)?;
        validate_chat_account(
            envelope.body.provider,
            &envelope.body.team,
            &envelope.body.account,
        )?;
        let valid_text = |text: &str| {
            text.chars().count() <= CHAT_SIGHTING_TEXT_MAX && !text.chars().any(char::is_control)
        };
        if let Some(name) = envelope.body.name.as_deref()
            && !valid_text(name)
        {
            return Err(ChainFault::BadChat);
        }
        if let Some(email) = envelope.body.email.as_deref()
            && !valid_text(email)
        {
            return Err(ChainFault::BadChat);
        }
        if let Some(team_name) = envelope.body.team_name.as_deref()
            && !valid_text(team_name)
        {
            return Err(ChainFault::BadChat);
        }
        if let Some(excerpt) = envelope.body.excerpt.as_deref()
            && !valid_text(excerpt)
        {
            return Err(ChainFault::BadChat);
        }
        if signers.len() != 1 {
            return Err(ChainFault::HolderSignature);
        }
        let signer_key = signers[0];
        let Some((holder_id, _)) = self
            .holders
            .iter()
            .find(|(_, holder)| holder.key == signer_key)
        else {
            return Err(ChainFault::Signer(signer_key.to_owned()));
        };
        Ok(*holder_id)
    }

    /// The live member `member` holds the named role (explicitly granted on the chain, or an
    /// uncustomized built-in standard workspace role held by all live members by default).
    pub fn holds(&self, member: Uuid, role: &str) -> bool {
        self.members
            .get(&member)
            .is_some_and(|roles| roles.contains(role) || self.is_default_standard_role(role))
    }

    /// True when a built-in standard workspace role has been explicitly customized on this chain.
    pub fn role_customized(&self, role: &str) -> bool {
        self.customized_roles.contains(role)
    }

    /// Built-in standard workspace roles explicitly customized on this chain.
    pub fn customized_roles(&self) -> &BTreeSet<String> {
        &self.customized_roles
    }

    /// The explicit roles recorded for live member `member` on the chain; none for a member the
    /// chain does not list.
    pub fn roles(&self, member: Uuid) -> Vec<String> {
        self.members
            .get(&member)
            .map(|roles| roles.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Every live member currently holding `role` (explicitly or via an uncustomized built-in
    /// standard workspace role), in deterministic UUID order.
    pub fn role_members(&self, role: &str) -> Vec<Uuid> {
        let default_standard = self.is_default_standard_role(role);
        self.members
            .iter()
            .filter(|(_, roles)| default_standard || roles.contains(role))
            .map(|(member, _)| *member)
            .collect()
    }

    /// Every effective role live member `member` holds, combining explicit chain roles with any
    /// uncustomized built-in standard workspace roles.
    pub fn effective_roles(&self, member: Uuid) -> Vec<String> {
        let Some(explicit) = self.members.get(&member) else {
            return Vec::new();
        };
        let mut combined = explicit.clone();
        for standard in crate::roles::STANDARD_ROLE_NAMES {
            if !self.customized_roles.contains(standard) {
                combined.insert(standard.to_owned());
            }
        }
        combined.into_iter().collect()
    }

    /// Who signs entries of `kind` now.
    pub fn rule(&self, kind: EntryKind) -> &SigningRule {
        &self.rules[&kind]
    }

    /// An `account_suspended` entry stopped `account`.
    pub fn suspended(&self, account: &str) -> bool {
        self.suspended.contains(account)
    }

    /// Every suspended account id on this chain.
    pub fn suspended_accounts(&self) -> &BTreeSet<String> {
        &self.suspended
    }

    /// The live member who linked chat account `(provider, team, account)` on this key chain,
    /// if any.
    pub fn chat_member(&self, provider: ChatProvider, team: &str, account: &str) -> Option<Uuid> {
        self.chats
            .get(&ChatAccountKey {
                provider,
                team: team.to_owned(),
                account: account.to_owned(),
            })
            .copied()
    }

    /// Every live linked external chat account on this key chain.
    pub fn chats(&self) -> impl Iterator<Item = (&ChatAccountKey, Uuid)> {
        self.chats.iter().map(|(key, &member)| (key, member))
    }

    /// Every live linked chat account belonging to `member` for `(provider, team)`.
    pub fn chat_accounts_for_member(
        &self,
        member: Uuid,
        provider: ChatProvider,
        team: &str,
    ) -> Vec<&str> {
        self.chats
            .iter()
            .filter(|(key, owner)| {
                **owner == member && key.provider == provider && key.team == team
            })
            .map(|(key, _)| key.account.as_str())
            .collect()
    }

    /// The newest trust-chain-signed SHA-256 hex hash of the workspace's escalation policy
    /// weave text, if a member has signed one via `ChainEntry::PolicySet`.
    pub fn policy_sha256(&self) -> Option<&str> {
        self.policy_sha256.as_deref()
    }

    /// The newest trust-chain-signed SHA-256 hex hash of the compiled policy weave bundle, if set.
    pub fn bundle_sha256(&self) -> Option<&str> {
        self.bundle_sha256.as_deref()
    }

    /// Effective signing rule for standing workspace harness declarations (`HarnessesSet` and
    /// `verify_harness_declaration`): uses the workspace's `PolicySet` rule, substituting `"admin"`
    /// when `PolicySet` names the default `"member"` role.
    pub fn harness_declaration_rule(&self) -> SigningRule {
        let policy_rule = self.rule(EntryKind::PolicySet);
        let role = if policy_rule.role == MEMBER_ROLE {
            "admin".to_owned()
        } else {
            policy_rule.role.clone()
        };
        SigningRule {
            role,
            count: policy_rule.count,
        }
    }

    /// Whether standing harness declarations are explicitly governed on this chain (either
    /// `PolicySet` or `"admin"` has been customized away from the default single-member rule).
    pub fn harness_declaration_governed(&self) -> bool {
        let policy_rule = self.rule(EntryKind::PolicySet);
        let policy_customized =
            policy_rule.role != MEMBER_ROLE || policy_rule.count != Count::Least(1);
        policy_customized || self.role_customized("admin")
    }

    /// Every standing harness driver currently anchored on this chain via `HarnessesSet`.
    pub fn declared_harnesses(&self) -> impl Iterator<Item = &str> {
        self.declared_harnesses.keys().map(String::as_str)
    }

    /// Whether `driver` is currently active in this chain's newest `HarnessesSet` entry.
    pub fn harness_declared(&self, driver: &str) -> bool {
        self.declared_harnesses.contains_key(driver)
    }

    /// 0-based chain index where `driver` most recently entered the active `HarnessesSet`.
    pub fn declared_harness_added_index(&self, driver: &str) -> Option<usize> {
        self.declared_harnesses.get(driver).copied()
    }

    /// Distinct live workspace members who signed the newest `HarnessesSet` entry.
    pub fn declared_harnesses_signers(&self) -> &BTreeSet<Uuid> {
        &self.declared_harnesses_signers
    }

    /// Hash of the newest `HarnessesSet` entry on this chain, if any.
    pub fn declared_harnesses_entry(&self) -> Option<&str> {
        self.declared_harnesses_entry.as_deref()
    }

    /// Full effective `chain.*` signing rule table produced when applying `overrides`: any
    /// [`EntryKind`] omitted from `overrides` inherits its genesis rule (`>= 1` biometric).
    pub fn effective_chain_rules(
        overrides: Option<&BTreeMap<EntryKind, SigningRule>>,
    ) -> BTreeMap<EntryKind, SigningRule> {
        EntryKind::ALL
            .into_iter()
            .map(|kind| {
                let rule = overrides
                    .and_then(|map| map.get(&kind))
                    .cloned()
                    .unwrap_or_else(|| genesis_rule(kind));
                (kind, rule)
            })
            .collect()
    }

    /// Whether a `ChainEntry::PolicySet` carrying `chain_rules` changes any effective `EntryKind`
    /// signing rule compared to this chain's current rules.
    pub fn policy_set_changes_chain_rules(
        &self,
        chain_rules: Option<&BTreeMap<EntryKind, SigningRule>>,
    ) -> bool {
        let Some(overrides) = chain_rules else {
            return false;
        };
        let next = Self::effective_chain_rules(Some(overrides));
        next != self.rules
    }

    /// Verify that a candidate `chain.*` governance rule is well-formed (`>= 1` biometric) and
    /// satisfiable by this chain's live keyed members (non-lockout invariant).
    pub fn validate_chain_rule(
        &self,
        kind: EntryKind,
        rule: &SigningRule,
    ) -> Result<(), ChainFault> {
        if rule.role.trim().is_empty() || matches!(rule.count, Count::Least(0)) {
            return Err(ChainFault::Unsatisfiable {
                kind,
                rule: rule.clone(),
            });
        }
        let keyed_count = self.keyed(&rule.role).count();
        let satisfiable = match rule.count {
            Count::Least(need) => keyed_count >= need as usize,
            Count::Every(Every::All) => keyed_count >= 1,
            // In a 1-member workspace `others` still validates (no other member can be removed
            // without violating minority invariant), while requiring at least 1 live keyed holder of
            // `rule.role` so a nonexistent role never locks the chain.
            Count::Every(Every::Others) => keyed_count >= 1,
        };
        if !satisfiable {
            return Err(ChainFault::Unsatisfiable {
                kind,
                rule: rule.clone(),
            });
        }
        Ok(())
    }

    /// Every workspace key named on the chain (`epoch -> key_sha256`), starting at epoch 1.
    pub fn workspace_keys(&self) -> &BTreeMap<u64, String> {
        &self.workspace_keys
    }

    /// Newest workspace key epoch named on the chain (`None` when the chain names no key yet).
    pub fn workspace_key_epoch(&self) -> Option<u64> {
        self.workspace_keys.keys().next_back().copied()
    }

    /// Expected epoch number of the next `workspace_key` entry (`1` when none is named yet,
    /// `newest + 1` thereafter).
    pub fn next_workspace_key_epoch(&self) -> u64 {
        self.workspace_key_epoch().unwrap_or(0) + 1
    }

    /// Expected `key_sha256` recorded on the chain for workspace key `epoch`, if named.
    pub fn workspace_key_sha256(&self, epoch: u64) -> Option<&str> {
        self.workspace_keys.get(&epoch).map(String::as_str)
    }

    /// Whether the chain needs a new workspace key: true when no key is named yet, or when a
    /// member, device, or holder was removed after the newest named key.
    pub fn needs_workspace_key(&self) -> bool {
        self.workspace_key_needed
    }

    /// Whether the 32-byte workspace root `key` matches the `workspace_key` entry for `epoch`.
    pub fn verify_workspace_key(&self, epoch: u64, key: &[u8; 32]) -> bool {
        self.workspace_keys
            .get(&epoch)
            .is_some_and(|expected| expected == &workspace_key_sha256(self.workspace, epoch, key))
    }

    /// Every removal (`member_removed`, `device_removed`, `holder_retired`) replayed on this
    /// chain, in chain order.
    pub fn removals(&self) -> &[ChainRemoval] {
        &self.removals
    }

    /// 0-based position of `hash` in this chain (genesis is `0`), if present.
    pub fn position(&self, hash: &str) -> Option<usize> {
        self.hashes.iter().position(|known| known == hash)
    }

    /// Whether a machine whose newest verified chain head is `seen_head` has observed the entry
    /// `target_hash` on this chain.
    pub fn head_saw(&self, seen_head: &str, target_hash: &str) -> bool {
        matches!(
            (self.position(seen_head), self.position(target_hash)),
            (Some(seen), Some(target)) if seen >= target
        )
    }

    /// Whether `holder` was retired on this chain and is not currently live.
    pub fn is_retired_holder(&self, holder: Uuid) -> bool {
        !self.holders.contains_key(&holder)
            && self.removals.iter().any(|removal| {
                removal.kind == RemovalKind::HolderRetired && removal.holder == Some(holder)
            })
    }

    /// Whether the workspace key chain holds a member-signed `PolicySet` pinning the empty
    /// policy weave (`EMPTY_POLICY_SHA256`, autonomous operational base).
    pub fn is_signed_empty_policy(&self) -> bool {
        self.policy_sha256
            .as_deref()
            .is_some_and(|sha| sha == policy_text_sha256(""))
    }

    /// Verify workspace escalation policy text against this verified key chain and return its
    /// exact verified state.
    ///
    /// - If the chain carries a member-signed `policy_set` hash, the policy text's exact SHA-256
    ///   must match it (preventing server tampering or silent rollback). An intentionally signed
    ///   empty policy returns [`VerifiedWorkspacePolicy::SignedEmpty`].
    /// - If no `policy_set` entry has been recorded yet, empty or whitespace-only text is refused
    ///   as [`PolicyRefusal::Empty`] and only the exact built-in
    ///   `DEFAULT_WORKSPACE_WEAVE` is accepted as
    ///   [`VerifiedWorkspacePolicy::BuiltinDefault`].
    pub fn verify_workspace_policy_state_with_default(
        &self,
        policy_text: &str,
        default_workspace_weave: &str,
    ) -> Result<VerifiedWorkspacePolicy, PolicyRefusal> {
        let got = policy_text_sha256(policy_text);
        match self.policy_sha256.as_deref() {
            Some(expected) => {
                if got == expected {
                    if policy_text.trim().is_empty() {
                        Ok(VerifiedWorkspacePolicy::SignedEmpty)
                    } else {
                        Ok(VerifiedWorkspacePolicy::SignedCustom)
                    }
                } else {
                    Err(PolicyRefusal::HashMismatch {
                        expected: expected.to_owned(),
                        got,
                    })
                }
            }
            None => {
                if policy_text.trim().is_empty() {
                    Err(PolicyRefusal::Empty)
                } else if policy_text == default_workspace_weave {
                    Ok(VerifiedWorkspacePolicy::BuiltinDefault)
                } else {
                    Err(PolicyRefusal::UnsignedCustom { got })
                }
            }
        }
    }

    /// `entry` appended to this chain, as [`Chain::verify`] would apply it: the chain after
    /// it, or why not. A device checks a co-signed entry with it before it signs or puts it.
    pub fn with(&self, entry: &Envelope<ChainEntry>) -> Result<Chain, ChainFault> {
        let mut next = self.clone();
        next.apply(entry)?;
        Ok(next)
    }

    /// The live holder whose key alone signed `envelope` at level `machine`, on a head of this
    /// chain: how a device checks a receipt.
    pub fn holder_signed<B: Body>(&self, envelope: &Envelope<B>) -> Option<Uuid> {
        let keys = envelope.verify().ok()?;
        let [key] = keys[..] else {
            return None;
        };
        if envelope.level != Level::Machine || !self.has(&envelope.chain_head) {
            return None;
        }
        self.holders
            .iter()
            .find(|(_, holder)| holder.key == key)
            .map(|(id, _)| *id)
    }
}

/// Body of a signed `head_seen` envelope.
/// Signed at level `machine` after syncing the workspace key chain.
/// The envelope's `chain_head` names the newest entry that this machine verified.
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "TrustHeadSeen"))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeadSeen {
    /// Workspace whose key chain this machine synced.
    pub workspace: Uuid,
    /// Machine key id reporting its synced head.
    pub machine: Uuid,
}

impl Body for HeadSeen {
    const KIND: Kind = Kind::HeadSeen;
}

/// Verified summary returned by [`verify_head_seen`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHeadSeen {
    pub member: Uuid,
    pub signer_key: String,
    pub chain_head: String,
    pub position: usize,
}

/// Why a `head_seen` envelope was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HeadSeenRefusal {
    #[error("{0}")]
    Envelope(EnvelopeError),
    #[error("head_seen must be signed at level machine, not {}", .0.as_str())]
    Level(Level),
    #[error("head_seen requires 1 signer, not {0}")]
    Signers(usize),
    #[error("head_seen names workspace {got}, not {want}")]
    Workspace { want: Uuid, got: Uuid },
    #[error("head_seen chain_head {0:?} is not on the workspace key chain")]
    Head(String),
    #[error("the key {0} is not the live holder key for this machine")]
    Signer(String),
}

/// Verify a signed [`HeadSeen`] envelope against a replayed [`Chain`].
/// Accepts strictly the live `holder` key bound to `envelope.body.machine` on `chain`.
pub fn verify_head_seen(
    chain: &Chain,
    envelope: &Envelope<HeadSeen>,
) -> Result<VerifiedHeadSeen, HeadSeenRefusal> {
    let keys = envelope.verify().map_err(HeadSeenRefusal::Envelope)?;
    if envelope.level != Level::Machine {
        return Err(HeadSeenRefusal::Level(envelope.level));
    }
    let [signer] = keys.as_slice() else {
        return Err(HeadSeenRefusal::Signers(keys.len()));
    };
    if envelope.body.workspace != chain.workspace() {
        return Err(HeadSeenRefusal::Workspace {
            want: chain.workspace(),
            got: envelope.body.workspace,
        });
    }
    if envelope.chain_head.is_empty() {
        return Err(HeadSeenRefusal::Head(envelope.chain_head.clone()));
    }
    let Some(position) = chain.position(&envelope.chain_head) else {
        return Err(HeadSeenRefusal::Head(envelope.chain_head.clone()));
    };
    let Some(holder) = chain.holder(envelope.body.machine) else {
        return Err(HeadSeenRefusal::Signer((*signer).to_owned()));
    };
    if holder.key != *signer || !chain.is_member(holder.member) {
        return Err(HeadSeenRefusal::Signer((*signer).to_owned()));
    }
    Ok(VerifiedHeadSeen {
        member: holder.member,
        signer_key: (*signer).to_owned(),
        chain_head: envelope.chain_head.clone(),
        position,
    })
}

/// A role entry names any role but `member`: membership changes only with `member_added` and
/// `member_removed`, so no role entry takes a member out of `all` and `others`.
fn no_member_role(role: &str) -> Result<(), ChainFault> {
    if role == MEMBER_ROLE {
        return Err(ChainFault::MemberRole);
    }
    Ok(())
}

/// Validates and trims an optional device label stored on the workspace key chain.
fn validate_device_label(raw: &str) -> Result<String, ChainFault> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > DEVICE_LABEL_MAX
        || trimmed.chars().any(char::is_control)
    {
        return Err(ChainFault::BadLabel);
    }
    Ok(trimmed.to_owned())
}

/// Validates a `(provider, team, account)` chat identity stored on the workspace key chain.
/// Slack accounts require a non-empty team id; Telegram accounts keep `team` empty.
/// Validate external chat `(provider, team, account)` fields on `chat_linked`, `chat_unlinked`,
/// and `chat_sighting`.
pub fn validate_chat_account(
    provider: ChatProvider,
    team: &str,
    account: &str,
) -> Result<(), ChainFault> {
    let valid_token = |text: &str| {
        text.chars().count() <= CHAT_ID_MAX
            && !text.chars().any(|c| c.is_control() || c.is_whitespace())
    };
    if account.is_empty() || !valid_token(account) || !valid_token(team) {
        return Err(ChainFault::BadChat);
    }
    match provider {
        ChatProvider::Slack if team.is_empty() => Err(ChainFault::BadChat),
        ChatProvider::Telegram if !team.is_empty() => Err(ChainFault::BadChat),
        ChatProvider::Slack | ChatProvider::Telegram => Ok(()),
    }
}

/// The signers of an entry other than the keys `added` it brings in, once every one of those
/// keys signed it: a key enters only with its own signature, so no one lists a key they do not
/// hold (a machine key a server swapped in, too).
fn brought_in<'a>(signers: &[&'a str], added: &[Key]) -> Result<Vec<&'a str>, ChainFault> {
    if added.is_empty() {
        return Err(ChainFault::NoKeys);
    }
    if let Some(unsigned) = added
        .iter()
        .find(|key| !signers.contains(&key.key.as_str()))
    {
        return Err(ChainFault::NoOwnSignature(unsigned.key.clone()));
    }
    Ok(signers
        .iter()
        .copied()
        .filter(|signed| !added.iter().any(|key| key.key == *signed))
        .collect())
}

fn level(entry: &Envelope<ChainEntry>, want: Level) -> Result<(), ChainFault> {
    if entry.level == want {
        Ok(())
    } else {
        Err(ChainFault::Level {
            want,
            got: entry.level,
        })
    }
}

/// The 256 words [`hash_words`] reads a byte as. Swift's `TrustWords` holds the same list.
pub const WORDS: [&str; 256] = [
    "acid", "acorn", "actor", "adult", "agent", "alarm", "album", "alley", "amber", "angle",
    "ankle", "apple", "apron", "arena", "arrow", "atlas", "attic", "audio", "aunt", "award",
    "axis", "bacon", "badge", "bagel", "baker", "banjo", "barn", "basil", "basin", "beach",
    "beard", "bench", "berry", "bike", "bird", "blade", "blank", "blaze", "blimp", "bloom",
    "board", "bobcat", "bolt", "bonus", "boot", "bottle", "bowl", "brain", "brass", "bread",
    "brick", "bride", "brush", "bucket", "buddy", "bugle", "cabin", "cable", "cactus", "camel",
    "candy", "canoe", "canyon", "cargo", "carpet", "carrot", "castle", "cedar", "chalk", "chant",
    "cheese", "cherry", "chess", "chief", "chimney", "cider", "cinema", "circus", "clam", "cliff",
    "clock", "cloud", "clover", "coach", "cobra", "cocoa", "comet", "copper", "coral", "cotton",
    "couch", "crane", "crayon", "cricket", "crown", "cube", "cup", "daisy", "dancer", "delta",
    "denim", "desert", "diary", "dingo", "disco", "dock", "dolphin", "donkey", "dragon", "drum",
    "duck", "eagle", "easel", "echo", "eclipse", "elbow", "elder", "elk", "ember", "engine",
    "fabric", "falcon", "fence", "ferry", "fiddle", "finch", "flag", "flute", "forest", "fossil",
    "fox", "frog", "galaxy", "garden", "garlic", "gecko", "ghost", "giant", "ginger", "glacier",
    "globe", "goat", "gold", "gopher", "grape", "gravel", "guitar", "hammer", "harbor", "harp",
    "hawk", "hazel", "helmet", "heron", "hinge", "honey", "hornet", "hotel", "husky", "igloo",
    "index", "iris", "island", "ivory", "jacket", "jaguar", "jelly", "jewel", "jungle", "kayak",
    "kettle", "kiwi", "koala", "ladder", "lagoon", "lake", "lamp", "lantern", "laser", "lemon",
    "lens", "lilac", "lime", "lion", "lizard", "llama", "lobster", "locket", "lotus", "magnet",
    "mango", "maple", "marble", "meadow", "melon", "meteor", "mint", "mirror", "moose", "mosaic",
    "moth", "motor", "mule", "museum", "napkin", "nectar", "needle", "nest", "noodle", "oasis",
    "ocean", "olive", "onion", "opera", "orbit", "orchid", "otter", "owl", "oyster", "paddle",
    "palm", "panda", "paper", "parrot", "pasta", "peach", "pearl", "pebble", "pepper", "piano",
    "pickle", "pilot", "pine", "pirate", "planet", "plum", "pocket", "polar", "pony", "poppy",
    "potato", "prism", "puffin", "pumpkin", "puzzle", "quail", "quartz", "quill", "rabbit",
    "radar", "radio", "raft", "raven", "reef", "rhino", "ribbon",
];

/// How many words [`hash_words`] gives: 8 bytes, 64 bits.
pub const WORD_COUNT: usize = 8;

/// The words a hash reads as for a person: each of its first [`WORD_COUNT`] bytes as a word of
/// [`WORDS`], joined by spaces. Two members who read the same words of a chain head hold the
/// same chain: a forged chain matches them only after about 2^64 tries. `hash` is a lowercase
/// hex SHA-256.
pub fn hash_words(hash: &str) -> String {
    (0..WORD_COUNT)
        .map(|at| {
            let byte = hash
                .get(at * 2..at * 2 + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .expect("a hash is a sha256 in hex");
            WORDS[usize::from(byte)]
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Verified state of a workspace's escalation policy weave text against a verified [`Chain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifiedWorkspacePolicy {
    /// Member-signed `ChainEntry::PolicySet` explicitly matching empty policy text (autonomous
    /// operational base; governed `chain.*` entries still inherit genesis biometric rules).
    SignedEmpty,
    /// Member-signed `ChainEntry::PolicySet` matching non-empty weave text.
    SignedCustom,
    /// No `ChainEntry::PolicySet` stands on the chain yet, and the text matches the built-in
    /// `DEFAULT_WORKSPACE_WEAVE` byte-for-byte.
    BuiltinDefault,
}

/// Why a workspace's escalation policy text failed verification against a verified [`Chain`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyRefusal {
    #[error("workspace escalation policy text is empty")]
    Empty,
    #[error(
        "workspace escalation policy text ({got}) differs from the built-in default and has no \
         member-signed policy_set entry on the workspace key chain"
    )]
    UnsignedCustom { got: String },
    #[error(
        "workspace escalation policy text ({got}) does not match the member-signed trust-chain \
         hash ({expected})"
    )]
    HashMismatch { expected: String, got: String },
    #[error(
        "compiled workspace policy bundle ({got}) does not match the member-signed trust-chain \
         bundle hash ({expected})"
    )]
    BundleMismatch { expected: String, got: String },
    #[error("compiled workspace policy bundle is invalid: {0}")]
    InvalidBundle(String),
}

/// Exact lowercase hex SHA-256 of workspace escalation policy weave text.
pub fn policy_text_sha256(policy_text: &str) -> String {
    canonical::sha256_hex(policy_text.as_bytes())
}
