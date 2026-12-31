//! Strict `#[serde(deny_unknown_fields)]` wire validation and deterministic WYSIWYS summarization
//! for every allowlisted `CardAction` envelope body (`steery-trust-core` + `steery-types` parity).
//!
//! Every security-critical field (governance `chain_rules`, quorum `role`/`count`, key levels and
//! fingerprints, all `go` batch items and standing constraints, all `session_lease` accounts and
//! expiry, `account_record` `account_id(owner, nonce)` + holders/hosts/tools/min_token_version,
//! concrete `channel_config_patch` targets, allowlisted `MachineCommandAction` ops and payloads,
//! and `machine_maintenance` target machines) is validated fail-closed and rendered deterministically
//! for Guard's Touch ID confirmation sheet.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use steery_guard_ipc::ErrorCode;
use steery_guard_ipc::policy::sanitize_biometric_reason;
use uuid::Uuid;

use crate::crypto::ZK_LOG_PREFIX;
use crate::egress::{
    CardResponseLevel, is_hex_sha256, is_valid_rfc3339_timestamp, parse_uncompressed_sec1_p256,
};

const HARNESS_DECLARATIONS_MAX: usize = 64;
const MAX_KEYS_PER_CHAIN_ENTRY: usize = 32;
const MAX_MEMBERS_REMOVED: usize = 64;
const MAX_BATCH_GO_ITEMS: usize = 32;
const MAX_LEASE_ACCOUNTS: usize = 64;
const MAX_CHANNEL_PATCH_ITEMS: usize = 64;
const MAX_ROLLBACK_TARGETS: usize = 64;
const MAX_SLACK_FEED_FILTERS: usize = 32;
const MAX_DEVICE_LABEL_CHARS: usize = 64;
const MAX_CHAT_ID_CHARS: usize = 128;
const MAX_HARNESS_DRIVER_ID_LEN: usize = 64;

fn policy_err(msg: impl Into<String>) -> (ErrorCode, String) {
    (ErrorCode::PolicyDenied, msg.into())
}

fn short_uuid(id: Uuid) -> String {
    id.to_string()[..8].to_owned()
}

fn clean_field(raw: &str, max: usize) -> String {
    let s = sanitize_biometric_reason(raw, max);
    if s.is_empty() { "?".to_owned() } else { s }
}

fn require_nonempty<'a>(
    raw: &'a str,
    field: &str,
    ctx: &str,
) -> Result<&'a str, (ErrorCode, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(policy_err(format!(
            "verified card {ctx} missing non-empty `{field}`"
        )));
    }
    Ok(trimmed)
}

fn require_uuid(id: Uuid, field: &str, ctx: &str) -> Result<Uuid, (ErrorCode, String)> {
    if id.is_nil() {
        return Err(policy_err(format!(
            "verified card {ctx} `{field}` must not be nil UUID"
        )));
    }
    Ok(id)
}

fn require_rfc3339<'a>(
    raw: &'a str,
    field: &str,
    ctx: &str,
) -> Result<&'a str, (ErrorCode, String)> {
    if !is_valid_rfc3339_timestamp(raw) {
        return Err(policy_err(format!(
            "verified card {ctx}.{field} must be a valid RFC 3339 timestamp"
        )));
    }
    Ok(raw)
}

fn validate_p256_fp(encoded: &str, field: &str, ctx: &str) -> Result<String, (ErrorCode, String)> {
    let vk = parse_uncompressed_sec1_p256(encoded).map_err(|_| {
        policy_err(format!(
            "verified card {ctx}.{field} is not a valid uncompressed SEC1 P-256 public key"
        ))
    })?;
    let mut fp = hex::encode(Sha256::digest(vk.to_sec1_point(false).as_bytes()));
    fp.truncate(16);
    Ok(fp)
}

fn is_nonce(text: &str) -> bool {
    text.len() == 32 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn account_id(owner: &str, nonce: &str) -> String {
    let mut id = hex::encode(Sha256::digest(format!("{owner}:{nonce}").as_bytes()));
    id.truncate(32);
    id
}

fn require_biometric_action(
    kind: &str,
    envelope_level: CardResponseLevel,
    requires_touch: bool,
) -> Result<(), (ErrorCode, String)> {
    if envelope_level != CardResponseLevel::Member || !requires_touch {
        return Err(policy_err(format!(
            "verified card payload.action `{kind}` requires biometric (`member`) requirements and envelope level"
        )));
    }
    Ok(())
}

// ── ChainEntry canonical wire schema (matching steery-trust-core) ────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum LevelWire {
    Steery,
    Machine,
    Member,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum AudienceWire {
    Workspace,
    Personal,
}

impl AudienceWire {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Workspace => "workspace",
            Self::Personal => "personal",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RuleWire {
    Allow,
    Ask,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ChatProviderWire {
    Slack,
    Telegram,
}

impl ChatProviderWire {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Slack => "slack",
            Self::Telegram => "telegram",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
enum EntryKindWire {
    MemberAdded,
    MemberRemoved,
    HolderRetired,
    RoleGranted,
    RoleRemoved,
    RuleSet,
    AccountSuspended,
    PolicySet,
}

impl EntryKindWire {
    const fn as_str(self) -> &'static str {
        match self {
            Self::MemberAdded => "member_added",
            Self::MemberRemoved => "member_removed",
            Self::HolderRetired => "holder_retired",
            Self::RoleGranted => "role_granted",
            Self::RoleRemoved => "role_removed",
            Self::RuleSet => "rule_set",
            Self::AccountSuspended => "account_suspended",
            Self::PolicySet => "policy_set",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum EveryWire {
    All,
    Others,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
enum CountWire {
    Least(u32),
    Every(EveryWire),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SigningRuleWire {
    role: String,
    count: CountWire,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyWire {
    signer: Uuid,
    key: String,
    level: LevelWire,
    #[serde(default)]
    seal: Option<String>,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "entry", rename_all = "snake_case", deny_unknown_fields)]
enum ChainEntryWire {
    Genesis {
        #[allow(dead_code)]
        workspace: Uuid,
        #[allow(dead_code)]
        creator: Uuid,
        #[allow(dead_code)]
        keys: Vec<KeyWire>,
    },
    MemberAdded {
        member: Uuid,
        keys: Vec<KeyWire>,
    },
    MemberRemoved {
        members: Vec<Uuid>,
    },
    DeviceAdded {
        member: Uuid,
        keys: Vec<KeyWire>,
    },
    DeviceRemoved {
        member: Uuid,
        key: String,
    },
    DeviceSealSet {
        member: Uuid,
        signer: Uuid,
        #[serde(default)]
        seal: Option<String>,
        #[serde(default)]
        label: Option<String>,
    },
    HolderEnrolled {
        holder: Uuid,
        member: Uuid,
        key: String,
        reader: String,
        #[serde(default)]
        touch: Option<String>,
    },
    HolderRotated {
        holder: Uuid,
        member: Uuid,
        key: String,
        reader: String,
        #[serde(default)]
        touch: Option<String>,
    },
    HolderRetired {
        holder: Uuid,
    },
    RoleGranted {
        member: Uuid,
        role: String,
    },
    RoleRemoved {
        member: Uuid,
        role: String,
    },
    RuleSet {
        kind: EntryKindWire,
        rule: SigningRuleWire,
    },
    AccountSuspended {
        owner: Uuid,
        nonce: String,
    },
    PolicySet {
        policy_sha256: String,
        #[serde(default)]
        bundle_sha256: Option<String>,
        #[serde(default)]
        chain_rules: Option<BTreeMap<EntryKindWire, SigningRuleWire>>,
    },
    JoinedControlSet {
        #[allow(dead_code)]
        machine: Uuid,
        #[allow(dead_code)]
        owner: Uuid,
        #[allow(dead_code)]
        ctrl_pk: String,
    },
    ChatLinked {
        member: Uuid,
        provider: ChatProviderWire,
        team: String,
        account: String,
    },
    ChatUnlinked {
        provider: ChatProviderWire,
        team: String,
        account: String,
    },
    WorkspaceKey {
        #[allow(dead_code)]
        epoch: u64,
        #[allow(dead_code)]
        key_sha256: String,
    },
    HarnessesSet {
        drivers: Vec<String>,
    },
}

fn format_signing_rule(rule: &SigningRuleWire, ctx: &str) -> Result<String, (ErrorCode, String)> {
    let role = require_nonempty(&rule.role, "rule.role", ctx)?;
    if role.chars().count() > 64 {
        return Err(policy_err(format!(
            "verified card {ctx}.rule.role exceeds 64 chars"
        )));
    }
    let clean_role = clean_field(role, 32);
    let count_str = match rule.count {
        CountWire::Least(0) => {
            return Err(policy_err(format!(
                "verified card {ctx}.rule.count must be >= 1"
            )));
        }
        CountWire::Least(n) => format!("{n} of role:{clean_role}"),
        CountWire::Every(EveryWire::All) => format!("all of role:{clean_role}"),
        CountWire::Every(EveryWire::Others) => format!("others of role:{clean_role}"),
    };
    Ok(count_str)
}

fn validate_and_format_chain_keys(
    keys: &[KeyWire],
    ctx: &str,
) -> Result<String, (ErrorCode, String)> {
    if keys.is_empty() || keys.len() > MAX_KEYS_PER_CHAIN_ENTRY {
        return Err(policy_err(format!(
            "verified card {ctx}.keys must contain 1..={MAX_KEYS_PER_CHAIN_ENTRY} key(s)"
        )));
    }
    let mut parts = Vec::with_capacity(keys.len());
    for (idx, key) in keys.iter().enumerate() {
        require_uuid(key.signer, &format!("keys[{idx}].signer"), ctx)?;
        let fp = validate_p256_fp(&key.key, &format!("keys[{idx}].key"), ctx)?;
        let level_label = match key.level {
            LevelWire::Member => "member",
            LevelWire::Machine => "machine",
            LevelWire::Steery => {
                return Err(policy_err(format!(
                    "verified card {ctx}.keys[{idx}].level must not be `steery`"
                )));
            }
        };
        let seal_note = match key.seal.as_deref() {
            Some(seal) => {
                let sfp = validate_p256_fp(seal, &format!("keys[{idx}].seal"), ctx)?;
                format!("+seal:{sfp}")
            }
            None => String::new(),
        };
        let label_note = match key.label.as_deref() {
            Some(label) => {
                if label.chars().count() > MAX_DEVICE_LABEL_CHARS {
                    return Err(policy_err(format!(
                        "verified card {ctx}.keys[{idx}].label exceeds {MAX_DEVICE_LABEL_CHARS} chars"
                    )));
                }
                let clean = clean_field(label, 24);
                format!("({clean})")
            }
            None => String::new(),
        };
        parts.push(format!("{level_label}:fp:{fp}{seal_note}{label_note}"));
    }
    Ok(parts.join(", "))
}

fn validate_declared_drivers(drivers: &[String]) -> Result<(), (ErrorCode, String)> {
    if drivers.len() > HARNESS_DECLARATIONS_MAX {
        return Err(policy_err(format!(
            "verified card chain_entry.harnesses_set exceeds {HARNESS_DECLARATIONS_MAX} drivers"
        )));
    }
    let mut prev: Option<&str> = None;
    for driver in drivers {
        let bytes = driver.as_bytes();
        if bytes.is_empty()
            || bytes.len() > MAX_HARNESS_DRIVER_ID_LEN
            || !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9')
            || !bytes
                .iter()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_'))
        {
            return Err(policy_err(
                "verified card chain_entry.harnesses_set contains invalid driver id",
            ));
        }
        if prev.is_some_and(|p| p >= driver.as_str()) {
            return Err(policy_err(
                "verified card chain_entry.harnesses_set drivers must be strictly sorted and unique",
            ));
        }
        prev = Some(driver.as_str());
    }
    Ok(())
}

fn validate_and_summarize_chain_entry(
    body: &serde_json::Value,
) -> Result<String, (ErrorCode, String)> {
    let entry: ChainEntryWire = serde_json::from_value(body.clone())
        .map_err(|e| policy_err(format!("verified card chain_entry schema invalid: {e}")))?;
    match entry {
        ChainEntryWire::Genesis { .. }
        | ChainEntryWire::JoinedControlSet { .. }
        | ChainEntryWire::WorkspaceKey { .. } => Err(policy_err(
            "verified card chain_entry variant is forbidden on approval cards",
        )),
        ChainEntryWire::RoleGranted { member, role } => {
            require_uuid(member, "member", "chain_entry.role_granted")?;
            let role = require_nonempty(&role, "role", "chain_entry.role_granted")?;
            if role == "member" || role.chars().count() > 64 {
                return Err(policy_err(
                    "verified card chain_entry.role_granted role is invalid",
                ));
            }
            Ok(format!(
                "grant role \"{}\" to member:{}",
                clean_field(role, 32),
                short_uuid(member)
            ))
        }
        ChainEntryWire::RoleRemoved { member, role } => {
            require_uuid(member, "member", "chain_entry.role_removed")?;
            let role = require_nonempty(&role, "role", "chain_entry.role_removed")?;
            if role == "member" || role.chars().count() > 64 {
                return Err(policy_err(
                    "verified card chain_entry.role_removed role is invalid",
                ));
            }
            Ok(format!(
                "revoke role \"{}\" from member:{}",
                clean_field(role, 32),
                short_uuid(member)
            ))
        }
        ChainEntryWire::MemberAdded { member, keys } => {
            require_uuid(member, "member", "chain_entry.member_added")?;
            let keys_summary = validate_and_format_chain_keys(&keys, "chain_entry.member_added")?;
            Ok(format!(
                "add member:{} keys=[{keys_summary}]",
                short_uuid(member)
            ))
        }
        ChainEntryWire::MemberRemoved { members } => {
            if members.is_empty() || members.len() > MAX_MEMBERS_REMOVED {
                return Err(policy_err(format!(
                    "verified card chain_entry.member_removed must list 1..={MAX_MEMBERS_REMOVED} member(s)"
                )));
            }
            let mut seen = BTreeSet::new();
            let mut rendered = Vec::with_capacity(members.len());
            for m in &members {
                require_uuid(*m, "members", "chain_entry.member_removed")?;
                if !seen.insert(*m) {
                    return Err(policy_err(
                        "verified card chain_entry.member_removed contains duplicate member UUID",
                    ));
                }
                rendered.push(short_uuid(*m));
            }
            if rendered.len() == 1 {
                Ok(format!("remove member:{}", rendered[0]))
            } else {
                Ok(format!(
                    "remove {} members [{}]",
                    rendered.len(),
                    rendered.join(", ")
                ))
            }
        }
        ChainEntryWire::DeviceAdded { member, keys } => {
            require_uuid(member, "member", "chain_entry.device_added")?;
            let keys_summary = validate_and_format_chain_keys(&keys, "chain_entry.device_added")?;
            Ok(format!(
                "enroll device(s) for member:{} keys=[{keys_summary}]",
                short_uuid(member)
            ))
        }
        ChainEntryWire::DeviceRemoved { member, key } => {
            require_uuid(member, "member", "chain_entry.device_removed")?;
            let fp = validate_p256_fp(&key, "key", "chain_entry.device_removed")?;
            Ok(format!(
                "remove device key fp:{fp} for member:{}",
                short_uuid(member)
            ))
        }
        ChainEntryWire::DeviceSealSet {
            member,
            signer,
            seal,
            label,
        } => {
            require_uuid(member, "member", "chain_entry.device_seal_set")?;
            require_uuid(signer, "signer", "chain_entry.device_seal_set")?;
            let seal_desc = match seal.as_deref() {
                Some(s) => format!(
                    "fp:{}",
                    validate_p256_fp(s, "seal", "chain_entry.device_seal_set")?
                ),
                None => "clear".to_owned(),
            };
            let label_part = match label.as_deref() {
                Some(l) => {
                    if l.chars().count() > MAX_DEVICE_LABEL_CHARS {
                        return Err(policy_err(
                            "verified card chain_entry.device_seal_set.label exceeds 64 chars",
                        ));
                    }
                    format!(" label=\"{}\"", clean_field(l, 24))
                }
                None => String::new(),
            };
            Ok(format!(
                "set seal key ({seal_desc}{label_part}) on signer:{} for member:{}",
                short_uuid(signer),
                short_uuid(member)
            ))
        }
        ChainEntryWire::HolderEnrolled {
            holder,
            member,
            key,
            reader,
            touch,
        }
        | ChainEntryWire::HolderRotated {
            holder,
            member,
            key,
            reader,
            touch,
        } => {
            let is_enroll = matches!(
                body.get("entry").and_then(|v| v.as_str()),
                Some("holder_enrolled")
            );
            let ctx = if is_enroll {
                "chain_entry.holder_enrolled"
            } else {
                "chain_entry.holder_rotated"
            };
            require_uuid(holder, "holder", ctx)?;
            require_uuid(member, "member", ctx)?;
            let key_fp = validate_p256_fp(&key, "key", ctx)?;
            let reader_fp = validate_p256_fp(&reader, "reader", ctx)?;
            let touch_part = match touch.as_deref() {
                Some(t) => format!(" touch:fp:{}", validate_p256_fp(t, "touch", ctx)?),
                None => String::new(),
            };
            let verb = if is_enroll { "enroll" } else { "rotate" };
            Ok(format!(
                "{verb} holder:{} for member:{} key:fp:{key_fp} reader:fp:{reader_fp}{touch_part}",
                short_uuid(holder),
                short_uuid(member)
            ))
        }
        ChainEntryWire::HolderRetired { holder } => {
            require_uuid(holder, "holder", "chain_entry.holder_retired")?;
            Ok(format!("retire holder:{}", short_uuid(holder)))
        }
        ChainEntryWire::RuleSet { kind, rule } => {
            let rule_desc = format_signing_rule(&rule, "chain_entry.rule_set")?;
            Ok(format!(
                "set chain signing rule {} -> {rule_desc}",
                kind.as_str()
            ))
        }
        ChainEntryWire::AccountSuspended { owner, nonce } => {
            require_uuid(owner, "owner", "chain_entry.account_suspended")?;
            if !is_nonce(&nonce) {
                return Err(policy_err(
                    "verified card chain_entry.account_suspended.nonce must be 32 lowercase hex",
                ));
            }
            let acct = account_id(&owner.to_string(), &nonce);
            Ok(format!(
                "suspend account {acct} (owner:{})",
                short_uuid(owner)
            ))
        }
        ChainEntryWire::PolicySet {
            policy_sha256,
            bundle_sha256,
            chain_rules,
        } => {
            if !is_hex_sha256(&policy_sha256) {
                return Err(policy_err(
                    "verified card chain_entry.policy_set.policy_sha256 must be 64 lowercase hex",
                ));
            }
            let bundle_part = match bundle_sha256.as_deref() {
                Some(b) => {
                    if !is_hex_sha256(b) {
                        return Err(policy_err(
                            "verified card chain_entry.policy_set.bundle_sha256 must be 64 lowercase hex",
                        ));
                    }
                    format!(" bundle:{}", &b[..12])
                }
                None => String::new(),
            };
            let rules_part = match chain_rules {
                None => "chain_rules=unchanged".to_owned(),
                Some(map) if map.is_empty() => "chain_rules=defaults".to_owned(),
                Some(map) => {
                    let mut rendered = Vec::with_capacity(map.len());
                    for (entry_kind, rule) in &map {
                        let desc = format_signing_rule(
                            rule,
                            &format!("chain_entry.policy_set.chain_rules.{}", entry_kind.as_str()),
                        )?;
                        rendered.push(format!("{}:{desc}", entry_kind.as_str()));
                    }
                    format!("chain_rules=[{}]", rendered.join("; "))
                }
            };
            Ok(format!(
                "update workspace policy sha:{}{bundle_part} {rules_part}",
                &policy_sha256[..12]
            ))
        }
        ChainEntryWire::ChatLinked {
            member,
            provider,
            team,
            account,
        } => {
            require_uuid(member, "member", "chain_entry.chat_linked")?;
            let team = require_nonempty(&team, "team", "chain_entry.chat_linked")?;
            let account = require_nonempty(&account, "account", "chain_entry.chat_linked")?;
            if team.chars().count() > MAX_CHAT_ID_CHARS
                || account.chars().count() > MAX_CHAT_ID_CHARS
            {
                return Err(policy_err(
                    "verified card chain_entry.chat_linked team/account exceeds 128 chars",
                ));
            }
            Ok(format!(
                "link {} {}/{} to member:{}",
                provider.as_str(),
                clean_field(team, 24),
                clean_field(account, 24),
                short_uuid(member)
            ))
        }
        ChainEntryWire::ChatUnlinked {
            provider,
            team,
            account,
        } => {
            let team = require_nonempty(&team, "team", "chain_entry.chat_unlinked")?;
            let account = require_nonempty(&account, "account", "chain_entry.chat_unlinked")?;
            if team.chars().count() > MAX_CHAT_ID_CHARS
                || account.chars().count() > MAX_CHAT_ID_CHARS
            {
                return Err(policy_err(
                    "verified card chain_entry.chat_unlinked team/account exceeds 128 chars",
                ));
            }
            Ok(format!(
                "unlink {} {}/{}",
                provider.as_str(),
                clean_field(team, 24),
                clean_field(account, 24)
            ))
        }
        ChainEntryWire::HarnessesSet { drivers } => {
            validate_declared_drivers(&drivers)?;
            let all: Vec<String> = drivers.iter().map(|d| clean_field(d, 32)).collect();
            Ok(format!(
                "set workspace harnesses ({}) [{}]",
                all.len(),
                all.join(", ")
            ))
        }
    }
}

// ── AccountRecord wire schema ────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SharingPostureWire {
    #[default]
    OwnerOnly,
    SharedReadsOwnerWrites,
    SharedMemberCreds,
    WorkspaceGlobalReadOnly,
    WorkspaceGlobal,
}

impl SharingPostureWire {
    const fn as_str(self) -> &'static str {
        match self {
            Self::OwnerOnly => "owner_only",
            Self::SharedReadsOwnerWrites => "shared_reads_owner_writes",
            Self::SharedMemberCreds => "shared_member_creds",
            Self::WorkspaceGlobalReadOnly => "workspace_global_read_only",
            Self::WorkspaceGlobal => "workspace_global",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum IdentityKindWire {
    Human,
    Bot,
    Service,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CommandAuthModeWire {
    #[default]
    SealedEnv,
    LocalAuth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum TrustKeyTierWire {
    WorkspaceKey,
    MachineKey,
    MemberBiometric,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SignersWire {
    Members(BTreeSet<Uuid>),
    Role(String),
    OtherMembers { excluding: BTreeSet<Uuid> },
    Machines(BTreeSet<Uuid>),
    AnyMachines,
    WorkspaceKey,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwedWire {
    from: SignersWire,
    count: u32,
    #[allow(dead_code)]
    touch: bool,
    #[serde(default)]
    #[allow(dead_code)]
    key_tier: Option<TrustKeyTierWire>,
    #[serde(default)]
    #[allow(dead_code)]
    once: bool,
    #[serde(default)]
    #[allow(dead_code)]
    pinned: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ArgPatternOpWire {
    Eq,
    In,
    Prefix,
    Gt,
    Gte,
    Lt,
    Lte,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
#[allow(dead_code)]
enum ArgPatternValueWire {
    Bool(bool),
    Int(i64),
    String(String),
    List(Vec<String>),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArgPatternWire {
    field: String,
    #[allow(dead_code)]
    op: ArgPatternOpWire,
    #[allow(dead_code)]
    value: ArgPatternValueWire,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct QuorumRuleWire {
    id: String,
    #[serde(default)]
    #[allow(dead_code)]
    account: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    tool: Option<String>,
    #[serde(default)]
    arg_patterns: Vec<ArgPatternWire>,
    owed: Vec<OwedWire>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CallerWire {
    Member(Uuid),
    Session { member: Uuid, session: Uuid },
    Role(String),
    Steery,
    Cast { module: String },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolWire {
    sha256: String,
    rule: RuleWire,
    ask: Vec<OwedWire>,
    callers: Vec<CallerWire>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitWire {
    #[allow(dead_code)]
    caller: CallerWire,
    tool: String,
    calls: u32,
    per_secs: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct StdioWire {
    name: String,
    command: String,
    #[allow(dead_code)]
    args: Vec<String>,
    #[allow(dead_code)]
    env: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct CommandUpstreamWire {
    name: String,
    program: String,
    #[serde(default)]
    #[allow(dead_code)]
    system: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    profile: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    profile_id: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    detected_version: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    cwd: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    env: Vec<String>,
    #[serde(default)]
    #[allow(dead_code)]
    auth_mode: CommandAuthModeWire,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum UpstreamWire {
    Remote(String),
    Stdio { stdio: StdioWire },
    Command { command: CommandUpstreamWire },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountRecordWire {
    account: String,
    nonce: String,
    version: u64,
    min_token_version: u64,
    owner: Uuid,
    audience: AudienceWire,
    #[serde(default)]
    posture: SharingPostureWire,
    #[serde(default)]
    #[allow(dead_code)]
    identity_kind: Option<IdentityKindWire>,
    #[serde(default)]
    #[allow(dead_code)]
    subject: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    scopes: BTreeMap<String, String>,
    #[serde(default)]
    assigned_members: Vec<Uuid>,
    #[serde(default)]
    shared_until: Option<String>,
    #[serde(default)]
    default_approvers: Option<OwedWire>,
    #[serde(default)]
    quorum_rules: Vec<QuorumRuleWire>,
    #[serde(default)]
    policy_overlay: Option<String>,
    #[serde(default)]
    mission: Option<String>,
    #[serde(default)]
    label: Option<String>,
    holders: Vec<Uuid>,
    upstream: UpstreamWire,
    hosts: Vec<String>,
    tools: BTreeMap<String, ToolWire>,
    limits: Vec<LimitWire>,
    expires_at: String,
}

fn validate_owed(owed: &OwedWire, ctx: &str) -> Result<(), (ErrorCode, String)> {
    if owed.count == 0 {
        return Err(policy_err(format!(
            "verified card {ctx}.count must be >= 1"
        )));
    }
    match &owed.from {
        SignersWire::Members(ms) => {
            if ms.is_empty() || ms.iter().any(|u| u.is_nil()) {
                return Err(policy_err(format!(
                    "verified card {ctx}.from.members must contain non-nil UUIDs"
                )));
            }
        }
        SignersWire::Role(r) => {
            require_nonempty(r, "from.role", ctx)?;
        }
        SignersWire::OtherMembers { excluding } => {
            if excluding.iter().any(|u| u.is_nil()) {
                return Err(policy_err(format!(
                    "verified card {ctx}.from.other_members.excluding contains nil UUID"
                )));
            }
        }
        SignersWire::Machines(ms) => {
            if ms.is_empty() || ms.iter().any(|u| u.is_nil()) {
                return Err(policy_err(format!(
                    "verified card {ctx}.from.machines must contain non-nil UUIDs"
                )));
            }
        }
        SignersWire::AnyMachines | SignersWire::WorkspaceKey => {}
    }
    Ok(())
}

fn validate_caller(caller: &CallerWire, ctx: &str) -> Result<(), (ErrorCode, String)> {
    match caller {
        CallerWire::Member(id) => {
            require_uuid(*id, "caller.member", ctx)?;
        }
        CallerWire::Session { member, session } => {
            require_uuid(*member, "caller.session.member", ctx)?;
            require_uuid(*session, "caller.session.session", ctx)?;
        }
        CallerWire::Role(r) => {
            require_nonempty(r, "caller.role", ctx)?;
        }
        CallerWire::Steery => {}
        CallerWire::Cast { module } => {
            if !is_hex_sha256(module) {
                return Err(policy_err(format!(
                    "verified card {ctx}.caller.cast.module must be 64 lowercase hex"
                )));
            }
        }
    }
    Ok(())
}

fn validate_and_summarize_account_record(
    body: &serde_json::Value,
) -> Result<String, (ErrorCode, String)> {
    let rec: AccountRecordWire = serde_json::from_value(body.clone())
        .map_err(|e| policy_err(format!("verified card account_record schema invalid: {e}")))?;
    require_uuid(rec.owner, "owner", "account_record")?;
    if !is_nonce(&rec.nonce) {
        return Err(policy_err(
            "verified card account_record.nonce must be 32 lowercase hex",
        ));
    }
    let expected_account = account_id(&rec.owner.to_string(), &rec.nonce);
    if rec.account != expected_account {
        return Err(policy_err(
            "verified card account_record.account does not match canonical account_id(owner, nonce)",
        ));
    }
    if rec.version < 1 {
        return Err(policy_err(
            "verified card account_record.version must be >= 1",
        ));
    }
    require_rfc3339(&rec.expires_at, "expires_at", "account_record")?;
    if let Some(ref su) = rec.shared_until {
        require_rfc3339(su, "shared_until", "account_record")?;
    }
    for m in &rec.assigned_members {
        require_uuid(*m, "assigned_members", "account_record")?;
    }
    if let Some(ref appr) = rec.default_approvers {
        validate_owed(appr, "account_record.default_approvers")?;
    }
    for qr in &rec.quorum_rules {
        require_nonempty(&qr.id, "id", "account_record.quorum_rules")?;
        if qr.owed.is_empty() {
            return Err(policy_err(
                "verified card account_record.quorum_rules entry must have non-empty `owed`",
            ));
        }
        for pat in &qr.arg_patterns {
            require_nonempty(
                &pat.field,
                "field",
                "account_record.quorum_rules.arg_patterns",
            )?;
        }
        for o in &qr.owed {
            validate_owed(o, "account_record.quorum_rules.owed")?;
        }
    }
    if rec.holders.is_empty() {
        return Err(policy_err(
            "verified card account_record must name at least one holder",
        ));
    }
    let mut holder_shorts = Vec::with_capacity(rec.holders.len());
    for h in &rec.holders {
        require_uuid(*h, "holders", "account_record")?;
        holder_shorts.push(short_uuid(*h));
    }
    let upstream_desc = match &rec.upstream {
        UpstreamWire::Remote(url) => {
            let trimmed = require_nonempty(url, "upstream", "account_record")?;
            format!("remote:{}", clean_field(trimmed, 48))
        }
        UpstreamWire::Stdio { stdio } => {
            let name = require_nonempty(&stdio.name, "upstream.stdio.name", "account_record")?;
            let cmd = require_nonempty(&stdio.command, "upstream.stdio.command", "account_record")?;
            format!("stdio:{}:{}", clean_field(name, 20), clean_field(cmd, 24))
        }
        UpstreamWire::Command { command } => {
            let name = require_nonempty(&command.name, "upstream.command.name", "account_record")?;
            let prog = require_nonempty(
                &command.program,
                "upstream.command.program",
                "account_record",
            )?;
            format!("cmd:{}:{}", clean_field(name, 20), clean_field(prog, 24))
        }
    };
    let mut clean_hosts = Vec::with_capacity(rec.hosts.len());
    for h in &rec.hosts {
        let trimmed = require_nonempty(h, "hosts", "account_record")?;
        if trimmed.chars().any(char::is_whitespace) {
            return Err(policy_err(
                "verified card account_record.hosts entry must not contain whitespace",
            ));
        }
        clean_hosts.push(clean_field(trimmed, 48));
    }
    let mut allow_tools = Vec::new();
    let mut ask_tools = Vec::new();
    let mut deny_tools = Vec::new();
    for (tool_name, tool) in &rec.tools {
        require_nonempty(tool_name, "tools key", "account_record")?;
        if !is_hex_sha256(&tool.sha256) {
            return Err(policy_err(
                "verified card account_record tool sha256 must be 64 lowercase hex",
            ));
        }
        if tool.rule == RuleWire::Ask && tool.ask.is_empty() {
            return Err(policy_err(
                "verified card account_record `ask` tool missing non-empty `ask` owed rules",
            ));
        }
        for o in &tool.ask {
            validate_owed(o, "account_record.tools.ask")?;
        }
        for c in &tool.callers {
            validate_caller(c, "account_record.tools.callers")?;
        }
        let clean_name = clean_field(tool_name, 28);
        match tool.rule {
            RuleWire::Allow => allow_tools.push(clean_name),
            RuleWire::Ask => ask_tools.push(clean_name),
            RuleWire::Deny => deny_tools.push(clean_name),
        }
    }
    for lim in &rec.limits {
        require_nonempty(&lim.tool, "limits.tool", "account_record")?;
        if lim.calls == 0 || lim.per_secs == 0 {
            return Err(policy_err(
                "verified card account_record limit calls and per_secs must be >= 1",
            ));
        }
    }

    let label_part = rec
        .label
        .as_deref()
        .map(|l| format!(" \"{}\"", clean_field(l, 28)))
        .unwrap_or_default();
    let hosts_str = if clean_hosts.is_empty() {
        "none".to_owned()
    } else {
        clean_hosts.join(",")
    };
    let mut tool_parts = Vec::new();
    if !allow_tools.is_empty() {
        tool_parts.push(format!("allow:[{}]", allow_tools.join(",")));
    }
    if !ask_tools.is_empty() {
        tool_parts.push(format!("ask:[{}]", ask_tools.join(",")));
    }
    if !deny_tools.is_empty() {
        tool_parts.push(format!("deny:[{}]", deny_tools.join(",")));
    }
    let tools_str = if tool_parts.is_empty() {
        "none".to_owned()
    } else {
        tool_parts.join(" ")
    };
    let mut extras = Vec::new();
    if let Some(ref m) = rec.mission {
        extras.push(format!("mission={}", clean_field(m, 24)));
    }
    if !rec.quorum_rules.is_empty() {
        extras.push(format!("quorum_rules={}", rec.quorum_rules.len()));
    }
    if rec.policy_overlay.is_some() {
        extras.push("policy_overlay=present".to_owned());
    }
    if let Some(ref su) = rec.shared_until {
        extras.push(format!("shared_until={}", clean_field(su, 32)));
    }
    let extras_str = if extras.is_empty() {
        String::new()
    } else {
        format!(" {}", extras.join(" "))
    };
    Ok(format!(
        "update account {}{label_part} v{} min_tok={} audience:{} posture:{} owner:{} holders=[{}] hosts=[{}] upstream={} tools=({tools_str}){extras_str} exp={}",
        clean_field(&rec.account, 32),
        rec.version,
        rec.min_token_version,
        rec.audience.as_str(),
        rec.posture.as_str(),
        short_uuid(rec.owner),
        holder_shorts.join(","),
        hosts_str,
        upstream_desc,
        clean_field(&rec.expires_at, 32),
    ))
}

// ── GoBody (OnceGo / StandingGo / BatchGo) wire schema ───────────────────────

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ActorPredicateWire {
    ThisSession { member: Uuid, session: Uuid },
    Mission { mission: String },
    Member { member: Uuid },
    AnyMember,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ActionPredicateWire {
    ExactKind {
        action_kind: String,
    },
    ActionKinds {
        #[serde(default)]
        system: Option<String>,
        kinds: Vec<String>,
    },
    ActionFamily {
        #[serde(default)]
        system: Option<String>,
        family: String,
    },
    AllReads {
        system: String,
    },
    AllNonDestructive {
        system: String,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum TargetPredicateWire {
    Exact { value: String },
    Prefix { prefix: String },
    Org { org: String },
    AnyNamedTarget,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum QualifierPredicateWire {
    ForbidFlags { flags: Vec<String> },
    RequireFlags { flags: Vec<String> },
    BranchPrefix { prefix: String },
    NonProtectedBranches,
    Environments { allowed: Vec<String> },
    TemplateSha256 { sha256: String },
    ChannelAccount { account: String },
    ArgEquals { key: String, value: String },
    ArgOneOf { key: String, values: Vec<String> },
    ArgPrefix { key: String, prefix: String },
    ArgMax { key: String, max: String },
    ArgAbsent { key: String },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantPredicatesWire {
    #[serde(default)]
    actor: Option<ActorPredicateWire>,
    #[serde(default)]
    action: Option<ActionPredicateWire>,
    #[serde(default)]
    target: Option<TargetPredicateWire>,
    #[serde(default)]
    qualifiers: Vec<QualifierPredicateWire>,
    #[serde(default)]
    hosts: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct OnceGoWire {
    account: String,
    tool: String,
    args: BTreeMap<String, serde_json::Value>,
    holder: Uuid,
    #[serde(default)]
    caller_member: Option<Uuid>,
    #[serde(default)]
    caller_session: Option<Uuid>,
    until: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct StandingGoWire {
    account: String,
    tool: String,
    tool_sha256: String,
    constraints: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    caller_member: Option<Uuid>,
    #[serde(default)]
    caller_session: Option<Uuid>,
    #[serde(default)]
    module: Option<String>,
    #[serde(default)]
    predicates: Option<GrantPredicatesWire>,
    #[serde(default)]
    #[allow(dead_code)]
    rendered_statement: Option<String>,
    uses: u32,
    until: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchGoWire {
    items: Vec<OnceGoWire>,
    until: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum GoPayloadWire {
    Batch(BatchGoWire),
    Standing(StandingGoWire),
    Once(OnceGoWire),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct GoBodyWire {
    card: String,
    payload: GoPayloadWire,
}

fn summarize_compact_map(map: &BTreeMap<String, serde_json::Value>, max_val: usize) -> String {
    if map.is_empty() {
        return "{}".to_owned();
    }
    let parts: Vec<String> = map
        .iter()
        .map(|(k, v)| {
            let val_raw = match v {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            format!("{}={}", clean_field(k, 20), clean_field(&val_raw, max_val))
        })
        .collect();
    format!("{{{}}}", parts.join(","))
}

fn validate_once_go(go: &OnceGoWire, ctx: &str) -> Result<(), (ErrorCode, String)> {
    require_nonempty(&go.account, "account", ctx)?;
    require_nonempty(&go.tool, "tool", ctx)?;
    require_uuid(go.holder, "holder", ctx)?;
    require_rfc3339(&go.until, "until", ctx)?;
    if let Some(m) = go.caller_member {
        require_uuid(m, "caller_member", ctx)?;
    }
    if let Some(s) = go.caller_session {
        require_uuid(s, "caller_session", ctx)?;
        if go.caller_member.is_none() {
            return Err(policy_err(format!(
                "verified card {ctx}.caller_session requires caller_member"
            )));
        }
    }
    Ok(())
}

fn summarize_predicates(p: &GrantPredicatesWire) -> String {
    let mut parts = Vec::new();
    if let Some(ref actor) = p.actor {
        let s = match actor {
            ActorPredicateWire::ThisSession { member, session } => {
                format!("session:{}/{}", short_uuid(*member), short_uuid(*session))
            }
            ActorPredicateWire::Mission { mission } => {
                format!("mission:{}", clean_field(mission, 24))
            }
            ActorPredicateWire::Member { member } => format!("member:{}", short_uuid(*member)),
            ActorPredicateWire::AnyMember => "any_member".to_owned(),
        };
        parts.push(format!("actor={s}"));
    }
    if let Some(ref action) = p.action {
        let s = match action {
            ActionPredicateWire::ExactKind { action_kind } => clean_field(action_kind, 24),
            ActionPredicateWire::ActionKinds { system, kinds } => {
                let sys = system
                    .as_deref()
                    .map(|s| format!("{}:", clean_field(s, 16)))
                    .unwrap_or_default();
                let list = kinds
                    .iter()
                    .map(|k| clean_field(k, 20))
                    .collect::<Vec<_>>()
                    .join("|");
                format!("{sys}{list}")
            }
            ActionPredicateWire::ActionFamily { system, family } => {
                let sys = system
                    .as_deref()
                    .map(|s| format!("{}:", clean_field(s, 16)))
                    .unwrap_or_default();
                format!("{sys}family:{}", clean_field(family, 20))
            }
            ActionPredicateWire::AllReads { system } => {
                format!("all_reads:{}", clean_field(system, 20))
            }
            ActionPredicateWire::AllNonDestructive { system } => {
                format!("all_non_destructive:{}", clean_field(system, 20))
            }
        };
        parts.push(format!("action={s}"));
    }
    if let Some(ref target) = p.target {
        let s = match target {
            TargetPredicateWire::Exact { value } => clean_field(value, 32),
            TargetPredicateWire::Prefix { prefix } => format!("{}*", clean_field(prefix, 28)),
            TargetPredicateWire::Org { org } => format!("{}/*", clean_field(org, 28)),
            TargetPredicateWire::AnyNamedTarget => "ANY_NAMED".to_owned(),
        };
        parts.push(format!("target={s}"));
    }
    if !p.hosts.is_empty() {
        let hs: Vec<String> = p.hosts.iter().map(|h| clean_field(h, 32)).collect();
        parts.push(format!("hosts=[{}]", hs.join(",")));
    }
    if !p.qualifiers.is_empty() {
        let qs: Vec<String> = p
            .qualifiers
            .iter()
            .map(|q| match q {
                QualifierPredicateWire::ForbidFlags { flags } => format!(
                    "forbid:[{}]",
                    flags
                        .iter()
                        .map(|f| clean_field(f, 16))
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                QualifierPredicateWire::RequireFlags { flags } => format!(
                    "require:[{}]",
                    flags
                        .iter()
                        .map(|f| clean_field(f, 16))
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                QualifierPredicateWire::BranchPrefix { prefix } => {
                    format!("branch:{}*", clean_field(prefix, 24))
                }
                QualifierPredicateWire::NonProtectedBranches => "non_protected".to_owned(),
                QualifierPredicateWire::Environments { allowed } => format!(
                    "env:[{}]",
                    allowed
                        .iter()
                        .map(|e| clean_field(e, 16))
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                QualifierPredicateWire::TemplateSha256 { sha256 } => {
                    format!("tpl:{}", clean_field(sha256, 12))
                }
                QualifierPredicateWire::ChannelAccount { account } => {
                    format!("ch_acct:{}", clean_field(account, 24))
                }
                QualifierPredicateWire::ArgEquals { key, value } => {
                    format!("{}={}", clean_field(key, 16), clean_field(value, 20))
                }
                QualifierPredicateWire::ArgOneOf { key, values } => format!(
                    "{} in [{}]",
                    clean_field(key, 16),
                    values
                        .iter()
                        .map(|v| clean_field(v, 16))
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                QualifierPredicateWire::ArgPrefix { key, prefix } => {
                    format!("{}={}*", clean_field(key, 16), clean_field(prefix, 20))
                }
                QualifierPredicateWire::ArgMax { key, max } => {
                    format!("{}<={}", clean_field(key, 16), clean_field(max, 16))
                }
                QualifierPredicateWire::ArgAbsent { key } => {
                    format!("absent:{}", clean_field(key, 16))
                }
            })
            .collect();
        parts.push(format!("qualifiers=[{}]", qs.join(";")));
    }
    parts.join(" ")
}

fn validate_and_summarize_go(
    body: &serde_json::Value,
    card_id: Uuid,
) -> Result<String, (ErrorCode, String)> {
    let go: GoBodyWire = serde_json::from_value(body.clone())
        .map_err(|e| policy_err(format!("verified card go schema invalid: {e}")))?;
    if go.card != card_id.to_string() {
        return Err(policy_err(
            "verified card go.card does not match requested card_id",
        ));
    }
    match go.payload {
        GoPayloadWire::Batch(batch) => {
            require_rfc3339(&batch.until, "until", "go.batch")?;
            if batch.items.is_empty() || batch.items.len() > MAX_BATCH_GO_ITEMS {
                return Err(policy_err(format!(
                    "verified card go.payload.items must contain 1..={MAX_BATCH_GO_ITEMS} calls"
                )));
            }
            let mut rendered = Vec::with_capacity(batch.items.len());
            for (idx, item) in batch.items.iter().enumerate() {
                validate_once_go(item, &format!("go.batch.items[{idx}]"))?;
                let args_str = summarize_compact_map(&item.args, 20);
                let caller_part = item
                    .caller_member
                    .map(|m| format!(",c:{}", short_uuid(m)))
                    .unwrap_or_default();
                rendered.push(format!(
                    "{}:{}@{}({args_str},h:{}{caller_part},u:{})",
                    idx + 1,
                    clean_field(&item.tool, 24),
                    clean_field(&item.account, 20),
                    short_uuid(item.holder),
                    clean_field(&item.until, 24),
                ));
            }
            Ok(format!(
                "batch {} call(s) until={}: [{}]",
                batch.items.len(),
                clean_field(&batch.until, 32),
                rendered.join("; ")
            ))
        }
        GoPayloadWire::Standing(standing) => {
            require_nonempty(&standing.account, "account", "go.standing")?;
            require_nonempty(&standing.tool, "tool", "go.standing")?;
            if !is_hex_sha256(&standing.tool_sha256) {
                return Err(policy_err(
                    "verified card go.standing.tool_sha256 must be 64 lowercase hex",
                ));
            }
            if standing.uses == 0 {
                return Err(policy_err(
                    "verified card standing go.payload.uses must be >= 1",
                ));
            }
            require_rfc3339(&standing.until, "until", "go.standing")?;
            if let Some(m) = standing.caller_member {
                require_uuid(m, "caller_member", "go.standing")?;
            }
            if let Some(s) = standing.caller_session {
                require_uuid(s, "caller_session", "go.standing")?;
                if standing.caller_member.is_none() {
                    return Err(policy_err(
                        "verified card go.standing.caller_session requires caller_member",
                    ));
                }
            }
            let mod_part = match standing.module.as_deref() {
                Some(m) => {
                    if !is_hex_sha256(m) {
                        return Err(policy_err(
                            "verified card go.standing.module must be 64 lowercase hex",
                        ));
                    }
                    format!(" mod:{}", &m[..12])
                }
                None => String::new(),
            };
            let constraints_str = if standing.constraints.is_empty() {
                "ANY".to_owned()
            } else {
                summarize_compact_map(&standing.constraints, 28)
            };
            let caller_str = match (standing.caller_member, standing.caller_session) {
                (Some(m), Some(s)) => format!("member:{}/sess:{}", short_uuid(m), short_uuid(s)),
                (Some(m), None) => format!("member:{}", short_uuid(m)),
                (None, _) => "ANY".to_owned(),
            };
            let pred_part = standing
                .predicates
                .as_ref()
                .map(|p| {
                    let s = summarize_predicates(p);
                    if s.is_empty() {
                        String::new()
                    } else {
                        format!(" pred=({s})")
                    }
                })
                .unwrap_or_default();
            Ok(format!(
                "allow {} on {} (uses={}, sha:{}, constraints={constraints_str}, caller={caller_str}{mod_part}{pred_part}, until={})",
                clean_field(&standing.tool, 32),
                clean_field(&standing.account, 32),
                standing.uses,
                &standing.tool_sha256[..12],
                clean_field(&standing.until, 32),
            ))
        }
        GoPayloadWire::Once(once) => {
            validate_once_go(&once, "go.once")?;
            let args_str = summarize_compact_map(&once.args, 32);
            let caller_part = match (once.caller_member, once.caller_session) {
                (Some(m), Some(s)) => format!(" caller:{}/{}", short_uuid(m), short_uuid(s)),
                (Some(m), None) => format!(" caller:{}", short_uuid(m)),
                (None, _) => String::new(),
            };
            Ok(format!(
                "run {} on {} args={args_str} (once, holder:{}{caller_part}, until={})",
                clean_field(&once.tool, 32),
                clean_field(&once.account, 32),
                short_uuid(once.holder),
                clean_field(&once.until, 32),
            ))
        }
    }
}

// ── SessionLease wire schema ─────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionLeaseWire {
    member: Uuid,
    session: Uuid,
    runner_key: String,
    allowed_accounts: Vec<String>,
    read_only: bool,
    until: String,
}

fn validate_and_summarize_session_lease(
    body: &serde_json::Value,
) -> Result<String, (ErrorCode, String)> {
    let lease: SessionLeaseWire = serde_json::from_value(body.clone())
        .map_err(|e| policy_err(format!("verified card session_lease schema invalid: {e}")))?;
    require_uuid(lease.member, "member", "session_lease")?;
    require_uuid(lease.session, "session", "session_lease")?;
    let runner_fp = validate_p256_fp(&lease.runner_key, "runner_key", "session_lease")?;
    require_rfc3339(&lease.until, "until", "session_lease")?;
    if lease.allowed_accounts.is_empty() || lease.allowed_accounts.len() > MAX_LEASE_ACCOUNTS {
        return Err(policy_err(format!(
            "verified card session_lease.allowed_accounts must contain 1..={MAX_LEASE_ACCOUNTS} accounts"
        )));
    }
    let mut seen = BTreeSet::new();
    let mut rendered_accounts = Vec::with_capacity(lease.allowed_accounts.len());
    for (idx, acct) in lease.allowed_accounts.iter().enumerate() {
        let trimmed = require_nonempty(acct, &format!("allowed_accounts[{idx}]"), "session_lease")?;
        if trimmed.chars().any(char::is_whitespace) {
            return Err(policy_err(format!(
                "verified card session_lease.allowed_accounts[{idx}] must not contain whitespace"
            )));
        }
        if !seen.insert(trimmed) {
            return Err(policy_err(
                "verified card session_lease.allowed_accounts contains duplicate account",
            ));
        }
        rendered_accounts.push(clean_field(trimmed, 32));
    }
    let mode = if lease.read_only {
        "read-only"
    } else {
        "read/write"
    };
    Ok(format!(
        "lease {mode} accounts=[{}] for member:{} session:{} runner:fp:{runner_fp} until={}",
        rendered_accounts.join(", "),
        short_uuid(lease.member),
        short_uuid(lease.session),
        clean_field(&lease.until, 32),
    ))
}

// ── ChannelConfigPatchAction wire schema ─────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum WorkspaceChannelKindWire {
    Slack,
    Github,
    Telegram,
    Webhook,
}

impl WorkspaceChannelKindWire {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Slack => "slack",
            Self::Github => "github",
            Self::Telegram => "telegram",
            Self::Webhook => "webhook",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum SlackFeedFilterWire {
    Eq { field: String, value: String },
    Ne { field: String, value: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SlackFeedStyleWire {
    #[default]
    Plain,
    Failure,
    Quote,
    Alert,
    Invite,
}

impl SlackFeedStyleWire {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Failure => "failure",
            Self::Quote => "quote",
            Self::Alert => "alert",
            Self::Invite => "invite",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SlackFeedWire {
    topic: String,
    channel: String,
    #[serde(default)]
    filter: Vec<SlackFeedFilterWire>,
    #[serde(default)]
    style: SlackFeedStyleWire,
    #[serde(default)]
    gap_since: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum ChannelConfigPatchWire {
    SlackFeedPut {
        feed: SlackFeedWire,
    },
    SlackFeedDelete {
        topic: String,
        channel: String,
    },
    SlackHeldChannels {
        #[serde(default)]
        add: Vec<String>,
        #[serde(default)]
        remove: Vec<String>,
    },
    TelegramAllowedChats {
        #[serde(default)]
        add: Vec<i64>,
        #[serde(default)]
        remove: Vec<i64>,
    },
    GithubRepos {
        #[serde(default)]
        add: Vec<String>,
        #[serde(default)]
        remove: Vec<String>,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChannelConfigPatchActionWire {
    workspace_id: Uuid,
    channel_id: Uuid,
    kind: WorkspaceChannelKindWire,
    channel_label: String,
    base_version: i64,
    patch: ChannelConfigPatchWire,
}

fn validate_topic_slug(raw: &str) -> Result<String, (ErrorCode, String)> {
    let trimmed = raw.trim();
    let slug = match trimmed.split_once('/') {
        Some(("topic", rest)) => rest,
        _ => trimmed,
    };
    if slug.is_empty() || slug.contains('/') || slug.len() > 128 {
        return Err(policy_err(
            "verified card channel_config_patch topic slug is invalid",
        ));
    }
    Ok(slug.to_owned())
}

fn validate_slack_channel_id(raw: &str) -> Result<String, (ErrorCode, String)> {
    let id = raw.trim();
    if id.len() < 9
        || id.len() > 32
        || !(id.starts_with('C') || id.starts_with('G'))
        || !id
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return Err(policy_err(
            "verified card channel_config_patch Slack channel id is invalid",
        ));
    }
    Ok(id.to_owned())
}

fn validate_github_repo(raw: &str) -> Result<String, (ErrorCode, String)> {
    let trimmed = raw.trim();
    let Some((owner, repo)) = trimmed.split_once('/') else {
        return Err(policy_err(
            "verified card channel_config_patch GitHub repo must be owner/repo",
        ));
    };
    let valid_part = |part: &str| {
        !part.is_empty()
            && part.len() <= 100
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    if !valid_part(owner) || !valid_part(repo) || repo.contains('/') {
        return Err(policy_err(
            "verified card channel_config_patch GitHub repo identifier is invalid",
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_and_summarize_channel_config_patch(
    body: &serde_json::Value,
    workspace_id: Uuid,
) -> Result<String, (ErrorCode, String)> {
    let act: ChannelConfigPatchActionWire = serde_json::from_value(body.clone()).map_err(|e| {
        policy_err(format!(
            "verified card channel_config_patch schema invalid: {e}"
        ))
    })?;
    if act.workspace_id != workspace_id {
        return Err(policy_err(
            "verified card channel_config_patch.workspace_id does not match workspace",
        ));
    }
    require_uuid(act.channel_id, "channel_id", "channel_config_patch")?;
    let label = require_nonempty(&act.channel_label, "channel_label", "channel_config_patch")?;
    if act.base_version < 0 {
        return Err(policy_err(
            "verified card channel_config_patch.base_version must be >= 0",
        ));
    }

    let patch_summary = match act.patch {
        ChannelConfigPatchWire::SlackFeedPut { feed } => {
            if act.kind != WorkspaceChannelKindWire::Slack {
                return Err(policy_err(
                    "verified card channel_config_patch slack_feed_put requires slack channel",
                ));
            }
            let slug = validate_topic_slug(&feed.topic)?;
            let ch = validate_slack_channel_id(&feed.channel)?;
            if feed.filter.len() > MAX_SLACK_FEED_FILTERS {
                return Err(policy_err(
                    "verified card channel_config_patch slack_feed_put exceeds 32 filters",
                ));
            }
            let mut filter_parts = Vec::with_capacity(feed.filter.len());
            for f in &feed.filter {
                match f {
                    SlackFeedFilterWire::Eq { field, value } => {
                        let f_clean = require_nonempty(field, "filter.field", "slack_feed_put")?;
                        if f_clean.len() > 128 {
                            return Err(policy_err(
                                "slack_feed_put filter field exceeds 128 chars",
                            ));
                        }
                        filter_parts.push(format!(
                            "{}={}",
                            clean_field(f_clean, 24),
                            clean_field(value, 24)
                        ));
                    }
                    SlackFeedFilterWire::Ne { field, value } => {
                        let f_clean = require_nonempty(field, "filter.field", "slack_feed_put")?;
                        if f_clean.len() > 128 {
                            return Err(policy_err(
                                "slack_feed_put filter field exceeds 128 chars",
                            ));
                        }
                        filter_parts.push(format!(
                            "{}!={}",
                            clean_field(f_clean, 24),
                            clean_field(value, 24)
                        ));
                    }
                }
            }
            let gap_part = match feed.gap_since.as_deref() {
                Some(ts) => {
                    require_rfc3339(ts, "gap_since", "slack_feed_put")?;
                    format!(" gap_since={}", clean_field(ts, 32))
                }
                None => String::new(),
            };
            let filter_part = if filter_parts.is_empty() {
                String::new()
            } else {
                format!(" filter=[{}]", filter_parts.join(","))
            };
            format!(
                "slack_feed_put feed={} -> {ch} style={}{filter_part}{gap_part}",
                clean_field(&slug, 40),
                feed.style.as_str()
            )
        }
        ChannelConfigPatchWire::SlackFeedDelete { topic, channel } => {
            if act.kind != WorkspaceChannelKindWire::Slack {
                return Err(policy_err(
                    "verified card channel_config_patch slack_feed_delete requires slack channel",
                ));
            }
            let slug = validate_topic_slug(&topic)?;
            let ch = validate_slack_channel_id(&channel)?;
            format!("slack_feed_delete feed={} -> {ch}", clean_field(&slug, 40))
        }
        ChannelConfigPatchWire::SlackHeldChannels { add, remove } => {
            if act.kind != WorkspaceChannelKindWire::Slack {
                return Err(policy_err(
                    "verified card channel_config_patch slack_held_channels requires slack channel",
                ));
            }
            if add.is_empty() && remove.is_empty() {
                return Err(policy_err(
                    "verified card channel_config_patch slack_held_channels must add or remove >= 1 channel",
                ));
            }
            if add.len() + remove.len() > MAX_CHANNEL_PATCH_ITEMS {
                return Err(policy_err(
                    "verified card channel_config_patch slack_held_channels exceeds 64 changes",
                ));
            }
            let mut adds = Vec::with_capacity(add.len());
            for id in &add {
                adds.push(validate_slack_channel_id(id)?);
            }
            let mut rems = Vec::with_capacity(remove.len());
            for id in &remove {
                rems.push(validate_slack_channel_id(id)?);
            }
            format_add_remove("slack_held_channels", &adds, &rems)
        }
        ChannelConfigPatchWire::TelegramAllowedChats { add, remove } => {
            if act.kind != WorkspaceChannelKindWire::Telegram {
                return Err(policy_err(
                    "verified card channel_config_patch telegram_allowed_chats requires telegram channel",
                ));
            }
            if add.is_empty() && remove.is_empty() {
                return Err(policy_err(
                    "verified card channel_config_patch telegram_allowed_chats must add or remove >= 1 chat",
                ));
            }
            if add.len() + remove.len() > MAX_CHANNEL_PATCH_ITEMS {
                return Err(policy_err(
                    "verified card channel_config_patch telegram_allowed_chats exceeds 64 changes",
                ));
            }
            if add.iter().chain(remove.iter()).any(|id| *id == 0) {
                return Err(policy_err(
                    "verified card channel_config_patch Telegram chat id cannot be 0",
                ));
            }
            let adds: Vec<String> = add.iter().map(ToString::to_string).collect();
            let rems: Vec<String> = remove.iter().map(ToString::to_string).collect();
            format_add_remove("telegram_allowed_chats", &adds, &rems)
        }
        ChannelConfigPatchWire::GithubRepos { add, remove } => {
            if act.kind != WorkspaceChannelKindWire::Github {
                return Err(policy_err(
                    "verified card channel_config_patch github_repos requires github channel",
                ));
            }
            if add.is_empty() && remove.is_empty() {
                return Err(policy_err(
                    "verified card channel_config_patch github_repos must add or remove >= 1 repo",
                ));
            }
            if add.len() + remove.len() > MAX_CHANNEL_PATCH_ITEMS {
                return Err(policy_err(
                    "verified card channel_config_patch github_repos exceeds 64 changes",
                ));
            }
            let mut adds = Vec::with_capacity(add.len());
            for r in &add {
                adds.push(clean_field(&validate_github_repo(r)?, 48));
            }
            let mut rems = Vec::with_capacity(remove.len());
            for r in &remove {
                rems.push(clean_field(&validate_github_repo(r)?, 48));
            }
            format_add_remove("github_repos", &adds, &rems)
        }
    };

    Ok(format!(
        "patch {} channel \"{}\" (ch:{}, v{}): {patch_summary}",
        act.kind.as_str(),
        clean_field(label, 32),
        short_uuid(act.channel_id),
        act.base_version
    ))
}

fn format_add_remove(op: &str, add: &[String], remove: &[String]) -> String {
    let mut parts = Vec::new();
    if !add.is_empty() {
        parts.push(format!("add=[{}]", add.join(",")));
    }
    if !remove.is_empty() {
        parts.push(format!("remove=[{}]", remove.join(",")));
    }
    format!("{op} {}", parts.join(" "))
}

// ── SecretUnlockGrant & BundleShareAction wire schemas ───────────────────────

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretUnlockGrantWire {
    workspace_id: Uuid,
    slug: String,
    label: String,
    version: i64,
    lock_policy_sha256: String,
    owner_user_id: Uuid,
    runner_key: Uuid,
    runner_reader: String,
    ttl_secs: u32,
    #[serde(default)]
    runner_name: Option<String>,
    #[serde(default)]
    command_preview: Option<String>,
}

fn validate_and_summarize_secret_unlock_grant(
    body: &serde_json::Value,
    workspace_id: Uuid,
) -> Result<String, (ErrorCode, String)> {
    let g: SecretUnlockGrantWire = serde_json::from_value(body.clone()).map_err(|e| {
        policy_err(format!(
            "verified card secret_unlock_grant schema invalid: {e}"
        ))
    })?;
    if g.workspace_id != workspace_id {
        return Err(policy_err(
            "verified card secret_unlock_grant.workspace_id does not match workspace",
        ));
    }
    let slug = require_nonempty(&g.slug, "slug", "secret_unlock_grant")?;
    let label = require_nonempty(&g.label, "label", "secret_unlock_grant")?;
    if g.version < 1 {
        return Err(policy_err(
            "verified card secret_unlock_grant.version must be >= 1",
        ));
    }
    if !is_hex_sha256(&g.lock_policy_sha256) {
        return Err(policy_err(
            "verified card secret_unlock_grant.lock_policy_sha256 must be 64 lowercase hex",
        ));
    }
    require_uuid(g.owner_user_id, "owner_user_id", "secret_unlock_grant")?;
    require_uuid(g.runner_key, "runner_key", "secret_unlock_grant")?;
    let reader_fp = validate_p256_fp(&g.runner_reader, "runner_reader", "secret_unlock_grant")?;
    if !(1..=900).contains(&g.ttl_secs) {
        return Err(policy_err(
            "verified card secret_unlock_grant.ttl_secs must be 1..=900",
        ));
    }
    let runner_label = g
        .runner_name
        .as_deref()
        .map(|n| format!(" ({})", clean_field(n, 24)))
        .unwrap_or_default();
    let cmd_part = g
        .command_preview
        .as_deref()
        .map(|c| format!(" cmd=\"{}\"", clean_field(c, 48)))
        .unwrap_or_default();
    Ok(format!(
        "unlock secret \"{}\" ({}) v{} for runner:{}{runner_label} reader:fp:{reader_fp} ttl={}s{cmd_part}",
        clean_field(label, 32),
        clean_field(slug, 32),
        g.version,
        short_uuid(g.runner_key),
        g.ttl_secs
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum EncryptionScopeWire {
    Workspace,
    Member,
    Machine,
    Touch,
}

impl EncryptionScopeWire {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Workspace => "workspace",
            Self::Member => "member",
            Self::Machine => "machine",
            Self::Touch => "touch",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct BundleShareActionWire {
    workspace_id: Uuid,
    bundle_id: Uuid,
    slug: String,
    label: String,
    owner_user_id: Uuid,
    base_version: i64,
    target_tier: EncryptionScopeWire,
    #[serde(default)]
    require_biometric: bool,
    #[serde(default)]
    requester: Option<Uuid>,
    #[serde(default)]
    shared_until: Option<String>,
}

fn validate_and_summarize_bundle_share(
    body: &serde_json::Value,
    workspace_id: Uuid,
) -> Result<String, (ErrorCode, String)> {
    let b: BundleShareActionWire = serde_json::from_value(body.clone())
        .map_err(|e| policy_err(format!("verified card bundle_share schema invalid: {e}")))?;
    if b.workspace_id != workspace_id {
        return Err(policy_err(
            "verified card bundle_share.workspace_id does not match workspace",
        ));
    }
    require_uuid(b.bundle_id, "bundle_id", "bundle_share")?;
    let slug = require_nonempty(&b.slug, "slug", "bundle_share")?;
    let label = require_nonempty(&b.label, "label", "bundle_share")?;
    require_uuid(b.owner_user_id, "owner_user_id", "bundle_share")?;
    if b.base_version < 0 {
        return Err(policy_err(
            "verified card bundle_share.base_version must be >= 0",
        ));
    }
    if !matches!(
        b.target_tier,
        EncryptionScopeWire::Workspace | EncryptionScopeWire::Touch
    ) {
        return Err(policy_err(
            "verified card bundle_share.target_tier must be `workspace` or `touch`",
        ));
    }
    let req_part = match b.requester {
        Some(r) => {
            require_uuid(r, "requester", "bundle_share")?;
            format!(" requester:{}", short_uuid(r))
        }
        None => String::new(),
    };
    let until_part = match b.shared_until.as_deref() {
        Some(ts) => {
            require_rfc3339(ts, "shared_until", "bundle_share")?;
            format!(" until={}", clean_field(ts, 32))
        }
        None => String::new(),
    };
    Ok(format!(
        "share bundle \"{}\" ({}) v{} tier={} bio={}{req_part}{until_part}",
        clean_field(label, 32),
        clean_field(slug, 32),
        b.base_version,
        b.target_tier.as_str(),
        b.require_biometric
    ))
}

// ── MachineCommand wire schema ───────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum MachineCommandActionWire {
    HarnessInstall {
        driver: String,
        #[serde(default)]
        version: Option<String>,
        #[serde(default)]
        pinned_sha256: Option<String>,
        #[serde(default)]
        auto_update: Option<bool>,
    },
    HarnessUpdate {
        driver: String,
        #[serde(default)]
        version: Option<String>,
        #[serde(default)]
        pinned_sha256: Option<String>,
    },
    HarnessUninstall {
        driver: String,
    },
    HarnessPolicy {
        driver: String,
        auto_update: bool,
        #[serde(default)]
        pinned_sha256: Option<String>,
    },
    BundleLogin {
        driver: String,
        #[serde(default)]
        tier: Option<String>,
        #[serde(default)]
        slug: Option<String>,
        #[serde(default)]
        auto_install: Option<bool>,
    },
    BundleLoginCallback {
        command_id: Uuid,
        sealed_callback: String,
    },
    BundleLoginCancel {
        command_id: Uuid,
    },
    BundleProbe {
        slug: String,
    },
    BundleEnroll {
        slug: String,
        program: String,
        #[serde(default)]
        system: Option<String>,
        #[serde(default)]
        label: Option<String>,
        #[serde(default)]
        recipe: Option<String>,
        #[serde(default)]
        tier: Option<String>,
        #[serde(default)]
        require_biometric: bool,
        #[serde(default)]
        include_home_paths: Vec<String>,
        #[serde(default)]
        env_keys: Vec<String>,
        #[serde(default)]
        auto_install: bool,
    },
    ChannelBridgeSync {
        #[serde(default)]
        channel_id: Option<Uuid>,
    },
    ChannelPost {
        channel_id: Uuid,
        chat: String,
        #[serde(default)]
        thread: Option<String>,
        text: String,
        #[serde(default)]
        blocks: Option<String>,
        #[serde(default)]
        update_ts: Option<String>,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct MachineCommandWire {
    workspace_id: Uuid,
    target_machine_id: Uuid,
    action: MachineCommandActionWire,
    expires_at: String,
}

fn validate_optional_pin_sha256(
    pin: Option<&str>,
    ctx: &str,
) -> Result<String, (ErrorCode, String)> {
    match pin {
        Some(s) => {
            if !is_hex_sha256(s) {
                return Err(policy_err(format!(
                    "verified card {ctx}.pinned_sha256 must be 64 lowercase hex"
                )));
            }
            Ok(format!("sha:{}", &s[..12]))
        }
        None => Ok("unpinned".to_owned()),
    }
}

fn validate_safe_home_path<'a>(raw: &'a str, ctx: &str) -> Result<&'a str, (ErrorCode, String)> {
    let trimmed = require_nonempty(raw, "include_home_paths", ctx)?;
    if trimmed.starts_with('/')
        || trimmed.starts_with('~')
        || trimmed.split('/').any(|seg| seg == "..")
        || trimmed.chars().any(char::is_control)
    {
        return Err(policy_err(format!(
            "verified card {ctx}.include_home_paths contains unsafe path"
        )));
    }
    Ok(trimmed)
}

fn validate_env_key<'a>(raw: &'a str, ctx: &str) -> Result<&'a str, (ErrorCode, String)> {
    let trimmed = require_nonempty(raw, "env_keys", ctx)?;
    let bytes = trimmed.as_bytes();
    if bytes.len() > 128
        || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err(policy_err(format!(
            "verified card {ctx}.env_keys contains invalid env variable name"
        )));
    }
    Ok(trimmed)
}

fn validate_and_summarize_machine_command(
    body: &serde_json::Value,
    workspace_id: Uuid,
) -> Result<String, (ErrorCode, String)> {
    let cmd: MachineCommandWire = serde_json::from_value(body.clone())
        .map_err(|e| policy_err(format!("verified card machine_command schema invalid: {e}")))?;
    if cmd.workspace_id != workspace_id {
        return Err(policy_err(
            "verified card machine_command.workspace_id does not match workspace",
        ));
    }
    require_uuid(
        cmd.target_machine_id,
        "target_machine_id",
        "machine_command",
    )?;
    require_rfc3339(&cmd.expires_at, "expires_at", "machine_command")?;

    let action_desc = match cmd.action {
        MachineCommandActionWire::HarnessInstall {
            driver,
            version,
            pinned_sha256,
            auto_update,
        } => {
            let driver = require_nonempty(&driver, "driver", "machine_command.harness_install")?;
            let ver = version
                .as_deref()
                .map(|v| clean_field(v, 24))
                .unwrap_or_else(|| "latest".to_owned());
            let pin = validate_optional_pin_sha256(
                pinned_sha256.as_deref(),
                "machine_command.harness_install",
            )?;
            let auto = auto_update
                .map(|b| b.to_string())
                .unwrap_or_else(|| "default".to_owned());
            format!(
                "harness_install driver={} ver={ver} pin={pin} auto_update={auto}",
                clean_field(driver, 32)
            )
        }
        MachineCommandActionWire::HarnessUpdate {
            driver,
            version,
            pinned_sha256,
        } => {
            let driver = require_nonempty(&driver, "driver", "machine_command.harness_update")?;
            let ver = version
                .as_deref()
                .map(|v| clean_field(v, 24))
                .unwrap_or_else(|| "latest".to_owned());
            let pin = validate_optional_pin_sha256(
                pinned_sha256.as_deref(),
                "machine_command.harness_update",
            )?;
            format!(
                "harness_update driver={} ver={ver} pin={pin}",
                clean_field(driver, 32)
            )
        }
        MachineCommandActionWire::HarnessUninstall { driver } => {
            let driver = require_nonempty(&driver, "driver", "machine_command.harness_uninstall")?;
            format!("harness_uninstall driver={}", clean_field(driver, 32))
        }
        MachineCommandActionWire::HarnessPolicy {
            driver,
            auto_update,
            pinned_sha256,
        } => {
            let driver = require_nonempty(&driver, "driver", "machine_command.harness_policy")?;
            let pin = validate_optional_pin_sha256(
                pinned_sha256.as_deref(),
                "machine_command.harness_policy",
            )?;
            format!(
                "harness_policy driver={} auto_update={auto_update} pin={pin}",
                clean_field(driver, 32)
            )
        }
        MachineCommandActionWire::BundleLogin {
            driver,
            tier,
            slug,
            auto_install,
        } => {
            let driver = require_nonempty(&driver, "driver", "machine_command.bundle_login")?;
            let slug_s = slug
                .as_deref()
                .map(|s| clean_field(s, 32))
                .unwrap_or_else(|| "new".to_owned());
            let tier_s = tier
                .as_deref()
                .map(|t| clean_field(t, 16))
                .unwrap_or_else(|| "default".to_owned());
            let auto = auto_install.unwrap_or(false);
            format!(
                "bundle_login driver={} slug={slug_s} tier={tier_s} auto_install={auto}",
                clean_field(driver, 32)
            )
        }
        MachineCommandActionWire::BundleLoginCallback {
            command_id,
            sealed_callback,
        } => {
            require_uuid(
                command_id,
                "command_id",
                "machine_command.bundle_login_callback",
            )?;
            require_nonempty(
                &sealed_callback,
                "sealed_callback",
                "machine_command.bundle_login_callback",
            )?;
            format!("bundle_login_callback cmd:{}", short_uuid(command_id))
        }
        MachineCommandActionWire::BundleLoginCancel { command_id } => {
            require_uuid(
                command_id,
                "command_id",
                "machine_command.bundle_login_cancel",
            )?;
            format!("bundle_login_cancel cmd:{}", short_uuid(command_id))
        }
        MachineCommandActionWire::BundleProbe { slug } => {
            let slug = require_nonempty(&slug, "slug", "machine_command.bundle_probe")?;
            format!("bundle_probe slug={}", clean_field(slug, 32))
        }
        MachineCommandActionWire::BundleEnroll {
            slug,
            program,
            system,
            label,
            recipe,
            tier,
            require_biometric,
            include_home_paths,
            env_keys,
            auto_install,
        } => {
            let slug = require_nonempty(&slug, "slug", "machine_command.bundle_enroll")?;
            let program = require_nonempty(&program, "program", "machine_command.bundle_enroll")?;
            if program.contains('/')
                || program.contains("..")
                || program.chars().any(char::is_whitespace)
            {
                return Err(policy_err(
                    "verified card machine_command.bundle_enroll.program must be a plain binary name",
                ));
            }
            let tier_str = match tier.as_deref() {
                Some(t) => {
                    let trimmed = t.trim();
                    if !matches!(trimmed, "member" | "workspace" | "touch") {
                        return Err(policy_err(
                            "verified card machine_command.bundle_enroll.tier must be member, workspace, or touch",
                        ));
                    }
                    trimmed
                }
                None => "member",
            };
            let mut clean_paths = Vec::with_capacity(include_home_paths.len());
            for p in &include_home_paths {
                clean_paths.push(clean_field(
                    validate_safe_home_path(p, "machine_command.bundle_enroll")?,
                    48,
                ));
            }
            let mut clean_env = Vec::with_capacity(env_keys.len());
            for k in &env_keys {
                clean_env.push(clean_field(
                    validate_env_key(k, "machine_command.bundle_enroll")?,
                    32,
                ));
            }
            let mut extra = Vec::new();
            if let Some(ref sys) = system {
                extra.push(format!("sys={}", clean_field(sys, 20)));
            }
            if let Some(ref lbl) = label {
                extra.push(format!("label=\"{}\"", clean_field(lbl, 24)));
            }
            if let Some(ref rcp) = recipe {
                extra.push(format!("recipe={}", clean_field(rcp, 24)));
            }
            let extra_str = if extra.is_empty() {
                String::new()
            } else {
                format!(" {}", extra.join(" "))
            };
            format!(
                "bundle_enroll slug={} prog={} tier={tier_str} bio={require_biometric} auto_install={auto_install} paths=[{}] env=[{}]{extra_str}",
                clean_field(slug, 32),
                clean_field(program, 24),
                clean_paths.join(","),
                clean_env.join(","),
            )
        }
        MachineCommandActionWire::ChannelBridgeSync { channel_id } => {
            let target = match channel_id {
                Some(id) => {
                    require_uuid(id, "channel_id", "machine_command.channel_bridge_sync")?;
                    short_uuid(id)
                }
                None => "all".to_owned(),
            };
            format!("channel_bridge_sync ch:{target}")
        }
        MachineCommandActionWire::ChannelPost {
            channel_id,
            chat,
            thread,
            text,
            blocks,
            update_ts,
        } => {
            require_uuid(channel_id, "channel_id", "machine_command.channel_post")?;
            let chat = require_nonempty(&chat, "chat", "machine_command.channel_post")?;
            let text_trimmed = text.trim();
            if text_trimmed.is_empty() && blocks.as_deref().map(str::trim).unwrap_or("").is_empty()
            {
                return Err(policy_err(
                    "verified card machine_command.channel_post requires non-empty text or blocks",
                ));
            }
            let thread_part = thread
                .as_deref()
                .map(|t| format!(" thread={}", clean_field(t, 32)))
                .unwrap_or_default();
            let update_part = update_ts
                .as_deref()
                .map(|u| format!(" update_ts={}", clean_field(u, 32)))
                .unwrap_or_default();
            let text_preview = if text_trimmed.contains(ZK_LOG_PREFIX) {
                "[sealed text]".to_owned()
            } else if text_trimmed.is_empty() {
                "\"\"".to_owned()
            } else {
                format!("\"{}\"", clean_field(text_trimmed, 120))
            };
            let blocks_part = match blocks.as_deref().map(str::trim).filter(|b| !b.is_empty()) {
                Some(b) if b.contains(ZK_LOG_PREFIX) => " blocks=[sealed]".to_owned(),
                Some(b) => format!(" blocks=\"{}\"", clean_field(b, 120)),
                None => String::new(),
            };
            format!(
                "channel_post ch:{} chat={}{thread_part}{update_part} text={text_preview}{blocks_part}",
                short_uuid(channel_id),
                clean_field(chat, 40)
            )
        }
    };

    Ok(format!(
        "machine:{} {action_desc} exp={}",
        short_uuid(cmd.target_machine_id),
        clean_field(&cmd.expires_at, 32)
    ))
}

// ── MachineMaintenanceAction wire schema ─────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeRollbackTargetWire {
    machine_id: Uuid,
    #[serde(default)]
    previous_release: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PoolOnboardingComponentWire {
    Install,
    Connect,
    UpdateHarness,
    UpdateRuntime,
}

impl PoolOnboardingComponentWire {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Connect => "connect",
            Self::UpdateHarness => "update_harness",
            Self::UpdateRuntime => "update_runtime",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum MachineMaintenanceOpWire {
    RollbackRuntime {
        targets: Vec<RuntimeRollbackTargetWire>,
    },
    PoolOnboarding {
        machine_id: Uuid,
        component: PoolOnboardingComponentWire,
        #[serde(default)]
        harness: Option<String>,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct MachineMaintenanceActionWire {
    workspace_id: Uuid,
    card_id: Uuid,
    owner_user_id: Uuid,
    op: MachineMaintenanceOpWire,
    expires_at: String,
}

fn validate_and_summarize_machine_maintenance(
    body: &serde_json::Value,
    workspace_id: Uuid,
    card_id: Uuid,
) -> Result<String, (ErrorCode, String)> {
    let m: MachineMaintenanceActionWire = serde_json::from_value(body.clone()).map_err(|e| {
        policy_err(format!(
            "verified card machine_maintenance schema invalid: {e}"
        ))
    })?;
    if m.workspace_id != workspace_id {
        return Err(policy_err(
            "verified card machine_maintenance.workspace_id does not match workspace",
        ));
    }
    if m.card_id != card_id {
        return Err(policy_err(
            "verified card machine_maintenance.card_id does not match card_id",
        ));
    }
    require_uuid(m.owner_user_id, "owner_user_id", "machine_maintenance")?;
    require_rfc3339(&m.expires_at, "expires_at", "machine_maintenance")?;

    let op_desc = match m.op {
        MachineMaintenanceOpWire::RollbackRuntime { targets } => {
            if targets.is_empty() || targets.len() > MAX_ROLLBACK_TARGETS {
                return Err(policy_err(format!(
                    "verified card machine_maintenance.rollback_runtime must name 1..={MAX_ROLLBACK_TARGETS} target(s)"
                )));
            }
            let mut seen = BTreeSet::new();
            let mut rendered = Vec::with_capacity(targets.len());
            for (idx, t) in targets.iter().enumerate() {
                require_uuid(
                    t.machine_id,
                    &format!("targets[{idx}].machine_id"),
                    "machine_maintenance.rollback_runtime",
                )?;
                if !seen.insert(t.machine_id) {
                    return Err(policy_err(
                        "verified card machine_maintenance.rollback_runtime contains duplicate machine_id",
                    ));
                }
                let rel_part = match t.previous_release.as_deref() {
                    Some(rel) => {
                        let r = require_nonempty(
                            rel,
                            &format!("targets[{idx}].previous_release"),
                            "machine_maintenance.rollback_runtime",
                        )?;
                        format!("->{}", clean_field(r, 24))
                    }
                    None => String::new(),
                };
                rendered.push(format!("m:{}{rel_part}", short_uuid(t.machine_id)));
            }
            format!(
                "rollback runtime on {} machine(s) [{}]",
                rendered.len(),
                rendered.join(", ")
            )
        }
        MachineMaintenanceOpWire::PoolOnboarding {
            machine_id,
            component,
            harness,
        } => {
            require_uuid(
                machine_id,
                "machine_id",
                "machine_maintenance.pool_onboarding",
            )?;
            let harness_part = match component {
                PoolOnboardingComponentWire::UpdateRuntime => {
                    if harness.is_some() {
                        return Err(policy_err(
                            "verified card machine_maintenance.pool_onboarding update_runtime must omit harness",
                        ));
                    }
                    String::new()
                }
                PoolOnboardingComponentWire::Install
                | PoolOnboardingComponentWire::Connect
                | PoolOnboardingComponentWire::UpdateHarness => {
                    let h = harness.as_deref().ok_or_else(|| {
                        policy_err(
                            "verified card machine_maintenance.pool_onboarding requires `harness`",
                        )
                    })?;
                    let h = require_nonempty(h, "harness", "machine_maintenance.pool_onboarding")?;
                    format!(" harness={}", clean_field(h, 24))
                }
            };
            format!(
                "pool {} on machine:{}{harness_part}",
                component.as_str(),
                short_uuid(machine_id)
            )
        }
    };

    Ok(format!(
        "{op_desc} owner:{} exp={}",
        short_uuid(m.owner_user_id),
        clean_field(&m.expires_at, 32)
    ))
}

/// Strictly validates and deterministically summarizes an allowlisted `CardAction` envelope body.
pub(crate) fn validate_and_summarize_action_body(
    kind: &str,
    body: &serde_json::Value,
    envelope_level: CardResponseLevel,
    requires_touch: bool,
    workspace_id: Uuid,
    card_id: Uuid,
) -> Result<String, (ErrorCode, String)> {
    match kind {
        "chain_entry" => {
            require_biometric_action(kind, envelope_level, requires_touch)?;
            validate_and_summarize_chain_entry(body)
        }
        "account_record" => {
            require_biometric_action(kind, envelope_level, requires_touch)?;
            validate_and_summarize_account_record(body)
        }
        "go" => validate_and_summarize_go(body, card_id),
        "session_lease" => {
            require_biometric_action(kind, envelope_level, requires_touch)?;
            validate_and_summarize_session_lease(body)
        }
        "channel_config_patch" => {
            require_biometric_action(kind, envelope_level, requires_touch)?;
            validate_and_summarize_channel_config_patch(body, workspace_id)
        }
        "secret_unlock_grant" => {
            require_biometric_action(kind, envelope_level, requires_touch)?;
            validate_and_summarize_secret_unlock_grant(body, workspace_id)
        }
        "bundle_share" => {
            require_biometric_action(kind, envelope_level, requires_touch)?;
            validate_and_summarize_bundle_share(body, workspace_id)
        }
        "machine_command" => validate_and_summarize_machine_command(body, workspace_id),
        "machine_maintenance" => {
            require_biometric_action(kind, envelope_level, requires_touch)?;
            validate_and_summarize_machine_maintenance(body, workspace_id, card_id)
        }
        other => Err(policy_err(format!(
            "verified card payload.action.envelope.kind `{}` is not allowlisted",
            clean_field(other, 32)
        ))),
    }
}
