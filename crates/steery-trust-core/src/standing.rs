//! Signed standing release bodies and canonical weave seal schemas.

use std::collections::BTreeMap;

#[cfg(feature = "schema")]
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::canonical;
use crate::chain::{Body, Kind};

crate::spelled! {
    /// What a standing record signs.
    #[cfg_attr(feature = "schema", derive(JsonSchema))]
    pub enum StandingKind {
        /// The text of a revision of a weave.
        Weave = "weave",
        /// The function that the build of a revision binds to each `RUN`.
        WeaveBuild = "weave_build",
        /// Workspace instructions for agents.
        WorkspaceInstructions = "workspace_instructions",
        /// Personal instructions for a member across workspaces.
        MemberInstructions = "member_instructions",
        /// Workspace role definition.
        Role = "role",
        /// Tag scope and metadata text.
        Tag = "tag",
        /// Topic rules text.
        Topic = "topic",
        /// Published page source or content hash.
        Page = "page",
        /// Shared machine opt-in decision signed by the machine owner.
        SharedMachine = "shared_machine",
        /// Workspace compute tiers and routing rules.
        Compute = "compute",
        /// Bound arguments of a live weave instance.
        WeaveArgs = "weave_args",
        /// Per-member tool and messaging policy in a workspace.
        MemberToolPolicy = "member_tool_policy",
    }
}

/// Body of a signed `standing` record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(JsonSchema),
    schemars(rename = "StandingText")
)]
#[serde(deny_unknown_fields)]
pub struct Standing {
    /// The workspace of the text. None for a person's own text, which has no workspace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<Uuid>,
    pub kind: StandingKind,
    /// The name of the text: the weave's name.
    pub name: String,
    /// The number of the revision.
    pub revision: u64,
    /// Lowercase hex SHA-256 of the text as Steery keeps it, with its sealed words.
    pub text_sha256: String,
    /// For a `weave_build` record: lowercase hex SHA-256 of the canonical JSON of its run bindings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runs_sha256: Option<String>,
    /// For a `weave` record: lowercase hex SHA-256 of the canonical JSON of its [`WeaveSealSchema`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_schema_sha256: Option<String>,
}

impl Body for Standing {
    const KIND: Kind = Kind::Standing;
}

impl Standing {
    /// Standing record for workspace instructions.
    pub fn workspace_instructions(workspace: Uuid, revision: u64, text: &str) -> Self {
        Self {
            workspace: Some(workspace),
            kind: StandingKind::WorkspaceInstructions,
            name: "workspace".to_owned(),
            revision,
            text_sha256: canonical::sha256_hex(text.as_bytes()),
            runs_sha256: None,
            seal_schema_sha256: None,
        }
    }

    /// Standing record for personal instructions across workspaces (names no workspace).
    pub fn member_instructions(member: Uuid, revision: u64, text: &str) -> Self {
        Self {
            workspace: None,
            kind: StandingKind::MemberInstructions,
            name: member.hyphenated().to_string(),
            revision,
            text_sha256: canonical::sha256_hex(text.as_bytes()),
            runs_sha256: None,
            seal_schema_sha256: None,
        }
    }

    /// Standing record for a member's personal tool and messaging policy in `workspace`.
    pub fn member_tool_policy(workspace: Uuid, member: Uuid, revision: u64, text: &str) -> Self {
        Self {
            workspace: Some(workspace),
            kind: StandingKind::MemberToolPolicy,
            name: member.hyphenated().to_string(),
            revision,
            text_sha256: canonical::sha256_hex(text.as_bytes()),
            runs_sha256: None,
            seal_schema_sha256: None,
        }
    }

    /// Standing record for a named workspace standing text (`role`, `tag`, `topic`, `page`,
    /// `shared_machine`, `compute`, or `weave_args`).
    pub fn workspace_text(
        workspace: Uuid,
        kind: StandingKind,
        name: &str,
        revision: u64,
        text: &str,
    ) -> Self {
        Self {
            workspace: Some(workspace),
            kind,
            name: name.to_owned(),
            revision,
            text_sha256: canonical::sha256_hex(text.as_bytes()),
            runs_sha256: None,
            seal_schema_sha256: None,
        }
    }
}

/// Sealing rules for one weave or table part.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct WeavePartSealSchema {
    /// Unqualified weave or table name.
    pub name: String,
    /// Declared field names on this part, sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    /// Input names kept plain or read by a schedule, sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plain_args: Vec<String>,
    /// Field names kept plain or read by a schedule, sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plain_fields: Vec<String>,
    /// Row title field name on a table part, when declared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row_title: Option<String>,
}

/// Signed sealing rules for one weave revision.
///
/// Clients verify this schema against a signed release or built-in hashes before choosing
/// which inputs stay plain and which seal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct WeaveSealSchema {
    /// Top-level weave name.
    pub weave: String,
    /// Sealing rules for each weave or table part, keyed by path.
    pub weaves: BTreeMap<String, WeavePartSealSchema>,
    /// Action input sealing targets for each weave path and action.
    /// Every declared action appears explicitly, with an empty map when no input seals.
    pub actions: BTreeMap<String, BTreeMap<String, BTreeMap<String, Vec<String>>>>,
}

/// Canonical RFC 8785 SHA-256 hex hash of a [`WeaveSealSchema`].
pub fn seal_schema_sha256(schema: &WeaveSealSchema) -> String {
    let value = serde_json::to_value(schema).expect("weave seal schema serializes");
    canonical::sha256(&value).expect("weave seal schema holds no non-finite number")
}
