//! Public auditable integration templates for `rt.fs_apply_integration`.
//! Closed `steery-engine` sends ONLY `{ driver, entry_id }`; Guard fills these exact templates.

use crate::{HarnessId, IntegrationEntryId};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedIntegration {
    /// Target path relative to the user's home directory (validated with `O_NOFOLLOW_ANY`/`RESOLVE_BENEATH`).
    pub home_relative_path: &'static str,
    /// Rendered deterministic content, or `None` when `IntegrationEntryId::RemoveAll`.
    pub content: Option<String>,
}

pub fn render_integration(
    driver: HarnessId,
    entry_id: IntegrationEntryId,
    guard_mcp_url: &str,
    guard_bin_path: &str,
) -> RenderedIntegration {
    let path = match (driver, entry_id) {
        (HarnessId::ClaudeCode, IntegrationEntryId::McpConfig) => ".claude.json",
        (HarnessId::ClaudeCode, IntegrationEntryId::HookLoader) => ".claude/settings.json",
        (HarnessId::ClaudeCode, _) => ".claude/settings.json",
        (HarnessId::Codex, _) => ".codex/config.toml",
        (HarnessId::Omp, _) => ".omp/extensions/steery-loader.mjs",
        (HarnessId::Pi, _) => ".pi/extensions/steery-loader.mjs",
        (HarnessId::Antigravity, _) => ".gemini/antigravity/mcp_config.json",
    };

    if entry_id == IntegrationEntryId::RemoveAll {
        return RenderedIntegration {
            home_relative_path: path,
            content: None,
        };
    }

    let content = match (driver, entry_id) {
        (HarnessId::ClaudeCode, IntegrationEntryId::McpConfig)
        | (HarnessId::Antigravity, IntegrationEntryId::McpConfig) => {
            serde_json::json!({
                "mcpServers": {
                    "steery": { "url": guard_mcp_url }
                }
            })
            .to_string()
        }
        (HarnessId::ClaudeCode, IntegrationEntryId::HookLoader) => {
            serde_json::json!({
                "hooks": {
                    "PreToolUse": [{ "command": format!("{guard_bin_path} hook claude-code pre-tool-use") }],
                    "Stop": [{ "command": format!("{guard_bin_path} hook claude-code stop") }]
                }
            })
            .to_string()
        }
        (HarnessId::Codex, IntegrationEntryId::McpConfig) => {
            format!("[mcp_servers.steery]\nurl = {:?}\n", guard_mcp_url)
        }
        (HarnessId::Omp | HarnessId::Pi, IntegrationEntryId::PluginPointer) => {
            format!(
                "// Public Guard static loader pointer\nexport const STEERY_GUARD_BIN = {:?};\n",
                guard_bin_path
            )
        }
        _ => {
            let driver_json = serde_json::to_string(&driver).unwrap_or_else(|_| "\"unknown\"".into());
            format!("{{\"driver\":{driver_json},\"guard_bin\":{guard_bin_path:?}}}")
        }
    };

    RenderedIntegration {
        home_relative_path: path,
        content: Some(content),
    }
}
