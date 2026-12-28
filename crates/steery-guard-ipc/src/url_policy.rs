//! Per-host full-URL consent policy with shortened GitHub/Linear path matching.
//!
//! Rules:
//! - Allowed schemes: `https`, `http`, `mailto`, `steery`, `slack`, `x-apple.systempreferences`.
//! - Never trusts URLs synthesized by closed code without explicit user consent.
//! - Accepts shortened paths of known GitHub/Linear links (same host, path prefix, NO query)
//!   without re-prompting once a longer path on that repo/org was seen from Guard-decrypted data.

use std::collections::HashSet;

use url::Url;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UrlDecision {
    Allow {
        normalized_url: String,
    },
    PromptFullUrl {
        normalized_url: String,
        host: String,
    },
    Deny {
        reason: &'static str,
    },
}

#[derive(Debug, Default)]
pub struct UrlPolicy {
    /// Hosts explicitly approved by the user ("Always allow <host>").
    approved_hosts: HashSet<String>,
    /// Verified full URLs extracted by Guard itself from decrypted workspace records
    /// (used strictly for shortened GitHub/Linear path-prefix matching with zero query).
    guard_seen_github_linear: Vec<(String, String)>,
}

const ALLOWED_SCHEMES: &[&str] = &[
    "https",
    "http",
    "mailto",
    "steery",
    "slack",
    "x-apple.systempreferences",
];

impl UrlPolicy {
    pub fn approve_host(&mut self, host: &str) {
        self.approved_hosts.insert(host.to_ascii_lowercase());
    }

    pub fn record_guard_decrypted_url(&mut self, raw: &str) {
        if let Ok(u) = Url::parse(raw)
            && matches!(u.scheme(), "https" | "http")
            && let Some(host) = u.host_str()
        {
            let h = host.to_ascii_lowercase();
            if h == "github.com" || h == "linear.app" {
                self.guard_seen_github_linear
                    .push((h, u.path().to_string()));
            }
        }
    }

    pub fn evaluate(&self, raw: &str, synthesized_by_box: bool) -> UrlDecision {
        let Ok(parsed) = Url::parse(raw) else {
            return UrlDecision::Deny {
                reason: "invalid URL syntax",
            };
        };
        let scheme = parsed.scheme().to_ascii_lowercase();
        if !ALLOWED_SCHEMES.contains(&scheme.as_str()) {
            return UrlDecision::Deny {
                reason: "disallowed URL scheme",
            };
        }
        if matches!(scheme.as_str(), "steery" | "x-apple.systempreferences") && !synthesized_by_box
        {
            return UrlDecision::Allow {
                normalized_url: parsed.to_string(),
            };
        }
        let host = parsed
            .host_str()
            .map(|h| h.to_ascii_lowercase())
            .unwrap_or_else(|| scheme.clone());

        if synthesized_by_box {
            return UrlDecision::PromptFullUrl {
                normalized_url: parsed.to_string(),
                host,
            };
        }
        if self.approved_hosts.contains(&host) {
            return UrlDecision::Allow {
                normalized_url: parsed.to_string(),
            };
        }
        // Accept shortened paths of known GitHub/Linear links (no query string).
        if (host == "github.com" || host == "linear.app") && parsed.query().is_none() {
            let candidate_path = parsed.path().trim_end_matches('/');
            if !candidate_path.is_empty()
                && self.guard_seen_github_linear.iter().any(|(h, full_path)| {
                    h == &host
                        && (full_path == candidate_path
                            || full_path
                                .strip_prefix(candidate_path)
                                .is_some_and(|rest| rest.starts_with('/')))
                })
            {
                return UrlDecision::Allow {
                    normalized_url: parsed.to_string(),
                };
            }
        }
        UrlDecision::PromptFullUrl {
            normalized_url: parsed.to_string(),
            host,
        }
    }
}
