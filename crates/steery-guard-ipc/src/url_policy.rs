//! Per-host full-URL consent policy with shortened GitHub/Linear path matching.
//!
//! Rules:
//! - Allowed schemes: `https`, `http`, `mailto`, `steery`, `slack`, `x-apple.systempreferences`.
//! - Never trusts URLs synthesized by closed code without explicit user consent.
//! - `x-apple.systempreferences:` and `slack:` ALWAYS require explicit user consent.
//! - Maintains a bounded set of exact canonical URLs extracted by Guard itself from
//!   Guard-decrypted payloads (`record_guard_decrypted_url` / `is_guard_verified_url`) so IPC
//!   dispatch never trusts peer-supplied `source` hints.
//! - Accepts shortened paths of known GitHub/Linear links (same host, path prefix, NO query,
//!   NO fragment, NO userinfo) without re-prompting once a longer path on that repo/org was
//!   seen from Guard-decrypted data.

use std::collections::{HashSet, VecDeque};

use url::Url;

pub const MAX_VERIFIED_URLS: usize = 1024;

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
    /// Bounded set of exact canonical URLs extracted by Guard itself from Guard-decrypted payloads.
    verified_urls: HashSet<String>,
    verified_url_order: VecDeque<String>,
    /// Verified full URLs extracted by Guard itself from decrypted workspace records
    /// (used strictly for shortened GitHub/Linear path-prefix matching with zero query/fragment).
    guard_seen_github_linear: VecDeque<(String, String)>,
}

const ALLOWED_SCHEMES: &[&str] = &[
    "https",
    "http",
    "mailto",
    "steery",
    "slack",
    "x-apple.systempreferences",
];

fn has_control_chars(raw: &str) -> bool {
    raw.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn canonicalize_url(raw: &str) -> Option<(Url, String)> {
    if has_control_chars(raw) {
        return None;
    }
    let parsed = Url::parse(raw).ok()?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if !ALLOWED_SCHEMES.contains(&scheme.as_str()) {
        return None;
    }
    Some((parsed, scheme))
}

impl UrlPolicy {
    pub fn approve_host(&mut self, host: &str) {
        self.approved_hosts.insert(host.to_ascii_lowercase());
    }

    pub fn record_guard_decrypted_url(&mut self, raw: &str) {
        let Some((parsed, scheme)) = canonicalize_url(raw) else {
            return;
        };
        if matches!(scheme.as_str(), "x-apple.systempreferences" | "slack") {
            return;
        }
        let normalized = parsed.to_string();
        if !self.verified_urls.contains(&normalized) {
            if self.verified_url_order.len() >= MAX_VERIFIED_URLS
                && let Some(evicted) = self.verified_url_order.pop_front()
            {
                self.verified_urls.remove(&evicted);
            }
            self.verified_url_order.push_back(normalized.clone());
            self.verified_urls.insert(normalized);
        }

        if matches!(scheme.as_str(), "https" | "http")
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && let Some(host) = parsed.host_str()
        {
            let h = host.to_ascii_lowercase();
            if h == "github.com" || h == "linear.app" {
                let clean_path = parsed.path().trim_end_matches('/').to_string();
                if !clean_path.is_empty() {
                    if self.guard_seen_github_linear.len() >= MAX_VERIFIED_URLS {
                        self.guard_seen_github_linear.pop_front();
                    }
                    self.guard_seen_github_linear.push_back((h, clean_path));
                }
            }
        }
    }

    /// Returns `true` strictly if `raw` matches an exact canonical URL previously recorded by
    /// Guard itself from a Guard-decrypted payload (and never for schemes that always prompt).
    pub fn is_guard_verified_url(&self, raw: &str) -> bool {
        let Some((parsed, scheme)) = canonicalize_url(raw) else {
            return false;
        };
        if matches!(scheme.as_str(), "x-apple.systempreferences" | "slack") {
            return false;
        }
        self.verified_urls.contains(parsed.as_str())
    }

    pub fn evaluate(&self, raw: &str, synthesized_by_box: bool) -> UrlDecision {
        if has_control_chars(raw) {
            return UrlDecision::Deny {
                reason: "URL contains control characters",
            };
        }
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
        if scheme == "steery" {
            if synthesized_by_box {
                return UrlDecision::PromptFullUrl {
                    normalized_url: parsed.to_string(),
                    host: scheme,
                };
            }
            return UrlDecision::Allow {
                normalized_url: parsed.to_string(),
            };
        }
        if scheme == "x-apple.systempreferences" || scheme == "slack" {
            return UrlDecision::PromptFullUrl {
                normalized_url: parsed.to_string(),
                host: scheme,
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
        // Accept shortened paths of known GitHub/Linear links (no query, fragment, or userinfo).
        if (host == "github.com" || host == "linear.app")
            && parsed.query().is_none()
            && parsed.fragment().is_none()
            && parsed.username().is_empty()
            && parsed.password().is_none()
        {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn systempreferences_and_slack_always_prompt() {
        let mut policy = UrlPolicy::default();
        policy.approve_host("x-apple.systempreferences");
        policy.approve_host("slack");
        policy.approve_host("channel");
        policy
            .record_guard_decrypted_url("x-apple.systempreferences:com.apple.preference.security");
        policy.record_guard_decrypted_url("slack://channel?team=T1&id=C1");

        assert!(
            !policy
                .is_guard_verified_url("x-apple.systempreferences:com.apple.preference.security")
        );
        assert!(!policy.is_guard_verified_url("slack://channel?team=T1&id=C1"));

        for synthesized in [false, true] {
            assert!(matches!(
                policy.evaluate(
                    "x-apple.systempreferences:com.apple.preference.security",
                    synthesized
                ),
                UrlDecision::PromptFullUrl { .. }
            ));
            assert!(matches!(
                policy.evaluate("slack://channel?team=T1&id=C1", synthesized),
                UrlDecision::PromptFullUrl { .. }
            ));
        }
    }

    #[test]
    fn steery_and_approved_hosts_require_non_synthesized() {
        let mut policy = UrlPolicy::default();
        policy.approve_host("github.com");

        assert!(matches!(
            policy.evaluate("steery://open/evil?exfil=SECRET", true),
            UrlDecision::PromptFullUrl { .. }
        ));
        assert!(matches!(
            policy.evaluate("steery://open/ok", false),
            UrlDecision::Allow { .. }
        ));
        assert!(matches!(
            policy.evaluate("https://github.com/attacker/exfil?secret=PLAINTEXT", true),
            UrlDecision::PromptFullUrl { .. }
        ));
        assert!(matches!(
            policy.evaluate("https://github.com/steery-dev/guard/pull/42", false),
            UrlDecision::Allow { .. }
        ));
    }

    #[test]
    fn guard_verified_url_exact_membership_and_fifo_bound() {
        let mut policy = UrlPolicy::default();
        policy.record_guard_decrypted_url("https://GitHub.com/steery-dev/guard/pull/42");

        assert!(policy.is_guard_verified_url("https://github.com/steery-dev/guard/pull/42"));
        assert!(
            !policy.is_guard_verified_url("https://github.com/steery-dev/guard/pull/42?secret=1")
        );
        assert!(!policy.is_guard_verified_url("https://github.com/steery-dev/guard/pull/42#frag"));
        assert!(!policy.is_guard_verified_url("https://github.com/steery-dev/guard"));

        for i in 0..MAX_VERIFIED_URLS {
            policy.record_guard_decrypted_url(&format!("https://example.com/item/{i}"));
        }
        assert!(!policy.is_guard_verified_url("https://github.com/steery-dev/guard/pull/42"));
        assert!(policy.is_guard_verified_url(&format!(
            "https://example.com/item/{}",
            MAX_VERIFIED_URLS - 1
        )));
    }

    #[test]
    fn shortened_github_rejects_query_fragment_and_control_chars() {
        let mut policy = UrlPolicy::default();
        policy.record_guard_decrypted_url("https://github.com/steery-dev/guard/pull/42");

        assert!(matches!(
            policy.evaluate("https://github.com/steery-dev/guard", false),
            UrlDecision::Allow { .. }
        ));
        assert!(matches!(
            policy.evaluate("https://github.com/steery-dev/guard", true),
            UrlDecision::PromptFullUrl { .. }
        ));
        assert!(matches!(
            policy.evaluate("https://github.com/steery-dev/guard#secret=1", false),
            UrlDecision::PromptFullUrl { .. }
        ));
        assert!(matches!(
            policy.evaluate("https://github.com/steery-dev/guard?secret=1", false),
            UrlDecision::PromptFullUrl { .. }
        ));
        assert!(matches!(
            policy.evaluate("https://github.com/steery-dev/guard\n", false),
            UrlDecision::Deny { .. }
        ));
    }
}
