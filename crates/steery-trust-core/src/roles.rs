//! Built-in standard workspace role names enforced during trust-chain replay.

/// Names of Steery's four built-in standard workspace roles.
pub const STANDARD_ROLE_NAMES: [&str; 4] = ["architect", "designer", "operations", "admin"];

/// True when `name` is one of Steery's four built-in standard workspace roles.
pub fn is_standard_role(name: &str) -> bool {
    STANDARD_ROLE_NAMES.contains(&name)
}
