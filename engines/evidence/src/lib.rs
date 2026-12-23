//! Rust evidence-ledger migration scaffold (`brigade-evidence`).
//!
//! This crate is the S0 workspace scaffold for migrating the durable core of
//! `engines/evidence-ledger` to Rust on the existing SQLite schema v5 and FTS5
//! format. Later slices will port the read-only core, adapter import, trust
//! and evidence queries, retention, and cutover.
//!
//! Until cutover completes, the Go engine in `engines/evidence-ledger` remains
//! the active implementation.

/// Target SQLite evidence archive schema version shared with `engines/evidence-ledger`.
pub const TARGET_SCHEMA_VERSION: u32 = 5;

/// Crate identifier for the Rust evidence-ledger component.
pub const COMPONENT_NAME: &str = "brigade-evidence";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scaffold_constants_match_target_contract() {
        assert_eq!(TARGET_SCHEMA_VERSION, 5);
        assert_eq!(COMPONENT_NAME, "brigade-evidence");
    }
}
