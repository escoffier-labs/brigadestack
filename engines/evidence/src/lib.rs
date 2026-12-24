//! Rust evidence-ledger core (`brigade-evidence`).
//!
//! Slice S1 ported the read-only SQLite schema v5 + FTS5 query core and CLI
//! entry point for `status`, `search`, `show`, `explain`, `stats`, and `sql`.
//! Slice S2 adds writable archive open, schema v1->v5 migrations, `init`, and
//! `import adapter` with `adapter.v1` validation, provenance envelopes, and
//! relation resolution.
//!
//! Until cutover completes, the Go engine in `engines/evidence-ledger` remains
//! the active implementation for native crawlers, trust review, evidence
//! bundles, server/MCP, and maintenance workflows.

pub mod adapter;
pub mod archive;
pub mod cli;
pub mod ingest;
pub mod paths;
pub mod provenance;
pub mod query;
pub mod sql_cmd;

use std::fmt;

/// Target SQLite evidence archive schema version shared with `engines/evidence-ledger`.
pub const TARGET_SCHEMA_VERSION: u32 = 5;

/// Crate and CLI identifier for the Rust evidence-ledger component.
pub const COMPONENT_NAME: &str = "brigade-evidence";

/// Engine version string matching Go `app.Version`.
pub const ENGINE_VERSION: &str = "0.6.0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceError {
    Archive(String),
    /// SQLite reported a busy/locked archive or the read deadline expired.
    Busy(String),
    UnsupportedSchema {
        found: i64,
        expected: u32,
    },
    InvalidInput(String),
    NotFound(String),
    Query(String),
}

impl fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Archive(msg) => write!(f, "{msg}"),
            Self::Busy(msg) => write!(f, "{msg}"),
            Self::UnsupportedSchema { found, expected } => {
                write!(
                    f,
                    "unsupported archive schema version {found} (expected {expected})"
                )
            }
            Self::InvalidInput(msg) => write!(f, "{msg}"),
            Self::NotFound(msg) => write!(f, "{msg}"),
            Self::Query(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for EvidenceError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scaffold_constants_match_target_contract() {
        assert_eq!(TARGET_SCHEMA_VERSION, 5);
        assert_eq!(COMPONENT_NAME, "brigade-evidence");
        assert_eq!(ENGINE_VERSION, "0.6.0");
    }
}
