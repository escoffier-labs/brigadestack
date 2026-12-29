//! Rust evidence-ledger core (`brigade-evidence`).
//!
//! Slice S1 ported the read-only SQLite schema v5 + FTS5 query core and CLI
//! entry point for `status`, `search`, `show`, `explain`, `stats`, and `sql`.
//! Slice S2 adds writable archive open, schema v1->v5 migrations, `init`, and
//! `import adapter` with `adapter.v1` validation, provenance envelopes, and
//! relation resolution.
//! Slice S3 adds `trust review` (capability MAC + pipe handoff + nonce
//! consumption), `evidence` bundles (sanitization + HMAC cache auth + show/list),
//! `mcp` stdio JSON-RPC server (newline & Content-Length framing, 5 read-only
//! tools), and `doctor` (archive, permissions, FTS, MCP, provenance backfill).
//!
//! Slice S4a adds maintenance and retention commands (`prune imports`,
//! `prune scans`, `prune policy`, `compact`, `export markdown`,
//! `migrate codex-arguments`, and `relations backfill`).
//!
//! Slice S5 adds `sessions list`/`sessions search`, the `sessionfind` binary
//! shim, and cuts over CI/release packaging to Rust (retiring the Go engine).

pub mod adapter;
pub mod archive;
pub mod cli;
pub mod diff;
pub mod discover;
pub mod doctor;
pub mod evidence;
pub mod export_md;
pub mod ingest;
pub mod maintenance;
pub mod mcp;
pub mod migrate;
pub mod paths;
pub mod provenance;
pub mod query;
pub mod scans;
pub mod security;
pub mod sessions;
pub mod sql_cmd;
pub mod trust;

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
