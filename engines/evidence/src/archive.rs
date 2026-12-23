use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};

use crate::{EvidenceError, TARGET_SCHEMA_VERSION};

/// SQLite busy timeout matching Go `archive.BusyTimeoutSeconds`.
pub const BUSY_TIMEOUT_SECONDS: u64 = 10;

const REQUIRED_TABLES: &[&str] = &[
    "sources",
    "collections",
    "actors",
    "items",
    "events",
    "artifacts",
    "relations",
    "imports",
    "import_warnings",
    "item_tags",
    "item_metadata",
    "source_scans",
    "source_scan_runs",
    "source_scan_observed",
    "provenance_events",
    "used_capabilities",
    "item_fts",
];

/// Opens an existing schema-v5 evidence archive strictly read-only.
/// Never creates or modifies the database file or WAL sidecars.
pub fn open_readonly(path: &Path) -> Result<Connection, EvidenceError> {
    open_readonly_with_timeout(path, Duration::from_secs(BUSY_TIMEOUT_SECONDS))
}

pub fn open_readonly_with_timeout(
    path: &Path,
    busy_timeout: Duration,
) -> Result<Connection, EvidenceError> {
    let meta = std::fs::metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            EvidenceError::Archive(format!("archive database not found: {}", path.display()))
        } else {
            EvidenceError::Archive(format!("cannot stat archive {}: {err}", path.display()))
        }
    })?;
    if meta.is_dir() {
        return Err(EvidenceError::Archive(format!(
            "archive path is a directory: {}",
            path.display()
        )));
    }

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)
        .map_err(|err| EvidenceError::Archive(format!("open archive {}: {err}", path.display())))?;

    conn.busy_timeout(busy_timeout)
        .map_err(|err| EvidenceError::Archive(format!("set busy_timeout: {err}")))?;
    conn.execute_batch("PRAGMA query_only = ON;")
        .map_err(|err| EvidenceError::Archive(format!("set query_only: {err}")))?;

    validate_schema(&conn)?;
    Ok(conn)
}

pub fn user_version(conn: &Connection) -> Result<i64, EvidenceError> {
    conn.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
        .map_err(|err| EvidenceError::Archive(format!("read schema user_version: {err}")))
}

pub fn validate_schema(conn: &Connection) -> Result<(), EvidenceError> {
    let version = user_version(conn)?;
    if version != i64::from(TARGET_SCHEMA_VERSION) {
        return Err(EvidenceError::UnsupportedSchema {
            found: version,
            expected: TARGET_SCHEMA_VERSION,
        });
    }

    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .map_err(|err| EvidenceError::Archive(format!("inspect sqlite_master: {err}")))?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|err| EvidenceError::Archive(format!("query sqlite_master: {err}")))?;

    let mut present = HashSet::new();
    for row in rows {
        let name =
            row.map_err(|err| EvidenceError::Archive(format!("scan sqlite_master: {err}")))?;
        present.insert(name);
    }

    for required in REQUIRED_TABLES {
        if !present.contains(*required) {
            return Err(EvidenceError::Archive(format!(
                "archive schema v{TARGET_SCHEMA_VERSION} is incomplete: missing table {required}"
            )));
        }
    }

    Ok(())
}

/// Checks FTS5 availability strictly read-only without creating/dropping probe tables.
pub fn has_fts(conn: &Connection) -> bool {
    let mut fts5_compiled = false;
    if let Ok(mut stmt) = conn.prepare("PRAGMA compile_options") {
        if let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0)) {
            for opt in rows.flatten() {
                if opt == "ENABLE_FTS5" {
                    fts5_compiled = true;
                    break;
                }
            }
        }
    }
    if !fts5_compiled {
        return false;
    }
    conn.prepare("SELECT 1 FROM item_fts LIMIT 0").is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn rejects_missing_database_without_creating_file() {
        let tmp = TempDir::new().unwrap();
        let missing = tmp.path().join("does-not-exist.db");
        let err = open_readonly(&missing).unwrap_err();
        assert!(err.to_string().contains("not found"));
        assert!(!missing.exists());
    }

    #[test]
    fn rejects_corrupt_database() {
        let tmp = TempDir::new().unwrap();
        let corrupt = tmp.path().join("corrupt.db");
        fs::write(&corrupt, b"not a sqlite file at all").unwrap();
        let err = open_readonly(&corrupt).unwrap_err();
        assert!(!err.to_string().is_empty());
    }

    #[test]
    fn rejects_unsupported_schema_version() {
        let tmp = TempDir::new().unwrap();
        let old_db = tmp.path().join("v4.db");
        {
            let conn = Connection::open(&old_db).unwrap();
            conn.execute_batch("PRAGMA user_version = 4;").unwrap();
        }
        let err = open_readonly(&old_db).unwrap_err();
        assert!(matches!(
            err,
            EvidenceError::UnsupportedSchema {
                found: 4,
                expected: 5
            }
        ));

        let future_db = tmp.path().join("v99.db");
        {
            let conn = Connection::open(&future_db).unwrap();
            conn.execute_batch("PRAGMA user_version = 99;").unwrap();
        }
        let err = open_readonly(&future_db).unwrap_err();
        assert!(matches!(
            err,
            EvidenceError::UnsupportedSchema {
                found: 99,
                expected: 5
            }
        ));
    }

    #[test]
    fn rejects_v5_database_missing_required_tables() {
        let tmp = TempDir::new().unwrap();
        let incomplete = tmp.path().join("incomplete.db");
        {
            let conn = Connection::open(&incomplete).unwrap();
            conn.execute_batch("PRAGMA user_version = 5; CREATE TABLE sources(id TEXT);")
                .unwrap();
        }
        let err = open_readonly(&incomplete).unwrap_err();
        assert!(err.to_string().contains("incomplete"));
    }
}
