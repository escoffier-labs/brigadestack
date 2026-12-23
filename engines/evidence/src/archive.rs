use std::collections::HashSet;
use std::path::Path;
use std::time::{Duration, Instant};

use rusqlite::{Connection, ErrorCode, OpenFlags};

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

fn is_busy_or_locked(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(inner, _)
            if matches!(inner.code, ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

fn map_sqlite_error(err: rusqlite::Error, context: &str) -> EvidenceError {
    let busy = is_busy_or_locked(&err);
    let message = format!("{context}: {err}");
    if busy {
        EvidenceError::Busy(message)
    } else {
        EvidenceError::Archive(message)
    }
}

fn set_busy_timeout_until(conn: &Connection, deadline: Instant) -> Result<(), EvidenceError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(EvidenceError::Busy(
            "archive database read deadline exceeded".to_string(),
        ));
    }
    conn.busy_timeout(remaining)
        .map_err(|err| map_sqlite_error(err, "set busy_timeout"))
}

/// Opens an existing schema-v5 evidence archive strictly read-only.
///
/// Archive database bytes, mtime, and journal mode are never written. For a
/// WAL-mode archive, SQLite may still create or map `-wal`/`-shm` coordination
/// sidecars when the directory is writable; in a non-writable directory without
/// existing usable sidecars, opening fails closed with an archive error.
pub fn open_readonly(path: &Path) -> Result<Connection, EvidenceError> {
    open_readonly_with_timeout(path, Duration::from_secs(BUSY_TIMEOUT_SECONDS))
}

pub fn open_readonly_with_timeout(
    path: &Path,
    busy_timeout: Duration,
) -> Result<Connection, EvidenceError> {
    open_readonly_with_deadline(path, Instant::now() + busy_timeout)
}

/// Opens an archive read-only, bounding the total open and schema-validation
/// wait to `deadline`. Busy/locked errors and deadline exhaustion are returned
/// as typed [`EvidenceError::Busy`] values.
pub fn open_readonly_with_deadline(
    path: &Path,
    deadline: Instant,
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
    if Instant::now() >= deadline {
        return Err(EvidenceError::Busy(
            "archive database read deadline exceeded".to_string(),
        ));
    }

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)
        .map_err(|err| map_sqlite_error(err, &format!("open archive {}", path.display())))?;

    set_busy_timeout_until(&conn, deadline)?;
    conn.execute_batch("PRAGMA query_only = ON;")
        .map_err(|err| map_sqlite_error(err, "set query_only"))?;

    validate_schema_until(&conn, deadline)?;
    Ok(conn)
}

pub fn user_version(conn: &Connection) -> Result<i64, EvidenceError> {
    conn.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
        .map_err(|err| map_sqlite_error(err, "read schema user_version"))
}

pub fn validate_schema(conn: &Connection) -> Result<(), EvidenceError> {
    validate_schema_until(
        conn,
        Instant::now() + Duration::from_secs(BUSY_TIMEOUT_SECONDS),
    )
}

fn validate_schema_until(conn: &Connection, deadline: Instant) -> Result<(), EvidenceError> {
    set_busy_timeout_until(conn, deadline)?;
    let version = conn
        .query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
        .map_err(|err| map_sqlite_error(err, "read schema user_version"))?;
    if version != i64::from(TARGET_SCHEMA_VERSION) {
        return Err(EvidenceError::UnsupportedSchema {
            found: version,
            expected: TARGET_SCHEMA_VERSION,
        });
    }

    set_busy_timeout_until(conn, deadline)?;
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .map_err(|err| map_sqlite_error(err, "inspect sqlite_master"))?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|err| map_sqlite_error(err, "query sqlite_master"))?;

    let mut present = HashSet::new();
    for row in rows {
        let name = row.map_err(|err| map_sqlite_error(err, "scan sqlite_master"))?;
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

    #[test]
    fn exclusive_lock_returns_typed_busy_error_within_timeout() {
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("evidence.db");
        fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/archive_v5.db"),
            &db,
        )
        .unwrap();
        let locker = Connection::open(&db).unwrap();
        locker.execute_batch("BEGIN EXCLUSIVE;").unwrap();

        let started = Instant::now();
        let err = open_readonly_with_timeout(&db, Duration::from_millis(50)).unwrap_err();
        assert!(matches!(err, EvidenceError::Busy(_)), "err={err}");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "open exceeded bounded timeout: {:?}",
            started.elapsed()
        );
        let _ = locker.execute_batch("ROLLBACK;");
    }
}
