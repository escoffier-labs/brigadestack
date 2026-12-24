use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use rusqlite::{Connection, ErrorCode, OpenFlags};

use crate::{EvidenceError, TARGET_SCHEMA_VERSION};

/// SQLite busy timeout matching Go `archive.BusyTimeoutSeconds`.
pub const BUSY_TIMEOUT_SECONDS: u64 = 10;

/// Private directory permission bits (`0o700`), matching Go `security.PrivateDirMode`.
#[cfg(unix)]
pub const PRIVATE_DIR_MODE: u32 = 0o700;
/// Private file permission bits (`0o600`), matching Go `security.PrivateFileMode`.
#[cfg(unix)]
pub const PRIVATE_FILE_MODE: u32 = 0o600;

/// Ensures `path` exists as a directory with private (`0o700` on Unix) permissions.
/// Refuses symlinks so it never chmods a symlink target. (Narrow same-UID TOCTOU
/// between `symlink_metadata` and `set_permissions` is an accepted residual; MAC key
/// storage separately validates `data_dir` via `open(O_DIRECTORY | O_NOFOLLOW)` + `fstat`.)
pub fn ensure_private_dir(path: &Path) -> Result<(), EvidenceError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(EvidenceError::Archive(format!(
                "refusing to use symlink as private directory {}",
                path.display()
            )));
        }
    }
    fs::create_dir_all(path).map_err(|err| {
        EvidenceError::Archive(format!("create directory {}: {err}", path.display()))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::symlink_metadata(path).map_err(|err| {
            EvidenceError::Archive(format!("stat directory {}: {err}", path.display()))
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(EvidenceError::Archive(format!(
                "refusing to chmod non-directory or symlink {}",
                path.display()
            )));
        }
        fs::set_permissions(path, fs::Permissions::from_mode(PRIVATE_DIR_MODE)).map_err(|err| {
            EvidenceError::Archive(format!("chmod directory {}: {err}", path.display()))
        })?;
    }
    Ok(())
}

/// Ensures the parent directory of `path` exists with private permissions.
pub fn ensure_private_parent(path: &Path) -> Result<(), EvidenceError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_private_dir(parent)?;
        }
    }
    Ok(())
}

/// Sets private (`0o600` on Unix) permissions on `path` if it exists.
pub fn chmod_private_file(path: &Path) -> Result<(), EvidenceError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(PRIVATE_FILE_MODE)).map_err(
            |err| EvidenceError::Archive(format!("chmod file {}: {err}", path.display())),
        )?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Best-effort private chmod on the main DB file and its `-wal`/`-shm` sidecars.
pub fn chmod_db_files(path: &Path) {
    let base = path.as_os_str();
    let mut wal = base.to_os_string();
    wal.push("-wal");
    let mut shm = base.to_os_string();
    shm.push("-shm");
    for candidate in [path, Path::new(&wal), Path::new(&shm)] {
        if candidate.exists() {
            let _ = chmod_private_file(candidate);
        }
    }
}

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

pub(crate) fn map_sqlite_error(err: rusqlite::Error, context: &str) -> EvidenceError {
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

/// Opens (or creates) an evidence archive read-write with WAL mode,
/// `synchronous = NORMAL`, `foreign_keys = ON`, `busy_timeout = 10s`, and
/// private (`0o700`/`0o600` on Unix) permissions.
///
/// Mirrors Go `archive.Open`.
pub fn open_writable(path: &Path) -> Result<Connection, EvidenceError> {
    ensure_private_parent(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(PRIVATE_FILE_MODE)
            .open(path)
        {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(EvidenceError::Archive(format!(
                    "create private archive {}: {err}",
                    path.display()
                )));
            }
        }
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)
        .map_err(|err| map_sqlite_error(err, &format!("open archive {}", path.display())))?;
    conn.busy_timeout(Duration::from_secs(BUSY_TIMEOUT_SECONDS))
        .map_err(|err| map_sqlite_error(err, "set busy_timeout"))?;
    let version = user_version(&conn)?;
    if version > i64::from(TARGET_SCHEMA_VERSION) {
        return Err(EvidenceError::UnsupportedSchema {
            found: version,
            expected: TARGET_SCHEMA_VERSION,
        });
    }
    conn.execute_batch(
        "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;",
    )
    .map_err(|err| map_sqlite_error(err, "configure writable archive pragmas"))?;
    chmod_db_files(path);
    Ok(conn)
}

/// Opens an evidence archive read-write and runs idempotent migrations to
/// schema v5, refusing archives with `user_version > 5`.
pub fn open_migrated(path: &Path) -> Result<Connection, EvidenceError> {
    let conn = open_writable(path)?;
    migrate(&conn)?;
    chmod_db_files(path);
    Ok(conn)
}

/// Runs a non-blocking PASSIVE WAL checkpoint and keeps sidecar permissions private.
pub fn checkpoint(conn: &Connection, path: &Path) -> Result<(), EvidenceError> {
    conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);")
        .map_err(|err| map_sqlite_error(err, "wal checkpoint (passive)"))?;
    chmod_db_files(path);
    Ok(())
}

/// Runs a TRUNCATE WAL checkpoint and keeps sidecar permissions private.
pub fn checkpoint_truncate(conn: &Connection, path: &Path) -> Result<(), EvidenceError> {
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .map_err(|err| map_sqlite_error(err, "wal checkpoint (truncate)"))?;
    chmod_db_files(path);
    Ok(())
}

/// Runs idempotent schema creation and migrations v1 -> v5 on a writable
/// connection, refusing any archive with `user_version > 5`.
///
/// Mirrors Go `archive.Migrate` / `ensureSchemaV2..V5`.
pub fn migrate(conn: &Connection) -> Result<(), EvidenceError> {
    let version = user_version(conn)?;
    if version > i64::from(TARGET_SCHEMA_VERSION) {
        return Err(EvidenceError::UnsupportedSchema {
            found: version,
            expected: TARGET_SCHEMA_VERSION,
        });
    }
    conn.execute_batch(SCHEMA_SQL)
        .map_err(|err| map_sqlite_error(err, "apply baseline schema"))?;
    ensure_schema_v2(conn)?;
    ensure_schema_v3(conn)?;
    ensure_schema_v4(conn)?;
    ensure_schema_v5(conn)?;
    conn.execute_batch(&format!("PRAGMA user_version = {TARGET_SCHEMA_VERSION};"))
        .map_err(|err| map_sqlite_error(err, "set schema user_version"))?;
    Ok(())
}

fn is_duplicate_column_err(err: &rusqlite::Error) -> bool {
    err.to_string().to_lowercase().contains("duplicate column")
}

fn ensure_schema_v2(conn: &Connection) -> Result<(), EvidenceError> {
    const ALTERS: &[&str] = &[
        "alter table items add column tombstoned_at text",
        "alter table relations add column target_source_kind text",
        "alter table relations add column target_collection_external_id text",
    ];
    for stmt in ALTERS {
        if let Err(err) = conn.execute(stmt, []) {
            if !is_duplicate_column_err(&err) {
                return Err(map_sqlite_error(err, "migrate schema v2 alter"));
            }
        }
    }
    conn.execute_batch(SCHEMA_V2_SQL)
        .map_err(|err| map_sqlite_error(err, "migrate schema v2 tables"))
}

fn ensure_schema_v3(conn: &Connection) -> Result<(), EvidenceError> {
    if let Err(err) = conn.execute(
        "alter table items add column ingest_seq integer not null default 0",
        [],
    ) {
        if !is_duplicate_column_err(&err) {
            return Err(map_sqlite_error(err, "migrate schema v3 alter"));
        }
    }
    conn.execute(
        "create index if not exists idx_items_ingest_seq on items(ingest_seq)",
        [],
    )
    .map_err(|err| map_sqlite_error(err, "migrate schema v3 index"))?;
    backfill_ingest_seq_if_needed(conn)
}

fn backfill_ingest_seq_if_needed(conn: &Connection) -> Result<(), EvidenceError> {
    let (max_seq, n): (i64, i64) = conn
        .query_row(
            "select coalesce(max(ingest_seq), 0), count(*) from items",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|err| map_sqlite_error(err, "inspect ingest_seq for v3 backfill"))?;
    if n == 0 || max_seq > 0 {
        return Ok(());
    }
    conn.execute(
        "with ranked as (
  select id,
         row_number() over (
           order by coalesce(updated_at, '') asc, id asc
         ) as seq
  from items
)
update items
set ingest_seq = (select seq from ranked where ranked.id = items.id)",
        [],
    )
    .map_err(|err| map_sqlite_error(err, "backfill ingest_seq for schema v3"))?;
    Ok(())
}

fn ensure_schema_v4(conn: &Connection) -> Result<(), EvidenceError> {
    conn.execute_batch(SCHEMA_V4_SQL)
        .map_err(|err| map_sqlite_error(err, "migrate schema v4"))
}

fn ensure_schema_v5(conn: &Connection) -> Result<(), EvidenceError> {
    conn.execute_batch(SCHEMA_V5_SQL)
        .map_err(|err| map_sqlite_error(err, "migrate schema v5"))
}

const SCHEMA_V2_SQL: &str = "
create table if not exists source_scan_runs(
  id text primary key,
  source_kind text not null,
  source_path text,
  started_at text not null,
  completed_at text,
  status text not null,
  stale integer not null default 0,
  created_count integer not null default 0,
  updated_count integer not null default 0,
  unchanged_count integer not null default 0,
  removed_count integer not null default 0,
  skipped_count integer not null default 0,
  failed_count integer not null default 0,
  canonical_count integer not null default 0,
  live_count integer not null default 0,
  hash_divergence_count integer not null default 0,
  unresolved_relation_count integer not null default 0,
  malformed_skipped_count integer not null default 0,
  metadata_json text not null default '{}'
);
create index if not exists idx_source_scan_runs_kind on source_scan_runs(source_kind, started_at);
create table if not exists source_scan_observed(
  scan_id text not null references source_scan_runs(id) on delete cascade,
  external_id text not null,
  content_hash text,
  raw_path text,
  primary key(scan_id, external_id)
);
";

const SCHEMA_V4_SQL: &str = "
create table if not exists provenance_events(
  id text primary key,
  item_id text not null references items(id) on delete cascade,
  at text not null,
  from_label text,
  to_label text not null,
  envelope_content_hash text,
  content_scope text,
  operator_command text,
  evidence_json text not null default '{}',
  event_json text not null
);
create index if not exists idx_provenance_events_item_at on provenance_events(item_id, at);
";

const SCHEMA_V5_SQL: &str = "
create table if not exists used_capabilities(
  nonce text primary key,
  seen_at text not null,
  item_id text,
  from_digest text
);
";

const SCHEMA_SQL: &str = "
create table if not exists sources(
  id text primary key,
  kind text not null,
  name text,
  version text,
  created_at text not null,
  updated_at text not null
);

create table if not exists collections(
  id text primary key,
  source_id text not null references sources(id),
  external_id text not null,
  kind text not null,
  name text,
  metadata_json text not null default '{}',
  created_at text,
  updated_at text,
  unique(source_id, external_id)
);

create table if not exists actors(
  id text primary key,
  source_id text not null references sources(id),
  external_id text not null,
  type text not null,
  name text,
  metadata_json text not null default '{}',
  unique(source_id, external_id)
);

create table if not exists items(
  id text primary key,
  source_id text not null references sources(id),
  collection_id text not null references collections(id),
  actor_id text references actors(id),
  external_id text not null,
  kind text not null,
  created_at text,
  updated_at text,
  text text,
  summary text,
  content_hash text not null,
  raw_json text not null,
  raw_hash text,
  raw_path text,
  raw_ordinal integer,
  metadata_json text not null default '{}',
  ingest_seq integer not null default 0,
  unique(source_id, collection_id, external_id, content_hash)
);

create table if not exists events(
  id text primary key,
  source_id text not null references sources(id),
  collection_id text not null references collections(id),
  actor_id text references actors(id),
  item_id text not null references items(id),
  kind text not null,
  occurred_at text,
  metadata_json text not null default '{}'
);

create table if not exists artifacts(
  id text primary key,
  source_id text not null references sources(id),
  item_id text references items(id),
  external_id text,
  kind text not null,
  path text,
  url text,
  mime_type text,
  text text,
  content_hash text,
  metadata_json text not null default '{}'
);

create table if not exists relations(
  id text primary key,
  source_item_id text not null,
  target_item_id text,
  target_external_id text,
  relation_type text not null,
  confidence real not null default 1.0,
  metadata_json text not null default '{}'
);

create table if not exists imports(
  id text primary key,
  source_kind text not null,
  source_path text,
  source_hash text not null,
  started_at text not null,
  completed_at text,
  item_count integer not null default 0,
  warning_count integer not null default 0,
  metadata_json text not null default '{}',
  unique(source_kind, source_hash)
);

create table if not exists import_warnings(
  import_id text not null references imports(id),
  ordinal integer not null,
  warning text not null,
  primary key(import_id, ordinal)
);

create table if not exists item_tags(
  item_id text not null references items(id),
  tag text not null,
  primary key(item_id, tag)
);

create table if not exists item_metadata(
  item_id text not null references items(id),
  key text not null,
  value text not null,
  primary key(item_id, key, value)
);

create table if not exists source_scans(
  id text primary key,
  source_kind text not null,
  path text not null,
  size integer not null,
  mtime text not null,
  content_hash text not null,
  generated_hash text not null,
  first_seen_at text not null,
  last_seen_at text not null,
  last_imported_at text,
  records_generated integer not null default 0,
  warnings integer not null default 0,
  unique(source_kind, path)
);

create virtual table if not exists item_fts using fts5(
  item_id unindexed,
  source_kind unindexed,
  collection_kind unindexed,
  item_kind unindexed,
  actor_type unindexed,
  body
);

create index if not exists idx_items_source_kind on items(source_id, kind, created_at);
create index if not exists idx_items_source_external on items(source_id, external_id);
create index if not exists idx_items_collection_created on items(collection_id, created_at, id);
create index if not exists idx_events_item on events(item_id);
create index if not exists idx_artifacts_item on artifacts(item_id);
create index if not exists idx_relations_source_item on relations(source_item_id);
create index if not exists idx_relations_target_item on relations(target_item_id);
create index if not exists idx_item_tags_tag on item_tags(tag);
create index if not exists idx_item_metadata_key_value on item_metadata(key, value);
create index if not exists idx_source_scans_kind on source_scans(source_kind, last_seen_at);
";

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
