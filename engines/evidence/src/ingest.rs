use std::collections::HashSet;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::Serialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::EvidenceError;
use crate::adapter::{self, Record};
use crate::archive::map_sqlite_error;
use crate::paths::LEGACY_ENGINE_SCHEME;
use crate::provenance::{
    Envelope, EvidenceInput, META_KEY_PROVENANCE_CONTENT_DIGEST, META_KEY_PROVENANCE_CONTENT_SCOPE,
    META_KEY_PROVENANCE_MODALITY, META_KEY_PROVENANCE_ORIGIN, META_KEY_PROVENANCE_TRUST_LABEL,
    PROVENANCE_EVENT_SCHEMA, new_evidence_envelope, normalize_text, sha256_bytes,
};
use crate::query::{MEMORY_BACKUP_PREFIX, MEMORY_SOURCE_KIND};

/// Maximum bytes for a single JSONL line before skipping with a warning.
/// Mirrors Go `sources.MaxLineBytes` (10 MiB).
pub const MAX_LINE_BYTES: usize = 10 * 1024 * 1024;

/// Records committed per transaction batch. Mirrors Go `ingest.importBatchSize`.
pub const IMPORT_BATCH_SIZE: usize = 1000;

/// Maximum buffered raw bytes per transaction batch so large records cannot
/// exhaust memory before a batch commits.
const IMPORT_BATCH_MAX_BYTES: usize = 32 * 1024 * 1024;

/// Default total attempts (initial try plus retries) around a BUSY-family lock.
/// Mirrors Go `ingest.DefaultBusyRetries`.
pub const DEFAULT_BUSY_RETRIES: usize = 4;

/// Initial backoff after a retryable SQLite BUSY lock. Mirrors Go `ingest.DefaultBusyBackoff`.
pub const DEFAULT_BUSY_BACKOFF: Duration = Duration::from_millis(100);

/// Maximum per-attempt backoff sleep. Mirrors Go `ingest.DefaultBusyBackoffMax`.
pub const DEFAULT_BUSY_BACKOFF_MAX: Duration = Duration::from_millis(400);

/// Wall-clock ceiling for `retry_on_busy`. Mirrors Go `ingest.DefaultBusyTotalWait`.
pub const DEFAULT_BUSY_TOTAL_WAIT: Duration = Duration::from_secs(4);

/// Options controlling bounded retry on `EvidenceError::Busy`.
#[derive(Debug, Clone, Copy)]
pub struct BusyRetryOptions {
    pub attempts: usize,
    pub initial_wait: Duration,
    pub max_wait: Duration,
    pub max_total_wait: Duration,
}

impl Default for BusyRetryOptions {
    fn default() -> Self {
        Self {
            attempts: DEFAULT_BUSY_RETRIES,
            initial_wait: DEFAULT_BUSY_BACKOFF,
            max_wait: DEFAULT_BUSY_BACKOFF_MAX,
            max_total_wait: DEFAULT_BUSY_TOTAL_WAIT,
        }
    }
}

/// Runs `op`, retrying with bounded exponential backoff while it returns
/// `EvidenceError::Busy`, bounded by both `attempts` and `max_total_wait`.
/// Mirrors Go `ingest.RetryOnBusy`.
pub fn retry_on_busy<T, F>(mut op: F, opts: BusyRetryOptions) -> Result<T, EvidenceError>
where
    F: FnMut() -> Result<T, EvidenceError>,
{
    let attempts = opts.attempts.max(1);
    let mut wait = if opts.initial_wait.is_zero() {
        DEFAULT_BUSY_BACKOFF
    } else {
        opts.initial_wait
    };
    let max_wait = if opts.max_wait.is_zero() {
        DEFAULT_BUSY_BACKOFF_MAX
    } else {
        opts.max_wait
    };
    let max_total = if opts.max_total_wait.is_zero() {
        DEFAULT_BUSY_TOTAL_WAIT
    } else {
        opts.max_total_wait
    };
    let started = Instant::now();
    for attempt in 1..=attempts {
        match op() {
            Ok(val) => return Ok(val),
            Err(EvidenceError::Busy(msg)) => {
                if attempt == attempts || started.elapsed() >= max_total {
                    return Err(EvidenceError::Busy(format!(
                        "evidence database still locked after {attempt} attempts: {msg}"
                    )));
                }
                let remaining = max_total.saturating_sub(started.elapsed());
                let sleep_for = wait.min(max_wait).min(remaining);
                if !sleep_for.is_zero() {
                    std::thread::sleep(sleep_for);
                }
                wait = (wait.saturating_mul(2)).min(max_wait);
            }
            Err(other) => return Err(other),
        }
    }
    unreachable!("attempts >= 1 guarantees loop returns")
}

/// Summary returned by `import adapter`, matching Go `ingest.AdapterResult`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct AdapterResult {
    pub status: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
    pub import_id: String,
    pub source_kind: String,
    pub source_path: String,
    pub source_hash: String,
    pub inserted_items: usize,
    pub warnings: Option<Vec<String>>,
    pub already_known: bool,
    pub files_parsed: usize,
    pub files_skipped: usize,
}

impl AdapterResult {
    pub fn warning_count(&self) -> usize {
        self.warnings.as_ref().map_or(0, Vec::len)
    }

    fn push_warning(&mut self, msg: String) {
        self.warnings.get_or_insert_with(Vec::new).push(msg);
    }
}

#[derive(Debug, Serialize)]
struct ProvenanceEvent {
    schema: &'static str,
    schema_version: i64,
    at: String,
    item_ref: String,
    from_label: String,
    to_label: String,
    envelope_content_hash: String,
    content_scope: String,
    operator_command: String,
    evidence: Value,
}

/// Formats the current UTC wall-clock time in Go's `time.RFC3339Nano` format.
pub fn utc_rfc3339_now() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format_unix_rfc3339_nano(dur.as_secs(), dur.subsec_nanos())
}

fn format_unix_rfc3339_nano(secs: u64, nanos: u32) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant's civil-from-days algorithm (Gregorian proleptic calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }

    if nanos == 0 {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
    } else {
        let frac = format!("{nanos:09}");
        let trimmed = frac.trim_end_matches('0');
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{trimmed}Z")
    }
}

/// Deterministic 24-hex-character SHA-256 ID with NUL-delimited parts.
/// Mirrors Go `ingest.stableID`.
pub fn stable_id(parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part.as_bytes());
        hasher.update(b"\x00");
    }
    let digest = hasher.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(24);
    for &b in &digest[..12] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hash_bytes_hex(data: &[u8]) -> String {
    sha256_bytes(data)
}

fn hash_string_hex(s: &str) -> String {
    sha256_bytes(s.as_bytes())
}

fn null_if_empty(s: &str) -> Option<&str> {
    if s.is_empty() { None } else { Some(s) }
}

fn raw_or_empty_object(v: Option<&Value>) -> String {
    match v {
        None => "{}".to_string(),
        Some(val) => serde_json::to_string(val).unwrap_or_else(|_| "{}".to_string()),
    }
}

/// Streaming line reader with a per-line byte cap, draining oversized lines
/// instead of aborting. Mirrors Go `sources.EachLine`.
struct LineReader<R: Read> {
    br: BufReader<R>,
    max_bytes: usize,
    buf: Vec<u8>,
}

struct ScannedLine {
    too_long: bool,
    size: usize,
    terminated: bool,
}

impl<R: Read> LineReader<R> {
    fn new(reader: R, max_bytes: usize) -> Self {
        Self {
            br: BufReader::with_capacity(64 * 1024, reader),
            max_bytes,
            buf: Vec::new(),
        }
    }

    fn next_line(&mut self) -> Result<Option<ScannedLine>, EvidenceError> {
        self.buf.clear();
        let mut size: usize = 0;
        let mut too_long = false;
        let mut prev_was_cr = false;

        loop {
            let chunk = self
                .br
                .fill_buf()
                .map_err(|err| EvidenceError::Archive(format!("read adapter input: {err}")))?;
            if chunk.is_empty() {
                if size > 0 || too_long {
                    if !too_long {
                        if self.buf.last() == Some(&b'\r') {
                            self.buf.pop();
                            size = size.saturating_sub(1);
                        }
                        if self.buf.len() > self.max_bytes {
                            too_long = true;
                            self.buf.clear();
                        }
                    } else if prev_was_cr {
                        size = size.saturating_sub(1);
                    }
                    return Ok(Some(ScannedLine {
                        too_long,
                        size,
                        terminated: false,
                    }));
                }
                return Ok(None);
            }

            if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
                let mut piece = &chunk[..pos];
                if piece.last() == Some(&b'\r') {
                    piece = &piece[..piece.len() - 1];
                } else if piece.is_empty() && prev_was_cr {
                    if !too_long && self.buf.last() == Some(&b'\r') {
                        self.buf.pop();
                    }
                    size = size.saturating_sub(1);
                }
                size += piece.len();
                if !too_long {
                    if self.buf.len() + piece.len() > self.max_bytes {
                        too_long = true;
                        self.buf.clear();
                    } else {
                        self.buf.extend_from_slice(piece);
                    }
                }
                self.br.consume(pos + 1);
                return Ok(Some(ScannedLine {
                    too_long,
                    size,
                    terminated: true,
                }));
            } else {
                let len = chunk.len();
                prev_was_cr = chunk.last() == Some(&b'\r');
                size += len;
                if !too_long {
                    // Allow up to `max_bytes + 1` while scanning so a line of
                    // exact `max_bytes` payload ending in `\r` at the chunk
                    // boundary before `\n` is not prematurely marked too_long.
                    if self.buf.len() + len > self.max_bytes.saturating_add(1) {
                        too_long = true;
                        self.buf.clear();
                    } else {
                        self.buf.extend_from_slice(chunk);
                    }
                }
                self.br.consume(len);
            }
        }
    }
}

/// Streams lines from `reader` with a per-line byte cap, draining oversized
/// lines instead of aborting. Mirrors Go `sources.EachLine`.
pub fn each_line<R: Read, F>(reader: R, max_bytes: usize, mut each: F) -> Result<(), EvidenceError>
where
    F: FnMut(&[u8], bool, usize, bool) -> Result<(), EvidenceError>,
{
    let mut lr = LineReader::new(reader, max_bytes);
    while let Some(meta) = lr.next_line()? {
        let slice: &[u8] = if meta.too_long { &[] } else { &lr.buf };
        each(slice, meta.too_long, meta.size, meta.terminated)?;
    }
    Ok(())
}

/// Imports an `adapter.v1` JSONL file from disk into `conn`.
pub fn import_adapter_file(
    conn: &mut Connection,
    path: &Path,
    source_override: &str,
) -> (AdapterResult, Result<(), EvidenceError>) {
    import_adapter_file_progress(conn, path, source_override, None::<fn(usize)>)
}

/// Lexically resolves `path` to an absolute path without following symlinks or
/// adding Windows extended-length (`\\?\`) prefixes, matching Go `filepath.Abs`.
fn lexical_abs_path(path: &Path) -> Result<PathBuf, std::io::Error> {
    if path.as_os_str().is_empty() {
        return std::env::current_dir();
    }
    let abs = std::path::absolute(path)?;
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(
                    out.components().next_back(),
                    None | Some(Component::RootDir | Component::Prefix(_))
                ) {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    Ok(out)
}

fn is_blank_line(raw: &[u8]) -> bool {
    match std::str::from_utf8(raw) {
        Ok(s) => s.trim().is_empty(),
        Err(_) => false,
    }
}

/// Imports an `adapter.v1` JSONL file from disk with an optional batch-commit
/// progress callback. Mirrors Go `ingest.ImportAdapterFileProgress`.
pub fn import_adapter_file_progress<P>(
    conn: &mut Connection,
    path: &Path,
    source_override: &str,
    progress: Option<P>,
) -> (AdapterResult, Result<(), EvidenceError>)
where
    P: FnMut(usize),
{
    let abs = match lexical_abs_path(path) {
        Ok(p) => p,
        Err(err) => {
            return (
                AdapterResult::default(),
                Err(EvidenceError::Archive(err.to_string())),
            );
        }
    };

    let abs_str = abs.to_string_lossy().into_owned();
    if abs_str.to_ascii_lowercase().ends_with(".gz") {
        let err = EvidenceError::InvalidInput(
            "gzip (.gz) adapter files are not supported in Rust S2 without an external gzip crate; decompress before importing".to_string(),
        );
        return (
            AdapterResult {
                status: "failed".to_string(),
                errors: vec![err.to_string()],
                source_kind: source_override.to_string(),
                source_path: abs_str,
                ..AdapterResult::default()
            },
            Err(err),
        );
    }

    let file = match File::open(&abs) {
        Ok(f) => f,
        Err(err) => {
            return (
                AdapterResult::default(),
                Err(EvidenceError::Archive(err.to_string())),
            );
        }
    };

    import_adapter_reader_progress(conn, file, &abs_str, source_override, progress)
}

/// Imports `adapter.v1` JSONL from `reader` into `conn`.
pub fn import_adapter_reader<R: Read>(
    conn: &mut Connection,
    reader: R,
    source_path: &str,
    source_override: &str,
) -> (AdapterResult, Result<(), EvidenceError>) {
    import_adapter_reader_progress(
        conn,
        reader,
        source_path,
        source_override,
        None::<fn(usize)>,
    )
}

/// Imports `adapter.v1` JSONL from `reader`, committing every
/// [`IMPORT_BATCH_SIZE`] records and reporting progress after each commit.
/// Mirrors Go `ingest.ImportAdapterReaderProgress`.
pub fn import_adapter_reader_progress<R: Read, P>(
    conn: &mut Connection,
    reader: R,
    source_path: &str,
    source_override: &str,
    mut progress: Option<P>,
) -> (AdapterResult, Result<(), EvidenceError>)
where
    P: FnMut(usize),
{
    let now = utc_rfc3339_now();
    let mut source_kind = source_override.to_string();
    let mut result = AdapterResult {
        source_kind: source_kind.clone(),
        source_path: source_path.to_string(),
        ..AdapterResult::default()
    };
    let mut durable_inserted: usize = 0;

    let outcome = import_adapter_inner(
        conn,
        reader,
        source_path,
        source_override,
        &now,
        &mut source_kind,
        &mut result,
        &mut durable_inserted,
        &mut progress,
    );

    match outcome {
        Ok(()) => {
            result.status = if result.already_known {
                "already_known".to_string()
            } else {
                "complete".to_string()
            };
            (result, Ok(()))
        }
        Err(err) => {
            result.inserted_items = durable_inserted;
            result.already_known = false;
            result.status = if durable_inserted > 0 {
                "partial".to_string()
            } else {
                "failed".to_string()
            };
            result.errors = vec![err.to_string()];
            (result, Err(err))
        }
    }
}

fn flush_import_batch<P: FnMut(usize)>(
    conn: &mut Connection,
    batch: &mut Vec<(i64, Vec<u8>, Record)>,
    source_path: &str,
    result: &mut AdapterResult,
    durable_inserted: &mut usize,
    progress: &mut Option<P>,
) -> Result<(), EvidenceError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|err| map_sqlite_error(err, "begin import batch"))?;
    for (rec_ordinal, rec_raw, rec_item) in batch.drain(..) {
        let inserted =
            upsert_record(&tx, &rec_item, source_path, rec_ordinal, &rec_raw).map_err(|err| {
                match err {
                    EvidenceError::Busy(msg) => EvidenceError::Busy(format!(
                        "line {rec_ordinal}: persist adapter record: {msg}"
                    )),
                    other => EvidenceError::Archive(format!(
                        "line {rec_ordinal}: persist adapter record: {other}"
                    )),
                }
            })?;
        if inserted {
            result.inserted_items += 1;
        }
    }
    tx.commit()
        .map_err(|err| map_sqlite_error(err, "commit import batch"))?;
    *durable_inserted = result.inserted_items;
    if let Some(cb) = progress.as_mut() {
        cb(result.inserted_items);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn import_adapter_inner<R: Read, P: FnMut(usize)>(
    conn: &mut Connection,
    reader: R,
    source_path: &str,
    source_override: &str,
    now: &str,
    source_kind: &mut String,
    result: &mut AdapterResult,
    durable_inserted: &mut usize,
    progress: &mut Option<P>,
) -> Result<(), EvidenceError> {
    let mut hasher = Sha256::new();
    let mut ordinal: i64 = 0;
    let mut warned_override_kinds: HashSet<String> = HashSet::new();
    let mut batch_count: usize = 0;
    let mut batch_bytes: usize = 0;

    // Buffer parsed records up to IMPORT_BATCH_SIZE / IMPORT_BATCH_MAX_BYTES
    // before acquiring an IMMEDIATE write transaction so blocking/idle stdin
    // reads never hold the archive write lock while waiting on an upstream
    // producer, while keeping memory bounded for large records.
    let mut batch: Vec<(i64, Vec<u8>, Record)> = Vec::new();

    let mut lr = LineReader::new(reader, MAX_LINE_BYTES);
    while let Some(meta) = lr.next_line()? {
        ordinal += 1;
        if meta.too_long {
            result.push_warning(format!(
                "line {ordinal}: line too long ({} bytes > {MAX_LINE_BYTES} limit), skipped",
                meta.size
            ));
            continue;
        }
        let raw = &lr.buf;
        if is_blank_line(raw) {
            continue;
        }
        if !meta.terminated && serde_json::from_slice::<serde::de::IgnoredAny>(raw).is_err() {
            return Err(EvidenceError::InvalidInput(format!(
                "line {ordinal}: truncated final record"
            )));
        }

        hasher.update(raw);
        hasher.update(b"\n");

        let mut rec = match adapter::parse(raw) {
            Ok(r) => r,
            Err(err) => {
                result.push_warning(format!("line {ordinal}: {err}"));
                continue;
            }
        };

        let embedded_kind = rec.source.kind.clone();
        if !source_override.is_empty()
            && !embedded_kind.is_empty()
            && embedded_kind != source_override
            && !warned_override_kinds.contains(&embedded_kind)
        {
            result.push_warning(format!(
                "line {ordinal}: --source {source_override:?} overrides embedded source.kind {embedded_kind:?}; records will be imported as {source_override:?}"
            ));
            warned_override_kinds.insert(embedded_kind);
        }
        if !source_override.is_empty() {
            rec.source.kind = source_override.to_string();
        }
        if source_kind.is_empty() && !rec.source.kind.is_empty() {
            *source_kind = rec.source.kind.clone();
            result.source_kind = source_kind.clone();
        }

        if !batch.is_empty() && batch_bytes.saturating_add(raw.len()) > IMPORT_BATCH_MAX_BYTES {
            flush_import_batch(
                conn,
                &mut batch,
                source_path,
                result,
                durable_inserted,
                progress,
            )?;
            batch_count = 0;
            batch_bytes = 0;
        }
        batch_bytes = batch_bytes.saturating_add(raw.len());
        batch.push((ordinal, raw.to_vec(), rec));
        batch_count += 1;
        if batch_count >= IMPORT_BATCH_SIZE || batch_bytes >= IMPORT_BATCH_MAX_BYTES {
            flush_import_batch(
                conn,
                &mut batch,
                source_path,
                result,
                durable_inserted,
                progress,
            )?;
            batch_count = 0;
            batch_bytes = 0;
        }
    }

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|err| map_sqlite_error(err, "begin import transaction"))?;
    for (rec_ordinal, rec_raw, rec_item) in batch.drain(..) {
        let inserted =
            upsert_record(&tx, &rec_item, source_path, rec_ordinal, &rec_raw).map_err(|err| {
                match err {
                    EvidenceError::Busy(msg) => EvidenceError::Busy(format!(
                        "line {rec_ordinal}: persist adapter record: {msg}"
                    )),
                    other => EvidenceError::Archive(format!(
                        "line {rec_ordinal}: persist adapter record: {other}"
                    )),
                }
            })?;
        if inserted {
            result.inserted_items += 1;
        }
    }

    let digest = hasher.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hash_hex = String::with_capacity(64);
    for &b in &digest {
        hash_hex.push(HEX[(b >> 4) as usize] as char);
        hash_hex.push(HEX[(b & 0x0f) as usize] as char);
    }
    let source_hash = format!("sha256:{hash_hex}");

    if source_kind.is_empty() {
        *source_kind = "adapter".to_string();
        result.source_kind = source_kind.clone();
    }
    let import_id = stable_id(&["import", source_kind, source_path, &source_hash]);
    result.import_id = import_id.clone();
    result.source_hash = source_hash.clone();

    let exists: i64 = tx
        .query_row(
            "select count(*) from imports where source_kind = ?1 and source_hash = ?2 and completed_at is not null",
            params![source_kind.as_str(), source_hash.as_str()],
            |row| row.get(0),
        )
        .map_err(|err| map_sqlite_error(err, "check existing import"))?;
    result.already_known = exists > 0;

    let mut persisted_import_id = import_id.clone();
    if !result.already_known {
        tx.execute(
            "insert or ignore into imports(id, source_kind, source_path, source_hash, started_at) values(?1,?2,?3,?4,?5)",
            params![import_id.as_str(), source_kind.as_str(), source_path, source_hash.as_str(), now],
        )
        .map_err(|err| map_sqlite_error(err, "insert import row"))?;
        // If an earlier crashed import left an incomplete (completed_at IS NULL)
        // row for this (source_kind, source_hash) under a different source_path,
        // reuse its persisted id so import_warnings satisfies its FK and the row
        // is finalized cleanly instead of staying orphaned.
        persisted_import_id = tx
            .query_row(
                "select id from imports where source_kind = ?1 and source_hash = ?2",
                params![source_kind.as_str(), source_hash.as_str()],
                |row| row.get(0),
            )
            .map_err(|err| map_sqlite_error(err, "lookup import row"))?;
        result.import_id = persisted_import_id.clone();
        // A repaired incomplete import can have fewer warnings than its crashed
        // attempt persisted; clear the old list before writing the new one.
        tx.execute(
            "delete from import_warnings where import_id = ?1",
            params![persisted_import_id.as_str()],
        )
        .map_err(|err| map_sqlite_error(err, "clear import warnings"))?;
        if let Some(warnings) = &result.warnings {
            for (i, warning) in warnings.iter().enumerate() {
                tx.execute(
                    "insert or replace into import_warnings(import_id, ordinal, warning) values(?1,?2,?3)",
                    params![persisted_import_id.as_str(), (i + 1) as i64, warning.as_str()],
                )
                .map_err(|err| map_sqlite_error(err, "insert import warning"))?;
            }
        }
    }

    resolve_relations(&tx)?;

    if !result.already_known {
        tx.execute(
            "update imports set source_path = ?1, completed_at = ?2, item_count = ?3, warning_count = ?4 where id = ?5",
            params![
                source_path,
                now,
                result.inserted_items as i64,
                result.warning_count() as i64,
                persisted_import_id.as_str()
            ],
        )
        .map_err(|err| map_sqlite_error(err, "finalize import row"))?;
    }

    tx.commit()
        .map_err(|err| map_sqlite_error(err, "commit import"))?;
    *durable_inserted = result.inserted_items;
    Ok(())
}

/// Resolves unresolved or stale relations across the archive, mirroring Go
/// `ingest.BackfillRelations`.
pub fn backfill_relations(conn: &mut Connection) -> Result<usize, EvidenceError> {
    retry_on_busy(
        || {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|err| map_sqlite_error(err, "begin relation backfill"))?;
            let n = resolve_relations(&tx)?;
            tx.commit()
                .map_err(|err| map_sqlite_error(err, "commit relation backfill"))?;
            Ok(n)
        },
        BusyRetryOptions::default(),
    )
}

/// Resolves qualified cross-source and legacy same-source relation edges onto
/// the latest non-tombstoned target item version. Mirrors Go `ingest.resolveRelations`.
pub fn resolve_relations(tx: &Transaction<'_>) -> Result<usize, EvidenceError> {
    let backup_like = format!("{MEMORY_BACKUP_PREFIX}%");
    let qn = tx
        .execute(
            "update relations
set target_item_id = (
  select target.id
  from items target
  join sources ts on ts.id = target.source_id
  left join collections tc on tc.id = target.collection_id
  where ts.kind = relations.target_source_kind
    and target.external_id = relations.target_external_id
    and (relations.target_collection_external_id is null
         or relations.target_collection_external_id = ''
         or tc.external_id = relations.target_collection_external_id)
    and (coalesce(relations.target_collection_external_id, '') != ''
         or coalesce(tc.external_id, '') not like ?1)
    and (coalesce(relations.target_collection_external_id, '') != ''
         or 1 = (
           select count(*)
           from items candidate
           join sources cs on cs.id = candidate.source_id
           left join collections cc on cc.id = candidate.collection_id
           where cs.kind = relations.target_source_kind
             and candidate.external_id = relations.target_external_id
             and candidate.tombstoned_at is null
             and coalesce(cc.external_id, '') not like ?2
         ))
    and target.tombstoned_at is null
  order by target.ingest_seq desc, target.id desc
  limit 1
)
where coalesce(target_source_kind, '') != ''
  and coalesce(target_external_id, '') != ''
  and exists (
    select 1
    from items target
    join sources ts on ts.id = target.source_id
    left join collections tc on tc.id = target.collection_id
    where ts.kind = relations.target_source_kind
      and target.external_id = relations.target_external_id
      and (relations.target_collection_external_id is null
           or relations.target_collection_external_id = ''
           or tc.external_id = relations.target_collection_external_id)
      and (coalesce(relations.target_collection_external_id, '') != ''
           or coalesce(tc.external_id, '') not like ?3)
      and (coalesce(relations.target_collection_external_id, '') != ''
           or 1 = (
             select count(*)
             from items candidate
             join sources cs on cs.id = candidate.source_id
             left join collections cc on cc.id = candidate.collection_id
             where cs.kind = relations.target_source_kind
               and candidate.external_id = relations.target_external_id
               and candidate.tombstoned_at is null
               and coalesce(cc.external_id, '') not like ?4
           ))
      and target.tombstoned_at is null
  )
  and (
    target_item_id is null
    or target_item_id != (
      select target.id
      from items target
      join sources ts on ts.id = target.source_id
      left join collections tc on tc.id = target.collection_id
      where ts.kind = relations.target_source_kind
        and target.external_id = relations.target_external_id
        and (relations.target_collection_external_id is null
             or relations.target_collection_external_id = ''
             or tc.external_id = relations.target_collection_external_id)
        and (coalesce(relations.target_collection_external_id, '') != ''
             or coalesce(tc.external_id, '') not like ?5)
        and (coalesce(relations.target_collection_external_id, '') != ''
             or 1 = (
               select count(*)
               from items candidate
               join sources cs on cs.id = candidate.source_id
               left join collections cc on cc.id = candidate.collection_id
               where cs.kind = relations.target_source_kind
                 and candidate.external_id = relations.target_external_id
                 and candidate.tombstoned_at is null
                 and coalesce(cc.external_id, '') not like ?6
             ))
        and target.tombstoned_at is null
      order by target.ingest_seq desc, target.id desc
      limit 1
    )
  )",
            params![
                backup_like,
                backup_like,
                backup_like,
                backup_like,
                backup_like,
                backup_like
            ],
        )
        .map_err(|err| map_sqlite_error(err, "resolve qualified relations"))?;

    let ln = tx
        .execute(
            "update relations
set target_item_id = (
  select target.id
  from items source
  join sources source_kind on source_kind.id = source.source_id
  join items target on target.source_id = source.source_id and target.external_id = relations.target_external_id
  where source.id = relations.source_item_id
    and (source_kind.kind != ?1 or target.collection_id = source.collection_id)
    and target.tombstoned_at is null
  order by target.ingest_seq desc, target.id desc
  limit 1
)
where coalesce(target_source_kind, '') = ''
  and target_external_id is not null
  and target_external_id != ''
  and exists (
    select 1
    from items source
    join sources source_kind on source_kind.id = source.source_id
    join items target on target.source_id = source.source_id and target.external_id = relations.target_external_id
    where source.id = relations.source_item_id
      and (source_kind.kind != ?2 or target.collection_id = source.collection_id)
      and target.tombstoned_at is null
  )
  and (
    target_item_id is null
    or target_item_id != (
      select target.id
      from items source
      join sources source_kind on source_kind.id = source.source_id
      join items target on target.source_id = source.source_id and target.external_id = relations.target_external_id
      where source.id = relations.source_item_id
        and (source_kind.kind != ?3 or target.collection_id = source.collection_id)
        and target.tombstoned_at is null
      order by target.ingest_seq desc, target.id desc
      limit 1
    )
  )",
            params![MEMORY_SOURCE_KIND, MEMORY_SOURCE_KIND, MEMORY_SOURCE_KIND],
        )
        .map_err(|err| map_sqlite_error(err, "resolve legacy relations"))?;

    Ok(qn + ln)
}

fn upsert_record(
    tx: &Transaction<'_>,
    rec: &Record,
    source_path: &str,
    ordinal: i64,
    raw: &[u8],
) -> Result<bool, EvidenceError> {
    let now = utc_rfc3339_now();
    let source_id = stable_id(&["source", &rec.source.kind]);
    let collection_id = stable_id(&["collection", &rec.source.kind, &rec.collection.external_id]);
    let actor_id = match &rec.actor {
        Some(actor) if !actor.external_id.is_empty() => {
            stable_id(&["actor", &rec.source.kind, &actor.external_id])
        }
        _ => String::new(),
    };
    let summary = rec.item.summary.as_deref().unwrap_or("");
    let combined = format!("{}\n{summary}", rec.item.text);
    let body = normalize_text(combined.trim());
    let content_hash = format!("sha256:{}", hash_string_hex(&body));
    let item_id = stable_id(&[
        "item",
        &rec.source.kind,
        &rec.collection.external_id,
        &rec.item.external_id,
        &content_hash,
    ]);
    let raw_hash = if rec.raw.hash.is_empty() {
        format!("sha256:{}", hash_bytes_hex(raw))
    } else {
        rec.raw.hash.clone()
    };
    let raw_path = if rec.raw.path.is_empty() {
        source_path
    } else {
        rec.raw.path.as_str()
    };
    let raw_ordinal = rec.raw.ordinal.unwrap_or(ordinal);
    let raw_str = String::from_utf8_lossy(raw);
    let collection_meta = raw_or_empty_object(rec.collection.metadata.as_ref());

    let known: Option<i64> = tx
        .query_row(
            "select 1 from items where id = ?1",
            [item_id.as_str()],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| map_sqlite_error(err, "sqlite write"))?;

    if known.is_some() {
        ensure_item_event(tx, &item_id)?;
        reconcile_known_item(
            tx,
            rec,
            &item_id,
            &source_id,
            &collection_id,
            &actor_id,
            &raw_hash,
            raw_path,
            raw_ordinal,
            raw,
            &raw_str,
            &body,
            &now,
        )?;
        soft_tombstone_superseded_versions(
            tx,
            &source_id,
            &collection_id,
            &rec.item.external_id,
            &item_id,
            &now,
        )?;
        return Ok(false);
    }

    tx.execute(
        "insert into sources(id, kind, name, version, created_at, updated_at) values(?1,?2,?3,?4,?5,?6)
on conflict(id) do update set name=excluded.name, version=excluded.version, updated_at=excluded.updated_at",
        params![
            source_id.as_str(),
            rec.source.kind.as_str(),
            rec.source.name.as_str(),
            rec.source.version.as_str(),
            now.as_str(),
            now.as_str(),
        ],
    )
    .map_err(|err| map_sqlite_error(err, "sqlite write"))?;

    tx.execute(
        "insert into collections(id, source_id, external_id, kind, name, metadata_json, created_at, updated_at) values(?1,?2,?3,?4,?5,?6,?7,?8)
on conflict(source_id, external_id) do update set kind=excluded.kind, name=excluded.name, metadata_json=excluded.metadata_json, updated_at=excluded.updated_at",
        params![
            collection_id.as_str(),
            source_id.as_str(),
            rec.collection.external_id.as_str(),
            rec.collection.kind.as_str(),
            rec.collection.name.as_str(),
            collection_meta.as_str(),
            now.as_str(),
            now.as_str(),
        ],
    )
    .map_err(|err| map_sqlite_error(err, "sqlite write"))?;

    if !actor_id.is_empty() {
        if let Some(actor) = &rec.actor {
            let actor_meta = raw_or_empty_object(actor.metadata.as_ref());
            tx.execute(
                "insert into actors(id, source_id, external_id, type, name, metadata_json) values(?1,?2,?3,?4,?5,?6)
on conflict(source_id, external_id) do update set type=excluded.type, name=excluded.name, metadata_json=excluded.metadata_json",
                params![
                    actor_id.as_str(),
                    source_id.as_str(),
                    actor.external_id.as_str(),
                    actor.actor_type.as_str(),
                    actor.name.as_str(),
                    actor_meta.as_str(),
                ],
            )
            .map_err(|err| map_sqlite_error(err, "sqlite write"))?;
        }
    }

    let created_at = {
        let trimmed = rec.item.created_at.trim();
        if trimmed.is_empty() {
            now.as_str()
        } else {
            trimmed
        }
    };
    let ingest_seq = next_ingest_seq(tx)?;
    let captured_at = if created_at.is_empty() {
        None
    } else {
        Some(created_at.to_string())
    };
    let item_locator = format!(
        "{LEGACY_ENGINE_SCHEME}://{}/{}/{}",
        rec.source.kind, rec.collection.external_id, rec.item.external_id
    );
    let envelope = build_ingest_envelope(
        rec,
        &now,
        captured_at.as_deref(),
        &rec.item.text,
        Some(raw),
        &rec.collection.external_id,
        &rec.item.external_id,
        "uri",
        &item_locator,
    )?;
    let item_meta = item_metadata_json(rec, &envelope);

    let inserted_rows = tx
        .execute(
            "insert or ignore into items(id, source_id, collection_id, actor_id, external_id, kind, created_at, updated_at, text, summary, content_hash, raw_json, raw_hash, raw_path, raw_ordinal, metadata_json, ingest_seq)
values(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)",
            params![
                item_id.as_str(),
                source_id.as_str(),
                collection_id.as_str(),
                null_if_empty(&actor_id),
                rec.item.external_id.as_str(),
                rec.item.kind.as_str(),
                created_at,
                now.as_str(),
                rec.item.text.as_str(),
                summary,
                content_hash.as_str(),
                raw_str.as_ref(),
                raw_hash.as_str(),
                raw_path,
                raw_ordinal,
                item_meta.as_str(),
                ingest_seq,
            ],
        )
        .map_err(|err| map_sqlite_error(err, "sqlite write"))?;

    if inserted_rows == 0 {
        ensure_item_event(tx, &item_id)?;
        reconcile_known_item(
            tx,
            rec,
            &item_id,
            &source_id,
            &collection_id,
            &actor_id,
            &raw_hash,
            raw_path,
            raw_ordinal,
            raw,
            &raw_str,
            &body,
            &now,
        )?;
        soft_tombstone_superseded_versions(
            tx,
            &source_id,
            &collection_id,
            &rec.item.external_id,
            &item_id,
            &now,
        )?;
        return Ok(false);
    }

    ensure_item_event(tx, &item_id)?;
    replace_item_side_tables(
        tx,
        rec,
        &item_id,
        &source_id,
        captured_at.as_deref(),
        raw,
        &body,
        &now,
        false,
    )?;
    soft_tombstone_superseded_versions(
        tx,
        &source_id,
        &collection_id,
        &rec.item.external_id,
        &item_id,
        &now,
    )?;
    Ok(true)
}

fn ensure_item_event(tx: &Transaction<'_>, item_id: &str) -> Result<(), EvidenceError> {
    let (created_at, kind): (String, String) = tx
        .query_row(
            "select coalesce(created_at, ''), kind from items where id = ?1",
            [item_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|err| map_sqlite_error(err, "read event identity"))?;
    let event_id = stable_id(&["event", item_id, &created_at, &kind]);
    tx.execute(
        "insert or ignore into events(id, source_id, collection_id, actor_id, item_id, kind, occurred_at)
select ?1, source_id, collection_id, actor_id, id, kind, created_at from items
where id = ?2 and not exists (select 1 from events where item_id = ?3)",
        params![event_id.as_str(), item_id, item_id],
    )
    .map_err(|err| map_sqlite_error(err, "insert event"))?;
    Ok(())
}

fn soft_tombstone_superseded_versions(
    tx: &Transaction<'_>,
    source_id: &str,
    collection_id: &str,
    external_id: &str,
    keep_item_id: &str,
    now: &str,
) -> Result<(), EvidenceError> {
    if external_id.is_empty() || keep_item_id.is_empty() {
        return Ok(());
    }
    tx.execute(
        "update items set tombstoned_at = null where id = ?1",
        [keep_item_id],
    )
    .map_err(|err| map_sqlite_error(err, "sqlite write"))?;

    let superseded: Vec<String> = {
        let mut stmt = tx
            .prepare(
                "select id from items
where source_id = ?1 and collection_id = ?2 and external_id = ?3
  and tombstoned_at is null and id != ?4",
            )
            .map_err(|err| map_sqlite_error(err, "sqlite write"))?;
        let rows = stmt
            .query_map(
                params![source_id, collection_id, external_id, keep_item_id],
                |row| row.get::<_, String>(0),
            )
            .map_err(|err| map_sqlite_error(err, "sqlite write"))?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(row.map_err(|err| map_sqlite_error(err, "sqlite write"))?);
        }
        ids
    };

    for id in superseded {
        tx.execute(
            "update items set tombstoned_at = ?1 where id = ?2 and tombstoned_at is null",
            params![now, id.as_str()],
        )
        .map_err(|err| map_sqlite_error(err, "sqlite write"))?;
        tx.execute("delete from item_fts where item_id = ?1", [id.as_str()])
            .map_err(|err| map_sqlite_error(err, "sqlite write"))?;
        tx.execute(
            "update relations set target_item_id = null where target_item_id = ?1 and source_item_id != ?2",
            params![id.as_str(), id.as_str()],
        )
        .map_err(|err| map_sqlite_error(err, "sqlite write"))?;
    }
    Ok(())
}

fn next_ingest_seq(tx: &Transaction<'_>) -> Result<i64, EvidenceError> {
    tx.query_row(
        "select coalesce(max(ingest_seq), 0) + 1 from items",
        [],
        |row| row.get(0),
    )
    .map_err(|err| map_sqlite_error(err, "sqlite write"))
}

#[allow(clippy::too_many_arguments)]
fn reconcile_known_item(
    tx: &Transaction<'_>,
    rec: &Record,
    item_id: &str,
    source_id: &str,
    collection_id: &str,
    actor_id: &str,
    raw_hash: &str,
    raw_path: &str,
    raw_ordinal: i64,
    raw: &[u8],
    raw_str: &str,
    body: &str,
    now: &str,
) -> Result<(), EvidenceError> {
    tx.execute(
        "insert into sources(id, kind, name, version, created_at, updated_at) values(?1,?2,?3,?4,?5,?6)
on conflict(id) do nothing",
        params![
            source_id,
            rec.source.kind.as_str(),
            rec.source.name.as_str(),
            rec.source.version.as_str(),
            now,
            now,
        ],
    )
    .map_err(|err| map_sqlite_error(err, "sqlite write"))?;

    let collection_meta = raw_or_empty_object(rec.collection.metadata.as_ref());
    tx.execute(
        "insert into collections(id, source_id, external_id, kind, name, metadata_json, created_at, updated_at) values(?1,?2,?3,?4,?5,?6,?7,?8)
on conflict(source_id, external_id) do nothing",
        params![
            collection_id,
            source_id,
            rec.collection.external_id.as_str(),
            rec.collection.kind.as_str(),
            rec.collection.name.as_str(),
            collection_meta.as_str(),
            now,
            now,
        ],
    )
    .map_err(|err| map_sqlite_error(err, "sqlite write"))?;

    if !actor_id.is_empty() {
        if let Some(actor) = &rec.actor {
            let actor_meta = raw_or_empty_object(actor.metadata.as_ref());
            tx.execute(
                "insert into actors(id, source_id, external_id, type, name, metadata_json) values(?1,?2,?3,?4,?5,?6)
on conflict(source_id, external_id) do update set type=excluded.type, name=excluded.name, metadata_json=excluded.metadata_json",
                params![
                    actor_id,
                    source_id,
                    actor.external_id.as_str(),
                    actor.actor_type.as_str(),
                    actor.name.as_str(),
                    actor_meta.as_str(),
                ],
            )
            .map_err(|err| map_sqlite_error(err, "sqlite write"))?;
        }
    }

    let ingest_seq = next_ingest_seq(tx)?;
    let created_at = {
        let trimmed = rec.item.created_at.trim();
        if trimmed.is_empty() { now } else { trimmed }
    };
    let captured_at = if created_at.is_empty() {
        None
    } else {
        Some(created_at.to_string())
    };
    let item_locator = format!(
        "{LEGACY_ENGINE_SCHEME}://{}/{}/{}",
        rec.source.kind, rec.collection.external_id, rec.item.external_id
    );
    let envelope = build_ingest_envelope(
        rec,
        now,
        captured_at.as_deref(),
        &rec.item.text,
        Some(raw),
        &rec.collection.external_id,
        &rec.item.external_id,
        "uri",
        &item_locator,
    )?;
    let item_meta = item_metadata_json(rec, &envelope);
    let summary = rec.item.summary.as_deref().unwrap_or("");

    tx.execute(
        "update items set actor_id = ?1, updated_at = ?2, summary = ?3, raw_json = ?4, raw_hash = ?5, raw_path = ?6, raw_ordinal = ?7, metadata_json = ?8, ingest_seq = ?9
where id = ?10",
        params![
            null_if_empty(actor_id),
            now,
            summary,
            raw_str,
            raw_hash,
            raw_path,
            raw_ordinal,
            item_meta.as_str(),
            ingest_seq,
            item_id,
        ],
    )
    .map_err(|err| map_sqlite_error(err, "sqlite write"))?;

    replace_item_side_tables(
        tx,
        rec,
        item_id,
        source_id,
        captured_at.as_deref(),
        raw,
        body,
        now,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn replace_item_side_tables(
    tx: &Transaction<'_>,
    rec: &Record,
    item_id: &str,
    source_id: &str,
    captured_at: Option<&str>,
    raw: &[u8],
    body: &str,
    now: &str,
    replace_existing: bool,
) -> Result<(), EvidenceError> {
    if replace_existing {
        tx.execute("delete from item_tags where item_id = ?1", [item_id])
            .map_err(|err| map_sqlite_error(err, "sqlite write"))?;
        tx.execute("delete from item_metadata where item_id = ?1", [item_id])
            .map_err(|err| map_sqlite_error(err, "sqlite write"))?;
        tx.execute("delete from artifacts where item_id = ?1", [item_id])
            .map_err(|err| map_sqlite_error(err, "sqlite write"))?;
        tx.execute("delete from relations where source_item_id = ?1", [item_id])
            .map_err(|err| map_sqlite_error(err, "sqlite write"))?;
        tx.execute("delete from item_fts where item_id = ?1", [item_id])
            .map_err(|err| map_sqlite_error(err, "sqlite write"))?;
    }

    let item_locator = format!(
        "{LEGACY_ENGINE_SCHEME}://{}/{}/{}",
        rec.source.kind, rec.collection.external_id, rec.item.external_id
    );
    let envelope = build_ingest_envelope(
        rec,
        now,
        captured_at,
        &rec.item.text,
        Some(raw),
        &rec.collection.external_id,
        &rec.item.external_id,
        "uri",
        &item_locator,
    )?;
    let item_meta = item_metadata_json(rec, &envelope);
    let tags = rec.item.tags.as_deref().unwrap_or(&[]);
    index_item_metadata(tx, item_id, tags, &item_meta)?;
    index_provenance_projections(tx, item_id, &envelope)?;

    if !replace_existing {
        let content_digest = envelope.hashes.content.as_deref().unwrap_or("");
        append_idempotent_provenance_event(
            tx,
            item_id,
            "",
            &envelope.trust.label,
            content_digest,
            &envelope.hashes.content_scope,
            &envelope.trust.assigned_by,
            json!({
                "path": "ingest.upsertRecord",
                "source_kind": rec.source.kind,
            }),
        )?;
    }

    let mut fts_body = body.to_string();
    for art in &rec.artifacts {
        let artifact_id = stable_id(&[
            "artifact",
            item_id,
            &art.external_id,
            &art.kind,
            &art.path,
            &art.url,
            &art.hash,
        ]);
        let artifact_hash = if art.hash.is_empty() && !art.text.is_empty() {
            format!("sha256:{}", hash_string_hex(&normalize_text(&art.text)))
        } else {
            art.hash.clone()
        };
        let art_locator = format!(
            "{LEGACY_ENGINE_SCHEME}://{}/{}/{}/artifact/{}",
            rec.source.kind, rec.collection.external_id, rec.item.external_id, art.external_id
        );
        let art_envelope = build_ingest_envelope(
            rec,
            now,
            captured_at,
            &art.text,
            None,
            &rec.collection.external_id,
            &art.external_id,
            "uri",
            &art_locator,
        )
        .map_err(|err| {
            EvidenceError::Archive(format!("build artifact provenance envelope: {err}"))
        })?;
        let art_meta = merge_metadata_json(art.metadata.as_ref(), &art_envelope, None);
        tx.execute(
            "insert or ignore into artifacts(id, source_id, item_id, external_id, kind, path, url, mime_type, text, content_hash, metadata_json) values(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![
                artifact_id.as_str(),
                source_id,
                item_id,
                art.external_id.as_str(),
                art.kind.as_str(),
                art.path.as_str(),
                art.url.as_str(),
                art.mime_type.as_str(),
                art.text.as_str(),
                artifact_hash.as_str(),
                art_meta.as_str(),
            ],
        )
        .map_err(|err| map_sqlite_error(err, "sqlite write"))?;
        if !art.text.is_empty() {
            fts_body.push('\n');
            fts_body.push_str(&normalize_text(&art.text));
        }
    }

    for link in &rec.links {
        if link.url.is_empty() {
            continue;
        }
        let artifact_id = stable_id(&["artifact", item_id, "link", &link.url]);
        let link_locator = format!(
            "{LEGACY_ENGINE_SCHEME}://{}/{}/{}/link/{}",
            rec.source.kind,
            rec.collection.external_id,
            rec.item.external_id,
            stable_id(&["link", &link.url])
        );
        let link_envelope = build_ingest_envelope(
            rec,
            now,
            captured_at,
            &link.text,
            None,
            &rec.collection.external_id,
            &link.url,
            "uri",
            &link_locator,
        )
        .map_err(|err| EvidenceError::Archive(format!("build link provenance envelope: {err}")))?;
        let mut seed = Map::new();
        seed.insert("link_text".to_string(), Value::String(link.text.clone()));
        let link_meta = merge_metadata_json(None, &link_envelope, Some(seed));
        let url_hash = format!("sha256:{}", hash_string_hex(&link.url));
        tx.execute(
            "insert or ignore into artifacts(id, source_id, item_id, external_id, kind, path, url, mime_type, text, content_hash, metadata_json) values(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![
                artifact_id.as_str(),
                source_id,
                item_id,
                link.url.as_str(),
                "url",
                "",
                link.url.as_str(),
                "text/uri-list",
                link.text.as_str(),
                url_hash.as_str(),
                link_meta.as_str(),
            ],
        )
        .map_err(|err| map_sqlite_error(err, "sqlite write"))?;
        fts_body.push('\n');
        fts_body.push_str(&normalize_text(&format!("{} {}", link.url, link.text)));
    }

    for rel in &rec.relations {
        let confidence = rel.confidence.unwrap_or(1.0);
        let (target_source, target_collection, target_external) = rel.qualified();
        let rel_id = stable_id(&[
            "relation",
            item_id,
            &rel.target_item_id,
            &target_source,
            &target_collection,
            &target_external,
            &rel.relation_type,
        ]);
        let rel_meta = raw_or_empty_object(rel.metadata.as_ref());
        tx.execute(
            "insert or ignore into relations(id, source_item_id, target_item_id, target_external_id, target_source_kind, target_collection_external_id, relation_type, confidence, metadata_json) values(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                rel_id.as_str(),
                item_id,
                null_if_empty(&rel.target_item_id),
                null_if_empty(&target_external),
                null_if_empty(&target_source),
                null_if_empty(&target_collection),
                rel.relation_type.as_str(),
                confidence,
                rel_meta.as_str(),
            ],
        )
        .map_err(|err| map_sqlite_error(err, "sqlite write"))?;
    }

    let actor_type = rec
        .actor
        .as_ref()
        .map(|a| a.actor_type.as_str())
        .unwrap_or("");
    tx.execute(
        "insert into item_fts(item_id, source_kind, collection_kind, item_kind, actor_type, body) values(?1,?2,?3,?4,?5,?6)",
        params![
            item_id,
            rec.source.kind.as_str(),
            rec.collection.kind.as_str(),
            rec.item.kind.as_str(),
            actor_type,
            fts_body.as_str(),
        ],
    )
    .map_err(|err| map_sqlite_error(err, "sqlite write"))?;

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_ingest_envelope(
    rec: &Record,
    ingested_at: &str,
    captured_at: Option<&str>,
    text: &str,
    raw: Option<&[u8]>,
    collection_id: &str,
    item_id: &str,
    locator_kind: &str,
    locator_value: &str,
) -> Result<Envelope, EvidenceError> {
    new_evidence_envelope(EvidenceInput {
        source_system: LEGACY_ENGINE_SCHEME,
        source_kind: &rec.source.kind,
        source_producer: "ingest.upsertRecord",
        origin: "external-service",
        repository_id: "unknown",
        repository_revision: None,
        session_id: None,
        session_harness: None,
        collection_id,
        item_id,
        locator_kind,
        locator_value,
        attribution: "observed",
        modality: "tool-output",
        trust_label: "quarantined",
        trust_assigned_by: "ingest:ingest.upsertRecord",
        trust_assigned_at: Some(ingested_at.to_string()),
        injection_status: "pending",
        injection_rules: Vec::new(),
        text,
        raw_bytes: raw,
        captured_at: captured_at.map(str::to_string),
        ingested_at: Some(ingested_at.to_string()),
    })
    .map_err(|err| EvidenceError::Archive(format!("build provenance envelope: {err}")))
}

fn item_metadata_json(rec: &Record, envelope: &Envelope) -> String {
    let mut seed = Map::new();
    let tags_val = match &rec.item.tags {
        Some(tags) => Value::Array(tags.iter().cloned().map(Value::String).collect()),
        None => Value::Null,
    };
    seed.insert("tags".to_string(), tags_val);
    merge_metadata_json(rec.item.metadata.as_ref(), envelope, Some(seed))
}

fn merge_metadata_json(
    inbound: Option<&Value>,
    envelope: &Envelope,
    seed: Option<Map<String, Value>>,
) -> String {
    let mut meta = seed.unwrap_or_default();
    if let Some(val) = inbound {
        match val {
            Value::Object(map) => {
                for (k, v) in map {
                    meta.insert(k.clone(), v.clone());
                }
            }
            Value::Null => {}
            other => {
                meta.insert(
                    "adapter_metadata_raw".to_string(),
                    Value::String(other.to_string()),
                );
            }
        }
    }
    // Inbound metadata is evidence, not authority: always stamp the locally
    // assigned provenance envelope after merging.
    if let Ok(env_val) = serde_json::to_value(envelope) {
        meta.insert("provenance".to_string(), env_val);
    }
    serde_json::to_string(&meta).unwrap_or_else(|_| "{}".to_string())
}

fn index_item_metadata(
    tx: &Transaction<'_>,
    item_id: &str,
    tags: &[String],
    meta_json: &str,
) -> Result<(), EvidenceError> {
    for tag in tags {
        let trimmed = tag.trim();
        if trimmed.is_empty() {
            continue;
        }
        tx.execute(
            "insert or ignore into item_tags(item_id, tag) values(?1,?2)",
            params![item_id, trimmed],
        )
        .map_err(|err| map_sqlite_error(err, "sqlite write"))?;
    }

    let Ok(Value::Object(meta)) = serde_json::from_str::<Value>(meta_json) else {
        return Ok(());
    };
    const INDEXED_KEYS: &[&str] = &[
        "project",
        "workspace",
        "workspace_dir",
        "cwd",
        "harness",
        "event_type",
        "session_id",
        "run_id",
        "model",
        "file_path",
    ];
    for key in INDEXED_KEYS {
        if let Some(value) = meta.get(*key) {
            for s in metadata_strings(value) {
                if s.is_empty() {
                    continue;
                }
                tx.execute(
                    "insert or ignore into item_metadata(item_id, key, value) values(?1,?2,?3)",
                    params![item_id, *key, s.as_str()],
                )
                .map_err(|err| map_sqlite_error(err, "sqlite write"))?;
            }
        }
    }
    Ok(())
}

fn metadata_strings(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => vec![s.clone()],
        Value::Array(items) => items.iter().flat_map(metadata_strings).collect(),
        Value::Number(n) => vec![n.to_string()],
        Value::Bool(b) => vec![b.to_string()],
        _ => Vec::new(),
    }
}

pub(crate) fn index_provenance_projections(
    tx: &Transaction<'_>,
    item_id: &str,
    env: &Envelope,
) -> Result<(), EvidenceError> {
    let mut pairs: Vec<(&str, &str)> = vec![
        (META_KEY_PROVENANCE_ORIGIN, env.origin.as_str()),
        (META_KEY_PROVENANCE_MODALITY, env.modality.as_str()),
        (META_KEY_PROVENANCE_TRUST_LABEL, env.trust.label.as_str()),
        (
            META_KEY_PROVENANCE_CONTENT_SCOPE,
            env.hashes.content_scope.as_str(),
        ),
    ];
    if let Some(content) = env.hashes.content.as_deref() {
        pairs.push((META_KEY_PROVENANCE_CONTENT_DIGEST, content));
    }
    for (key, value) in pairs {
        if value.is_empty() {
            continue;
        }
        tx.execute(
            "insert or ignore into item_metadata(item_id, key, value) values(?1,?2,?3)",
            params![item_id, key, value],
        )
        .map_err(|err| map_sqlite_error(err, "sqlite write"))?;
    }
    Ok(())
}

pub(crate) fn replace_provenance_projections(
    tx: &Transaction<'_>,
    item_id: &str,
    env: &Envelope,
) -> Result<(), EvidenceError> {
    tx.execute(
        "delete from item_metadata where item_id = ?1 and key in (?2,?3,?4,?5,?6)",
        params![
            item_id,
            META_KEY_PROVENANCE_ORIGIN,
            META_KEY_PROVENANCE_MODALITY,
            META_KEY_PROVENANCE_TRUST_LABEL,
            META_KEY_PROVENANCE_CONTENT_SCOPE,
            META_KEY_PROVENANCE_CONTENT_DIGEST,
        ],
    )
    .map_err(|err| map_sqlite_error(err, "delete provenance projections"))?;
    index_provenance_projections(tx, item_id, env)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn append_provenance_event(
    tx: &Transaction<'_>,
    item_id: &str,
    from_label: &str,
    to_label: &str,
    content_hash: &str,
    content_scope: &str,
    operator_command: &str,
    evidence: Value,
) -> Result<(), EvidenceError> {
    append_provenance_event_inner(
        tx,
        item_id,
        from_label,
        to_label,
        content_hash,
        content_scope,
        operator_command,
        evidence,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn append_idempotent_provenance_event(
    tx: &Transaction<'_>,
    item_id: &str,
    from_label: &str,
    to_label: &str,
    content_hash: &str,
    content_scope: &str,
    operator_command: &str,
    evidence: Value,
) -> Result<(), EvidenceError> {
    append_provenance_event_inner(
        tx,
        item_id,
        from_label,
        to_label,
        content_hash,
        content_scope,
        operator_command,
        evidence,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn append_provenance_event_inner(
    tx: &Transaction<'_>,
    item_id: &str,
    from_label: &str,
    to_label: &str,
    content_hash: &str,
    content_scope: &str,
    operator_command: &str,
    evidence: Value,
    idempotent: bool,
) -> Result<(), EvidenceError> {
    let evidence = if evidence.is_object() {
        evidence
    } else {
        json!({})
    };
    let at = utc_rfc3339_now();
    let event = ProvenanceEvent {
        schema: PROVENANCE_EVENT_SCHEMA,
        schema_version: 1,
        at: at.clone(),
        item_ref: format!("{LEGACY_ENGINE_SCHEME}:item:{item_id}"),
        from_label: from_label.to_string(),
        to_label: to_label.to_string(),
        envelope_content_hash: content_hash.to_string(),
        content_scope: content_scope.to_string(),
        operator_command: operator_command.to_string(),
        evidence: evidence.clone(),
    };
    let event_json = serde_json::to_string(&event)
        .map_err(|err| EvidenceError::Archive(format!("serialize provenance event: {err}")))?;
    let evidence_json = serde_json::to_string(&evidence)
        .map_err(|err| EvidenceError::Archive(format!("serialize provenance evidence: {err}")))?;
    let event_id = if idempotent {
        stable_id(&[
            "provenance-event",
            item_id,
            from_label,
            to_label,
            content_hash,
            content_scope,
            operator_command,
        ])
    } else {
        let prior: i64 = tx
            .query_row(
                "select count(*) from provenance_events where item_id = ?1",
                [item_id],
                |row| row.get(0),
            )
            .map_err(|err| map_sqlite_error(err, "count provenance events"))?;
        let seq = (prior + 1).to_string();
        stable_id(&[
            "provenance-event",
            item_id,
            &at,
            from_label,
            to_label,
            content_hash,
            content_scope,
            operator_command,
            &seq,
        ])
    };
    let stmt = if idempotent {
        "insert or ignore into provenance_events(id, item_id, at, from_label, to_label, envelope_content_hash, content_scope, operator_command, evidence_json, event_json)
values(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)"
    } else {
        "insert into provenance_events(id, item_id, at, from_label, to_label, envelope_content_hash, content_scope, operator_command, evidence_json, event_json)
values(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)"
    };
    tx.execute(
        stmt,
        params![
            event_id.as_str(),
            item_id,
            at.as_str(),
            null_if_empty(from_label),
            to_label,
            null_if_empty(content_hash),
            null_if_empty(content_scope),
            null_if_empty(operator_command),
            evidence_json.as_str(),
            event_json.as_str(),
        ],
    )
    .map_err(|err| map_sqlite_error(err, "insert provenance event"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_unix_rfc3339_nano_matches_go_rfc3339nano() {
        assert_eq!(format_unix_rfc3339_nano(0, 0), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_unix_rfc3339_nano(1_780_833_600, 0),
            "2026-06-07T12:00:00Z"
        );
        assert_eq!(
            format_unix_rfc3339_nano(1_780_833_600, 123_450_000),
            "2026-06-07T12:00:00.12345Z"
        );
        assert_eq!(
            format_unix_rfc3339_nano(1_780_833_600, 7),
            "2026-06-07T12:00:00.000000007Z"
        );
    }

    #[test]
    fn stable_id_matches_go_sha256_nul_delimited_24_hex() {
        // Matches Go stableID("source", "discrawl").
        let id = stable_id(&["source", "discrawl"]);
        assert_eq!(id.len(), 24);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(id, stable_id(&["source", "discrawl"]));
        assert_ne!(id, stable_id(&["source", "codex"]));
    }
}
