//! Sync persistence, freshness planning, and stored graph bookkeeping.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use anyhow::Result;
use rusqlite::{Connection, params};

use crate::extractors::common::{MODULE_SYMBOL_KIND, MODULE_SYMBOL_NAME, hex_hash};
use crate::extractors::{extractor_fingerprint_for, language_for};
use crate::store::skipped::SkippedStat;
use crate::store::walk::Entry;

pub(super) struct DbFile {
    content_hash: String,
    size: u64,
    mtime: i64,
    /// Nanoseconds past `mtime`; `None` for a row an older writer stamped.
    mtime_subsec_ns: Option<u32>,
    extractor_fingerprint: Option<String>,
}

impl DbFile {
    /// Whether the stored stat equals the entry's. A row without a stored
    /// fraction can only be compared by whole seconds, which is what
    /// `legacy_ok` accepts (read-only checks). Sync passes false and hashes
    /// such a row once, then records the fraction.
    fn stat_matches(&self, entry: &Entry, legacy_ok: bool) -> bool {
        self.size == entry.size
            && self.mtime == entry.mtime
            && match self.mtime_subsec_ns {
                Some(ns) => ns == entry.mtime_subsec_ns,
                None => legacy_ok,
            }
    }
}

pub(super) struct StalePlan<'a> {
    pub(super) entries: Vec<&'a Entry>,
    /// Entries whose stat moved but whose content hash still matches. Sync
    /// rewrites their stat so later syncs skip the hash.
    pub(super) stat_refresh: Vec<&'a Entry>,
}

pub(super) enum EntryFreshness {
    Fresh,
    /// Not indexed because an earlier sync skipped it, and nothing that could
    /// make a retry succeed has changed since.
    Skipped,
    /// The stored stat differs from disk but the content hash matches, so the
    /// graph is current and only the stat needs rewriting.
    StatStale,
    New,
    Changed,
    FingerprintStale,
}

pub(super) fn stale_plan<'a>(
    entries: &'a [Entry],
    db_files: &HashMap<String, DbFile>,
    skipped: &HashMap<String, SkippedStat>,
) -> Result<StalePlan<'a>> {
    let mut stale = Vec::new();
    let mut stat_refresh = Vec::new();
    for entry in entries {
        match entry_freshness(entry, db_files, skipped, false)? {
            EntryFreshness::New | EntryFreshness::Changed | EntryFreshness::FingerprintStale => {
                stale.push(entry)
            }
            EntryFreshness::StatStale => stat_refresh.push(entry),
            EntryFreshness::Fresh | EntryFreshness::Skipped => {}
        }
    }
    Ok(StalePlan {
        entries: stale,
        stat_refresh,
    })
}

/// Rewrite one file's stored stat after its content hash matched.
pub(super) fn refresh_file_stat(tx: &Connection, entry: &Entry) -> Result<()> {
    tx.execute(
        "UPDATE files SET size = ?2, modified_at = ?3, modified_subsec_ns = ?4 WHERE path = ?1",
        params![
            entry.rel,
            entry.size as i64,
            entry.mtime,
            i64::from(entry.mtime_subsec_ns)
        ],
    )?;
    Ok(())
}

/// Insert one extracted file's rows: the file record, its symbols (plus FTS),
/// imports, and pending calls awaiting cross-file resolution.
pub(super) fn write_file_graph(
    tx: &Connection,
    graph: &crate::model::FileGraph,
    stat: &Entry,
    now: i64,
) -> Result<()> {
    let lang = language_for(Path::new(&graph.path)).expect("indexed graph has a known language");
    tx.execute(
        "INSERT OR REPLACE INTO files(path, content_hash, size, modified_at, indexed_at, language, extractor_fingerprint, parse_errors, modified_subsec_ns)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        // The stat is the walk's, taken before the read. A file edited after
        // the walk then differs from the stored stat on the next sync instead
        // of passing as fresh with stale content.
        params![
            graph.path,
            graph.hash,
            stat.size as i64,
            stat.mtime,
            now,
            graph.language,
            extractor_fingerprint_for(lang),
            graph.parse_errors,
            i64::from(stat.mtime_subsec_ns)
        ],
    )?;
    for symbol in &graph.symbols {
        tx.execute(
            "INSERT INTO symbols(id, kind, name, qualified_name, file_path, start_line, end_line, signature, container, content_hash, body_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                symbol.id,
                symbol.kind,
                symbol.name,
                symbol.qualified_name,
                symbol.file_path,
                symbol.start_line as i64,
                symbol.end_line as i64,
                symbol.signature,
                symbol.container,
                symbol.content_hash,
                symbol.body_hash,
            ],
        )?;
        if is_module_pseudo_symbol(symbol) {
            // Every file shares its name, and a file-path query would rank it
            // first, so search and context seeding never see it.
            continue;
        }
        tx.execute(
            "INSERT INTO symbols_fts(symbol_id, name, qualified_name, signature, file_path)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                symbol.id,
                symbol.name,
                symbol.qualified_name,
                symbol.signature,
                symbol.file_path
            ],
        )?;
    }
    for import in &graph.imports {
        tx.execute(
            "INSERT INTO imports(file_path, module, local_name, imported_name, alias, line, module_scope, conditional)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                graph.path,
                import.module,
                import.local_name,
                import.imported_name,
                import.alias,
                import.line as i64,
                import.module_scope,
                import.conditional
            ],
        )?;
    }
    for symbol_id in &graph.conditional_symbols {
        tx.execute(
            "INSERT OR REPLACE INTO conditional_symbols(symbol_id, file_path) VALUES (?1, ?2)",
            params![symbol_id, graph.path],
        )?;
    }
    for assignment in &graph.module_assignments {
        tx.execute(
            "INSERT OR REPLACE INTO module_assignments(file_path, name, line, conditional, preceding_imports)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                graph.path,
                assignment.name,
                assignment.line as i64,
                assignment.conditional,
                assignment.preceding_imports as i64
            ],
        )?;
    }
    if let Some(names) = &graph.exports {
        tx.execute(
            "INSERT OR REPLACE INTO module_exports(file_path, names) VALUES (?1, ?2)",
            params![graph.path, serde_json::to_string(names)?],
        )?;
    }
    for call in &graph.calls {
        tx.execute(
            "INSERT INTO pending_calls(source_id, file_path, target_name, kind, qualifier, line)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                call.source_id,
                call.source_file,
                call.target_name,
                call.kind.as_str(),
                call.qualifier,
                call.line as i64
            ],
        )?;
    }
    Ok(())
}

fn is_module_pseudo_symbol(symbol: &crate::model::Symbol) -> bool {
    symbol.kind == MODULE_SYMBOL_KIND && symbol.name == MODULE_SYMBOL_NAME
}

pub(super) fn purge_file_graph(tx: &Connection, path: &str) -> Result<()> {
    tx.execute(
        "DELETE FROM symbols_fts WHERE file_path = ?1",
        params![path],
    )?;
    tx.execute("DELETE FROM symbols WHERE file_path = ?1", params![path])?;
    tx.execute("DELETE FROM imports WHERE file_path = ?1", params![path])?;
    tx.execute(
        "DELETE FROM module_assignments WHERE file_path = ?1",
        params![path],
    )?;
    tx.execute(
        "DELETE FROM module_exports WHERE file_path = ?1",
        params![path],
    )?;
    tx.execute(
        "DELETE FROM conditional_symbols WHERE file_path = ?1",
        params![path],
    )?;
    tx.execute(
        "DELETE FROM pending_calls WHERE file_path = ?1",
        params![path],
    )?;
    tx.execute("DELETE FROM files WHERE path = ?1", params![path])?;
    Ok(())
}

/// Classify one walked entry. `legacy_ok` is true for read-only checks, which
/// must not hash or write: a row or skip stamped before schema v10 then counts
/// as current when size and whole seconds match. Sync passes false, so such a
/// row is revalidated once and stamped with its fraction.
pub(super) fn entry_freshness(
    entry: &Entry,
    db_files: &HashMap<String, DbFile>,
    skipped: &HashMap<String, SkippedStat>,
    legacy_ok: bool,
) -> Result<EntryFreshness> {
    let Some(db_file) = db_files.get(&entry.rel) else {
        return Ok(match skipped.get(&entry.rel) {
            Some(stat) if stat.still_skipped(entry, legacy_ok) => EntryFreshness::Skipped,
            _ => EntryFreshness::New,
        });
    };
    let mut stat_stale = false;
    if !db_file.stat_matches(entry, legacy_ok) {
        // Hash raw bytes (identical to the stored hash of valid UTF-8). A file
        // that can no longer be read counts as changed, so sync retries it and
        // records the failure instead of the freshness check aborting.
        match fs::read(&entry.path) {
            Ok(bytes) if hex_hash(&bytes) == db_file.content_hash => stat_stale = true,
            _ => return Ok(EntryFreshness::Changed),
        }
    }
    if db_file.extractor_fingerprint.as_deref() != Some(extractor_fingerprint_for(entry.lang)) {
        return Ok(EntryFreshness::FingerprintStale);
    }
    Ok(if stat_stale {
        EntryFreshness::StatStale
    } else {
        EntryFreshness::Fresh
    })
}

/// Map file path -> freshness metadata from the `files` table.
pub(super) fn load_db_files(conn: &Connection) -> Result<HashMap<String, DbFile>> {
    let column_or_null = |column: &str| -> Result<String> {
        Ok(
            if crate::store::schema::table_has_column(conn, "files", column)? {
                column.to_string()
            } else {
                format!("NULL AS {column}")
            },
        )
    };
    let sql = format!(
        "SELECT path, content_hash, size, modified_at, {}, {} FROM files",
        column_or_null("extractor_fingerprint")?,
        column_or_null("modified_subsec_ns")?
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            DbFile {
                content_hash: row.get::<_, String>(1)?,
                size: row.get::<_, i64>(2)? as u64,
                mtime: row.get::<_, i64>(3)?,
                extractor_fingerprint: row.get::<_, Option<String>>(4)?,
                mtime_subsec_ns: subsec_from_db(row.get::<_, Option<i64>>(5)?),
            },
        ))
    })?;
    let mut map = HashMap::new();
    for row in rows {
        let (path, db_file) = row?;
        map.insert(path, db_file);
    }
    Ok(map)
}

/// (files, symbols, edges, imports) row counts, used for the no-op summary.
pub(super) fn table_counts(conn: &Connection) -> Result<(usize, usize, usize, usize)> {
    let count = |sql: &str| -> Result<usize> {
        Ok(conn.query_row(sql, [], |row| row.get::<_, i64>(0))? as usize)
    };
    Ok((
        count("SELECT COUNT(*) FROM files")?,
        count("SELECT COUNT(*) FROM symbols")?,
        count("SELECT COUNT(*) FROM edges")?,
        count("SELECT COUNT(*) FROM imports")?,
    ))
}

/// A stored fraction outside one second cannot match a real stat, so it reads
/// as unstamped and gets revalidated.
pub(super) fn subsec_from_db(value: Option<i64>) -> Option<u32> {
    value
        .filter(|ns| (0..1_000_000_000).contains(ns))
        .map(|ns| ns as u32)
}
