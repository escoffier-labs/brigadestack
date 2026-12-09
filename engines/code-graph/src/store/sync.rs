//! Repository sync orchestration.
//!
//! Sync is incremental: walking, freshness checks, persistence, repository
//! policy, and edge resolution live in focused sibling modules. This façade
//! preserves the public sync surface and the transaction order.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::mpsc::sync_channel;
use std::thread;

use anyhow::Result;
use rusqlite::Connection;

use crate::extractors::{IndexFailure, index_file};
use crate::model::{FileGraph, IgnoredSummary, PendingChanges};
use crate::store::db::{checkpoint_on_close, lock_connection, now_ts};
use crate::store::persist::{
    EntryFreshness, entry_freshness, load_db_files, purge_file_graph, refresh_file_stat,
    stale_plan, table_counts, write_file_graph,
};
use crate::store::repo_policy::{
    ensure_index_ignored, guard_unsafe_root, has_git_marker, write_branch_meta,
};
use crate::store::resolve::{EdgeEdit, rebuild_edges};
use crate::store::schema::{SchemaUpgrade, clear_parse_census_pending};
use crate::store::skipped::{clear_skipped, load_skipped, record_skipped, skipped_reason_counts};
use crate::store::walk::{Entry, collect_sync_walk};

#[derive(Debug, Default)]
pub struct SyncSummary {
    pub files: usize,
    pub symbols: usize,
    pub calls: usize,
    pub imports: usize,
    /// True when nothing changed and the sync was a no-op (no parsing, meta write only).
    pub unchanged: bool,
    /// Files removed from the index because they no longer exist on disk.
    pub deleted: usize,
    /// Files currently recorded as skipped (unreadable or unparseable),
    /// including ones skipped by earlier syncs and left unchanged since.
    pub skipped: usize,
    /// `skipped` broken down by reason (`unreadable_utf8`, `io_error`, `parse_error`, `minified`).
    pub skipped_by_reason: BTreeMap<String, usize>,
}

/// Incremental sync (skips work when nothing changed).
pub fn sync_repo(conn: &Connection, root: &Path) -> Result<SyncSummary> {
    sync_repo_force(conn, root, false)
}

/// Like [`sync_repo`] but `force` rebuilds every file regardless of the stat/hash check.
pub fn sync_repo_force(conn: &Connection, root: &Path, force: bool) -> Result<SyncSummary> {
    let root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    guard_unsafe_root(&root)?;
    checkpoint_on_close(conn, false)?;
    let _lock = lock_connection(conn)?;
    // The first sync that created an index directory adds it to `.gitignore`; check both layouts
    // so neither creation record lingers.
    let created_index_dir = {
        let canonical = crate::store::db::index_dir(&root);
        let legacy = crate::store::db::legacy_index_dir(&root);
        let legacy_created = crate::store::db::take_created_graph_dir(&legacy);
        if crate::store::db::take_created_graph_dir(&canonical) {
            Some(canonical)
        } else {
            legacy_created.then_some(legacy)
        }
    };
    let upgrade = crate::store::schema::upgrade_for_sync(conn)?;
    let force_full_reindex = force || upgrade == SchemaUpgrade::FullReindex;

    let entries = collect_sync_walk(&root, false)?.entries;
    let db_files = load_db_files(conn)?;
    let skipped = load_skipped(conn)?;
    if let Some(dir) = created_index_dir.filter(|_| db_files.is_empty() && has_git_marker(&root)) {
        ensure_index_ignored(&root, &dir)?;
    }

    let on_disk: HashSet<&str> = entries.iter().map(|entry| entry.rel.as_str()).collect();
    let deleted: Vec<String> = db_files
        .keys()
        .filter(|path| !on_disk.contains(path.as_str()))
        .cloned()
        .collect();
    let skipped_gone: Vec<&str> = skipped
        .keys()
        .filter(|path| !on_disk.contains(path.as_str()))
        .map(String::as_str)
        .collect();

    let (files_to_index, stat_refresh): (Vec<&Entry>, Vec<&Entry>) = if force_full_reindex {
        (entries.iter().collect(), Vec::new())
    } else {
        let plan = stale_plan(&entries, &db_files, &skipped)?;
        (plan.entries, plan.stat_refresh)
    };

    let changed =
        !deleted.is_empty() || !files_to_index.is_empty() || upgrade == SchemaUpgrade::RebuildEdges;
    if !changed {
        let tx = conn.unchecked_transaction()?;
        for path in &skipped_gone {
            clear_skipped(&tx, path)?;
        }
        for entry in &stat_refresh {
            refresh_file_stat(&tx, entry)?;
        }
        if force_full_reindex {
            // A full reindex with no entries has nothing to census.
            clear_parse_census_pending(&tx)?;
        }
        crate::store::meta::write_sync_meta(&tx)?;
        write_branch_meta(&tx, &root)?;
        tx.commit()?;
        checkpoint_on_close(conn, true)?;

        return summarize(conn, true, 0);
    }

    let tx = conn.unchecked_transaction()?;

    let mut purge: Vec<&str> = files_to_index
        .iter()
        .map(|entry| entry.rel.as_str())
        .collect();
    purge.extend(deleted.iter().map(String::as_str));
    let edit = match purge.as_slice() {
        [path]
            if !force
                && upgrade == SchemaUpgrade::None
                && deleted.is_empty()
                && db_files.contains_key(*path) =>
        {
            EdgeEdit::capture(&tx, path)?
        }
        _ => None,
    };
    for path in &purge {
        purge_file_graph(&tx, path)?;
    }
    for path in &skipped_gone {
        clear_skipped(&tx, path)?;
    }
    for entry in &stat_refresh {
        refresh_file_stat(&tx, entry)?;
    }

    index_entries(&tx, &root, &files_to_index, now_ts())?;

    rebuild_edges(&tx, edit)?;
    if force_full_reindex {
        clear_parse_census_pending(&tx)?;
    }
    crate::store::meta::write_sync_meta(&tx)?;
    write_branch_meta(&tx, &root)?;
    tx.commit()?;
    checkpoint_on_close(conn, true)?;

    summarize(conn, false, deleted.len())
}

fn index_entries(conn: &Connection, root: &Path, entries: &[&Entry], now: i64) -> Result<()> {
    const MAX_PARSERS: usize = 4;
    // Extractors walk syntax trees recursively. Give workers the headroom of
    // a typical Linux CLI main stack so deeply nested source still indexes.
    const PARSER_STACK_BYTES: usize = 8 * 1024 * 1024;
    let parse = |entry: &Entry| index_file(root, &entry.path, entry.lang);
    // An unreadable or unparseable file is skipped after its old rows were
    // purged. Only database errors abort writes.
    let persist = |entry: &Entry, result: Result<FileGraph, IndexFailure>| match result {
        Ok(graph) => {
            write_file_graph(conn, &graph, entry, now)?;
            clear_skipped(conn, &entry.rel)
        }
        Err(failure) => record_skipped(conn, entry, &failure, now),
    };

    let workers = if entries.len() < 2 {
        1
    } else {
        thread::available_parallelism()
            .map_or(1, |n| n.get())
            .min(MAX_PARSERS)
            .min(entries.len())
    };
    if workers == 1 {
        for entry in entries {
            persist(entry, parse(entry))?;
        }
        return Ok(());
    }

    thread::scope(|scope| {
        // Each worker parses one lane and holds at most one result until
        // the writer receives it. The writer walks the lanes in input order.
        let receivers: Vec<_> = (0..workers)
            .map(|lane| {
                let (sender, receiver) = sync_channel(0);
                thread::Builder::new()
                    .stack_size(PARSER_STACK_BYTES)
                    .spawn_scoped(scope, move || {
                        for entry in entries[lane..].iter().step_by(workers) {
                            if sender.send(parse(entry)).is_err() {
                                break;
                            }
                        }
                    })
                    .ok()
                    .map(|_| receiver)
            })
            .collect();

        // Dropping the receivers on any DB error releases waiting workers
        // before the scope joins them and the transaction can roll back.
        for (entry, receiver) in entries.iter().zip(receivers.iter().cycle()) {
            let result = match receiver {
                Some(receiver) => receiver.recv()?,
                // If the OS cannot spawn a worker, parse its lane here.
                None => parse(entry),
            };
            persist(entry, result)?;
        }
        Ok(())
    })
}

fn summarize(conn: &Connection, unchanged: bool, deleted: usize) -> Result<SyncSummary> {
    let counts = table_counts(conn)?;
    let skipped_by_reason = skipped_reason_counts(conn)?;
    Ok(SyncSummary {
        files: counts.0,
        symbols: counts.1,
        calls: counts.2,
        imports: counts.3,
        unchanged,
        deleted,
        skipped: skipped_by_reason.values().sum(),
        skipped_by_reason,
    })
}

pub fn pending_changes(conn: &Connection, root: &Path) -> Result<(PendingChanges, IgnoredSummary)> {
    let root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let walk = collect_sync_walk(&root, true)?;
    let db_files = load_db_files(conn)?;
    let skipped = load_skipped(conn)?;
    let on_disk: HashSet<&str> = walk
        .entries
        .iter()
        .map(|entry| entry.rel.as_str())
        .collect();
    let mut pending = PendingChanges {
        deleted_files: db_files
            .keys()
            .filter(|path| !on_disk.contains(path.as_str()))
            .count(),
        ..PendingChanges::default()
    };
    for entry in &walk.entries {
        match entry_freshness(entry, &db_files, &skipped, true)? {
            EntryFreshness::New => pending.new_files += 1,
            EntryFreshness::Changed => pending.changed_files += 1,
            EntryFreshness::FingerprintStale => pending.fingerprint_stale += 1,
            EntryFreshness::Fresh | EntryFreshness::StatStale | EntryFreshness::Skipped => {}
        }
    }
    Ok((pending, walk.ignored))
}
