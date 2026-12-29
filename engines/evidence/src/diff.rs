use std::collections::{HashMap, HashSet};
use std::path::Path;

use rusqlite::Connection;
use serde::Serialize;

use crate::EvidenceError;
use crate::archive::open_readonly;

const IDENT_SEP: char = '\x1f';
const SAMPLE_LIMIT: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ItemsDiff {
    pub added: usize,
    pub changed: usize,
    pub removed: usize,
    pub added_ids: Vec<String>,
    pub changed_ids: Vec<String>,
    pub removed_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RelationsDiff {
    pub added: usize,
    pub removed: usize,
    pub added_keys: Vec<String>,
    pub removed_keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LedgerDiff {
    pub base: String,
    pub fork: String,
    pub items: ItemsDiff,
    pub relations: RelationsDiff,
}

pub fn open_ledger_file_readonly(path: &Path) -> Result<Connection, EvidenceError> {
    if let Err(err) = std::fs::metadata(path) {
        if err.kind() == std::io::ErrorKind::NotFound {
            return Err(EvidenceError::NotFound(format!(
                "not found: {}",
                path.display()
            )));
        }
        return Err(EvidenceError::Archive(format!(
            "stat {}: {err}",
            path.display()
        )));
    }
    open_readonly(path)
}

pub fn compute_ledger_diff(
    base: &Connection,
    fork: &Connection,
    base_label: String,
    fork_label: String,
) -> Result<LedgerDiff, EvidenceError> {
    let base_items = load_item_states(base)?;
    let fork_items = load_item_states(fork)?;
    let (i_added, i_removed, i_changed) = diff_item_states(&base_items, &fork_items);

    let base_rel = load_relation_keys(base)?;
    let fork_rel = load_relation_keys(fork)?;
    let (r_added, r_removed) = diff_key_sets(&base_rel, &fork_rel);

    Ok(LedgerDiff {
        base: base_label,
        fork: fork_label,
        items: ItemsDiff {
            added: i_added.len(),
            changed: i_changed.len(),
            removed: i_removed.len(),
            added_ids: sample_idents(&i_added, SAMPLE_LIMIT),
            changed_ids: sample_idents(&i_changed, SAMPLE_LIMIT),
            removed_ids: sample_idents(&i_removed, SAMPLE_LIMIT),
        },
        relations: RelationsDiff {
            added: r_added.len(),
            removed: r_removed.len(),
            added_keys: sample_idents(&r_added, SAMPLE_LIMIT),
            removed_keys: sample_idents(&r_removed, SAMPLE_LIMIT),
        },
    })
}

fn load_item_states(conn: &Connection) -> Result<HashMap<String, HashSet<String>>, EvidenceError> {
    let mut stmt = conn
        .prepare("select source_id, collection_id, external_id, content_hash from items")
        .map_err(|err| EvidenceError::Query(err.to_string()))?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })
        .map_err(|err| EvidenceError::Query(err.to_string()))?;
    let mut map: HashMap<String, HashSet<String>> = HashMap::new();
    for row in rows {
        let (sid, cid, eid, hash) = row.map_err(|err| EvidenceError::Query(err.to_string()))?;
        let ident = format!("{sid}{IDENT_SEP}{cid}{IDENT_SEP}{eid}");
        map.entry(ident).or_default().insert(hash);
    }
    Ok(map)
}

fn diff_item_states(
    base: &HashMap<String, HashSet<String>>,
    fork: &HashMap<String, HashSet<String>>,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut added = Vec::new();
    let mut changed = Vec::new();
    let mut removed = Vec::new();

    for (ident, hashes) in fork {
        match base.get(ident) {
            None => added.push(ident.clone()),
            Some(prev) if prev != hashes => changed.push(ident.clone()),
            Some(_) => {}
        }
    }
    for ident in base.keys() {
        if !fork.contains_key(ident) {
            removed.push(ident.clone());
        }
    }
    added.sort();
    removed.sort();
    changed.sort();
    (added, removed, changed)
}

fn load_relation_keys(conn: &Connection) -> Result<HashSet<String>, EvidenceError> {
    let mut stmt = conn
        .prepare(
            "select source_item_id, relation_type, coalesce(target_item_id, ''), \
             coalesce(target_external_id, '') from relations",
        )
        .map_err(|err| EvidenceError::Query(err.to_string()))?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })
        .map_err(|err| EvidenceError::Query(err.to_string()))?;
    let mut set = HashSet::new();
    for row in rows {
        let (src, rel, tid, teid) = row.map_err(|err| EvidenceError::Query(err.to_string()))?;
        set.insert(format!(
            "{src}{IDENT_SEP}{rel}{IDENT_SEP}{tid}{IDENT_SEP}{teid}"
        ));
    }
    Ok(set)
}

fn diff_key_sets(base: &HashSet<String>, fork: &HashSet<String>) -> (Vec<String>, Vec<String>) {
    let mut added: Vec<String> = fork.difference(base).cloned().collect();
    let mut removed: Vec<String> = base.difference(fork).cloned().collect();
    added.sort();
    removed.sort();
    (added, removed)
}

fn sample_idents(keys: &[String], n: usize) -> Vec<String> {
    keys.iter()
        .take(n)
        .map(|k| k.replace(IDENT_SEP, "/"))
        .collect()
}
