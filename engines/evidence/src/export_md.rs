use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;
use rusqlite::Connection;
use sha2::{Digest, Sha256};

use crate::EvidenceError;
use crate::archive::{ensure_private_dir, map_sqlite_error};
use crate::evidence::record_integrity_mismatch_events;
use crate::provenance::{content_eligible, inspect_item_integrity};
use crate::query::LIVE_DEFAULT_ITEM_PREDICATE;
use crate::security::{hex_encode, write_private_file_atomic};

// frozen identifier: see docs/phase-engine-rename.md; persisted or signed contract.
pub const EXPORT_MANIFEST_NAME: &str = ".miseledger-export-files";
// frozen identifier: see docs/phase-engine-rename.md; persisted or signed contract.
pub const EXPORT_STAGE_DIR_NAME: &str = ".miseledger-export-stage";
// frozen identifier: see docs/phase-engine-rename.md; persisted or signed contract.
const MARKDOWN_EXPORT_FILENAME_DOMAIN: &str = "miseledger.markdown-export-filename.v1";

const MAX_EXPORT_FILENAME_BYTES: usize = 255;
const MARKDOWN_DIGEST_HEX_BYTES: usize = 64;
const MARKDOWN_EXTENSION_BYTES: usize = ".md".len();

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExportMarkdownGroup {
    pub source: String,
    pub collection_kind: String,
    pub collection: String,
}

#[derive(Debug, Clone)]
struct ExportRow {
    id: String,
    kind: String,
    created: String,
    actor: String,
    text: String,
    summary: String,
    origin: String,
    modality: String,
    trust_label: String,
    display: String,
    integrity_mismatch: bool,
    content_omitted: bool,
}

struct StageCleanup(PathBuf);

impl Drop for StageCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn export_markdown(conn: &mut Connection, out_dir: &Path) -> Result<usize, EvidenceError> {
    export_markdown_with_basename(conn, out_dir, markdown_export_basename)
}

pub fn export_markdown_with_basename<F>(
    conn: &mut Connection,
    out_dir: &Path,
    basename: F,
) -> Result<usize, EvidenceError>
where
    F: Fn(&ExportMarkdownGroup) -> String,
{
    ensure_private_dir(out_dir)?;

    let sql = format!(
        "select s.kind, c.name, c.kind, i.id, i.kind, coalesce(i.created_at,''), coalesce(a.name,''), coalesce(i.text,''), coalesce(i.summary,''), i.metadata_json, coalesce(i.raw_json,'')
from items i
join sources s on s.id = i.source_id
join collections c on c.id = i.collection_id
left join actors a on a.id = i.actor_id
where {LIVE_DEFAULT_ITEM_PREDICATE}
order by s.kind, c.name, i.created_at, i.id"
    );

    type RawRow = (
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
    );
    let raw_rows: Vec<RawRow> = {
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|err| map_sqlite_error(err, "prepare export markdown query"))?;
        let iter = stmt
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                    row.get(8)?,
                    row.get(9)?,
                    row.get(10)?,
                ))
            })
            .map_err(|err| map_sqlite_error(err, "query export markdown rows"))?;
        let mut out = Vec::new();
        for item in iter {
            out.push(item.map_err(|err| map_sqlite_error(err, "scan export markdown row"))?);
        }
        out
    };

    let mut grouped: BTreeMap<ExportMarkdownGroup, Vec<ExportRow>> = BTreeMap::new();
    for (
        source,
        collection,
        collection_kind,
        id,
        kind,
        created,
        actor,
        mut text,
        mut summary,
        metadata_json,
        raw_json,
    ) in raw_rows
    {
        let view = inspect_item_integrity(&text, &raw_json, &metadata_json, &[], false);
        let mut content_omitted = false;
        if !content_eligible(&view) {
            text.clear();
            summary.clear();
            content_omitted = true;
        }
        if view.integrity_mismatch {
            record_integrity_mismatch_events(conn, &id, &view.trust_label, &view.mismatches)?;
        }
        let key = ExportMarkdownGroup {
            source,
            collection_kind,
            collection,
        };
        grouped.entry(key).or_default().push(ExportRow {
            id,
            kind,
            created,
            actor,
            text,
            summary,
            origin: view.origin,
            modality: view.modality,
            trust_label: view.trust_label,
            display: view.display,
            integrity_mismatch: view.integrity_mismatch,
            content_omitted,
        });
    }

    let mut names: HashMap<ExportMarkdownGroup, String> = HashMap::with_capacity(grouped.len());
    let mut groups_by_name: HashMap<String, ExportMarkdownGroup> =
        HashMap::with_capacity(grouped.len());
    for key in grouped.keys() {
        let name = format!("{}.md", basename(key));
        if let Some(other) = groups_by_name.get(&name) {
            if other != key {
                return Err(EvidenceError::InvalidInput(format!(
                    "markdown export filename collision for distinct groups {:?} and {:?}",
                    markdown_export_heading(other),
                    markdown_export_heading(key)
                )));
            }
        }
        names.insert(key.clone(), name.clone());
        groups_by_name.insert(name, key.clone());
    }

    let stage_dir = out_dir.join(EXPORT_STAGE_DIR_NAME);
    let _ = fs::remove_dir_all(&stage_dir);
    ensure_private_dir(&stage_dir)?;
    let _stage_guard = StageCleanup(stage_dir.clone());

    let mut managed: BTreeSet<String> = BTreeSet::new();
    let mut count = 0usize;
    for (key, rows) in &grouped {
        let name = &names[key];
        managed.insert(name.clone());
        let mut b = String::new();
        let _ = write!(b, "# {}\n\n", markdown_export_heading(key));
        for r in rows {
            let _ = write!(b, "## {} {}\n\n", r.kind, r.id);
            if !r.created.is_empty() || !r.actor.is_empty() {
                let _ = writeln!(b, "- Created: {}\n- Actor: {}", r.created, r.actor);
            }
            if !r.origin.is_empty() {
                let _ = writeln!(b, "- Origin: {}", r.origin);
            }
            if !r.modality.is_empty() {
                let _ = writeln!(b, "- Modality: {}", r.modality);
            }
            if !r.trust_label.is_empty() {
                let _ = writeln!(b, "- Trust: {}", r.trust_label);
            }
            if r.integrity_mismatch {
                b.push_str("- Integrity mismatch: true\n\n");
                continue;
            }
            if r.content_omitted {
                b.push_str("- Content omitted: metadata only\n\n");
                continue;
            }
            if !r.display.is_empty() {
                let _ = writeln!(b, "- {}", r.display);
            }
            b.push('\n');
            if !r.text.is_empty() {
                let _ = write!(b, "{}\n\n", r.text);
            }
            if !r.summary.is_empty() {
                let _ = write!(b, "Summary: {}\n\n", r.summary);
            }
        }
        write_private_file_atomic(&stage_dir.join(name), b.as_bytes())?;
        count += 1;
    }

    let previous = read_managed_export_manifest(out_dir)?;
    for name in &managed {
        let data = fs::read(stage_dir.join(name)).map_err(|err| {
            EvidenceError::Archive(format!("read staged markdown {}: {err}", name))
        })?;
        write_private_file_atomic(&out_dir.join(name), &data)?;
    }
    for name in &previous {
        if managed.contains(name) || !is_managed_export_basename(name) {
            continue;
        }
        let path = out_dir.join(name);
        if let Err(err) = fs::remove_file(&path) {
            if err.kind() != ErrorKind::NotFound {
                return Err(EvidenceError::Archive(format!(
                    "remove obsolete export {}: {err}",
                    path.display()
                )));
            }
        }
    }
    write_managed_export_manifest(out_dir, &managed)?;
    Ok(count)
}

pub fn is_managed_export_basename(name: &str) -> bool {
    if name.is_empty() || name == "." || name == ".." {
        return false;
    }
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        return false;
    }
    name.ends_with(".md")
}

fn read_managed_export_manifest(out_dir: &Path) -> Result<BTreeSet<String>, EvidenceError> {
    let path = out_dir.join(EXPORT_MANIFEST_NAME);
    let data = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(err) => {
            return Err(EvidenceError::Archive(format!(
                "read export manifest {}: {err}",
                path.display()
            )));
        }
    };
    let mut out = BTreeSet::new();
    for line in data.split('\n') {
        let name = line.trim();
        if is_managed_export_basename(name) {
            out.insert(name.to_string());
        }
    }
    Ok(out)
}

fn write_managed_export_manifest(
    out_dir: &Path,
    managed: &BTreeSet<String>,
) -> Result<(), EvidenceError> {
    let mut b = String::new();
    for name in managed {
        b.push_str(name);
        b.push('\n');
    }
    write_private_file_atomic(&out_dir.join(EXPORT_MANIFEST_NAME), b.as_bytes())
}

pub fn markdown_export_heading(group: &ExportMarkdownGroup) -> String {
    format!(
        "{}/{}/{}",
        group.source, group.collection_kind, group.collection
    )
}

pub fn markdown_export_basename(group: &ExportMarkdownGroup) -> String {
    let mut prefix = safe_name(&markdown_export_heading(group)).replace("..", "-");
    let max_prefix_bytes =
        MAX_EXPORT_FILENAME_BYTES - 1 - MARKDOWN_DIGEST_HEX_BYTES - MARKDOWN_EXTENSION_BYTES;
    if prefix.len() > max_prefix_bytes {
        prefix.truncate(max_prefix_bytes);
    }
    let digest = Sha256::digest(markdown_export_tuple_encoding(group));
    format!("{prefix}-{}", hex_encode(&digest))
}

pub fn markdown_export_tuple_encoding(group: &ExportMarkdownGroup) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(MARKDOWN_EXPORT_FILENAME_DOMAIN.as_bytes());
    for field in [&group.source, &group.collection_kind, &group.collection] {
        b.extend_from_slice(&(field.len() as u64).to_be_bytes());
        b.extend_from_slice(field.as_bytes());
    }
    b
}

fn unsafe_name_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[^a-zA-Z0-9._-]+").expect("valid regex"))
}

pub fn safe_name(s: &str) -> String {
    let replaced = unsafe_name_regex().replace_all(s, "-");
    let trimmed = replaced.trim_matches('-');
    if trimmed.is_empty() {
        "export".to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tuple_encoding_disambiguates_slash_boundaries() {
        let left = ExportMarkdownGroup {
            source: "a/".to_string(),
            collection_kind: "b".to_string(),
            collection: "c".to_string(),
        };
        let right = ExportMarkdownGroup {
            source: "a".to_string(),
            collection_kind: "/b".to_string(),
            collection: "c".to_string(),
        };
        assert_eq!(
            markdown_export_heading(&left),
            markdown_export_heading(&right)
        );
        assert_ne!(
            markdown_export_basename(&left),
            markdown_export_basename(&right)
        );
    }

    #[test]
    fn hostile_collection_basename_is_bounded_and_safe() {
        let hostile = ExportMarkdownGroup {
            source: "source".to_string(),
            collection_kind: "fixture".to_string(),
            collection: "hostile / \\ + ".repeat(80) + "\u{1f642}",
        };
        let name = markdown_export_basename(&hostile);
        assert!(name.len() + ".md".len() <= 255);
        assert!(!unsafe_name_regex().is_match(&name));
        assert!(is_managed_export_basename(&format!("{name}.md")));
    }
}
