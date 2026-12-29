use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::EvidenceError;
use crate::query::format_rfc3339_utc;
use crate::security::hex_encode;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceScanRow {
    pub id: String,
    pub source_kind: String,
    pub path: String,
    pub size: i64,
    pub mtime: String,
    pub content_hash: String,
    pub generated_hash: String,
    pub first_seen_at: String,
    pub last_seen_at: String,
    pub last_imported_at: Option<String>,
    pub records_generated: i64,
    pub warnings: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanDiff {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_kind: Option<String>,
    pub path: String,
    pub known: bool,
    pub exists: bool,
    pub changed: bool,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stored_size: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_size: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stored_mtime: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_mtime: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stored_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generated_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub records_generated: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warnings: Option<i64>,
}

fn row_to_source_scan(row: &rusqlite::Row<'_>) -> rusqlite::Result<SourceScanRow> {
    Ok(SourceScanRow {
        id: row.get(0)?,
        source_kind: row.get(1)?,
        path: row.get(2)?,
        size: row.get(3)?,
        mtime: row.get(4)?,
        content_hash: row.get(5)?,
        generated_hash: row.get(6)?,
        first_seen_at: row.get(7)?,
        last_seen_at: row.get(8)?,
        last_imported_at: row.get(9)?,
        records_generated: row.get(10)?,
        warnings: row.get(11)?,
    })
}

pub fn list_scans(
    conn: &Connection,
    source_kind: &str,
) -> Result<Vec<SourceScanRow>, EvidenceError> {
    let mut out = Vec::new();
    if source_kind.is_empty() {
        let mut stmt = conn
            .prepare(
                "select id, source_kind, path, size, mtime, content_hash, generated_hash, \
                 first_seen_at, last_seen_at, last_imported_at, records_generated, warnings \
                 from source_scans order by source_kind, path",
            )
            .map_err(|err| EvidenceError::Query(err.to_string()))?;
        let rows = stmt
            .query_map([], row_to_source_scan)
            .map_err(|err| EvidenceError::Query(err.to_string()))?;
        for row in rows {
            out.push(row.map_err(|err| EvidenceError::Query(err.to_string()))?);
        }
    } else {
        let mut stmt = conn
            .prepare(
                "select id, source_kind, path, size, mtime, content_hash, generated_hash, \
                 first_seen_at, last_seen_at, last_imported_at, records_generated, warnings \
                 from source_scans where source_kind = ?1 order by source_kind, path",
            )
            .map_err(|err| EvidenceError::Query(err.to_string()))?;
        let rows = stmt
            .query_map(params![source_kind], row_to_source_scan)
            .map_err(|err| EvidenceError::Query(err.to_string()))?;
        for row in rows {
            out.push(row.map_err(|err| EvidenceError::Query(err.to_string()))?);
        }
    }
    Ok(out)
}

pub fn show_scan(conn: &Connection, id_or_path: &str) -> Result<SourceScanRow, EvidenceError> {
    let row = conn
        .query_row(
            "select id, source_kind, path, size, mtime, content_hash, generated_hash, \
             first_seen_at, last_seen_at, last_imported_at, records_generated, warnings \
             from source_scans where id = ?1 or path = ?2 order by source_kind, path limit 1",
            params![id_or_path, id_or_path],
            row_to_source_scan,
        )
        .optional()
        .map_err(|err| EvidenceError::Query(err.to_string()))?;
    row.ok_or_else(|| EvidenceError::NotFound("not found".to_string()))
}

fn clean_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.has_root() {
                    out.push(comp);
                }
            }
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {
                out.push(comp);
            }
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn abs_path(path: &str) -> Result<PathBuf, EvidenceError> {
    let p = Path::new(path);
    if p.is_absolute() {
        Ok(clean_path(p))
    } else {
        let cwd = std::env::current_dir()
            .map_err(|err| EvidenceError::Archive(format!("resolve current dir: {err}")))?;
        Ok(clean_path(&cwd.join(p)))
    }
}

fn sha256_file(path: &Path) -> Result<String, EvidenceError> {
    let mut file = File::open(path)
        .map_err(|err| EvidenceError::Archive(format!("open {}: {err}", path.display())))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| EvidenceError::Archive(format!("read {}: {err}", path.display())))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_encode(&hasher.finalize()))
}

pub fn scan_diff(conn: &Connection, path: &str) -> Result<ScanDiff, EvidenceError> {
    let abs = abs_path(path)?;
    let abs_str = abs.to_string_lossy().into_owned();
    let stored = conn
        .query_row(
            "select id, source_kind, path, size, mtime, content_hash, generated_hash, \
             records_generated, warnings \
             from source_scans where path = ?1 or path = ?2 order by last_seen_at desc limit 1",
            params![path, abs_str],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, i64>(8)?,
                ))
            },
        )
        .optional()
        .map_err(|err| EvidenceError::Query(err.to_string()))?;

    let Some((
        id,
        source_kind,
        stored_path,
        size,
        mtime,
        content_hash,
        generated_hash,
        records,
        warnings,
    )) = stored
    else {
        return Ok(ScanDiff {
            id: None,
            source_kind: None,
            path: path.to_string(),
            known: false,
            exists: fs::metadata(path).is_ok(),
            changed: true,
            status: "unseen".to_string(),
            stored_size: None,
            current_size: None,
            stored_mtime: None,
            current_mtime: None,
            stored_hash: None,
            current_hash: None,
            generated_hash: None,
            records_generated: None,
            warnings: None,
        });
    };

    let Ok(meta) = fs::metadata(&stored_path) else {
        return Ok(ScanDiff {
            id: Some(id),
            source_kind: Some(source_kind),
            path: stored_path,
            known: true,
            exists: false,
            changed: true,
            status: "missing".to_string(),
            stored_size: None,
            current_size: None,
            stored_mtime: None,
            current_mtime: None,
            stored_hash: None,
            current_hash: None,
            generated_hash: None,
            records_generated: None,
            warnings: None,
        });
    };

    let hash = sha256_file(Path::new(&stored_path))?;
    let current_hash = format!("sha256:{hash}");
    let current_mtime = meta.modified().map(format_rfc3339_utc).unwrap_or_default();
    let current_size = i64::try_from(meta.len()).unwrap_or(i64::MAX);
    let changed = current_size != size || current_hash != content_hash;
    Ok(ScanDiff {
        id: Some(id),
        source_kind: Some(source_kind),
        path: stored_path,
        known: true,
        exists: true,
        changed,
        status: if changed { "changed" } else { "unchanged" }.to_string(),
        stored_size: Some(size),
        current_size: Some(current_size),
        stored_mtime: Some(mtime),
        current_mtime: Some(current_mtime),
        stored_hash: Some(content_hash),
        current_hash: Some(current_hash),
        generated_hash: Some(generated_hash),
        records_generated: Some(records),
        warnings: Some(warnings),
    })
}

pub fn changed_scans(conn: &Connection, source_kind: &str) -> Result<Vec<ScanDiff>, EvidenceError> {
    let mut paths = Vec::new();
    if source_kind.is_empty() {
        let mut stmt = conn
            .prepare("select path from source_scans order by source_kind, path")
            .map_err(|err| EvidenceError::Query(err.to_string()))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|err| EvidenceError::Query(err.to_string()))?;
        for row in rows {
            paths.push(row.map_err(|err| EvidenceError::Query(err.to_string()))?);
        }
    } else {
        let mut stmt = conn
            .prepare(
                "select path from source_scans where source_kind = ?1 order by source_kind, path",
            )
            .map_err(|err| EvidenceError::Query(err.to_string()))?;
        let rows = stmt
            .query_map(params![source_kind], |row| row.get::<_, String>(0))
            .map_err(|err| EvidenceError::Query(err.to_string()))?;
        for row in rows {
            paths.push(row.map_err(|err| EvidenceError::Query(err.to_string()))?);
        }
    }

    let mut out = Vec::new();
    for path in paths {
        let diff = scan_diff(conn, &path)?;
        if diff.changed {
            out.push(diff);
        }
    }
    Ok(out)
}
