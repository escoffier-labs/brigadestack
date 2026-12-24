use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flate2::Compression;
use flate2::write::GzEncoder;
use rusqlite::types::Value as SqlValue;
use rusqlite::{Connection, Transaction, TransactionBehavior, params_from_iter};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::EvidenceError;
use crate::archive::{checkpoint, checkpoint_truncate, map_sqlite_error};
use crate::ingest::{backfill_relations, utc_rfc3339_now};
use crate::query::format_rfc3339_utc;
use crate::security::write_private_file_atomic_with;

const UNRESOLVED_RELATION_COUNT_SQL: &str = "select count(*) from relations where target_item_id is null and coalesce(target_external_id,'') != ''";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub tiers: Vec<RetentionTier>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionTier {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub source_kinds: Vec<String>,
    #[serde(default)]
    pub item_kinds: Vec<String>,
    #[serde(default)]
    pub older_than_days: i64,
    #[serde(default)]
    pub action: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PrunePolicySummary {
    pub policy: String,
    pub dry_run: bool,
    pub apply: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub export_path: String,
    pub matched_items: i64,
    pub deleted_items: i64,
    pub exported_items: i64,
    pub deleted_events: i64,
    pub deleted_artifacts: i64,
    pub deleted_relations: i64,
    pub tombstoned_relations: i64,
    pub deleted_fts_rows: i64,
    pub deleted_tags: i64,
    pub deleted_metadata: i64,
    pub estimated_text_bytes: i64,
    pub before_size_bytes: i64,
    pub after_size_bytes: i64,
    pub reclaimed_bytes: i64,
    pub tiers: Vec<BTreeMap<String, Value>>,
    pub operations: Vec<String>,
    pub untrusted_context: bool,
    pub private_runtime_paths: bool,
    pub generated_at: String,
}

#[derive(Debug, Clone)]
struct PrunePolicyMatch {
    tier: RetentionTier,
    source: String,
    item_kind: String,
    items: i64,
    text_bytes: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PruneImportsReport {
    pub before: String,
    pub deleted_imports: i64,
    pub deleted_warnings: i64,
    pub dry_run: bool,
    pub matched_imports: i64,
    pub matched_warnings: i64,
    pub ok: bool,
    pub scope: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct PruneScansReport {
    pub deleted_scans: i64,
    pub dry_run: bool,
    pub matched_scans: i64,
    pub missing_only: bool,
    pub ok: bool,
    pub scans: Vec<BTreeMap<String, Value>>,
    pub scope: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct PageStats {
    pub freelist_count: i64,
    pub page_count: i64,
    pub page_size: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CompactReport {
    pub after_page_stats: PageStats,
    pub after_size_bytes: i64,
    pub before_page_stats: PageStats,
    pub before_size_bytes: i64,
    pub db_path: String,
    pub generated_at: String,
    pub ok: bool,
    pub operations: Vec<&'static str>,
    pub private_runtime_paths: bool,
    pub reclaimed_bytes: i64,
    pub untrusted_context: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RelationsBackfillReport {
    pub ok: bool,
    pub resolved: i64,
    pub unresolved_after: i64,
    pub unresolved_before: i64,
}

pub fn default_retention_policy() -> RetentionPolicy {
    RetentionPolicy {
        name: "default".to_string(),
        tiers: vec![RetentionTier {
            name: "default-operational-noise".to_string(),
            source_kinds: Vec::new(),
            item_kinds: vec![
                "tool_call".to_string(),
                "command".to_string(),
                "progress".to_string(),
                "status".to_string(),
                "event".to_string(),
                "queue-operation".to_string(),
            ],
            older_than_days: 90,
            action: "delete".to_string(),
        }],
    }
}

pub fn load_retention_policy(path: &str) -> Result<RetentionPolicy, EvidenceError> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "default" {
        return Ok(default_retention_policy());
    }
    let raw = fs::read(trimmed)
        .map_err(|err| EvidenceError::InvalidInput(format!("read policy {trimmed}: {err}")))?;
    let mut policy: RetentionPolicy = serde_json::from_slice(&raw)
        .map_err(|err| EvidenceError::InvalidInput(format!("parse policy {trimmed}: {err}")))?;
    if policy.name.is_empty() {
        policy.name = "custom".to_string();
    }
    if policy.tiers.is_empty() {
        return Err(EvidenceError::InvalidInput(format!(
            "policy \"{trimmed}\" has no tiers"
        )));
    }
    for (idx, tier) in policy.tiers.iter_mut().enumerate() {
        if tier.name.trim().is_empty() {
            tier.name = format!("tier-{}", idx + 1);
        }
        if tier.action.is_empty() {
            tier.action = "delete".to_string();
        }
        if tier.action != "delete" {
            return Err(EvidenceError::InvalidInput(format!(
                "tier \"{}\" has unsupported action \"{}\"",
                tier.name, tier.action
            )));
        }
        if tier.older_than_days <= 0 {
            return Err(EvidenceError::InvalidInput(format!(
                "tier \"{}\" must set older_than_days > 0",
                tier.name
            )));
        }
        if tier.item_kinds.is_empty() {
            return Err(EvidenceError::InvalidInput(format!(
                "tier \"{}\" must set item_kinds",
                tier.name
            )));
        }
    }
    Ok(policy)
}

pub fn normalize_date_time(value: &str) -> Result<String, EvidenceError> {
    if let Some(normalized) = parse_rfc3339_nano_to_utc(value) {
        return Ok(normalized);
    }
    if let Some((y, m, d)) = parse_iso_date(value) {
        return Ok(format!("{y:04}-{m:02}-{d:02}T00:00:00Z"));
    }
    Err(EvidenceError::InvalidInput(
        "invalid DATE, use YYYY-MM-DD or RFC3339".to_string(),
    ))
}

fn parse_iso_date(value: &str) -> Option<(i32, u32, u32)> {
    let bytes = value.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let y: i32 = value[0..4].parse().ok()?;
    let m: u32 = value[5..7].parse().ok()?;
    let d: u32 = value[8..10].parse().ok()?;
    if !(1..=12).contains(&m) || d == 0 || d > days_in_month(y, m) {
        return None;
    }
    Some((y, m, d))
}

fn parse_rfc3339_nano_to_utc(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    let (y, m, d) = parse_iso_date(&value[0..10])?;
    if bytes[10] != b'T' || bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let hh: u32 = value[11..13].parse().ok()?;
    let mm: u32 = value[14..16].parse().ok()?;
    let ss: u32 = value[17..19].parse().ok()?;
    if hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    let mut idx = 19;
    let mut nanos: u32 = 0;
    if idx < bytes.len() && bytes[idx] == b'.' {
        idx += 1;
        let frac_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        let frac_len = idx - frac_start;
        if frac_len == 0 || frac_len > 9 {
            return None;
        }
        let frac_val: u32 = value[frac_start..idx].parse().ok()?;
        let scale = 10u32.pow((9 - frac_len) as u32);
        nanos = frac_val * scale;
    }
    if idx >= bytes.len() {
        return None;
    }
    let offset_secs: i64 = match bytes[idx] {
        b'Z' => {
            if idx + 1 != bytes.len() {
                return None;
            }
            0
        }
        b'+' | b'-' => {
            if idx + 6 != bytes.len() || bytes[idx + 3] != b':' {
                return None;
            }
            let oh: i64 = value[idx + 1..idx + 3].parse().ok()?;
            let om: i64 = value[idx + 4..idx + 6].parse().ok()?;
            if !(0..=23).contains(&oh) || !(0..=59).contains(&om) {
                return None;
            }
            let mag = oh * 3600 + om * 60;
            if bytes[idx] == b'-' { -mag } else { mag }
        }
        _ => return None,
    };

    let days = days_from_civil(y as i64, m, d);
    let local_secs = days * 86_400 + (hh as i64) * 3600 + (mm as i64) * 60 + (ss as i64);
    let utc_secs = local_secs - offset_secs;
    Some(format_epoch_rfc3339_nano(utc_secs, nanos))
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m, d)
}

fn format_epoch_rfc3339_nano(utc_secs: i64, nanos: u32) -> String {
    let days = utc_secs.div_euclid(86_400);
    let sod = utc_secs.rem_euclid(86_400) as u32;
    let (year, month, day) = civil_from_days(days);
    let hh = sod / 3600;
    let mm = (sod % 3600) / 60;
    let ss = sod % 60;
    if nanos == 0 {
        format!("{year:04}-{month:02}-{day:02}T{hh:02}:{mm:02}:{ss:02}Z")
    } else {
        let frac = format!("{nanos:09}");
        let trimmed = frac.trim_end_matches('0');
        format!("{year:04}-{month:02}-{day:02}T{hh:02}:{mm:02}:{ss:02}.{trimmed}Z")
    }
}

pub fn file_size(path: &Path) -> i64 {
    fs::metadata(path).map(|m| m.len() as i64).unwrap_or(0)
}

fn scalar_int(conn: &Connection, query: &str, params: &[&dyn rusqlite::ToSql]) -> i64 {
    conn.query_row(query, params, |row| row.get::<_, i64>(0))
        .unwrap_or(0)
}

pub fn db_page_stats(conn: &Connection) -> PageStats {
    PageStats {
        freelist_count: scalar_int(conn, "pragma freelist_count", &[]),
        page_count: scalar_int(conn, "pragma page_count", &[]),
        page_size: scalar_int(conn, "pragma page_size", &[]),
    }
}

pub fn unresolved_relation_count(conn: &Connection) -> i64 {
    scalar_int(conn, UNRESOLVED_RELATION_COUNT_SQL, &[])
}

pub fn run_relations_backfill(
    conn: &mut Connection,
) -> Result<RelationsBackfillReport, EvidenceError> {
    let before = unresolved_relation_count(conn);
    let resolved = backfill_relations(conn)? as i64;
    let after = unresolved_relation_count(conn);
    Ok(RelationsBackfillReport {
        ok: true,
        resolved,
        unresolved_after: after,
        unresolved_before: before,
    })
}

pub fn compact_archive(conn: &Connection, db_path: &Path) -> Result<CompactReport, EvidenceError> {
    let before_size = file_size(db_path);
    let before_pages = db_page_stats(conn);
    checkpoint_truncate(conn, db_path)?;
    conn.execute_batch("analyze")
        .map_err(|err| map_sqlite_error(err, "compact analyze"))?;
    conn.execute_batch("vacuum")
        .map_err(|err| map_sqlite_error(err, "compact vacuum"))?;
    let _ = conn.execute_batch("pragma optimize");
    let after_size = file_size(db_path);
    let after_pages = db_page_stats(conn);
    Ok(CompactReport {
        after_page_stats: after_pages,
        after_size_bytes: after_size,
        before_page_stats: before_pages,
        before_size_bytes: before_size,
        db_path: db_path.to_string_lossy().into_owned(),
        generated_at: utc_rfc3339_now(),
        ok: true,
        operations: vec!["wal_checkpoint", "analyze", "vacuum", "optimize"],
        private_runtime_paths: true,
        reclaimed_bytes: before_size - after_size,
        untrusted_context: false,
    })
}

pub fn prune_imports(
    conn: &mut Connection,
    db_path: &Path,
    before_raw: &str,
    dry_run: bool,
) -> Result<PruneImportsReport, EvidenceError> {
    let before = normalize_date_time(before_raw)?;
    let count = scalar_int(
        conn,
        "select count(*) from imports where completed_at is not null and completed_at < ?1",
        &[&before],
    );
    let warnings = scalar_int(
        conn,
        "select count(*) from import_warnings where import_id in (select id from imports where completed_at is not null and completed_at < ?1)",
        &[&before],
    );
    let (deleted_imports, deleted_warnings) = if !dry_run {
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| map_sqlite_error(err, "begin prune imports tx"))?;
        let del_warn = tx
            .execute(
                "delete from import_warnings where import_id in (select id from imports where completed_at is not null and completed_at < ?1)",
                [&before],
            )
            .map_err(|err| map_sqlite_error(err, "delete import_warnings"))? as i64;
        let del_imp = tx
            .execute(
                "delete from imports where completed_at is not null and completed_at < ?1",
                [&before],
            )
            .map_err(|err| map_sqlite_error(err, "delete imports"))? as i64;
        tx.commit()
            .map_err(|err| map_sqlite_error(err, "commit prune imports tx"))?;
        let _ = checkpoint(conn, db_path);
        (del_imp, del_warn)
    } else {
        (count, warnings)
    };
    Ok(PruneImportsReport {
        before,
        deleted_imports,
        deleted_warnings,
        dry_run,
        matched_imports: count,
        matched_warnings: warnings,
        ok: true,
        scope: "imports",
    })
}

pub fn prune_scans(
    conn: &mut Connection,
    dry_run: bool,
) -> Result<PruneScansReport, EvidenceError> {
    let mut stmt = conn
        .prepare("select id, source_kind, path from source_scans order by source_kind, path")
        .map_err(|err| map_sqlite_error(err, "prepare prune scans query"))?;
    let rows = stmt
        .query_map([], |row| {
            let id: String = row.get(0)?;
            let source_kind: String = row.get(1)?;
            let path: String = row.get(2)?;
            Ok((id, source_kind, path))
        })
        .map_err(|err| map_sqlite_error(err, "query source_scans"))?;

    let mut missing: Vec<BTreeMap<String, Value>> = Vec::new();
    let mut missing_ids: Vec<String> = Vec::new();
    for item in rows {
        let (id, source_kind, path) =
            item.map_err(|err| map_sqlite_error(err, "scan source_scans row"))?;
        if !path.is_empty() && fs::metadata(&path).is_err() {
            let mut m = BTreeMap::new();
            m.insert("id".to_string(), Value::String(id.clone()));
            m.insert("path".to_string(), Value::String(path));
            m.insert("source_kind".to_string(), Value::String(source_kind));
            missing.push(m);
            missing_ids.push(id);
        }
    }
    drop(stmt);

    let deleted = if !dry_run {
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| map_sqlite_error(err, "begin prune scans tx"))?;
        let mut count = 0i64;
        for id in &missing_ids {
            let n = tx
                .execute("delete from source_scans where id = ?1", [id])
                .map_err(|err| map_sqlite_error(err, "delete source_scans row"))?
                as i64;
            count += n;
        }
        tx.commit()
            .map_err(|err| map_sqlite_error(err, "commit prune scans tx"))?;
        count
    } else {
        missing.len() as i64
    };

    Ok(PruneScansReport {
        deleted_scans: deleted,
        dry_run,
        matched_scans: missing.len() as i64,
        missing_only: true,
        ok: true,
        scans: missing,
        scope: "scans",
    })
}

pub fn run_prune_policy(
    conn: &mut Connection,
    db_path: &Path,
    policy: &RetentionPolicy,
    apply: bool,
    export_path: &str,
) -> Result<PrunePolicySummary, EvidenceError> {
    let dry_run = !apply;
    let (mut result, ids) = preview_retention_policy(conn, policy)?;
    result.dry_run = dry_run;
    result.apply = apply;
    result.export_path = export_path.to_string();
    result.before_size_bytes = file_size(db_path);
    result.untrusted_context = false;
    result.private_runtime_paths = true;
    result.generated_at = utc_rfc3339_now();

    if apply {
        let exported = export_pruned_adapter_jsonl(conn, &ids, Path::new(export_path))?;
        result.exported_items = exported;
        apply_prune_policy(conn, &ids, &mut result)?;
        let _ = checkpoint(conn, db_path);
        result.after_size_bytes = file_size(db_path);
        result.reclaimed_bytes = result.before_size_bytes - result.after_size_bytes;
    } else {
        result.after_size_bytes = result.before_size_bytes;
    }

    Ok(result)
}

fn preview_retention_policy(
    conn: &Connection,
    policy: &RetentionPolicy,
) -> Result<(PrunePolicySummary, Vec<String>), EvidenceError> {
    let mut result = PrunePolicySummary {
        policy: policy.name.clone(),
        dry_run: true,
        apply: false,
        export_path: String::new(),
        matched_items: 0,
        deleted_items: 0,
        exported_items: 0,
        deleted_events: 0,
        deleted_artifacts: 0,
        deleted_relations: 0,
        tombstoned_relations: 0,
        deleted_fts_rows: 0,
        deleted_tags: 0,
        deleted_metadata: 0,
        estimated_text_bytes: 0,
        before_size_bytes: 0,
        after_size_bytes: 0,
        reclaimed_bytes: 0,
        tiers: Vec::new(),
        operations: vec!["dry_run".to_string()],
        untrusted_context: false,
        private_runtime_paths: true,
        generated_at: String::new(),
    };
    let mut ids = BTreeSet::new();
    for tier in &policy.tiers {
        let matches = tier_matches(conn, tier)?;
        for m in matches {
            result.matched_items += m.items;
            result.estimated_text_bytes += m.text_bytes;
            let mut tier_map = BTreeMap::new();
            tier_map.insert("action".to_string(), Value::String(m.tier.action));
            tier_map.insert(
                "estimated_text_bytes".to_string(),
                Value::Number(m.text_bytes.into()),
            );
            tier_map.insert("item_kind".to_string(), Value::String(m.item_kind));
            tier_map.insert("matched_items".to_string(), Value::Number(m.items.into()));
            tier_map.insert(
                "older_than_days".to_string(),
                Value::Number(m.tier.older_than_days.into()),
            );
            tier_map.insert("source_kind".to_string(), Value::String(m.source));
            tier_map.insert("tier".to_string(), Value::String(m.tier.name));
            result.tiers.push(tier_map);
        }
        for id in tier_item_ids(conn, tier)? {
            ids.insert(id);
        }
    }
    let out: Vec<String> = ids.into_iter().collect();
    result.matched_items = out.len() as i64;
    Ok((result, out))
}

fn tier_matches(
    conn: &Connection,
    tier: &RetentionTier,
) -> Result<Vec<PrunePolicyMatch>, EvidenceError> {
    let (where_clause, args) = tier_where(tier);
    let sql = format!(
        "select s.kind, i.kind, count(*), coalesce(sum(length(coalesce(i.text,'')) + length(coalesce(i.summary,''))), 0)
from items i
join sources s on s.id = i.source_id
where {where_clause}
group by s.kind, i.kind
order by s.kind, i.kind"
    );
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|err| map_sqlite_error(err, "prepare tier matches"))?;
    let rows = stmt
        .query_map(params_from_iter(args.iter()), |row| {
            Ok(PrunePolicyMatch {
                tier: tier.clone(),
                source: row.get(0)?,
                item_kind: row.get(1)?,
                items: row.get(2)?,
                text_bytes: row.get(3)?,
            })
        })
        .map_err(|err| map_sqlite_error(err, "query tier matches"))?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|err| map_sqlite_error(err, "scan tier match"))?);
    }
    Ok(out)
}

fn tier_item_ids(conn: &Connection, tier: &RetentionTier) -> Result<Vec<String>, EvidenceError> {
    let (where_clause, args) = tier_where(tier);
    let sql = format!(
        "select i.id
from items i
join sources s on s.id = i.source_id
where {where_clause}
order by i.id"
    );
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|err| map_sqlite_error(err, "prepare tier item ids"))?;
    let rows = stmt
        .query_map(params_from_iter(args.iter()), |row| row.get::<_, String>(0))
        .map_err(|err| map_sqlite_error(err, "query tier item ids"))?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|err| map_sqlite_error(err, "scan tier item id"))?);
    }
    Ok(out)
}

fn tier_where(tier: &RetentionTier) -> (String, Vec<SqlValue>) {
    let cutoff_time = SystemTime::now()
        .checked_sub(Duration::from_secs(
            tier.older_than_days.max(0) as u64 * 86_400,
        ))
        .unwrap_or(UNIX_EPOCH);
    let cutoff = format_rfc3339_utc(cutoff_time);
    let mut parts = vec!["datetime(i.created_at) < datetime(?)".to_string()];
    let mut args = vec![SqlValue::Text(cutoff)];
    if !tier.item_kinds.is_empty() {
        parts.push(format!(
            "i.kind in ({})",
            placeholders(tier.item_kinds.len())
        ));
        for kind in &tier.item_kinds {
            args.push(SqlValue::Text(kind.clone()));
        }
    }
    if !tier.source_kinds.is_empty() {
        parts.push(format!(
            "s.kind in ({})",
            placeholders(tier.source_kinds.len())
        ));
        for kind in &tier.source_kinds {
            args.push(SqlValue::Text(kind.clone()));
        }
    }
    (parts.join(" and "), args)
}

fn placeholders(n: usize) -> String {
    if n == 0 {
        return String::new();
    }
    let mut out = String::with_capacity(n * 2 - 1);
    for i in 0..n {
        if i > 0 {
            out.push(',');
        }
        out.push('?');
    }
    out
}

pub fn export_pruned_adapter_jsonl(
    conn: &Connection,
    ids: &[String],
    path: &Path,
) -> Result<i64, EvidenceError> {
    write_private_file_atomic_with(path, |file| {
        let mut gz = GzEncoder::new(file, Compression::default());
        let mut exported = 0i64;
        for id in ids {
            let raw: String = conn
                .query_row("select raw_json from items where id = ?1", [id], |row| {
                    row.get(0)
                })
                .map_err(|err| map_sqlite_error(err, "select raw_json for prune export"))?;
            let line = format!("{}\n", raw.trim_end_matches('\n'));
            gz.write_all(line.as_bytes()).map_err(|err| {
                EvidenceError::Archive(format!("write gzip export {}: {err}", path.display()))
            })?;
            exported += 1;
        }
        gz.finish().map_err(|err| {
            EvidenceError::Archive(format!("finish gzip export {}: {err}", path.display()))
        })?;
        Ok(exported)
    })
}

fn apply_prune_policy(
    conn: &mut Connection,
    ids: &[String],
    result: &mut PrunePolicySummary,
) -> Result<(), EvidenceError> {
    if ids.is_empty() {
        result.operations = vec![
            "export".to_string(),
            "delete".to_string(),
            "fts_optimize".to_string(),
            "wal_checkpoint".to_string(),
        ];
        return Ok(());
    }
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|err| map_sqlite_error(err, "begin prune policy tx"))?;
    tx.execute_batch(
        "create temporary table if not exists prune_policy_items(id text primary key);
         delete from prune_policy_items;",
    )
    .map_err(|err| map_sqlite_error(err, "create prune_policy_items"))?;
    {
        let mut stmt = tx
            .prepare("insert or ignore into prune_policy_items(id) values(?1)")
            .map_err(|err| map_sqlite_error(err, "prepare insert prune_policy_items"))?;
        for id in ids {
            stmt.execute([id])
                .map_err(|err| map_sqlite_error(err, "insert prune_policy_items"))?;
        }
    }
    result.deleted_tags = exec_rows(
        &tx,
        "delete from item_tags where item_id in (select id from prune_policy_items)",
    )?;
    result.deleted_metadata = exec_rows(
        &tx,
        "delete from item_metadata where item_id in (select id from prune_policy_items)",
    )?;
    result.deleted_events = exec_rows(
        &tx,
        "delete from events where item_id in (select id from prune_policy_items)",
    )?;
    result.deleted_artifacts = exec_rows(
        &tx,
        "delete from artifacts where item_id in (select id from prune_policy_items)",
    )?;
    result.deleted_fts_rows = exec_rows(
        &tx,
        "delete from item_fts where item_id in (select id from prune_policy_items)",
    )?;
    result.deleted_relations = exec_rows(
        &tx,
        "delete from relations where source_item_id in (select id from prune_policy_items)",
    )?;
    result.tombstoned_relations = exec_rows(
        &tx,
        "update relations set target_item_id = null where target_item_id in (select id from prune_policy_items)",
    )?;
    result.deleted_items = exec_rows(
        &tx,
        "delete from items where id in (select id from prune_policy_items)",
    )?;
    let _ = tx.execute("insert into item_fts(item_fts) values('optimize')", []);
    tx.commit()
        .map_err(|err| map_sqlite_error(err, "commit prune policy tx"))?;
    result.operations = vec![
        "export".to_string(),
        "delete".to_string(),
        "fts_optimize".to_string(),
        "wal_checkpoint".to_string(),
    ];
    Ok(())
}

fn exec_rows(tx: &Transaction<'_>, sql: &str) -> Result<i64, EvidenceError> {
    tx.execute(sql, [])
        .map(|n| n as i64)
        .map_err(|err| map_sqlite_error(err, sql))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_date_time_matches_go() {
        assert_eq!(
            normalize_date_time("2026-06-03").unwrap(),
            "2026-06-03T00:00:00Z"
        );
        assert_eq!(
            normalize_date_time("2026-06-03T12:30:00+02:00").unwrap(),
            "2026-06-03T10:30:00Z"
        );
        assert_eq!(
            normalize_date_time("2026-06-03T12:30:00.123000Z").unwrap(),
            "2026-06-03T12:30:00.123Z"
        );
        assert!(normalize_date_time("2026-02-29").is_err());
        assert!(normalize_date_time("2024-02-29").is_ok());
        assert!(normalize_date_time("not-a-date").is_err());
    }
}
