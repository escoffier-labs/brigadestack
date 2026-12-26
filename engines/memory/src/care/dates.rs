//! Date metadata shared by memory-care scans, plans, backfill, and repairs
//! (`memory_care_dates.py`).

use crate::config::MemoryCareConfig;
use crate::frontmatter::Frontmatter;
use crate::pytext::py_trim;
use crate::pytime::{civil_from_days, days_from_civil, now_seconds, parse_card_date};
use serde_json::{Map, Value, json};

pub const LEGACY_REVIEW_DATE_KEYS: [&str; 3] = ["last_reviewed", "last_reviewed_at", "reviewed_at"];
pub const REVIEW_DATE_KEYS: [&str; 4] = [
    "last_reviewed",
    "last_reviewed_at",
    "reviewed_at",
    "last_verified",
];
pub const FRESHNESS_KEYS: [&str; 4] = ["fresh_until", "expires_at", "expires", "freshness_until"];
pub const FRESHNESS_DERIVATION: &str = "last_reviewed+stale_after_days";
pub const CREATED_ONLY_DERIVATION: &str = "created+created_only_fresh_days";

/// Minimum representable Python `datetime.date`: `0001-01-01`.
fn min_py_date_days() -> i64 {
    days_from_civil(1, 1, 1)
}

/// Maximum representable Python `datetime.date`: `9999-12-31`.
fn max_py_date_days() -> i64 {
    days_from_civil(9999, 12, 31)
}

/// Today's UTC date as days since 1970-01-01.
pub fn today_utc_days() -> i64 {
    (now_seconds().floor() as i64).div_euclid(86_400)
}

/// Format days since 1970-01-01 as `YYYY-MM-DD`.
pub fn format_iso_date(days: i64) -> String {
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Parse an ISO date or timestamp date prefix (`memory_care_dates._parse_date`).
pub fn parse_date(value: &str) -> Option<i64> {
    parse_card_date(value)
}

/// Look up the first non-empty string value in `Frontmatter` for any of `keys`.
pub fn frontmatter_str<'a>(meta: &'a Frontmatter, keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some(s) = meta.str(key) {
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    None
}

/// Look up the first non-empty string value in a string map for any of `keys`.
pub fn map_str<'a>(
    meta: &'a std::collections::BTreeMap<String, String>,
    keys: &[&str],
) -> Option<&'a str> {
    for key in keys {
        if let Some(s) = meta.get(*key) {
            if !s.is_empty() {
                return Some(s.as_str());
            }
        }
    }
    None
}

/// Derive `fresh_until` from `reviewed + stale_after_days`, or `None` if outside Python's `date` range.
pub fn derived_fresh_until(reviewed_days: i64, stale_after_days: i64) -> Option<String> {
    let target = reviewed_days.checked_add(stale_after_days)?;
    if target < min_py_date_days() || target > max_py_date_days() {
        return None;
    }
    Some(format_iso_date(target))
}

/// First valid review date in `meta`.
pub fn first_review_date(meta: &Frontmatter) -> Option<i64> {
    REVIEW_DATE_KEYS
        .iter()
        .find_map(|key| meta.str(key).and_then(parse_date))
}

/// First valid review date in a lowercased plain frontmatter map.
pub fn first_review_date_map(meta: &std::collections::BTreeMap<String, String>) -> Option<i64> {
    REVIEW_DATE_KEYS
        .iter()
        .find_map(|key| meta.get(*key).and_then(|v| parse_date(v)))
}

/// Whether any review date key is present and non-blank but does not parse as a date.
pub fn has_malformed_review_date(meta: &Frontmatter) -> bool {
    for key in REVIEW_DATE_KEYS {
        let Some(val) = meta.get(key) else {
            continue;
        };
        match val {
            crate::frontmatter::Value::Str(s) => {
                if !py_trim(s).is_empty() && parse_date(s).is_none() {
                    return true;
                }
            }
            crate::frontmatter::Value::Lit(crate::frontmatter::Lit::Str(s)) => {
                if !py_trim(&s.text).is_empty() && parse_date(&s.text).is_none() {
                    return true;
                }
            }
            crate::frontmatter::Value::Lit(crate::frontmatter::Lit::None) => {}
            _ => return true,
        }
    }
    false
}

/// Whether any review date key in a lowercased plain frontmatter map is non-blank and unparseable.
pub fn has_malformed_review_date_map(meta: &std::collections::BTreeMap<String, String>) -> bool {
    for key in REVIEW_DATE_KEYS {
        if let Some(val) = meta.get(key) {
            if !py_trim(val).is_empty() && parse_date(val).is_none() {
                return true;
            }
        }
    }
    false
}

/// Derive `(fresh_until, derivation_source)` from `meta` and `config`.
pub fn derive_freshness(
    meta: &Frontmatter,
    config: &MemoryCareConfig,
    fallback_reviewed: Option<i64>,
    strict: bool,
) -> (Option<String>, Option<&'static str>) {
    if strict && has_malformed_review_date(meta) {
        return (None, None);
    }
    if let Some(reviewed) = first_review_date(meta) {
        return (
            derived_fresh_until(reviewed, config.stale_after_days),
            Some(FRESHNESS_DERIVATION),
        );
    }
    if let Some(created) = meta.str("created").and_then(parse_date) {
        let fresh = derived_fresh_until(created, config.created_only_fresh_days);
        if fresh.is_some() || fallback_reviewed.is_none() {
            return (fresh, Some(CREATED_ONLY_DERIVATION));
        }
    }
    if let Some(fallback) = fallback_reviewed {
        return (
            derived_fresh_until(fallback, config.stale_after_days),
            Some(FRESHNESS_DERIVATION),
        );
    }
    (None, None)
}

/// Same as `derive_freshness` for a lowercased plain frontmatter map.
pub fn derive_freshness_map(
    meta: &std::collections::BTreeMap<String, String>,
    config: &MemoryCareConfig,
    fallback_reviewed: Option<i64>,
    strict: bool,
) -> (Option<String>, Option<&'static str>) {
    if strict && has_malformed_review_date_map(meta) {
        return (None, None);
    }
    if let Some(reviewed) = first_review_date_map(meta) {
        return (
            derived_fresh_until(reviewed, config.stale_after_days),
            Some(FRESHNESS_DERIVATION),
        );
    }
    if let Some(created) = meta.get("created").and_then(|s| parse_date(s)) {
        let fresh = derived_fresh_until(created, config.created_only_fresh_days);
        if fresh.is_some() || fallback_reviewed.is_none() {
            return (fresh, Some(CREATED_ONLY_DERIVATION));
        }
    }
    if let Some(fallback) = fallback_reviewed {
        return (
            derived_fresh_until(fallback, config.stale_after_days),
            Some(FRESHNESS_DERIVATION),
        );
    }
    (None, None)
}

/// Blocker reason when `fresh_until` could not be derived.
pub fn freshness_blocker(fresh: Option<&str>, source: Option<&str>) -> Option<&'static str> {
    if fresh.is_some() {
        return None;
    }
    Some(if source.is_none() {
        "requires-operator-freshness-date"
    } else {
        "freshness-date-not-representable"
    })
}

/// Group past-due freshness rows into `recorded_or_reviewed` and `created_only`.
pub fn past_due_freshness(rows: &[Value], today_days: i64) -> Value {
    let scan_date = format_iso_date(today_days);
    let mut recorded_or_reviewed: Vec<Value> = Vec::new();
    let mut created_only: Vec<Value> = Vec::new();
    for row in rows {
        let due = row
            .get("fresh_until")
            .and_then(Value::as_str)
            .or_else(|| row.get("derived_fresh_until").and_then(Value::as_str));
        let Some(due) = due else {
            continue;
        };
        if due >= scan_date.as_str() {
            continue;
        }
        let source = row
            .get("freshness_derivation")
            .and_then(Value::as_str)
            .unwrap_or("recorded");
        let file = row.get("file").and_then(Value::as_str).unwrap_or("");
        let entry = json!({
            "file": file,
            "fresh_until": due,
            "source": source,
        });
        if source == CREATED_ONLY_DERIVATION {
            created_only.push(entry);
        } else {
            recorded_or_reviewed.push(entry);
        }
    }
    let mut map = Map::new();
    map.insert("created_only".into(), Value::Array(created_only));
    map.insert(
        "recorded_or_reviewed".into(),
        Value::Array(recorded_or_reviewed),
    );
    Value::Object(map)
}
