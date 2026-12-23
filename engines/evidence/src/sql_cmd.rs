use std::collections::BTreeMap;
use std::io::Write;
use std::sync::OnceLock;

use regex::Regex;
use rusqlite::Connection;
use rusqlite::types::ValueRef;
use serde_json::{Number, Value};

use crate::EvidenceError;

fn blocked_sql_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(insert|update|delete|drop|alter|attach|detach|replace|create|vacuum|reindex|analyze)\b",
        )
        .expect("valid blocked SQL regex")
    })
}

fn safe_pragma_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)^pragma\s+(user_version|table_info|index_list|index_info|foreign_key_check|integrity_check|quick_check)\b",
        )
        .expect("valid safe PRAGMA regex")
    })
}

/// Port of Go `validateReadOnlySQL`.
pub fn validate_read_only_sql(query: &str) -> Result<(), EvidenceError> {
    let trimmed = query.trim_end_matches(';').trim();
    let lower = trimmed.to_lowercase();
    if trimmed.contains(';') {
        return Err(EvidenceError::InvalidInput(
            "multiple statements are not allowed".to_string(),
        ));
    }
    let allowed =
        lower.starts_with("select ") || lower.starts_with("with ") || lower.starts_with("pragma ");
    if !allowed {
        return Err(EvidenceError::InvalidInput(
            "only SELECT, WITH, and safe PRAGMA statements are allowed".to_string(),
        ));
    }
    if blocked_sql_regex().is_match(&lower) {
        return Err(EvidenceError::InvalidInput(
            "mutation statements are not allowed".to_string(),
        ));
    }
    if lower.starts_with("pragma ") && !safe_pragma_regex().is_match(&lower) {
        return Err(EvidenceError::InvalidInput(
            "unsafe PRAGMA is not allowed".to_string(),
        ));
    }
    Ok(())
}

pub fn sqlite_value_to_json(val: ValueRef<'_>) -> Value {
    match val {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => Value::Number(Number::from(i)),
        ValueRef::Real(f) => {
            if f.is_finite()
                && f.fract() == 0.0
                && f >= (i64::MIN as f64)
                && f < (i64::MAX as f64)
                && (f as i64) as f64 == f
            {
                Value::Number(Number::from(f as i64))
            } else {
                Number::from_f64(f)
                    .map(Value::Number)
                    .unwrap_or(Value::Null)
            }
        }
        ValueRef::Text(bytes) => Value::String(String::from_utf8_lossy(bytes).into_owned()),
        ValueRef::Blob(bytes) => Value::String(String::from_utf8_lossy(bytes).into_owned()),
    }
}

pub fn execute_read_only_sql(
    conn: &Connection,
    query: &str,
) -> Result<Vec<BTreeMap<String, Value>>, EvidenceError> {
    validate_read_only_sql(query)?;
    conn.execute_batch("PRAGMA query_only = ON;")
        .map_err(|err| EvidenceError::Query(err.to_string()))?;

    let mut stmt = conn
        .prepare(query)
        .map_err(|err| EvidenceError::Query(err.to_string()))?;
    let col_names: Vec<String> = stmt
        .column_names()
        .into_iter()
        .map(str::to_string)
        .collect();
    let mut rows = stmt
        .query([])
        .map_err(|err| EvidenceError::Query(err.to_string()))?;

    let mut out = Vec::new();
    while let Some(row) = rows
        .next()
        .map_err(|err| EvidenceError::Query(err.to_string()))?
    {
        let mut map = BTreeMap::new();
        for (i, col) in col_names.iter().enumerate() {
            let val = row
                .get_ref(i)
                .map_err(|err| EvidenceError::Query(err.to_string()))?;
            map.insert(col.clone(), sqlite_value_to_json(val));
        }
        out.push(map);
    }
    Ok(out)
}

pub fn neutralize_csv_text(text: &str) -> String {
    match text.as_bytes().first() {
        Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r') => format!("'{text}"),
        _ => text.to_string(),
    }
}

pub fn csv_cell(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::String(s)) => neutralize_csv_text(s),
        Some(Value::Bool(b)) => neutralize_csv_text(if *b { "true" } else { "false" }),
        Some(other) => neutralize_csv_text(&other.to_string()),
    }
}

fn write_csv_record<W: Write>(w: &mut W, fields: &[String]) -> std::io::Result<()> {
    for (i, field) in fields.iter().enumerate() {
        if i > 0 {
            w.write_all(b",")?;
        }
        if field.contains([',', '"', '\n', '\r']) {
            w.write_all(b"\"")?;
            for ch in field.chars() {
                if ch == '"' {
                    w.write_all(b"\"\"")?;
                } else {
                    let mut buf = [0u8; 4];
                    w.write_all(ch.encode_utf8(&mut buf).as_bytes())?;
                }
            }
            w.write_all(b"\"")?;
        } else {
            w.write_all(field.as_bytes())?;
        }
    }
    w.write_all(b"\n")
}

/// Port of Go `writeCSV`: sorted column headers, CSV formula neutralization, RFC 4180 quoting.
pub fn write_csv<W: Write>(w: &mut W, rows: &[BTreeMap<String, Value>]) -> std::io::Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let cols: Vec<String> = rows[0].keys().cloned().collect();
    let headers: Vec<String> = cols.iter().map(|c| neutralize_csv_text(c)).collect();
    write_csv_record(w, &headers)?;
    for row in rows {
        let vals: Vec<String> = cols.iter().map(|c| csv_cell(row.get(c))).collect();
        write_csv_record(w, &vals)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_allowed_and_blocked_sql() {
        assert!(validate_read_only_sql("SELECT count(*) FROM items").is_ok());
        assert!(validate_read_only_sql("SELECT 1;").is_ok());
        assert!(validate_read_only_sql("WITH x AS (SELECT 1) SELECT * FROM x").is_ok());
        assert!(validate_read_only_sql("PRAGMA user_version").is_ok());
        assert!(validate_read_only_sql("PRAGMA table_info(items)").is_ok());

        assert!(validate_read_only_sql("SELECT 1; SELECT 2").is_err());
        assert!(validate_read_only_sql("DELETE FROM items").is_err());
        assert!(validate_read_only_sql("INSERT INTO items VALUES (1)").is_err());
        assert!(validate_read_only_sql("UPDATE items SET text = 'x'").is_err());
        assert!(validate_read_only_sql("DROP TABLE items").is_err());
        assert!(validate_read_only_sql("WITH d AS (DELETE FROM items) SELECT 1").is_err());
        assert!(validate_read_only_sql("PRAGMA writable_schema = ON").is_err());
        assert!(validate_read_only_sql("PRAGMA journal_mode = DELETE").is_err());
        assert!(validate_read_only_sql("ATTACH DATABASE 'x' AS y").is_err());
    }

    #[test]
    fn neutralizes_csv_formula_cells() {
        assert_eq!(neutralize_csv_text("=SUM(A1)"), "'=SUM(A1)");
        assert_eq!(neutralize_csv_text("+1"), "'+1");
        assert_eq!(neutralize_csv_text("-1"), "'-1");
        assert_eq!(neutralize_csv_text("@cmd"), "'@cmd");
        assert_eq!(neutralize_csv_text("plain"), "plain");
        assert_eq!(csv_cell(Some(&Value::Number(Number::from(-42)))), "-42");
    }

    #[test]
    fn preserves_2_pow_63_real_without_i64_saturation() {
        let two_pow_63 = 9_223_372_036_854_775_808.0_f64;
        let v = sqlite_value_to_json(ValueRef::Real(two_pow_63));
        assert_eq!(v.as_f64(), Some(two_pow_63));
        assert_ne!(v.as_i64(), Some(i64::MAX));
        assert_eq!(
            sqlite_value_to_json(ValueRef::Real(1.0)),
            Value::Number(Number::from(1))
        );
    }
}
