//! Native `GET /audit` handler matching `fleet_hub_audit_http.py` and `fleet_hub_audit.py`.
use super::{ColdReply, parse_qs_keep_blank};
use crate::{
    policy::{PyValue, parse_json},
    wire,
};
use rusqlite::{Connection, params};

const COUNT_MAX: i64 = 1_000_000;

const ACTIONS: &[&str] = &[
    "invite.create",
    "invite.redeem",
    "invite.redeem_refused",
    "invite.revoke",
    "member.remove",
    "grants.change",
    "key.publish",
    "key.rotate",
    "key.revoke",
    "hub.identity",
    "hub.migration",
    "statement.upload",
    "memory.read_stats",
    "memory.read_stats_refused",
];

const ID_FIELDS: &[&str] = &[
    "principal_id",
    "node_id",
    "invite_id",
    "hub_id",
    "key_id",
    "statement_id",
];

const ALL_DETAIL_FIELDS: &[&str] = &[
    "principal_id",
    "node_id",
    "invite_id",
    "hub_id",
    "key_id",
    "statement_id",
    "role",
    "grants",
    "count",
    "scope",
    "status",
];

/// Validate and serve `GET /audit` on a query-only connection.
/// Caller must already have verified the admin bearer token.
pub fn handle_get(conn: &Connection, query: Option<&str>) -> ColdReply {
    let (after_id, limit) = match parse_query(query.unwrap_or("")) {
        Ok(pair) => pair,
        Err(msg) => return ColdReply::error(400, &msg),
    };
    match page(conn, after_id, limit) {
        Ok(rows_json) => ColdReply::new(200, wire::object(&[("audit", rows_json)])),
        Err(PageError::Invalid(msg)) => ColdReply::error(400, &msg),
        Err(PageError::Db) => ColdReply::error(500, "hub database error"),
    }
}

enum PageError {
    Invalid(String),
    Db,
}

fn parse_query(query: &str) -> Result<(i64, i64), String> {
    let params = parse_qs_keep_blank(query);
    let mut after_raw: Option<String> = None;
    let mut limit_raw: Option<String> = None;
    for (k, values) in params {
        if values.len() != 1 {
            return Err("invalid audit query".into());
        }
        match k.as_str() {
            "after_id" => after_raw = Some(values.into_iter().next().unwrap()),
            "limit" => limit_raw = Some(values.into_iter().next().unwrap()),
            _ => return Err("invalid audit query".into()),
        }
    }
    let after_parsed = match after_raw {
        Some(raw) => match parse_py_int(&raw) {
            ParsedInt::Invalid => {
                return Err(format!(
                    "invalid literal for int() with base 10: {}",
                    py_repr(&raw)
                ));
            }
            other => other,
        },
        None => ParsedInt::Value(0),
    };
    let limit_parsed = match limit_raw {
        Some(raw) => match parse_py_int(&raw) {
            ParsedInt::Invalid => {
                return Err(format!(
                    "invalid literal for int() with base 10: {}",
                    py_repr(&raw)
                ));
            }
            other => other,
        },
        None => ParsedInt::Value(100),
    };
    let after_id = match after_parsed {
        ParsedInt::Value(v) if v >= 0 => v,
        _ => return Err("invalid audit cursor".into()),
    };
    let limit = match limit_parsed {
        ParsedInt::Value(v) if (1..=500).contains(&v) => v,
        _ => return Err("invalid audit page limit".into()),
    };
    Ok((after_id, limit))
}

fn py_repr(s: &str) -> String {
    let use_double = s.contains('\'') && !s.contains('"');
    let quote = if use_double { '"' } else { '\'' };
    let mut out = String::with_capacity(s.len() + 2);
    out.push(quote);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if crate::memory::text::is_printable(c) => out.push(c),
            c => {
                let cp = c as u32;
                if cp <= 0xff {
                    out.push_str(&format!("\\x{cp:02x}"));
                } else if cp <= 0xffff {
                    out.push_str(&format!("\\u{cp:04x}"));
                } else {
                    out.push_str(&format!("\\U{cp:08x}"));
                }
            }
        }
    }
    out.push(quote);
    out
}

#[derive(Debug, PartialEq, Eq)]
enum ParsedInt {
    Value(i64),
    Overflow(bool),
    Invalid,
}

fn parse_py_int(raw: &str) -> ParsedInt {
    let trimmed = wire::py_trim(raw);
    if trimmed.is_empty() {
        return ParsedInt::Invalid;
    }
    let (negative, digits) = if let Some(rest) = trimmed.strip_prefix('+') {
        (false, rest)
    } else if let Some(rest) = trimmed.strip_prefix('-') {
        (true, rest)
    } else {
        (false, trimmed)
    };
    if digits.is_empty() {
        return ParsedInt::Invalid;
    }
    let mut cleaned = String::with_capacity(digits.len() + 1);
    if negative {
        cleaned.push('-');
    }
    let mut prev_digit = false;
    for ch in digits.chars() {
        if ch == '_' {
            if !prev_digit {
                return ParsedInt::Invalid;
            }
            prev_digit = false;
            continue;
        }
        let Some(d) = decimal_digit(ch) else {
            return ParsedInt::Invalid;
        };
        cleaned.push(char::from(b'0' + d));
        prev_digit = true;
    }
    if !prev_digit {
        return ParsedInt::Invalid;
    }
    match cleaned.parse::<i64>() {
        Ok(v) => ParsedInt::Value(v),
        Err(_) => ParsedInt::Overflow(negative),
    }
}

fn decimal_digit(c: char) -> Option<u8> {
    if c.is_ascii_digit() {
        return Some(c as u8 - b'0');
    }
    let cp = c as u32;
    for (start, end) in [
        (0x0660, 0x0669),
        (0x06F0, 0x06F9),
        (0x0966, 0x096F),
        (0x0E50, 0x0E59),
        (0xFF10, 0xFF19),
    ] {
        if (start..=end).contains(&cp) {
            return Some((cp - start) as u8);
        }
    }
    None
}

fn page(conn: &Connection, after_id: i64, limit: i64) -> Result<String, PageError> {
    let mut stmt = conn
        .prepare(
            "SELECT id,at,actor,action,subject,detail FROM fleet_audit_log WHERE id>? ORDER BY id ASC LIMIT ?",
        )
        .map_err(|_| PageError::Db)?;
    let mut rows = stmt
        .query(params![after_id, limit])
        .map_err(|_| PageError::Db)?;
    let mut items = Vec::new();
    while let Some(row) = rows.next().map_err(|_| PageError::Db)? {
        let id: i64 = row.get(0).map_err(|_| PageError::Db)?;
        let at: String = row.get(1).map_err(|_| PageError::Db)?;
        let actor: String = row.get(2).map_err(|_| PageError::Db)?;
        let action: String = row.get(3).map_err(|_| PageError::Db)?;
        let subject: String = row.get(4).map_err(|_| PageError::Db)?;
        let detail_raw: String = row.get(5).map_err(|_| PageError::Db)?;

        validate_identifier(&actor, true, true).map_err(PageError::Invalid)?;
        validate_action(&action).map_err(PageError::Invalid)?;
        validate_identifier(&subject, true, true).map_err(PageError::Invalid)?;
        let detail_val = parse_json(&detail_raw)
            .map_err(|_| PageError::Invalid("invalid audit detail".into()))?;
        let detail = validate_detail(&detail_val).map_err(PageError::Invalid)?;

        items.push(wire::object(&[
            ("id", id.to_string()),
            ("at", wire::quote(&at)),
            ("actor", wire::quote(&actor)),
            ("action", wire::quote(&action)),
            ("subject", wire::quote(&subject)),
            ("detail", detail.to_json()),
        ]));
    }
    Ok(wire::array(items))
}

fn validate_action(value: &str) -> Result<(), String> {
    if ACTIONS.contains(&value) {
        Ok(())
    } else {
        Err("invalid audit action".into())
    }
}

fn has_opaque_run(s: &str) -> bool {
    let mut run = 0usize;
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
            run += 1;
            if run >= 32 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

fn is_plain_identifier(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_agent_identifier(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("agent:") else {
        return false;
    };
    let bytes = rest.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes[0].is_ascii_lowercase()
        && bytes.iter().all(|&b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

fn validate_identifier(value: &str, principal: bool, identity: bool) -> Result<(), String> {
    if value == "unknown" || value.len() > 128 || (!identity && has_opaque_run(value)) {
        return Err("invalid audit identifier".into());
    }
    let ok = if principal && value.starts_with("agent:") {
        is_agent_identifier(value)
    } else {
        is_plain_identifier(value)
    };
    if ok {
        Ok(())
    } else {
        Err("invalid audit identifier".into())
    }
}

fn is_named_scope(s: &str) -> bool {
    let rest = if let Some(r) = s.strip_prefix("repo:") {
        r
    } else if let Some(r) = s.strip_prefix("collection:") {
        r
    } else {
        return false;
    };
    let bytes = rest.as_bytes();
    if bytes.is_empty() || bytes.len() > 200 {
        return false;
    }
    // Python regex: [!#-)+-\[\]-~]{1,200}
    // Printable ASCII 0x21..=0x7E excluding '"' (0x22), '*' (0x2A), '\\' (0x5C)
    bytes
        .iter()
        .all(|&b| (0x21..=0x7e).contains(&b) && b != b'"' && b != b'*' && b != b'\\')
}

fn validate_scope(value: &str) -> Result<(), String> {
    let valid = value == "fleet"
        || is_named_scope(value)
        || value.strip_prefix("principal:").is_some_and(|owner| {
            owner == "hub:admin" || is_agent_identifier(owner) || is_plain_identifier(owner)
        });
    if valid {
        Ok(())
    } else {
        Err("invalid audit scope".into())
    }
}

fn validate_detail(raw: &PyValue) -> Result<PyValue, String> {
    let Some(entries) = raw.as_object() else {
        return Err("invalid audit detail fields".into());
    };
    for (k, _) in entries {
        if !ALL_DETAIL_FIELDS.contains(&k.as_str()) {
            return Err("invalid audit detail fields".into());
        }
    }
    for (field, value) in entries {
        if ID_FIELDS.contains(&field.as_str()) {
            let Some(s) = value.as_str() else {
                return Err("invalid audit identifier".into());
            };
            validate_identifier(
                s,
                field == "principal_id",
                field == "principal_id" || field == "node_id",
            )?;
        } else if field == "role" {
            let Some(s) = value.as_str() else {
                return Err("invalid audit role".into());
            };
            if s != "agent" && s != "teammate" {
                return Err("invalid audit role".into());
            }
        } else if field == "count" {
            let n = match value {
                PyValue::Int(n) => *n,
                PyValue::UInt(n) => {
                    i64::try_from(*n).map_err(|_| "invalid audit count".to_string())?
                }
                _ => return Err("invalid audit count".into()),
            };
            if !(0..=COUNT_MAX).contains(&n) {
                return Err("invalid audit count".into());
            }
        } else if field == "scope" {
            let Some(s) = value.as_str() else {
                return Err("invalid audit scope".into());
            };
            validate_scope(s)?;
        } else if field == "status" {
            let n = match value {
                PyValue::Int(n) => *n,
                PyValue::UInt(n) => {
                    i64::try_from(*n).map_err(|_| "invalid audit status".to_string())?
                }
                _ => return Err("invalid audit status".into()),
            };
            if !(100..=599).contains(&n) {
                return Err("invalid audit status".into());
            }
        } else if field == "grants" {
            let Some(items) = value.as_array() else {
                return Err("invalid audit grants".into());
            };
            if items.len() > 64 {
                return Err("invalid audit grants".into());
            }
            for item in items {
                let Some(pattern) = item.as_str() else {
                    return Err("invalid audit grant pattern".into());
                };
                if !matches!(pattern, "*" | "node:*" | "agent:*") {
                    validate_identifier(pattern, true, true)?;
                }
            }
        }
    }
    Ok(raw.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE fleet_audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
                subject TEXT NOT NULL, detail TEXT NOT NULL
            );",
        )
        .unwrap();
        conn
    }

    #[test]
    fn empty_and_paginated_audit_log() {
        let conn = setup_db();
        let empty = handle_get(&conn, None);
        assert_eq!(empty.status, 200);
        assert_eq!(empty.body, r#"{"audit": []}"#);

        conn.execute(
            "INSERT INTO fleet_audit_log(at,actor,action,subject,detail) VALUES(?1,?2,?3,?4,?5)",
            params![
                "2026-01-01T00:00:00+00:00",
                "admin",
                "memory.read_stats",
                "agent:alpha",
                r#"{"count":3,"scope":"fleet"}"#
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO fleet_audit_log(at,actor,action,subject,detail) VALUES(?1,?2,?3,?4,?5)",
            params![
                "2026-01-01T00:01:00+00:00",
                "admin",
                "grants.change",
                "node-1",
                r#"{"grants":["*","agent:alpha"],"role":"agent"}"#
            ],
        )
        .unwrap();

        let p1 = handle_get(&conn, Some("after_id=0&limit=1"));
        assert_eq!(p1.status, 200, "p1 body: {}", p1.body);
        assert!(p1.body.contains(r#""id": 1"#));
        assert!(!p1.body.contains(r#""id": 2"#));

        let p2 = handle_get(&conn, Some("after_id=1&limit=10"));
        assert_eq!(p2.status, 200);
        assert!(!p2.body.contains(r#""id": 1"#));
        assert!(p2.body.contains(r#""id": 2"#));
    }

    #[test]
    fn rejects_invalid_query_and_bounds() {
        let conn = setup_db();
        assert_eq!(handle_get(&conn, Some("foo=1")).status, 400);
        assert_eq!(handle_get(&conn, Some("limit=1&limit=2")).status, 400);
        assert_eq!(handle_get(&conn, Some("limit=0")).status, 400);
        assert_eq!(handle_get(&conn, Some("limit=501")).status, 400);
        assert_eq!(handle_get(&conn, Some("after_id=-1")).status, 400);
        assert_eq!(handle_get(&conn, Some("after_id=abc")).status, 400);
        assert_eq!(handle_get(&conn, Some("after_id=1__0")).status, 400);
        assert_eq!(handle_get(&conn, Some("after_id=_1")).status, 400);
        assert_eq!(handle_get(&conn, Some("after_id=1_")).status, 400);
        assert_eq!(
            handle_get(&conn, Some("after_id=1_000&limit=１")).status,
            200
        );
        assert_eq!(parse_py_int("١_٥"), ParsedInt::Value(15));
        let ov_after = handle_get(&conn, Some("after_id=999999999999999999999999999999"));
        assert_eq!(ov_after.status, 400);
        assert!(ov_after.body.contains("invalid audit cursor"));
        let ov_limit = handle_get(&conn, Some("limit=999999999999999999999999999999"));
        assert_eq!(ov_limit.status, 400);
        assert!(ov_limit.body.contains("invalid audit page limit"));
        let neg_and_ov = handle_get(
            &conn,
            Some("after_id=-1&limit=999999999999999999999999999999"),
        );
        assert_eq!(neg_and_ov.status, 400);
        assert!(neg_and_ov.body.contains("invalid audit cursor"));
    }
}
