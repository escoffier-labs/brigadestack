//! Native `GET /preference` and `PUT /preference` handlers matching
//! `fleet_hub_api_http.py`, `fleet_hub_preference.py`, and `run_preference.py`.
use super::ColdReply;
use crate::{
    policy::{PyValue, parse_json},
    wire,
    writer::{ApplyError, Command, WriteTx},
};
use rusqlite::{Connection, types::Value};
use serde_json::json;

const ROLE_FIELDS: [&str; 6] = [
    "impl",
    "review",
    "orchestrator",
    "research",
    "security",
    "scout",
];
const ALLOWED_FIELDS: [&str; 7] = [
    "impl",
    "review",
    "orchestrator",
    "research",
    "security",
    "scout",
    "notes",
];
const AUTHORITY_OWNED_MESSAGE: &str =
    "authority_owned: fleet policy owns model roster and run preference writes after migration";

fn is_activated_conn(conn: &Connection) -> Result<bool, rusqlite::Error> {
    let exists: Option<i64> = match conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='fleet_policy_migration'",
        [],
        |r| r.get(0),
    ) {
        Ok(v) => Some(v),
        Err(rusqlite::Error::QueryReturnedNoRows) => None,
        Err(e) => return Err(e),
    };
    if exists.is_none() {
        return Ok(false);
    }
    let activated: Option<i64> = match conn.query_row(
        "SELECT activated FROM fleet_policy_migration WHERE singleton=1",
        [],
        |r| r.get(0),
    ) {
        Ok(v) => Some(v),
        Err(rusqlite::Error::QueryReturnedNoRows) => None,
        Err(e) => return Err(e),
    };
    Ok(activated == Some(1))
}

fn is_activated_tx(tx: &dyn WriteTx) -> Result<bool, rusqlite::Error> {
    let exists = tx.query(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='fleet_policy_migration'",
        &[],
    )?;
    if exists.is_empty() {
        return Ok(false);
    }
    let rows = tx.query(
        "SELECT activated FROM fleet_policy_migration WHERE singleton=1",
        &[],
    )?;
    Ok(matches!(
        rows.first().and_then(|r| r.first()),
        Some(Value::Integer(1))
    ))
}

/// Serve `GET /preference` on a query-only connection.
/// Caller must already have been authenticated as admin or active node.
pub fn handle_get(conn: &Connection) -> ColdReply {
    let activated = match is_activated_conn(conn) {
        Ok(v) => v,
        Err(_) => return ColdReply::error(500, "hub database error"),
    };
    let fields = if activated {
        match projected_run_preference(conn) {
            Ok(f) => f,
            Err(_) => return ColdReply::error(500, "hub database error"),
        }
    } else {
        match raw_run_preference(conn) {
            Ok(f) => f,
            Err(_) => return ColdReply::error(500, "hub database error"),
        }
    };
    ColdReply::new(200, preference_payload(&fields))
}

fn raw_run_preference(conn: &Connection) -> Result<[Option<String>; 7], rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT impl, review, orchestrator, research, security, scout, notes FROM run_preference WHERE id = 1",
    )?;
    let mut rows = stmt.query([])?;
    if let Some(row) = rows.next()? {
        Ok([
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
            row.get(5)?,
            row.get(6)?,
        ])
    } else {
        Ok(Default::default())
    }
}

fn projected_run_preference(conn: &Connection) -> Result<[Option<String>; 7], String> {
    let current_rev: i64 = conn
        .query_row(
            "SELECT current_revision FROM fleet_policy_meta WHERE singleton=1",
            [],
            |r| r.get::<_, Option<i64>>(0),
        )
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "fleet policy revision metadata is missing".to_string())?;
    let doc_raw: String = conn
        .query_row(
            "SELECT document FROM fleet_policy_revisions WHERE revision=?1",
            [current_rev],
            |r| r.get(0),
        )
        .map_err(|e| e.to_string())?;
    let doc = parse_json(&doc_raw)?;
    let roles = doc
        .get("defaults")
        .and_then(|d| d.get("roles"))
        .and_then(PyValue::as_object);
    let mut out: [Option<String>; 7] = Default::default();
    if let Some(entries) = roles {
        let lookup = |name: &str| -> Option<String> {
            entries
                .iter()
                .find(|(k, _)| k == name)
                .and_then(|(_, v)| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        };
        for (i, field) in ROLE_FIELDS.iter().enumerate() {
            out[i] = if *field == "orchestrator" {
                lookup("orchestrator").or_else(|| lookup("chef"))
            } else {
                lookup(field)
            };
        }
    }
    Ok(out)
}

fn preference_payload(fields: &[Option<String>; 7]) -> String {
    let mut pairs: Vec<(&str, String)> = Vec::new();
    for (name, val) in ALLOWED_FIELDS.iter().zip(fields.iter()) {
        if let Some(s) = val {
            // Frozen v1 wire spelling (`fleet_hub._v1_preference`): storage uses
            // `orchestrator`, wire JSON emits `chef`.
            let wire_name = if *name == "orchestrator" {
                "chef"
            } else {
                *name
            };
            pairs.push((wire_name, wire::quote(s)));
        }
    }
    wire::object(&[("preference", wire::object(&pairs))])
}

fn has_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    for needle in [
        "token",
        "secret",
        "password",
        "passwd",
        "apikey",
        "api_key",
        "api-key",
        "credential",
        "env",
        "path",
        "home",
    ] {
        if lower.contains(needle) {
            return true;
        }
    }
    false
}

fn has_secret_value(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    for needle in [
        "keepass://",
        "/home/",
        "/users/",
        "/run/user/",
        "cursor_api_key",
        "brigade_fleet_",
    ] {
        if lower.contains(needle) {
            return true;
        }
    }
    // BEGIN [A-Z ]+PRIVATE KEY (case-insensitive)
    if let Some(idx) = lower.find("begin ") {
        let rest = &lower[idx + 6..];
        if let Some(pk) = rest.find("private key") {
            let mid = &rest[..pk];
            if !mid.is_empty() && mid.bytes().all(|b| b.is_ascii_lowercase() || b == b' ') {
                return true;
            }
        }
    }
    false
}

fn is_valid_seat_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Parse and validate a `PUT /preference` body matching `run_preference.parse_preference`.
pub fn parse_put_body(body: &[u8]) -> Result<[Option<String>; 7], String> {
    if body.is_empty() {
        return Err("missing body".to_string());
    }
    let raw_str = std::str::from_utf8(body).map_err(|_| "body is not valid JSON".to_string())?;
    let parsed = parse_json(raw_str).map_err(|_| "body is not valid JSON".to_string())?;
    crate::cold::check_decoded_json_bounds(&parsed)?;
    if matches!(parsed, PyValue::Null) {
        return Err("body must be a JSON object or array".to_string());
    }
    let target = match parsed.as_object() {
        Some(entries) => match entries.iter().rfind(|(k, _)| k == "preference") {
            Some((_, v)) => v,
            None => &parsed,
        },
        None => &parsed,
    };
    parse_preference(target)
}

fn parse_preference(raw: &PyValue) -> Result<[Option<String>; 7], String> {
    if matches!(raw, PyValue::Null) {
        return Ok(Default::default());
    }
    let Some(entries) = raw.as_object() else {
        return Err("preference must be a JSON/TOML object".into());
    };
    let mut normalized: Vec<(String, &PyValue)> = Vec::with_capacity(entries.len());
    let mut chef_val: Option<&PyValue> = None;
    let mut has_orchestrator = false;
    for (k, v) in entries {
        if k == "chef" {
            chef_val = Some(v);
        } else {
            if k == "orchestrator" {
                has_orchestrator = true;
            }
            normalized.push((k.clone(), v));
        }
    }
    if !has_orchestrator {
        if let Some(v) = chef_val {
            if !matches!(v, PyValue::Null) {
                normalized.push(("orchestrator".into(), v));
            }
        }
    }
    for (k, _) in &normalized {
        if has_secret_key(k) {
            return Err("preference must not carry secret or path fields".into());
        }
    }
    for (k, _) in &normalized {
        if !ALLOWED_FIELDS.contains(&k.as_str()) {
            return Err(format!("unknown preference field: {k}"));
        }
    }
    let mut out: [Option<String>; 7] = Default::default();
    for (i, field) in ALLOWED_FIELDS.iter().enumerate() {
        let Some((_, value)) = normalized.iter().rfind(|(k, _)| k == field) else {
            continue;
        };
        if matches!(value, PyValue::Null) {
            continue;
        }
        if let Some("") = value.as_str() {
            continue;
        }
        let Some(s) = value.as_str() else {
            return Err(format!("preference field '{field}' must be a string"));
        };
        let trimmed = wire::py_trim(s);
        if trimmed.is_empty() {
            return Err(format!("preference field '{field}' must be a string"));
        }
        if has_secret_value(trimmed) {
            return Err("preference must not contain tokens, env values, or home paths".into());
        }
        if *field != "notes" && !is_valid_seat_name(trimmed) {
            return Err(format!(
                "preference field '{field}' must be a roster seat name"
            ));
        }
        if *field == "notes" && trimmed.chars().count() > 240 {
            return Err("preference notes must be at most 240 characters".into());
        }
        out[i] = Some(trimmed.to_owned());
    }
    Ok(out)
}

/// Shared-writer command for `PUT /preference`.
pub struct PutPreferenceCommand {
    pub fields: [Option<String>; 7],
    pub clock: Option<String>,
}

impl Command for PutPreferenceCommand {
    fn apply(&self, tx: &dyn WriteTx) -> Result<serde_json::Value, ApplyError> {
        if is_activated_tx(tx)? {
            return Err(ApplyError::Refused(json!({
                "status": 400,
                "body": ColdReply::error(400, AUTHORITY_OWNED_MESSAGE).body,
            })));
        }
        let now = wire::now(self.clock.as_deref());
        let opt_val = |o: &Option<String>| match o {
            Some(s) => Value::Text(s.clone()),
            None => Value::Null,
        };
        tx.execute(
            "INSERT INTO run_preference (id, impl, review, orchestrator, research, security, scout, notes, updated_at, updated_by) \
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
             ON CONFLICT(id) DO UPDATE SET \
               impl=excluded.impl, review=excluded.review, orchestrator=excluded.orchestrator, \
               research=excluded.research, security=excluded.security, scout=excluded.scout, \
               notes=excluded.notes, updated_at=excluded.updated_at, updated_by=excluded.updated_by",
            &[
                opt_val(&self.fields[0]),
                opt_val(&self.fields[1]),
                opt_val(&self.fields[2]),
                opt_val(&self.fields[3]),
                opt_val(&self.fields[4]),
                opt_val(&self.fields[5]),
                opt_val(&self.fields[6]),
                Value::Text(now),
                Value::Text("admin".into()),
            ],
        )?;
        Ok(json!({
            "status": 200,
            "body": preference_payload(&self.fields),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_preference_validates_fields_and_rejects_secrets() {
        let ok =
            parse_put_body(br#"{"preference":{"impl":"seat-a","chef":"seat-b","notes":"ok"}}"#)
                .unwrap();
        assert_eq!(ok[0].as_deref(), Some("seat-a"));
        assert_eq!(ok[2].as_deref(), Some("seat-b"));
        assert_eq!(ok[6].as_deref(), Some("ok"));

        assert!(parse_put_body(br#"{"api_key":"x"}"#).is_err());
        let home_path_body = format!(r#"{{"notes":"/home/{}"}}"#, "user/x");
        assert!(parse_put_body(home_path_body.as_bytes()).is_err());
        assert!(parse_put_body(br#"{"impl":"bad seat!"}"#).is_err());
        assert!(parse_put_body(br#"{"unknown":"x"}"#).is_err());
        assert_eq!(
            parse_put_body(b"null").unwrap_err(),
            "body must be a JSON object or array"
        );
        assert_eq!(
            parse_put_body(br#"{"preference":null}"#).unwrap(),
            [None, None, None, None, None, None, None]
        );
        let dup = parse_put_body(br#"{"impl":"seat-a","impl":"seat-b"}"#).unwrap();
        assert_eq!(dup[0].as_deref(), Some("seat-b"));
        let dup_outer =
            parse_put_body(br#"{"preference":{"impl":"seat-a"},"preference":{"impl":"seat-c"}}"#)
                .unwrap();
        assert_eq!(dup_outer[0].as_deref(), Some("seat-c"));
        assert_eq!(parse_put_body(b"").unwrap_err(), "missing body");
        let oversize_pad = format!(
            r#"{{"preference":{{"impl":"seat-a"}},"pad":[{}]}}"#,
            vec!["0"; 1001].join(",")
        );
        assert_eq!(
            parse_put_body(oversize_pad.as_bytes()).unwrap_err(),
            "JSON container exceeds 1000 items"
        );
    }

    #[test]
    fn projected_preference_uses_policy_meta_current_revision() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE fleet_policy_migration (singleton INTEGER PRIMARY KEY, activated INTEGER NOT NULL);
             CREATE TABLE fleet_policy_meta (singleton INTEGER PRIMARY KEY, current_revision INTEGER);
             CREATE TABLE fleet_policy_revisions (revision INTEGER PRIMARY KEY, document TEXT NOT NULL);
             INSERT INTO fleet_policy_migration VALUES (1, 1);
             INSERT INTO fleet_policy_meta VALUES (1, 1);
             INSERT INTO fleet_policy_revisions VALUES (1, '{\"defaults\":{\"roles\":{\"impl\":\"seat-rev1\"}}}');
             INSERT INTO fleet_policy_revisions VALUES (2, '{\"defaults\":{\"roles\":{\"impl\":\"seat-rev2\"}}}');",
        )
        .unwrap();
        let reply = handle_get(&conn);
        assert_eq!(reply.status, 200);
        assert!(reply.body.contains("seat-rev1"), "body: {}", reply.body);
        assert!(!reply.body.contains("seat-rev2"), "body: {}", reply.body);

        // Missing or null fleet_policy_meta row must fail closed with 500 instead of falling back to MAX(revision).
        conn.execute(
            "UPDATE fleet_policy_meta SET current_revision = NULL WHERE singleton = 1",
            [],
        )
        .unwrap();
        assert_eq!(handle_get(&conn).status, 500);
        conn.execute("DELETE FROM fleet_policy_meta", []).unwrap();
        assert_eq!(handle_get(&conn).status, 500);
    }
}
