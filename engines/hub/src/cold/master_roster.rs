//! Native `GET /master-roster` and `POST /master-roster` handlers matching
//! `fleet_hub_master_roster.read` and `fleet_hub_master_roster.publish`.
use super::{ColdReply, dedup_pyvalue, py_int_i64, sha256_hex};
use crate::{
    policy::{PyValue, parse_json},
    wire,
    writer::{ApplyError, Command, WriteTx},
};
use rusqlite::{Connection, types::Value};
use serde_json::json;
use std::collections::{HashMap, HashSet};

pub const SCHEMA: &str = "brigade.fleet_master_roster.v1";
pub const MAX_DOCUMENT_BYTES: usize = 262_144;
pub const MAX_SEATS: usize = 128;
pub const MAX_TEXT: usize = 160;
pub const MAX_REVISION: i64 = (1i64 << 53) - 1;
const MAX_JSON_INT_DIGITS: usize = 16;

const PURPOSES: &[&str] = &[
    "implementation",
    "review",
    "research",
    "planning",
    "triage",
    "documentation",
    "security-review",
];

const CAVEATS: &[&str] = &[
    "focused-verification",
    "authentication-required",
    "read-only",
    "manual-approval",
];

/// Serve `GET /master-roster` on a query-only connection in a single SQLite
/// `BEGIN` snapshot that re-verifies the node token is still active before
/// reading the latest published roster (matching `fleet_hub_master_roster.read`).
pub fn handle_get(conn: &Connection, node_id: &str, bearer_digest: Option<&str>) -> ColdReply {
    let started_tx = conn.is_autocommit();
    if started_tx && conn.execute_batch("BEGIN").is_err() {
        return ColdReply::error(500, "master roster database error");
    }
    let reply = handle_get_in_tx(conn, node_id, bearer_digest);
    if started_tx {
        let _ = conn.execute_batch("ROLLBACK");
    }
    reply
}

fn handle_get_in_tx(conn: &Connection, node_id: &str, bearer_digest: Option<&str>) -> ColdReply {
    if let Some(digest) = bearer_digest {
        match conn.query_row(
            "SELECT node_id FROM nodes WHERE token_sha256=?1 AND revoked_at IS NULL",
            [digest],
            |r| r.get::<_, String>(0),
        ) {
            Ok(active_node) if active_node == node_id => {}
            Ok(_) => {
                return ColdReply::error(403, "a matching enrolled node identity is required");
            }
            Err(rusqlite::Error::QueryReturnedNoRows) => {
                return ColdReply::error(401, "unauthorized");
            }
            Err(_) => {
                return ColdReply::error(500, "master roster database error");
            }
        }
    }
    let mut stmt = match conn.prepare(
        "SELECT revision, document, digest, published_by, published_at \
         FROM fleet_master_roster_revisions ORDER BY revision DESC LIMIT 1",
    ) {
        Ok(s) => s,
        Err(_) => return ColdReply::error(500, "master roster database error"),
    };
    let mut rows = match stmt.query([]) {
        Ok(r) => r,
        Err(_) => return ColdReply::error(500, "master roster database error"),
    };
    let row = match rows.next() {
        Ok(Some(r)) => r,
        Ok(None) => return ColdReply::error(404, "no master roster published"),
        Err(_) => return ColdReply::error(500, "master roster database error"),
    };
    let revision: i64 = match row.get(0) {
        Ok(v) => v,
        Err(_) => return ColdReply::error(500, "master roster database error"),
    };
    let document_raw: String = match row.get(1) {
        Ok(v) => v,
        Err(_) => return ColdReply::error(500, "master roster database error"),
    };
    let digest: String = match row.get(2) {
        Ok(v) => v,
        Err(_) => return ColdReply::error(500, "master roster database error"),
    };
    let published_by: String = match row.get(3) {
        Ok(v) => v,
        Err(_) => return ColdReply::error(500, "master roster database error"),
    };
    let published_at: String = match row.get(4) {
        Ok(v) => v,
        Err(_) => return ColdReply::error(500, "master roster database error"),
    };
    let Ok(document) = parse_json(&document_raw) else {
        return ColdReply::error(500, "invalid stored master roster");
    };
    ColdReply::new(
        200,
        wire::object(&[
            ("revision", revision.to_string()),
            ("sha256", wire::quote(&digest)),
            ("published_by", wire::quote(&published_by)),
            ("published_at", wire::quote(&published_at)),
            ("node_id", wire::quote(node_id)),
            ("document", document.to_json()),
        ]),
    )
}

fn has_control_or_separator(s: &str) -> bool {
    s.chars().any(|c| {
        if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
            return true;
        }
        // Unicode General_Category = Cf (Format)
        matches!(
            c as u32,
            0x00AD
                | 0x0600..=0x0605
                | 0x061C
                | 0x06DD
                | 0x070F
                | 0x0890..=0x0891
                | 0x08E2
                | 0x180E
                | 0x200B..=0x200F
                | 0x202A..=0x202E
                | 0x2060..=0x2064
                | 0x2066..=0x206F
                | 0xFEFF
                | 0xFFF9..=0xFFFB
                | 0x110BD
                | 0x110CD
                | 0x13430..=0x1343F
                | 0x1BCA0..=0x1BCA3
                | 0x1D173..=0x1D17A
                | 0xE0001
                | 0xE0020..=0xE007F
        )
    })
}

fn check_no_dups_and_bounded_ints(val: &PyValue) -> Result<(), ()> {
    match val {
        PyValue::BigInt(_) => Err(()),
        PyValue::Int(n) => {
            if n.unsigned_abs().to_string().len() > MAX_JSON_INT_DIGITS {
                Err(())
            } else {
                Ok(())
            }
        }
        PyValue::UInt(u) => {
            if u.to_string().len() > MAX_JSON_INT_DIGITS {
                Err(())
            } else {
                Ok(())
            }
        }
        PyValue::Array(items) => {
            for item in items {
                check_no_dups_and_bounded_ints(item)?;
            }
            Ok(())
        }
        PyValue::Object(entries) => {
            let mut seen = HashSet::with_capacity(entries.len());
            for (k, v) in entries {
                if !seen.insert(k.as_str()) {
                    return Err(());
                }
                check_no_dups_and_bounded_ints(v)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn check_text(val: Option<&PyValue>) -> Result<&str, ()> {
    let Some(PyValue::Str(s)) = val else {
        return Err(());
    };
    if wire::py_trim(s).is_empty() || s.chars().count() > MAX_TEXT || has_control_or_separator(s) {
        return Err(());
    }
    Ok(s.as_str())
}

fn valid_seat_or_cli_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_lowercase()
        && b[1..].iter().all(|&c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
}

fn valid_model_component(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_alphanumeric()
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

fn valid_model_identifier(s: &str) -> bool {
    let (base, suffix) = match s.find('[') {
        Some(idx) => (&s[..idx], Some(&s[idx..])),
        None => (s, None),
    };
    let parts: Vec<&str> = base.split('/').collect();
    if parts.is_empty() || parts.len() > 4 || !parts.iter().all(|p| valid_model_component(p)) {
        return false;
    }
    if let Some(suf) = suffix {
        let Some(inner) = suf.strip_prefix('[').and_then(|x| x.strip_suffix(']')) else {
            return false;
        };
        let b = inner.as_bytes();
        if b.is_empty() || b.len() > 5 {
            return false;
        }
        let (digits, unit) = if matches!(b.last(), Some(b'k' | b'm')) {
            (&b[..b.len() - 1], true)
        } else {
            (b, false)
        };
        if digits.is_empty()
            || digits.len() > 4
            || !digits.iter().all(|c| c.is_ascii_digit())
            || (!unit && b.len() > 4)
        {
            return false;
        }
    }
    true
}

fn check_allowed_keys(entries: &[(String, PyValue)], allowed: &[&str]) -> Result<(), ()> {
    for (k, _) in entries {
        if has_control_or_separator(k) || !allowed.contains(&k.as_str()) {
            return Err(());
        }
    }
    Ok(())
}

fn obj_get<'a>(entries: &'a [(String, PyValue)], key: &str) -> Option<&'a PyValue> {
    entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

struct CleanSeat {
    name: String,
    cli: String,
    model: String,
    purpose: String,
    caveats: Vec<String>,
    fallbacks: Vec<String>,
    enabled: bool,
}

impl CleanSeat {
    fn to_canonical_json(&self) -> String {
        let caveats: Vec<String> = self.caveats.iter().map(|c| wire::quote(c)).collect();
        let fallbacks: Vec<String> = self.fallbacks.iter().map(|f| wire::quote(f)).collect();
        format!(
            "{{\"caveats\":[{}],\"cli\":{},\"enabled\":{},\"fallbacks\":[{}],\"model\":{},\"name\":{},\"purpose\":{}}}",
            caveats.join(","),
            wire::quote(&self.cli),
            if self.enabled { "true" } else { "false" },
            fallbacks.join(","),
            wire::quote(&self.model),
            wire::quote(&self.name),
            wire::quote(&self.purpose),
        )
    }
}

/// Validated master-roster publication ready for the shared writer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedPublish {
    pub expected_revision: i64,
    pub revision: i64,
    pub canonical: String,
    pub digest: String,
}

fn parse_document(raw: &str) -> Result<(i64, String, String), ()> {
    if raw.len() > MAX_DOCUMENT_BYTES {
        return Err(());
    }
    let decoded = parse_json(raw).map_err(|_| ())?;
    check_no_dups_and_bounded_ints(&decoded)?;
    let Some(entries) = decoded.as_object() else {
        return Err(());
    };
    check_allowed_keys(entries, &["schema", "revision", "seats"])?;
    match obj_get(entries, "schema") {
        Some(PyValue::Str(s)) if s == SCHEMA => {}
        _ => return Err(()),
    }
    let Some(revision) = obj_get(entries, "revision").and_then(py_int_i64) else {
        return Err(());
    };
    if !(1..=MAX_REVISION).contains(&revision) {
        return Err(());
    }
    let Some(seats_raw) = obj_get(entries, "seats").and_then(PyValue::as_array) else {
        return Err(());
    };
    if seats_raw.len() > MAX_SEATS {
        return Err(());
    }

    let mut clean_seats: Vec<CleanSeat> = Vec::with_capacity(seats_raw.len());
    let mut names: HashSet<String> = HashSet::with_capacity(seats_raw.len());
    for seat_val in seats_raw {
        let Some(seat_entries) = seat_val.as_object() else {
            return Err(());
        };
        check_allowed_keys(
            seat_entries,
            &[
                "name",
                "cli",
                "model",
                "purpose",
                "caveats",
                "fallbacks",
                "enabled",
            ],
        )?;
        let name = check_text(obj_get(seat_entries, "name"))?;
        if !valid_seat_or_cli_name(name) || !names.insert(name.to_owned()) {
            return Err(());
        }
        let cli = check_text(obj_get(seat_entries, "cli"))?;
        if !valid_seat_or_cli_name(cli) {
            return Err(());
        }
        let model = check_text(obj_get(seat_entries, "model"))?;
        if !valid_model_identifier(model) {
            return Err(());
        }
        let purpose = check_text(obj_get(seat_entries, "purpose"))?;
        if !PURPOSES.contains(&purpose) {
            return Err(());
        }
        let Some(PyValue::Bool(enabled)) = obj_get(seat_entries, "enabled") else {
            return Err(());
        };
        let caveats_raw = match obj_get(seat_entries, "caveats") {
            Some(v) => v.as_array().ok_or(())?,
            None => &[],
        };
        if caveats_raw.len() > 16 {
            return Err(());
        }
        let mut clean_caveats = Vec::with_capacity(caveats_raw.len());
        let mut caveat_set = HashSet::with_capacity(caveats_raw.len());
        for item in caveats_raw {
            let c = check_text(Some(item))?;
            if !CAVEATS.contains(&c) || !caveat_set.insert(c) {
                return Err(());
            }
            clean_caveats.push(c.to_owned());
        }
        let fallbacks_raw = match obj_get(seat_entries, "fallbacks") {
            Some(v) => v.as_array().ok_or(())?,
            None => &[],
        };
        if fallbacks_raw.len() > MAX_SEATS {
            return Err(());
        }
        let mut clean_fallbacks = Vec::with_capacity(fallbacks_raw.len());
        for item in fallbacks_raw {
            let fb = check_text(Some(item))?;
            if !valid_seat_or_cli_name(fb) {
                return Err(());
            }
            clean_fallbacks.push(fb.to_owned());
        }
        clean_seats.push(CleanSeat {
            name: name.to_owned(),
            cli: cli.to_owned(),
            model: model.to_owned(),
            purpose: purpose.to_owned(),
            caveats: clean_caveats,
            fallbacks: clean_fallbacks,
            enabled: *enabled,
        });
    }

    let has_fallbacks: HashMap<&str, bool> = clean_seats
        .iter()
        .map(|s| (s.name.as_str(), !s.fallbacks.is_empty()))
        .collect();
    for seat in &clean_seats {
        let mut seen_fb = HashSet::with_capacity(seat.fallbacks.len());
        for fb in &seat.fallbacks {
            if !seen_fb.insert(fb.as_str())
                || !names.contains(fb.as_str())
                || fb == &seat.name
                || has_fallbacks.get(fb.as_str()).copied().unwrap_or(false)
            {
                return Err(());
            }
        }
    }

    let seats_json: Vec<String> = clean_seats
        .iter()
        .map(CleanSeat::to_canonical_json)
        .collect();
    let canonical = format!(
        "{{\"revision\":{revision},\"schema\":{},\"seats\":[{}]}}",
        wire::quote(SCHEMA),
        seats_json.join(",")
    );
    if canonical.len() > MAX_DOCUMENT_BYTES {
        return Err(());
    }
    let digest = format!("sha256:{}", sha256_hex(canonical.as_bytes()));
    Ok((revision, canonical, digest))
}

/// Validate the `POST /master-roster` JSON body matching `fleet_hub_master_roster.publish`.
pub fn parse_publish_body(body: &PyValue) -> Result<ParsedPublish, ColdReply> {
    let deduped = dedup_pyvalue(body);
    let Some(entries) = deduped.as_object() else {
        return Err(ColdReply::error(
            400,
            "publication requires expected_revision and document",
        ));
    };
    if entries.len() != 2 {
        return Err(ColdReply::error(
            400,
            "publication requires expected_revision and document",
        ));
    }
    let Some(expected_val) = obj_get(entries, "expected_revision") else {
        return Err(ColdReply::error(
            400,
            "publication requires expected_revision and document",
        ));
    };
    let Some(doc_val) = obj_get(entries, "document") else {
        return Err(ColdReply::error(
            400,
            "publication requires expected_revision and document",
        ));
    };
    let Some(expected_revision) = py_int_i64(expected_val) else {
        return Err(ColdReply::error(
            400,
            "expected_revision must be a bounded nonnegative integer",
        ));
    };
    if !(0..=MAX_REVISION).contains(&expected_revision) {
        return Err(ColdReply::error(
            400,
            "expected_revision must be a bounded nonnegative integer",
        ));
    }
    let PyValue::Str(raw_doc) = doc_val else {
        return Err(ColdReply::error(400, "document must be a JSON string"));
    };
    let Ok((revision, canonical, digest)) = parse_document(raw_doc) else {
        return Err(ColdReply::error(400, "invalid master roster document"));
    };
    Ok(ParsedPublish {
        expected_revision,
        revision,
        canonical,
        digest,
    })
}

fn metadata_body(revision: i64, digest: &str, published_by: &str, published_at: &str) -> String {
    wire::object(&[
        ("revision", revision.to_string()),
        ("sha256", wire::quote(digest)),
        ("published_by", wire::quote(published_by)),
        ("published_at", wire::quote(published_at)),
    ])
}

/// Shared-writer command for `POST /master-roster`.
pub struct PublishMasterRosterCommand {
    pub parsed: ParsedPublish,
    pub clock: Option<String>,
}

impl Command for PublishMasterRosterCommand {
    fn apply(&self, tx: &dyn WriteTx) -> Result<serde_json::Value, ApplyError> {
        let current_rows = tx.query(
            "SELECT MAX(revision) FROM fleet_master_roster_revisions",
            &[],
        )?;
        let current = match current_rows.first().and_then(|r| r.first()) {
            Some(Value::Integer(n)) => *n,
            _ => 0,
        };
        let rev = self.parsed.revision;
        let expected = self.parsed.expected_revision;
        if rev <= current {
            let existing = tx.query(
                "SELECT revision, document, digest, published_by, published_at \
                 FROM fleet_master_roster_revisions WHERE revision = ?1",
                &[Value::Integer(rev)],
            )?;
            let prev_rows = tx.query(
                "SELECT MAX(revision) FROM fleet_master_roster_revisions WHERE revision < ?1",
                &[Value::Integer(rev)],
            )?;
            let previous = match prev_rows.first().and_then(|r| r.first()) {
                Some(Value::Integer(n)) => *n,
                _ => 0,
            };
            if let Some(row) = existing.first() {
                if row.len() >= 5 {
                    let row_rev = match &row[0] {
                        Value::Integer(n) => *n,
                        _ => -1,
                    };
                    let row_doc = wire::string(&row[1]);
                    let row_dig = wire::string(&row[2]);
                    let row_by = wire::string(&row[3]);
                    let row_at = wire::string(&row[4]);
                    if expected == previous
                        && row_doc == self.parsed.canonical
                        && row_dig == self.parsed.digest
                    {
                        return Ok(json!({
                            "status": 200,
                            "body": metadata_body(row_rev, row_dig, row_by, row_at),
                        }));
                    }
                }
            }
            return Err(ApplyError::Refused(json!({
                "status": 409,
                "body": wire::object(&[
                    ("error", wire::quote("master roster revision conflict")),
                    ("current_revision", current.to_string()),
                ]),
            })));
        }
        if expected == current {
            let published_at = wire::now(self.clock.as_deref()).replace("+00:00", "Z");
            tx.execute(
                "INSERT INTO fleet_master_roster_revisions \
                 (revision, document, digest, published_by, published_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                &[
                    Value::Integer(rev),
                    Value::Text(self.parsed.canonical.clone()),
                    Value::Text(self.parsed.digest.clone()),
                    Value::Text("admin".into()),
                    Value::Text(published_at.clone()),
                ],
            )?;
            return Ok(json!({
                "status": 200,
                "body": metadata_body(rev, &self.parsed.digest, "admin", &published_at),
            }));
        }
        Err(ApplyError::Refused(json!({
            "status": 409,
            "body": wire::object(&[
                ("error", wire::quote("master roster revision conflict")),
                ("current_revision", current.to_string()),
            ]),
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn master_roster_empty_and_latest_revision() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE fleet_master_roster_revisions (
                revision INTEGER PRIMARY KEY,
                document TEXT NOT NULL,
                digest TEXT NOT NULL,
                published_by TEXT NOT NULL,
                published_at TEXT NOT NULL
            );",
        )
        .unwrap();
        let miss = handle_get(&conn, "node-1", None);
        assert_eq!(miss.status, 404);
        assert_eq!(miss.body, r#"{"error": "no master roster published"}"#);

        conn.execute(
            "INSERT INTO fleet_master_roster_revisions VALUES (2, '{\"seats\":[]}', 'sha256:abc', 'admin', '2026-01-01T00:00:00Z')",
            [],
        )
        .unwrap();
        let ok = handle_get(&conn, "node-1", None);
        assert_eq!(ok.status, 200);
        assert_eq!(
            ok.body,
            r#"{"revision": 2, "sha256": "sha256:abc", "published_by": "admin", "published_at": "2026-01-01T00:00:00Z", "node_id": "node-1", "document": {"seats": []}}"#
        );

        // Single-snapshot re-verification rejects revoked node tokens.
        conn.execute_batch(
            "CREATE TABLE nodes (
                node_id TEXT PRIMARY KEY,
                token_sha256 TEXT NOT NULL,
                revoked_at TEXT
            );
            INSERT INTO nodes VALUES ('node-1', 'digest-active', NULL);
            INSERT INTO nodes VALUES ('node-2', 'digest-revoked', '2026-01-01T00:00:00Z');",
        )
        .unwrap();
        assert_eq!(
            handle_get(&conn, "node-1", Some("digest-active")).status,
            200
        );
        assert_eq!(
            handle_get(&conn, "node-2", Some("digest-revoked")).status,
            401
        );
        assert_eq!(
            handle_get(&conn, "node-other", Some("digest-active")).status,
            403
        );
    }
}
