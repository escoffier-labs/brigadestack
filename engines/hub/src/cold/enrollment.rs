//! Native handlers for `/dashboard/sessions` and `/dashboard/enrollment` API routes,
//! matching `fleet_hub_http._dashboard_api` and `fleet_hub_enrollment.py`.
use super::{ColdReply, hex_nibble, sha256_hex};
use crate::{
    platform, wire,
    writer::{ApplyError, Command, WriteTx},
};
use base64::Engine;
use rusqlite::{Connection, params, types::Value};
use serde_json::json;

pub const CODE_TTL: f64 = 300.0;
pub const BODY_LIMIT: usize = 16_384;

pub fn valid_session_id(s: &str) -> bool {
    s.len() == 35
        && s.starts_with("ds_")
        && s[3..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Strict query parser matching `fleet_hub_enrollment.strict_params`.
pub fn strict_params(raw: &str) -> Result<Vec<(String, String)>, &'static str> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if raw.len() > BODY_LIMIT {
        return Err("invalid query");
    }
    let bytes = raw.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'%'
            && (i + 2 >= bytes.len()
                || hex_nibble(bytes[i + 1]).is_none()
                || hex_nibble(bytes[i + 2]).is_none())
        {
            return Err("invalid query");
        }
    }
    let parts: Vec<&str> = raw.split('&').collect();
    if parts.len() > 4 {
        return Err("invalid query");
    }
    let mut out: Vec<(String, String)> = Vec::with_capacity(parts.len());
    for pair in parts {
        let Some((k, v)) = pair.split_once('=') else {
            return Err("invalid query");
        };
        let key = percent_decode_strict(k)?;
        let val = percent_decode_strict(v)?;
        if out.iter().any(|(existing, _)| existing == &key) {
            return Err("invalid query");
        }
        out.push((key, val));
    }
    Ok(out)
}

fn percent_decode_strict(raw: &str) -> Result<String, &'static str> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                let hi =
                    hex_nibble(*bytes.get(i + 1).ok_or("invalid query")?).ok_or("invalid query")?;
                let lo =
                    hex_nibble(*bytes.get(i + 2).ok_or("invalid query")?).ok_or("invalid query")?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "invalid query")
}

/// Validate a dashboard enrollment label matching `fleet_hub_enrollment.label_value`.
pub fn validate_label(raw: Option<&serde_json::Value>) -> Result<Option<String>, &'static str> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(s) = val.as_str() else {
        return Err("invalid label");
    };
    if s.chars().count() > 64 || wire::controls(s) {
        return Err("invalid label");
    }
    let trimmed = wire::py_trim(s);
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_owned()))
    }
}

/// Parse a JSON object while rejecting duplicate keys at every nesting level.
pub fn parse_unique_json_object(
    body: &[u8],
) -> Result<serde_json::Map<String, serde_json::Value>, &'static str> {
    let text = std::str::from_utf8(body).map_err(|_| "invalid json")?;
    let val = parse_unique_value(text)?;
    match val {
        serde_json::Value::Object(map) => Ok(map),
        _ => Err("invalid json"),
    }
}

fn parse_unique_value(text: &str) -> Result<serde_json::Value, &'static str> {
    struct UniqueValue(serde_json::Value);
    impl<'de> serde::Deserialize<'de> for UniqueValue {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct Visitor;
            impl<'de> serde::de::Visitor<'de> for Visitor {
                type Value = UniqueValue;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("valid JSON with unique object keys")
                }
                fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                    Ok(UniqueValue(serde_json::Value::Bool(v)))
                }
                fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                    Ok(UniqueValue(serde_json::Value::Number(v.into())))
                }
                fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                    Ok(UniqueValue(serde_json::Value::Number(v.into())))
                }
                fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
                    serde_json::Number::from_f64(v)
                        .map(|n| UniqueValue(serde_json::Value::Number(n)))
                        .ok_or_else(|| E::custom("non-finite float"))
                }
                fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                    Ok(UniqueValue(serde_json::Value::String(v.to_owned())))
                }
                fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                    Ok(UniqueValue(serde_json::Value::String(v)))
                }
                fn visit_unit<E>(self) -> Result<Self::Value, E> {
                    Ok(UniqueValue(serde_json::Value::Null))
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut items = Vec::new();
                    while let Some(UniqueValue(item)) = seq.next_element()? {
                        items.push(item);
                    }
                    Ok(UniqueValue(serde_json::Value::Array(items)))
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut out = serde_json::Map::new();
                    while let Some((k, UniqueValue(v))) = map.next_entry::<String, UniqueValue>()? {
                        if out.insert(k, v).is_some() {
                            return Err(serde::de::Error::custom("duplicate key"));
                        }
                    }
                    Ok(UniqueValue(serde_json::Value::Object(out)))
                }
            }
            deserializer.deserialize_any(Visitor)
        }
    }
    serde_json::from_str::<UniqueValue>(text)
        .map(|u| u.0)
        .map_err(|_| "invalid json")
}

/// Serve `GET /dashboard/sessions` on a query-only connection.
/// Caller must already have verified the admin bearer token.
pub fn handle_get_sessions(
    conn: &Connection,
    query: Option<&str>,
    clock: Option<&str>,
) -> ColdReply {
    let params = match strict_params(query.unwrap_or("")) {
        Ok(p) => p,
        Err(_) => return ColdReply::error(400, "dashboard request refused"),
    };
    let mut include_all = false;
    let mut after: Option<String> = None;
    for (k, v) in params {
        match k.as_str() {
            "all" => {
                if v != "1" {
                    return ColdReply::error(400, "dashboard request refused");
                }
                include_all = true;
            }
            "after" => {
                if !valid_session_id(&v) {
                    return ColdReply::error(400, "dashboard request refused");
                }
                after = Some(v);
            }
            _ => return ColdReply::error(400, "dashboard request refused"),
        }
    }
    let now = wire::epoch(clock);
    let after_str = after.as_deref().unwrap_or("");
    let sql = if include_all {
        "SELECT session_id, label, scope, created_at, expires_at, revoked_at \
         FROM dashboard_sessions WHERE session_id > ?1 ORDER BY session_id LIMIT 101"
    } else {
        "SELECT session_id, label, scope, created_at, expires_at, revoked_at \
         FROM dashboard_sessions WHERE session_id > ?1 AND expires_at > ?2 AND revoked_at IS NULL \
         ORDER BY session_id LIMIT 101"
    };
    let mut stmt = match conn.prepare(sql) {
        Ok(s) => s,
        Err(_) => return ColdReply::error(500, "hub database error"),
    };
    let mut rows = match if include_all {
        stmt.query(params![after_str])
    } else {
        stmt.query(params![after_str, now])
    } {
        Ok(r) => r,
        Err(_) => return ColdReply::error(500, "hub database error"),
    };

    let mut sessions: Vec<(String, String)> = Vec::new();
    let mut has_more = false;
    loop {
        let row = match rows.next() {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(_) => return ColdReply::error(500, "hub database error"),
        };
        if sessions.len() == 100 {
            has_more = true;
            break;
        }
        let session_id: String = match row.get(0) {
            Ok(v) => v,
            Err(_) => return ColdReply::error(500, "hub database error"),
        };
        let label: Option<String> = match row.get(1) {
            Ok(v) => v,
            Err(_) => return ColdReply::error(500, "hub database error"),
        };
        let scope: String = match row.get(2) {
            Ok(v) => v,
            Err(_) => return ColdReply::error(500, "hub database error"),
        };
        let created_at: f64 = match row.get(3) {
            Ok(v) => v,
            Err(_) => return ColdReply::error(500, "hub database error"),
        };
        let expires_at: f64 = match row.get(4) {
            Ok(v) => v,
            Err(_) => return ColdReply::error(500, "hub database error"),
        };
        let revoked_at: Option<f64> = match row.get(5) {
            Ok(v) => v,
            Err(_) => return ColdReply::error(500, "hub database error"),
        };
        let obj = wire::object(&[
            ("session_id", wire::quote(&session_id)),
            (
                "label",
                label
                    .as_deref()
                    .map(wire::quote)
                    .unwrap_or_else(|| "null".into()),
            ),
            ("scope", wire::quote(&scope)),
            ("created_at", wire::quote(&wire::iso(created_at))),
            ("expires_at", wire::quote(&wire::iso(expires_at))),
            (
                "revoked_at",
                revoked_at
                    .map(|t| wire::quote(&wire::iso(t)))
                    .unwrap_or_else(|| "null".into()),
            ),
        ]);
        sessions.push((session_id, obj));
    }
    let next_after = if has_more {
        sessions
            .last()
            .map(|(id, _)| wire::quote(id))
            .unwrap_or_else(|| "null".into())
    } else {
        "null".into()
    };
    let sessions_json = wire::array(sessions.into_iter().map(|(_, obj)| obj));
    ColdReply::new(
        200,
        wire::object(&[("sessions", sessions_json), ("next_after", next_after)]),
    )
}

/// Shared-writer command for `POST /dashboard/enrollment`.
pub struct MintEnrollmentCommand {
    pub label: Option<String>,
    pub clock: Option<String>,
}

impl Command for MintEnrollmentCommand {
    fn apply(&self, tx: &dyn WriteTx) -> Result<serde_json::Value, ApplyError> {
        let mut raw = [0u8; 32];
        if platform::random_bytes(&mut raw).is_err() {
            return Err(ApplyError::Refused(json!({
                "status": 500,
                "body": ColdReply::error(500, "hub database error").body,
            })));
        }
        let code = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        let code_digest = sha256_hex(code.as_bytes());
        let now = wire::epoch(self.clock.as_deref());
        let expires = now + CODE_TTL;
        tx.execute(
            "DELETE FROM dashboard_enrollment_codes WHERE expires_at <= ?1",
            &[Value::Real(now)],
        )?;
        let label_val = match &self.label {
            Some(l) => Value::Text(l.clone()),
            None => Value::Null,
        };
        tx.execute(
            "INSERT INTO dashboard_enrollment_codes VALUES (?1, ?2, ?3, ?4)",
            &[
                Value::Text(code_digest),
                label_val,
                Value::Real(now),
                Value::Real(expires),
            ],
        )?;
        let body = wire::object(&[
            ("code", wire::quote(&code)),
            ("expires_at", wire::quote(&wire::iso(expires))),
        ]);
        Ok(json!({ "status": 201, "body": body }))
    }
}

/// Shared-writer command for `POST /dashboard/sessions` (`{"action":"revoke","session_id":...}`).
pub struct RevokeSessionCommand {
    pub session_id: String,
    pub clock: Option<String>,
}

impl Command for RevokeSessionCommand {
    fn apply(&self, tx: &dyn WriteTx) -> Result<serde_json::Value, ApplyError> {
        let now = wire::epoch(self.clock.as_deref());
        let changed = tx.execute(
            "UPDATE dashboard_sessions SET revoked_at = COALESCE(revoked_at, ?1) WHERE session_id = ?2",
            &[Value::Real(now), Value::Text(self.session_id.clone())],
        )?;
        if changed == 1 {
            let body = wire::object(&[
                ("revoked", "true".into()),
                ("session_id", wire::quote(&self.session_id)),
            ]);
            Ok(json!({ "status": 200, "body": body }))
        } else {
            Ok(json!({
                "status": 404,
                "body": ColdReply::error(404, "dashboard session not found").body,
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_params_and_session_id_validation() {
        assert_eq!(strict_params("").unwrap(), vec![]);
        assert_eq!(
            strict_params("all=1").unwrap(),
            vec![("all".into(), "1".into())]
        );
        assert!(strict_params("all=1&all=1").is_err());
        assert!(strict_params("all").is_err());
        assert!(strict_params("all=%ZZ").is_err());
        assert!(valid_session_id("ds_0123456789abcdef0123456789abcdef"));
        assert!(!valid_session_id("ds_0123456789abcdef0123456789abcde"));
        assert!(!valid_session_id("ds_0123456789ABCDEF0123456789abcdef"));
    }

    #[test]
    fn duplicate_json_keys_are_rejected() {
        assert!(parse_unique_json_object(br#"{"label":"ok"}"#).is_ok());
        assert!(parse_unique_json_object(br#"{"label":"a","label":"b"}"#).is_err());
        assert!(parse_unique_json_object(br#"[]"#).is_err());
    }
}
