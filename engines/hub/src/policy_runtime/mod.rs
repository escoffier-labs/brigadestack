//! Native Hub H2 policy runtime actions and `GET /owners`.
//!
//! Each submodule mirrors its Python oracle in `src/brigade/` for exact status
//! codes, error codes, JSON key order/formatting, validation, and fail-closed
//! guarantees. Writes execute inside the shared hub writer transaction
//! (`WriteTx`), and pure reads execute on the query-only reader pool.

pub mod delegation;
pub mod inventory;
pub mod observe;
pub mod owners;
pub mod placement;
pub mod quota;
pub mod routing;
pub mod session;

use crate::claims;
use crate::policy::{self, Outcome, PyValue};
use crate::policy_doc;
use crate::policy_write;
use crate::schema;
use crate::writer::{self, Command, WriteTx};
use rusqlite::types::Value as SqlValue;
use serde_json::json;
use std::collections::HashSet;

/// Default telemetry/quota freshness TTL in seconds (`fleet_policy.DEFAULT_TELEMETRY_TTL_SECONDS`).
pub(crate) const DEFAULT_TELEMETRY_TTL_SECONDS: i64 = 300;
/// Default reservation TTL in seconds (`fleet_policy.DEFAULT_RESERVATION_TTL_SECONDS`).
pub(crate) const DEFAULT_RESERVATION_TTL_SECONDS: i64 = 300;

/// All native transactional `POST /policy` runtime write actions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeAction {
    Resolve,
    Prepare,
    Acknowledge,
    Refresh,
    Route,
    ReservationAccept,
    ReservationRenew,
    ReservationRelease,
    TelemetryObserve,
    ProjectsObserve,
    T3Observe,
    QuotaIngest,
    InventoryIngest,
    DelegationCreate,
    DelegationShow,
}

impl RuntimeAction {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "resolve" => Some(Self::Resolve),
            "prepare" => Some(Self::Prepare),
            "acknowledge" => Some(Self::Acknowledge),
            "refresh" => Some(Self::Refresh),
            "route" => Some(Self::Route),
            "reservation-accept" => Some(Self::ReservationAccept),
            "reservation-renew" => Some(Self::ReservationRenew),
            "reservation-release" => Some(Self::ReservationRelease),
            "telemetry-observe" => Some(Self::TelemetryObserve),
            "projects-observe" => Some(Self::ProjectsObserve),
            "t3-observe" => Some(Self::T3Observe),
            "quota-ingest" => Some(Self::QuotaIngest),
            "inventory-ingest" => Some(Self::InventoryIngest),
            "delegation-create" => Some(Self::DelegationCreate),
            "delegation-show" => Some(Self::DelegationShow),
            _ => None,
        }
    }
}

/// Shared hub writer command for transactional H2 policy runtime actions.
pub struct RuntimeWriteCommand {
    pub action: RuntimeAction,
    pub body: PyValue,
    pub key: String,
    pub admin: String,
    pub allow_admin_writes: bool,
    pub clock: Option<String>,
}

impl Command for RuntimeWriteCommand {
    fn apply(&self, tx: &dyn WriteTx) -> Result<serde_json::Value, writer::ApplyError> {
        let caller =
            match claims::caller(tx, &self.key, &self.admin, false, self.allow_admin_writes)? {
                Ok(caller) => caller,
                Err((status, body)) => return Ok(json!({ "status": status, "body": body })),
            };
        let is_admin = caller.is_none();
        let caller_node = caller.as_deref();
        let Some(fields) = self.body.as_object() else {
            return Ok(json!({
                "status": 400,
                "body": ApiErr::invalid("body is not valid JSON").payload().to_json()
            }));
        };
        let schema_before = tx
            .query("SELECT COUNT(*) FROM sqlite_master", &[])
            .ok()
            .and_then(|rows| rows.first().and_then(|r| r.first()).and_then(sql_i64));
        let clock = self.clock.as_deref();
        let res = match self.action {
            RuntimeAction::Resolve => session::handle_resolve_or_prepare(
                tx,
                fields,
                caller_node.unwrap_or(""),
                is_admin,
                "resolve",
                clock,
            ),
            RuntimeAction::Prepare => session::handle_resolve_or_prepare(
                tx,
                fields,
                caller_node.unwrap_or(""),
                is_admin,
                "prepare",
                clock,
            ),
            RuntimeAction::Acknowledge => {
                session::handle_acknowledge(tx, fields, caller_node.unwrap_or(""), clock)
            }
            RuntimeAction::Refresh => {
                session::handle_refresh(tx, fields, caller_node, is_admin, clock)
            }
            RuntimeAction::Route => {
                routing::handle_route(tx, fields, caller_node.unwrap_or(""), clock)
            }
            RuntimeAction::ReservationAccept => {
                routing::handle_reservation_accept(tx, fields, caller_node.unwrap_or(""), clock)
            }
            RuntimeAction::ReservationRenew => {
                routing::handle_reservation_renew(tx, fields, caller_node.unwrap_or(""), clock)
            }
            RuntimeAction::ReservationRelease => {
                routing::handle_reservation_release(tx, fields, caller_node.unwrap_or(""), clock)
            }
            RuntimeAction::TelemetryObserve => {
                observe::handle_telemetry_observe(tx, fields, caller_node.unwrap_or(""), clock)
            }
            RuntimeAction::ProjectsObserve => {
                observe::handle_projects_observe(tx, fields, caller_node.unwrap_or(""), clock)
            }
            RuntimeAction::T3Observe => {
                observe::handle_t3_observe(tx, fields, caller_node.unwrap_or(""), clock)
            }
            RuntimeAction::QuotaIngest => {
                quota::handle_quota_ingest(tx, fields, caller_node, is_admin, clock)
            }
            RuntimeAction::InventoryIngest => {
                inventory::handle_inventory_ingest(tx, fields, caller_node, is_admin, clock)
            }
            RuntimeAction::DelegationCreate => {
                delegation::handle_delegation_create(tx, fields, caller_node.unwrap_or(""), clock)
            }
            RuntimeAction::DelegationShow => {
                delegation::handle_delegation_show(tx, fields, caller_node.unwrap_or(""), clock)
            }
        };
        let outcome = match res {
            Ok(o) => o,
            Err(RTError::Api(e)) => {
                return match e.outcome() {
                    Outcome::Json(status, body) => Err(writer::ApplyError::Refused(json!({
                        "status": status,
                        "body": body.to_json(),
                        "schema_changed": false,
                    }))),
                    Outcome::Proxy => Err(writer::ApplyError::Refused(json!({
                        "status": 500,
                        "body": r#"{"error": "unexpected proxy outcome"}"#,
                        "schema_changed": false,
                    }))),
                };
            }
            Err(RTError::Sqlite(e)) => return Err(writer::ApplyError::from(e)),
        };
        let schema_after = tx
            .query("SELECT COUNT(*) FROM sqlite_master", &[])
            .ok()
            .and_then(|rows| rows.first().and_then(|r| r.first()).and_then(sql_i64));
        let schema_changed = schema_before != schema_after;
        match outcome {
            Outcome::Json(status, body) => Ok(json!({
                "status": status,
                "body": body.to_json(),
                "schema_changed": schema_changed,
            })),
            Outcome::Proxy => Ok(json!({
                "status": 500,
                "body": ApiErr::invalid("unexpected proxy outcome").payload().to_json(),
                "schema_changed": schema_changed,
            })),
        }
    }
}

#[derive(Debug)]
pub struct ApiErr {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    pub extra: Vec<(String, PyValue)>,
}

impl ApiErr {
    pub fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            extra: Vec::new(),
        }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(400, "invalid-request", message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(403, "auth-failed", message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(409, "revision-conflict", message)
    }

    pub fn with_extra(mut self, key: impl Into<String>, value: PyValue) -> Self {
        self.extra.push((key.into(), value));
        self
    }

    pub fn payload(&self) -> PyValue {
        let mut fields = vec![(
            "error".to_string(),
            py_obj(vec![
                ("code", PyValue::s(self.code)),
                (
                    "message",
                    PyValue::Str(policy_write::scrub_text(&self.message)),
                ),
            ]),
        )];
        for (k, v) in &self.extra {
            fields.push((k.clone(), v.clone()));
        }
        PyValue::Object(fields)
    }

    pub fn outcome(&self) -> policy::Outcome {
        policy::Outcome::Json(self.status, self.payload())
    }
}

#[derive(Debug)]
pub enum RTError {
    Api(ApiErr),
    Sqlite(rusqlite::Error),
}

impl From<ApiErr> for RTError {
    fn from(e: ApiErr) -> Self {
        Self::Api(e)
    }
}

impl From<rusqlite::Error> for RTError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
    }
}

pub type RTResult<T> = Result<T, RTError>;

pub fn py_obj(fields: Vec<(&str, PyValue)>) -> PyValue {
    PyValue::Object(
        fields
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

pub fn get_field<'a>(object: &'a [(String, PyValue)], key: &str) -> Option<&'a PyValue> {
    object.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

pub fn sql_text(v: &SqlValue) -> Option<String> {
    match v {
        SqlValue::Text(s) => Some(s.clone()),
        _ => None,
    }
}

pub fn sql_i64(v: &SqlValue) -> Option<i64> {
    match v {
        SqlValue::Integer(n) => Some(*n),
        _ => None,
    }
}

pub fn sql_f64(v: &SqlValue) -> Option<f64> {
    match v {
        SqlValue::Real(f) => Some(*f),
        SqlValue::Integer(n) => Some(*n as f64),
        _ => None,
    }
}

pub fn py_i64(v: &PyValue) -> Option<i64> {
    match v {
        PyValue::Int(n) => Some(*n),
        PyValue::BigInt(s) => s.parse::<i64>().ok(),
        _ => None,
    }
}

pub fn py_f64(v: &PyValue) -> Option<f64> {
    match v {
        PyValue::Int(n) => Some(*n as f64),
        PyValue::BigInt(s) => s.parse::<f64>().ok().filter(|f| f.is_finite()),
        PyValue::Float(f) if f.is_finite() => Some(*f),
        _ => None,
    }
}

pub fn is_py_int(v: &PyValue) -> bool {
    matches!(v, PyValue::Int(_) | PyValue::BigInt(_))
}

pub fn text_field(
    raw: Option<&PyValue>,
    field: &str,
    required: bool,
) -> Result<Option<String>, ApiErr> {
    let Some(raw) = raw else {
        return if required {
            Err(ApiErr::invalid(format!(
                "policy field '{field}' is required"
            )))
        } else {
            Ok(None)
        };
    };
    if matches!(raw, PyValue::Null) {
        return if required {
            Err(ApiErr::invalid(format!(
                "policy field '{field}' is required"
            )))
        } else {
            Ok(None)
        };
    }
    let Some(text) = raw.as_str() else {
        return Err(ApiErr::invalid(format!(
            "policy field '{field}' must be a non-empty string"
        )));
    };
    let trimmed = crate::wire::py_trim(text);
    if trimmed.is_empty() {
        return Err(ApiErr::invalid(format!(
            "policy field '{field}' must be a non-empty string"
        )));
    }
    if policy_doc::char_len(text) > policy_doc::MAX_TEXT {
        return Err(ApiErr::invalid(format!(
            "policy field '{field}' is too long"
        )));
    }
    if policy_doc::c0_or_del(text) {
        return Err(ApiErr::invalid(format!(
            "policy field '{field}' must not contain control characters"
        )));
    }
    Ok(Some(trimmed.to_string()))
}

pub fn int_field(
    raw: Option<&PyValue>,
    field: &str,
    required: bool,
) -> Result<Option<i64>, ApiErr> {
    let Some(raw) = raw else {
        return if required {
            Err(ApiErr::invalid(format!(
                "policy field '{field}' is required"
            )))
        } else {
            Ok(None)
        };
    };
    if matches!(raw, PyValue::Null) {
        return if required {
            Err(ApiErr::invalid(format!(
                "policy field '{field}' is required"
            )))
        } else {
            Ok(None)
        };
    }
    if !is_py_int(raw) {
        return Err(ApiErr::invalid(format!(
            "policy field '{field}' must be an integer"
        )));
    }
    py_i64(raw)
        .map(Some)
        .ok_or_else(|| ApiErr::invalid(format!("policy field '{field}' must be an integer")))
}

/// `fleet_hub_routing._bounded`
pub fn routing_bounded(
    raw: Option<&PyValue>,
    field: &str,
    limit: usize,
    required: bool,
) -> Result<Option<String>, ApiErr> {
    let Some(raw) = raw else {
        return if required {
            Err(ApiErr::invalid(format!(
                "fleet routing field {} is required",
                policy_doc::py_repr(field)
            )))
        } else {
            Ok(None)
        };
    };
    if matches!(raw, PyValue::Null) {
        return if required {
            Err(ApiErr::invalid(format!(
                "fleet routing field {} is required",
                policy_doc::py_repr(field)
            )))
        } else {
            Ok(None)
        };
    }
    let Some(text) = raw.as_str() else {
        return Err(ApiErr::invalid(format!(
            "fleet routing field {} must be a string",
            policy_doc::py_repr(field)
        )));
    };
    if required && text.is_empty() {
        return Err(ApiErr::invalid(format!(
            "fleet routing field {} must not be empty",
            policy_doc::py_repr(field)
        )));
    }
    if policy_doc::char_len(text) > limit {
        return Err(ApiErr::invalid(format!(
            "fleet routing field {} must be at most {limit} characters",
            policy_doc::py_repr(field)
        )));
    }
    if policy_doc::c0_or_c1(text) {
        return Err(ApiErr::invalid(format!(
            "fleet routing field {} must not contain control characters",
            policy_doc::py_repr(field)
        )));
    }
    Ok(Some(text.to_string()))
}

/// `fleet_hub_routing._number`
pub fn routing_number(
    raw: Option<&PyValue>,
    field: &str,
    optional: bool,
) -> Result<Option<f64>, ApiErr> {
    let Some(raw) = raw else {
        return if optional {
            Ok(None)
        } else {
            Err(ApiErr::invalid(format!(
                "fleet routing field {} is required",
                policy_doc::py_repr(field)
            )))
        };
    };
    if matches!(raw, PyValue::Null) {
        return if optional {
            Ok(None)
        } else {
            Err(ApiErr::invalid(format!(
                "fleet routing field {} is required",
                policy_doc::py_repr(field)
            )))
        };
    }
    if matches!(raw, PyValue::Bool(_)) {
        return Err(ApiErr::invalid(format!(
            "fleet routing field {} must be a finite number",
            policy_doc::py_repr(field)
        )));
    }
    let Some(v) = py_f64(raw) else {
        return Err(ApiErr::invalid(format!(
            "fleet routing field {} must be a finite number",
            policy_doc::py_repr(field)
        )));
    };
    if !v.is_finite() {
        return Err(ApiErr::invalid(format!(
            "fleet routing field {} must be a finite number",
            policy_doc::py_repr(field)
        )));
    }
    Ok(Some(v))
}

pub fn routing_ratio(raw: Option<&PyValue>, field: &str) -> Result<Option<f64>, ApiErr> {
    let v = routing_number(raw, field, true)?;
    if let Some(f) = v {
        if !(0.0..=1.0).contains(&f) {
            return Err(ApiErr::invalid(format!(
                "fleet routing field {} must be a finite number in 0..1",
                policy_doc::py_repr(field)
            )));
        }
    }
    Ok(v)
}

pub fn routing_string_list(raw: Option<&PyValue>, field: &str) -> Result<Vec<String>, ApiErr> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    if matches!(raw, PyValue::Null) {
        return Ok(Vec::new());
    }
    let Some(items) = raw.as_array() else {
        return Err(ApiErr::invalid(format!(
            "fleet routing field {} must be a list",
            policy_doc::py_repr(field)
        )));
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let s = routing_bounded(
            Some(item),
            &format!("{field}[{idx}]"),
            policy_doc::MAX_TEXT,
            true,
        )?
        .unwrap();
        out.push(s);
    }
    Ok(out)
}

pub fn machine_for_node(document: &PyValue, node_id: &str) -> Option<String> {
    let machines = document.get("machines").and_then(PyValue::as_object)?;
    let matches: Vec<&str> = machines
        .iter()
        .filter(|(_, rec)| rec.get("node_id").and_then(PyValue::as_str) == Some(node_id))
        .map(|(name, _)| name.as_str())
        .collect();
    if matches.len() == 1 {
        Some(matches[0].to_string())
    } else {
        None
    }
}

pub fn node_for_machine(document: &PyValue, machine: &str) -> Option<String> {
    document
        .get("machines")
        .and_then(|m| m.get(machine))
        .and_then(|r| r.get("node_id"))
        .and_then(PyValue::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// `fleet_policy.NAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$"`
pub fn valid_policy_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// `fleet_policy.IDENTITY_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$"`
pub fn valid_policy_identity(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 256
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
}

/// Parse an ISO-8601 timestamp that MUST have an explicit timezone offset (Z or ±HH:MM).
/// Returns UTC microseconds since Unix epoch.
pub fn parse_aware_iso_us(raw: &str) -> Option<i64> {
    // Reject naive timestamps (no Z / z and no +/- offset after T).
    let t_pos = raw.find(['T', 't', ' '])?;
    let time_part = &raw[t_pos + 1..];
    let has_tz = time_part.ends_with('Z')
        || time_part.ends_with('z')
        || time_part.contains('+')
        || time_part.contains('-');
    if !has_tz {
        return None;
    }
    policy::parse_iso_us(raw)
}

pub struct CurrentPolicy {
    pub revision: i64,
    pub schema: String,
    pub digest: String,
    pub document: PyValue,
    pub actor: String,
    pub reason: String,
    pub created_at: String,
    pub parent_revision: Option<i64>,
}

pub fn fetch_current_tx(tx: &dyn WriteTx) -> RTResult<CurrentPolicy> {
    let rows = tx.query(
        "SELECT current_revision FROM fleet_policy_meta WHERE singleton=1",
        &[],
    )?;
    let rev = rows
        .first()
        .and_then(|r| r.first())
        .and_then(sql_i64)
        .ok_or_else(|| ApiErr::invalid("fleet policy is not initialized"))?;
    fetch_revision_tx(tx, rev)
}

pub fn fetch_revision_tx(tx: &dyn WriteTx, revision: i64) -> RTResult<CurrentPolicy> {
    let rows = tx.query(
        "SELECT revision, schema, digest, document, actor, reason, created_at, parent_revision \
         FROM fleet_policy_revisions WHERE revision=?",
        &[SqlValue::Integer(revision)],
    )?;
    let Some(row) = rows.first() else {
        return Err(
            ApiErr::invalid(format!("fleet policy revision {revision} does not exist")).into(),
        );
    };
    let doc_text = sql_text(&row[3]).unwrap_or_default();
    let document = policy_write::parse_stored_json(&doc_text)
        .map_err(|_| ApiErr::invalid("stored fleet policy document is not valid JSON"))?;
    Ok(CurrentPolicy {
        revision: sql_i64(&row[0]).unwrap_or(revision),
        schema: sql_text(&row[1]).unwrap_or_else(|| policy::POLICY_SCHEMA.to_string()),
        digest: sql_text(&row[2]).unwrap_or_default(),
        document,
        actor: sql_text(&row[4]).unwrap_or_default(),
        reason: sql_text(&row[5]).unwrap_or_default(),
        created_at: sql_text(&row[6]).unwrap_or_default(),
        parent_revision: sql_i64(&row[7]),
    })
}

pub fn ensure_lazy_tx(tx: &dyn WriteTx, family: &str) -> RTResult<()> {
    match schema::lazy::ensure(tx, family) {
        Ok(_) => Ok(()),
        Err(schema::lazy::EnsureError::Sqlite(e)) => Err(RTError::Sqlite(e)),
        Err(e) => Err(ApiErr::new(503, "schema-changed", e.to_string()).into()),
    }
}

pub fn format_iso_z(us: i64) -> String {
    let iso = crate::wire::iso_us(us);
    iso.strip_suffix("+00:00")
        .map(|s| format!("{s}Z"))
        .unwrap_or(iso)
}

pub fn unknown_keys(object: &[(String, PyValue)], allowed: &[&str]) -> Vec<String> {
    let allow: HashSet<&str> = allowed.iter().copied().collect();
    let mut extra: Vec<String> = object
        .iter()
        .map(|(k, _)| k.clone())
        .filter(|k| !allow.contains(k.as_str()))
        .collect();
    extra.sort();
    extra.dedup();
    extra
}

pub fn hex_sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn mint_id(prefix: &str) -> String {
    let mut bytes = [0u8; 16];
    let _ = crate::platform::random_bytes(&mut bytes);
    let mut out = String::with_capacity(prefix.len() + 32);
    out.push_str(prefix);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// `fleet_session_presence.validate_repo_identity` + `fleet_hub_policy_api._repo_identity`
pub fn repo_identity_field(raw: Option<&PyValue>) -> Result<Option<String>, ApiErr> {
    let Some(value) = text_field(raw, "repo_identity", false)? else {
        return Ok(None);
    };
    if value.starts_with("github:") || value.contains("://") {
        return Err(ApiErr::invalid(
            "repo_identity must be a canonical hostname/path, not github: prefix",
        ));
    }
    let Some(identity) = validate_repo_identity(&value) else {
        return Err(ApiErr::invalid(
            "repo_identity must be a credential-free canonical id",
        ));
    };
    if !valid_policy_identity(&identity) {
        return Err(ApiErr::invalid(
            "repo_identity must be a credential-free canonical id",
        ));
    }
    Ok(Some(identity))
}

/// `fleet_session_presence.validate_repo_identity`
pub fn validate_repo_identity(raw: &str) -> Option<String> {
    let value = crate::wire::py_trim(raw);
    if value.is_empty() || value.len() > 512 {
        return None;
    }
    if value.contains("://")
        || value.contains('@')
        || value.contains('?')
        || value.contains('#')
        || value.contains('\\')
        || value.chars().any(crate::wire::py_space)
    {
        return None;
    }
    if policy_doc::c0_or_del(value) {
        return None;
    }
    if value.starts_with('/') || value.starts_with('~') {
        return None;
    }
    let parts: Vec<&str> = value.split('/').collect();
    if parts.len() < 2
        || parts
            .iter()
            .any(|p| p.is_empty() || *p == "." || *p == "..")
    {
        return None;
    }
    Some(value.to_string())
}
