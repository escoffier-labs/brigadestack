//! Native handlers for `delegation-create` and `delegation-show`, plus
//! `validate_delegation` for `resolve`/`prepare`.
//!
//! Mirrors `src/brigade/fleet_policy_delegation.py`.

use super::{
    ApiErr, RTResult, fetch_current_tx, format_iso_z, get_field, mint_id, py_obj, sql_i64, sql_text,
};
use crate::policy::{self, Outcome, PyValue};
use crate::policy_doc;
use crate::wire;
use crate::writer::WriteTx;
use rusqlite::types::Value as SqlValue;

pub const DELEGATION_SCHEMA: &str = "brigade.fleet_policy_delegation.v1";

const DELEGATION_PUBLIC_KEYS: [&str; 20] = [
    "schema",
    "delegation_id",
    "launch_authorized",
    "consumer",
    "adapter",
    "parent_request_id",
    "decision_id",
    "reservation_id",
    "session_id",
    "repo_identity",
    "seat",
    "workload",
    "policy_version",
    "policy_digest",
    "origin_node",
    "target_machine",
    "target_node",
    "source_revision",
    "created_at",
    "expires_at",
];

fn validate_source_revision(raw: Option<&PyValue>) -> Result<String, ApiErr> {
    let Some(s) = raw.and_then(PyValue::as_str) else {
        return Err(ApiErr::invalid(
            "source_revision must be a 40-character lowercase hexadecimal sha",
        ));
    };
    if s.len() != 40
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ApiErr::invalid(
            "source_revision must be a 40-character lowercase hexadecimal sha",
        ));
    }
    Ok(s.to_string())
}

fn validate_text(raw: Option<&PyValue>, field: &str, limit: usize) -> Result<String, ApiErr> {
    let Some(s) = raw.and_then(PyValue::as_str) else {
        return Err(ApiErr::invalid(format!(
            "delegation field '{field}' is required and must be a non-empty string"
        )));
    };
    let trimmed = wire::py_trim(s);
    if trimmed.is_empty() {
        return Err(ApiErr::invalid(format!(
            "delegation field '{field}' is required and must be a non-empty string"
        )));
    }
    if policy_doc::char_len(s) > limit {
        return Err(ApiErr::invalid(format!(
            "delegation field '{field}' exceeds {limit} characters"
        )));
    }
    if policy_doc::c0_or_del(s) {
        return Err(ApiErr::invalid(format!(
            "delegation field '{field}' must not contain control characters"
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_repo_identity(repo: &str) -> Result<(), ApiErr> {
    if repo.starts_with("github:") || has_protocol_prefix(repo) {
        return Err(ApiErr::invalid(
            "repo_identity must be a canonical hostname/path, not github: prefix",
        ));
    }
    if policy_doc::c0_or_del(repo) {
        return Err(ApiErr::invalid(
            "repo_identity must not contain control characters",
        ));
    }
    Ok(())
}

fn has_protocol_prefix(s: &str) -> bool {
    let Some((scheme, _)) = s.split_once("://") else {
        return false;
    };
    !scheme.is_empty()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
}

fn ensure_schema_tx(tx: &dyn WriteTx) -> RTResult<()> {
    let has_table = !tx
        .query(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='fleet_policy_delegations'",
            &[],
        )?
        .is_empty();
    if has_table {
        return Ok(());
    }
    tx.execute(
        "CREATE TABLE IF NOT EXISTS fleet_policy_delegations (\
            delegation_id TEXT NOT NULL PRIMARY KEY,\
            parent_request_id TEXT NOT NULL,\
            origin_node TEXT NOT NULL,\
            decision_id TEXT NOT NULL,\
            reservation_id TEXT NOT NULL,\
            session_id TEXT NOT NULL,\
            consumer TEXT NOT NULL,\
            adapter TEXT NOT NULL,\
            repo_identity TEXT NOT NULL,\
            seat TEXT NOT NULL,\
            workload TEXT NOT NULL,\
            policy_version INTEGER NOT NULL,\
            policy_digest TEXT NOT NULL,\
            target_machine TEXT NOT NULL,\
            target_node TEXT NOT NULL,\
            source_revision TEXT NOT NULL,\
            parent_metadata TEXT,\
            created_at TEXT NOT NULL,\
            expires_at TEXT NOT NULL,\
            document TEXT NOT NULL\
        )",
        &[],
    )?;
    tx.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_delegation_parent_origin \
         ON fleet_policy_delegations (origin_node, parent_request_id)",
        &[],
    )?;
    tx.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_delegation_decision \
         ON fleet_policy_delegations (decision_id)",
        &[],
    )?;
    Ok(())
}

fn public_projection(envelope: &PyValue) -> PyValue {
    let mut fields = Vec::with_capacity(DELEGATION_PUBLIC_KEYS.len());
    for key in DELEGATION_PUBLIC_KEYS {
        let val = envelope.get(key).cloned().unwrap_or(PyValue::Null);
        fields.push((key.to_string(), val));
    }
    PyValue::Object(fields)
}

/// `POST /policy` action `delegation-create`
pub fn handle_delegation_create(
    tx: &dyn WriteTx,
    payload: &[(String, PyValue)],
    caller_node: &str,
    clock: Option<&str>,
) -> RTResult<Outcome> {
    ensure_schema_tx(tx)?;
    let parent_request_id = validate_text(
        get_field(payload, "parent_request_id"),
        "parent_request_id",
        512,
    )?;
    let source_revision = validate_source_revision(get_field(payload, "source_revision"))?;
    let decision_id = validate_text(get_field(payload, "decision_id"), "decision_id", 512)?;
    let parent_metadata = get_field(payload, "parent_metadata");

    let rows = tx.query(
        "SELECT document, origin_node, reservation_id, selected_machine, selected_seat, \
         policy_version, policy_digest, session_id, consumer, repo_identity, workload \
         FROM fleet_route_decisions WHERE decision_id=?",
        &[SqlValue::Text(decision_id.clone())],
    )?;
    let Some(row) = rows.first() else {
        return Err(ApiErr::invalid(format!(
            "fleet routing decision {} does not exist",
            policy_doc::py_repr(&decision_id)
        ))
        .into());
    };
    let origin_node = sql_text(&row[1]).unwrap_or_default();
    let reservation_id = sql_text(&row[2]).unwrap_or_default();
    let selected_machine = sql_text(&row[3]).unwrap_or_default();
    let selected_seat = sql_text(&row[4]).unwrap_or_default();
    let policy_version = sql_i64(&row[5]).unwrap_or(0);
    let policy_digest = sql_text(&row[6]).unwrap_or_default();
    let session_id = sql_text(&row[7]).unwrap_or_default();
    let consumer = sql_text(&row[8]).unwrap_or_default();
    let repo_identity = sql_text(&row[9]).unwrap_or_default();
    let workload = sql_text(&row[10]).unwrap_or_default();

    if caller_node != origin_node {
        return Err(
            ApiErr::forbidden("only the decision origin node may create a delegation").into(),
        );
    }
    if consumer != "brigade-run" {
        return Err(ApiErr::invalid("delegation requires consumer 'brigade-run'").into());
    }
    if repo_identity.is_empty() {
        return Err(ApiErr::invalid("decision has no repository identity").into());
    }
    validate_repo_identity(&repo_identity)?;

    let current = fetch_current_tx(tx)?;
    if policy_version != current.revision || policy_digest != current.digest {
        return Err(ApiErr::conflict(
            "policy-mismatch: current policy does not match the decision",
        )
        .into());
    }
    if selected_machine.is_empty() {
        return Err(ApiErr::invalid("decision has no selected target machine").into());
    }
    let target_node = current
        .document
        .get("machines")
        .and_then(|m| m.get(&selected_machine))
        .and_then(|r| r.get("node_id"))
        .and_then(PyValue::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| {
            ApiErr::invalid(format!(
                "target machine {} has no enrolled node",
                policy_doc::py_repr(&selected_machine)
            ))
        })?;
    if target_node == caller_node {
        return Err(ApiErr::invalid("delegation requires a remote target node").into());
    }
    if reservation_id.is_empty() {
        return Err(ApiErr::invalid("decision has no reservation").into());
    }

    let res_rows = tx.query(
        "SELECT state, accepted, expires_at FROM fleet_reservations WHERE reservation_id=?",
        &[SqlValue::Text(reservation_id.clone())],
    )?;
    let Some(res_row) = res_rows.first() else {
        return Err(ApiErr::invalid("decision reservation is not active").into());
    };
    if sql_text(&res_row[0]).as_deref() == Some("released") {
        return Err(ApiErr::invalid("decision reservation is not active").into());
    }
    let expires_at_str = sql_text(&res_row[2]).unwrap_or_default();
    let now_us = wire::epoch_us(clock);
    let Some(res_exp_us) = policy::parse_iso_us(&expires_at_str) else {
        return Err(ApiErr::invalid("decision reservation has expired").into());
    };
    if res_exp_us <= now_us {
        return Err(ApiErr::invalid("decision reservation has expired").into());
    }

    let existing = tx.query(
        "SELECT delegation_id, parent_request_id, origin_node, decision_id, \
         source_revision, reservation_id, repo_identity, document \
         FROM fleet_policy_delegations \
         WHERE (origin_node=? AND parent_request_id=?) OR decision_id=?",
        &[
            SqlValue::Text(caller_node.to_string()),
            SqlValue::Text(parent_request_id.clone()),
            SqlValue::Text(decision_id.clone()),
        ],
    )?;
    if let Some(ex) = existing.first() {
        let ex_parent = sql_text(&ex[1]).unwrap_or_default();
        let ex_origin = sql_text(&ex[2]).unwrap_or_default();
        let ex_decision = sql_text(&ex[3]).unwrap_or_default();
        let ex_sha = sql_text(&ex[4]).unwrap_or_default();
        let ex_res = sql_text(&ex[5]).unwrap_or_default();
        let ex_repo = sql_text(&ex[6]).unwrap_or_default();
        let ex_doc = sql_text(&ex[7]).unwrap_or_default();
        if ex_parent == parent_request_id
            && ex_origin == caller_node
            && ex_decision == decision_id
            && ex_sha == source_revision
            && ex_res == reservation_id
            && ex_repo == repo_identity
        {
            let parsed = policy::parse_json(&ex_doc)
                .map_err(|_| ApiErr::invalid("stored delegation document is invalid JSON"))?;
            return Ok(Outcome::Json(200, parsed));
        }
        return Err(ApiErr::conflict(
            "delegation context conflict for parent_request_id or decision_id",
        )
        .into());
    }

    let delegation_id = mint_id("del-");
    let created_at = format_iso_z(now_us);
    let envelope = py_obj(vec![
        ("schema", PyValue::s(DELEGATION_SCHEMA)),
        ("delegation_id", PyValue::s(&delegation_id)),
        ("launch_authorized", PyValue::Bool(false)),
        ("consumer", PyValue::s("brigade-run")),
        ("adapter", PyValue::s("t3-fleet")),
        ("parent_request_id", PyValue::s(&parent_request_id)),
        ("decision_id", PyValue::s(&decision_id)),
        ("reservation_id", PyValue::s(&reservation_id)),
        ("session_id", PyValue::s(&session_id)),
        ("repo_identity", PyValue::s(&repo_identity)),
        ("seat", PyValue::s(&selected_seat)),
        ("workload", PyValue::s(&workload)),
        ("policy_version", PyValue::Int(current.revision)),
        ("policy_digest", PyValue::s(&current.digest)),
        ("origin_node", PyValue::s(caller_node)),
        ("target_machine", PyValue::s(&selected_machine)),
        ("target_node", PyValue::s(&target_node)),
        ("source_revision", PyValue::s(&source_revision)),
        ("created_at", PyValue::s(&created_at)),
        ("expires_at", PyValue::s(&expires_at_str)),
    ]);

    let parent_meta_str = match parent_metadata {
        None | Some(PyValue::Null) => SqlValue::Null,
        Some(v) => SqlValue::Text(v.to_json()),
    };
    let doc_json = sorted_py_json(&envelope);

    tx.execute(
        "INSERT INTO fleet_policy_delegations (\
            delegation_id, parent_request_id, origin_node, decision_id, reservation_id,\
            session_id, consumer, adapter, repo_identity, seat, workload,\
            policy_version, policy_digest, target_machine, target_node,\
            source_revision, parent_metadata, created_at, expires_at, document\
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            SqlValue::Text(delegation_id),
            SqlValue::Text(parent_request_id),
            SqlValue::Text(caller_node.to_string()),
            SqlValue::Text(decision_id),
            SqlValue::Text(reservation_id),
            SqlValue::Text(session_id),
            SqlValue::Text("brigade-run".to_string()),
            SqlValue::Text("t3-fleet".to_string()),
            SqlValue::Text(repo_identity),
            SqlValue::Text(selected_seat),
            SqlValue::Text(workload),
            SqlValue::Integer(current.revision),
            SqlValue::Text(current.digest),
            SqlValue::Text(selected_machine),
            SqlValue::Text(target_node),
            SqlValue::Text(source_revision),
            parent_meta_str,
            SqlValue::Text(created_at),
            SqlValue::Text(expires_at_str),
            SqlValue::Text(doc_json),
        ],
    )?;

    Ok(Outcome::Json(200, public_projection(&envelope)))
}

/// `POST /policy` action `delegation-show`
pub fn handle_delegation_show(
    tx: &dyn WriteTx,
    payload: &[(String, PyValue)],
    caller_node: &str,
    clock: Option<&str>,
) -> RTResult<Outcome> {
    let delegation_id =
        super::text_field(get_field(payload, "delegation_id"), "delegation_id", true)?.unwrap();
    let env = validate_delegation_tx(tx, &delegation_id, caller_node, "read", clock)?;
    Ok(Outcome::Json(200, env))
}

/// `fleet_policy_delegation.validate_delegation`
pub fn validate_delegation_tx(
    tx: &dyn WriteTx,
    delegation_id: &str,
    caller_node: &str,
    phase: &str,
    clock: Option<&str>,
) -> RTResult<PyValue> {
    if !matches!(phase, "read" | "prepare" | "launch") {
        return Err(ApiErr::invalid(format!(
            "invalid delegation validation phase: {}",
            policy_doc::py_repr(phase)
        ))
        .into());
    }
    ensure_schema_tx(tx)?;

    let rows = tx.query(
        "SELECT delegation_id, parent_request_id, origin_node, decision_id, \
         reservation_id, session_id, consumer, adapter, repo_identity, \
         seat, workload, policy_version, policy_digest, target_machine, \
         target_node, source_revision, created_at, expires_at, document \
         FROM fleet_policy_delegations WHERE delegation_id=?",
        &[SqlValue::Text(delegation_id.to_string())],
    )?;
    let Some(row) = rows.first() else {
        return Err(ApiErr::invalid(format!(
            "delegation {} does not exist",
            policy_doc::py_repr(delegation_id)
        ))
        .into());
    };
    let origin_node = sql_text(&row[2]).unwrap_or_default();
    let reservation_id = sql_text(&row[4]).unwrap_or_default();
    let policy_version = sql_i64(&row[11]).unwrap_or(0);
    let policy_digest = sql_text(&row[12]).unwrap_or_default();
    let target_machine = sql_text(&row[13]).unwrap_or_default();
    let target_node = sql_text(&row[14]).unwrap_or_default();
    let doc_json = sql_text(&row[18]).unwrap_or_default();

    if phase == "read" {
        if caller_node != origin_node && caller_node != target_node {
            return Err(ApiErr::forbidden(
                "only the owning origin or selected target node may view this delegation",
            )
            .into());
        }
    } else if caller_node != target_node {
        return Err(ApiErr::forbidden(
            "only the selected target node may prepare or launch this delegation",
        )
        .into());
    }

    let current = fetch_current_tx(tx)?;
    if policy_version != current.revision || policy_digest != current.digest {
        return Err(
            ApiErr::conflict("policy-mismatch: current policy does not match delegation").into(),
        );
    }

    let res_rows = tx.query(
        "SELECT state, accepted, expires_at FROM fleet_reservations WHERE reservation_id=?",
        &[SqlValue::Text(reservation_id)],
    )?;
    let Some(res_row) = res_rows.first() else {
        return Err(ApiErr::invalid("delegation reservation is not active").into());
    };
    if sql_text(&res_row[0]).as_deref() == Some("released") {
        return Err(ApiErr::invalid("delegation reservation is not active").into());
    }
    let accepted = sql_i64(&res_row[1]).unwrap_or(0) != 0;
    let expires_at_str = sql_text(&res_row[2]).unwrap_or_default();
    let now_us = wire::epoch_us(clock);
    let Some(res_exp_us) = policy::parse_iso_us(&expires_at_str) else {
        return Err(ApiErr::invalid("delegation reservation has expired").into());
    };
    if res_exp_us <= now_us {
        return Err(ApiErr::invalid("delegation reservation has expired").into());
    }
    if phase == "launch" && !accepted {
        return Err(
            ApiErr::invalid("delegation reservation has not been accepted for execution").into(),
        );
    }

    let target_record = current
        .document
        .get("machines")
        .and_then(|m| m.get(&target_machine));
    let target_ok = target_record.is_some_and(|rec| {
        rec.get("node_id").and_then(PyValue::as_str) == Some(target_node.as_str())
            && rec.get("enabled").and_then(PyValue::as_bool) != Some(false)
    });
    if !target_ok {
        return Err(ApiErr::invalid(format!(
            "target machine {} is unavailable",
            policy_doc::py_repr(&target_machine)
        ))
        .into());
    }

    let envelope = policy::parse_json(&doc_json)
        .map_err(|_| ApiErr::invalid("stored delegation document is invalid JSON"))?;
    Ok(public_projection(&envelope))
}

fn sorted_py_json(val: &PyValue) -> String {
    match val {
        PyValue::Object(fields) => {
            let mut sorted = fields.clone();
            sorted.sort_by(|(a, _), (b, _)| a.cmp(b));
            PyValue::Object(sorted).to_json()
        }
        other => other.to_json(),
    }
}
