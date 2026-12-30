//! Native `POST /messages` `keys_publish` action (`fleet_hub_message_keys.publish`).
//!
//! Uses `PyValue` so the stored `record` JSON preserves the client's exact key order.
use super::{
    Fail, Reply, error_reply, pack, python_answer, require_active, require_generation, sealed, t,
    text_of,
};
use crate::{
    claims::json_value,
    cold::identity::{HubIdentityError, decode_binary, require_current_hub},
    policy::PyValue,
    wire::object,
    writer::{ApplyError, Command, WriteTx},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

const REQUIRED_FIELDS: [&str; 9] = [
    "v",
    "principal",
    "hub",
    "kid",
    "sig_pub",
    "enc_pub",
    "suites",
    "created_at",
    "self_sig",
];
const OPTIONAL_FIELDS: [&str; 3] = ["transport", "prev_kid", "prev_sig"];

pub struct PublishKey {
    pub caller: String,
    pub key: String,
    pub raw: PyValue,
}

fn obj_get<'a>(entries: &'a [(String, PyValue)], key: &str) -> Option<&'a PyValue> {
    entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn decode_bin_fail(val: Option<&PyValue>, size: usize) -> Result<Vec<u8>, Fail> {
    decode_binary(val, size).map_err(|_| Fail::error("invalid mesh binary format"))
}

struct ValidatedRecord<'a> {
    record: &'a PyValue,
    hub: &'a str,
    kid: &'a str,
    created_at: &'a str,
    created_us: i64,
    prev_kid: Option<&'a str>,
    has_prev_sig: bool,
}

fn validate_record<'a>(record: &'a PyValue, caller: &str) -> Result<ValidatedRecord<'a>, Fail> {
    let Some(entries) = record.as_object() else {
        return Err(Fail::error("invalid mesh key record"));
    };
    for req in REQUIRED_FIELDS {
        if obj_get(entries, req).is_none() {
            return Err(Fail::error("invalid mesh key record"));
        }
    }
    for (k, _) in entries {
        if !REQUIRED_FIELDS.contains(&k.as_str()) && !OPTIONAL_FIELDS.contains(&k.as_str()) {
            return Err(Fail::error("invalid mesh key record"));
        }
    }
    if !matches!(obj_get(entries, "principal"), Some(PyValue::Str(p)) if p == caller) {
        return Err(Fail::Forbidden {
            message: "key principal must match caller".into(),
            code: "principal_key_mismatch",
        });
    }
    let v_ok = matches!(
        obj_get(entries, "v"),
        Some(PyValue::Int(1) | PyValue::UInt(1))
    );
    let suites_ok = matches!(
        obj_get(entries, "suites"),
        Some(PyValue::Array(items)) if items.len() == 1 && matches!(&items[0], PyValue::Str(s) if s == "bm1")
    );
    if !v_ok || !suites_ok {
        return Err(Fail::error("unsupported mesh key record"));
    }
    let Some(PyValue::Str(hub)) = obj_get(entries, "hub") else {
        return Err(Fail::error("invalid mesh hub id"));
    };
    let Some(hub_rest) = hub.strip_prefix("h_") else {
        return Err(Fail::error("invalid mesh hub id"));
    };
    let hub_rest_val = PyValue::Str(hub_rest.to_owned());
    decode_bin_fail(Some(&hub_rest_val), 16)?;

    let sig = decode_bin_fail(obj_get(entries, "sig_pub"), 32)?;
    let enc = decode_bin_fail(obj_get(entries, "enc_pub"), 1216)?;
    let mut hasher = Sha256::new();
    hasher.update(b"brigade-mesh/v1/kid\0");
    hasher.update(&sig);
    hasher.update(&enc);
    let expected_kid = format!("k1_{}", URL_SAFE_NO_PAD.encode(&hasher.finalize()[..16]));
    let kid = match obj_get(entries, "kid") {
        Some(PyValue::Str(k)) if *k == expected_kid => k.as_str(),
        _ => return Err(Fail::error("mesh key id does not match public keys")),
    };

    let (created_at, created_us) = match obj_get(entries, "created_at") {
        Some(PyValue::Str(ts)) => match sealed::timestamp_us(ts) {
            Some(us) => (ts.as_str(), us),
            None => return Err(Fail::error("invalid mesh timestamp")),
        },
        _ => return Err(Fail::error("invalid mesh timestamp")),
    };

    decode_bin_fail(obj_get(entries, "self_sig"), 64)?;

    let prev_kid = if let Some(pk_val) = obj_get(entries, "prev_kid") {
        let PyValue::Str(pk) = pk_val else {
            return Err(Fail::error("invalid previous key id"));
        };
        let Some(pk_rest) = pk.strip_prefix("k1_") else {
            return Err(Fail::error("invalid previous key id"));
        };
        let pk_rest_val = PyValue::Str(pk_rest.to_owned());
        decode_bin_fail(Some(&pk_rest_val), 16)?;
        Some(pk.as_str())
    } else {
        None
    };

    let has_prev_sig = if let Some(ps_val) = obj_get(entries, "prev_sig") {
        decode_bin_fail(Some(ps_val), 64)?;
        true
    } else {
        false
    };

    if let Some(transport) = obj_get(entries, "transport") {
        let ok = match transport.as_object() {
            Some(t_entries) if t_entries.len() == 1 && t_entries[0].0 == "iroh" => {
                matches!(
                    &t_entries[0].1,
                    PyValue::Str(s) if s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                )
            }
            _ => false,
        };
        if !ok {
            return Err(Fail::error("invalid mesh transport"));
        }
    }

    Ok(ValidatedRecord {
        record,
        hub: hub.as_str(),
        kid,
        created_at,
        created_us,
        prev_kid,
        has_prev_sig,
    })
}

fn format_key_entry(row: &[rusqlite::types::Value]) -> String {
    let names = [
        "principal_id",
        "kid",
        "record",
        "state",
        "created_at",
        "retired_at",
        "revoked_at",
        "compromised_from",
    ];
    let fields: Vec<(&str, String)> = names
        .iter()
        .zip(row)
        .map(|(k, v)| {
            (
                *k,
                if *k == "record" {
                    text_of(v).unwrap_or("null").to_string()
                } else {
                    json_value(v)
                },
            )
        })
        .collect();
    object(&fields)
}

fn publish(tx: &dyn WriteTx, raw: &PyValue, caller: &str, key: &str) -> Result<Reply, Fail> {
    require_active(tx, caller)?;
    require_generation(
        tx,
        caller,
        key,
        "key publication credential generation changed",
    )?;
    let Some(entries) = raw.as_object() else {
        return Err(Fail::error("keys_publish requires a record"));
    };
    if entries.len() != 2
        || obj_get(entries, "action").is_none()
        || obj_get(entries, "record").is_none()
    {
        return Err(Fail::error("keys_publish requires a record"));
    }
    let validated = validate_record(obj_get(entries, "record").unwrap(), caller)?;
    let existing = tx.query(
        "SELECT state FROM fleet_message_keys WHERE kid=?",
        &[t(validated.kid)],
    )?;
    if let Some(row) = existing.first() {
        let code = if text_of(&row[0]) == Some("revoked") {
            "principal_key_revoked"
        } else {
            "principal_key_exists"
        };
        return Err(Fail::conflict("key id was already published", code));
    }
    match require_current_hub(tx, validated.hub) {
        Ok(_) => {}
        Err(HubIdentityError::InvalidIdentity) => {
            return Err(Fail::code(
                "installed Hub identity metadata is invalid",
                "hub_identity_invalid",
            ));
        }
        Err(HubIdentityError::InvalidMigration) => {
            return Err(Fail::code(
                "installed Hub migration metadata is invalid",
                "hub_identity_invalid",
            ));
        }
        Err(HubIdentityError::IdentityChanged) => {
            return Err(Fail::conflict(
                "Hub identity changed",
                "hub_identity_changed",
            ));
        }
        Err(HubIdentityError::FallbackPython) => return Err(Fail::Python),
        Err(HubIdentityError::Sql(e)) => return Err(Fail::Sql(e)),
    }
    let active = tx.query(
        "SELECT kid,created_at FROM fleet_message_keys WHERE principal_id=? AND state='active'",
        &[t(caller)],
    )?;
    if let Some(row) = active.first() {
        let active_kid = text_of(&row[0]).unwrap_or_default();
        let active_created = text_of(&row[1]).unwrap_or_default();
        if validated.prev_kid != Some(active_kid) || !validated.has_prev_sig {
            return Err(Fail::conflict(
                "replacement requires the current previous key",
                "principal_key_exists",
            ));
        }
        let active_us = sealed::timestamp_us(active_created).ok_or(Fail::Python)?;
        if validated.created_us <= active_us {
            return Err(Fail::error("replacement key creation time must increase"));
        }
        tx.execute(
            "UPDATE fleet_message_keys SET state='retired',retired_at=? WHERE kid=?",
            &[t(validated.created_at), t(active_kid)],
        )?;
    }
    let record_json = validated.record.to_json();
    tx.execute(
        "INSERT INTO fleet_message_keys(principal_id,kid,record,state,created_at) VALUES(?,?,?,'active',?)",
        &[t(caller), t(validated.kid), t(&record_json), t(validated.created_at)],
    )?;
    let inserted = tx.query(
        "SELECT principal_id,kid,record,state,created_at,retired_at,revoked_at,compromised_from \
         FROM fleet_message_keys WHERE kid=?",
        &[t(validated.kid)],
    )?;
    let row = inserted.first().ok_or(Fail::Python)?;
    Ok((201, object(&[("key", format_key_entry(row))])))
}

impl Command for PublishKey {
    fn apply(&self, tx: &dyn WriteTx) -> Result<Json, ApplyError> {
        if crate::schema::newer_than_supported(tx)? {
            return Err(ApplyError::Refused(pack(error_reply(
                503,
                crate::schema::NEWER_SCHEMA,
            ))));
        }
        match publish(tx, &self.raw, &self.caller, &self.key) {
            Ok(reply) => Ok(pack(reply)),
            Err(Fail::Python) => Err(ApplyError::Refused(python_answer())),
            Err(Fail::Sql(e)) => Err(e.into()),
            Err(fail) => Err(ApplyError::Refused(pack(fail.reply().unwrap()))),
        }
    }
}
