//! Native `POST /messages` `events_*` API-only handlers matching
//! `fleet_hub_events.handle` for `events_list`, `events_unsubscribe`, unknown
//! `events_*` actions, and disabled-events refusals (`404 events_disabled`).
//!
//! `events_subscribe` (when events are enabled) performs outbound webhook
//! callback verification and stays on the Python upstream.
use super::{ColdReply, dedup_pyvalue, sha256_hex};
use crate::{
    policy::PyValue,
    wire,
    writer::{ApplyError, Command, WriteTx},
};
use rusqlite::types::Value;
use serde_json::json;

pub const MESSAGE_CREATED: &str = "message.created";
pub const CLAIM_EXPIRED: &str = "claim.expired";
pub const RUN_FAILED: &str = "run.failed";

fn events_error(status: u16, code: &str, reason: &str) -> ColdReply {
    ColdReply::new(
        status,
        wire::object(&[("error", wire::quote(reason)), ("code", wire::quote(code))]),
    )
}

/// Reply for any `events_*` action when events are disabled on the hub.
pub fn handle_disabled() -> ColdReply {
    events_error(404, "events_disabled", "events are disabled on this hub")
}

/// Reply for an unrecognized `events_*` action when events are enabled.
pub fn handle_unknown_action() -> ColdReply {
    events_error(400, "events_invalid_arguments", "unknown events action")
}

fn text_schema(description: &str) -> String {
    wire::object(&[
        ("type", wire::quote("string")),
        ("minLength", "1".into()),
        ("maxLength", "128".into()),
        ("description", wire::quote(description)),
    ])
}

fn str_type() -> String {
    wire::object(&[("type", wire::quote("string"))])
}

/// Exact `{"events": fleet_hub_events.definitions()}` JSON response.
pub fn definitions_reply() -> ColdReply {
    let node = text_schema("Hub node id.");
    let msg_created = wire::object(&[
        ("name", wire::quote(MESSAGE_CREATED)),
        (
            "description",
            wire::quote(
                "A message was delivered to this principal's inbox. The payload carries ids only; \
                 read the message with the inbox tool.",
            ),
        ),
        ("delivery", wire::array([wire::quote("webhook")])),
        (
            "inputSchema",
            wire::object(&[
                ("type", wire::quote("object")),
                (
                    "properties",
                    wire::object(&[(
                        "recipient",
                        text_schema("Inbox to watch. Defaults to, and must equal, the caller."),
                    )]),
                ),
                ("additionalProperties", "false".into()),
            ]),
        ),
        (
            "payloadSchema",
            wire::object(&[
                ("type", wire::quote("object")),
                (
                    "properties",
                    wire::object(&[
                        ("message_id", str_type()),
                        ("recipient", str_type()),
                        ("sender", str_type()),
                        (
                            "priority",
                            wire::object(&[(
                                "enum",
                                wire::array([
                                    wire::quote("low"),
                                    wire::quote("normal"),
                                    wire::quote("high"),
                                    wire::quote("urgent"),
                                ]),
                            )]),
                        ),
                        (
                            "kind",
                            wire::object(&[(
                                "enum",
                                wire::array([
                                    wire::quote("message"),
                                    wire::quote("question"),
                                    wire::quote("completion"),
                                    wire::quote("operator_question"),
                                ]),
                            )]),
                        ),
                        ("created_at", str_type()),
                    ]),
                ),
                (
                    "required",
                    wire::array([
                        wire::quote("message_id"),
                        wire::quote("recipient"),
                        wire::quote("sender"),
                        wire::quote("priority"),
                        wire::quote("created_at"),
                    ]),
                ),
                ("additionalProperties", "false".into()),
            ]),
        ),
    ]);

    let claim_expired = wire::object(&[
        ("name", wire::quote(CLAIM_EXPIRED)),
        (
            "description",
            wire::quote(
                "A repository claim ran past its lease without a renewal or release. \
                 target_ref is a keyed reference, not the target.",
            ),
        ),
        ("delivery", wire::array([wire::quote("webhook")])),
        (
            "inputSchema",
            wire::object(&[
                ("type", wire::quote("object")),
                ("properties", wire::object(&[("owner_node", node.clone())])),
                ("additionalProperties", "false".into()),
            ]),
        ),
        (
            "payloadSchema",
            wire::object(&[
                ("type", wire::quote("object")),
                (
                    "properties",
                    wire::object(&[
                        ("owner_node", str_type()),
                        ("target_ref", str_type()),
                        ("expired_at", str_type()),
                    ]),
                ),
                (
                    "required",
                    wire::array([
                        wire::quote("owner_node"),
                        wire::quote("target_ref"),
                        wire::quote("expired_at"),
                    ]),
                ),
                ("additionalProperties", "false".into()),
            ]),
        ),
    ]);

    let run_failed = wire::object(&[
        ("name", wire::quote(RUN_FAILED)),
        (
            "description",
            wire::quote("A run on a fleet node reported run.failed."),
        ),
        ("delivery", wire::array([wire::quote("webhook")])),
        (
            "inputSchema",
            wire::object(&[
                ("type", wire::quote("object")),
                ("properties", wire::object(&[("node_id", node)])),
                ("additionalProperties", "false".into()),
            ]),
        ),
        (
            "payloadSchema",
            wire::object(&[
                ("type", wire::quote("object")),
                (
                    "properties",
                    wire::object(&[
                        ("node_id", str_type()),
                        ("run_ref", str_type()),
                        (
                            "exit_status",
                            wire::object(&[("type", wire::quote("integer"))]),
                        ),
                        ("failed_at", str_type()),
                    ]),
                ),
                ("required", wire::array([wire::quote("node_id")])),
                ("additionalProperties", "false".into()),
            ]),
        ),
    ]);

    ColdReply::new(
        200,
        wire::object(&[(
            "events",
            wire::array([msg_created, claim_expired, run_failed]),
        )]),
    )
}

/// Handle `events_list` when events are enabled.
pub fn handle_events_list(raw: &PyValue) -> ColdReply {
    let deduped = dedup_pyvalue(raw);
    let Some(entries) = deduped.as_object() else {
        return events_error(400, "events_invalid_arguments", "invalid_arguments");
    };
    if entries.iter().any(|(k, _)| k != "action") {
        return events_error(400, "events_invalid_arguments", "invalid_arguments");
    }
    definitions_reply()
}

fn valid_id(s: &str) -> bool {
    let rest = s.strip_prefix("agent:").unwrap_or(s);
    let b = rest.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && b[0].is_ascii_alphanumeric()
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

fn obj_get<'a>(entries: &'a [(String, PyValue)], key: &str) -> Option<&'a PyValue> {
    entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn normalized_arguments(
    name: &str,
    arguments: Option<&PyValue>,
    caller: &str,
) -> Result<String, ColdReply> {
    let allowed_key = match name {
        MESSAGE_CREATED => "recipient",
        CLAIM_EXPIRED => "owner_node",
        RUN_FAILED => "node_id",
        _ => {
            return Err(events_error(
                400,
                "events_invalid_arguments",
                "invalid_arguments",
            ));
        }
    };
    let entries: &[(String, PyValue)] = match arguments {
        None => &[],
        Some(PyValue::Object(e)) => e.as_slice(),
        Some(_) => {
            return Err(events_error(
                400,
                "events_invalid_arguments",
                "invalid_arguments",
            ));
        }
    };
    for (k, v) in entries {
        if k != allowed_key {
            return Err(events_error(
                400,
                "events_invalid_arguments",
                "invalid_arguments",
            ));
        }
        let PyValue::Str(s) = v else {
            return Err(events_error(
                400,
                "events_invalid_arguments",
                "invalid_arguments",
            ));
        };
        if !valid_id(s) {
            return Err(events_error(
                400,
                "events_invalid_arguments",
                "invalid_arguments",
            ));
        }
    }
    if name == MESSAGE_CREATED {
        let recipient = match obj_get(entries, "recipient") {
            Some(PyValue::Str(s)) => s.as_str(),
            _ => caller,
        };
        if recipient != caller {
            return Err(events_error(403, "events_forbidden", "forbidden"));
        }
        return Ok(format!("{{\"recipient\":{}}}", wire::quote(caller)));
    }
    match obj_get(entries, allowed_key) {
        Some(PyValue::Str(v)) => Ok(format!(
            "{{{}:{}}}",
            wire::quote(allowed_key),
            wire::quote(v)
        )),
        _ => Ok("{}".into()),
    }
}

fn parse_delivery_without_secret(delivery: Option<&PyValue>) -> Result<String, ColdReply> {
    let Some(PyValue::Object(entries)) = delivery else {
        return Err(events_error(
            400,
            "events_invalid_arguments",
            "invalid_arguments",
        ));
    };
    if entries.len() != 2 {
        return Err(events_error(
            400,
            "events_invalid_arguments",
            "invalid_arguments",
        ));
    }
    let Some(PyValue::Str(mode)) = obj_get(entries, "mode") else {
        return Err(events_error(
            400,
            "events_invalid_arguments",
            "invalid_arguments",
        ));
    };
    let Some(PyValue::Str(url)) = obj_get(entries, "url") else {
        return Err(events_error(
            400,
            "events_invalid_arguments",
            "invalid_arguments",
        ));
    };
    if mode != "webhook" {
        return Err(events_error(
            400,
            "events_invalid_arguments",
            "invalid_arguments",
        ));
    }
    Ok(url.clone())
}

/// Deterministic subscription ID matching `mcp_events.subscription_id`.
pub fn subscription_id(owner: &str, url: &str, name: &str, canonical: &str) -> String {
    let list = wire::array([
        wire::quote(owner),
        wire::quote(url),
        wire::quote(name),
        wire::quote(canonical),
    ]);
    format!("sub_{}", sha256_hex(list.as_bytes()))
}

/// Parse and validate `events_unsubscribe` arguments, returning the target subscription ID.
pub fn parse_unsubscribe(raw: &PyValue, caller: &str) -> Result<String, ColdReply> {
    let deduped = dedup_pyvalue(raw);
    let Some(all_entries) = deduped.as_object() else {
        return Err(events_error(
            400,
            "events_invalid_arguments",
            "invalid_arguments",
        ));
    };
    let params: Vec<(String, PyValue)> = all_entries
        .iter()
        .filter(|(k, _)| k != "action")
        .cloned()
        .collect();
    if params.len() == 1 && params[0].0 == "id" {
        if let PyValue::Str(sid) = &params[0].1 {
            return Ok(sid.clone());
        }
    }
    for (k, _) in &params {
        if !matches!(k.as_str(), "name" | "arguments" | "delivery") {
            return Err(events_error(
                400,
                "events_invalid_arguments",
                "invalid_arguments",
            ));
        }
    }
    let Some(PyValue::Str(name)) = obj_get(&params, "name") else {
        return Err(events_error(
            400,
            "events_invalid_arguments",
            "invalid_arguments",
        ));
    };
    if !matches!(name.as_str(), MESSAGE_CREATED | CLAIM_EXPIRED | RUN_FAILED) {
        return Err(events_error(
            400,
            "events_invalid_arguments",
            "invalid_arguments",
        ));
    }
    let canonical = normalized_arguments(name, obj_get(&params, "arguments"), caller)?;
    let url = parse_delivery_without_secret(obj_get(&params, "delivery"))?;
    Ok(subscription_id(caller, &url, name, &canonical))
}

/// Shared-writer command for `POST /messages` `action="events_unsubscribe"`.
pub struct UnsubscribeCommand {
    pub caller: String,
    pub sid: String,
}

impl Command for UnsubscribeCommand {
    fn apply(&self, tx: &dyn WriteTx) -> Result<serde_json::Value, ApplyError> {
        let node_active = !tx
            .query(
                "SELECT 1 FROM nodes WHERE node_id=?1 AND revoked_at IS NULL",
                &[Value::Text(self.caller.clone())],
            )?
            .is_empty();
        let principal_active = if node_active {
            true
        } else {
            !tx.query(
                "SELECT 1 FROM fleet_message_principals WHERE principal_id=?1 AND revoked_at IS NULL",
                &[Value::Text(self.caller.clone())],
            )?
            .is_empty()
        };
        if !principal_active {
            let reply = events_error(
                403,
                "message_sender_inactive",
                "sender is not an active hub principal",
            );
            return Err(ApplyError::Refused(
                json!({ "status": reply.status, "body": reply.body }),
            ));
        }
        tx.execute(
            "DELETE FROM fleet_event_subscriptions WHERE id=?1 AND principal_id=?2",
            &[
                Value::Text(self.sid.clone()),
                Value::Text(self.caller.clone()),
            ],
        )?;
        tx.execute(
            "DELETE FROM fleet_event_deliveries WHERE subscription_id=?1 \
             AND subscription_id NOT IN (SELECT id FROM fleet_event_subscriptions)",
            &[Value::Text(self.sid.clone())],
        )?;
        Ok(json!({ "status": 200, "body": "{}" }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::parse_json;

    #[test]
    fn events_list_rejects_extra_args() {
        let ok = handle_events_list(&parse_json(r#"{"action":"events_list"}"#).unwrap());
        assert_eq!(ok.status, 200);
        assert!(ok.body.contains(r#""name": "message.created""#));
        assert!(ok.body.contains(r#""name": "claim.expired""#));
        assert!(ok.body.contains(r#""name": "run.failed""#));

        let bad = handle_events_list(&parse_json(r#"{"action":"events_list","extra":1}"#).unwrap());
        assert_eq!(bad.status, 400);
        assert_eq!(
            bad.body,
            r#"{"error": "invalid_arguments", "code": "events_invalid_arguments"}"#
        );
    }

    #[test]
    fn unsubscribe_by_id_and_by_tuple() {
        let by_id = parse_unsubscribe(
            &parse_json(r#"{"action":"events_unsubscribe","id":"sub_123"}"#).unwrap(),
            "node-a",
        )
        .unwrap();
        assert_eq!(by_id, "sub_123");

        let by_tuple = parse_unsubscribe(
            &parse_json(
                r#"{"action":"events_unsubscribe","name":"message.created","delivery":{"mode":"webhook","url":"https://example.com/hook"}}"#,
            )
            .unwrap(),
            "node-a",
        )
        .unwrap();
        assert!(by_tuple.starts_with("sub_"));
        assert_eq!(by_tuple.len(), 68);

        let forbidden = parse_unsubscribe(
            &parse_json(
                r#"{"action":"events_unsubscribe","name":"message.created","arguments":{"recipient":"node-b"},"delivery":{"mode":"webhook","url":"https://example.com/hook"}}"#,
            )
            .unwrap(),
            "node-a",
        )
        .unwrap_err();
        assert_eq!(forbidden.status, 403);
        assert_eq!(
            forbidden.body,
            r#"{"error": "forbidden", "code": "events_forbidden"}"#
        );
    }
}
