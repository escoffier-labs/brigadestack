//! Read-only Tier 0 preflight verification (`memory_tier0_preflight.py`).

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::{Map, Value, json};

use crate::proposals::preview_v2_from_ops;

use super::candidates::{evidence_roots, resolved};
use super::io;
use super::policy::{CLASSES, SCHEMA as POLICY_SCHEMA};
use super::propose::translate_candidate;

pub const PREFLIGHT_SCHEMA: &str = "brigade.memory-tier0-preflight.v1";
pub const POLICY_DOC_SCHEMA: &str = "brigade.memory-tier0-policy.v1";

pub fn policy_payload() -> Value {
    json!({
        "schema": POLICY_DOC_SCHEMA,
        "policy_schema": POLICY_SCHEMA,
        "tier": 0,
        "allowed_kinds": ["reinforce", "stale-newer-evidence"],
        "allowed_op_classes": CLASSES,
        "requires_zero_contrary": true,
        "requires_zero_review_evidence": true,
        "requires_zero_unresolved_evidence": true,
        "requires_single_card": true,
        "requires_clean_snapshot": true,
    })
}

fn check_entry(code: &str, ok: bool, explanation: &str) -> Value {
    json!({
        "code": code,
        "state": if ok { "pass" } else { "fail" },
        "explanation": explanation,
    })
}

pub fn preflight_payload_with_policy(
    target: &Path,
    candidate_id: &str,
    policy_path: Option<&str>,
) -> Value {
    let mut allowed_classes: BTreeSet<String> = CLASSES.iter().map(|s| (*s).to_string()).collect();
    if let Some(rel) = policy_path {
        let Ok(clean) = io::relative(rel) else {
            let mut payload = json!({
                "schema": PREFLIGHT_SCHEMA,
                "candidate_id": candidate_id,
                "eligible": false,
                "tier": 2,
                "status": "refused",
                "reasons": ["invalid_policy_path"],
                "checks": [check_entry("policy_path", false, "policy path must be target-relative")],
                "op_classes": [],
            });
            let digest = io::sha256(&io::json_bytes(&payload));
            payload
                .as_object_mut()
                .unwrap()
                .insert("digest".into(), json!(digest));
            return payload;
        };
        let Ok(obj) = io::read_object(&target.join(&clean), false) else {
            let mut payload = json!({
                "schema": PREFLIGHT_SCHEMA,
                "candidate_id": candidate_id,
                "eligible": false,
                "tier": 2,
                "status": "refused",
                "reasons": ["unreadable_policy"],
                "checks": [check_entry("policy_load", false, "cannot read diagnostic policy JSON")],
                "op_classes": [],
            });
            let digest = io::sha256(&io::json_bytes(&payload));
            payload
                .as_object_mut()
                .unwrap()
                .insert("digest".into(), json!(digest));
            return payload;
        };
        if let Some(arr) = obj.get("tier0_op_classes").and_then(Value::as_array) {
            allowed_classes = arr
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect();
        }
    }
    evaluate_preflight(target, candidate_id, None, &allowed_classes)
}

pub fn preflight_payload(
    target: &Path,
    candidate_id: &str,
    candidate_override: Option<&Value>,
) -> Value {
    let allowed_classes: BTreeSet<String> = CLASSES.iter().map(|s| (*s).to_string()).collect();
    evaluate_preflight(target, candidate_id, candidate_override, &allowed_classes)
}

fn evaluate_preflight(
    target: &Path,
    candidate_id: &str,
    candidate_override: Option<&Value>,
    allowed_classes: &BTreeSet<String>,
) -> Value {
    let candidate = match candidate_override {
        Some(c) => Some(c.clone()),
        None => super::load_candidate(target, candidate_id).ok().flatten(),
    };

    let Some(cand) = candidate else {
        let mut payload = json!({
            "schema": PREFLIGHT_SCHEMA,
            "candidate_id": candidate_id,
            "eligible": false,
            "tier": 2,
            "status": "refused",
            "reasons": ["candidate_not_found"],
            "checks": [check_entry("candidate_exists", false, "candidate not found")],
            "op_classes": [],
        });
        let digest = io::sha256(&io::json_bytes(&payload));
        payload
            .as_object_mut()
            .unwrap()
            .insert("digest".into(), json!(digest));
        return payload;
    };

    let mut checks: Vec<Value> = Vec::new();
    let mut reasons: Vec<String> = Vec::new();

    let kind = cand.get("kind").and_then(Value::as_str).unwrap_or("");
    let kind_ok = matches!(kind, "reinforce" | "stale-newer-evidence");
    checks.push(check_entry(
        "candidate_kind",
        kind_ok,
        if kind_ok {
            kind
        } else {
            "unsupported kind for tier 0"
        },
    ));
    if !kind_ok {
        reasons.push("unsupported_kind".into());
    }

    let tier = cand.get("tier").and_then(Value::as_i64).unwrap_or(2);
    let tier_ok = tier == 0;
    checks.push(check_entry(
        "candidate_tier",
        tier_ok,
        if tier_ok {
            "tier 0"
        } else {
            "candidate is not tier 0"
        },
    ));
    if !tier_ok {
        reasons.push("tier_not_zero".into());
    }

    let no_contrary = cand
        .get("contrary_ids")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty);
    checks.push(check_entry(
        "zero_contrary",
        no_contrary,
        if no_contrary {
            "no contrary evidence"
        } else {
            "contrary evidence present"
        },
    ));
    if !no_contrary {
        reasons.push("contrary_evidence_present".into());
    }

    let no_review = cand
        .get("review_evidence_ids")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty);
    checks.push(check_entry(
        "zero_review_evidence",
        no_review,
        if no_review {
            "no review-only evidence"
        } else {
            "review evidence present"
        },
    ));
    if !no_review {
        reasons.push("review_evidence_present".into());
    }

    let no_unresolved = cand
        .get("unresolved_evidence_ids")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty);
    checks.push(check_entry(
        "zero_unresolved_evidence",
        no_unresolved,
        if no_unresolved {
            "all evidence resolved"
        } else {
            "unresolved evidence present"
        },
    ));
    if !no_unresolved {
        reasons.push("unresolved_evidence_present".into());
    }

    let card_paths = cand.get("card_paths").and_then(Value::as_object);
    let single_card = card_paths.is_some_and(|m| m.len() == 1);
    checks.push(check_entry(
        "single_card",
        single_card,
        if single_card {
            "single target card"
        } else {
            "candidate must target one card"
        },
    ));
    if !single_card {
        reasons.push("not_single_card".into());
    }

    let mut card_text: Option<String> = None;
    let mut card_rel: Option<String> = None;
    let mut snapshot_ok = false;
    if let Some(paths) = card_paths {
        if paths.len() == 1 {
            let (cid_key, pval) = paths.iter().next().unwrap();
            if let Some(rel) = pval.as_str() {
                card_rel = Some(rel.to_string());
                if let Ok(Some(text)) =
                    io::read_text(&target.join(rel), io::MAX_CARD_BYTES, false, false)
                {
                    let expected = cand
                        .get("base_sha256")
                        .and_then(Value::as_object)
                        .and_then(|m| m.get(cid_key))
                        .and_then(Value::as_str);
                    let actual = io::sha256(text.as_bytes());
                    snapshot_ok = expected == Some(actual.as_str());
                    card_text = Some(text);
                }
            }
        }
    }
    checks.push(check_entry(
        "snapshot_binding",
        snapshot_ok,
        if snapshot_ok {
            "base_sha256 matches live card"
        } else {
            "card missing or modified since reflect run"
        },
    ));
    if !snapshot_ok {
        reasons.push("snapshot_mismatch".into());
    }

    let ev_ids: Vec<String> = cand
        .get("evidence_ids")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let ev_ok = !ev_ids.is_empty()
        && evidence_roots(target)
            .and_then(|roots| resolved(target, &ev_ids, &roots))
            .is_ok_and(|res| ev_ids.iter().all(|id| res.contains_key(id)));
    checks.push(check_entry(
        "evidence_resolved",
        ev_ok,
        if ev_ok {
            "all evidence refs resolve"
        } else {
            "missing or unresolved evidence"
        },
    ));
    if !ev_ok {
        reasons.push("evidence_unresolved".into());
    }

    let mut op_classes: Vec<String> = Vec::new();
    let mut compose_ok = false;
    let mut compose_detail = "skipped due to earlier failures".to_string();
    if reasons.is_empty() {
        if let Some(ref text) = card_text {
            match translate_candidate(target, &cand, text) {
                Ok(trans) => {
                    op_classes = trans.op_classes.clone();
                    let classes_ok = !op_classes.is_empty()
                        && op_classes.iter().all(|c| allowed_classes.contains(c));
                    if !classes_ok {
                        reasons.push("disallowed_op_class".into());
                        compose_detail = "operation class outside tier 0 policy".into();
                    } else {
                        match preview_v2_from_ops(
                            target,
                            &trans.source_paths,
                            &trans.ops,
                            &format!("preflight {candidate_id}"),
                        ) {
                            Ok(_) => {
                                compose_ok = true;
                                compose_detail = "v2 proposal composition succeeded".into();
                            }
                            Err(e) => {
                                reasons.push("compose_failed".into());
                                compose_detail = e;
                            }
                        }
                    }
                }
                Err(e) => {
                    reasons.push("translation_failed".into());
                    compose_detail = e;
                }
            }
        }
    }
    checks.push(check_entry("proposal_compose", compose_ok, &compose_detail));

    let eligible = reasons.is_empty();
    let mut obj = Map::new();
    obj.insert("schema".into(), json!(PREFLIGHT_SCHEMA));
    obj.insert("candidate_id".into(), json!(candidate_id));
    if let Some(rel) = card_rel {
        obj.insert("card_path".into(), json!(rel));
    }
    obj.insert("kind".into(), json!(kind));
    obj.insert("tier".into(), json!(if eligible { 0 } else { 2 }));
    obj.insert("eligible".into(), json!(eligible));
    obj.insert(
        "status".into(),
        json!(if eligible { "eligible" } else { "refused" }),
    );
    obj.insert("op_classes".into(), json!(op_classes));
    obj.insert("reasons".into(), json!(reasons));
    obj.insert("checks".into(), Value::Array(checks));
    let payload = Value::Object(obj);
    let digest = io::sha256(&io::json_bytes(&payload));
    let mut final_obj = match payload {
        Value::Object(m) => m,
        _ => unreachable!(),
    };
    final_obj.insert("digest".into(), json!(digest));
    Value::Object(final_obj)
}
