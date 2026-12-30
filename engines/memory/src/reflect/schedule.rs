//! Reflect schedule state validation (`memory_reflect_hub.schedule_summary`) and
//! replica anchoring coverage (`memory_reflect_anchors.status`).

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::{Map, Value, json};

use crate::hub_search::{MAX_META_BYTES, load_workspace_hub_settings};
use crate::proposals::ops::blocks;

use super::io::{self, ReflectIoError};

pub const STATE_PATH: &str = ".brigade/memory/reflect/schedule.json";
pub const FAILURES: u64 = 3;
pub const WITHDRAWAL_ATTEMPTS: u64 = 3;
pub const MAX_SCOPE_CARDS: usize = 50_000;
pub const NEAR_LANE: &str = "near_clusters";
pub const LINK_LANE: &str = "link_clusters";
pub const STATE_ERROR: &str = "invalid reflect schedule state. Inspect and remove .brigade/memory/reflect/schedule.json to recover";

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_hex32(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_code(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

fn valid_pins(val: &Value) -> bool {
    let Some(arr) = val.as_array() else {
        return false;
    };
    !arr.is_empty()
        && arr.iter().all(|pin| {
            let Some(p) = pin.as_array() else {
                return false;
            };
            p.len() == 3
                && p[0].is_string()
                && p[1].is_string()
                && p[2].as_u64().is_some()
        })
}

fn valid_submission(digest: &str, pending: &Value) -> bool {
    if !is_hex64(digest) {
        return false;
    }
    let Some(obj) = pending.as_object() else {
        return false;
    };
    let allowed = [
        "client_event_id",
        "proposal_id",
        "refused",
        "pins",
        "attempted_ms",
        "anchor_review_only",
        "lineage_review",
        "withdrawal_event_id",
        "withdrawal_failures",
    ];
    if obj.keys().any(|k| !allowed.contains(&k.as_str())) {
        return false;
    }
    let Some(ceid) = obj.get("client_event_id").and_then(Value::as_str) else {
        return false;
    };
    if io::event_id_ms(ceid).is_none() {
        return false;
    }
    if let Some(pid) = obj.get("proposal_id") {
        if !pid.as_str().is_some_and(|s| io::event_id_ms(s).is_some()) {
            return false;
        }
    }
    if let Some(refused) = obj.get("refused") {
        if !refused.as_str().is_some_and(is_code) {
            return false;
        }
    }
    if obj.contains_key("proposal_id") && obj.contains_key("refused") {
        return false;
    }
    if let Some(pins) = obj.get("pins") {
        if !valid_pins(pins) {
            return false;
        }
    }
    for int_field in ["attempted_ms", "anchor_review_only"] {
        if let Some(v) = obj.get(int_field) {
            if v.as_u64().is_none() {
                return false;
            }
        }
    }
    if let Some(v) = obj.get("lineage_review") {
        if v != &Value::Bool(true) && v.as_u64().is_none() {
            return false;
        }
    }
    if let Some(v) = obj.get("withdrawal_event_id") {
        if !v.as_str().is_some_and(|s| io::event_id_ms(s).is_some()) {
            return false;
        }
    }
    if let Some(v) = obj.get("withdrawal_failures") {
        if !v.as_u64().is_some_and(|n| n <= WITHDRAWAL_ATTEMPTS) {
            return false;
        }
    }
    true
}

pub fn schedule_status(target: &Path) -> Result<Map<String, Value>, String> {
    let state = match io::read_object(&target.join(STATE_PATH), true) {
        Ok(obj) => obj,
        Err(ReflectIoError::NotFound(_)) => {
            let mut m = Map::new();
            m.insert("consecutive_failures".into(), json!(0));
            m.insert("paused".into(), json!(false));
            return Ok(m);
        }
        Err(_) => return Err(STATE_ERROR.into()),
    };
    let Some(count) = state.get("consecutive_failures").and_then(Value::as_u64) else {
        return Err(STATE_ERROR.into());
    };
    let Some(paused) = state.get("paused").and_then(Value::as_bool) else {
        return Err(STATE_ERROR.into());
    };
    if paused != (count >= FAILURES) {
        return Err(STATE_ERROR.into());
    }
    if let Some(binding) = state.get("binding") {
        if !binding.as_str().is_some_and(is_hex64) {
            return Err(STATE_ERROR.into());
        }
    }
    if let Some(subs_val) = state.get("submissions") {
        let Some(subs) = subs_val.as_object() else {
            return Err(STATE_ERROR.into());
        };
        if !subs.is_empty() && !state.contains_key("binding") {
            return Err(STATE_ERROR.into());
        }
        for (digest, pending) in subs {
            if !valid_submission(digest, pending) {
                return Err(STATE_ERROR.into());
            }
        }
    }
    for (lane, cap) in [
        (NEAR_LANE, MAX_SCOPE_CARDS / 2),
        (LINK_LANE, MAX_SCOPE_CARDS),
    ] {
        if let Some(lane_val) = state.get(lane) {
            let Some(lane_obj) = lane_val.as_object() else {
                return Err(STATE_ERROR.into());
            };
            if !lane_obj.is_empty() && !state.contains_key("binding") {
                return Err(STATE_ERROR.into());
            }
            for (scope_name, entries_val) in lane_obj {
                if scope_name.is_empty() || scope_name.len() > 512 {
                    return Err(STATE_ERROR.into());
                }
                let Some(entries) = entries_val.as_object() else {
                    return Err(STATE_ERROR.into());
                };
                if entries.len() > cap {
                    return Err(STATE_ERROR.into());
                }
                for (key, entry_val) in entries {
                    if !is_hex32(key) {
                        return Err(STATE_ERROR.into());
                    }
                    let Some(pair) = entry_val.as_array() else {
                        return Err(STATE_ERROR.into());
                    };
                    if pair.len() != 2 || pair.iter().any(|v| v.as_u64().is_none()) {
                        return Err(STATE_ERROR.into());
                    }
                }
            }
        }
    }
    if let Some(first_lane) = state.get("first_lane") {
        if !matches!(first_lane.as_str(), Some(NEAR_LANE) | Some(LINK_LANE)) {
            return Err(STATE_ERROR.into());
        }
    }
    if let Some(last_status) = state.get("last_status") {
        if !matches!(last_status.as_str(), Some("completed") | Some("failed")) {
            return Err(STATE_ERROR.into());
        }
    }
    Ok(state)
}

pub fn schedule_summary(target: &Path) -> Value {
    match schedule_status(target) {
        Ok(state) => json!({
            "consecutive_failures": state.get("consecutive_failures").cloned().unwrap_or(json!(0)),
            "paused": state.get("paused").cloned().unwrap_or(json!(false)),
        }),
        Err(_) => json!({
            "paused": true,
            "state_error": STATE_ERROR,
        }),
    }
}

pub fn anchoring_status(target: &Path) -> Value {
    let Ok(settings) = load_workspace_hub_settings(target) else {
        return Value::Null;
    };
    if !settings.enabled() {
        return Value::Null;
    }
    let replica_dir = target.join(".brigade/memory/hub/replica");
    let Ok(meta_bytes) = io::read_bytes(
        &replica_dir.join("meta.json"),
        MAX_META_BYTES as usize,
        false,
        true,
    ) else {
        return Value::Null;
    };
    let Some(meta_bytes) = meta_bytes else {
        return Value::Null;
    };
    let Ok(Value::Object(meta)) = serde_json::from_slice::<Value>(&meta_bytes) else {
        return Value::Null;
    };
    if meta.is_empty() {
        return Value::Null;
    }
    let heads_path = match meta.get("heads_sha256").and_then(Value::as_str) {
        Some(digest) if is_hex64(digest) => replica_dir.join(format!("heads-{digest}.json")),
        None => replica_dir.join("heads.json"),
        Some(_) => return Value::Null,
    };
    let Ok(Some(heads_bytes)) = io::read_bytes(
        &heads_path,
        settings.replica_max_bytes as usize,
        false,
        true,
    ) else {
        return Value::Null;
    };
    let Ok(Value::Object(heads_map)) = serde_json::from_slice::<Value>(&heads_bytes) else {
        return Value::Null;
    };
    let read_scopes: BTreeSet<&str> = settings.read_scopes.iter().map(String::as_str).collect();
    let mut clean = 0usize;
    let mut anchored = 0usize;
    for head in heads_map.values() {
        let Some(obj) = head.as_object() else {
            continue;
        };
        let Some(scope) = obj.get("scope").and_then(Value::as_str) else {
            continue;
        };
        if !read_scopes.contains(scope) {
            continue;
        }
        if obj.get("scan_state").and_then(Value::as_str) != Some("clean")
            || obj.get("state").and_then(Value::as_str) != Some("live")
        {
            continue;
        }
        clean += 1;
        if let Some(text) = obj.get("text").and_then(Value::as_str) {
            if let Ok(card_blocks) = blocks(text) {
                if card_blocks.iter().all(|b| b.block_id.is_some()) {
                    anchored += 1;
                }
            }
        }
    }
    let fraction = if clean > 0 {
        json!(anchored as f64 / clean as f64)
    } else {
        Value::Null
    };
    json!({
        "anchored_cards": anchored,
        "clean_live_cards": clean,
        "fraction": fraction,
        "source": "replica",
    })
}
