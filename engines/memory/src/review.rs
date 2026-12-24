//! Read-only promotion review queue (`memory_review.py`).
//!
//! Ranks local `trust: agent-unreviewed` cards using authenticated interactive
//! hook recall ledgers (`.brigade/work/claude-hooks/recall/*.json`) and legacy
//! `card-reads.json` timestamps. Offline only; never contacts a hub.

use crate::cards::discover;
use crate::config::config_or_default;
use crate::frontmatter::Frontmatter;
use crate::identity::card_identity_from_text;
use crate::{Error, Result, fsio, pytime};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

pub const REVIEW_SCHEMA: &str = "brigade.memory-review.v1";

fn valid_scope(scope: &str) -> bool {
    if scope == "fleet" {
        return true;
    }
    for prefix in ["repo:", "collection:", "principal:"] {
        if let Some(rest) = scope.strip_prefix(prefix) {
            return !rest.is_empty()
                && rest.len() <= 200
                && rest
                    .chars()
                    .all(|c| (33..=126).contains(&(c as u32)) && !matches!(c, '*' | '"' | '\\'));
        }
    }
    false
}

fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    const BLOCK: usize = 64;
    let mut k_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        k_block[..digest.len()].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let final_digest = outer.finalize();

    let mut hex = String::with_capacity(64);
    for b in final_digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn decode_hex_32(raw: &str) -> Option<[u8; 32]> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[2 * i])?;
        let lo = hex_nibble(bytes[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn workspace_key(target: &Path) -> Option<[u8; 32]> {
    let path = target.join(".brigade/receipt-signing-key");
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let raw = fsio::read_bounded(&path, 256).ok()?;
    let text = std::str::from_utf8(&raw).ok()?;
    decode_hex_32(text)
}

fn encode_json_ascii(value: &serde_json::Value) -> String {
    let raw = serde_json::to_string(value).unwrap_or_default();
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if (ch as u32) < 0x80 {
            out.push(ch);
        } else {
            let mut buf = [0u16; 2];
            for code_unit in ch.encode_utf16(&mut buf) {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "\\u{code_unit:04x}");
            }
        }
    }
    out
}

fn authenticated_opens(
    target: &Path,
    key: &[u8; 32],
    rel_posix: &str,
    value: &serde_json::Value,
    mac: &str,
) -> bool {
    if mac.len() != 64 || !mac.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return false;
    }
    let payload = serde_json::json!([
        "brigade.memory-use.v1",
        target.to_string_lossy(),
        rel_posix,
        value,
    ]);
    let msg = encode_json_ascii(&payload);
    let expected = hmac_sha256_hex(key, msg.as_bytes());
    constant_time_eq(mac.as_bytes(), expected.as_bytes())
}

fn load_opens(target: &Path, today_days: i64) -> HashMap<String, (HashSet<String>, BTreeSet<i64>)> {
    let mut result: HashMap<String, (HashSet<String>, BTreeSet<i64>)> = HashMap::new();
    let Some(key) = workspace_key(target) else {
        return result;
    };
    let root = target.join(".brigade/work/claude-hooks/recall");
    if !root.is_dir() {
        return result;
    }
    let Ok(entries) = std::fs::read_dir(&root) else {
        return result;
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();
    paths.sort();

    for path in paths {
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let Ok(raw) = fsio::read_bounded(&path, fsio::MAX_STATE_BYTES) else {
            continue;
        };
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) else {
            continue;
        };
        let Some(obj) = val.as_object() else {
            continue;
        };
        let Some(open_days_val) = obj.get("interactive_open_days").filter(|v| v.is_object()) else {
            continue;
        };
        let Some(mac) = obj.get("interactive_open_auth").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(rel_posix) = fsio::posix_relative(&path, target) else {
            continue;
        };
        if !authenticated_opens(target, &key, &rel_posix, open_days_val, mac) {
            continue;
        }
        let opened: HashSet<&str> = obj
            .get("opened")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();

        if let Some(map) = open_days_val.as_object() {
            for (card_key, days_val) in map {
                if !opened.contains(card_key.as_str()) {
                    continue;
                }
                let Some(days_arr) = days_val.as_array() else {
                    continue;
                };
                let mut valid = BTreeSet::new();
                for d in days_arr.iter().filter_map(|v| v.as_str()) {
                    if let Some(parsed) = pytime::parse_iso_date(d) {
                        if parsed <= today_days {
                            valid.insert(parsed);
                        }
                    }
                }
                if valid.is_empty() {
                    continue;
                }
                let entry = result.entry(card_key.clone()).or_default();
                entry.0.insert(stem.clone());
                entry.1.extend(valid);
            }
        }
    }

    result
}

fn load_legacy_reads(target: &Path, today_days: i64) -> BTreeMap<String, i64> {
    let mut out = BTreeMap::new();
    let path = target.join(".brigade/memory/card-reads.json");
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return out;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return out;
    }
    let Ok(raw) = fsio::read_bounded(&path, fsio::MAX_STATE_BYTES) else {
        return out;
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return out;
    };
    let Some(last_read) = val.get("last_read").and_then(|v| v.as_object()) else {
        return out;
    };
    for (k, v) in last_read {
        if let Some(d) = v.as_str().and_then(pytime::parse_iso_date) {
            if d <= today_days {
                out.insert(k.clone(), d);
            }
        }
    }
    out
}

fn today_utc_days() -> i64 {
    (pytime::now_seconds() as i64).div_euclid(86_400)
}

fn fmt_date_days(days: i64) -> String {
    let (y, m, d) = pytime::civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

fn fmt_py_general(n: f64) -> String {
    if n == 0.0 {
        return "0".to_string();
    }
    let rounded = (n * 1_000_000.0).round() / 1_000_000.0;
    if rounded.fract() == 0.0 && rounded.abs() < 1e15 {
        format!("{}", rounded as i64)
    } else {
        let s = format!("{rounded:.6}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

/// Build the `brigade.memory-review.v1` JSON payload (`memory_review.review_payload`).
pub fn review_payload(target: &Path) -> Result<serde_json::Value> {
    let target = fsio::resolve(&fsio::expand_user(target));
    if !target.is_dir() {
        return Err(Error::Invalid(format!(
            "--target is not a directory: {}",
            target.display()
        )));
    }
    let today_days = today_utc_days();
    let opens = load_opens(&target, today_days);
    let legacy_reads = load_legacy_reads(&target, today_days);
    let cfg = config_or_default(&target).unwrap_or_default();

    struct Row {
        card_id: String,
        path: String,
        scope: Option<String>,
        score: f64,
        interactive_sessions: usize,
        distinct_days: usize,
        last_interactive_read: Option<String>,
        last_recorded_read: Option<String>,
        recency_points: f64,
    }

    let mut raw_rows = Vec::new();
    for card in discover(&target, &cfg).unwrap_or_default() {
        let Ok(bytes) = fsio::read_bounded(&card.path, fsio::MAX_CARD_BYTES) else {
            continue;
        };
        let Ok(body) = fsio::decode_text(&bytes) else {
            continue;
        };
        let fm = Frontmatter::parse(&body);
        if fm.str("trust") != Some("agent-unreviewed") {
            continue;
        }
        let card_id = card_identity_from_text(&body, &card.rel);
        let scope = fm
            .str("scope")
            .filter(|s| valid_scope(s))
            .map(str::to_string);
        raw_rows.push((card_id, card.rel, scope));
    }

    let mut id_counts: HashMap<String, usize> = HashMap::new();
    for (cid, _, _) in &raw_rows {
        *id_counts.entry(cid.clone()).or_insert(0) += 1;
    }

    let mut rows: Vec<Row> = raw_rows
        .into_iter()
        .map(|(card_id, path, scope)| {
            let unique = id_counts.get(&card_id).copied().unwrap_or(0) == 1;
            let (sessions, days) = if unique {
                opens
                    .get(&card_id)
                    .map(|(s, d)| (s.len(), d.clone()))
                    .unwrap_or_default()
            } else {
                (0, BTreeSet::new())
            };
            let last = days.iter().next_back().copied();
            let legacy = [card_id.as_str(), path.as_str()]
                .iter()
                .filter_map(|k| legacy_reads.get(*k).copied())
                .max();
            let recency = match last {
                Some(d) => {
                    let delta = (today_days - d).max(0) as f64;
                    ((1.0 / (1.0 + delta)) * 1_000_000.0).round() / 1_000_000.0
                }
                None => 0.0,
            };
            let score = (100 * sessions + 10 * days.len()) as f64 + recency;
            Row {
                card_id,
                path,
                scope,
                score,
                interactive_sessions: sessions,
                distinct_days: days.len(),
                last_interactive_read: last.map(fmt_date_days),
                last_recorded_read: legacy.map(fmt_date_days),
                recency_points: recency,
            }
        })
        .collect();

    // Stable sort descending by score, preserving path order for ties.
    rows.sort_by(|a, b| b.score.total_cmp(&a.score));

    let items: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            let score_val = if r.recency_points == 0.0 {
                serde_json::json!(r.score as i64)
            } else {
                serde_json::json!(r.score)
            };
            let recency_val = if r.recency_points == 0.0 {
                serde_json::json!(0)
            } else {
                serde_json::json!(r.recency_points)
            };
            serde_json::json!({
                "card_id": r.card_id,
                "path": r.path,
                "scope": r.scope,
                "use": {
                    "score": score_val,
                    "interactive_sessions": r.interactive_sessions,
                    "distinct_days": r.distinct_days,
                    "hub_total_reads": null,
                    "last_interactive_read": r.last_interactive_read,
                    "last_recorded_read": r.last_recorded_read,
                    "recency_points": recency_val,
                }
            })
        })
        .collect();
    let total = items.len();

    Ok(serde_json::json!({
        "schema": REVIEW_SCHEMA,
        "items": items,
        "total": total,
        "offline": true,
    }))
}

/// Format `memory review` text output matching Python.
pub fn format_review_text(payload: &serde_json::Value) -> String {
    let total = payload["total"].as_u64().unwrap_or(0);
    let mut lines = vec![format!(
        "Promotion review: {total} unreviewed card(s), local snapshots only"
    )];
    if let Some(items) = payload["items"].as_array() {
        for row in items {
            let label = row["path"].as_str().map(str::to_string).unwrap_or_else(|| {
                let scope = row["scope"].as_str().unwrap_or("None");
                let cid = row["card_id"].as_str().unwrap_or("");
                format!("{scope}/{cid}")
            });
            let u = &row["use"];
            let score = fmt_py_general(u["score"].as_f64().unwrap_or(0.0));
            let sessions = u["interactive_sessions"].as_u64().unwrap_or(0);
            let days = u["distinct_days"].as_u64().unwrap_or(0);
            let hub_reads = u["hub_total_reads"]
                .as_i64()
                .map(|n| n.to_string())
                .unwrap_or_else(|| "None".into());
            let last_open = u["last_interactive_read"].as_str().unwrap_or("None");
            let last_rec = u["last_recorded_read"].as_str().unwrap_or("None");
            let recency = fmt_py_general(u["recency_points"].as_f64().unwrap_or(0.0));
            lines.push(format!(
                "  {label} score={score} sessions={sessions} days={days} \
                 hub_reads={hub_reads} last_open={last_open} \
                 last_recorded={last_rec} recency={recency}"
            ));
        }
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn review_lists_only_agent_unreviewed_and_credits_signed_opens() {
        let dir = tempdir().unwrap();
        let target = fsio::resolve(dir.path());
        std::fs::create_dir_all(target.join("memory/cards")).unwrap();
        std::fs::write(
            target.join("memory/cards/unrev.md"),
            "---\nid: card-0123abcd-0123-4abc-8def-0123456789ab\ntrust: agent-unreviewed\nscope: fleet\n---\nBody\n",
        )
        .unwrap();
        std::fs::write(
            target.join("memory/cards/rev.md"),
            "---\ntrust: human-reviewed\n---\nBody\n",
        )
        .unwrap();

        let key_hex = "01".repeat(32);
        std::fs::create_dir_all(target.join(".brigade/work/claude-hooks/recall")).unwrap();
        std::fs::write(target.join(".brigade/receipt-signing-key"), &key_hex).unwrap();
        let key = decode_hex_32(&key_hex).unwrap();
        let today = fmt_date_days(today_utc_days());
        let open_days = serde_json::json!({
            "card-0123abcd-0123-4abc-8def-0123456789ab": [today],
        });
        let rel = ".brigade/work/claude-hooks/recall/sess1.json";
        let msg = encode_json_ascii(&serde_json::json!([
            "brigade.memory-use.v1",
            target.to_string_lossy(),
            rel,
            open_days,
        ]));
        let mac = hmac_sha256_hex(&key, msg.as_bytes());
        let ledger = serde_json::json!({
            "opened": ["card-0123abcd-0123-4abc-8def-0123456789ab"],
            "interactive_open_days": open_days,
            "interactive_open_auth": mac,
        });
        std::fs::write(target.join(rel), serde_json::to_string(&ledger).unwrap()).unwrap();

        let payload = review_payload(&target).unwrap();
        assert_eq!(payload["schema"], REVIEW_SCHEMA);
        assert_eq!(payload["total"], 1);
        assert_eq!(payload["offline"], true);
        let item = &payload["items"][0];
        assert_eq!(item["use"]["interactive_sessions"], 1);
        assert_eq!(item["use"]["distinct_days"], 1);
        assert_eq!(item["use"]["score"], 111.0);
    }
}
