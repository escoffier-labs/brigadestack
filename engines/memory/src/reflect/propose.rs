//! Translate reflect candidates into v2 consolidation proposals (`memory_proposal_v2_reflect.py`).

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::{Map, Value, json};

use crate::frontmatter::Frontmatter;
use crate::identity::card_identity;
use crate::proposals::create_v2_from_ops;
use crate::proposals::ops::{anchor_card_text, blocks};
use crate::pytime::parse_timestamp_micros;

use super::candidates::{evidence_id, evidence_refs};
use super::evidence::EvidenceLog;
use super::io;

pub struct CandidateTranslation {
    pub source_paths: Vec<String>,
    pub ops: Vec<Map<String, Value>>,
    pub op_classes: Vec<String>,
}

pub fn translate_candidate(
    target: &Path,
    candidate: &Value,
    card_text: &str,
) -> Result<CandidateTranslation, String> {
    let kind = candidate.get("kind").and_then(Value::as_str).unwrap_or("");
    if !matches!(kind, "reinforce" | "stale-newer-evidence" | "duplicate") {
        return Err(format!(
            "no valid deterministic ops for candidate kind: {kind}"
        ));
    }
    let contrary_empty = candidate
        .get("contrary_ids")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty);
    let review_empty = candidate
        .get("review_evidence_ids")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty);
    let unresolved_empty = candidate
        .get("unresolved_evidence_ids")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty);
    if !contrary_empty || !review_empty || !unresolved_empty {
        return Err("no valid deterministic ops for unresolved or contrary evidence".into());
    }
    if kind == "duplicate" {
        let scope_count = candidate
            .get("scope")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        if scope_count > 1 {
            return Err("cannot merge duplicate cards across different scopes".into());
        }
    }
    let card_paths = candidate
        .get("card_paths")
        .and_then(Value::as_object)
        .ok_or_else(|| "reflect candidate missing card_paths".to_string())?;
    if card_paths.is_empty() {
        return Err("reflect candidate has no card_paths".into());
    }
    let mut source_paths: Vec<(String, String)> = card_paths
        .iter()
        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
        .collect();
    source_paths.sort_by(|a, b| a.1.cmp(&b.1));

    let base_hashes = candidate.get("base_sha256").and_then(Value::as_object);
    let ledger = EvidenceLog::load_checked(target).map_err(|e| e.to_string())?;
    for (idx, (cid_key, rel_path)) in source_paths.iter().enumerate() {
        let live_text = if idx == 0 {
            card_text.to_string()
        } else {
            io::read_text(&target.join(rel_path), io::MAX_CARD_BYTES, false, false)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("card not found: {rel_path}"))?
        };
        if let Some(expected) = base_hashes
            .and_then(|m| m.get(cid_key))
            .and_then(Value::as_str)
        {
            let actual = io::sha256(live_text.as_bytes());
            if actual != expected {
                return Err("candidate base hash drift".into());
            }
        }
        let card_meta = Frontmatter::parse(&live_text);
        let identity = card_identity(&card_meta, rel_path);
        let existing_refs: BTreeSet<String> = evidence_refs(&card_meta)
            .into_iter()
            .map(|r| evidence_id(&r))
            .collect();
        let ref_str = super::evidence::fm_str(&card_meta, "last_consolidated")
            .filter(|s| parse_timestamp_micros(s).is_some())
            .or_else(|| {
                super::evidence::fm_first_str(
                    &card_meta,
                    &["last_reviewed", "last_reviewed_at", "reviewed_at"],
                )
            });
        let cutoff_micros = ref_str.and_then(parse_timestamp_micros);
        let cutoff_days = ref_str.and_then(crate::pytime::parse_iso_date);
        for key in std::iter::once(identity.card_id.as_str())
            .chain(identity.aliases.iter().map(String::as_str))
        {
            if let Some(rows) = ledger.by_identity.get(key) {
                for row in rows {
                    if matches!(row.kind.as_str(), "opposite-polarity" | "negative-outcome") {
                        let norm_id = evidence_id(&row.evidence_id);
                        if existing_refs.contains(&norm_id) {
                            continue;
                        }
                        let row_ts = parse_timestamp_micros(&row.ts).unwrap_or(0);
                        let active = if let Some(days) = cutoff_days {
                            row_ts.div_euclid(86_400_000_000) > days
                        } else {
                            cutoff_micros.is_none_or(|c| row_ts > c)
                        };
                        if active {
                            return Err(
                                "live contrary or negative-outcome evidence blocks proposal".into(),
                            );
                        }
                    }
                }
            }
        }
    }

    let (_, primary_path) = source_paths[0].clone();

    let ev_ids: Vec<String> = candidate
        .get("evidence_ids")
        .and_then(Value::as_array)
        .ok_or_else(|| "reflect candidate missing evidence_ids".to_string())?
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();
    if ev_ids.is_empty() {
        return Err("reflect candidate has no evidence_ids".into());
    }

    let anchored = anchor_card_text(card_text, &primary_path).map_err(|e| e.message)?;
    let addressable = blocks(&anchored).map_err(|e| e.message)?;
    let Some(block) = addressable.first() else {
        return Err("no addressable claim block in card".into());
    };
    let Some(block_id) = block.block_id.as_deref() else {
        return Err("claim block missing anchor id".into());
    };

    let meta = Frontmatter::parse(card_text);
    let existing_refs: BTreeSet<String> = evidence_refs(&meta)
        .into_iter()
        .map(|r| evidence_id(&r))
        .collect();
    let has_new_evidence = ev_ids.iter().any(|r| !existing_refs.contains(r));

    let mut ops: Vec<Map<String, Value>> = Vec::new();
    let mut op_classes: BTreeSet<String> = BTreeSet::new();

    if kind == "stale-newer-evidence" || has_new_evidence {
        let mut op = Map::new();
        op.insert("type".into(), json!("append_evidence"));
        op.insert("card_path".into(), json!(primary_path));
        op.insert("block_id".into(), json!(block_id));
        op.insert("expected_block_hash".into(), json!(block.sha256));
        op.insert("evidence_ids".into(), json!(ev_ids));
        if kind == "stale-newer-evidence" {
            let identity = card_identity(&meta, &primary_path);
            let ev_set: BTreeSet<&str> = ev_ids.iter().map(String::as_str).collect();
            let mut best_ts: Option<(i64, String)> = None;
            for key in std::iter::once(identity.card_id.as_str())
                .chain(identity.aliases.iter().map(String::as_str))
            {
                if let Some(rows) = ledger.by_identity.get(key) {
                    for row in rows {
                        let norm_id = evidence_id(&row.evidence_id);
                        if ev_set.contains(norm_id.as_str()) {
                            let ts_micros = parse_timestamp_micros(&row.ts).unwrap_or(0);
                            if best_ts.as_ref().is_none_or(|(b, _)| ts_micros > *b) {
                                best_ts = Some((ts_micros, row.ts.clone()));
                            }
                        }
                    }
                }
            }
            if let Some((_, stamp)) = best_ts {
                op.insert("last_consolidated".into(), json!(stamp));
            }
        }
        ops.push(op);
        op_classes.insert("append_evidence".into());
    }

    if kind == "duplicate" {
        for (_, other_path) in source_paths.iter().skip(1) {
            let mut op = Map::new();
            op.insert("type".into(), json!("merge_exact_duplicates"));
            op.insert("card_path".into(), json!(primary_path));
            op.insert("block_id".into(), json!(block_id));
            op.insert("expected_block_hash".into(), json!(block.sha256));
            op.insert("other_card".into(), json!(other_path));
            ops.push(op);
            op_classes.insert("merge_exact_duplicates".into());
        }
    }

    if ops.is_empty() {
        return Err("no valid delta ops remain".into());
    }

    Ok(CandidateTranslation {
        source_paths: source_paths.into_iter().map(|(_, p)| p).collect(),
        ops,
        op_classes: op_classes.into_iter().collect(),
    })
}

pub fn propose_candidate(
    target: &Path,
    candidate: &Value,
    reason: Option<&str>,
) -> Result<Value, String> {
    let card_paths = candidate
        .get("card_paths")
        .and_then(Value::as_object)
        .ok_or_else(|| "reflect candidate missing card_paths".to_string())?;
    let mut paths: Vec<String> = card_paths
        .values()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();
    paths.sort();
    let Some(primary_rel) = paths.first() else {
        return Err("reflect candidate has no card_paths".into());
    };
    let card_text = io::read_text(&target.join(primary_rel), io::MAX_CARD_BYTES, false, false)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("card not found: {primary_rel}"))?;
    let translation = translate_candidate(target, candidate, &card_text)?;
    let cid = candidate
        .get("candidate_id")
        .and_then(Value::as_str)
        .unwrap_or("candidate");
    let default_reason = format!("reflect candidate {cid}");
    let effective_reason = reason
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&default_reason);
    create_v2_from_ops(
        target,
        &translation.source_paths,
        &translation.ops,
        effective_reason,
        true,
    )
}
