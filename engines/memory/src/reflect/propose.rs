//! Translate reflect candidates into v2 consolidation proposals (`memory_proposal_v2_reflect.py`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_json::{Map, Value, json};

use crate::frontmatter::Frontmatter;
use crate::identity::card_identity;
use crate::proposals::create_v2_from_ops;
use crate::proposals::ops::{anchor_card_text, blocks};
use crate::pytime::parse_timestamp_micros;

use super::candidates::{
    Card, evidence_id, evidence_refs, invalid_outcome_ids, negative_outcome_bindings,
    pending_rows_for_meta,
};
use super::evidence::EvidenceLog;
use super::io;

pub struct CandidateTranslation {
    pub source_paths: Vec<String>,
    pub ops: Vec<Map<String, Value>>,
    pub op_classes: Vec<String>,
    pub expected_source_sha256: BTreeMap<String, String>,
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
    if ledger.unsupported || ledger.invalid_warning_count > 0 || ledger.scan_window_truncated {
        return Err("evidence log is incomplete or unreadable".into());
    }

    let mut expected_source_sha256 = BTreeMap::new();
    let mut primary_live_text = String::new();
    let mut primary_rows = Vec::new();
    for (idx, (cid_key, rel_path)) in source_paths.iter().enumerate() {
        let live_text = io::read_text(&target.join(rel_path), io::MAX_CARD_BYTES, false, false)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("card not found: {rel_path}"))?;
        if idx == 0 && !card_text.is_empty() && card_text != live_text {
            return Err("candidate base hash drift".into());
        }
        let actual = io::sha256(live_text.as_bytes());
        if let Some(expected) = base_hashes
            .and_then(|m| m.get(cid_key))
            .and_then(Value::as_str)
        {
            if actual != expected {
                return Err("candidate base hash drift".into());
            }
        }
        expected_source_sha256.insert(rel_path.clone(), actual);

        let card_meta = Frontmatter::parse(&live_text);
        let identity = card_identity(&card_meta, rel_path);
        let existing_refs: BTreeSet<String> = evidence_refs(&card_meta)
            .into_iter()
            .map(|r| evidence_id(&r))
            .collect();
        let mut card_rows = Vec::new();
        for key in std::iter::once(identity.card_id.as_str())
            .chain(identity.aliases.iter().map(String::as_str))
        {
            if let Some(rows) = ledger.by_identity.get(key) {
                for row in rows {
                    let mut cloned = row.clone();
                    cloned.evidence_id = evidence_id(&row.evidence_id);
                    card_rows.push(cloned);
                }
            }
        }
        let card = Card {
            path: rel_path.clone(),
            text: live_text.clone(),
            meta: card_meta.clone(),
            identity: identity.clone(),
            rows: card_rows.clone(),
        };
        // Unconditionally refuse on any negative-outcome binding or unresolved negative-outcome receipt,
        // even if cited in frontmatter.
        let (neg_bindings, neg_unresolved) = negative_outcome_bindings(target, &card, None);
        if !neg_bindings.is_empty() || !neg_unresolved.is_empty() {
            return Err("current verification evidence needs review; refresh the candidate".into());
        }
        let has_cutoff = super::evidence::fm_str(&card_meta, "last_consolidated")
            .filter(|s| parse_timestamp_micros(s).is_some())
            .or_else(|| {
                super::evidence::fm_first_str(
                    &card_meta,
                    &["last_reviewed", "last_reviewed_at", "reviewed_at"],
                )
                .filter(|s| parse_timestamp_micros(s).is_some())
            })
            .is_some();
        let active_rows = if has_cutoff {
            pending_rows_for_meta(&card_meta, &card_rows)
        } else {
            card_rows.clone()
        };
        for row in active_rows {
            if matches!(row.kind.as_str(), "opposite-polarity" | "near-match")
                && !existing_refs.contains(&row.evidence_id)
            {
                return Err(
                    "current evidence contradicts or needs review; refresh the candidate".into(),
                );
            }
        }
        if idx == 0 {
            primary_live_text = live_text;
            primary_rows = card_rows;
        }
    }

    let (_, primary_path) = source_paths[0].clone();

    let ev_ids: Vec<String> = candidate
        .get("evidence_ids")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(evidence_id)
                .collect()
        })
        .unwrap_or_default();

    let anchored = anchor_card_text(&primary_live_text, &primary_path).map_err(|e| e.message)?;
    let card_blocks = blocks(&anchored).map_err(|e| e.message)?;
    let Some(block) = card_blocks.first() else {
        return Err("card has no anchorable claim blocks".into());
    };
    let Some(block_id) = block.block_id.as_deref() else {
        return Err("card claim block missing anchor id".into());
    };

    let meta = Frontmatter::parse(&primary_live_text);
    let existing: BTreeSet<String> = evidence_refs(&meta)
        .into_iter()
        .map(|r| evidence_id(&r))
        .collect();
    let new_ev_ids: Vec<String> = ev_ids
        .iter()
        .filter(|id| !existing.contains(*id))
        .cloned()
        .collect();

    let mut ops: Vec<Map<String, Value>> = Vec::new();
    let mut op_classes: BTreeSet<String> = BTreeSet::new();

    if matches!(kind, "reinforce" | "stale-newer-evidence") {
        let append_ids = if !new_ev_ids.is_empty() {
            new_ev_ids
        } else if kind == "stale-newer-evidence" && !ev_ids.is_empty() {
            ev_ids.clone()
        } else {
            return Err("no new evidence ids to append".into());
        };
        let mut op = Map::new();
        op.insert("type".into(), json!("append_evidence"));
        op.insert("card_path".into(), json!(primary_path));
        op.insert("block_id".into(), json!(block_id));
        op.insert("expected_block_hash".into(), json!(block.sha256));
        op.insert("evidence_ids".into(), json!(append_ids));
        if kind == "stale-newer-evidence" {
            let identity = card_identity(&meta, &primary_path);
            let primary_card = Card {
                path: primary_path.clone(),
                text: primary_live_text.clone(),
                meta: meta.clone(),
                identity,
                rows: primary_rows.clone(),
            };
            let ev_set: BTreeSet<String> = append_ids.iter().cloned().collect();
            let invalid = invalid_outcome_ids(target, &primary_card, &ev_set);
            let mut best_ts: Option<(i64, String)> = None;
            for row in &primary_rows {
                if row.kind == "reinforced"
                    || row.kind == "negative-outcome"
                    || invalid.contains(&row.evidence_id)
                {
                    continue;
                }
                if ev_set.contains(&row.evidence_id) {
                    let ts_micros = parse_timestamp_micros(&row.ts).unwrap_or(0);
                    if best_ts.as_ref().is_none_or(|(b, _)| ts_micros > *b) {
                        best_ts = Some((ts_micros, row.ts.clone()));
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
        expected_source_sha256,
    })
}

pub fn propose_candidate(
    target: &Path,
    candidate: &Value,
    run_id: Option<&str>,
    reason: Option<&str>,
) -> Result<Value, String> {
    let translation = translate_candidate(target, candidate, "")?;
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
        run_id.map(|r| (r, cid)),
        Some(&translation.expected_source_sha256),
    )
}
