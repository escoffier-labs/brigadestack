//! Observational Tier 0 preflight diagnostics (`memory_tier0_preflight.py`).
//! No report confers promotion authority: `eligible` is always `false` and `diagnostic_only` is always `true`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value, json};

use crate::care::scan::{card_paths, is_read_only};
use crate::config::MemoryCareConfig;
use crate::frontmatter::Frontmatter;
use crate::identity::card_identity;
use crate::proposals::ops::anchor_card_text;
use crate::proposals::{configuration_binding, preview_v2_from_ops};

use super::candidates::{
    Card, card_window, evidence_bundle_path, evidence_id, evidence_refs, evidence_roots,
    invalid_outcome_ids, live_evidence, negative_outcome_bindings, resolved, trust_labels,
};
use super::evidence::{EvidenceLog, LOG_PATH, MAX_SCAN_BYTES, verify_outcome_ref};
use super::io;
use super::propose::translate_candidate;

pub const PREFLIGHT_SCHEMA: &str = "brigade.memory-tier0-preflight.v1";
pub const POLICY_SCHEMA: &str = "brigade.memory-tier0-preflight-policy.v1";
pub const CLASSES: &[&str] = &["reinforce", "stale-newer-evidence", "duplicate"];

const AUTHORITY: &[(&str, &str)] = &[
    (
        "evidence_authority",
        "No source-trust or scan-clean attestation binds the cited evidence. Promotion remains held.",
    ),
    (
        "owner_authority",
        "No grant makes Brigade the promotion owner for these cards; the configured selection owner is not one. Promotion remains held.",
    ),
    (
        "retrieval_eval",
        "The retrieval eval is a fixture harness with no workspace pass threshold bound to this delta. Promotion remains held.",
    ),
    (
        "cooldown_history",
        "No per-card promotion history exists to prove the cooldown has elapsed. Promotion remains held.",
    ),
];

const GATE_ORDER: &[&str] = &[
    "policy",
    "candidate",
    "snapshot",
    "delta",
    "evidence_floor",
    "source_group_floor",
    "host",
    "card_trust",
    "evidence_authority",
    "owner_authority",
    "retrieval_eval",
    "cooldown_history",
];

static CANDIDATE_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^candidate-[0-9a-f]{24}$").unwrap());
static SHA256_HEX_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{64}$").unwrap());

#[derive(Debug, Clone)]
struct PreflightPolicy {
    enabled_classes: Vec<String>,
    minimum_evidence_ids: usize,
    minimum_source_groups: usize,
    max_changed_paths: usize,
    cooldown_seconds: u64,
}

impl Default for PreflightPolicy {
    fn default() -> Self {
        Self {
            enabled_classes: Vec::new(),
            minimum_evidence_ids: 3,
            minimum_source_groups: 2,
            max_changed_paths: 1,
            cooldown_seconds: 86_400,
        }
    }
}

impl PreflightPolicy {
    fn limits_json(&self) -> Value {
        json!({
            "enabled_classes": self.enabled_classes,
            "minimum_evidence_ids": self.minimum_evidence_ids,
            "minimum_source_groups": self.minimum_source_groups,
            "max_changed_paths": self.max_changed_paths,
            "cooldown_seconds": self.cooldown_seconds,
        })
    }
}

struct Snapshot {
    target: PathBuf,
    inputs: BTreeMap<PathBuf, (Option<Vec<u8>>, usize, bool)>,
}

impl Snapshot {
    fn new(target: PathBuf) -> Self {
        Self {
            target,
            inputs: BTreeMap::new(),
        }
    }

    fn read(
        &mut self,
        path: &Path,
        limit: usize,
        private: bool,
    ) -> Result<Option<Vec<u8>>, &'static str> {
        let raw = io::read_bytes(path, limit, true, private).map_err(|_| "binding_incomplete")?;
        if let Some((prev, _, _)) = self.inputs.get(path) {
            if prev != &raw {
                return Err("input_drift");
            }
        }
        self.inputs
            .insert(path.to_path_buf(), (raw.clone(), limit, private));
        Ok(raw)
    }

    fn unchanged(&self) -> bool {
        self.inputs.iter().all(|(path, (raw, limit, private))| {
            io::read_bytes(path, *limit, true, *private).ok().as_ref() == Some(raw)
        })
    }
}

fn safe_name(value: &str) -> Result<String, &'static str> {
    let rel = io::relative(value).map_err(|_| "invalid_name")?;
    if rel
        .chars()
        .any(|c| (c as u32) < 32 || (127..=159).contains(&(c as u32)))
    {
        return Err("invalid_name");
    }
    Ok(rel)
}

fn capitalize_code(code: &str) -> String {
    let spaced = code.replace('_', " ");
    let mut chars = spaced.chars();
    match chars.next() {
        Some(first) => format!("{}{}.", first.to_uppercase(), chars.as_str()),
        None => ".".to_string(),
    }
}

fn push_check(checks: &mut Vec<Value>, gate: &str, code: Option<&str>, state: &str) {
    let resolved_code = code
        .map(str::to_string)
        .unwrap_or_else(|| format!("{gate}_satisfied"));
    let final_state = if resolved_code == format!("{gate}_satisfied") {
        "satisfied"
    } else {
        state
    };
    let explanation = AUTHORITY
        .iter()
        .find(|(g, _)| *g == gate)
        .map(|(_, msg)| (*msg).to_string())
        .unwrap_or_else(|| capitalize_code(&resolved_code));
    checks.push(json!({
        "gate": gate,
        "state": final_state,
        "code": resolved_code,
        "explanation": explanation,
    }));
}

fn parse_json_no_duplicate_keys(raw: &[u8]) -> Result<Value, &'static str> {
    struct StrictValue(Value);

    impl<'de> serde::Deserialize<'de> for StrictValue {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct StrictVisitor;

            impl<'de> serde::de::Visitor<'de> for StrictVisitor {
                type Value = StrictValue;

                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a JSON value without duplicate object keys")
                }

                fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                    Ok(StrictValue(Value::Bool(v)))
                }

                fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                    Ok(StrictValue(Value::Number(v.into())))
                }

                fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                    Ok(StrictValue(Value::Number(v.into())))
                }

                fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
                    serde_json::Number::from_f64(v)
                        .map(|n| StrictValue(Value::Number(n)))
                        .ok_or_else(|| E::custom("non-finite float"))
                }

                fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                    Ok(StrictValue(Value::String(v.to_string())))
                }

                fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                    Ok(StrictValue(Value::String(v)))
                }

                fn visit_unit<E>(self) -> Result<Self::Value, E> {
                    Ok(StrictValue(Value::Null))
                }

                fn visit_none<E>(self) -> Result<Self::Value, E> {
                    Ok(StrictValue(Value::Null))
                }

                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut out = Vec::new();
                    while let Some(elem) = seq.next_element::<StrictValue>()? {
                        out.push(elem.0);
                    }
                    Ok(StrictValue(Value::Array(out)))
                }

                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut out = Map::new();
                    while let Some((k, v)) = map.next_entry::<String, StrictValue>()? {
                        if out.contains_key(&k) {
                            return Err(serde::de::Error::custom("duplicate JSON key"));
                        }
                        out.insert(k, v.0);
                    }
                    Ok(StrictValue(Value::Object(out)))
                }
            }

            deserializer.deserialize_any(StrictVisitor)
        }
    }

    serde_json::from_slice::<StrictValue>(raw)
        .map(|s| s.0)
        .map_err(|_| "policy_invalid")
}

fn load_policy(
    snapshot: &mut Snapshot,
    policy_path: Option<&str>,
) -> Result<(PreflightPolicy, Option<String>), &'static str> {
    let Some(name) = policy_path else {
        return Ok((PreflightPolicy::default(), None));
    };
    let rel = safe_name(name).map_err(|_| "policy_invalid")?;
    let path = snapshot.target.join(&rel);
    let raw = snapshot
        .read(&path, 16 * 1024, false)
        .map_err(|e| {
            if e == "input_drift" {
                e
            } else {
                "policy_invalid"
            }
        })?
        .ok_or("policy_invalid")?;
    let value = parse_json_no_duplicate_keys(&raw)?;
    let obj = value.as_object().ok_or("policy_invalid")?;
    const ALLOWED_KEYS: &[&str] = &[
        "schema",
        "enabled_classes",
        "minimum_evidence_ids",
        "minimum_source_groups",
        "max_changed_paths",
        "cooldown_seconds",
    ];
    if obj.keys().any(|k| !ALLOWED_KEYS.contains(&k.as_str())) {
        return Err("policy_invalid");
    }
    if obj.get("schema").and_then(Value::as_str) != Some(POLICY_SCHEMA) {
        return Err("policy_invalid");
    }
    let mut policy = PreflightPolicy::default();
    if let Some(classes_val) = obj.get("enabled_classes") {
        let arr = classes_val.as_array().ok_or("policy_invalid")?;
        if arr.len() > 3 {
            return Err("policy_invalid");
        }
        let mut seen = BTreeSet::new();
        let mut parsed = Vec::with_capacity(arr.len());
        for item in arr {
            let s = item.as_str().ok_or("policy_invalid")?;
            if !CLASSES.contains(&s) || !seen.insert(s) {
                return Err("policy_invalid");
            }
            parsed.push(s.to_string());
        }
        policy.enabled_classes = parsed;
    }
    if let Some(v) = obj.get("minimum_evidence_ids") {
        let n = v.as_u64().ok_or("policy_invalid")?;
        if !(3..=64).contains(&n) {
            return Err("policy_invalid");
        }
        policy.minimum_evidence_ids = n as usize;
    }
    if let Some(v) = obj.get("minimum_source_groups") {
        let n = v.as_u64().ok_or("policy_invalid")?;
        if !(2..=64).contains(&n) {
            return Err("policy_invalid");
        }
        policy.minimum_source_groups = n as usize;
    }
    if let Some(v) = obj.get("max_changed_paths") {
        let n = v.as_u64().ok_or("policy_invalid")?;
        if !(1..=8).contains(&n) {
            return Err("policy_invalid");
        }
        policy.max_changed_paths = n as usize;
    }
    if let Some(v) = obj.get("cooldown_seconds") {
        let n = v.as_u64().ok_or("policy_invalid")?;
        if !(1..=31_536_000).contains(&n) {
            return Err("policy_invalid");
        }
        policy.cooldown_seconds = n;
    }
    Ok((policy, Some(io::sha256(&raw))))
}

fn validate_candidate_shape(candidate: &Value) -> Result<(), &'static str> {
    let obj = candidate.as_object().ok_or("candidate_invalid")?;
    const ALLOWED: &[&str] = &[
        "schema",
        "kind",
        "card_ids",
        "card_paths",
        "base_sha256",
        "evidence_ids",
        "evidence_sources",
        "proof_count",
        "proof_sources",
        "review_evidence_ids",
        "contrary_ids",
        "unresolved_evidence_ids",
        "tier",
        "scope",
        "diff",
        "summary",
        "candidate_id",
        "outcome_bindings",
        "semantic_contradiction",
    ];
    if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
        return Err("candidate_invalid");
    }
    if obj.get("tier").and_then(Value::as_i64).is_none() {
        return Err("candidate_invalid");
    }
    let kind = obj
        .get("kind")
        .and_then(Value::as_str)
        .ok_or("candidate_invalid")?;
    if kind.is_empty() || kind.len() > 64 {
        return Err("candidate_invalid");
    }
    for key in [
        "evidence_ids",
        "contrary_ids",
        "review_evidence_ids",
        "unresolved_evidence_ids",
        "card_ids",
    ] {
        let arr = obj
            .get(key)
            .and_then(Value::as_array)
            .ok_or("candidate_invalid")?;
        if arr.len() > io::MAX_LIST {
            return Err("candidate_invalid");
        }
        let mut seen = BTreeSet::new();
        for v in arr {
            let s = v.as_str().ok_or("candidate_invalid")?;
            if s.is_empty() || s.len() > 1024 || !seen.insert(s) {
                return Err("candidate_invalid");
            }
        }
    }
    for key in ["card_paths", "base_sha256", "evidence_sources"] {
        let map = obj
            .get(key)
            .and_then(Value::as_object)
            .ok_or("candidate_invalid")?;
        if map.len() > io::MAX_LIST {
            return Err("candidate_invalid");
        }
        for (k, v) in map {
            let vs = v.as_str().ok_or("candidate_invalid")?;
            if k.is_empty() || k.len() > 1024 || vs.is_empty() || vs.len() > 1024 {
                return Err("candidate_invalid");
            }
        }
    }
    let card_ids: BTreeSet<&str> = obj["card_ids"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if card_ids.is_empty() || card_ids.len() > 8 {
        return Err("candidate_invalid");
    }
    let card_paths_map = obj["card_paths"].as_object().unwrap();
    let base_sha_map = obj["base_sha256"].as_object().unwrap();
    let cp_keys: BTreeSet<&str> = card_paths_map.keys().map(String::as_str).collect();
    let bs_keys: BTreeSet<&str> = base_sha_map.keys().map(String::as_str).collect();
    let unique_paths: BTreeSet<&str> = card_paths_map.values().filter_map(Value::as_str).collect();
    if cp_keys != card_ids || bs_keys != card_ids || unique_paths.len() != card_ids.len() {
        return Err("candidate_invalid");
    }
    if base_sha_map
        .values()
        .any(|v| v.as_str().is_none_or(|d| !SHA256_HEX_RE.is_match(d)))
    {
        return Err("candidate_invalid");
    }
    let ev_ids: BTreeSet<&str> = obj["evidence_ids"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let ev_src_keys: BTreeSet<&str> = obj["evidence_sources"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    if ev_ids != ev_src_keys {
        return Err("candidate_invalid");
    }
    for key in ["proof_count", "proof_sources"] {
        let n = obj
            .get(key)
            .and_then(Value::as_u64)
            .ok_or("candidate_invalid")?;
        if n as usize > io::MAX_LIST {
            return Err("candidate_invalid");
        }
    }
    for path in unique_paths {
        safe_name(path).map_err(|_| "candidate_invalid")?;
    }
    Ok(())
}

fn load_snapshot_candidate(
    snapshot: &mut Snapshot,
    candidate_id: &str,
) -> Result<(Value, String), &'static str> {
    let (run_id, cand) = super::load_candidate_with_run_id(&snapshot.target, candidate_id)
        .map_err(|_| "candidate_invalid")?
        .ok_or("candidate_invalid")?;
    validate_candidate_shape(&cand)?;
    let run_root = snapshot.target.join(super::ROOT).join(&run_id);
    let receipt_raw = snapshot
        .read(&run_root.join("receipt.json"), io::MAX_STATE_BYTES, true)?
        .ok_or("candidate_invalid")?;
    let _: Value = serde_json::from_slice(&receipt_raw).map_err(|_| "candidate_invalid")?;
    let rows_raw = snapshot
        .read(
            &run_root.join("candidates.jsonl"),
            io::MAX_STATE_BYTES,
            true,
        )?
        .ok_or("candidate_invalid")?;
    let rows_str = std::str::from_utf8(&rows_raw).map_err(|_| "candidate_invalid")?;
    let mut found = false;
    for line in rows_str.lines() {
        let parsed: Value = serde_json::from_str(line).map_err(|_| "candidate_invalid")?;
        if parsed == cand {
            found = true;
        }
    }
    if !found {
        return Err("input_drift");
    }
    Ok((cand, run_id))
}

fn bind_corpus(
    snapshot: &mut Snapshot,
    care: &MemoryCareConfig,
) -> Result<Vec<String>, &'static str> {
    let paths = card_paths(&snapshot.target, care);
    if paths.len() > io::MAX_FILES {
        return Err("binding_incomplete");
    }
    let mut total_bytes = 0usize;
    let mut names = Vec::with_capacity(paths.len());
    for (path, rel) in paths {
        let safe = safe_name(&rel).map_err(|_| "binding_incomplete")?;
        let raw = snapshot
            .read(&path, io::MAX_CARD_BYTES, false)?
            .ok_or("input_drift")?;
        total_bytes += raw.len();
        if total_bytes > io::MAX_CORPUS_BYTES {
            return Err("binding_incomplete");
        }
        names.push(safe);
    }
    names.sort();
    Ok(names)
}

struct SourceInfo {
    id: String,
    aliases: Vec<String>,
    path: String,
    text: String,
    sha256: String,
    meta: Frontmatter,
}

fn bind_evidence(
    snapshot: &mut Snapshot,
    candidate: &Value,
    sources: &[SourceInfo],
    ledger: &EvidenceLog,
) -> Result<(BTreeMap<String, String>, bool), &'static str> {
    let mut primary = BTreeSet::new();
    if let Some(arr) = candidate.get("evidence_ids").and_then(Value::as_array) {
        for v in arr {
            if let Some(s) = v.as_str() {
                primary.insert(evidence_id(s));
            }
        }
    }
    for src in sources {
        for r in evidence_refs(&src.meta) {
            primary.insert(evidence_id(&r));
        }
    }
    let mut refs = primary.clone();
    for src in sources {
        let mut rows = Vec::new();
        for key in std::iter::once(src.id.as_str()).chain(src.aliases.iter().map(String::as_str)) {
            if let Some(r) = ledger.by_identity.get(key) {
                rows.extend(r.iter());
            }
        }
        rows.sort_by(|a, b| {
            b.ts.cmp(&a.ts)
                .then_with(|| b.evidence_id.cmp(&a.evidence_id))
        });
        let mut seen = BTreeSet::new();
        for row in rows {
            let id = evidence_id(&row.evidence_id);
            if seen.insert(id.clone()) {
                refs.insert(id);
                if seen.len() >= io::MAX_LIST {
                    break;
                }
            }
        }
    }
    let mut complete = refs.len() <= io::MAX_LIST;
    let mut selected: Vec<String> = primary.iter().cloned().collect();
    for r in &refs {
        if !primary.contains(r) {
            selected.push(r.clone());
        }
    }
    selected.truncate(io::MAX_LIST);
    let roots = evidence_roots(&snapshot.target);
    let mut digests = BTreeMap::new();
    let mut total = 0usize;
    for r in selected {
        let (is_bundle, bundle_path) = evidence_bundle_path(&r);
        let path = if is_bundle {
            match bundle_path {
                Some(p) => p,
                None => {
                    complete = false;
                    continue;
                }
            }
        } else {
            let roots_list = roots.as_deref().unwrap_or(&[]);
            if safe_name(&r).is_err()
                || !roots_list
                    .iter()
                    .any(|root| r.starts_with(&format!("{root}/")))
            {
                complete = false;
                continue;
            }
            snapshot.target.join(&r)
        };
        let raw = snapshot.read(&path, io::MAX_INPUT_BYTES, false)?;
        let Some(bytes) = raw else {
            complete = false;
            continue;
        };
        total += bytes.len();
        if total > io::MAX_CORPUS_BYTES {
            return Err("binding_incomplete");
        }
        digests.insert(r, io::sha256(&bytes));
    }
    Ok((digests, complete))
}

fn unbound_subjects(
    snapshot: &mut Snapshot,
    refs: &BTreeSet<String>,
) -> Result<BTreeSet<String>, &'static str> {
    let mut unbound = BTreeSet::new();
    for r in refs {
        if !verify_outcome_ref(r) {
            continue;
        }
        let path = snapshot.target.join(r);
        let Some(raw) = snapshot.read(&path, io::MAX_INPUT_BYTES, false)? else {
            unbound.insert(r.clone());
            continue;
        };
        let Ok(receipt) = serde_json::from_slice::<Value>(&raw) else {
            unbound.insert(r.clone());
            continue;
        };
        let Some(binding) = receipt.get("subject_binding").and_then(Value::as_object) else {
            continue;
        };
        if binding.get("binding_mode").and_then(Value::as_str) != Some("patch_backed") {
            continue;
        }
        let Some(patch) = binding.get("patch_binding").and_then(Value::as_object) else {
            unbound.insert(r.clone());
            continue;
        };
        let (Some(subject), Some(expected)) = (
            patch.get("subject_path").and_then(Value::as_str),
            patch.get("subject_hash").and_then(Value::as_str),
        ) else {
            unbound.insert(r.clone());
            continue;
        };
        let Ok(safe_subject) = safe_name(subject) else {
            unbound.insert(r.clone());
            continue;
        };
        let subj_raw = snapshot.read(
            &snapshot.target.join(&safe_subject),
            io::MAX_INPUT_BYTES,
            false,
        )?;
        let Some(subj_bytes) = subj_raw else {
            unbound.insert(r.clone());
            continue;
        };
        if format!("sha256:{}", io::sha256(&subj_bytes)) != expected {
            unbound.insert(r.clone());
        }
    }
    Ok(unbound)
}

type ProofEvaluation = (BTreeSet<String>, BTreeMap<String, String>, bool, bool);

fn evaluate_proof(
    snapshot: &mut Snapshot,
    candidate: &Value,
    sources: &[SourceInfo],
    ledger: &EvidenceLog,
    bound: &BTreeMap<String, String>,
) -> Result<ProofEvaluation, &'static str> {
    let target = snapshot.target.clone();
    let mut excluded = BTreeSet::new();
    for key in [
        "contrary_ids",
        "review_evidence_ids",
        "unresolved_evidence_ids",
    ] {
        if let Some(arr) = candidate.get(key).and_then(Value::as_array) {
            for v in arr {
                if let Some(s) = v.as_str() {
                    excluded.insert(evidence_id(s));
                }
            }
        }
    }
    let mut refs = BTreeSet::new();
    if let Some(arr) = candidate.get("evidence_ids").and_then(Value::as_array) {
        for v in arr {
            if let Some(s) = v.as_str() {
                let id = evidence_id(s);
                if !excluded.contains(&id) {
                    refs.insert(id);
                }
            }
        }
    }
    let bound_refs: BTreeSet<String> = refs
        .iter()
        .filter(|r| bound.contains_key(*r))
        .cloned()
        .collect();
    for u in unbound_subjects(snapshot, &bound_refs)? {
        refs.remove(&u);
    }
    let mut live = BTreeSet::new();
    let mut selectable = BTreeSet::new();
    let reinforce_only = candidate.get("kind").and_then(Value::as_str) == Some("reinforce");
    for src in sources {
        let mut rows = Vec::new();
        for key in std::iter::once(src.id.as_str()).chain(src.aliases.iter().map(String::as_str)) {
            if let Some(r) = ledger.by_identity.get(key) {
                rows.extend(r.iter().cloned());
            }
        }
        let card = Card {
            path: src.path.clone(),
            text: src.text.clone(),
            meta: src.meta.clone(),
            identity: card_identity(&src.meta, &src.path),
            rows,
        };
        let check_refs: BTreeSet<String> = refs
            .iter()
            .filter(|r| bound.contains_key(*r))
            .cloned()
            .collect();
        for inv in invalid_outcome_ids(&target, &card, &check_refs) {
            refs.remove(&inv);
        }
        let (window_card, window_refs, window_unresolved) = card_window(&card);
        let (_, negative) =
            negative_outcome_bindings(&target, &window_card, Some(&BTreeSet::new()));
        let (windowed, cited, invalid, contrary, near_match) =
            live_evidence(&target, &window_card, &window_refs, &window_unresolved);
        live.extend(contrary);
        live.extend(near_match);
        live.extend(negative);
        for inv in invalid {
            refs.remove(&inv);
        }
        for l in &live {
            refs.remove(l);
        }
        selectable.extend(cited);
        for row in windowed.rows {
            if !reinforce_only || matches!(row.kind.as_str(), "reinforced" | "outcome") {
                selectable.insert(row.evidence_id);
            }
        }
    }
    refs.retain(|r| selectable.contains(r));
    let sorted_bound: Vec<String> = refs
        .iter()
        .filter(|r| bound.contains_key(*r))
        .cloned()
        .collect();
    let roots = evidence_roots(&target).map_err(|_| "binding_incomplete")?;
    let groups = resolved(&target, &sorted_bound, &roots).map_err(|_| "binding_incomplete")?;
    let proof: BTreeSet<String> = groups.keys().cloned().collect();
    let group_set: BTreeSet<&str> = groups.values().map(String::as_str).collect();
    let expected_count = candidate
        .get("proof_count")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let expected_sources = candidate
        .get("proof_sources")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let consistent = expected_count == proof.len() && expected_sources == group_set.len();
    let new_live_review = live.iter().any(|id| !excluded.contains(id));
    Ok((proof, groups, consistent, new_live_review))
}

fn check_declared_injection(ctx: &Map<String, Value>, denied: &mut bool) {
    for key in ["injection_status", "injection_scan", "injection"] {
        if let Some(value) = ctx.get(key) {
            let status = match value {
                Value::Object(obj) => obj.get("status").and_then(Value::as_str),
                Value::String(s) => Some(s.as_str()),
                _ => None,
            };
            if status != Some("clean") {
                *denied = true;
            }
        }
    }
}

fn scan_declaration_context(
    ctx: &Map<String, Value>,
    labels: &mut BTreeSet<String>,
    denied: &mut bool,
) {
    for key in ["trust", "trust_label"] {
        if let Some(value) = ctx.get(key) {
            let label = match value {
                Value::Object(obj) => obj.get("label").and_then(Value::as_str),
                Value::String(s) => Some(s.as_str()),
                _ => None,
            };
            match label {
                Some(s) if matches!(s, "reviewed" | "verified") => {
                    labels.insert(s.to_string());
                }
                _ => *denied = true,
            }
        }
    }
    check_declared_injection(ctx, denied);
    if let Some(Value::Object(trust)) = ctx.get("trust") {
        check_declared_injection(trust, denied);
    }
    for key in ["metadata", "provenance"] {
        if let Some(Value::Object(nested)) = ctx.get(key) {
            scan_declaration_context(nested, labels, denied);
        }
    }
}

fn declared_trust_or_injection_denied(meta: &Frontmatter) -> bool {
    let mut labels = BTreeSet::new();
    let mut denied = false;
    for (key, value) in &meta.entries {
        let text = value.py_str();
        let trimmed = text.trim();
        match key.as_str() {
            "trust" | "trust_label" => {
                if trimmed.starts_with('{') {
                    match serde_json::from_str::<Value>(trimmed) {
                        Ok(Value::Object(obj)) => {
                            scan_declaration_context(&obj, &mut labels, &mut denied)
                        }
                        _ => denied = true,
                    }
                } else if matches!(trimmed, "reviewed" | "verified") {
                    labels.insert(trimmed.to_string());
                } else {
                    denied = true;
                }
            }
            "injection_status" | "injection_scan" | "injection" => {
                if trimmed.starts_with('{') {
                    match serde_json::from_str::<Value>(trimmed) {
                        Ok(Value::Object(obj)) => check_declared_injection(&obj, &mut denied),
                        _ => denied = true,
                    }
                } else if trimmed != "clean" {
                    denied = true;
                }
            }
            "metadata" | "provenance" => {
                if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) {
                    scan_declaration_context(&obj, &mut labels, &mut denied);
                }
            }
            _ => {}
        }
    }
    denied || labels.len() > 1
}

fn frontmatter_declaration_map(text: &str) -> BTreeMap<String, String> {
    let fm = Frontmatter::parse(text);
    fm.entries
        .into_iter()
        .filter(|(k, _)| !matches!(k.as_str(), "evidence" | "proof_count" | "last_consolidated"))
        .map(|(k, v)| (k, v.py_str()))
        .collect()
}

fn evaluate_delta(
    checks: &mut Vec<Value>,
    target: &Path,
    candidate: &Value,
    policy: &PreflightPolicy,
    sources: &[SourceInfo],
) -> (Option<String>, usize) {
    if sources
        .iter()
        .any(|s| anchor_card_text(&s.text, &s.path).is_ok_and(|a| a != s.text))
    {
        push_check(checks, "delta", Some("anchoring_requires_review"), "held");
    }
    let Some(primary) = sources.first() else {
        push_check(checks, "delta", Some("delta_invalid"), "held");
        return (None, 0);
    };
    let Ok(tr) = translate_candidate(target, candidate, &primary.text) else {
        push_check(checks, "delta", Some("delta_invalid"), "held");
        return (None, 0);
    };
    let expected_hashes: BTreeMap<String, String> = sources
        .iter()
        .map(|s| (s.path.clone(), s.sha256.clone()))
        .collect();
    let Ok(composed) = preview_v2_from_ops(
        target,
        &tr.source_paths,
        &tr.ops,
        "Diagnostic evaluation only.",
        Some(&expected_hashes),
    ) else {
        push_check(checks, "delta", Some("delta_invalid"), "held");
        return (None, 0);
    };
    let changes = composed
        .get("mutations")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let changed_paths: BTreeSet<&str> = changes
        .iter()
        .filter_map(|m| m.get("path").and_then(Value::as_str))
        .collect();
    let changed_path_count = changed_paths.len();
    let mut_digests: Vec<Value> = changes
        .iter()
        .map(|m| {
            json!({
                "path": m.get("path").cloned().unwrap_or(Value::Null),
                "before_sha256": m.get("before_sha256").cloned().unwrap_or(Value::Null),
                "after_sha256": m.get("after_sha256").cloned().unwrap_or(Value::Null),
            })
        })
        .collect();
    let delta_sha256 = io::sha256(&io::json_bytes(&json!({
        "ops": composed.get("ops").cloned().unwrap_or_else(|| json!([])),
        "mutations": mut_digests,
    })));
    let mut review = changes.is_empty()
        || composed
            .get("ops")
            .and_then(Value::as_array)
            .is_none_or(|ops| {
                ops.iter().any(|op| {
                    !matches!(
                        op.get("type").and_then(Value::as_str),
                        Some("append_evidence" | "merge_exact_duplicates")
                    )
                })
            });
    let card_path_set: BTreeSet<&str> = candidate
        .get("card_paths")
        .and_then(Value::as_object)
        .map(|m| m.values().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    for m in &changes {
        let p = m.get("path").and_then(Value::as_str).unwrap_or("");
        let (Some(before), Some(after)) = (
            m.get("before").and_then(Value::as_str),
            m.get("after").and_then(Value::as_str),
        ) else {
            review = true;
            continue;
        };
        if !card_path_set.contains(p) {
            review = true;
            continue;
        }
        let before_body = body_after_frontmatter(before);
        let after_body = body_after_frontmatter(after);
        if before_body != after_body
            || frontmatter_declaration_map(before) != frontmatter_declaration_map(after)
        {
            review = true;
        }
    }
    if review {
        push_check(checks, "delta", Some("delta_requires_review"), "held");
    }
    if changed_path_count > policy.max_changed_paths {
        push_check(checks, "delta", Some("blast_cap_exceeded"), "held");
    }
    if !checks
        .iter()
        .any(|c| c.get("gate").and_then(Value::as_str) == Some("delta"))
    {
        push_check(checks, "delta", None, "held");
    }
    (Some(delta_sha256), changed_path_count)
}

fn body_after_frontmatter(text: &str) -> &str {
    let norm = text
        .strip_prefix("---\n")
        .or_else(|| text.strip_prefix("---\r\n"));
    let Some(rest) = norm else {
        return text;
    };
    if let Some(idx) = rest.find("\n---\n") {
        &rest[idx + 5..]
    } else if let Some(idx) = rest.find("\r\n---\r\n") {
        &rest[idx + 7..]
    } else {
        text
    }
}

pub fn preflight_payload_with_policy(
    target: &Path,
    candidate_id: &str,
    policy_path: Option<&str>,
) -> Value {
    let mut report: Map<String, Value> = Map::new();
    report.insert("schema".into(), json!(PREFLIGHT_SCHEMA));
    report.insert("status".into(), json!("held"));
    report.insert("eligible".into(), json!(false));
    report.insert("diagnostic_only".into(), json!(true));
    report.insert("candidate_id".into(), Value::Null);
    report.insert("run_id".into(), Value::Null);
    report.insert("policy_sha256".into(), Value::Null);
    report.insert("policy_limits".into(), Value::Null);
    report.insert("candidate_sha256".into(), Value::Null);
    report.insert("source_sha256".into(), json!({}));
    report.insert("evidence_sha256".into(), json!({}));
    report.insert("config_digests".into(), json!({}));
    report.insert("workspace_fingerprint".into(), Value::Null);
    report.insert("evidence_log_sha256".into(), json!("incomplete"));
    report.insert("delta_sha256".into(), Value::Null);
    report.insert("changed_path_count".into(), json!(0));
    report.insert("proof_evidence_count".into(), Value::Null);
    report.insert("proof_source_group_count".into(), Value::Null);
    report.insert("evaluation_sha256".into(), Value::Null);

    let mut checks: Vec<Value> = Vec::new();
    let result: Result<(), &'static str> = (|| {
        if !target.is_dir() {
            return Err("target_invalid");
        }
        let abs_target = target
            .canonicalize()
            .unwrap_or_else(|_| target.to_path_buf());
        let mut snapshot = Snapshot::new(abs_target.clone());
        let (policy, policy_sha) = load_policy(&mut snapshot, policy_path)?;
        report.insert(
            "policy_sha256".into(),
            policy_sha.clone().map_or(Value::Null, Value::String),
        );
        report.insert("policy_limits".into(), policy.limits_json());

        if !CANDIDATE_ID_RE.is_match(candidate_id) {
            return Err("candidate_invalid");
        }
        report.insert("candidate_id".into(), json!(candidate_id));
        let (candidate, run_id) = load_snapshot_candidate(&mut snapshot, candidate_id)?;
        report.insert("run_id".into(), json!(run_id));
        let cand_sha = io::sha256(&io::json_bytes(&candidate));
        report.insert("candidate_sha256".into(), json!(cand_sha));

        let kind = candidate.get("kind").and_then(Value::as_str).unwrap_or("");
        if policy_path.is_none() {
            push_check(&mut checks, "policy", Some("policy_missing"), "held");
        } else if !policy.enabled_classes.iter().any(|c| c == kind) {
            push_check(&mut checks, "policy", Some("class_disabled"), "held");
        } else {
            push_check(&mut checks, "policy", None, "held");
        }

        let tier = candidate.get("tier").and_then(Value::as_i64).unwrap_or(2);
        let has_review_or_contrary = [
            "contrary_ids",
            "review_evidence_ids",
            "unresolved_evidence_ids",
        ]
        .iter()
        .any(|k| {
            candidate
                .get(*k)
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
        });
        if tier != 0 || !CLASSES.contains(&kind) {
            push_check(
                &mut checks,
                "candidate",
                Some("tier_requires_review"),
                "held",
            );
        } else if has_review_or_contrary {
            push_check(
                &mut checks,
                "candidate",
                Some("candidate_evidence_requires_review"),
                "held",
            );
        }

        for cfg_rel in [
            ".brigade/config.json",
            ".agents-brigade/config.json",
            ".brigade/memory-care.toml",
            ".brigade/handoff-sources.json",
        ] {
            if let Some(raw) =
                snapshot.read(&abs_target.join(cfg_rel), io::MAX_INPUT_BYTES, false)?
            {
                if cfg_rel.ends_with(".json") && serde_json::from_slice::<Value>(&raw).is_err() {
                    return Err("binding_incomplete");
                }
            }
        }
        let (care, binding) =
            configuration_binding(&abs_target).map_err(|_| "binding_incomplete")?;
        if let Some(cd) = binding.get("config_digests") {
            report.insert("config_digests".into(), cd.clone());
        }
        if let Some(wf) = binding.get("workspace_fingerprint") {
            report.insert("workspace_fingerprint".into(), wf.clone());
        }

        let corpus_names = bind_corpus(&mut snapshot, &care)?;
        let corpus_set: BTreeSet<&str> = corpus_names.iter().map(String::as_str).collect();

        let raw_log = snapshot
            .read(&abs_target.join(LOG_PATH), MAX_SCAN_BYTES, false)
            .map_err(|e| {
                if e == "input_drift" {
                    e
                } else {
                    "evidence_window_incomplete"
                }
            })?;
        if let Some(ref bytes) = raw_log {
            let text = std::str::from_utf8(bytes).map_err(|_| "evidence_window_incomplete")?;
            for line in text.lines() {
                if serde_json::from_str::<Value>(line).is_err() {
                    return Err("evidence_window_incomplete");
                }
            }
            report.insert("evidence_log_sha256".into(), json!(io::sha256(bytes)));
        } else {
            report.insert("evidence_log_sha256".into(), json!("absent"));
        }
        let ledger =
            EvidenceLog::load_checked(&abs_target).map_err(|_| "evidence_window_incomplete")?;
        if ledger.scan_window_truncated || ledger.invalid_warning_count > 0 || ledger.unsupported {
            return Err("evidence_window_incomplete");
        }

        let card_paths_map = candidate["card_paths"].as_object().unwrap();
        for rel in card_paths_map.values().filter_map(Value::as_str) {
            if !corpus_set.contains(rel) {
                return Err("source_invalid");
            }
        }
        let mut sorted_paths: Vec<String> = card_paths_map
            .values()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        sorted_paths.sort();

        let mut sources = Vec::with_capacity(sorted_paths.len());
        let mut source_id_to_path: BTreeMap<String, String> = BTreeMap::new();
        let mut source_sha_map: Map<String, Value> = Map::new();
        for rel in &sorted_paths {
            let p = abs_target.join(rel);
            let raw = snapshot
                .inputs
                .get(&p)
                .and_then(|(b, _, _)| b.clone())
                .ok_or("source_invalid")?;
            let text = String::from_utf8(raw.clone()).map_err(|_| "source_invalid")?;
            let meta = Frontmatter::parse(&text);
            let labels = trust_labels(&meta);
            if labels.iter().any(|l| {
                matches!(
                    l.to_ascii_lowercase().as_str(),
                    "quarantined" | "untrusted" | "rejected" | "blocked" | "revoked"
                )
            }) || declared_trust_or_injection_denied(&meta)
                || crate::untrusted::scan_untrusted(&text).flagged
            {
                return Err("card_trust_denied");
            }
            let ident = card_identity(&meta, rel);
            let sha = io::sha256(&raw);
            source_id_to_path.insert(ident.card_id.clone(), rel.clone());
            source_sha_map.insert(rel.clone(), json!(sha));
            sources.push(SourceInfo {
                id: ident.card_id,
                aliases: ident.aliases,
                path: rel.clone(),
                text,
                sha256: sha,
                meta,
            });
        }
        let cand_id_to_path: BTreeMap<String, String> = card_paths_map
            .iter()
            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
            .collect();
        if source_id_to_path != cand_id_to_path {
            return Err("candidate_invalid");
        }
        report.insert("source_sha256".into(), Value::Object(source_sha_map));

        let base_map = candidate["base_sha256"].as_object().unwrap();
        let drift = sources
            .iter()
            .any(|s| base_map.get(&s.id).and_then(Value::as_str) != Some(s.sha256.as_str()));
        let (ev_sha, complete_binding) =
            bind_evidence(&mut snapshot, &candidate, &sources, &ledger)?;
        let ev_sha_obj: Map<String, Value> =
            ev_sha.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
        report.insert("evidence_sha256".into(), Value::Object(ev_sha_obj));

        if drift {
            push_check(&mut checks, "snapshot", Some("base_drift"), "held");
        }
        if !complete_binding {
            push_check(&mut checks, "snapshot", Some("binding_incomplete"), "held");
        }
        if !drift && complete_binding {
            push_check(&mut checks, "snapshot", None, "held");
        }

        if !drift {
            let (delta_sha, changed_count) =
                evaluate_delta(&mut checks, &abs_target, &candidate, &policy, &sources);
            report.insert(
                "delta_sha256".into(),
                delta_sha.map_or(Value::Null, Value::String),
            );
            report.insert("changed_path_count".into(), json!(changed_count));
        } else {
            push_check(&mut checks, "delta", Some("delta_invalid"), "not_evaluated");
        }

        let (proof, groups, consistent_proof, live_review) =
            evaluate_proof(&mut snapshot, &candidate, &sources, &ledger, &ev_sha)?;
        if live_review {
            push_check(
                &mut checks,
                "candidate",
                Some("candidate_live_evidence_requires_review"),
                "held",
            );
        }
        let group_count = groups.values().collect::<BTreeSet<_>>().len();
        if consistent_proof {
            report.insert("proof_evidence_count".into(), json!(proof.len()));
            report.insert("proof_source_group_count".into(), json!(group_count));
        } else {
            push_check(
                &mut checks,
                "candidate",
                Some("candidate_proof_mismatch"),
                "held",
            );
        }
        if consistent_proof
            && !checks
                .iter()
                .any(|c| c.get("gate").and_then(Value::as_str) == Some("candidate"))
        {
            push_check(&mut checks, "candidate", None, "held");
        }

        for (gate, count, minimum) in [
            ("evidence_floor", proof.len(), policy.minimum_evidence_ids),
            (
                "source_group_floor",
                group_count,
                policy.minimum_source_groups,
            ),
        ] {
            if !consistent_proof {
                push_check(
                    &mut checks,
                    gate,
                    Some("proof_binding_incomplete"),
                    "not_evaluated",
                );
            } else if count < minimum {
                let code = format!("{gate}_unmet");
                push_check(&mut checks, gate, Some(&code), "held");
            } else {
                push_check(&mut checks, gate, None, "held");
            }
        }

        let ro_hit = sources.iter().any(|s| is_read_only(&care, &s.path));
        push_check(
            &mut checks,
            "host",
            if ro_hit { Some("path_read_only") } else { None },
            "held",
        );

        let trust_complete = sources
            .iter()
            .all(|s| s.meta.get("provenance").is_some() || s.meta.get("metadata").is_some());
        push_check(
            &mut checks,
            "card_trust",
            if trust_complete {
                None
            } else {
                Some("card_trust_unverifiable")
            },
            "unverifiable",
        );

        // Final TOCTOU verification before computing evaluation_sha256.
        let mut live_names: Vec<String> = card_paths(&abs_target, &care)
            .into_iter()
            .map(|(_, rel)| rel)
            .collect();
        live_names.sort();
        let (_, live_binding) = configuration_binding(&abs_target).map_err(|_| "input_drift")?;
        if !snapshot.unchanged() || live_names != corpus_names || live_binding != binding {
            return Err("input_drift");
        }

        if report.get("delta_sha256").and_then(Value::as_str).is_some()
            && complete_binding
            && consistent_proof
        {
            let inputs_map: Map<String, Value> = snapshot
                .inputs
                .iter()
                .map(|(p, (raw, _, _))| {
                    let digest = raw
                        .as_ref()
                        .map_or_else(|| "absent".to_string(), |b| io::sha256(b));
                    (p.display().to_string(), json!(digest))
                })
                .collect();
            let eval_hash = io::sha256(&io::json_bytes(&json!({
                "schema": PREFLIGHT_SCHEMA,
                "policy": policy_sha.as_deref().unwrap_or("absent"),
                "candidate": report["candidate_sha256"],
                "sources": report["source_sha256"],
                "evidence": report["evidence_sha256"],
                "config": binding,
                "ledger": report["evidence_log_sha256"],
                "delta": report["delta_sha256"],
                "inputs": Value::Object(inputs_map),
            })));
            report.insert("evaluation_sha256".into(), json!(eval_hash));
        }
        Ok(())
    })();

    if let Err(code) = result {
        report.insert("status".into(), json!("refused"));
        report.insert("evaluation_sha256".into(), Value::Null);
        report.insert("proof_evidence_count".into(), Value::Null);
        report.insert("proof_source_group_count".into(), Value::Null);
        for check in &mut checks {
            if check.get("state").and_then(Value::as_str) == Some("satisfied") {
                if let Some(obj) = check.as_object_mut() {
                    obj.insert("state".into(), json!("not_evaluated"));
                }
            }
        }
        let gate = if code == "policy_invalid" {
            "policy"
        } else if matches!(
            code,
            "input_drift"
                | "binding_incomplete"
                | "evidence_window_incomplete"
                | "source_invalid"
                | "target_invalid"
        ) {
            "snapshot"
        } else if code == "card_trust_denied" {
            "card_trust"
        } else {
            "candidate"
        };
        push_check(&mut checks, gate, Some(code), "held");
    }

    if !report["candidate_sha256"].is_null() {
        for (gate, _) in AUTHORITY {
            let code = format!("{gate}_unbound");
            push_check(&mut checks, gate, Some(&code), "unverifiable");
        }
    }

    checks.sort_by_key(|c| {
        let g = c.get("gate").and_then(Value::as_str).unwrap_or("");
        GATE_ORDER
            .iter()
            .position(|x| *x == g)
            .unwrap_or(GATE_ORDER.len())
    });
    report.insert("checks".into(), Value::Array(checks));
    Value::Object(report)
}

pub fn preflight_payload(target: &Path, candidate_id: &str) -> Value {
    preflight_payload_with_policy(target, candidate_id, None)
}
