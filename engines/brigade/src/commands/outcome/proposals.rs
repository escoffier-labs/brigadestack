//! Receipt-only skill scorecards, regression inbox proposals, and advisory ratchet report.
//!
//! Parity port of:
//! - `src/brigade/scorecard.py` (receipt audit, deduplicated scorecards, dual gate, backfill audit)
//! - `src/brigade/outcome_skill_proposals.py` (`outcome reconcile --proposals`)
//! - `src/brigade/outcome_ratchet_report.py` (`ratchet-report.json` write + merge)

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use brigade_memory::pyjson::{self, Style};
use brigade_verify_engine::sha256_hex;
use brigade_work::clock::Timestamp;
use brigade_work::json::Value as WorkValue;
use serde_json::{Map, Value, json};

use super::resolve_artifact_file;
use super::trial::{TrialProjection, project_trial};
use super::{ArtifactKind, wilson_lower_bound};
use crate::commands::work_verify_lifecycle::{
    canonical_json_digest, file_sha256, sha256_bytes_hex,
};

pub(crate) const SCORECARD_POLICY_VERSION: &str = "scorecard.v1";
pub(crate) const LATEST_RECEIPT_WINDOW: usize = 50;
pub(crate) const REGRESSION_HOLD: &str = "regression_hold";
pub(crate) const REGRESSION_ROLLBACK: &str = "regression_rollback";
const BUNDLED_SOURCE_PREFIX: &str = "brigade://bundled-skills/";
const COMMAND_UNAVAILABLE: &str = "command unavailable";
const MAX_RECEIPTS: usize = 5;
const MAX_CHECKS_PER_RECEIPT: usize = 5;
const MAX_COMMAND_CHARS: usize = 160;
const MAX_RECEIPT_BYTES: u64 = 1024 * 1024;
const MAX_ROWS_SHOWN: usize = 20;
const REPORT_VERSION: i64 = 1;
const REPORT_MAX_BYTES: usize = 64 * 1024;

const HARNESS_INSTALL_PATHS: &[(&str, &str)] = &[
    ("claude", ".claude/skills"),
    ("codex", ".codex/skills"),
    ("cursor", ".cursor/skills"),
    ("windsurf", ".windsurf/skills"),
    ("cline", ".cline/skills"),
    ("roo", ".roo/skills"),
    ("continue", ".continue/skills"),
    ("copilot", ".copilot/skills"),
    ("qwen", ".qwen/skills"),
    ("kimi", ".kimi/skills"),
    ("adal", ".adal/skills"),
    ("openhands", ".openhands/skills"),
    ("grok", ".grok/skills"),
    ("amp", ".amp/skills"),
    ("crush", ".crush/skills"),
    ("openclaw", ".openclaw/skills"),
    ("hermes", ".hermes/skills"),
    ("devin", ".devin/skills"),
    ("mcp", ".brigade/skills/mcp-resources"),
];

#[derive(Debug, Clone)]
pub(crate) struct ReceiptAudit {
    pub receipt_path: String,
    pub run_id: Option<String>,
    pub started_at: Option<String>,
    pub eligible: bool,
    pub reason: String,
    pub attributed: bool,
    pub subject_binding: Option<Map<String, Value>>,
    pub effectiveness: Option<i64>,
    pub reused: bool,
    pub evidence_unit_key: Option<String>,
    pub attestation: &'static str,
}

#[derive(Debug, Clone)]
pub(crate) struct SubjectScorecard {
    pub artifact_kind: String,
    pub artifact_id: String,
    pub content_fingerprint: String,
    pub helped: usize,
    pub hurt: usize,
    pub wilson: f64,
    #[allow(dead_code)]
    pub local_trials: usize,
    #[allow(dead_code)]
    pub attested_trials: usize,
    pub required_utility_check_ids: Vec<String>,
    pub utility_passing_trials: usize,
    pub utility_per_check: BTreeMap<String, (usize, usize)>,
    pub receipt_trail: Vec<ReceiptAudit>,
}

#[derive(Debug, Clone)]
pub(crate) struct ScorecardDecision {
    pub artifact_id: String,
    pub action: &'static str,
    pub new_status: &'static str,
    pub reason: String,
    pub code: Option<&'static str>,
    pub helped: usize,
    pub hurt: usize,
    pub score: f64,
}

#[derive(Debug, Clone)]
pub(crate) struct ProposalOutcome {
    pub artifact_id: String,
    pub reason_code: String,
    pub status: &'static str,
    pub detail: String,
    pub proposal_id: Option<String>,
}

impl ProposalOutcome {
    pub(crate) fn to_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert(
            "artifact_id".into(),
            Value::String(self.artifact_id.clone()),
        );
        obj.insert(
            "reason_code".into(),
            Value::String(self.reason_code.clone()),
        );
        obj.insert("status".into(), Value::String(self.status.to_string()));
        if !self.detail.is_empty() {
            obj.insert("detail".into(), Value::String(self.detail.clone()));
        }
        if let Some(pid) = &self.proposal_id {
            obj.insert("proposal_id".into(), Value::String(pid.clone()));
        }
        Value::Object(obj)
    }
}

// ---------------------------------------------------------------------------
// Receipt discovery & scorecard projection
// ---------------------------------------------------------------------------

pub(crate) fn discover_verify_receipt_paths(target: &Path) -> Vec<PathBuf> {
    let root = target.join(".brigade").join("work").join("verify-runs");
    let Ok(entries) = fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path().join("receipt.json"))
        .filter(|p| p.is_file())
        .collect();
    paths.sort();
    paths
}

fn normalized_command(cmd: &Map<String, Value>) -> Option<String> {
    if let Some(argv) = cmd.get("argv").and_then(Value::as_array) {
        if !argv.is_empty() {
            let joined = argv
                .iter()
                .map(|v| match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .collect::<Vec<_>>()
                .join(" ");
            return Some(joined);
        }
    }
    cmd.get("command")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn effectiveness_outcome(receipt: &Map<String, Value>) -> Option<i64> {
    let commands = receipt.get("commands")?.as_array()?;
    let eff: Vec<&Map<String, Value>> = commands
        .iter()
        .filter_map(Value::as_object)
        .filter(|c| c.get("check_role").and_then(Value::as_str) == Some("effectiveness"))
        .collect();
    if eff.is_empty() {
        return None;
    }
    for cmd in eff {
        if cmd.get("status").and_then(Value::as_str) != Some("completed")
            || cmd.get("exit_code").and_then(Value::as_i64) != Some(0)
        {
            return Some(-1);
        }
    }
    Some(1)
}

fn utility_check_outcomes(receipt: &Map<String, Value>) -> BTreeMap<String, bool> {
    let mut out = BTreeMap::new();
    let Some(commands) = receipt.get("commands").and_then(Value::as_array) else {
        return out;
    };
    for cmd in commands.iter().filter_map(Value::as_object) {
        if cmd.get("check_role").and_then(Value::as_str) != Some("utility_guardrail") {
            continue;
        }
        let Some(check_id) = cmd
            .get("check_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let ok = cmd.get("status").and_then(Value::as_str) == Some("completed")
            && cmd.get("exit_code").and_then(Value::as_i64) == Some(0);
        out.insert(check_id.to_string(), ok);
    }
    out
}

fn binding_unit_key(binding: &Map<String, Value>) -> Option<String> {
    match binding.get("binding_mode").and_then(Value::as_str) {
        Some("patch_backed") => {
            let pb = binding.get("patch_binding")?.as_object()?;
            let mut parts = Vec::with_capacity(4);
            for key in [
                "baseline_commit",
                "tree_fingerprint",
                "changes_patch_sha256",
                "subject_path",
            ] {
                let v = pb.get(key)?.as_str().filter(|s| !s.is_empty())?;
                parts.push(v);
            }
            Some(parts.join("\x1f"))
        }
        Some("fixture_eval") => {
            let fb = binding.get("fixture_binding")?.as_object()?;
            let mut parts = Vec::with_capacity(3);
            for key in ["manifest_id", "case_id", "check_id"] {
                let v = fb.get(key)?.as_str().filter(|s| !s.is_empty())?;
                parts.push(v);
            }
            Some(parts.join("\x1f"))
        }
        _ => None,
    }
}

fn evidence_unit_key(receipt: &Map<String, Value>, binding: &Map<String, Value>) -> Option<String> {
    let fp = binding
        .get("content_fingerprint")?
        .as_str()
        .filter(|s| !s.is_empty())?;
    let mode = binding
        .get("binding_mode")?
        .as_str()
        .filter(|s| !s.is_empty())?;
    let unit = binding_unit_key(binding)?;
    let commands = receipt.get("commands")?.as_array()?;
    let mut plan = Vec::new();
    for cmd in commands.iter().filter_map(Value::as_object) {
        if cmd.get("check_role").and_then(Value::as_str) != Some("effectiveness") {
            continue;
        }
        let cid = cmd.get("check_id")?.as_str().filter(|s| !s.is_empty())?;
        let norm = normalized_command(cmd)?;
        plan.push(format!("{cid}={norm}"));
    }
    if plan.is_empty() {
        return None;
    }
    Some(format!("{fp}\x1e{mode}\x1e{unit}\x1e{}", plan.join("\x1f")))
}

fn audit_receipt(receipt_path: &Path, receipt: &Value, target: &Path) -> ReceiptAudit {
    let patch_path = receipt_path.parent().map(|p| p.join("changes.patch"));
    let projection: TrialProjection =
        project_trial(receipt, Some(target), patch_path.as_deref(), true);
    let obj = receipt.as_object();
    let binding = obj
        .and_then(|o| o.get("subject_binding"))
        .and_then(Value::as_object)
        .cloned();
    let reused = obj
        .and_then(|o| o.get("reused_from"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty());
    let unit_key = obj
        .zip(binding.as_ref())
        .and_then(|(o, b)| evidence_unit_key(o, b));
    ReceiptAudit {
        receipt_path: receipt_path.display().to_string(),
        run_id: obj
            .and_then(|o| o.get("run_id"))
            .and_then(Value::as_str)
            .map(String::from),
        started_at: obj
            .and_then(|o| o.get("started_at"))
            .and_then(Value::as_str)
            .map(String::from),
        eligible: projection.eligible,
        reason: projection.reason,
        attributed: projection.attributed,
        subject_binding: binding,
        effectiveness: obj.and_then(effectiveness_outcome),
        reused,
        evidence_unit_key: unit_key,
        attestation: projection.attestation,
    }
}

fn invalid_receipt_audit(receipt_path: &Path) -> ReceiptAudit {
    ReceiptAudit {
        receipt_path: receipt_path.display().to_string(),
        run_id: None,
        started_at: None,
        eligible: false,
        reason: "invalid_receipt_json".to_string(),
        attributed: false,
        subject_binding: None,
        effectiveness: None,
        reused: false,
        evidence_unit_key: None,
        attestation: "local",
    }
}

pub(crate) fn audit_all_verify_receipts(target: &Path) -> Vec<ReceiptAudit> {
    let mut audits = Vec::new();
    for path in discover_verify_receipt_paths(target) {
        let Ok(raw) = fs::read_to_string(&path) else {
            audits.push(invalid_receipt_audit(&path));
            continue;
        };
        let Ok(val) = serde_json::from_str::<Value>(&raw) else {
            audits.push(invalid_receipt_audit(&path));
            continue;
        };
        if !val.is_object() {
            audits.push(invalid_receipt_audit(&path));
            continue;
        }
        audits.push(audit_receipt(&path, &val, target));
    }
    audits
}

fn dedupe_audits(audits: &[ReceiptAudit]) -> Vec<ReceiptAudit> {
    let mut ordered = audits.to_vec();
    ordered.sort_by(|a, b| {
        (a.started_at.as_deref().unwrap_or(""), &a.receipt_path)
            .cmp(&(b.started_at.as_deref().unwrap_or(""), &b.receipt_path))
    });
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut deduped = Vec::new();
    for audit in ordered {
        if audit.reused {
            continue;
        }
        match &audit.evidence_unit_key {
            None => deduped.push(audit),
            Some(key) => {
                if seen.insert(key.clone()) {
                    deduped.push(audit);
                }
            }
        }
    }
    deduped
}

fn normalize_fp(fp: &str) -> &str {
    fp.strip_prefix("sha256:").unwrap_or(fp)
}

fn skill_bundle_fingerprint(skill_dir: &Path) -> Option<String> {
    let root = fs::canonicalize(skill_dir).ok()?;
    if !root.is_dir() {
        return None;
    }
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    fn walk(base: &Path, root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let mut items: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        items.sort();
        for path in items {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if matches!(name, ".DS_Store" | "skill.json") {
                continue;
            }
            let Ok(resolved) = fs::canonicalize(&path) else {
                continue;
            };
            if !resolved.starts_with(root) {
                continue;
            }
            if resolved.is_dir() {
                walk(base, root, &path, out);
            } else if resolved.is_file() {
                if let Ok(rel) = path.strip_prefix(base) {
                    out.push((rel.to_string_lossy().replace('\\', "/"), resolved));
                }
            }
        }
    }
    walk(skill_dir, &root, skill_dir, &mut files);
    files.sort_by(|a, b| a.0.cmp(&b.0));
    if files.is_empty() {
        return None;
    }
    if files.len() == 1 && files[0].0 == "SKILL.md" {
        return file_sha256(&files[0].1).ok();
    }
    let mut buf = Vec::new();
    for (rel, resolved) in files {
        let bytes = fs::read(&resolved).ok()?;
        buf.extend_from_slice(rel.as_bytes());
        buf.push(0);
        buf.extend_from_slice(sha256_hex(&bytes).as_bytes());
        buf.push(0);
    }
    Some(sha256_hex(&buf))
}

fn current_artifact_fingerprint(
    target: &Path,
    artifact_id: &str,
    artifact_kind: &str,
) -> Option<String> {
    let kind = if artifact_kind == "card" {
        ArtifactKind::Card
    } else {
        ArtifactKind::Skill
    };
    let path = resolve_artifact_file(target, kind, artifact_id)?;
    if artifact_kind == "card" {
        file_sha256(&path).ok()
    } else {
        let skill_dir = path.parent()?;
        skill_bundle_fingerprint(skill_dir)
    }
}

pub(crate) fn build_scorecards(target: &Path) -> Vec<SubjectScorecard> {
    let mut grouped: BTreeMap<(String, String, String), Vec<ReceiptAudit>> = BTreeMap::new();
    let mut receipts_by_path: BTreeMap<String, Map<String, Value>> = BTreeMap::new();

    for path in discover_verify_receipt_paths(target) {
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let Some(obj) = val.as_object() else {
            continue;
        };
        let Some(binding) = obj.get("subject_binding").and_then(Value::as_object) else {
            continue;
        };
        let Some(artifact_kind) = binding
            .get("artifact_kind")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(artifact_id) = binding
            .get("artifact_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(subject_fp) = binding
            .get("content_fingerprint")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let current_fp = current_artifact_fingerprint(target, artifact_id, artifact_kind);
        let cohort_fp = current_fp.as_deref().unwrap_or(subject_fp);
        if normalize_fp(subject_fp) != normalize_fp(cohort_fp) {
            continue;
        }
        receipts_by_path.insert(path.display().to_string(), obj.clone());
        let audit = audit_receipt(&path, &val, target);
        grouped
            .entry((
                artifact_kind.to_string(),
                artifact_id.to_string(),
                normalize_fp(cohort_fp).to_string(),
            ))
            .or_default()
            .push(audit);
    }

    let mut cards = Vec::new();
    for ((artifact_kind, artifact_id, content_fingerprint), mut audits) in grouped {
        audits.sort_by(|a, b| {
            (a.started_at.as_deref().unwrap_or(""), &a.receipt_path)
                .cmp(&(b.started_at.as_deref().unwrap_or(""), &b.receipt_path))
        });
        let eligible_audits: Vec<ReceiptAudit> = audits
            .iter()
            .filter(|a| a.eligible && !a.reused)
            .cloned()
            .collect();
        let deduped = dedupe_audits(&eligible_audits);
        let helped = deduped
            .iter()
            .filter(|a| a.effectiveness == Some(1))
            .count();
        let hurt = deduped
            .iter()
            .filter(|a| a.effectiveness == Some(-1))
            .count();
        let trials = helped + hurt;
        let local_trials = deduped
            .iter()
            .filter(|a| matches!(a.effectiveness, Some(1 | -1)) && a.attestation == "local")
            .count();
        let attested_trials = deduped
            .iter()
            .filter(|a| matches!(a.effectiveness, Some(1 | -1)) && a.attestation == "attested")
            .count();
        let wilson = wilson_lower_bound(helped, trials);

        let mut required_ids: Vec<String> = Vec::new();
        for audit in &audits {
            if let Some(rec) = receipts_by_path.get(&audit.receipt_path) {
                if let Some(arr) = rec
                    .get("required_utility_check_ids")
                    .and_then(Value::as_array)
                {
                    for item in arr {
                        if let Some(s) = item.as_str().filter(|s| !s.is_empty()) {
                            if !required_ids.iter().any(|x| x == s) {
                                required_ids.push(s.to_string());
                            }
                        }
                    }
                }
            }
        }

        let mut per_check: BTreeMap<String, (usize, usize)> =
            required_ids.iter().map(|id| (id.clone(), (0, 0))).collect();
        let mut seen_check_units: BTreeMap<String, BTreeSet<String>> = required_ids
            .iter()
            .map(|id| (id.clone(), BTreeSet::new()))
            .collect();
        let mut seen_trial_units: BTreeSet<String> = BTreeSet::new();
        let mut passing_trials = 0usize;
        for audit in &deduped {
            if !audit.eligible || audit.reused {
                continue;
            }
            let Some(binding) = audit.subject_binding.as_ref() else {
                continue;
            };
            let Some(rec) = receipts_by_path.get(&audit.receipt_path) else {
                continue;
            };
            let outcomes = utility_check_outcomes(rec);
            let Some(fp) = binding.get("content_fingerprint").and_then(Value::as_str) else {
                continue;
            };
            let Some(unit) = binding_unit_key(binding) else {
                continue;
            };
            for cid in &required_ids {
                let uk = format!("{fp}\x1e{unit}\x1e{cid}");
                if let Some(seen) = seen_check_units.get_mut(cid) {
                    if !seen.insert(uk) {
                        continue;
                    }
                }
                if let Some(entry) = per_check.get_mut(cid) {
                    if outcomes.get(cid) == Some(&true) {
                        entry.0 += 1;
                    } else {
                        entry.1 += 1;
                    }
                }
            }
            let trial_key = format!("{fp}\x1e{unit}");
            if seen_trial_units.insert(trial_key)
                && required_ids
                    .iter()
                    .all(|cid| outcomes.get(cid) == Some(&true))
            {
                passing_trials += 1;
            }
        }

        cards.push(SubjectScorecard {
            artifact_kind,
            artifact_id,
            content_fingerprint,
            helped,
            hurt,
            wilson,
            local_trials,
            attested_trials,
            required_utility_check_ids: required_ids,
            utility_passing_trials: passing_trials,
            utility_per_check: per_check,
            receipt_trail: audits,
        });
    }
    cards
}

fn leading_reason_from_counts(counts: &BTreeMap<String, usize>) -> Option<String> {
    counts
        .iter()
        .max_by(|(k1, v1), (k2, v2)| v1.cmp(v2).then_with(|| k1.cmp(k2)))
        .map(|(k, _)| k.clone())
}

fn classify_band(
    card: &SubjectScorecard,
    persisted_status: Option<&str>,
    policy_marker: Option<&str>,
) -> &'static str {
    if persisted_status == Some("promoted")
        && policy_marker == Some(SCORECARD_POLICY_VERSION)
        && card.hurt == 0
    {
        return "promoted";
    }
    let trials = card.helped + card.hurt;
    if trials == 0 || card.helped == 0 {
        return "unseen";
    }
    let utility_complete =
        card.required_utility_check_ids.is_empty() || card.utility_passing_trials >= 2;
    if card.helped >= 2 && !utility_complete {
        return "provisional";
    }
    "candidate"
}

/// Full Python `scorecard.receipt_scorecard_audit` parity payload.
pub(crate) fn receipt_scorecard_audit(
    target: &Path,
    status_map: &BTreeMap<String, WorkValue>,
) -> Value {
    let audits = audit_all_verify_receipts(target);
    let total = audits.len();
    let eligible = audits.iter().filter(|a| a.eligible).count();
    let unattributed = audits.iter().filter(|a| !a.attributed).count();
    let ineligible = total.saturating_sub(eligible);
    let attributed_ineligible = audits
        .iter()
        .filter(|a| a.attributed && !a.eligible)
        .count();
    let attributed = total.saturating_sub(unattributed);

    let mut ineligible_by_reason: BTreeMap<String, usize> = BTreeMap::new();
    for audit in &audits {
        if !audit.eligible {
            *ineligible_by_reason
                .entry(audit.reason.clone())
                .or_insert(0) += 1;
        }
    }
    let ineligibility_rate = if total == 0 {
        0.0
    } else {
        ((ineligible as f64 / total as f64) * 10000.0).round() / 10000.0
    };
    let leading_reason = leading_reason_from_counts(&ineligible_by_reason);

    let mut sorted_latest = audits;
    sorted_latest.sort_by(|a, b| {
        let ka = (
            a.started_at.as_deref().unwrap_or(""),
            a.run_id.as_deref().unwrap_or(""),
            a.receipt_path.as_str(),
        );
        let kb = (
            b.started_at.as_deref().unwrap_or(""),
            b.run_id.as_deref().unwrap_or(""),
            b.receipt_path.as_str(),
        );
        kb.cmp(&ka)
    });
    let latest = &sorted_latest[..sorted_latest.len().min(LATEST_RECEIPT_WINDOW)];
    let latest_eligible = latest.iter().filter(|a| a.eligible).count();
    let latest_ineligible = latest.len().saturating_sub(latest_eligible);
    let latest_rate = if latest.is_empty() {
        0.0
    } else {
        ((latest_ineligible as f64 / latest.len() as f64) * 10000.0).round() / 10000.0
    };
    let mut latest_reasons: BTreeMap<String, usize> = BTreeMap::new();
    for audit in latest {
        if !audit.eligible {
            *latest_reasons.entry(audit.reason.clone()).or_insert(0) += 1;
        }
    }
    let latest_leading_reason = leading_reason_from_counts(&latest_reasons);

    let mut bands = BTreeMap::from([
        ("unseen", 0usize),
        ("candidate", 0usize),
        ("provisional", 0usize),
        ("promoted", 0usize),
    ]);
    for card in build_scorecards(target) {
        let entry = status_map.get(&card.artifact_id);
        let status = entry
            .and_then(|e| e.get("status"))
            .and_then(WorkValue::as_str);
        let marker = entry
            .and_then(|e| e.get("route_policy"))
            .and_then(|rp| rp.get("policy_version"))
            .and_then(WorkValue::as_str);
        let band = classify_band(&card, status, marker);
        *bands.entry(band).or_insert(0) += 1;
    }

    json!({
        "total_receipts": total,
        "eligible": eligible,
        "unattributed": unattributed,
        "ineligible": ineligible,
        "attributed_ineligible": attributed_ineligible,
        "attributed": attributed,
        "ineligibility_rate": ineligibility_rate,
        "ineligible_by_reason": ineligible_by_reason,
        "leading_ineligibility_reason": leading_reason,
        "exploration_bands": {
            "unseen": bands["unseen"],
            "candidate": bands["candidate"],
            "provisional": bands["provisional"],
            "promoted": bands["promoted"],
        },
        "latest_receipt_window": {
            "limit": LATEST_RECEIPT_WINDOW,
            "count": latest.len(),
            "eligible": latest_eligible,
            "ineligible": latest_ineligible,
            "ineligibility_rate": latest_rate,
            "leading_ineligibility_reason": latest_leading_reason,
            "sort": "started_at,run_id,receipt_path descending",
        },
    })
}

/// Receipt-only dual-gate decision for skills (matches Python `scorecard.decide_scorecard`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn decide_scorecard(
    card: Option<&SubjectScorecard>,
    artifact_id: &str,
    current_status: &str,
    last_action_ts: Option<Timestamp>,
    now: Timestamp,
    install_min_helped: usize,
    bump_min_helped: usize,
    cooldown_seconds: i64,
    effective_wilson_min: f64,
    utility_min_passing_units: usize,
) -> ScorecardDecision {
    let status_static: &'static str = match current_status {
        "promoted" => "promoted",
        "demoted" => "demoted",
        _ => "candidate",
    };
    let Some(card) = card else {
        if current_status == "promoted" {
            return ScorecardDecision {
                artifact_id: artifact_id.to_string(),
                action: "rollback",
                new_status: "demoted",
                reason: "withheld: missing scorecard".to_string(),
                code: None,
                helped: 0,
                hurt: 0,
                score: 0.0,
            };
        }
        return ScorecardDecision {
            artifact_id: artifact_id.to_string(),
            action: "hold",
            new_status: status_static,
            reason: "withheld: missing scorecard".to_string(),
            code: None,
            helped: 0,
            hurt: 0,
            score: 0.0,
        };
    };

    let helped = card.helped;
    let hurt = card.hurt;
    let score = card.wilson;

    if current_status == "promoted" && hurt > 0 {
        return ScorecardDecision {
            artifact_id: artifact_id.to_string(),
            action: "rollback",
            new_status: "demoted",
            reason: "verified regression measured".to_string(),
            code: Some(REGRESSION_ROLLBACK),
            helped,
            hurt,
            score,
        };
    }

    if let Some(last) = last_action_ts {
        if (now.0 - last.0) < cooldown_seconds.saturating_mul(1_000_000) {
            return ScorecardDecision {
                artifact_id: artifact_id.to_string(),
                action: "hold",
                new_status: status_static,
                reason: "cooldown active".to_string(),
                code: None,
                helped,
                hurt,
                score,
            };
        }
    }

    let check_dual_gate = || -> Result<String, String> {
        if hurt > 0 && helped <= hurt {
            return Err("withheld: verified regression present".to_string());
        }
        if helped < install_min_helped || helped <= hurt {
            return Err("insufficient verified evidence".to_string());
        }
        if helped.saturating_sub(hurt) < install_min_helped {
            return Err(format!(
                "withheld: verified helped margin over regressions below {install_min_helped}"
            ));
        }
        if score < effective_wilson_min {
            return Err(format!(
                "withheld: effectiveness wilson below {effective_wilson_min}"
            ));
        }
        for cid in &card.required_utility_check_ids {
            let Some(&(passing, failing)) = card.utility_per_check.get(cid) else {
                return Err(format!("withheld: utility_guardrail {cid}"));
            };
            if failing > 0 || passing < utility_min_passing_units {
                return Err(format!("withheld: utility_guardrail {cid}"));
            }
        }
        Ok(format!(
            "verified (helped={helped} >= {install_min_helped}, score={score:.3})"
        ))
    };

    if current_status == "candidate" {
        if hurt > 0 && helped <= hurt {
            return ScorecardDecision {
                artifact_id: artifact_id.to_string(),
                action: "hold",
                new_status: "candidate",
                reason: "withheld: verified regression present".to_string(),
                code: Some(REGRESSION_HOLD),
                helped,
                hurt,
                score,
            };
        }
        return match check_dual_gate() {
            Ok(reason) => ScorecardDecision {
                artifact_id: artifact_id.to_string(),
                action: "install",
                new_status: "promoted",
                reason,
                code: None,
                helped,
                hurt,
                score,
            },
            Err(reason) => ScorecardDecision {
                artifact_id: artifact_id.to_string(),
                action: "hold",
                new_status: "candidate",
                reason,
                code: None,
                helped,
                hurt,
                score,
            },
        };
    }

    if current_status == "promoted" {
        if helped >= bump_min_helped && check_dual_gate().is_ok() {
            return ScorecardDecision {
                artifact_id: artifact_id.to_string(),
                action: "bump",
                new_status: "promoted",
                reason: "sustained verified helped".to_string(),
                code: None,
                helped,
                hurt,
                score,
            };
        }
        return ScorecardDecision {
            artifact_id: artifact_id.to_string(),
            action: "hold",
            new_status: "promoted",
            reason: "no change".to_string(),
            code: None,
            helped,
            hurt,
            score,
        };
    }

    ScorecardDecision {
        artifact_id: artifact_id.to_string(),
        action: "hold",
        new_status: status_static,
        reason: "terminal status".to_string(),
        code: None,
        helped,
        hurt,
        score,
    }
}

// ---------------------------------------------------------------------------
// Skills inbox helpers (shared by reconcile --proposals and instruction-staleness)
// ---------------------------------------------------------------------------

pub(crate) fn slugify(value: &str, fallback: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed
    }
}

pub(crate) fn has_symlinked_component(path: &Path, boundary: &Path) -> bool {
    let mut current = path.to_path_buf();
    while current != boundary {
        if let Ok(meta) = fs::symlink_metadata(&current) {
            if meta.file_type().is_symlink() {
                return true;
            }
        }
        let Some(parent) = current.parent() else {
            break;
        };
        if parent == current {
            break;
        }
        current = parent.to_path_buf();
    }
    false
}

pub(crate) fn find_proposal_by_dedupe_key(
    target: &Path,
    dedupe_key: &str,
) -> Option<Map<String, Value>> {
    let inbox_dir = target.join(".brigade").join("skills").join("inbox");
    if !inbox_dir.is_dir() || has_symlinked_component(&inbox_dir, target) {
        return None;
    }
    let Ok(entries) = fs::read_dir(&inbox_dir) else {
        return None;
    };
    let mut names: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir() && !p.is_symlink())
        .collect();
    names.sort();
    for dir in names {
        let pjson = dir.join("proposal.json");
        if pjson.is_symlink() || !pjson.is_file() {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&pjson) else {
            continue;
        };
        let Ok(Value::Object(meta)) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        if meta.get("dedupe_key").and_then(Value::as_str) == Some(dedupe_key)
            && meta.get("status").and_then(Value::as_str) != Some("superseded")
        {
            return Some(meta);
        }
    }
    None
}

fn unique_hex_suffix(seed: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let digest = sha256_bytes_hex(format!("{seed}:{nanos}:{pid}").as_bytes());
    digest[..8].to_string()
}

/// File an evidence-only `instruction-cleanup` request in `.brigade/skills/inbox/`.
/// Returns `(proposal_id, newly_filed)`.
pub(crate) fn file_cleanup_request(
    target: &Path,
    dedupe_key: &str,
    contract: &Map<String, Value>,
) -> Result<(String, bool), String> {
    let inbox_dir = target.join(".brigade").join("skills").join("inbox");
    if has_symlinked_component(&inbox_dir, target) {
        return Err("symlinked skills inbox path refused".to_string());
    }
    fs::create_dir_all(&inbox_dir).map_err(|e| format!("could not create skills inbox: {e}"))?;
    if let Some(prior) = find_proposal_by_dedupe_key(target, dedupe_key) {
        let pid = prior
            .get("proposal_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        return Ok((pid, false));
    }
    let created = Timestamp::now().isoformat();
    let stamp: String = created
        .chars()
        .take(19)
        .filter(|&c| c != ':' && c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let suffix = unique_hex_suffix(dedupe_key);
    let proposal_id = format!("{stamp}-instruction-cleanup-{suffix}");
    let prop_dir = inbox_dir.join(&proposal_id);
    fs::create_dir_all(&prop_dir).map_err(|e| format!("could not create proposal dir: {e}"))?;

    let summary = contract
        .get("addressed_failure")
        .and_then(Value::as_str)
        .unwrap_or("");
    let contract_identity = canonical_json_digest(contract, &[]);
    let proposal = json!({
        "proposal_id": proposal_id,
        "kind": "instruction-cleanup",
        "status": "pending",
        "summary": summary,
        "created_at": created,
        "dedupe_key": dedupe_key,
        "behavioral_contract": Value::Object(contract.clone()),
        "contract_identity": contract_identity,
        "contract_status": "complete",
    });
    let body = pyjson::dumps(&proposal, Style::Indent2);
    fs::write(prop_dir.join("proposal.json"), format!("{body}\n"))
        .map_err(|e| format!("could not write proposal.json: {e}"))?;
    Ok((proposal_id, true))
}

// ---------------------------------------------------------------------------
// Outcome regression skill proposals (`outcome reconcile --proposals`)
// ---------------------------------------------------------------------------

fn read_fleet_install_receipts(target: &Path) -> BTreeMap<(String, String), Map<String, Value>> {
    let mut receipts = BTreeMap::new();
    let installs_dir = target.join(".brigade").join("skills").join("installs");
    if !installs_dir.is_dir() || has_symlinked_component(&installs_dir, target) {
        return receipts;
    }
    let known_harnesses: BTreeSet<&str> = HARNESS_INSTALL_PATHS.iter().map(|(h, _)| *h).collect();
    let Ok(entries) = fs::read_dir(&installs_dir) else {
        return receipts;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_symlink() || !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !name.ends_with(".json") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(Value::Object(parsed)) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let Some(skill_id) = parsed
            .get("skill_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(harness) = parsed
            .get("target")
            .and_then(Value::as_str)
            .filter(|s| known_harnesses.contains(s))
        else {
            continue;
        };
        let slug = slugify(skill_id, "skill");
        if name == format!("{slug}-{harness}.json") {
            receipts.insert((slug, harness.to_string()), parsed);
        }
    }
    receipts
}

fn receipt_kind(skill_id: &str, receipt: &Map<String, Value>) -> &'static str {
    let Some(source) = receipt.get("source").and_then(Value::as_object) else {
        return "other";
    };
    let kind = source.get("kind").and_then(Value::as_str);
    let expected_identity = format!("{BUNDLED_SOURCE_PREFIX}{skill_id}");
    if kind == Some("brigade-bundle")
        && source.get("reviewed").and_then(Value::as_bool) == Some(true)
        && source.get("identity").and_then(Value::as_str) == Some(expected_identity.as_str())
    {
        return "bundled";
    }
    if kind == Some("registry") {
        "registry"
    } else {
        "other"
    }
}

fn copy_harness(target: &Path, content: &Path, skill_id: &str) -> Option<&'static str> {
    let copy_dir = fs::canonicalize(content.parent()?).ok()?;
    for &(harness, rel_parent) in HARNESS_INSTALL_PATHS {
        let install_dir = target.join(rel_parent).join(skill_id);
        if let Ok(canon) = fs::canonicalize(&install_dir) {
            if canon == copy_dir {
                return Some(harness);
            }
        }
    }
    None
}

fn collect_tree_files(root: &Path) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut out = BTreeMap::new();
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) -> Result<(), String> {
        let entries = fs::read_dir(dir).map_err(|e| e.to_string())?;
        let mut items: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        items.sort();
        for path in items {
            if path.is_symlink() {
                continue;
            }
            if path.is_dir() {
                walk(base, &path, out)?;
            } else if path.is_file() {
                let rel = path
                    .strip_prefix(base)
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
                    .replace('\\', "/");
                let bytes = fs::read(&path).map_err(|e| e.to_string())?;
                out.insert(rel, bytes);
            }
        }
        Ok(())
    }
    walk(root, root, &mut out)?;
    Ok(out)
}

fn registry_bytes_fingerprint(data: Option<&[u8]>) -> String {
    sha256_hex(data.unwrap_or(b"<missing>"))
}

fn registry_edit_fingerprint(files: &BTreeMap<String, Vec<u8>>) -> String {
    let mut buf = Vec::new();
    for (rel, data) in files {
        let last = rel.rsplit('/').next().unwrap_or(rel.as_str());
        if last == ".DS_Store" || rel == "skill.json" {
            continue;
        }
        buf.extend_from_slice(rel.as_bytes());
        buf.push(0);
        buf.extend_from_slice(data);
        buf.push(0);
    }
    sha256_hex(&buf)
}

fn registry_files_fingerprint(files: &BTreeMap<String, Vec<u8>>) -> String {
    let mut buf = Vec::new();
    for (rel, data) in files {
        let last = rel.rsplit('/').next().unwrap_or(rel.as_str());
        if last == ".DS_Store" || last == "skill.json" {
            continue;
        }
        buf.extend_from_slice(rel.as_bytes());
        buf.push(0);
        buf.extend_from_slice(data);
        buf.push(0);
    }
    sha256_hex(&buf)
}

fn valid_receipt_contract(receipt: &Map<String, Value>, skill_id: &str, harness: &str) -> bool {
    if receipt.get("schema_version").and_then(Value::as_i64) != Some(1) {
        return false;
    }
    if receipt.get("skill_id").and_then(Value::as_str) != Some(skill_id) {
        return false;
    }
    if receipt.get("target").and_then(Value::as_str) != Some(harness) {
        return false;
    }
    let Some(source) = receipt.get("source").and_then(Value::as_object) else {
        return false;
    };
    if source.get("schema_version").and_then(Value::as_i64) != Some(1) {
        return false;
    }
    if source
        .get("fingerprint")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
        || source
            .get("metadata_fingerprint")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
    {
        return false;
    }
    let Some(kind) = source.get("kind").and_then(Value::as_str) else {
        return false;
    };
    let Some(identity) = source.get("identity").and_then(Value::as_str) else {
        return false;
    };
    let Some(reviewed) = source.get("reviewed").and_then(Value::as_bool) else {
        return false;
    };
    if source
        .get("skill_version")
        .and_then(Value::as_str)
        .is_none()
    {
        return false;
    }
    match kind {
        "brigade-bundle" => {
            if identity != format!("{BUNDLED_SOURCE_PREFIX}{skill_id}")
                || !reviewed
                || source
                    .get("brigade_version")
                    .and_then(Value::as_str)
                    .is_none_or(str::is_empty)
            {
                return false;
            }
        }
        "registry" => {
            if identity != format!("registry://skills/{skill_id}") || reviewed {
                return false;
            }
        }
        "path" => {
            let Some(source_path) = identity.strip_prefix("path:") else {
                return false;
            };
            if source_path == identity
                || reviewed
                || source_path.is_empty()
                || !Path::new(source_path).is_absolute()
            {
                return false;
            }
        }
        _ => return false,
    }
    let Some(render) = receipt.get("render").and_then(Value::as_object) else {
        return false;
    };
    let Some(render_sv) = render.get("schema_version").and_then(Value::as_i64) else {
        return false;
    };
    if render_sv != 1 {
        return false;
    }
    if render.get("harness").and_then(Value::as_str) != Some(harness) {
        return false;
    }
    let Some(format) = render
        .get("format")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let contract = json!({
        "schema_version": render_sv,
        "harness": harness,
        "format": format,
    });
    let expected_identity = format!(
        "skills-renderer:{}",
        sha256_bytes_hex(pyjson::dumps(&contract, Style::Compact).as_bytes())
    );
    if render.get("identity").and_then(Value::as_str) != Some(expected_identity.as_str()) {
        return false;
    }
    let Some(render_fingerprint) = render
        .get("fingerprint")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let Some(installed) = receipt.get("installed").and_then(Value::as_object) else {
        return false;
    };
    for key in [
        "bundle_fingerprint",
        "skill_fingerprint",
        "metadata_fingerprint",
    ] {
        if installed
            .get(key)
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        {
            return false;
        }
    }
    installed.get("skill_fingerprint").and_then(Value::as_str) == Some(render_fingerprint)
}

fn local_edit_state(
    receipt: &Map<String, Value>,
    skill_id: &str,
    harness: &str,
    files: &BTreeMap<String, Vec<u8>>,
) -> &'static str {
    if !valid_receipt_contract(receipt, skill_id, harness) {
        return "unknown";
    }
    let Some(skill_raw) = files.get("SKILL.md") else {
        return "unknown";
    };
    let Some(installed) = receipt.get("installed").and_then(Value::as_object) else {
        return "unknown";
    };
    let skill_text = String::from_utf8_lossy(skill_raw);
    let actual_skill_fp = sha256_hex(skill_text.as_bytes());
    let actual_meta_fp = registry_bytes_fingerprint(files.get("skill.json").map(Vec::as_slice));
    if installed.get("skill_fingerprint").and_then(Value::as_str) != Some(actual_skill_fp.as_str())
        || installed
            .get("metadata_fingerprint")
            .and_then(Value::as_str)
            != Some(actual_meta_fp.as_str())
    {
        return "changed";
    }
    if let Some(edit_fp) = installed
        .get("edit_fingerprint")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return if edit_fp == registry_edit_fingerprint(files) {
            "current"
        } else {
            "changed"
        };
    }
    if installed.get("bundle_fingerprint").and_then(Value::as_str)
        != Some(registry_files_fingerprint(files).as_str())
    {
        return "changed";
    }
    let has_nested_metadata = files
        .keys()
        .any(|rel| rel != "skill.json" && rel.rsplit('/').next() == Some("skill.json"));
    if has_nested_metadata {
        "unknown"
    } else {
        "current"
    }
}

fn classify_copy(
    target: &Path,
    skill_id: &str,
    content: &Path,
    receipts: &BTreeMap<(String, String), Map<String, Value>>,
) -> (&'static str, Option<&'static str>) {
    let kinds: BTreeSet<&'static str> = receipts
        .iter()
        .filter(|((name, _), _)| name == skill_id)
        .map(|(_, r)| receipt_kind(skill_id, r))
        .collect();
    let harness = copy_harness(target, content, skill_id);
    let receipt = harness.and_then(|h| receipts.get(&(skill_id.to_string(), h.to_string())));
    let mut copy_kind = receipt.map_or("other", |r| receipt_kind(skill_id, r));
    let mut flag = if kinds.len() > 1 {
        Some("mixed-source")
    } else {
        None
    };
    if copy_kind == "bundled" {
        if let (Some(h), Some(rec), Some(parent)) = (harness, receipt, content.parent()) {
            match collect_tree_files(parent) {
                Ok(files) => match local_edit_state(rec, skill_id, h, &files) {
                    "changed" => flag = flag.or(Some("local-edit")),
                    "current" => {}
                    _ => copy_kind = "other",
                },
                Err(_) => copy_kind = "other",
            }
        }
    }
    (copy_kind, flag)
}

fn package_identity_from_files(files: &BTreeMap<String, Vec<u8>>) -> String {
    let mut metadata = Map::new();
    let mut invalid_metadata = Value::Null;
    if let Some(raw) = files.get("skill.json") {
        match std::str::from_utf8(raw)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
        {
            Some(Value::Object(mut obj)) => {
                for key in [
                    "imported_at",
                    "updated_at",
                    "created_at",
                    "fingerprint",
                    "source",
                ] {
                    obj.remove(key);
                }
                metadata = obj;
            }
            _ => {
                invalid_metadata = Value::String(registry_bytes_fingerprint(Some(raw)));
            }
        }
    }
    let mut nested = Map::new();
    for (rel, data) in files {
        let last = rel.rsplit('/').next().unwrap_or(rel.as_str());
        if last == "skill.json" && rel != "skill.json" {
            nested.insert(
                rel.clone(),
                Value::String(registry_bytes_fingerprint(Some(data))),
            );
        }
    }
    let mut payload = Map::new();
    payload.insert("schema_version".into(), json!(1));
    payload.insert(
        "package".into(),
        Value::String(registry_files_fingerprint(files)),
    );
    payload.insert("metadata".into(), Value::Object(metadata));
    payload.insert("nested_metadata".into(), Value::Object(nested));
    payload.insert("invalid_metadata".into(), invalid_metadata);
    canonical_json_digest(&payload, &[])
}

fn baseline_identity_for_skill(target: &Path, skill_id: &str) -> Option<String> {
    let reg_dir = target
        .join(".brigade")
        .join("skills")
        .join("registry")
        .join(skill_id);
    if has_symlinked_component(&reg_dir, target) || !reg_dir.is_dir() {
        return None;
    }
    let files = collect_tree_files(&reg_dir).ok()?;
    Some(package_identity_from_files(&files))
}

fn read_failing_checks(
    target: &Path,
    receipt_path: &Path,
) -> (bool, Vec<(Option<String>, String)>) {
    let verify_root = target.join(".brigade").join("work").join("verify-runs");
    let Ok(canon_root) = fs::canonicalize(&verify_root) else {
        return (false, Vec::new());
    };
    let Ok(canon_path) = fs::canonicalize(receipt_path) else {
        return (false, Vec::new());
    };
    if !canon_path.starts_with(&canon_root) {
        return (false, Vec::new());
    }
    let Ok(meta) = fs::metadata(&canon_path) else {
        return (false, Vec::new());
    };
    if meta.len() > MAX_RECEIPT_BYTES {
        return (false, Vec::new());
    }
    let Ok(raw) = fs::read_to_string(&canon_path) else {
        return (false, Vec::new());
    };
    let Ok(Value::Object(rec)) = serde_json::from_str::<Value>(&raw) else {
        return (false, Vec::new());
    };
    let mut rows = Vec::new();
    if let Some(cmds) = rec.get("commands").and_then(Value::as_array) {
        for cmd in cmds.iter().filter_map(Value::as_object) {
            if cmd.get("check_role").and_then(Value::as_str) != Some("effectiveness") {
                continue;
            }
            if cmd.get("status").and_then(Value::as_str) == Some("completed")
                && cmd.get("exit_code").and_then(Value::as_i64) == Some(0)
            {
                continue;
            }
            let check_id = cmd
                .get("check_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(|s| s.chars().take(120).collect::<String>());
            let raw_cmd =
                normalized_command(cmd).unwrap_or_else(|| COMMAND_UNAVAILABLE.to_string());
            let collapsed = raw_cmd.split_whitespace().collect::<Vec<_>>().join(" ");
            let cmd_text = if collapsed.chars().count() <= MAX_COMMAND_CHARS {
                collapsed
            } else {
                let prefix: String = collapsed.chars().take(MAX_COMMAND_CHARS - 3).collect();
                format!("{prefix}...")
            };
            rows.push((check_id, cmd_text));
            if rows.len() >= MAX_CHECKS_PER_RECEIPT {
                break;
            }
        }
    }
    (true, rows)
}

fn build_regression_contract(
    target: &Path,
    decision: &ScorecardDecision,
    card: &SubjectScorecard,
) -> Map<String, Value> {
    let eligible: Vec<ReceiptAudit> = card
        .receipt_trail
        .iter()
        .filter(|a| a.eligible && !a.reused)
        .cloned()
        .collect();
    let deduped = dedupe_audits(&eligible);
    let failed: Vec<&ReceiptAudit> = deduped
        .iter()
        .filter(|a| a.effectiveness == Some(-1))
        .collect();
    let start = failed.len().saturating_sub(MAX_RECEIPTS);
    let recent = &failed[start..];

    let mut run_ids = Vec::new();
    let mut labels = BTreeSet::new();
    let mut expectations: Vec<Value> = Vec::new();
    let mut seen_ids = BTreeSet::new();

    for audit in recent {
        let rpath = Path::new(&audit.receipt_path);
        let run_id = audit
            .run_id
            .clone()
            .or_else(|| {
                rpath
                    .parent()
                    .and_then(|p| p.file_name())
                    .map(|s| s.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| "unknown".to_string());
        run_ids.push(run_id.clone());
        let rel = rpath
            .strip_prefix(target)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| format!(".brigade/work/verify-runs/{run_id}/receipt.json"));
        let (readable, checks) = read_failing_checks(target, rpath);
        for (cid, cmd) in &checks {
            let lbl = cid
                .clone()
                .unwrap_or_else(|| format!("command `{cmd}` (no check id recorded)"));
            labels.insert(lbl);
        }
        if !readable {
            let eid = format!("{run_id}:receipt-unavailable");
            if seen_ids.insert(eid.clone()) {
                expectations.push(json!({
                    "id": eid,
                    "description": format!(
                        "The failing check recorded by receipt run {run_id} ({rel}) passes against the revised skill; {COMMAND_UNAVAILABLE}, the receipt could not be read."
                    ),
                }));
            }
        } else if checks.is_empty() {
            let eid = format!("{run_id}:no-failing-command");
            if seen_ids.insert(eid.clone()) {
                expectations.push(json!({
                    "id": eid,
                    "description": format!(
                        "The effectiveness checks recorded by receipt run {run_id} ({rel}) pass against the revised skill; the receipt lists no failing effectiveness command, {COMMAND_UNAVAILABLE}."
                    ),
                }));
            }
        } else {
            for (idx, (cid, cmd)) in checks.iter().enumerate() {
                let (eid, desc) = match cid {
                    Some(c) => (
                        format!("{run_id}:{c}"),
                        format!(
                            "Check {c} (command: {cmd}) completes with exit code 0 against the revised skill; it failed in receipt run {run_id} ({rel})."
                        ),
                    ),
                    None => (
                        format!("{run_id}:command-{}", idx + 1),
                        format!(
                            "The command `{cmd}` completes with exit code 0 against the revised skill; it failed in receipt run {run_id} ({rel}) and the receipt records no check id for it."
                        ),
                    ),
                };
                if seen_ids.insert(eid.clone()) {
                    expectations.push(json!({"id": eid, "description": desc}));
                }
            }
        }
    }

    if expectations.is_empty() {
        expectations.push(json!({
            "id": "ratchet-regression",
            "description": format!(
                "A verified run of the effectiveness checks for {} records no hurt outcome; {COMMAND_UNAVAILABLE}, no failing receipt could be read.",
                decision.artifact_id
            ),
        }));
    }
    expectations.truncate(100);

    let run_ids_str = if run_ids.is_empty() {
        "none readable".to_string()
    } else {
        run_ids.join(", ")
    };
    let shown = if recent.len() < card.hurt {
        format!(" (newest {} of {})", recent.len(), card.hurt)
    } else {
        String::new()
    };
    let checks_str = if labels.is_empty() {
        COMMAND_UNAVAILABLE.to_string()
    } else {
        labels.into_iter().collect::<Vec<_>>().join(", ")
    };
    let code = decision.code.unwrap_or(REGRESSION_HOLD);

    let mut contract = Map::new();
    contract.insert("schema_version".into(), json!(1));
    contract.insert(
        "reason".into(),
        Value::String(format!(
            "The outcome ratchet decided {code} for {} ({}); verified effectiveness for its current text is helped={} hurt={}.",
            decision.artifact_id, decision.reason, card.helped, card.hurt
        )),
    );
    contract.insert(
        "addressed_failure".into(),
        Value::String(format!(
            "{} verified effectiveness failure(s) against the current text of {}. Failing receipt run(s){shown}: {run_ids_str}. Failing check(s): {checks_str}.",
            card.hurt, decision.artifact_id
        )),
    );
    contract.insert(
        "change_category".into(),
        Value::String("bugfix".to_string()),
    );
    contract.insert("baseline_fingerprint".into(), Value::Null);
    contract.insert(
        "expected_observable_behavior".into(),
        Value::Array(expectations),
    );
    contract
}

pub(crate) fn file_regression_proposals(
    target: &Path,
    triggered: &[(&ScorecardDecision, Option<&SubjectScorecard>)],
) -> Vec<ProposalOutcome> {
    if triggered.is_empty() {
        return Vec::new();
    }
    let receipts = read_fleet_install_receipts(target);
    let mut outcomes = Vec::new();

    for &(decision, card_opt) in triggered {
        let Some(code) = decision.code else {
            continue;
        };
        if code != REGRESSION_HOLD && code != REGRESSION_ROLLBACK {
            continue;
        }
        let artifact_id = &decision.artifact_id;
        let skill_id = slugify(artifact_id, "skill");
        let Some(content) = resolve_artifact_file(target, ArtifactKind::Skill, artifact_id) else {
            outcomes.push(ProposalOutcome {
                artifact_id: artifact_id.clone(),
                reason_code: code.to_string(),
                status: "skipped",
                detail: "skill text unavailable".to_string(),
                proposal_id: None,
            });
            continue;
        };
        let canon_target = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
        let Ok(canon_content) = fs::canonicalize(&content) else {
            outcomes.push(ProposalOutcome {
                artifact_id: artifact_id.clone(),
                reason_code: code.to_string(),
                status: "skipped",
                detail: "skill text unavailable".to_string(),
                proposal_id: None,
            });
            continue;
        };
        if !canon_content.starts_with(&canon_target) {
            outcomes.push(ProposalOutcome {
                artifact_id: artifact_id.clone(),
                reason_code: code.to_string(),
                status: "skipped",
                detail: "skill text outside the target".to_string(),
                proposal_id: None,
            });
            continue;
        }
        let (kind, flag) = classify_copy(target, &skill_id, &content, &receipts);
        if let Some(f) = flag {
            outcomes.push(ProposalOutcome {
                artifact_id: artifact_id.clone(),
                reason_code: code.to_string(),
                status: "flagged",
                detail: f.to_string(),
                proposal_id: None,
            });
            continue;
        }
        if kind == "registry" {
            outcomes.push(ProposalOutcome {
                artifact_id: artifact_id.clone(),
                reason_code: code.to_string(),
                status: "flagged",
                detail: "registry".to_string(),
                proposal_id: None,
            });
            continue;
        }
        if kind != "bundled" {
            outcomes.push(ProposalOutcome {
                artifact_id: artifact_id.clone(),
                reason_code: code.to_string(),
                status: "skipped",
                detail: "unclassified".to_string(),
                proposal_id: None,
            });
            continue;
        }
        let Some(card) = card_opt else {
            outcomes.push(ProposalOutcome {
                artifact_id: artifact_id.clone(),
                reason_code: code.to_string(),
                status: "skipped",
                detail: "no scorecard evidence".to_string(),
                proposal_id: None,
            });
            continue;
        };
        let fp = normalize_fp(&card.content_fingerprint);
        if fp.is_empty() {
            outcomes.push(ProposalOutcome {
                artifact_id: artifact_id.clone(),
                reason_code: code.to_string(),
                status: "skipped",
                detail: "no content fingerprint".to_string(),
                proposal_id: None,
            });
            continue;
        }
        let dedupe_key = format!("outcome:{artifact_id}:{fp}");
        if let Some(prior) = find_proposal_by_dedupe_key(target, &dedupe_key) {
            outcomes.push(ProposalOutcome {
                artifact_id: artifact_id.clone(),
                reason_code: code.to_string(),
                status: "existing",
                detail: prior
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                proposal_id: prior
                    .get("proposal_id")
                    .and_then(Value::as_str)
                    .map(String::from),
            });
            continue;
        }
        let Some(source_dir) = content.parent() else {
            outcomes.push(ProposalOutcome {
                artifact_id: artifact_id.clone(),
                reason_code: code.to_string(),
                status: "skipped",
                detail: "skill text unavailable".to_string(),
                proposal_id: None,
            });
            continue;
        };
        let inbox_dir = target.join(".brigade").join("skills").join("inbox");
        if has_symlinked_component(&inbox_dir, target) {
            outcomes.push(ProposalOutcome {
                artifact_id: artifact_id.clone(),
                reason_code: code.to_string(),
                status: "skipped",
                detail: "error: symlinked skills inbox path refused".to_string(),
                proposal_id: None,
            });
            continue;
        }
        let Ok(mut collected) = collect_tree_files(source_dir) else {
            outcomes.push(ProposalOutcome {
                artifact_id: artifact_id.clone(),
                reason_code: code.to_string(),
                status: "skipped",
                detail: "skill text unavailable".to_string(),
                proposal_id: None,
            });
            continue;
        };
        let mut contract = build_regression_contract(target, decision, card);
        let baseline_id = baseline_identity_for_skill(target, &skill_id);
        let baseline_val = baseline_id.clone().map_or(Value::Null, Value::String);
        contract.insert("baseline_fingerprint".into(), baseline_val.clone());
        let mut metadata = collected
            .get("skill.json")
            .and_then(|b| serde_json::from_slice::<Value>(b).ok())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        metadata.insert("id".into(), Value::String(skill_id.clone()));
        metadata.insert(
            "behavioral_contract".into(),
            Value::Object(contract.clone()),
        );
        let meta_bytes = format!(
            "{}\n",
            pyjson::dumps(&Value::Object(metadata), Style::Indent2)
        )
        .into_bytes();
        collected.insert("skill.json".to_string(), meta_bytes);

        let created = Timestamp::now().isoformat();
        let stamp: String = created
            .chars()
            .take(19)
            .filter(|&c| c != ':' && c != '-')
            .collect();
        let suffix = unique_hex_suffix(&dedupe_key);
        let proposal_id = slugify(&format!("{stamp}-{skill_id}-{suffix}"), "proposal");
        let proposal_dir = inbox_dir.join(&proposal_id);
        let skill_dest = proposal_dir.join("skill");
        if let Err(e) = fs::create_dir_all(&skill_dest) {
            outcomes.push(ProposalOutcome {
                artifact_id: artifact_id.clone(),
                reason_code: code.to_string(),
                status: "skipped",
                detail: format!("error: {e}"),
                proposal_id: None,
            });
            continue;
        }
        let mut write_err = None;
        for (rel, bytes) in &collected {
            let dest = skill_dest.join(rel);
            if let Some(p) = dest.parent() {
                if let Err(e) = fs::create_dir_all(p) {
                    write_err = Some(e.to_string());
                    break;
                }
            }
            if let Err(e) = fs::write(&dest, bytes) {
                write_err = Some(e.to_string());
                break;
            }
        }
        if let Some(err) = write_err {
            outcomes.push(ProposalOutcome {
                artifact_id: artifact_id.clone(),
                reason_code: code.to_string(),
                status: "skipped",
                detail: format!("error: {err}"),
                proposal_id: None,
            });
            continue;
        }
        let body_fp = registry_files_fingerprint(&collected);
        let cand_id = package_identity_from_files(&collected);
        let contract_identity = canonical_json_digest(&contract, &[]);
        let summary = format!(
            "Outcome ratchet {code} for {artifact_id} (helped={} hurt={}); review request only, the staged text is the unrevised skill.",
            card.helped, card.hurt
        );
        let proposal = json!({
            "proposal_id": proposal_id,
            "skill_id": skill_id,
            "status": "pending",
            "summary": summary,
            "source": format!("brigade://outcome-regression/{skill_id}"),
            "created_at": created,
            "path": proposal_dir.display().to_string(),
            "skill_path": skill_dest.display().to_string(),
            "fingerprint": body_fp,
            "candidate_identity": cand_id,
            "baseline_identity": baseline_val,
            "behavioral_contract": Value::Object(contract),
            "contract_identity": contract_identity,
            "contract_status": "complete",
            "dedupe_key": dedupe_key,
            "requires_revision": true,
            "unrevised_identity": cand_id,
            "unrevised_fingerprint": body_fp,
        });
        let pjson_body = format!("{}\n", pyjson::dumps(&proposal, Style::Indent2));
        if let Err(e) = fs::write(proposal_dir.join("proposal.json"), pjson_body) {
            outcomes.push(ProposalOutcome {
                artifact_id: artifact_id.clone(),
                reason_code: code.to_string(),
                status: "skipped",
                detail: format!("error: {e}"),
                proposal_id: None,
            });
            continue;
        }
        outcomes.push(ProposalOutcome {
            artifact_id: artifact_id.clone(),
            reason_code: code.to_string(),
            status: "filed",
            detail: String::new(),
            proposal_id: Some(proposal_id),
        });
    }

    outcomes
        .sort_by(|a, b| (&a.artifact_id, &a.reason_code).cmp(&(&b.artifact_id, &b.reason_code)));
    outcomes
}

pub(crate) fn count_proposals(outcomes: &[ProposalOutcome]) -> Map<String, Value> {
    let (mut filed, mut existing, mut flagged, mut skipped) = (0usize, 0usize, 0usize, 0usize);
    for row in outcomes {
        match row.status {
            "filed" => filed += 1,
            "existing" => existing += 1,
            "flagged" => flagged += 1,
            _ => skipped += 1,
        }
    }
    let mut m = Map::new();
    m.insert("filed".into(), json!(filed));
    m.insert("existing".into(), json!(existing));
    m.insert("flagged".into(), json!(flagged));
    m.insert("skipped".into(), json!(skipped));
    m
}

pub(crate) fn proposal_payload_rows(outcomes: &[ProposalOutcome]) -> Value {
    let mut m = count_proposals(outcomes);
    let shown: Vec<Value> = outcomes
        .iter()
        .take(MAX_ROWS_SHOWN)
        .map(ProposalOutcome::to_json)
        .collect();
    m.insert("proposals".into(), Value::Array(shown));
    m.insert(
        "omitted".into(),
        json!(outcomes.len().saturating_sub(MAX_ROWS_SHOWN)),
    );
    Value::Object(m)
}

pub(crate) fn proposal_text_lines(outcomes: &[ProposalOutcome], apply: bool) -> Vec<String> {
    let counts = count_proposals(outcomes);
    let mut lines = vec![format!(
        "proposals: filed={} existing={} flagged={} skipped={}",
        counts["filed"], counts["existing"], counts["flagged"], counts["skipped"]
    )];
    if !apply {
        lines.push(
            "proposals: filed in a dry run because --proposals was passed; no status or decision changed"
                .to_string(),
        );
    }
    for row in outcomes.iter().take(MAX_ROWS_SHOWN) {
        let tail = row
            .proposal_id
            .as_deref()
            .map(|id| format!(" {id}"))
            .unwrap_or_default();
        let detail = if row.detail.is_empty() {
            String::new()
        } else {
            format!(" ({})", row.detail)
        };
        lines.push(format!(
            "  - {}: {} [{}]{tail}{detail}",
            row.status, row.artifact_id, row.reason_code
        ));
    }
    if outcomes.len() > MAX_ROWS_SHOWN {
        lines.push(format!(
            "  ... {} more not listed",
            outcomes.len() - MAX_ROWS_SHOWN
        ));
    }
    lines
}

// ---------------------------------------------------------------------------
// Advisory ratchet report writer & merger
// ---------------------------------------------------------------------------

pub(crate) fn ratchet_report_path(target: &Path) -> PathBuf {
    target
        .join(".brigade")
        .join("memory-care")
        .join("outcome")
        .join("ratchet-report.json")
}

pub(crate) fn load_ratchet_report(target: &Path) -> Map<String, Value> {
    let path = ratchet_report_path(target);
    if has_symlinked_component(&path, target) || !path.is_file() {
        return Map::new();
    }
    let Ok(meta) = fs::metadata(&path) else {
        return Map::new();
    };
    if meta.len() as usize > REPORT_MAX_BYTES {
        return Map::new();
    }
    let Ok(raw) = fs::read_to_string(&path) else {
        return Map::new();
    };
    match serde_json::from_str::<Value>(&raw) {
        Ok(Value::Object(map))
            if map.get("version").and_then(Value::as_i64) == Some(REPORT_VERSION) =>
        {
            map
        }
        _ => Map::new(),
    }
}

fn encode_ratchet_report(report: &Map<String, Value>) -> String {
    format!(
        "{}\n",
        pyjson::dumps(&Value::Object(report.clone()), Style::Indent2)
    )
}

fn fit_ratchet_report(report: &Map<String, Value>) -> Result<String, String> {
    let mut fitted = report.clone();
    let mut body = encode_ratchet_report(&fitted);
    if body.len() <= REPORT_MAX_BYTES {
        return Ok(body);
    }
    if fitted
        .get("stale_physical")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
    {
        fitted.insert("stale_physical".into(), Value::Array(Vec::new()));
        fitted.insert("stale_physical_truncated".into(), Value::Bool(true));
        body = encode_ratchet_report(&fitted);
        if body.len() <= REPORT_MAX_BYTES {
            return Ok(body);
        }
    }
    if let Some(orig) = fitted
        .get("regressions")
        .and_then(Value::as_array)
        .cloned()
        .filter(|a| !a.is_empty())
    {
        let total = orig.len();
        let mut kept = orig;
        while !kept.is_empty() {
            let drop = (kept.len() / 4).max(1);
            let new_len = kept.len().saturating_sub(drop);
            kept.truncate(new_len);
            fitted.insert("regressions".into(), Value::Array(kept.clone()));
            fitted.insert("truncated".into(), Value::Bool(true));
            fitted.insert("regressions_omitted".into(), json!(total - kept.len()));
            body = encode_ratchet_report(&fitted);
            if body.len() <= REPORT_MAX_BYTES {
                return Ok(body);
            }
        }
    }
    if let Some(mut drift) = fitted
        .get("skill_drift")
        .and_then(Value::as_object)
        .cloned()
    {
        let flagged_len = drift
            .get("flagged")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let refresh_len = drift
            .get("refreshable")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        if flagged_len > 0 || refresh_len > 0 {
            let prev_flagged = drift
                .get("flagged_omitted")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize;
            let prev_refresh = drift
                .get("refreshable_omitted")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize;
            drift.insert("flagged".into(), Value::Array(Vec::new()));
            drift.insert(
                "flagged_omitted".into(),
                json!(prev_flagged.max(flagged_len)),
            );
            drift.insert("refreshable".into(), Value::Array(Vec::new()));
            drift.insert(
                "refreshable_omitted".into(),
                json!(prev_refresh.max(refresh_len)),
            );
            fitted.insert("skill_drift".into(), Value::Object(drift));
            body = encode_ratchet_report(&fitted);
            if body.len() <= REPORT_MAX_BYTES {
                return Ok(body);
            }
        }
    }
    if let Some(mut stale) = fitted
        .get("instruction_staleness")
        .and_then(Value::as_object)
        .cloned()
    {
        if stale
            .get("findings")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
        {
            stale.insert("findings".into(), Value::Array(Vec::new()));
            fitted.insert("instruction_staleness".into(), Value::Object(stale));
            body = encode_ratchet_report(&fitted);
            if body.len() <= REPORT_MAX_BYTES {
                return Ok(body);
            }
        }
    }
    Err(format!(
        "still over {REPORT_MAX_BYTES} bytes after truncation"
    ))
}

pub(crate) fn store_ratchet_report(
    target: &Path,
    report: &Map<String, Value>,
) -> Result<PathBuf, String> {
    let path = ratchet_report_path(target);
    if has_symlinked_component(&path, target) {
        return Err(format!("symlinked report path refused: {}", path.display()));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("could not create ratchet report dir: {e}"))?;
    }
    let body = fit_ratchet_report(report)?;
    fs::write(&path, body)
        .map_err(|e| format!("could not write ratchet report {}: {e}", path.display()))?;
    Ok(path)
}

pub(crate) fn merge_ratchet_report_block(
    target: &Path,
    key: &str,
    block: Value,
) -> Result<PathBuf, String> {
    let path = ratchet_report_path(target);
    if has_symlinked_component(&path, target) {
        return Err(format!("symlinked report path refused: {}", path.display()));
    }
    let mut report = load_ratchet_report(target);
    if report.is_empty() {
        if path.exists() || path.is_symlink() {
            return Err(format!(
                "the existing ratchet report could not be read: {}",
                path.display()
            ));
        }
        report.insert("version".into(), json!(REPORT_VERSION));
    }
    report.insert(key.to_string(), block);
    store_ratchet_report(target, &report)
}
