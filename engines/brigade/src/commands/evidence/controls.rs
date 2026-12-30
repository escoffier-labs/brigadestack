//! Native `brigade evidence controls` (`brigade.evidence_controls.v2`) evaluator.
//!
//! Loads the bundled `src/brigade/templates/control-crosswalk.json`, evaluates
//! claims under `brigade.claim_readiness.v1`, enforces symlink-refusal and
//! bounded discovery, and never emits false `evidenced_passed`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use brigade_verify_engine::sha256::sha256_hex;
use serde_json::{Map, Value, json};

use super::wrappers::EvidenceControlsArgs;
use crate::CommandOutcome;
use crate::commands::{expand_user, json_pretty};

pub const CROSSWALK_SCHEMA: &str = "brigade.control_crosswalk.v1";
pub const EVIDENCE_CONTROLS_SCHEMA: &str = "brigade.evidence_controls.v2";
pub const READINESS_CONTRACT: &str = "brigade.claim_readiness.v1";
pub const HEADER_NOTICE: &str = "Evidence index for configured Brigade artifacts. Not a compliance determination, not evidence that a control operated.";

const CROSSWALK_TEMPLATE_JSON: &str =
    include_str!("../../../../../src/brigade/templates/control-crosswalk.json");

const MAX_DISCOVERED_PER_CLAIM: usize = 200;
const MAX_REPORTED_ARTIFACTS: usize = 20;
const MAX_JSON_BYTES: u64 = 8 * 1024 * 1024;
const MAX_JSONL_RECORDS: usize = 10_000;
const EC08_COMMIT_WINDOW: usize = 20;

const DIMENSIONS: [&str; 6] = [
    "integrity",
    "signature",
    "authorization",
    "subject",
    "freshness",
    "population",
];

const PROVENANCE_FIELDS: [&str; 6] = [
    "disposition",
    "superseded_control_id",
    "edition",
    "artifact_contract",
    "responsible_actor",
    "verification_limit",
];

const OUTCOME_COUNTS_KEYS: [&str; 8] = [
    "discovered_only",
    "failed",
    "incomplete",
    "invalid",
    "rejected",
    "structure_observed",
    "unavailable",
    "validated",
];

fn level_rank(level: &str) -> usize {
    match level {
        "none" => 0,
        "discovered" => 1,
        "structure_observed" => 2,
        "claim_validated" => 3,
        _ => 0,
    }
}

fn severity_rank(outcome: &str) -> usize {
    match outcome {
        "rejected" => 0,
        "invalid" => 1,
        "failed" => 2,
        "unavailable" => 3,
        "incomplete" => 4,
        "absent" => 5,
        "discovered_only" => 6,
        "structure_observed" => 7,
        "validated" => 8,
        "not_applicable" => 9,
        _ => 4,
    }
}

fn dimension_rank(status: &str) -> usize {
    match status {
        "failed" => 0,
        "unavailable" => 1,
        "unknown" => 2,
        "not_checked" => 3,
        "passed" => 4,
        "not_applicable" => 5,
        _ => 2,
    }
}

fn depth_capped(outcome: &str, level: &str) -> &'static str {
    let mut out = match outcome {
        "validated" => "validated",
        "structure_observed" => "structure_observed",
        "discovered_only" => "discovered_only",
        "failed" => "failed",
        "rejected" => "rejected",
        "invalid" => "invalid",
        "unavailable" => "unavailable",
        "incomplete" => "incomplete",
        "absent" => "absent",
        "not_applicable" => "not_applicable",
        _ => "incomplete",
    };
    if out == "validated" && level != "claim_validated" {
        out = "structure_observed";
    }
    if out == "structure_observed" && level_rank(level) < level_rank("structure_observed") {
        out = "discovered_only";
    }
    out
}

#[derive(Clone, Debug)]
struct DimState {
    status: &'static str,
    reason: Option<&'static str>,
}

impl DimState {
    fn new(status: &'static str, reason: Option<&'static str>) -> Self {
        Self { status, reason }
    }

    fn to_json(&self) -> Value {
        json!({
            "status": self.status,
            "reason": self.reason,
        })
    }
}

fn default_dims() -> BTreeMap<&'static str, DimState> {
    let mut m = BTreeMap::new();
    for d in DIMENSIONS {
        m.insert(d, DimState::new("not_checked", None));
    }
    m.insert(
        "freshness",
        DimState::new("not_applicable", Some("period_not_supplied")),
    );
    m.insert("population", DimState::new("not_applicable", None));
    m
}

#[derive(Clone, Debug)]
struct ArtifactObservation {
    relpath: String,
    scope: &'static str,
    binding_field: Option<String>,
    level: &'static str,
    proposed: &'static str,
    outcome: &'static str,
    reasons: BTreeSet<&'static str>,
    dimensions: BTreeMap<&'static str, DimState>,
    source_digest_sha256: Option<String>,
}

impl ArtifactObservation {
    fn new(relpath: String, level: &'static str, proposed: &'static str) -> Self {
        Self {
            relpath,
            scope: "in_scope",
            binding_field: None,
            level,
            proposed,
            outcome: proposed,
            reasons: BTreeSet::new(),
            dimensions: default_dims(),
            source_digest_sha256: None,
        }
    }

    fn finalize(&mut self, required: &[&'static str]) {
        let mut outcome = self.proposed;
        let mut has_failed = false;
        let mut has_unavailable = false;
        let mut has_unknown = false;
        let mut has_not_checked = false;

        for &name in required {
            let dim = self
                .dimensions
                .get(name)
                .cloned()
                .unwrap_or_else(|| DimState::new("not_checked", None));
            match dim.status {
                "failed" => {
                    let operational_denial = outcome == "failed"
                        && name == "authorization"
                        && matches!(dim.reason, Some("approval_denied" | "sod_failed"));
                    if !operational_denial {
                        has_failed = true;
                    }
                }
                "unavailable" => has_unavailable = true,
                "unknown" => has_unknown = true,
                "not_checked" => has_not_checked = true,
                _ => {}
            }
        }

        if has_failed && !matches!(outcome, "rejected" | "invalid") {
            outcome = "rejected";
        } else if has_unavailable && severity_rank(outcome) > severity_rank("unavailable") {
            outcome = "unavailable";
        } else if has_unknown && severity_rank(outcome) > severity_rank("incomplete") {
            outcome = "incomplete";
        }
        if outcome == "validated" && has_not_checked {
            outcome = "structure_observed";
        }
        outcome = depth_capped(outcome, self.level);

        for &name in required {
            if let Some(dim) = self.dimensions.get(name) {
                if let Some(r) = dim.reason {
                    if !matches!(dim.status, "passed" | "not_applicable") {
                        self.reasons.insert(r);
                    }
                }
            }
        }
        self.outcome = outcome;
    }

    fn to_json(&self) -> Value {
        let mut dims_obj = Map::new();
        for d in DIMENSIONS {
            let st = self
                .dimensions
                .get(d)
                .cloned()
                .unwrap_or_else(|| DimState::new("not_checked", None));
            dims_obj.insert(d.to_string(), st.to_json());
        }
        let mut obj = Map::new();
        obj.insert("path".to_string(), Value::String(self.relpath.clone()));
        obj.insert("scope".to_string(), Value::String(self.scope.to_string()));
        obj.insert(
            "run_binding".to_string(),
            match &self.binding_field {
                Some(f) => Value::String(f.clone()),
                None => Value::Null,
            },
        );
        obj.insert(
            "validation_level".to_string(),
            Value::String(self.level.to_string()),
        );
        obj.insert(
            "outcome".to_string(),
            Value::String(self.outcome.to_string()),
        );
        obj.insert(
            "reason_codes".to_string(),
            Value::Array(
                self.reasons
                    .iter()
                    .map(|r| Value::String((*r).to_string()))
                    .collect(),
            ),
        );
        obj.insert("dimensions".to_string(), Value::Object(dims_obj));
        if let Some(ref digest) = self.source_digest_sha256 {
            obj.insert(
                "source_digest_sha256".to_string(),
                Value::String(digest.clone()),
            );
        }
        Value::Object(obj)
    }
}

struct ClaimReadiness {
    claim_id: String,
    evaluator: Value,
    verifier: Value,
    required: Vec<&'static str>,
    level: &'static str,
    outcome: &'static str,
    reason: Option<&'static str>,
    reasons: BTreeSet<&'static str>,
    dimensions: BTreeMap<&'static str, DimState>,
    population: Value,
    artifacts: Vec<ArtifactObservation>,
}

impl ClaimReadiness {
    fn legacy_state(&self) -> &'static str {
        match self.outcome {
            "validated" => "evidenced_passed",
            "failed" | "rejected" => "evidenced_failed",
            "not_applicable" => "not_applicable",
            _ => "untested",
        }
    }

    fn to_json(&self) -> Value {
        let mut dims_obj = Map::new();
        for d in DIMENSIONS {
            let st = self
                .dimensions
                .get(d)
                .cloned()
                .unwrap_or_else(|| DimState::new("not_checked", None));
            dims_obj.insert(d.to_string(), st.to_json());
        }
        let mut req_sorted = self.required.clone();
        req_sorted.sort_unstable();
        json!({
            "contract": READINESS_CONTRACT,
            "claim_id": self.claim_id,
            "evaluator": self.evaluator,
            "verifier": self.verifier,
            "validation_level": self.level,
            "outcome": self.outcome,
            "reason": self.reason,
            "reason_codes": self.reasons.iter().map(|s| Value::String((*s).to_string())).collect::<Vec<_>>(),
            "required_dimensions": req_sorted,
            "dimensions": Value::Object(dims_obj),
            "population": self.population,
            "artifacts": self.artifacts.iter().take(MAX_REPORTED_ARTIFACTS).map(ArtifactObservation::to_json).collect::<Vec<_>>(),
            "artifacts_reported_truncated": self.artifacts.len() > MAX_REPORTED_ARTIFACTS,
            "legacy_state": self.legacy_state(),
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn aggregate_claim(
    claim_id: &str,
    evaluator: Value,
    verifier: Value,
    required: &[&'static str],
    mut observations: Vec<ArtifactObservation>,
    truncated: bool,
    run_scoped: bool,
    not_applicable_reason: Option<&'static str>,
    window: Option<Value>,
) -> ClaimReadiness {
    observations.sort_by(|a, b| a.relpath.cmp(&b.relpath));
    for obs in &mut observations {
        obs.finalize(required);
    }

    let mut wrong_run = 0usize;
    let mut out_of_period = 0usize;
    let mut unbound = 0usize;
    let mut in_scope_count = 0usize;
    let mut outcome_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for k in OUTCOME_COUNTS_KEYS {
        outcome_counts.insert(k, 0);
    }
    for obs in &observations {
        match obs.scope {
            "wrong_run" => wrong_run += 1,
            "out_of_period" => out_of_period += 1,
            "unbound" => unbound += 1,
            _ => {
                in_scope_count += 1;
                if let Some(c) = outcome_counts.get_mut(obs.outcome) {
                    *c += 1;
                }
            }
        }
    }

    let in_scope: Vec<&ArtifactObservation> = observations
        .iter()
        .filter(|o| o.scope == "in_scope")
        .collect();
    let mut reasons: BTreeSet<&'static str> = BTreeSet::new();
    for obs in &in_scope {
        reasons.extend(obs.reasons.iter().copied());
    }

    let (mut outcome, mut primary): (&'static str, Option<&'static str>) =
        if let Some(na) = not_applicable_reason {
            ("not_applicable", Some(na))
        } else if !in_scope.is_empty() {
            let best_outcome = in_scope
                .iter()
                .map(|o| o.outcome)
                .min_by_key(|o| severity_rank(o))
                .unwrap_or("incomplete");
            let lead = in_scope.iter().find(|o| o.outcome == best_outcome).unwrap();
            (best_outcome, lead.reasons.iter().next().copied())
        } else if !observations.is_empty() {
            (
                "absent",
                Some(if unbound == 0 {
                    "only_out_of_scope"
                } else {
                    "artifact_not_run_bound"
                }),
            )
        } else {
            ("absent", Some("no_artifacts"))
        };

    let gate_rank = severity_rank("incomplete");
    if outcome != "not_applicable" {
        if run_scoped && unbound > 0 && severity_rank(outcome) > gate_rank {
            outcome = "incomplete";
            primary = Some("artifact_not_run_bound");
        }
        if truncated && severity_rank(outcome) > gate_rank {
            outcome = "incomplete";
            primary = Some("population_truncated");
        }
    }
    if run_scoped && unbound > 0 {
        reasons.insert("artifact_not_run_bound");
    }
    if truncated {
        reasons.insert("population_truncated");
    }
    if let Some(p) = primary {
        reasons.insert(p);
    }
    reasons.insert("period_not_supplied");

    let level = if !in_scope.is_empty() {
        in_scope
            .iter()
            .map(|o| o.level)
            .min_by_key(|l| level_rank(l))
            .unwrap_or("none")
    } else if !observations.is_empty() {
        "discovered"
    } else {
        "none"
    };

    let mut claim_dims: BTreeMap<&'static str, DimState> = BTreeMap::new();
    for &name in &DIMENSIONS {
        if in_scope.is_empty() {
            claim_dims.insert(
                name,
                DimState::new(
                    "not_checked",
                    if name == "population" { primary } else { None },
                ),
            );
            continue;
        }
        let worst = in_scope
            .iter()
            .map(|o| {
                o.dimensions
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| DimState::new("not_checked", None))
            })
            .min_by_key(|d| dimension_rank(d.status))
            .unwrap_or_else(|| DimState::new("not_checked", None));
        claim_dims.insert(name, worst);
    }

    let enumerated = !truncated && !(run_scoped && unbound > 0);
    if !in_scope.is_empty()
        && enumerated
        && claim_dims
            .get("population")
            .is_some_and(|d| d.status == "not_applicable")
    {
        claim_dims.insert("population", DimState::new("passed", None));
    }
    claim_dims.insert(
        "freshness",
        DimState::new("not_applicable", Some("period_not_supplied")),
    );
    if outcome != "not_applicable" && (truncated || (run_scoped && unbound > 0)) {
        claim_dims.insert(
            "population",
            DimState::new(
                "unknown",
                Some(if truncated {
                    "population_truncated"
                } else {
                    "artifact_not_run_bound"
                }),
            ),
        );
    }

    if outcome == "validated"
        && required.iter().any(|&name| {
            claim_dims
                .get(name)
                .map(|d| !matches!(d.status, "passed" | "not_applicable"))
                .unwrap_or(true)
        })
    {
        outcome = "structure_observed";
    }
    if matches!(outcome, "validated" | "structure_observed") {
        outcome = depth_capped(outcome, level);
    }

    let mut pop = Map::new();
    pop.insert("discovered".to_string(), json!(observations.len()));
    pop.insert("in_scope".to_string(), json!(in_scope_count));
    pop.insert("wrong_run".to_string(), json!(wrong_run));
    pop.insert("out_of_period".to_string(), json!(out_of_period));
    pop.insert("unbound".to_string(), json!(unbound));
    pop.insert("scan_limit".to_string(), json!(MAX_DISCOVERED_PER_CLAIM));
    pop.insert("truncated".to_string(), json!(truncated));
    for (k, v) in outcome_counts {
        pop.insert(k.to_string(), json!(v));
    }
    if let Some(w) = window {
        pop.insert("window".to_string(), w);
    }

    ClaimReadiness {
        claim_id: claim_id.to_string(),
        evaluator,
        verifier,
        required: required.to_vec(),
        level,
        outcome,
        reason: primary,
        reasons,
        dimensions: claim_dims,
        population: Value::Object(pop),
        artifacts: observations,
    }
}

// ---------------------------------------------------------------------------
// Safe symlink-refusing IO helpers
// ---------------------------------------------------------------------------

fn relpath(target: &Path, path: &Path) -> String {
    path.strip_prefix(target)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn check_no_symlinks_under(target: &Path, path: &Path) -> Result<(), &'static str> {
    let Ok(rel) = path.strip_prefix(target) else {
        return Err("symlink_refused");
    };
    let mut cur = target.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err("symlink_refused");
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                    Err(_) => return Err("discovery_unreadable"),
                }
            }
            _ => return Err("entry_path_unsafe"),
        }
    }
    Ok(())
}

fn read_json_object_safe(target: &Path, path: &Path) -> Result<Map<String, Value>, &'static str> {
    check_no_symlinks_under(target, path)?;
    let meta = fs::symlink_metadata(path).map_err(|_| "discovery_unreadable")?;
    if meta.file_type().is_symlink() {
        return Err("symlink_refused");
    }
    if !meta.is_file() {
        return Err("invalid_json");
    }
    if meta.len() > MAX_JSON_BYTES {
        return Err("read_limit_exceeded");
    }
    let text = fs::read_to_string(path).map_err(|_| "discovery_unreadable")?;
    let val: Value = serde_json::from_str(&text).map_err(|_| "invalid_json")?;
    match val {
        Value::Object(obj) => Ok(obj),
        _ => Err("invalid_json"),
    }
}

fn bounded_sorted_children(
    target: &Path,
    root: &Path,
) -> Result<(Vec<PathBuf>, bool), &'static str> {
    check_no_symlinks_under(target, root)?;
    let meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((Vec::new(), false)),
        Err(_) => return Err("discovery_unreadable"),
    };
    if meta.file_type().is_symlink() {
        return Err("symlink_refused");
    }
    if !meta.is_dir() {
        return Ok((Vec::new(), false));
    }
    let rd = fs::read_dir(root).map_err(|_| "discovery_unreadable")?;
    let mut entries = Vec::new();
    let mut truncated = false;
    for item in rd {
        let entry = item.map_err(|_| "discovery_unreadable")?;
        if entries.len() >= MAX_DISCOVERED_PER_CLAIM {
            truncated = true;
            break;
        }
        entries.push(entry.path());
    }
    entries.sort();
    Ok((entries, truncated))
}

fn valid_run_id(run_id: &str) -> bool {
    !run_id.is_empty()
        && run_id != "."
        && run_id != ".."
        && !run_id.contains('/')
        && !run_id.contains('\\')
        && !run_id.contains('\0')
}

fn apply_run_binding(
    obs: &mut ArtifactObservation,
    run_id_filter: Option<&str>,
    bound_run: Option<&str>,
    field_name: &str,
) {
    if let Some(bound) = bound_run {
        obs.binding_field = Some(field_name.to_string());
        if let Some(want) = run_id_filter {
            if bound != want {
                obs.scope = "wrong_run";
            }
        }
    } else if run_id_filter.is_some() {
        obs.scope = "unbound";
        obs.reasons.insert("artifact_not_run_bound");
    }
}

fn discovery_error_obs(target: &Path, path: &Path, reason: &'static str) -> ArtifactObservation {
    let mut obs = ArtifactObservation::new(relpath(target, path), "none", "unavailable");
    obs.reasons.insert(reason);
    obs.dimensions
        .insert("population", DimState::new("unavailable", Some(reason)));
    obs
}

fn encode_json_string_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if c.is_ascii() => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
    out
}

fn encode_canonical_json_ascii(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => encode_json_string_ascii(s),
        Value::Array(arr) => {
            let items: Vec<String> = arr.iter().map(encode_canonical_json_ascii).collect();
            format!("[{}]", items.join(","))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let items: Vec<String> = keys
                .into_iter()
                .map(|k| {
                    let ks = encode_json_string_ascii(k);
                    let vs = encode_canonical_json_ascii(&map[k]);
                    format!("{ks}:{vs}")
                })
                .collect();
            format!("{{{}}}", items.join(","))
        }
    }
}

fn encode_python_json(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string()),
        Value::Array(arr) => {
            let items: Vec<String> = arr.iter().map(encode_python_json).collect();
            format!("[{}]", items.join(","))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let items: Vec<String> = keys
                .into_iter()
                .map(|k| {
                    let ks = serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string());
                    let vs = encode_python_json(&map[k]);
                    format!("{ks}:{vs}")
                })
                .collect();
            format!("{{{}}}", items.join(","))
        }
    }
}

fn utc_now_iso() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs() as i64;
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

// ---------------------------------------------------------------------------
// Claim evaluators (EC-01 .. EC-12)
// ---------------------------------------------------------------------------

fn assess_claim(target: &Path, claim_id: &str, run_id: Option<&str>) -> ClaimReadiness {
    match claim_id {
        "EC-01" => eval_ec01_verify_receipt(target, run_id),
        "EC-02" => eval_external_verifier_claim(
            target,
            "EC-02",
            "sshsig-test-result-signed-ok",
            "attestation",
            &["integrity", "signature", "subject", "population"],
            ".brigade/work/verify-runs",
            "attestation.json",
            run_id,
        ),
        "EC-03" => eval_external_verifier_claim(
            target,
            "EC-03",
            "cosign-bundle-exists",
            "cosign_attestation",
            &["integrity", "signature", "subject", "population"],
            ".brigade/work/verify-runs",
            "attestation.sigstore.json",
            run_id,
        ),
        "EC-04" => eval_ec04_agent_request(target, run_id),
        "EC-05" => eval_ec05_human_approval(target, run_id),
        "EC-06" => eval_ec06_run_journal(target, run_id),
        "EC-07" => eval_ec07_governance_inventory(target, run_id),
        "EC-08" => eval_ec08_commit_trailers(target, run_id),
        "EC-09" => eval_ec09_guard_audit(target, run_id),
        "EC-10" => eval_jsonl_ledger(
            target,
            "EC-10",
            "outcome-record-exists",
            &target.join("memory/outcome/records.jsonl"),
            "artifact_id",
            run_id,
        ),
        "EC-11" => eval_jsonl_ledger(
            target,
            "EC-11",
            "verify-archive-index-exists",
            &target.join(".brigade/work/verify-archive/index.jsonl"),
            "run_id",
            run_id,
        ),
        "EC-12" => eval_ec12_evidence_package(target, run_id),
        _ => aggregate_claim(
            claim_id,
            json!({"rule": "unknown", "version": 1, "kind": "structural"}),
            json!({"name": "none", "status": "not_wired"}),
            &["population"],
            Vec::new(),
            false,
            run_id.is_some(),
            None,
            None,
        ),
    }
}

fn eval_ec01_verify_receipt(target: &Path, run_id: Option<&str>) -> ClaimReadiness {
    let root = target.join(".brigade/work/verify-runs");
    let evaluator = json!({"rule": "verify-receipt-completed", "version": 2, "kind": "in_module"});
    let verifier = json!({"name": "verify_receipt", "status": "wired"});
    let required = &["integrity", "subject", "population"];

    let (children, truncated) = match bounded_sorted_children(target, &root) {
        Ok(pair) => pair,
        Err(reason) => {
            return aggregate_claim(
                "EC-01",
                evaluator,
                verifier,
                required,
                vec![discovery_error_obs(target, &root, reason)],
                false,
                run_id.is_some(),
                None,
                None,
            );
        }
    };

    let mut observations = Vec::new();
    for dir in children {
        let receipt_path = dir.join("receipt.json");
        match fs::symlink_metadata(&receipt_path) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                observations.push(discovery_error_obs(
                    target,
                    &receipt_path,
                    "discovery_unreadable",
                ));
                continue;
            }
        }
        let dir_name = dir
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let obj = match read_json_object_safe(target, &receipt_path) {
            Ok(o) => o,
            Err(reason) => {
                let mut obs = ArtifactObservation::new(
                    relpath(target, &receipt_path),
                    "discovered",
                    if reason == "invalid_json" {
                        "invalid"
                    } else {
                        "rejected"
                    },
                );
                obs.reasons.insert(reason);
                obs.dimensions
                    .insert("integrity", DimState::new("failed", Some(reason)));
                apply_run_binding(&mut obs, run_id, Some(&dir_name), "directory");
                observations.push(obs);
                continue;
            }
        };

        let recorded_run = obj.get("run_id").and_then(Value::as_str);
        let producer_run = obj.get("producer_run_id").and_then(Value::as_str);
        let status = obj.get("status").and_then(Value::as_str).unwrap_or("");
        let mut obs = ArtifactObservation::new(
            relpath(target, &receipt_path),
            "structure_observed",
            "structure_observed",
        );
        apply_multi_run_binding(
            &mut obs,
            run_id,
            &[
                ("producer_run_id", producer_run),
                ("run_id", recorded_run),
                (
                    "directory",
                    if recorded_run.is_none() && producer_run.is_none() {
                        Some(dir_name.as_str())
                    } else {
                        None
                    },
                ),
            ],
        );

        // Subject / run binding check
        if recorded_run != Some(dir_name.as_str()) {
            obs.dimensions.insert(
                "subject",
                DimState::new("failed", Some("run_binding_mismatch")),
            );
            obs.reasons.insert("run_binding_mismatch");
            obs.proposed = "rejected";
            observations.push(obs);
            continue;
        }
        obs.dimensions
            .insert("subject", DimState::new("passed", None));

        // Integrity check via stored `digests.receipt_sha256` (matching Python
        // `attestation_receipt.snapshot_receipt` and `work_verify_lifecycle.rs`;
        // never emit false `evidenced_passed` without a verified digest).
        let mut stored_digest: Option<&str> = None;
        if let Some(digests_val) = obj.get("digests") {
            let Some(digests_map) = digests_val.as_object() else {
                obs.dimensions
                    .insert("integrity", DimState::new("failed", Some("schema_missing")));
                obs.reasons.insert("schema_missing");
                obs.proposed = "invalid";
                observations.push(obs);
                continue;
            };
            if let Some(alg) = digests_map.get("algorithm") {
                if alg.as_str() != Some("sha256") {
                    obs.dimensions
                        .insert("integrity", DimState::new("failed", Some("schema_missing")));
                    obs.reasons.insert("schema_missing");
                    obs.proposed = "invalid";
                    observations.push(obs);
                    continue;
                }
            }
            if let Some(raw_sha) = digests_map.get("receipt_sha256") {
                let alg_ok = digests_map.get("algorithm").and_then(Value::as_str) == Some("sha256");
                let sha_str = raw_sha.as_str().filter(|s| is_hex64(s));
                if !alg_ok || sha_str.is_none() {
                    obs.dimensions
                        .insert("integrity", DimState::new("failed", Some("schema_missing")));
                    obs.reasons.insert("schema_missing");
                    obs.proposed = "invalid";
                    observations.push(obs);
                    continue;
                }
                stored_digest = sha_str;
            }
        }
        if let Some(expected_digest) = stored_digest {
            let mut canonical_obj = obj.clone();
            canonical_obj.remove("digests");
            let ascii_canonical = encode_canonical_json_ascii(&Value::Object(canonical_obj));
            let computed = sha256_hex(ascii_canonical.as_bytes());
            if expected_digest == computed {
                obs.dimensions
                    .insert("integrity", DimState::new("passed", None));
                obs.source_digest_sha256 = Some(computed);
                obs.level = "claim_validated";
            } else {
                obs.dimensions.insert(
                    "integrity",
                    DimState::new("failed", Some("receipt_digest_mismatch")),
                );
                obs.reasons.insert("receipt_digest_mismatch");
                obs.proposed = "rejected";
                obs.level = "claim_validated";
                observations.push(obs);
                continue;
            }
        } else {
            obs.dimensions
                .insert("integrity", DimState::new("not_checked", None));
        }

        match status {
            "running" => {
                obs.proposed = "incomplete";
                obs.reasons.insert("status_not_terminal");
            }
            "canceled" => {
                obs.proposed = "incomplete";
                obs.reasons.insert("status_canceled");
            }
            "busy" => {
                obs.proposed = "incomplete";
                obs.reasons.insert("status_busy");
            }
            "failed" => {
                obs.proposed = "failed";
                obs.reasons.insert("status_failed");
            }
            "rejected" => {
                obs.proposed = "failed";
                obs.reasons.insert("status_rejected");
            }
            "completed" => {
                let planned = obj.get("planned_commands").and_then(Value::as_array);
                let commands = obj.get("commands").and_then(Value::as_array);
                match (planned, commands) {
                    (None, _) => {
                        obs.proposed = "incomplete";
                        obs.reasons.insert("planned_commands_missing");
                    }
                    (Some(p), _) if p.is_empty() => {
                        obs.proposed = "incomplete";
                        obs.reasons.insert("empty_commands");
                    }
                    (Some(p), Some(cmds)) => {
                        let any_nonzero = cmds.iter().any(|c| {
                            c.get("exit_code")
                                .and_then(Value::as_i64)
                                .is_some_and(|code| code != 0)
                        });
                        if any_nonzero {
                            obs.proposed = "failed";
                            obs.reasons.insert("exit_code_nonzero");
                        } else if p.len() != cmds.len() {
                            obs.proposed = "incomplete";
                            obs.reasons.insert("planned_commands_mismatch");
                        } else {
                            let mut all_ok = true;
                            for (planned_item, cmd_item) in p.iter().zip(cmds.iter()) {
                                let planned_str = planned_item.as_str();
                                let cmd_str = cmd_item.get("command").and_then(Value::as_str);
                                let cmd_status = cmd_item.get("status").and_then(Value::as_str);
                                let exit_code = cmd_item.get("exit_code").and_then(Value::as_i64);
                                if planned_str.is_none()
                                    || planned_str != cmd_str
                                    || cmd_status != Some("completed")
                                    || exit_code != Some(0)
                                {
                                    all_ok = false;
                                    break;
                                }
                            }
                            if all_ok {
                                obs.proposed = if obs.level == "claim_validated" {
                                    "validated"
                                } else {
                                    "structure_observed"
                                };
                            } else {
                                obs.proposed = "incomplete";
                                obs.reasons.insert("planned_commands_mismatch");
                            }
                        }
                    }
                    (Some(_), None) => {
                        obs.proposed = "incomplete";
                        obs.reasons.insert("empty_commands");
                    }
                }
            }
            _ => {
                obs.proposed = "invalid";
                obs.reasons.insert("no_explicit_verdict");
            }
        }
        observations.push(obs);
    }

    aggregate_claim(
        "EC-01",
        evaluator,
        verifier,
        required,
        observations,
        truncated,
        run_id.is_some(),
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn eval_external_verifier_claim(
    target: &Path,
    claim_id: &str,
    rule: &str,
    verifier_name: &str,
    required: &[&'static str],
    rel_root: &str,
    filename: &str,
    run_id: Option<&str>,
) -> ClaimReadiness {
    let root = target.join(rel_root);
    let evaluator = json!({"rule": rule, "version": 1, "kind": "delegated"});
    let verifier = json!({"name": verifier_name, "status": "unavailable"});
    let (children, truncated) = match bounded_sorted_children(target, &root) {
        Ok(pair) => pair,
        Err(reason) => {
            return aggregate_claim(
                claim_id,
                evaluator,
                verifier,
                required,
                vec![discovery_error_obs(target, &root, reason)],
                false,
                run_id.is_some(),
                None,
                None,
            );
        }
    };

    let mut observations = Vec::new();
    for dir in children {
        let artifact = dir.join(filename);
        match fs::symlink_metadata(&artifact) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                observations.push(discovery_error_obs(
                    target,
                    &artifact,
                    "discovery_unreadable",
                ));
                continue;
            }
        }
        let dir_name = dir
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let receipt_obj = read_json_object_safe(target, &dir.join("receipt.json")).ok();
        let producer_run = receipt_obj
            .as_ref()
            .and_then(|r| r.get("producer_run_id"))
            .and_then(Value::as_str);
        let receipt_run = receipt_obj
            .as_ref()
            .and_then(|r| r.get("run_id"))
            .and_then(Value::as_str);
        let binding_candidates = [
            ("producer_run_id", producer_run),
            ("run_id", receipt_run),
            (
                "directory",
                if producer_run.is_none() && receipt_run.is_none() {
                    Some(dir_name.as_str())
                } else {
                    None
                },
            ),
        ];
        match read_json_object_safe(target, &artifact) {
            Ok(_) => {
                let mut obs = ArtifactObservation::new(
                    relpath(target, &artifact),
                    "structure_observed",
                    "unavailable",
                );
                obs.reasons.insert("verifier_tool_unavailable");
                obs.dimensions.insert(
                    "signature",
                    DimState::new("unavailable", Some("verifier_tool_unavailable")),
                );
                apply_multi_run_binding(&mut obs, run_id, &binding_candidates);
                observations.push(obs);
            }
            Err(reason) => {
                let mut obs = ArtifactObservation::new(
                    relpath(target, &artifact),
                    "discovered",
                    if reason == "invalid_json" {
                        "invalid"
                    } else {
                        "rejected"
                    },
                );
                obs.reasons.insert(reason);
                obs.dimensions
                    .insert("integrity", DimState::new("failed", Some(reason)));
                apply_multi_run_binding(&mut obs, run_id, &binding_candidates);
                observations.push(obs);
            }
        }
    }

    aggregate_claim(
        claim_id,
        evaluator,
        verifier,
        required,
        observations,
        truncated,
        run_id.is_some(),
        None,
        None,
    )
}

fn eval_ec04_agent_request(target: &Path, run_id: Option<&str>) -> ClaimReadiness {
    let evaluator = json!({"rule": "agent-request-signed", "version": 1, "kind": "structural"});
    let verifier = json!({"name": "agent_request", "status": "not_wired"});
    let required = &["integrity", "signature", "subject", "population"];
    let runs_root = target.join(".brigade/runs");

    let (run_dirs, truncated) = if let Some(rid) = run_id {
        let single = runs_root.join(rid);
        if fs::symlink_metadata(&single).is_ok() {
            (vec![single], false)
        } else {
            (Vec::new(), false)
        }
    } else {
        match bounded_sorted_children(target, &runs_root) {
            Ok(pair) => pair,
            Err(reason) => {
                return aggregate_claim(
                    "EC-04",
                    evaluator,
                    verifier,
                    required,
                    vec![discovery_error_obs(target, &runs_root, reason)],
                    false,
                    false,
                    None,
                    None,
                );
            }
        }
    };

    let mut observations = Vec::new();
    let mut any_truncated = truncated;
    for rdir in run_dirs {
        let dir_name = rdir
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut candidates = Vec::new();
        for legacy in ["agent-request.json", "request.json"] {
            let p = rdir.join(legacy);
            if fs::symlink_metadata(&p).is_ok() {
                candidates.push(p);
            }
        }
        let req_dir = rdir.join("requests");
        if let Ok((kids, t)) = bounded_sorted_children(target, &req_dir) {
            if t {
                any_truncated = true;
            }
            for k in kids {
                if k.extension().and_then(|e| e.to_str()) == Some("json") {
                    candidates.push(k);
                }
            }
        }
        for path in candidates {
            match read_json_object_safe(target, &path) {
                Ok(_) => {
                    let mut obs = ArtifactObservation::new(
                        relpath(target, &path),
                        "structure_observed",
                        "structure_observed",
                    );
                    obs.reasons.insert("verifier_not_wired");
                    apply_run_binding(&mut obs, run_id, Some(&dir_name), "directory");
                    observations.push(obs);
                }
                Err(reason) => {
                    let mut obs = ArtifactObservation::new(
                        relpath(target, &path),
                        "discovered",
                        if reason == "invalid_json" {
                            "invalid"
                        } else {
                            "rejected"
                        },
                    );
                    obs.reasons.insert(reason);
                    apply_run_binding(&mut obs, run_id, Some(&dir_name), "directory");
                    observations.push(obs);
                }
            }
        }
    }

    aggregate_claim(
        "EC-04",
        evaluator,
        verifier,
        required,
        observations,
        any_truncated,
        run_id.is_some(),
        None,
        None,
    )
}

fn eval_ec05_human_approval(target: &Path, run_id: Option<&str>) -> ClaimReadiness {
    let evaluator =
        json!({"rule": "human-approval-allow-with-sod", "version": 1, "kind": "delegated"});
    let verifier = json!({"name": "approval", "status": "unavailable"});
    let required = &[
        "integrity",
        "signature",
        "authorization",
        "subject",
        "population",
    ];
    let runs_root = target.join(".brigade/runs");

    let (run_dirs, truncated) = if let Some(rid) = run_id {
        let single = runs_root.join(rid);
        if fs::symlink_metadata(&single).is_ok() {
            (vec![single], false)
        } else {
            (Vec::new(), false)
        }
    } else {
        match bounded_sorted_children(target, &runs_root) {
            Ok(pair) => pair,
            Err(reason) => {
                return aggregate_claim(
                    "EC-05",
                    evaluator,
                    verifier,
                    required,
                    vec![discovery_error_obs(target, &runs_root, reason)],
                    false,
                    false,
                    None,
                    None,
                );
            }
        }
    };

    let mut observations = Vec::new();
    for rdir in run_dirs {
        let journal = rdir.join("events").join("lifecycle.jsonl");
        if fs::symlink_metadata(&journal).is_err() {
            continue;
        }
        let dir_name = rdir
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        if let Ok(records) = read_jsonl_bounded(target, &journal) {
            let has_approval = records.iter().any(|r| {
                r.get("event_type")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t == "approval")
            });
            if has_approval {
                let mut obs = ArtifactObservation::new(
                    relpath(target, &journal),
                    "structure_observed",
                    "unavailable",
                );
                obs.reasons.insert("verifier_tool_unavailable");
                obs.dimensions.insert(
                    "signature",
                    DimState::new("unavailable", Some("verifier_tool_unavailable")),
                );
                apply_run_binding(&mut obs, run_id, Some(&dir_name), "directory");
                observations.push(obs);
            }
        }
    }

    aggregate_claim(
        "EC-05",
        evaluator,
        verifier,
        required,
        observations,
        truncated,
        run_id.is_some(),
        None,
        None,
    )
}

fn read_jsonl_bounded(target: &Path, path: &Path) -> Result<Vec<Map<String, Value>>, &'static str> {
    check_no_symlinks_under(target, path)?;
    let meta = fs::symlink_metadata(path).map_err(|_| "discovery_unreadable")?;
    if meta.file_type().is_symlink() {
        return Err("symlink_refused");
    }
    if !meta.is_file() {
        return Err("invalid_jsonl_line");
    }
    if meta.len() > MAX_JSON_BYTES {
        return Err("read_limit_exceeded");
    }
    let text = fs::read_to_string(path).map_err(|_| "discovery_unreadable")?;
    let mut records = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if records.len() >= MAX_JSONL_RECORDS {
            return Err("read_limit_exceeded");
        }
        match serde_json::from_str::<Value>(line) {
            Ok(Value::Object(obj)) => records.push(obj),
            _ => return Err("invalid_jsonl_line"),
        }
    }
    Ok(records)
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

type JournalChainResult = Result<(Vec<Map<String, Value>>, Option<&'static str>), &'static str>;

fn verify_lifecycle_journal_chain(
    target: &Path,
    journal: &Path,
    dir_name: &str,
) -> JournalChainResult {
    check_no_symlinks_under(target, journal)?;
    let meta = fs::symlink_metadata(journal).map_err(|_| "discovery_unreadable")?;
    if meta.file_type().is_symlink() {
        return Err("symlink_refused");
    }
    if !meta.is_file() {
        return Err("invalid_jsonl_line");
    }
    if meta.len() > MAX_JSON_BYTES {
        return Err("read_limit_exceeded");
    }
    let raw = fs::read(journal).map_err(|_| "discovery_unreadable")?;
    if raw.is_empty() {
        return Ok((Vec::new(), None));
    }
    let has_partial_tail = !raw.ends_with(b"\n");
    let complete_slice = match raw.iter().rposition(|&b| b == b'\n') {
        Some(idx) => &raw[..=idx],
        None => &raw[..0],
    };
    let text = std::str::from_utf8(complete_slice).map_err(|_| "journal_chain_error")?;
    let mut records = Vec::new();
    let mut expected_seq: u64 = 1;
    let mut expected_prev: Option<String> = None;
    let trimmed_text = text.strip_suffix('\n').unwrap_or(text);
    if !trimmed_text.is_empty() {
        for raw_line in trimmed_text.split('\n') {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            if line.is_empty() {
                return Err("journal_chain_error");
            }
            if records.len() >= MAX_JSONL_RECORDS {
                return Err("read_limit_exceeded");
            }
            let Value::Object(obj) =
                serde_json::from_str::<Value>(line).map_err(|_| "journal_chain_error")?
            else {
                return Err("journal_chain_error");
            };
            if encode_python_json(&Value::Object(obj.clone())) != line {
                return Err("journal_chain_error");
            }
            if obj.get("schema_version").and_then(Value::as_u64) != Some(1) {
                return Err("journal_chain_error");
            }
            let event_type = obj
                .get("event_type")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or("journal_chain_error")?;
            let _ = event_type;
            let recorded_at = obj
                .get("recorded_at")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or("journal_chain_error")?;
            let _ = recorded_at;
            let seq = obj
                .get("sequence")
                .and_then(Value::as_u64)
                .ok_or("journal_chain_error")?;
            if seq != expected_seq {
                return Err("journal_chain_error");
            }
            let prev = obj.get("previous_digest").ok_or("journal_chain_error")?;
            if seq == 1 {
                if !prev.is_null() {
                    return Err("journal_chain_error");
                }
            } else {
                let prev_str = prev.as_str().ok_or("journal_chain_error")?;
                if expected_prev.as_deref() != Some(prev_str) {
                    return Err("journal_chain_error");
                }
            }
            let event_digest = obj
                .get("event_digest")
                .and_then(Value::as_str)
                .filter(|s| is_hex64(s))
                .ok_or("journal_chain_error")?;
            let mut base = obj.clone();
            base.remove("event_digest");
            base.remove("event_id");
            let recomputed = sha256_hex(encode_python_json(&Value::Object(base)).as_bytes());
            if event_digest != recomputed {
                return Err("journal_chain_error");
            }
            let ev_run_id = obj
                .get("run_id")
                .and_then(Value::as_str)
                .ok_or("journal_chain_error")?;
            let expected_id = format!("{ev_run_id}-{seq:06}-{}", &recomputed[..12]);
            let event_id = obj
                .get("event_id")
                .and_then(Value::as_str)
                .ok_or("journal_chain_error")?;
            if event_id != expected_id {
                return Err("journal_chain_error");
            }
            expected_seq += 1;
            expected_prev = Some(recomputed);
            records.push(obj);
        }
    }
    if has_partial_tail {
        return Ok((records, Some("journal_partial_tail")));
    }
    let _ = dir_name;
    Ok((records, None))
}

fn eval_ec06_run_journal(target: &Path, run_id: Option<&str>) -> ClaimReadiness {
    let evaluator = json!({"rule": "run-event-journal-exists", "version": 1, "kind": "in_module"});
    let verifier = json!({"name": "run_journal", "status": "wired"});
    let required = &["integrity", "subject", "population"];
    let runs_root = target.join(".brigade/runs");

    let (run_dirs, truncated) = if let Some(rid) = run_id {
        let single = runs_root.join(rid);
        if fs::symlink_metadata(&single).is_ok() {
            (vec![single], false)
        } else {
            (Vec::new(), false)
        }
    } else {
        match bounded_sorted_children(target, &runs_root) {
            Ok(pair) => pair,
            Err(reason) => {
                return aggregate_claim(
                    "EC-06",
                    evaluator,
                    verifier,
                    required,
                    vec![discovery_error_obs(target, &runs_root, reason)],
                    false,
                    false,
                    None,
                    None,
                );
            }
        }
    };

    let mut observations = Vec::new();
    for rdir in run_dirs {
        let journal = rdir.join("events").join("lifecycle.jsonl");
        if fs::symlink_metadata(&journal).is_err() {
            continue;
        }
        let dir_name = rdir
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        match verify_lifecycle_journal_chain(target, &journal, &dir_name) {
            Ok((records, Some(partial_reason))) => {
                let mut obs = ArtifactObservation::new(
                    relpath(target, &journal),
                    "claim_validated",
                    "incomplete",
                );
                obs.reasons.insert(partial_reason);
                obs.dimensions
                    .insert("integrity", DimState::new("passed", None));
                obs.dimensions
                    .insert("population", DimState::new("unknown", Some(partial_reason)));
                let wrong_run = records.iter().any(|r| {
                    r.get("run_id")
                        .and_then(Value::as_str)
                        .is_some_and(|rid| rid != dir_name)
                });
                if wrong_run {
                    obs.dimensions.insert(
                        "subject",
                        DimState::new("failed", Some("run_binding_mismatch")),
                    );
                    obs.reasons.insert("run_binding_mismatch");
                } else if !records.is_empty() {
                    obs.dimensions
                        .insert("subject", DimState::new("passed", None));
                } else {
                    obs.dimensions
                        .insert("subject", DimState::new("unknown", None));
                }
                apply_run_binding(&mut obs, run_id, Some(&dir_name), "directory");
                observations.push(obs);
            }
            Ok((records, None)) if records.is_empty() => {
                let mut obs =
                    ArtifactObservation::new(relpath(target, &journal), "discovered", "incomplete");
                obs.reasons.insert("journal_empty");
                apply_run_binding(&mut obs, run_id, Some(&dir_name), "directory");
                observations.push(obs);
            }
            Ok((records, None)) => {
                let mut obs = ArtifactObservation::new(
                    relpath(target, &journal),
                    "claim_validated",
                    "validated",
                );
                obs.dimensions
                    .insert("integrity", DimState::new("passed", None));
                apply_run_binding(&mut obs, run_id, Some(&dir_name), "directory");
                let wrong_run = records.iter().any(|r| {
                    r.get("run_id")
                        .and_then(Value::as_str)
                        .is_some_and(|rid| rid != dir_name)
                });
                if wrong_run {
                    obs.dimensions.insert(
                        "subject",
                        DimState::new("failed", Some("run_binding_mismatch")),
                    );
                    obs.reasons.insert("run_binding_mismatch");
                    obs.proposed = "rejected";
                } else {
                    obs.dimensions
                        .insert("subject", DimState::new("passed", None));
                }
                observations.push(obs);
            }
            Err(reason) => {
                let mut obs = ArtifactObservation::new(
                    relpath(target, &journal),
                    if reason == "journal_chain_error" {
                        "claim_validated"
                    } else {
                        "discovered"
                    },
                    if reason == "invalid_jsonl_line" {
                        "invalid"
                    } else if reason == "read_limit_exceeded" {
                        "incomplete"
                    } else {
                        "rejected"
                    },
                );
                obs.reasons.insert(reason);
                if reason == "read_limit_exceeded" {
                    obs.dimensions
                        .insert("population", DimState::new("unknown", Some(reason)));
                } else {
                    obs.dimensions
                        .insert("integrity", DimState::new("failed", Some(reason)));
                }
                apply_run_binding(&mut obs, run_id, Some(&dir_name), "directory");
                observations.push(obs);
            }
        }
    }

    aggregate_claim(
        "EC-06",
        evaluator,
        verifier,
        required,
        observations,
        truncated,
        run_id.is_some(),
        None,
        None,
    )
}

fn eval_ec07_governance_inventory(target: &Path, run_id: Option<&str>) -> ClaimReadiness {
    let evaluator =
        json!({"rule": "governance-inventory-exists", "version": 1, "kind": "structural"});
    let verifier = json!({"name": "none", "status": "not_wired"});
    let required = &["population"];
    let path = target.join(".brigade/governance/inventory.json");
    let mut observations = Vec::new();
    if fs::symlink_metadata(&path).is_ok() {
        match read_json_object_safe(target, &path) {
            Ok(_) => {
                let mut obs = ArtifactObservation::new(
                    relpath(target, &path),
                    "structure_observed",
                    "structure_observed",
                );
                obs.reasons.insert("verifier_not_wired");
                apply_run_binding(&mut obs, run_id, None, "none");
                observations.push(obs);
            }
            Err(reason) => {
                let mut obs = ArtifactObservation::new(
                    relpath(target, &path),
                    "discovered",
                    if reason == "invalid_json" {
                        "invalid"
                    } else {
                        "rejected"
                    },
                );
                obs.reasons.insert(reason);
                apply_run_binding(&mut obs, run_id, None, "none");
                observations.push(obs);
            }
        }
    }
    aggregate_claim(
        "EC-07",
        evaluator,
        verifier,
        required,
        observations,
        false,
        run_id.is_some(),
        None,
        None,
    )
}

fn eval_ec08_commit_trailers(target: &Path, run_id: Option<&str>) -> ClaimReadiness {
    let evaluator = json!({"rule": "commit-trailer-receipts", "version": 1, "kind": "in_module"});
    let verifier = json!({"name": "git_trailers", "status": "wired"});
    let required = &["integrity", "subject", "population"];

    let probe = Command::new("git")
        .arg("-C")
        .arg(target)
        .args(["rev-parse", "--is-inside-work-tree"])
        .output();
    let Ok(probe_out) = probe else {
        return aggregate_claim(
            "EC-08",
            evaluator,
            json!({"name": "git_trailers", "status": "unavailable"}),
            required,
            vec![discovery_error_obs(
                target,
                target,
                "verifier_tool_unavailable",
            )],
            false,
            run_id.is_some(),
            None,
            None,
        );
    };
    if !probe_out.status.success() {
        return aggregate_claim(
            "EC-08",
            evaluator,
            verifier,
            required,
            Vec::new(),
            false,
            run_id.is_some(),
            Some("not_git_repository"),
            None,
        );
    }

    let log = Command::new("git")
        .arg("-C")
        .arg(target)
        .args([
            "log",
            &format!("-n{EC08_COMMIT_WINDOW}"),
            "--format=%H%x1f%B%x1e",
        ])
        .output();
    let Ok(log_out) = log else {
        return aggregate_claim(
            "EC-08",
            evaluator,
            json!({"name": "git_trailers", "status": "unavailable"}),
            required,
            vec![discovery_error_obs(
                target,
                target,
                "verifier_tool_unavailable",
            )],
            false,
            run_id.is_some(),
            None,
            None,
        );
    };

    let stdout = String::from_utf8_lossy(&log_out.stdout);
    let mut inspected = 0usize;
    let mut with_trailer = 0usize;
    let mut without_trailer = 0usize;
    let mut observations = Vec::new();

    for entry in stdout.split('\x1e') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((sha, body)) = trimmed.split_once('\x1f') else {
            continue;
        };
        inspected += 1;
        let mut brigade_run: Option<String> = None;
        let mut brigade_receipt: Option<String> = None;
        for line in body.lines() {
            if let Some(v) = line.strip_prefix("Brigade-Run:") {
                brigade_run = Some(v.trim().to_string());
            } else if let Some(v) = line.strip_prefix("Brigade-Receipt:") {
                brigade_receipt = Some(v.trim().to_string());
            }
        }
        let (Some(brun), Some(breceipt)) = (brigade_run, brigade_receipt) else {
            without_trailer += 1;
            continue;
        };
        with_trailer += 1;
        let mut obs = ArtifactObservation::new(
            format!("git-commit:{}", &sha[..sha.len().min(12)]),
            "discovered",
            "incomplete",
        );
        apply_run_binding(&mut obs, run_id, Some(&brun), "brigade_run_trailer");
        if !valid_run_id(&brun) {
            obs.proposed = "invalid";
            obs.reasons.insert("schema_missing");
            observations.push(obs);
            continue;
        }
        let receipt_path = target.join(".brigade/runs").join(&brun).join("run.json");
        let trailer_clean = breceipt.strip_prefix("sha256:").unwrap_or(&breceipt);
        match fs::symlink_metadata(&receipt_path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                obs.reasons.insert("entry_missing");
                obs.dimensions
                    .insert("integrity", DimState::new("unknown", Some("entry_missing")));
            }
            Err(_) => {
                obs.reasons.insert("discovery_unreadable");
                obs.proposed = "unavailable";
                obs.dimensions.insert(
                    "integrity",
                    DimState::new("unavailable", Some("discovery_unreadable")),
                );
            }
            Ok(meta) if meta.file_type().is_symlink() => {
                obs.reasons.insert("symlink_refused");
                obs.proposed = "invalid";
                obs.dimensions.insert(
                    "integrity",
                    DimState::new("unknown", Some("symlink_refused")),
                );
            }
            Ok(meta) if !meta.is_file() => {
                obs.reasons.insert("entry_missing");
                obs.dimensions
                    .insert("integrity", DimState::new("unknown", Some("entry_missing")));
            }
            Ok(_) => match read_json_object_safe(target, &receipt_path) {
                Ok(rec) => {
                    let recorded_run = rec.get("run_id").and_then(Value::as_str);
                    let identity_valid = recorded_run.is_some_and(valid_run_id);
                    let subject_ok = recorded_run == Some(brun.as_str());
                    let actual_digest =
                        sha256_hex(encode_python_json(&Value::Object(rec)).as_bytes());
                    if actual_digest != trailer_clean {
                        obs.level = "claim_validated";
                        obs.proposed = "rejected";
                        obs.reasons.insert("trailer_digest_mismatch");
                        obs.dimensions.insert(
                            "integrity",
                            DimState::new("failed", Some("trailer_digest_mismatch")),
                        );
                        if !identity_valid {
                            obs.dimensions.insert(
                                "subject",
                                DimState::new("unknown", Some("schema_missing")),
                            );
                        } else if subject_ok {
                            obs.dimensions
                                .insert("subject", DimState::new("passed", None));
                        } else {
                            obs.dimensions.insert(
                                "subject",
                                DimState::new("failed", Some("run_binding_mismatch")),
                            );
                        }
                    } else if !identity_valid {
                        obs.level = "structure_observed";
                        obs.proposed = "invalid";
                        obs.reasons.insert("schema_missing");
                        obs.dimensions
                            .insert("integrity", DimState::new("passed", None));
                        obs.dimensions
                            .insert("subject", DimState::new("unknown", Some("schema_missing")));
                    } else if !subject_ok {
                        obs.level = "claim_validated";
                        obs.proposed = "rejected";
                        obs.reasons.insert("run_binding_mismatch");
                        obs.dimensions
                            .insert("integrity", DimState::new("passed", None));
                        obs.dimensions.insert(
                            "subject",
                            DimState::new("failed", Some("run_binding_mismatch")),
                        );
                    } else {
                        obs.level = "claim_validated";
                        obs.proposed = "validated";
                        obs.dimensions
                            .insert("integrity", DimState::new("passed", None));
                        obs.dimensions
                            .insert("subject", DimState::new("passed", None));
                    }
                }
                Err(reason) => {
                    obs.level = if reason == "invalid_json" {
                        "structure_observed"
                    } else {
                        "discovered"
                    };
                    obs.reasons.insert(reason);
                    obs.proposed = "invalid";
                }
            },
        }
        observations.push(obs);
    }

    let window = json!({
        "inspected": inspected,
        "with_trailer": with_trailer,
        "without_trailer": without_trailer,
        "unreadable": 0,
    });

    aggregate_claim(
        "EC-08",
        evaluator,
        verifier,
        required,
        observations,
        false,
        run_id.is_some(),
        None,
        Some(window),
    )
}

fn eval_ec09_guard_audit(target: &Path, run_id: Option<&str>) -> ClaimReadiness {
    let evaluator = json!({"rule": "guard-audit-allow", "version": 1, "kind": "structural"});
    let verifier = json!({"name": "none", "status": "not_wired"});
    let required = &["population"];
    let path = target.join(".brigade/work/guard/audit.json");
    let mut observations = Vec::new();
    if fs::symlink_metadata(&path).is_ok() {
        match read_json_object_safe(target, &path) {
            Ok(obj) => {
                let mut obs = match obj.get("summary").and_then(Value::as_object) {
                    None => {
                        let mut o = ArtifactObservation::new(
                            relpath(target, &path),
                            "discovered",
                            "invalid",
                        );
                        o.reasons.insert("schema_missing");
                        o
                    }
                    Some(summary) => match summary.get("blocked").and_then(Value::as_bool) {
                        Some(true) => {
                            let mut o = ArtifactObservation::new(
                                relpath(target, &path),
                                "structure_observed",
                                "failed",
                            );
                            o.reasons.insert("guard_blocked");
                            o
                        }
                        Some(false) => {
                            let mut o = ArtifactObservation::new(
                                relpath(target, &path),
                                "structure_observed",
                                "structure_observed",
                            );
                            o.reasons.insert("verifier_not_wired");
                            o
                        }
                        None => {
                            let mut o = ArtifactObservation::new(
                                relpath(target, &path),
                                "structure_observed",
                                "incomplete",
                            );
                            o.reasons.insert("no_explicit_verdict");
                            o.dimensions.insert(
                                "population",
                                DimState::new("unknown", Some("no_explicit_verdict")),
                            );
                            o
                        }
                    },
                };
                apply_run_binding(&mut obs, run_id, None, "none");
                observations.push(obs);
            }
            Err(reason) => {
                let mut obs = ArtifactObservation::new(
                    relpath(target, &path),
                    "discovered",
                    if reason == "invalid_json" {
                        "invalid"
                    } else {
                        "rejected"
                    },
                );
                obs.reasons.insert(reason);
                apply_run_binding(&mut obs, run_id, None, "none");
                observations.push(obs);
            }
        }
    }
    aggregate_claim(
        "EC-09",
        evaluator,
        verifier,
        required,
        observations,
        false,
        run_id.is_some(),
        None,
        None,
    )
}

fn eval_jsonl_ledger(
    target: &Path,
    claim_id: &str,
    rule: &str,
    path: &Path,
    required_field: &str,
    run_id: Option<&str>,
) -> ClaimReadiness {
    let evaluator = json!({"rule": rule, "version": 1, "kind": "structural"});
    let verifier = json!({"name": "none", "status": "not_wired"});
    let required = &["population"];
    let mut observations = Vec::new();
    if fs::symlink_metadata(path).is_ok() {
        match read_jsonl_bounded(target, path) {
            Ok(records) if records.is_empty() => {
                let mut obs =
                    ArtifactObservation::new(relpath(target, path), "discovered", "incomplete");
                obs.reasons.insert("no_records");
                apply_run_binding(&mut obs, run_id, None, "none");
                observations.push(obs);
            }
            Ok(records) => {
                let valid = records.iter().all(|r| r.contains_key(required_field));
                let mut obs = ArtifactObservation::new(
                    relpath(target, path),
                    "structure_observed",
                    if valid {
                        "structure_observed"
                    } else {
                        "invalid"
                    },
                );
                if valid {
                    obs.reasons.insert("verifier_not_wired");
                } else {
                    obs.reasons.insert("schema_missing");
                }
                apply_run_binding(&mut obs, run_id, None, "none");
                observations.push(obs);
            }
            Err(reason) => {
                let mut obs = ArtifactObservation::new(
                    relpath(target, path),
                    "discovered",
                    if reason == "invalid_jsonl_line" {
                        "invalid"
                    } else {
                        "rejected"
                    },
                );
                obs.reasons.insert(reason);
                apply_run_binding(&mut obs, run_id, None, "none");
                observations.push(obs);
            }
        }
    }
    aggregate_claim(
        claim_id,
        evaluator,
        verifier,
        required,
        observations,
        false,
        run_id.is_some(),
        None,
        None,
    )
}

fn is_safe_package_entry_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

fn apply_multi_run_binding(
    obs: &mut ArtifactObservation,
    requested: Option<&str>,
    candidates: &[(&'static str, Option<&str>)],
) {
    let mut first_present: Option<(&'static str, &str)> = None;
    for &(field, val) in candidates {
        if let Some(v) = val.filter(|s| !s.is_empty()) {
            if requested == Some(v) {
                obs.binding_field = Some(field.to_string());
                obs.scope = "in_scope";
                return;
            }
            if first_present.is_none() {
                first_present = Some((field, v));
            }
        }
    }
    if let Some((field, _)) = first_present {
        obs.binding_field = Some(field.to_string());
        if requested.is_some() {
            obs.scope = "wrong_run";
        }
    } else if requested.is_some() {
        obs.scope = "unbound";
        obs.reasons.insert("artifact_not_run_bound");
    }
}

fn eval_ec12_evidence_package(target: &Path, run_id: Option<&str>) -> ClaimReadiness {
    const MAX_PACKAGE_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
    let evaluator = json!({"rule": "evidence-package-manifest", "version": 1, "kind": "in_module"});
    let verifier = json!({"name": "evidence_package", "status": "wired"});
    let required = &["integrity", "subject", "population"];
    let root = target.join(".brigade/evidence-packages");
    let mut manifests = Vec::new();
    let mut truncated = false;

    let mut observations = Vec::new();
    let top = root.join("manifest.json");
    if fs::symlink_metadata(&top).is_ok() {
        manifests.push(top);
    }
    if let Ok((kids, t)) = bounded_sorted_children(target, &root) {
        truncated = t;
        for kid in kids {
            match fs::symlink_metadata(&kid) {
                Ok(m) if m.file_type().is_symlink() => {
                    let mut obs = ArtifactObservation::new(
                        relpath(target, &kid),
                        "claim_validated",
                        "rejected",
                    );
                    obs.reasons.insert("entry_path_unsafe");
                    obs.dimensions.insert(
                        "integrity",
                        DimState::new("failed", Some("entry_path_unsafe")),
                    );
                    apply_run_binding(&mut obs, run_id, None, "none");
                    observations.push(obs);
                }
                Ok(m) if m.is_dir() => {
                    let m = kid.join("manifest.json");
                    if fs::symlink_metadata(&m).is_ok() {
                        manifests.push(m);
                    }
                }
                _ => {}
            }
        }
    }

    for mpath in manifests {
        match read_json_object_safe(target, &mpath) {
            Ok(obj) => {
                let manifest_sha256 = fs::read(&mpath).ok().map(|b| sha256_hex(&b));
                let mut obs = ArtifactObservation::new(
                    relpath(target, &mpath),
                    "structure_observed",
                    "structure_observed",
                );
                let source = obj.get("source").and_then(Value::as_object);
                let source_producer = source
                    .and_then(|s| s.get("producer_run_id"))
                    .and_then(Value::as_str);
                let source_verify = source
                    .and_then(|s| s.get("verify_run_id"))
                    .and_then(Value::as_str);
                let top_run = obj.get("run_id").and_then(Value::as_str);
                let top_verify = obj.get("verify_run_id").and_then(Value::as_str);

                let pkg_dir = mpath.parent().unwrap_or(target);
                let mut receipt_producer: Option<String> = None;
                let mut receipt_run: Option<String> = None;
                let mut all_valid = false;

                if let Some(entries) = obj.get("entries").and_then(Value::as_array) {
                    let stored_entries_sha = obj.get("entries_sha256").and_then(Value::as_str);
                    let computed_entries_sha = sha256_hex(
                        encode_canonical_json_ascii(&Value::Array(entries.clone())).as_bytes(),
                    );
                    if stored_entries_sha != Some(computed_entries_sha.as_str()) {
                        obs.level = "claim_validated";
                        obs.proposed = "rejected";
                        obs.reasons.insert("entries_digest_mismatch");
                        obs.dimensions.insert(
                            "integrity",
                            DimState::new("failed", Some("entries_digest_mismatch")),
                        );
                    } else {
                        let mut failed = false;
                        let mut seen_paths = BTreeSet::new();
                        let mut saw_receipt = false;
                        for entry in entries {
                            let Some(entry_obj) = entry.as_object() else {
                                obs.level = "discovered";
                                obs.proposed = "invalid";
                                obs.reasons.insert("schema_missing");
                                failed = true;
                                break;
                            };
                            let Some(epath) = entry_obj.get("path").and_then(Value::as_str) else {
                                obs.level = "discovered";
                                obs.proposed = "invalid";
                                obs.reasons.insert("schema_missing");
                                failed = true;
                                break;
                            };
                            if !is_safe_package_entry_name(epath) {
                                obs.level = "claim_validated";
                                obs.proposed = "rejected";
                                obs.reasons.insert("entry_path_unsafe");
                                obs.dimensions.insert(
                                    "integrity",
                                    DimState::new("failed", Some("entry_path_unsafe")),
                                );
                                failed = true;
                                break;
                            }
                            if !seen_paths.insert(epath.to_string()) {
                                obs.level = "discovered";
                                obs.proposed = "invalid";
                                obs.reasons.insert("schema_missing");
                                failed = true;
                                break;
                            }
                            let full = pkg_dir.join(epath);
                            if check_no_symlinks_under(target, &full).is_err() {
                                obs.level = "claim_validated";
                                obs.proposed = "rejected";
                                obs.reasons.insert("entry_path_unsafe");
                                obs.dimensions.insert(
                                    "integrity",
                                    DimState::new("failed", Some("entry_path_unsafe")),
                                );
                                failed = true;
                                break;
                            }
                            let meta = match fs::symlink_metadata(&full) {
                                Ok(m) => m,
                                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                                    obs.level = "claim_validated";
                                    obs.proposed = "rejected";
                                    obs.reasons.insert("package_snapshot_mismatch");
                                    obs.dimensions.insert(
                                        "integrity",
                                        DimState::new("failed", Some("package_snapshot_mismatch")),
                                    );
                                    failed = true;
                                    break;
                                }
                                Err(_) => {
                                    obs.level = "discovered";
                                    obs.proposed = "unavailable";
                                    obs.reasons.insert("discovery_unreadable");
                                    obs.dimensions.insert(
                                        "integrity",
                                        DimState::new("unavailable", Some("discovery_unreadable")),
                                    );
                                    failed = true;
                                    break;
                                }
                            };
                            if meta.file_type().is_symlink() || !meta.is_file() {
                                obs.level = "claim_validated";
                                obs.proposed = "rejected";
                                obs.reasons.insert("entry_path_unsafe");
                                obs.dimensions.insert(
                                    "integrity",
                                    DimState::new("failed", Some("entry_path_unsafe")),
                                );
                                failed = true;
                                break;
                            }
                            let limit = if epath == "receipt.json" {
                                MAX_JSON_BYTES
                            } else {
                                MAX_PACKAGE_ENTRY_BYTES
                            };
                            if meta.len() > limit {
                                obs.level = "discovered";
                                obs.proposed = "unavailable";
                                obs.reasons.insert("read_limit_exceeded");
                                obs.dimensions.insert(
                                    "integrity",
                                    DimState::new("unavailable", Some("read_limit_exceeded")),
                                );
                                failed = true;
                                break;
                            }
                            let Ok(bytes) = fs::read(&full) else {
                                obs.level = "discovered";
                                obs.proposed = "unavailable";
                                obs.reasons.insert("discovery_unreadable");
                                obs.dimensions.insert(
                                    "integrity",
                                    DimState::new("unavailable", Some("discovery_unreadable")),
                                );
                                failed = true;
                                break;
                            };
                            if let Some(declared_bytes) =
                                entry_obj.get("bytes").and_then(Value::as_u64)
                            {
                                if bytes.len() as u64 != declared_bytes {
                                    obs.level = "claim_validated";
                                    obs.proposed = "rejected";
                                    obs.reasons.insert("package_snapshot_mismatch");
                                    obs.dimensions.insert(
                                        "integrity",
                                        DimState::new("failed", Some("package_snapshot_mismatch")),
                                    );
                                    failed = true;
                                    break;
                                }
                            }
                            let Some(expected_sha) =
                                entry_obj.get("sha256").and_then(Value::as_str)
                            else {
                                obs.level = "discovered";
                                obs.proposed = "invalid";
                                obs.reasons.insert("schema_missing");
                                failed = true;
                                break;
                            };
                            if sha256_hex(&bytes) != expected_sha {
                                obs.level = "claim_validated";
                                obs.proposed = "rejected";
                                obs.reasons.insert("package_snapshot_mismatch");
                                obs.dimensions.insert(
                                    "integrity",
                                    DimState::new("failed", Some("package_snapshot_mismatch")),
                                );
                                failed = true;
                                break;
                            }
                            if epath == "receipt.json" {
                                saw_receipt = true;
                                let Ok(Value::Object(rec)) =
                                    serde_json::from_slice::<Value>(&bytes)
                                else {
                                    obs.level = "discovered";
                                    obs.proposed = "invalid";
                                    obs.reasons.insert("schema_missing");
                                    failed = true;
                                    break;
                                };
                                receipt_producer = rec
                                    .get("producer_run_id")
                                    .and_then(Value::as_str)
                                    .map(ToOwned::to_owned);
                                receipt_run = rec
                                    .get("run_id")
                                    .and_then(Value::as_str)
                                    .map(ToOwned::to_owned);
                                let mut stored_rec_sha: Option<&str> = None;
                                if let Some(dval) = rec.get("digests") {
                                    let Some(dmap) = dval.as_object() else {
                                        obs.level = "discovered";
                                        obs.proposed = "invalid";
                                        obs.reasons.insert("schema_missing");
                                        failed = true;
                                        break;
                                    };
                                    if let Some(alg) = dmap.get("algorithm") {
                                        if alg.as_str() != Some("sha256") {
                                            obs.level = "discovered";
                                            obs.proposed = "invalid";
                                            obs.reasons.insert("schema_missing");
                                            failed = true;
                                            break;
                                        }
                                    }
                                    if let Some(raw_sha) = dmap.get("receipt_sha256") {
                                        let alg_ok = dmap.get("algorithm").and_then(Value::as_str)
                                            == Some("sha256");
                                        let sha_str = raw_sha.as_str().filter(|s| is_hex64(s));
                                        if !alg_ok || sha_str.is_none() {
                                            obs.level = "discovered";
                                            obs.proposed = "invalid";
                                            obs.reasons.insert("schema_missing");
                                            failed = true;
                                            break;
                                        }
                                        stored_rec_sha = sha_str;
                                    }
                                }
                                let mut rec_no_digests = rec.clone();
                                rec_no_digests.remove("digests");
                                let computed_rec_sha = sha256_hex(
                                    encode_canonical_json_ascii(&Value::Object(rec_no_digests))
                                        .as_bytes(),
                                );
                                if let Some(s) = stored_rec_sha {
                                    if s != computed_rec_sha {
                                        obs.level = "claim_validated";
                                        obs.proposed = "rejected";
                                        obs.reasons.insert("package_snapshot_mismatch");
                                        obs.dimensions.insert(
                                            "integrity",
                                            DimState::new(
                                                "failed",
                                                Some("package_snapshot_mismatch"),
                                            ),
                                        );
                                        failed = true;
                                        break;
                                    }
                                }
                                if let Some(src_rec_sha) = source
                                    .and_then(|s| s.get("receipt_sha256"))
                                    .and_then(Value::as_str)
                                {
                                    if src_rec_sha != computed_rec_sha {
                                        obs.level = "claim_validated";
                                        obs.proposed = "rejected";
                                        obs.reasons.insert("package_snapshot_mismatch");
                                        obs.dimensions.insert(
                                            "integrity",
                                            DimState::new(
                                                "failed",
                                                Some("package_snapshot_mismatch"),
                                            ),
                                        );
                                        failed = true;
                                        break;
                                    }
                                }
                            }
                        }
                        if !failed && !saw_receipt {
                            obs.level = "discovered";
                            obs.proposed = "invalid";
                            obs.reasons.insert("schema_missing");
                            failed = true;
                        }
                        // Reject unlisted files in the package directory.
                        if !failed {
                            match fs::read_dir(pkg_dir) {
                                Ok(rd) => {
                                    for item in rd.flatten() {
                                        let fname = item.file_name().to_string_lossy().into_owned();
                                        if fname != "manifest.json" && !seen_paths.contains(&fname)
                                        {
                                            obs.level = "claim_validated";
                                            obs.proposed = "rejected";
                                            obs.reasons.insert("package_snapshot_mismatch");
                                            obs.dimensions.insert(
                                                "integrity",
                                                DimState::new(
                                                    "failed",
                                                    Some("package_snapshot_mismatch"),
                                                ),
                                            );
                                            failed = true;
                                            break;
                                        }
                                    }
                                }
                                Err(_) => {
                                    obs.level = "discovered";
                                    obs.proposed = "unavailable";
                                    obs.reasons.insert("discovery_unreadable");
                                    failed = true;
                                }
                            }
                        }
                        // Reject manifest/receipt run-ID disagreement.
                        if !failed {
                            let verify_mismatch = source_verify.is_some()
                                && receipt_run.is_some()
                                && source_verify != receipt_run.as_deref();
                            let producer_mismatch = source_producer.is_some()
                                && receipt_producer.is_some()
                                && source_producer != receipt_producer.as_deref();
                            let top_run_mismatch = top_run.is_some()
                                && receipt_run.is_some()
                                && top_run != receipt_run.as_deref();
                            if verify_mismatch || producer_mismatch || top_run_mismatch {
                                obs.level = "claim_validated";
                                obs.proposed = "rejected";
                                obs.reasons.insert("run_binding_mismatch");
                                obs.dimensions.insert(
                                    "subject",
                                    DimState::new("failed", Some("run_binding_mismatch")),
                                );
                                failed = true;
                            }
                        }
                        if !failed {
                            all_valid = true;
                        }
                    }
                } else {
                    obs.level = "discovered";
                    obs.proposed = "invalid";
                    obs.reasons.insert("schema_missing");
                }

                if all_valid {
                    obs.level = "claim_validated";
                    obs.proposed = "validated";
                    obs.dimensions
                        .insert("integrity", DimState::new("passed", None));
                    obs.dimensions
                        .insert("subject", DimState::new("passed", None));
                    obs.dimensions
                        .insert("population", DimState::new("passed", None));
                    obs.source_digest_sha256 = manifest_sha256;
                }

                if receipt_producer.is_some() || receipt_run.is_some() {
                    let candidates = [
                        ("receipt.producer_run_id", receipt_producer.as_deref()),
                        ("receipt.run_id", receipt_run.as_deref()),
                    ];
                    apply_multi_run_binding(&mut obs, run_id, &candidates);
                } else {
                    let candidates = [
                        ("source.producer_run_id", source_producer),
                        ("source.verify_run_id", source_verify),
                        ("run_id", top_run),
                        ("verify_run_id", top_verify),
                    ];
                    apply_multi_run_binding(&mut obs, run_id, &candidates);
                }
                observations.push(obs);
            }
            Err(reason) => {
                let mut obs = ArtifactObservation::new(
                    relpath(target, &mpath),
                    "discovered",
                    if reason == "invalid_json" {
                        "invalid"
                    } else {
                        "rejected"
                    },
                );
                obs.reasons.insert(reason);
                apply_run_binding(&mut obs, run_id, None, "none");
                observations.push(obs);
            }
        }
    }

    aggregate_claim(
        "EC-12",
        evaluator,
        verifier,
        required,
        observations,
        truncated,
        run_id.is_some(),
        None,
        None,
    )
}

// ---------------------------------------------------------------------------
// Crosswalk evaluation, Markdown rendering, and CLI entry
// ---------------------------------------------------------------------------

fn load_crosswalk() -> Result<Map<String, Value>, String> {
    match serde_json::from_str::<Value>(CROSSWALK_TEMPLATE_JSON) {
        Ok(Value::Object(obj)) => Ok(obj),
        Ok(_) => Err("bundled control-crosswalk.json is not an object".to_string()),
        Err(e) => Err(format!(
            "failed parsing bundled control-crosswalk.json: {e}"
        )),
    }
}

fn evaluate_controls(
    target: &Path,
    run_id: Option<&str>,
    framework_id: Option<&str>,
) -> Result<Value, String> {
    if let Some(rid) = run_id {
        if !valid_run_id(rid) {
            return Err(format!("invalid --run-id: {rid}"));
        }
    }
    let crosswalk = load_crosswalk()?;
    let claims = crosswalk
        .get("claims")
        .and_then(Value::as_array)
        .ok_or("crosswalk missing claims")?;
    let frameworks = crosswalk
        .get("frameworks")
        .and_then(Value::as_array)
        .ok_or("crosswalk missing frameworks")?;
    let raw_mappings = crosswalk
        .get("mappings")
        .and_then(Value::as_array)
        .ok_or("crosswalk missing mappings")?;

    let mut claims_by_id: BTreeMap<String, &Map<String, Value>> = BTreeMap::new();
    for c in claims {
        if let Some(obj) = c.as_object() {
            if let Some(id) = obj.get("id").and_then(Value::as_str) {
                claims_by_id.insert(id.to_string(), obj);
            }
        }
    }
    let mut frameworks_by_id: BTreeMap<String, &Map<String, Value>> = BTreeMap::new();
    for f in frameworks {
        if let Some(obj) = f.as_object() {
            if let Some(id) = obj.get("id").and_then(Value::as_str) {
                frameworks_by_id.insert(id.to_string(), obj);
            }
        }
    }

    let mut assessments: BTreeMap<String, ClaimReadiness> = BTreeMap::new();
    for claim_id in claims_by_id.keys() {
        assessments.insert(claim_id.clone(), assess_claim(target, claim_id, run_id));
    }

    let mut mappings: Vec<Map<String, Value>> = Vec::new();
    for m in raw_mappings {
        let Some(mobj) = m.as_object() else { continue };
        let fw_id = mobj
            .get("framework_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        if let Some(want_fw) = framework_id {
            if fw_id != want_fw {
                continue;
            }
        }
        let claim_id = mobj.get("claim_id").and_then(Value::as_str).unwrap_or("");
        let claim_title = claims_by_id
            .get(claim_id)
            .and_then(|c| c.get("title"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let framework_name = frameworks_by_id
            .get(fw_id)
            .and_then(|f| f.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let relationship = mobj
            .get("relationship")
            .and_then(Value::as_str)
            .unwrap_or("");
        let assessment = assessments.get(claim_id);
        let (state, level, outcome) = if relationship == "no-relationship" {
            ("not_applicable", "none", "not_applicable")
        } else if let Some(a) = assessment {
            (a.legacy_state(), a.level, a.outcome)
        } else {
            ("untested", "none", "absent")
        };

        let mut row = Map::new();
        row.insert("claim_id".to_string(), json!(claim_id));
        row.insert("claim_title".to_string(), json!(claim_title));
        row.insert("framework_id".to_string(), json!(fw_id));
        row.insert("framework_name".to_string(), json!(framework_name));
        for field in [
            "control_id",
            "relationship",
            "obligation_bearer",
            "applicability_condition",
            "rationale",
            "source_locator",
        ] {
            if let Some(v) = mobj.get(field) {
                row.insert(field.to_string(), v.clone());
            }
        }
        row.insert("state".to_string(), json!(state));
        row.insert("validation_level".to_string(), json!(level));
        row.insert("evidence_outcome".to_string(), json!(outcome));
        for pf in PROVENANCE_FIELDS {
            if let Some(v) = mobj.get(pf) {
                row.insert(pf.to_string(), v.clone());
            }
        }
        mappings.push(row);
    }
    mappings.sort_by(|a, b| {
        let ka = (
            a.get("framework_id").and_then(Value::as_str).unwrap_or(""),
            a.get("control_id").and_then(Value::as_str).unwrap_or(""),
            a.get("claim_id").and_then(Value::as_str).unwrap_or(""),
        );
        let kb = (
            b.get("framework_id").and_then(Value::as_str).unwrap_or(""),
            b.get("control_id").and_then(Value::as_str).unwrap_or(""),
            b.get("claim_id").and_then(Value::as_str).unwrap_or(""),
        );
        ka.cmp(&kb)
    });

    let mut unmapped: Vec<Map<String, Value>> = Vec::new();
    if let Some(entries) = crosswalk
        .get("unmapped_evidence_properties")
        .and_then(Value::as_array)
    {
        for e in entries {
            let Some(eobj) = e.as_object() else { continue };
            let fw_id = eobj
                .get("framework_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            if let Some(want_fw) = framework_id {
                if fw_id != want_fw {
                    continue;
                }
            }
            let claim_id = eobj.get("claim_id").and_then(Value::as_str).unwrap_or("");
            let claim_title = claims_by_id
                .get(claim_id)
                .and_then(|c| c.get("title"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let mut row = eobj.clone();
            row.insert("claim_title".to_string(), json!(claim_title));
            unmapped.push(row);
        }
    }
    unmapped.sort_by(|a, b| {
        let ka = (
            a.get("framework_id").and_then(Value::as_str).unwrap_or(""),
            a.get("claim_id").and_then(Value::as_str).unwrap_or(""),
        );
        let kb = (
            b.get("framework_id").and_then(Value::as_str).unwrap_or(""),
            b.get("claim_id").and_then(Value::as_str).unwrap_or(""),
        );
        ka.cmp(&kb)
    });

    let mut readiness_map = Map::new();
    for (cid, a) in &assessments {
        readiness_map.insert(cid.clone(), a.to_json());
    }

    let scope = match run_id {
        Some(rid) => format!("run:{rid}"),
        None => "workspace".to_string(),
    };

    Ok(json!({
        "schema": EVIDENCE_CONTROLS_SCHEMA,
        "crosswalk_version": crosswalk.get("crosswalk_version").cloned().unwrap_or(Value::Null),
        "evaluated_at": utc_now_iso(),
        "scope": scope,
        "notice": HEADER_NOTICE,
        "relationship_semantics": crosswalk.get("relationship_semantics").cloned().unwrap_or(Value::Null),
        "integrity_boundary": crosswalk.get("integrity_boundary").cloned().unwrap_or(Value::Null),
        "readiness_contract": READINESS_CONTRACT,
        "assessment_period": Value::Null,
        "evidence_readiness": Value::Object(readiness_map),
        "mappings": mappings.into_iter().map(Value::Object).collect::<Vec<_>>(),
        "unmapped_evidence_properties": unmapped.into_iter().map(Value::Object).collect::<Vec<_>>(),
    }))
}

fn render_doc() -> Result<String, String> {
    let crosswalk = load_crosswalk()?;
    let version = crosswalk
        .get("crosswalk_version")
        .map(|v| v.to_string())
        .unwrap_or_default();
    let rel_sem = crosswalk
        .get("relationship_semantics")
        .and_then(Value::as_str)
        .unwrap_or("");
    let int_bnd = crosswalk
        .get("integrity_boundary")
        .and_then(Value::as_str)
        .unwrap_or("");

    let mut lines = vec![
        "# Brigade Control Crosswalk".to_string(),
        String::new(),
        HEADER_NOTICE.to_string(),
        String::new(),
        "Evidence states are computed at query time by `brigade evidence controls` and are not part of this document.".to_string(),
        String::new(),
        format!("Crosswalk version: {version}. Schema: `{CROSSWALK_SCHEMA}`."),
        String::new(),
        format!("Relationship semantics: {rel_sem}"),
        String::new(),
        format!("Integrity boundary: {int_bnd}"),
        String::new(),
    ];

    let mut by_fw: BTreeMap<String, Vec<&Map<String, Value>>> = BTreeMap::new();
    if let Some(arr) = crosswalk.get("mappings").and_then(Value::as_array) {
        for m in arr {
            if let Some(obj) = m.as_object() {
                if let Some(fid) = obj.get("framework_id").and_then(Value::as_str) {
                    by_fw.entry(fid.to_string()).or_default().push(obj);
                }
            }
        }
    }
    let mut frameworks_by_id: BTreeMap<String, &Map<String, Value>> = BTreeMap::new();
    if let Some(arr) = crosswalk.get("frameworks").and_then(Value::as_array) {
        for f in arr {
            if let Some(obj) = f.as_object() {
                if let Some(fid) = obj.get("id").and_then(Value::as_str) {
                    frameworks_by_id.insert(fid.to_string(), obj);
                }
            }
        }
    }

    for (fw_id, fw) in &frameworks_by_id {
        let name = fw.get("name").and_then(Value::as_str).unwrap_or("");
        let edition = fw.get("edition").and_then(Value::as_str).unwrap_or("");
        let src = fw
            .get("source_locator")
            .and_then(Value::as_str)
            .unwrap_or("");
        lines.push(format!("## {name} (`{fw_id}`)"));
        lines.push(String::new());
        lines.push(format!("Edition: {edition}. Source: {src}"));
        lines.push(String::new());
        let rows = by_fw.get(fw_id).cloned().unwrap_or_default();
        if rows.is_empty() {
            lines.push(format!("Not mapped in crosswalk version {version}."));
        } else {
            lines.push("| Control | Claim | Relationship | Obligation | Applicability | Rationale | Source |".to_string());
            lines.push("|---------|-------|--------------|------------|---------------|-----------|--------|".to_string());
            for row in rows {
                let s = |k: &str| row.get(k).and_then(Value::as_str).unwrap_or("");
                lines.push(format!(
                    "| `{}` | {} | {} | {} | {} | {} | {} |",
                    s("control_id"),
                    s("claim_id"),
                    s("relationship"),
                    s("obligation_bearer"),
                    s("applicability_condition"),
                    s("rationale"),
                    s("source_locator")
                ));
            }
        }
        lines.push(String::new());
    }

    Ok(format!("{}\n", lines.join("\n").trim_end()))
}

pub(super) fn run_controls(args: &EvidenceControlsArgs) -> CommandOutcome {
    let expanded = expand_user(&args.target);
    let target = fs::canonicalize(&expanded).unwrap_or(expanded);
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }

    if let Some(ref doc_path) = args.render_doc {
        let out_path = expand_user(doc_path);
        if let Some(parent) = out_path.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                return CommandOutcome::err(
                    1,
                    format!("error: failed creating doc directory: {e}"),
                );
            }
        }
        let doc = match render_doc() {
            Ok(d) => d,
            Err(e) => return CommandOutcome::err(2, format!("error: {e}")),
        };
        if let Err(e) = fs::write(&out_path, doc) {
            return CommandOutcome::err(
                1,
                format!("error: failed writing {}: {e}", out_path.display()),
            );
        }
        if !args.json {
            return CommandOutcome::ok_empty();
        }
    }

    let evaluated =
        match evaluate_controls(&target, args.run_id.as_deref(), args.framework.as_deref()) {
            Ok(v) => v,
            Err(e) => return CommandOutcome::err(2, format!("error: {e}")),
        };

    if args.json {
        return CommandOutcome::ok(json_pretty(&evaluated));
    }

    let mut lines = vec![
        format!("evidence controls: {}", target.display()),
        HEADER_NOTICE.to_string(),
        format!(
            "scope: {}",
            evaluated
                .get("scope")
                .and_then(Value::as_str)
                .unwrap_or("workspace")
        ),
    ];
    let crosswalk = load_crosswalk().unwrap_or_default();
    let mut frameworks_by_id: BTreeMap<String, String> = BTreeMap::new();
    if let Some(arr) = crosswalk.get("frameworks").and_then(Value::as_array) {
        for f in arr {
            if let (Some(id), Some(name)) = (
                f.get("id").and_then(Value::as_str),
                f.get("name").and_then(Value::as_str),
            ) {
                frameworks_by_id.insert(id.to_string(), name.to_string());
            }
        }
    }
    let mappings = evaluated
        .get("mappings")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let unmapped = evaluated
        .get("unmapped_evidence_properties")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let version = evaluated
        .get("crosswalk_version")
        .map(|v| v.to_string())
        .unwrap_or_default();

    for (fw_id, fw_name) in &frameworks_by_id {
        lines.push(String::new());
        lines.push(format!("{fw_name} ({fw_id})"));
        let fw_rows: Vec<&Value> = mappings
            .iter()
            .filter(|m| m.get("framework_id").and_then(Value::as_str) == Some(fw_id.as_str()))
            .collect();
        if fw_rows.is_empty() {
            lines.push(format!("  not mapped in crosswalk version {version}"));
        } else {
            for row in fw_rows {
                let s = |k: &str| row.get(k).and_then(Value::as_str).unwrap_or("");
                lines.push(format!(
                    "  [{} | {}/{}] {} -> {} ({}, {}, {})",
                    s("state"),
                    s("validation_level"),
                    s("evidence_outcome"),
                    s("control_id"),
                    s("claim_id"),
                    s("relationship"),
                    s("obligation_bearer"),
                    s("applicability_condition"),
                ));
            }
        }
        for entry in &unmapped {
            if entry.get("framework_id").and_then(Value::as_str) == Some(fw_id.as_str()) {
                let cid = entry.get("claim_id").and_then(Value::as_str).unwrap_or("");
                let prop = entry.get("property").and_then(Value::as_str).unwrap_or("");
                lines.push(format!("  [unmapped] {cid} {prop} (no direct control)"));
            }
        }
    }

    CommandOutcome::ok(lines.join("\n"))
}
