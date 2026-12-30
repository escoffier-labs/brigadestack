//! Remaining `brigade outcome` subcommands: `record`, `explain`, `rebuild-status`,
//! `ratchet`, `rank`, `reconcile`, `repair`, `fork`, `diff`, `backfill scorecard`,
//! `ledger`, and `instruction-staleness`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use brigade_work::clock::Timestamp;
use brigade_work::json::{Value, object};
use brigade_work::outcome::{
    AttributionSource, OutcomeRecord, append_records, load_records, load_status, validate_ledger,
};
use clap::{Args, Subcommand};
use serde_json::{Map, Value as SerdeValue, json};

use super::{
    ArtifactKind, canonicalize_evidence_ref, diagnose_completed_ledger,
    load_canonical_evidence_map, open_workspace, projection_report, resolve_artifact_file,
    score_records, signal_from_status,
};
use crate::CommandOutcome;
use crate::EXIT_NOT_PORTED;
use crate::commands::work_verify_lifecycle::{canonical_json_digest, file_sha256};
use crate::commands::{expand_user, json_pretty};

#[derive(Debug, Args)]
pub struct OutcomeRecordArgs {
    /// Artifact id (card or skill) the signal is about.
    pub artifact_id: String,
    /// Signal source, e.g. friction or learnings.
    #[arg(long)]
    pub source: String,
    /// Signal status, e.g. cleared or recurred.
    #[arg(long)]
    pub status: String,
    /// Reference to the evidence (path, scan id, ...).
    #[arg(long, default_value = "")]
    pub evidence: String,
    /// Artifact kind (`skill` or `card`).
    #[arg(long, value_enum, default_value_t = ArtifactKind::Skill)]
    pub kind: ArtifactKind,
    /// Task id to correlate the signal with.
    #[arg(long)]
    pub task_id: Option<String>,
    /// Repo or workspace to inspect and append to.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Emit machine-readable JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OutcomeExplainArgs {
    /// Artifact id (card or skill) to explain.
    pub artifact_id: String,
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Emit machine-readable JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OutcomeRebuildStatusArgs {
    /// Exit non-zero if the persisted status.json has drifted.
    #[arg(long)]
    pub check: bool,
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Emit machine-readable JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OutcomeRatchetArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Emit machine-readable JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OutcomeRankArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Emit machine-readable JSON instead of text.
    #[arg(long)]
    pub json: bool,
    /// Sort by the capability-shrunk score for the current runtime context.
    #[arg(long)]
    pub by_capability: bool,
    /// Weight recent signals more (default half-life 45 days).
    #[arg(long)]
    pub recency: bool,
    /// Recency half-life in days (implies --recency).
    #[arg(long, value_name = "DAYS")]
    pub recency_half_life: Option<f64>,
}

#[derive(Debug, Args)]
pub struct OutcomeReconcileArgs {
    /// Write decisions and advance status (default: dry-run).
    #[arg(long)]
    pub apply: bool,
    /// Also write the advisory .brigade/memory-care/outcome/ratchet-report.json summary.
    #[arg(long)]
    pub report: bool,
    /// File skills inbox review requests for bundled-skill regressions.
    #[arg(long)]
    pub proposals: bool,
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Emit machine-readable JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OutcomeRepairArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Required confirmation; repair never runs silently.
    #[arg(long)]
    pub operator_confirm: bool,
    /// Emit machine-readable JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OutcomeForkArgs {
    /// Path to write the fork projection JSON.
    #[arg(long)]
    pub out: PathBuf,
    /// Override install_min_helped.
    #[arg(long)]
    pub install_min_helped: Option<usize>,
    /// Override revert_min_hurt.
    #[arg(long)]
    pub revert_min_hurt: Option<usize>,
    /// Override bump_min_helped.
    #[arg(long)]
    pub bump_min_helped: Option<usize>,
    /// Override observed_hurt_window_days.
    #[arg(long)]
    pub observed_hurt_window_days: Option<i64>,
    /// Override observed_hurt_min_sessions.
    #[arg(long)]
    pub observed_hurt_min_sessions: Option<usize>,
    /// Override Wilson z score.
    #[arg(long)]
    pub z: Option<f64>,
    /// Override scorecard effectiveness Wilson lower-bound threshold.
    #[arg(long)]
    pub effective_wilson_min: Option<f64>,
    /// Override independent passing units required per utility guardrail check.
    #[arg(
        long = "utility-check-min-passing-units",
        alias = "utility-min-passing-units"
    )]
    pub utility_min_passing_units: Option<usize>,
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Emit machine-readable JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OutcomeDiffArgs {
    /// First fork projection JSON.
    pub fork_a: PathBuf,
    /// Second fork projection JSON.
    pub fork_b: PathBuf,
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Emit machine-readable JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OutcomeBackfillArgs {
    #[command(subcommand)]
    pub command: OutcomeBackfillCommand,
}

#[derive(Debug, Subcommand)]
pub enum OutcomeBackfillCommand {
    /// Audit verify receipts for scorecard eligibility without ledger joins.
    Scorecard(OutcomeBackfillScorecardArgs),
}

#[derive(Debug, Args)]
pub struct OutcomeBackfillScorecardArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Emit machine-readable JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OutcomeLedgerArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Emit machine-readable JSON instead of text.
    #[arg(long)]
    pub json: bool,
    /// Dry-run the scheduled ledger decision.
    #[arg(long)]
    pub plan: bool,
}

#[derive(Debug, Args)]
pub struct OutcomeInstructionStalenessArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Record findings and file inbox cleanup requests.
    #[arg(long)]
    pub report: bool,
    /// Emit machine-readable JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone)]
struct ReconcileConfig {
    install_min_helped: usize,
    revert_min_hurt: usize,
    bump_min_helped: usize,
    cooldown_seconds: i64,
    z: f64,
    effective_wilson_min: f64,
    utility_min_passing_units: usize,
    observed_hurt_window_days: i64,
    observed_hurt_min_sessions: usize,
    pending_physical_window_days: i64,
}

impl Default for ReconcileConfig {
    fn default() -> Self {
        Self {
            install_min_helped: 2,
            revert_min_hurt: 1,
            bump_min_helped: 3,
            cooldown_seconds: 86_400,
            z: 1.96,
            effective_wilson_min: 0.15,
            utility_min_passing_units: 2,
            observed_hurt_window_days: 30,
            observed_hurt_min_sessions: 2,
            pending_physical_window_days: 14,
        }
    }
}

impl ReconcileConfig {
    fn to_json(&self) -> SerdeValue {
        json!({
            "install_min_helped": self.install_min_helped,
            "revert_min_hurt": self.revert_min_hurt,
            "bump_min_helped": self.bump_min_helped,
            "cooldown_seconds": self.cooldown_seconds,
            "z": self.z,
            "effective_wilson_min": self.effective_wilson_min,
            "utility_min_passing_units": self.utility_min_passing_units,
            "observed_hurt_window_days": self.observed_hurt_window_days,
            "observed_hurt_min_sessions": self.observed_hurt_min_sessions,
            "pending_physical_window_days": self.pending_physical_window_days,
        })
    }
}

const NON_PROMOTING_SOURCES: &[&str] = &[
    "model_confidence",
    "confidence",
    "lexical_similarity",
    "textual_similarity",
    "repeated_sampling",
];

const NEUTRAL_SOURCES: &[&str] = &["aboyeur", "replay", "ledger-repair"];

fn explicit_signal_value(source: &str, status: &str) -> i64 {
    if NEUTRAL_SOURCES.contains(&source) || NON_PROMOTING_SOURCES.contains(&source) {
        return 0;
    }
    match (source, status) {
        ("friction", "cleared") | ("learnings", "cleared") => 1,
        ("friction", "recurred") | ("learnings", "recurred") => -1,
        _ => signal_from_status(source, status),
    }
}

fn artifact_content_fingerprint(
    root: &Path,
    kind: ArtifactKind,
    artifact_id: &str,
) -> Option<String> {
    let path = resolve_artifact_file(root, kind, artifact_id)?;
    file_sha256(&path).ok().map(|hex| format!("sha256:{hex}"))
}

pub(super) fn run_record(args: &OutcomeRecordArgs) -> CommandOutcome {
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(out) => return out,
    };
    let signal = explicit_signal_value(&args.source, &args.status);
    let fingerprint = artifact_content_fingerprint(workspace.root(), args.kind, &args.artifact_id);
    let rec = OutcomeRecord {
        artifact_id: args.artifact_id.clone(),
        artifact_kind: args.kind.as_str().to_string(),
        task_id: args.task_id.clone().unwrap_or_default(),
        source: args.source.clone(),
        signal_value: signal,
        evidence_ref: args.evidence.clone(),
        ts: Timestamp::now().isoformat(),
        content_fingerprint: fingerprint,
        attribution_source: AttributionSource::CallerTyped,
        ..OutcomeRecord::default()
    };

    if let Err(err) = append_records(&workspace, std::slice::from_ref(&rec)) {
        return CommandOutcome::err(1, format!("error: {}", err.message));
    }

    if args.json {
        let payload = object([
            ("target", Value::str(workspace.root().display().to_string())),
            ("record", Value::Object(rec.to_row())),
        ]);
        return CommandOutcome::ok(payload.to_pretty());
    }

    let sign = if signal >= 0 {
        format!("+{signal}")
    } else {
        format!("{signal}")
    };
    CommandOutcome::ok(format!(
        "outcome record: {}\nsource: {} [{}] signal={sign}",
        args.artifact_id, args.source, args.status
    ))
}

pub(super) fn run_explain(args: &OutcomeExplainArgs) -> CommandOutcome {
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(out) => return out,
    };
    let aliases = load_canonical_evidence_map(workspace.root());
    let mut records: Vec<OutcomeRecord> = load_records(&workspace)
        .into_iter()
        .filter(|r| r.artifact_id == args.artifact_id)
        .collect();
    records.sort_by(|a, b| a.ts.cmp(&b.ts));

    let kind = records
        .iter()
        .find(|r| !r.artifact_kind.is_empty())
        .map(|r| {
            if r.artifact_kind == "card" {
                ArtifactKind::Card
            } else {
                ArtifactKind::Skill
            }
        })
        .unwrap_or(ArtifactKind::Skill);
    let current_fp = artifact_content_fingerprint(workspace.root(), kind, &args.artifact_id);

    let mut current_recs = Vec::new();
    let mut stale_records = 0usize;
    let mut legacy_records = 0usize;
    let mut trail = Vec::new();

    for rec in &records {
        let cohort = match (&current_fp, &rec.content_fingerprint) {
            (None, _) => "current",
            (Some(_), None) => {
                legacy_records += 1;
                "legacy"
            }
            (Some(cur), Some(fp)) if cur == fp => "current",
            (Some(_), Some(_)) => {
                stale_records += 1;
                "stale"
            }
        };
        if cohort == "current" {
            current_recs.push(rec.clone());
        }
        trail.push(json!({
            "ts": rec.ts,
            "source": rec.source,
            "signal_value": rec.signal_value,
            "evidence_ref": canonicalize_evidence_ref(rec, &aliases),
            "task_id": rec.task_id,
            "content_fingerprint": rec.content_fingerprint,
            "cohort": cohort,
        }));
    }

    let lifetime_list = score_records(&records, &aliases);
    let current_list = score_records(&current_recs, &aliases);
    let score_to_json = |s: &super::ArtifactScore| {
        json!({
            "artifact_id": s.artifact_id,
            "helped": s.helped,
            "hurt": s.hurt,
            "neutral": s.neutral,
            "total": s.helped + s.hurt,
            "score": s.score,
        })
    };
    let empty_score = json!({
        "artifact_id": args.artifact_id,
        "helped": 0,
        "hurt": 0,
        "neutral": 0,
        "total": 0,
        "score": 0.0,
    });
    let current_score = current_list
        .iter()
        .find(|s| s.artifact_id == args.artifact_id)
        .map(score_to_json)
        .unwrap_or_else(|| empty_score.clone());
    let lifetime_score = lifetime_list
        .iter()
        .find(|s| s.artifact_id == args.artifact_id)
        .map(score_to_json)
        .unwrap_or(empty_score);

    if args.json {
        let payload = json!({
            "target": workspace.root().display().to_string(),
            "artifact_id": args.artifact_id,
            "content_fingerprint": current_fp,
            "score": current_score,
            "lifetime_score": lifetime_score,
            "stale_records": stale_records,
            "legacy_records": legacy_records,
            "trail": trail,
        });
        return CommandOutcome::ok(json_pretty(&payload));
    }

    let mut lines = vec![
        format!("outcome explain: {}", args.artifact_id),
        format!(
            "score: {:.3} (helped={} hurt={} neutral={} total={})",
            current_score["score"].as_f64().unwrap_or(0.0),
            current_score["helped"].as_u64().unwrap_or(0),
            current_score["hurt"].as_u64().unwrap_or(0),
            current_score["neutral"].as_u64().unwrap_or(0),
            current_score["total"].as_u64().unwrap_or(0),
        ),
    ];
    if trail.is_empty() {
        lines.push("trail: none".to_string());
    } else {
        for item in &trail {
            lines.push(format!(
                "- {} {} signal={:+} [{}] {}",
                item["ts"].as_str().unwrap_or(""),
                item["source"].as_str().unwrap_or(""),
                item["signal_value"].as_i64().unwrap_or(0),
                item["cohort"].as_str().unwrap_or(""),
                item["evidence_ref"].as_str().unwrap_or(""),
            ));
        }
    }
    CommandOutcome::ok(lines.join("\n"))
}

pub(super) fn run_rebuild_status(args: &OutcomeRebuildStatusArgs) -> CommandOutcome {
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(out) => return out,
    };
    let report = projection_report(workspace.root());
    let reproducible = report["reproducible"].as_bool().unwrap_or(true);
    let rebuilt_count = report["rebuilt_count"].as_u64().unwrap_or(0);
    let persisted_count = report["persisted_count"].as_u64().unwrap_or(0);
    let drift = report["drift"].as_array().cloned().unwrap_or_default();
    let exit_code = u8::from(args.check && !reproducible);

    if args.json {
        let payload = json!({
            "target": workspace.root().display().to_string(),
            "reproducible": reproducible,
            "rebuilt_count": rebuilt_count,
            "persisted_count": persisted_count,
            "drift": drift,
        });
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(&payload)),
            stderr: None,
        };
    }

    let mut lines = vec![
        format!("outcome rebuild-status: {}", workspace.root().display()),
        format!(
            "rebuilt={rebuilt_count} persisted={persisted_count} reproducible={}",
            if reproducible { "True" } else { "False" }
        ),
    ];
    if drift.is_empty() {
        lines.push("drift: none".to_string());
    } else {
        for item in &drift {
            lines.push(format!(
                "- {} [{}]",
                item["artifact_id"].as_str().unwrap_or(""),
                item["issue"].as_str().unwrap_or(""),
            ));
        }
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}

pub(super) fn run_ratchet(args: &OutcomeRatchetArgs) -> CommandOutcome {
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(out) => return out,
    };
    let report_path = workspace
        .root()
        .join(".brigade")
        .join("memory-care")
        .join("outcome")
        .join("ratchet-report.json");
    let report: SerdeValue = fs::read_to_string(&report_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .filter(SerdeValue::is_object)
        .unwrap_or_else(|| json!({}));

    if args.json {
        return CommandOutcome::ok(json_pretty(&report));
    }

    let mut lines = vec![format!("outcome ratchet: {}", workspace.root().display())];
    if report.get("generated_at").is_none() {
        lines.push("report: none (run `brigade outcome reconcile --report`)".to_string());
        return CommandOutcome::ok(lines.join("\n"));
    }
    let summary = report.get("summary").and_then(SerdeValue::as_object);
    let mode = if report.get("apply").and_then(SerdeValue::as_bool) == Some(true) {
        "apply"
    } else {
        "dry-run"
    };
    lines.push(format!(
        "generated_at: {} mode={mode}",
        report["generated_at"].as_str().unwrap_or("None")
    ));
    lines.push(format!(
        "decisions: total={} regression_holds={} regression_rollbacks={}",
        summary
            .and_then(|s| s.get("decisions"))
            .and_then(SerdeValue::as_u64)
            .unwrap_or(0),
        summary
            .and_then(|s| s.get("regression_holds"))
            .and_then(SerdeValue::as_u64)
            .unwrap_or(0),
        summary
            .and_then(|s| s.get("regression_rollbacks"))
            .and_then(SerdeValue::as_u64)
            .unwrap_or(0),
    ));
    CommandOutcome::ok(lines.join("\n"))
}

pub(super) fn run_rank(args: &OutcomeRankArgs) -> CommandOutcome {
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(out) => return out,
    };
    if args.by_capability {
        return CommandOutcome::err(
            EXIT_NOT_PORTED,
            "error: `brigade outcome rank --by-capability` is not yet ported to native Rust (requires capability shrinkage parity)",
        );
    }
    let half_life_days = args
        .recency_half_life
        .or_else(|| args.recency.then_some(45.0));
    if let Some(d) = half_life_days {
        if d <= 0.0 || !d.is_finite() {
            return CommandOutcome::err(2, "error: --recency-half-life must be positive");
        }
    }
    let aliases = load_canonical_evidence_map(workspace.root());
    let records = load_records(&workspace);
    let scores = score_records(&records, &aliases);

    let now_ts = Timestamp::now();
    let recency_weights: BTreeMap<String, (f64, f64)> = if let Some(hl) = half_life_days {
        let mut keyed: BTreeMap<(String, String, String, String), &OutcomeRecord> = BTreeMap::new();
        let mut unkeyed: Vec<&OutcomeRecord> = Vec::new();
        for rec in &records {
            let ev = canonicalize_evidence_ref(rec, &aliases);
            if ev.is_empty() {
                unkeyed.push(rec);
                continue;
            }
            let key = (
                rec.artifact_id.clone(),
                rec.source.clone(),
                ev,
                rec.task_id.clone(),
            );
            match keyed.get(&key) {
                None => {
                    keyed.insert(key, rec);
                }
                Some(existing) => {
                    if rec.attribution_source == AttributionSource::CallerTyped
                        && existing.attribution_source != AttributionSource::CallerTyped
                    {
                        keyed.insert(key, rec);
                    }
                }
            }
        }
        let mut acc: BTreeMap<String, (f64, f64)> = BTreeMap::new();
        for rec in keyed.into_values().chain(unkeyed) {
            if rec.signal_value == 0 {
                continue;
            }
            if rec.signal_value > 0 && rec.attribution_source == AttributionSource::SessionObserved
            {
                continue;
            }
            let age_days = Timestamp::parse_iso(&rec.ts)
                .map(|t| (now_ts.0 - t.0).max(0) as f64 / 86_400_000_000.0)
                .unwrap_or(0.0);
            let w = 0.5_f64.powf(age_days / hl);
            let entry = acc.entry(rec.artifact_id.clone()).or_insert((0.0, 0.0));
            if rec.signal_value > 0 {
                entry.0 += w;
            } else {
                entry.1 += w;
            }
        }
        acc
    } else {
        BTreeMap::new()
    };

    let mut ranked: Vec<SerdeValue> = scores
        .into_iter()
        .map(|s| {
            let rank_score = if half_life_days.is_some() {
                let (wh, wu) = recency_weights
                    .get(&s.artifact_id)
                    .copied()
                    .unwrap_or((s.helped as f64, s.hurt as f64));
                wilson_lower_bound_weighted(wh, wu, 1.96)
            } else {
                s.score
            };
            json!({
                "artifact_id": s.artifact_id,
                "score": s.score,
                "rank_score": rank_score,
                "helped": s.helped,
                "hurt": s.hurt,
                "neutral": s.neutral,
                "total": s.helped + s.hurt,
            })
        })
        .collect();
    ranked.sort_by(|a, b| {
        let sa = a["rank_score"].as_f64().unwrap_or(0.0);
        let sb = b["rank_score"].as_f64().unwrap_or(0.0);
        sb.partial_cmp(&sa)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| {
                a["artifact_id"]
                    .as_str()
                    .unwrap_or("")
                    .cmp(b["artifact_id"].as_str().unwrap_or(""))
            })
    });

    if args.json {
        let payload = json!({
            "target": workspace.root().display().to_string(),
            "by_capability": args.by_capability,
            "recency_half_life_days": half_life_days,
            "ranked": ranked,
        });
        return CommandOutcome::ok(json_pretty(&payload));
    }

    let mut lines = vec![format!("outcome rank: {}", workspace.root().display())];
    if ranked.is_empty() {
        lines.push("ranked: none".to_string());
    } else {
        for (idx, item) in ranked.iter().enumerate() {
            lines.push(format!(
                "{}. {} score={:.3} (helped={} hurt={} total={})",
                idx + 1,
                item["artifact_id"].as_str().unwrap_or(""),
                item["rank_score"].as_f64().unwrap_or(0.0),
                item["helped"].as_u64().unwrap_or(0),
                item["hurt"].as_u64().unwrap_or(0),
                item["total"].as_u64().unwrap_or(0),
            ));
        }
    }
    CommandOutcome::ok(lines.join("\n"))
}

fn wilson_lower_bound_weighted(helped: f64, hurt: f64, z: f64) -> f64 {
    let n = helped + hurt;
    if n <= 0.0 {
        return 0.0;
    }
    let p = helped / n;
    let z2 = z * z;
    let denom = 1.0 + z2 / n;
    let centre = p + z2 / (2.0 * n);
    let margin = z * ((p * (1.0 - p) + z2 / (4.0 * n)) / n).sqrt();
    ((centre - margin) / denom).max(0.0)
}

struct ProjectedDecision {
    action: &'static str,
    new_status: &'static str,
    reason: String,
    helped: usize,
    hurt: usize,
    score: f64,
}

fn decide_artifact(
    helped: usize,
    hurt: usize,
    prior_status: &str,
    config: &ReconcileConfig,
) -> ProjectedDecision {
    let total = helped + hurt;
    let score = if total == 0 {
        0.0
    } else {
        let phat = helped as f64 / total as f64;
        let z = config.z;
        let denom = 1.0 + z * z / total as f64;
        let centre = phat + z * z / (2.0 * total as f64);
        let margin =
            z * ((phat * (1.0 - phat) + z * z / (4.0 * total as f64)) / total as f64).sqrt();
        ((centre - margin) / denom).max(0.0)
    };

    if prior_status == "promoted" {
        if hurt >= config.revert_min_hurt {
            return ProjectedDecision {
                action: "rollback",
                new_status: "demoted",
                reason: format!(
                    "verified regression (hurt={hurt} >= {})",
                    config.revert_min_hurt
                ),
                helped,
                hurt,
                score,
            };
        }
        if helped >= config.bump_min_helped && hurt == 0 {
            return ProjectedDecision {
                action: "bump",
                new_status: "promoted",
                reason: format!("confirmed (helped={helped} >= {})", config.bump_min_helped),
                helped,
                hurt,
                score,
            };
        }
        return ProjectedDecision {
            action: "hold",
            new_status: "promoted",
            reason: "no transition".to_string(),
            helped,
            hurt,
            score,
        };
    }

    if hurt >= config.revert_min_hurt {
        return ProjectedDecision {
            action: "hold",
            new_status: if prior_status == "demoted" {
                "demoted"
            } else {
                "candidate"
            },
            reason: format!(
                "regression hold (hurt={hurt} >= {})",
                config.revert_min_hurt
            ),
            helped,
            hurt,
            score,
        };
    }
    if helped >= config.install_min_helped && score >= config.effective_wilson_min {
        return ProjectedDecision {
            action: "install",
            new_status: "promoted",
            reason: format!(
                "verified (helped={helped} >= {}, score={score:.3})",
                config.install_min_helped
            ),
            helped,
            hurt,
            score,
        };
    }
    ProjectedDecision {
        action: "hold",
        new_status: if prior_status == "demoted" {
            "demoted"
        } else {
            "candidate"
        },
        reason: "insufficient evidence".to_string(),
        helped,
        hurt,
        score,
    }
}

pub(super) fn run_reconcile(args: &OutcomeReconcileArgs) -> CommandOutcome {
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(out) => return out,
    };
    let config = ReconcileConfig::default();
    let aliases = load_canonical_evidence_map(workspace.root());
    let records = load_records(&workspace);
    let scores = score_records(&records, &aliases);
    let score_by_id: BTreeMap<String, (usize, usize)> = scores
        .iter()
        .map(|s| (s.artifact_id.clone(), (s.helped, s.hurt)))
        .collect();
    let mut kinds: BTreeMap<String, String> = BTreeMap::new();
    for rec in &records {
        kinds.entry(rec.artifact_id.clone()).or_insert_with(|| {
            if rec.artifact_kind.is_empty() {
                "skill".to_string()
            } else {
                rec.artifact_kind.clone()
            }
        });
    }
    let mut status_map = load_status(&workspace);
    for (id, entry) in &status_map {
        if let Some(k) = entry.get("artifact_kind").and_then(Value::as_str) {
            if !k.is_empty() {
                kinds.entry(id.clone()).or_insert_with(|| k.to_string());
            }
        }
    }

    let skill_scorecards = super::proposals::build_scorecards(workspace.root());
    let scorecard_by_id: BTreeMap<String, &super::proposals::SubjectScorecard> = skill_scorecards
        .iter()
        .filter(|c| c.artifact_kind != "card")
        .map(|c| (c.artifact_id.clone(), c))
        .collect();

    let mut artifact_ids: BTreeSet<String> = score_by_id.keys().cloned().collect();
    artifact_ids.extend(status_map.keys().cloned());
    artifact_ids.extend(scorecard_by_id.keys().cloned());

    let mut decisions = Vec::new();
    let mut regressions = Vec::new();
    let mut regression_hold_ids = Vec::new();
    let mut applied = Vec::new();
    let mut regression_holds = 0usize;
    let mut regression_rollbacks = 0usize;
    let mut skill_decisions_for_proposals: Vec<super::proposals::ScorecardDecision> = Vec::new();
    let now_ts = Timestamp::now();
    let now_iso = now_ts.isoformat();

    for artifact_id in artifact_ids {
        let prior_entry = status_map.get(&artifact_id);
        let prior_status = prior_entry
            .and_then(|v| v.get("status"))
            .and_then(Value::as_str)
            .unwrap_or("candidate")
            .to_string();
        let last_action_ts = prior_entry
            .and_then(|v| v.get("last_action_ts"))
            .and_then(Value::as_str)
            .and_then(Timestamp::parse_iso);
        let artifact_kind = kinds
            .get(&artifact_id)
            .map(String::as_str)
            .unwrap_or("skill");
        let (helped, hurt) = score_by_id.get(&artifact_id).copied().unwrap_or((0, 0));

        // Skills promote ONLY through the receipt scorecard dual gate (#503);
        // legacy records.jsonl signals never advance skill promotion.
        let (dec, decision_code) = if artifact_kind == "card" {
            let mut d = decide_artifact(helped, hurt, &prior_status, &config);
            if d.action != "hold" && d.action != "rollback" {
                if let Some(last) = last_action_ts {
                    if (now_ts.0 - last.0) < config.cooldown_seconds.saturating_mul(1_000_000) {
                        d = ProjectedDecision {
                            action: "hold",
                            new_status: if prior_status == "promoted" {
                                "promoted"
                            } else if prior_status == "demoted" {
                                "demoted"
                            } else {
                                "candidate"
                            },
                            reason: "cooldown active".to_string(),
                            helped,
                            hurt,
                            score: d.score,
                        };
                    }
                }
            }
            let code = if d.action == "rollback" {
                Some(super::proposals::REGRESSION_ROLLBACK)
            } else if d.action == "hold" && d.reason.starts_with("regression hold") {
                Some(super::proposals::REGRESSION_HOLD)
            } else {
                None
            };
            (d, code)
        } else {
            let card_opt = scorecard_by_id.get(&artifact_id).copied();
            let sd = super::proposals::decide_scorecard(
                card_opt,
                &artifact_id,
                &prior_status,
                last_action_ts,
                now_ts,
                config.install_min_helped,
                config.bump_min_helped,
                config.cooldown_seconds,
                config.effective_wilson_min,
                config.utility_min_passing_units,
            );
            let pd = ProjectedDecision {
                action: sd.action,
                new_status: sd.new_status,
                reason: sd.reason.clone(),
                helped: sd.helped,
                hurt: sd.hurt,
                score: sd.score,
            };
            let code = sd.code;
            if matches!(
                code,
                Some(super::proposals::REGRESSION_HOLD | super::proposals::REGRESSION_ROLLBACK)
            ) {
                skill_decisions_for_proposals.push(sd);
            }
            (pd, code)
        };

        if decision_code == Some(super::proposals::REGRESSION_ROLLBACK) {
            regression_rollbacks += 1;
            regressions.push(json!({
                "artifact_id": artifact_id,
                "artifact_kind": artifact_kind,
                "reason_code": super::proposals::REGRESSION_ROLLBACK,
                "action": dec.action,
                "prior_state": prior_status,
                "prior_status": prior_status,
                "new_status": dec.new_status,
                "reason": dec.reason,
                "helped": dec.helped,
                "hurt": dec.hurt,
                "score": dec.score,
            }));
        } else if decision_code == Some(super::proposals::REGRESSION_HOLD) {
            regression_holds += 1;
            regression_hold_ids.push(artifact_id.clone());
            regressions.push(json!({
                "artifact_id": artifact_id,
                "artifact_kind": artifact_kind,
                "reason_code": super::proposals::REGRESSION_HOLD,
                "action": dec.action,
                "prior_state": prior_status,
                "prior_status": prior_status,
                "new_status": dec.new_status,
                "reason": dec.reason,
                "helped": dec.helped,
                "hurt": dec.hurt,
                "score": dec.score,
            }));
        }

        if dec.action != "hold" {
            if args.apply {
                let decisions_dir = workspace
                    .root()
                    .join("memory")
                    .join("outcome")
                    .join("decisions");
                if let Err(e) = fs::create_dir_all(&decisions_dir) {
                    return CommandOutcome::err(
                        1,
                        format!("error: could not create decisions dir: {e}"),
                    );
                }
                let stamp = now_iso.replace([':', '.'], "-");
                let safe_id: String = artifact_id
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect();
                let receipt_path = decisions_dir.join(format!("{stamp}-{safe_id}.json"));
                let execution = if artifact_kind == "card" {
                    "skipped: card execution is v1.1"
                } else {
                    "routing-only"
                };
                let mut receipt_map = serde_json::Map::new();
                receipt_map.insert("schema_version".into(), json!(1));
                receipt_map.insert("artifact_id".into(), json!(artifact_id));
                receipt_map.insert("action".into(), json!(dec.action));
                receipt_map.insert("prior_status".into(), json!(prior_status));
                receipt_map.insert("new_status".into(), json!(dec.new_status));
                receipt_map.insert("decided_status".into(), json!(dec.new_status));
                receipt_map.insert("reason".into(), json!(dec.reason));
                receipt_map.insert("code".into(), json!(decision_code));
                receipt_map.insert("execution".into(), json!(execution));
                receipt_map.insert("created_at".into(), json!(now_iso));
                receipt_map.insert("ts".into(), json!(now_iso));
                let stamp_route_policy = artifact_kind != "card"
                    && dec.new_status == "promoted"
                    && matches!(dec.action, "install" | "bump");
                if stamp_route_policy {
                    receipt_map.insert(
                        "route_policy".into(),
                        json!({
                            "policy_version": super::proposals::SCORECARD_POLICY_VERSION,
                            "route_authority": "full",
                        }),
                    );
                }
                let receipt = SerdeValue::Object(receipt_map);
                let text = match serde_json::to_string_pretty(&receipt) {
                    Ok(t) => t,
                    Err(e) => {
                        return CommandOutcome::err(
                            1,
                            format!("error: could not serialize decision receipt: {e}"),
                        );
                    }
                };
                if let Err(e) = fs::write(&receipt_path, format!("{text}\n")) {
                    return CommandOutcome::err(
                        1,
                        format!(
                            "error: could not write decision receipt {}: {e}",
                            receipt_path.display()
                        ),
                    );
                }
                let mut status_fields = vec![
                    ("status", Value::str(dec.new_status)),
                    ("last_action_ts", Value::str(now_iso.clone())),
                ];
                if stamp_route_policy {
                    status_fields.push((
                        "route_policy",
                        object([
                            (
                                "policy_version",
                                Value::str(super::proposals::SCORECARD_POLICY_VERSION),
                            ),
                            ("route_authority", Value::str("full")),
                        ]),
                    ));
                }
                status_map.insert(artifact_id.clone(), object(status_fields));
                applied.push(artifact_id.clone());
            }

            decisions.push(json!({
                "artifact_id": artifact_id,
                "action": dec.action,
                "prior_status": prior_status,
                "new_status": dec.new_status,
                "reason": dec.reason,
                "code": decision_code,
                "helped": dec.helped,
                "hurt": dec.hurt,
                "score": dec.score,
            }));
        }
    }

    if args.apply && !applied.is_empty() {
        let status_path = workspace.outcome_status_path();
        if let Some(parent) = status_path.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                return CommandOutcome::err(1, format!("error: could not create status dir: {e}"));
            }
        }
        let val = object([
            ("version", Value::Int("1".to_string())),
            ("artifacts", Value::Object(status_map)),
        ]);
        if let Err(e) = fs::write(&status_path, format!("{}\n", val.to_pretty())) {
            return CommandOutcome::err(
                1,
                format!(
                    "error: could not write status file {}: {e}",
                    status_path.display()
                ),
            );
        }
    }

    let proposal_outcomes = if args.proposals {
        let triggered: Vec<(
            &super::proposals::ScorecardDecision,
            Option<&super::proposals::SubjectScorecard>,
        )> = skill_decisions_for_proposals
            .iter()
            .map(|sd| (sd, scorecard_by_id.get(&sd.artifact_id).copied()))
            .collect();
        super::proposals::file_regression_proposals(workspace.root(), &triggered)
    } else {
        Vec::new()
    };

    let mut report_warning: Option<String> = None;
    if args.report {
        let prior_report = super::proposals::load_ratchet_report(workspace.root());
        let mut report_doc = serde_json::Map::new();
        report_doc.insert("version".into(), json!(1));
        report_doc.insert("generated_at".into(), json!(now_iso));
        report_doc.insert("apply".into(), json!(args.apply));
        let mut summary = serde_json::Map::new();
        summary.insert("decisions".into(), json!(decisions.len()));
        summary.insert("regression_holds".into(), json!(regression_holds));
        summary.insert("regression_hold_ids".into(), json!(regression_hold_ids));
        summary.insert("regression_rollbacks".into(), json!(regression_rollbacks));
        if args.proposals {
            summary.insert(
                "outcome_proposals".into(),
                SerdeValue::Object(super::proposals::count_proposals(&proposal_outcomes)),
            );
        }
        report_doc.insert("summary".into(), SerdeValue::Object(summary));
        report_doc.insert("decisions".into(), SerdeValue::Array(decisions.clone()));
        report_doc.insert("regressions".into(), SerdeValue::Array(regressions));
        for preserved_key in ["skill_drift", "instruction_staleness"] {
            if let Some(val) = prior_report.get(preserved_key) {
                report_doc.insert(preserved_key.to_string(), val.clone());
            }
        }
        if let Err(e) = super::proposals::store_ratchet_report(workspace.root(), &report_doc) {
            report_warning = Some(format!("warning: could not write ratchet report: {e}"));
        }
    }

    if args.json {
        let mut payload = serde_json::Map::new();
        payload.insert(
            "target".into(),
            json!(workspace.root().display().to_string()),
        );
        payload.insert("apply".into(), json!(args.apply));
        payload.insert(
            "proposals".into(),
            if args.proposals {
                super::proposals::proposal_payload_rows(&proposal_outcomes)
            } else {
                json!(false)
            },
        );
        payload.insert("applied".into(), json!(applied));
        payload.insert("decisions".into(), SerdeValue::Array(decisions));
        return CommandOutcome {
            exit_code: 0,
            stdout: Some(json_pretty(&SerdeValue::Object(payload))),
            stderr: report_warning,
        };
    }

    let mode = if args.apply { "apply" } else { "dry-run" };
    let mut lines = vec![
        format!("outcome reconcile ({mode}): {}", workspace.root().display()),
        format!("decisions: {}", decisions.len()),
    ];
    for dec in &decisions {
        lines.push(format!(
            "- {} {} ({} -> {}) {}",
            dec["artifact_id"].as_str().unwrap_or(""),
            dec["action"].as_str().unwrap_or(""),
            dec["prior_status"].as_str().unwrap_or(""),
            dec["new_status"].as_str().unwrap_or(""),
            dec["reason"].as_str().unwrap_or(""),
        ));
    }
    if args.proposals {
        lines.extend(super::proposals::proposal_text_lines(
            &proposal_outcomes,
            args.apply,
        ));
    }
    CommandOutcome {
        exit_code: 0,
        stdout: Some(lines.join("\n")),
        stderr: report_warning,
    }
}

fn acquire_repair_lock(
    lock_path: &Path,
    wait: std::time::Duration,
) -> Result<brigade_memory::fsio::FileLock, String> {
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("could not create lock dir: {e}"))?;
    }
    brigade_memory::fsio::FileLock::acquire(lock_path, wait)
        .map_err(|e| format!("could not acquire ledger lock {}: {e}", lock_path.display()))
}

fn publish_exclusive_bytes(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if path.exists() {
        let existing =
            fs::read(path).map_err(|e| format!("could not read {}: {e}", path.display()))?;
        if existing != bytes {
            return Err(format!(
                "repair artifact already exists with different bytes: {}",
                path.display()
            ));
        }
        return Ok(());
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("could not create {}: {e}", path.display()))?;
    file.write_all(bytes)
        .map_err(|e| format!("could not write {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("could not sync {}: {e}", path.display()))?;
    Ok(())
}

#[cfg(unix)]
fn fsync_dir(dir: &Path) -> Result<(), String> {
    let d = fs::File::open(dir)
        .map_err(|e| format!("could not open directory {} for fsync: {e}", dir.display()))?;
    // Ignore EINVAL on filesystems that don't support directory fsync
    if let Err(e) = d.sync_all() {
        if e.kind() != std::io::ErrorKind::InvalidInput
            && e.kind() != std::io::ErrorKind::PermissionDenied
        {
            return Err(format!("could not fsync directory {}: {e}", dir.display()));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn fsync_dir(_dir: &Path) -> Result<(), String> {
    Ok(())
}

fn validate_repaired_body(body: &str) -> Result<(), String> {
    let mut expected_prev: Option<String> = None;
    for (idx, line) in body.lines().enumerate() {
        let line_no = idx + 1;
        let parsed: SerdeValue = serde_json::from_str(line)
            .map_err(|e| format!("repaired line {line_no} is not valid JSON: {e}"))?;
        let Some(obj) = parsed.as_object() else {
            return Err(format!("repaired line {line_no} is not a JSON object"));
        };
        let prev = obj
            .get("prev_digest")
            .and_then(SerdeValue::as_str)
            .map(String::from);
        if prev != expected_prev {
            return Err(format!(
                "repaired line {line_no} prev_digest mismatch: expected {expected_prev:?}, got {prev:?}"
            ));
        }
        let Some(digest) = obj.get("digest").and_then(SerdeValue::as_str) else {
            return Err(format!("repaired line {line_no} missing digest"));
        };
        let expected_digest = canonical_json_digest(obj, &["digest"]);
        if digest != expected_digest {
            return Err(format!("repaired line {line_no} digest mismatch"));
        }
        expected_prev = Some(digest.to_string());
    }
    Ok(())
}

fn atomic_replace_file(target: &Path, body: &[u8]) -> Result<(), String> {
    let parent = target
        .parent()
        .ok_or_else(|| "target path has no parent directory".to_string())?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!(
        ".records.repair.{}.{}.tmp",
        std::process::id(),
        nanos
    ));
    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mode = fs::metadata(target)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0o600);
        open_opts.mode(mode);
    }
    let mut file = open_opts
        .open(&tmp_path)
        .map_err(|e| format!("could not create temp ledger file: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(target) {
            let mode = meta.permissions().mode() & 0o777;
            let _ = file.set_permissions(fs::Permissions::from_mode(mode));
        }
    }
    if let Err(e) = file.write_all(body).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("could not write temp ledger file: {e}"));
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("could not atomically replace ledger: {e}"));
    }
    fsync_dir(parent)?;
    Ok(())
}

pub(super) fn run_repair(args: &OutcomeRepairArgs) -> CommandOutcome {
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(out) => return out,
    };
    if !args.operator_confirm {
        return CommandOutcome::err(
            2,
            "error: operator confirmation is required; see `brigade outcome repair --help`",
        );
    }
    let path = workspace.outcome_records_path();
    if !path.exists() {
        if args.json {
            return CommandOutcome::ok(json_pretty(&json!({
                "target": workspace.root().display().to_string(),
                "status": "healthy",
            })));
        }
        return CommandOutcome::ok(format!(
            "outcome repair: ledger healthy ({})",
            path.display()
        ));
    }

    let _lock = match acquire_repair_lock(
        &workspace.outcome_lock_path(),
        workspace.outcome_lock_wait(),
    ) {
        Ok(guard) => guard,
        Err(e) => return CommandOutcome::err(1, format!("error: {e}")),
    };

    if validate_ledger(&workspace).is_ok() {
        if args.json {
            return CommandOutcome::ok(json_pretty(&json!({
                "target": workspace.root().display().to_string(),
                "status": "healthy",
            })));
        }
        return CommandOutcome::ok(format!(
            "outcome repair: ledger healthy ({})",
            path.display()
        ));
    }

    let diag = diagnose_completed_ledger(workspace.root());
    let break_line = diag["line_no"].as_u64().unwrap_or(1) as usize;
    let kind = diag["kind"].as_str().unwrap_or("corrupt").to_string();
    let suspected_cause = diag["suspected_cause"]
        .as_str()
        .unwrap_or("unknown")
        .to_string();

    let raw = match fs::read(&path) {
        Ok(b) => b,
        Err(e) => return CommandOutcome::err(1, format!("error: unable to read ledger: {e}")),
    };
    let op_id = format!("repair-{}", &brigade_verify_engine::sha256_hex(&raw)[..12]);
    let quarantine_dir = workspace
        .root()
        .join("memory")
        .join("outcome")
        .join("quarantine");
    if let Err(e) = fs::create_dir_all(&quarantine_dir) {
        return CommandOutcome::err(1, format!("error: could not create quarantine dir: {e}"));
    }
    let quarantine_path = quarantine_dir.join(format!("{op_id}-records.jsonl"));
    let invalid_path = quarantine_dir.join(format!("{op_id}-invalid.jsonl"));
    let record_path = quarantine_dir.join(format!("{op_id}-audit.json"));

    if let Err(e) = publish_exclusive_bytes(&quarantine_path, &raw) {
        return CommandOutcome::err(1, format!("error: {e}"));
    }

    // Split valid prefix vs invalid segment vs re-chainable tail
    let text = String::from_utf8_lossy(&raw);
    let lines: Vec<&str> = text.lines().collect();
    let valid_prefix_count = break_line.saturating_sub(1).min(lines.len());
    let mut kept_lines: Vec<String> = Vec::new();
    let mut last_digest: Option<String> = None;

    for line in &lines[..valid_prefix_count] {
        if let Ok(SerdeValue::Object(obj)) = serde_json::from_str::<SerdeValue>(line) {
            if let Some(d) = obj.get("digest").and_then(SerdeValue::as_str) {
                last_digest = Some(d.to_string());
            }
            kept_lines.push((*line).to_string());
        }
    }

    let mut invalid_lines = Vec::new();
    let mut rechained_count = 0usize;
    for line in &lines[valid_prefix_count..] {
        match serde_json::from_str::<SerdeValue>(line) {
            Ok(SerdeValue::Object(mut obj))
                if obj.contains_key("artifact_id") && obj.contains_key("source") =>
            {
                match obj.get("digest") {
                    None | Some(SerdeValue::Null) => {}
                    Some(SerdeValue::String(recorded_digest)) => {
                        let expected_digest = canonical_json_digest(&obj, &["digest"]);
                        if recorded_digest != &expected_digest {
                            invalid_lines.push((*line).to_string());
                            continue;
                        }
                    }
                    Some(_) => {
                        invalid_lines.push((*line).to_string());
                        continue;
                    }
                }
                obj.insert(
                    "prev_digest".to_string(),
                    last_digest
                        .as_deref()
                        .map(|d| SerdeValue::String(d.to_string()))
                        .unwrap_or(SerdeValue::Null),
                );
                obj.remove("digest");
                let digest = canonical_json_digest(&obj, &["digest"]);
                obj.insert("digest".to_string(), SerdeValue::String(digest.clone()));
                last_digest = Some(digest);
                if let Ok(serialized) = serde_json::to_string(&SerdeValue::Object(obj)) {
                    kept_lines.push(serialized);
                    rechained_count += 1;
                }
            }
            _ => {
                invalid_lines.push((*line).to_string());
            }
        }
    }

    let invalid_body = format!("{}\n", invalid_lines.join("\n"));
    if let Err(e) = publish_exclusive_bytes(&invalid_path, invalid_body.as_bytes()) {
        return CommandOutcome::err(1, format!("error: {e}"));
    }
    if let Err(e) = fsync_dir(&quarantine_dir) {
        return CommandOutcome::err(1, format!("error: {e}"));
    }

    // Append ledger-repair neutral record
    let mut repair_row = Map::new();
    repair_row.insert("artifact_id".to_string(), json!("ledger-repair"));
    repair_row.insert("artifact_kind".to_string(), json!("system"));
    repair_row.insert("task_id".to_string(), json!(op_id));
    repair_row.insert("source".to_string(), json!("ledger-repair"));
    repair_row.insert("signal_value".to_string(), json!(0));
    repair_row.insert(
        "evidence_ref".to_string(),
        json!(quarantine_path.display().to_string()),
    );
    repair_row.insert("ts".to_string(), json!(Timestamp::now().isoformat()));
    repair_row.insert(
        "prev_digest".to_string(),
        last_digest
            .as_deref()
            .map(|d| SerdeValue::String(d.to_string()))
            .unwrap_or(SerdeValue::Null),
    );
    let repair_digest = canonical_json_digest(&repair_row, &["digest"]);
    repair_row.insert(
        "digest".to_string(),
        SerdeValue::String(repair_digest.clone()),
    );
    if let Ok(line) = serde_json::to_string(&SerdeValue::Object(repair_row)) {
        kept_lines.push(line);
    }

    let new_body = if kept_lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", kept_lines.join("\n"))
    };

    // Validate repaired bytes BEFORE atomically replacing the live ledger
    if let Err(e) = validate_repaired_body(&new_body) {
        return CommandOutcome::err(
            1,
            format!("error: repaired ledger failed pre-write verification: {e}"),
        );
    }
    if let Err(e) = atomic_replace_file(&path, new_body.as_bytes()) {
        return CommandOutcome::err(1, format!("error: {e}"));
    }
    if let Err(err) = validate_ledger(&workspace) {
        return CommandOutcome::err(
            1,
            format!(
                "error: repaired ledger failed verification: {}",
                err.message
            ),
        );
    }

    let audit = json!({
        "operation_id": op_id,
        "break_line": break_line,
        "kind": kind,
        "suspected_cause": suspected_cause,
        "quarantine_path": quarantine_path.display().to_string(),
        "invalid_segment_path": invalid_path.display().to_string(),
        "record_path": record_path.display().to_string(),
        "valid_prefix_lines": valid_prefix_count,
        "re_chained_record_count": rechained_count,
        "repair_digest": repair_digest,
    });
    let audit_bytes = format!("{}\n", json_pretty(&audit));
    if let Err(e) = publish_exclusive_bytes(&record_path, audit_bytes.as_bytes()) {
        return CommandOutcome::err(1, format!("error: could not write repair audit: {e}"));
    }
    if let Err(e) = fsync_dir(&quarantine_dir) {
        return CommandOutcome::err(1, format!("error: {e}"));
    }

    if args.json {
        return CommandOutcome::ok(json_pretty(&audit));
    }

    CommandOutcome::ok(format!(
        "outcome repair: repaired {}\noperation: {op_id}\nbreak: line {break_line} [{kind}] suspected={suspected_cause}\nquarantine: {}\ninvalid_segment: {}\nrecord: {}\nkept_prefix_lines: {valid_prefix_count}\nre_chained_records: {rechained_count}",
        path.display(),
        quarantine_path.display(),
        invalid_path.display(),
        record_path.display(),
    ))
}

pub(super) fn run_fork(args: &OutcomeForkArgs) -> CommandOutcome {
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(out) => return out,
    };
    let mut config = ReconcileConfig::default();
    if let Some(v) = args.install_min_helped {
        config.install_min_helped = v;
    }
    if let Some(v) = args.revert_min_hurt {
        config.revert_min_hurt = v;
    }
    if let Some(v) = args.bump_min_helped {
        config.bump_min_helped = v;
    }
    if let Some(v) = args.observed_hurt_window_days {
        config.observed_hurt_window_days = v;
    }
    if let Some(v) = args.observed_hurt_min_sessions {
        config.observed_hurt_min_sessions = v;
    }
    if let Some(v) = args.z {
        config.z = v;
    }
    if let Some(v) = args.effective_wilson_min {
        config.effective_wilson_min = v;
    }
    if let Some(v) = args.utility_min_passing_units {
        config.utility_min_passing_units = v;
    }

    let aliases = load_canonical_evidence_map(workspace.root());
    let records = load_records(&workspace);
    let scores = score_records(&records, &aliases);
    let mut artifacts = Map::new();
    let mut would_promote = 0usize;

    for score_val in &scores {
        let artifact_id = &score_val.artifact_id;
        let helped = score_val.helped;
        let hurt = score_val.hurt;
        let dec = decide_artifact(helped, hurt, "candidate", &config);
        if dec.new_status == "promoted" {
            would_promote += 1;
        }
        artifacts.insert(
            artifact_id.clone(),
            json!({
                "action": dec.action,
                "new_status": dec.new_status,
                "reason": dec.reason,
                "score": dec.score,
                "helped": dec.helped,
                "hurt": dec.hurt,
            }),
        );
    }

    let projection = json!({
        "version": 1,
        "target": workspace.root().display().to_string(),
        "config": config.to_json(),
        "artifacts": artifacts,
    });
    let out_path = expand_user(&args.out);
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    if let Err(e) = fs::write(&out_path, format!("{}\n", json_pretty(&projection))) {
        return CommandOutcome::err(
            1,
            format!("error: unable to write {}: {e}", out_path.display()),
        );
    }

    if args.json {
        let payload = json!({
            "out": out_path.display().to_string(),
            "projection": projection,
        });
        return CommandOutcome::ok(json_pretty(&payload));
    }

    CommandOutcome::ok(format!(
        "outcome fork: {}\nartifacts={} would-promote={would_promote}",
        out_path.display(),
        scores.len()
    ))
}

fn load_projection(path: &Path) -> Option<Map<String, SerdeValue>> {
    let raw = fs::read_to_string(path).ok()?;
    let val: SerdeValue = serde_json::from_str(&raw).ok()?;
    let obj = val.as_object()?;
    let artifacts = obj.get("artifacts")?.as_object()?;
    if !artifacts.values().all(SerdeValue::is_object) {
        return None;
    }
    Some(artifacts.clone())
}

pub(super) fn run_diff(args: &OutcomeDiffArgs) -> CommandOutcome {
    let path_a = expand_user(&args.fork_a);
    let path_b = expand_user(&args.fork_b);
    let Some(a) = load_projection(&path_a) else {
        return CommandOutcome::err(
            2,
            format!(
                "error: cannot read outcome fork projection: {}",
                args.fork_a.display()
            ),
        );
    };
    let Some(b) = load_projection(&path_b) else {
        return CommandOutcome::err(
            2,
            format!(
                "error: cannot read outcome fork projection: {}",
                args.fork_b.display()
            ),
        );
    };

    let mut keys: BTreeSet<&String> = a.keys().collect();
    keys.extend(b.keys());
    let mut changed = Vec::new();

    for key in keys {
        match (a.get(key), b.get(key)) {
            (None, Some(eb)) => {
                changed.push(json!({"artifact_id": key, "issue": "only-in-b", "b": eb}));
            }
            (Some(ea), None) => {
                changed.push(json!({"artifact_id": key, "issue": "only-in-a", "a": ea}));
            }
            (Some(ea), Some(eb)) => {
                if ea.get("new_status") != eb.get("new_status")
                    || ea.get("action") != eb.get("action")
                {
                    changed.push(json!({
                        "artifact_id": key,
                        "issue": "differs",
                        "a": {"action": ea.get("action"), "new_status": ea.get("new_status")},
                        "b": {"action": eb.get("action"), "new_status": eb.get("new_status")},
                    }));
                }
            }
            (None, None) => {}
        }
    }

    if args.json {
        let payload = json!({
            "fork_a": args.fork_a.display().to_string(),
            "fork_b": args.fork_b.display().to_string(),
            "identical": changed.is_empty(),
            "changed": changed,
        });
        return CommandOutcome::ok(json_pretty(&payload));
    }

    let mut lines = vec![format!(
        "outcome diff: {} <-> {}",
        args.fork_a.display(),
        args.fork_b.display()
    )];
    if changed.is_empty() {
        lines.push("changed: none".to_string());
    } else {
        for item in &changed {
            lines.push(format!(
                "- {} [{}]",
                item["artifact_id"].as_str().unwrap_or(""),
                item["issue"].as_str().unwrap_or(""),
            ));
        }
    }
    CommandOutcome::ok(lines.join("\n"))
}

pub(super) fn run_backfill_scorecard(args: &OutcomeBackfillScorecardArgs) -> CommandOutcome {
    let target = expand_user(&args.target);
    let resolved = brigade_memory::fsio::resolve(&target);
    if !resolved.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", resolved.display()),
        );
    }

    let status_map = open_workspace(&args.target)
        .map(|ws| load_status(&ws))
        .unwrap_or_default();
    let audit = super::proposals::receipt_scorecard_audit(&resolved, &status_map);
    let mut payload = audit.as_object().cloned().unwrap_or_default();
    payload.insert("target".into(), json!(resolved.display().to_string()));
    payload.insert(
        "legacy_records_note".into(),
        json!("Outcome ledger rows in records.jsonl are audit-only; they cannot be backfilled into receipt scorecards."),
    );
    let payload_val = SerdeValue::Object(payload);

    if args.json {
        return CommandOutcome::ok(json_pretty(&payload_val));
    }

    let total_receipts = payload_val["total_receipts"].as_u64().unwrap_or(0);
    let eligible = payload_val["eligible"].as_u64().unwrap_or(0);
    let unattributed = payload_val["unattributed"].as_u64().unwrap_or(0);
    let ineligible = payload_val["ineligible"].as_u64().unwrap_or(0);
    let leading_reason = payload_val["leading_ineligibility_reason"].as_str();

    let mut lines = vec![
        format!("outcome backfill scorecard: {}", resolved.display()),
        format!(
            "receipts: total={total_receipts} eligible={eligible} unattributed={unattributed} ineligible={ineligible} ineligibility_rate={}",
            payload_val["ineligibility_rate"]
        ),
    ];
    if let Some(reason) = leading_reason {
        lines.push(format!("leading_ineligibility_reason: {reason}"));
    }
    lines.push(
        "Outcome ledger rows in records.jsonl are audit-only; they cannot be backfilled into receipt scorecards."
            .to_string(),
    );
    CommandOutcome::ok(lines.join("\n"))
}

fn read_committed_ledger_json(root: &Path, rel: &str) -> Option<(SerdeValue, String)> {
    for rev in ["origin/main", "main"] {
        let spec = format!("{rev}:{rel}");
        let Ok(out) = std::process::Command::new("git")
            .args(["show", &spec])
            .current_dir(root)
            .output()
        else {
            continue;
        };
        if out.status.success() {
            if let Ok(val) = serde_json::from_slice::<SerdeValue>(&out.stdout) {
                return Some((val, spec));
            }
        }
    }
    let path = root.join(rel);
    let raw = fs::read_to_string(&path).ok()?;
    let val = serde_json::from_str::<SerdeValue>(&raw).ok()?;
    Some((val, path.display().to_string()))
}

pub(super) fn run_ledger(args: &OutcomeLedgerArgs) -> CommandOutcome {
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(out) => return out,
    };
    let rel = "outcome-ledger/skills.json";
    let (raw_val, ledger_source) = match read_committed_ledger_json(workspace.root(), rel) {
        Some((v, src)) => (Some(v), src),
        None => (None, workspace.root().join(rel).display().to_string()),
    };
    let subjects_obj = raw_val
        .as_ref()
        .and_then(|v| v.get("subjects"))
        .and_then(SerdeValue::as_object)
        .cloned()
        .unwrap_or_default();
    let schema = raw_val
        .as_ref()
        .and_then(|v| v.get("schema"))
        .and_then(SerdeValue::as_str)
        .unwrap_or("brigade.outcome_ledger.v1");

    let mut planned_changes: Vec<SerdeValue> = Vec::new();
    if args.plan {
        for (subject_id, info) in &subjects_obj {
            let current_fp = info
                .get("current")
                .and_then(|c| c.get("fingerprint"))
                .and_then(SerdeValue::as_str)
                .unwrap_or("");
            let approved_fps: Vec<&str> = info
                .get("approved")
                .and_then(SerdeValue::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|e| e.get("fingerprint").and_then(SerdeValue::as_str))
                        .collect()
                })
                .unwrap_or_default();
            let band = info
                .get("band")
                .and_then(SerdeValue::as_str)
                .unwrap_or("candidate");
            let pending = !current_fp.is_empty() && !approved_fps.contains(&current_fp);
            if pending {
                planned_changes.push(json!({
                    "subject": subject_id,
                    "band": band,
                    "current_fingerprint": current_fp,
                    "status": "pending_approval",
                }));
            }
        }
    }

    let payload = json!({
        "target": workspace.root().display().to_string(),
        "schema": schema,
        "plan": args.plan,
        "ledger_path": ledger_source,
        "subject_count": subjects_obj.len(),
        "subjects": subjects_obj,
        "planned_changes": planned_changes,
    });
    if args.json {
        return CommandOutcome::ok(json_pretty(&payload));
    }

    let mode = if args.plan { " (plan)" } else { "" };
    CommandOutcome::ok(format!(
        "outcome ledger{mode}: {}\nsubjects: {}",
        workspace.root().display(),
        subjects_obj.len()
    ))
}

pub(super) fn run_instruction_staleness(args: &OutcomeInstructionStalenessArgs) -> CommandOutcome {
    let target = expand_user(&args.target);
    let resolved = brigade_memory::fsio::resolve(&target);
    if !resolved.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", resolved.display()),
        );
    }
    match super::staleness::run_instruction_staleness_scan(&resolved, args.report, args.json) {
        Ok(code) => CommandOutcome {
            exit_code: code as u8,
            stdout: None,
            stderr: None,
        },
        Err(err) => CommandOutcome::err(
            2,
            format!("error: instruction staleness scan failed (reason=\"{err}\")"),
        ),
    }
}
