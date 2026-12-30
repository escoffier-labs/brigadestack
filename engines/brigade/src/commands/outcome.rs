//! `brigade outcome` CLI wiring over `brigade-work::outcome`.
//!
//! Implemented subcommands: `list`, `status`, `doctor`, `capture`, `score`.
//! Remaining unported subcommands (`record`, `reconcile`, `repair`, etc.) stay
//! on the explicit `NotPorted` path (exit 3).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use brigade_work::clock::Timestamp;
use brigade_work::json::{Value, object};
use brigade_work::outcome::{
    AttributionSource, OutcomeRecord, append_records, load_records, load_status, validate_ledger,
};
use brigade_work::workspace::Workspace;
use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Map, Value as SerdeValue, json};

use crate::CommandOutcome;
use crate::commands::receipts::verify_payload;
use crate::commands::work_verify_lifecycle::{canonical_json_digest, file_sha256};
use crate::commands::{expand_user, json_pretty, not_ported_subcommand};

mod ops;
pub(crate) mod proposals;
pub(crate) mod staleness;
pub(crate) mod trial;
pub use ops::{
    OutcomeBackfillArgs, OutcomeBackfillCommand, OutcomeBackfillScorecardArgs, OutcomeDiffArgs,
    OutcomeExplainArgs, OutcomeForkArgs, OutcomeInstructionStalenessArgs, OutcomeLedgerArgs,
    OutcomeRankArgs, OutcomeRatchetArgs, OutcomeRebuildStatusArgs, OutcomeReconcileArgs,
    OutcomeRecordArgs, OutcomeRepairArgs,
};

#[derive(Debug, Args)]
pub struct OutcomeArgs {
    #[command(subcommand)]
    pub command: OutcomeCommand,
}

#[derive(Debug, Subcommand)]
pub enum OutcomeCommand {
    /// List verified outcome records from `memory/outcome/records.jsonl`.
    List(OutcomeListArgs),
    /// Show the outcome ledger status and persisted artifact status map.
    Status(OutcomeStatusArgs),
    /// Verify receipt digests, outcome ledger chain, and status projection drift.
    Doctor(OutcomeDoctorArgs),
    /// Capture an outcome record from a verify or run receipt.
    Capture(OutcomeCaptureArgs),
    /// Score artifacts from recorded outcome evidence.
    Score(OutcomeScoreArgs),
    /// Record an explicit (non-verify) outcome signal for an artifact.
    Record(OutcomeRecordArgs),
    /// Show the per-signal trail behind an artifact's score.
    Explain(OutcomeExplainArgs),
    /// Rebuild status.json from decision receipts and report any drift.
    #[command(name = "rebuild-status")]
    RebuildStatus(OutcomeRebuildStatusArgs),
    /// Print the last advisory outcome ratchet report (read-only).
    Ratchet(OutcomeRatchetArgs),
    /// Rank learned skills by verified outcome, most-proven first.
    Rank(OutcomeRankArgs),
    /// Apply verified promote/rollback decisions (dry-run by default).
    Reconcile(OutcomeReconcileArgs),
    /// Quarantine a broken completed outcome ledger and re-chain from the last valid record.
    Repair(OutcomeRepairArgs),
    /// Project what the ratchet would decide under a hypothetical config (read-only).
    Fork(OutcomeForkArgs),
    /// Compare two outcome fork projections.
    Diff(OutcomeDiffArgs),
    /// Read-only verify-receipt scorecard audits.
    Backfill(OutcomeBackfillArgs),
    /// Show the CI promotion ledger on main.
    Ledger(OutcomeLedgerArgs),
    /// Scan instruction files for stale names and size.
    #[command(name = "instruction-staleness")]
    InstructionStaleness(OutcomeInstructionStalenessArgs),
    /// Unported `outcome` subcommands (explicit exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct OutcomeListArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Limit to a single artifact id.
    #[arg(long)]
    pub artifact: Option<String>,
    /// Maximum number of records to show (most recent last).
    #[arg(long)]
    pub limit: Option<usize>,
    /// Emit machine-readable JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OutcomeStatusArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Emit machine-readable JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OutcomeDoctorArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Emit machine-readable JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ArtifactKind {
    Skill,
    Card,
}

impl ArtifactKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Skill => "skill",
            Self::Card => "card",
        }
    }
}

#[derive(Debug, Args)]
pub struct OutcomeCaptureArgs {
    /// Skill name or card slug (pass `auto` for not-yet-ported automatic capture).
    pub artifact_id: String,
    /// Artifact kind (`skill` or `card`).
    #[arg(long, value_enum, default_value_t = ArtifactKind::Skill)]
    pub kind: ArtifactKind,
    /// Task identifier for the record (defaults to the receipt id).
    #[arg(long)]
    pub task_id: Option<String>,
    /// Verify run id under `.brigade/work/verify-runs/`.
    #[arg(long)]
    pub run_id: Option<String>,
    /// Run receipt id under `.brigade/runs/`.
    #[arg(long)]
    pub run_receipt: Option<String>,
    /// Repo or workspace to inspect and append to.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Emit machine-readable JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OutcomeScoreArgs {
    /// Optional artifact id to score (omit to score all recorded artifacts).
    pub artifact_id: Option<String>,
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Emit machine-readable JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

pub fn dispatch(args: &OutcomeArgs) -> CommandOutcome {
    match &args.command {
        OutcomeCommand::List(a) => run_list(a),
        OutcomeCommand::Status(a) => run_status(a),
        OutcomeCommand::Doctor(a) => run_doctor(a),
        OutcomeCommand::Capture(a) => run_capture(a),
        OutcomeCommand::Score(a) => run_score(a),
        OutcomeCommand::Record(a) => ops::run_record(a),
        OutcomeCommand::Explain(a) => ops::run_explain(a),
        OutcomeCommand::RebuildStatus(a) => ops::run_rebuild_status(a),
        OutcomeCommand::Ratchet(a) => ops::run_ratchet(a),
        OutcomeCommand::Rank(a) => ops::run_rank(a),
        OutcomeCommand::Reconcile(a) => ops::run_reconcile(a),
        OutcomeCommand::Repair(a) => ops::run_repair(a),
        OutcomeCommand::Fork(a) => ops::run_fork(a),
        OutcomeCommand::Diff(a) => ops::run_diff(a),
        OutcomeCommand::Backfill(a) => match &a.command {
            OutcomeBackfillCommand::Scorecard(s) => ops::run_backfill_scorecard(s),
        },
        OutcomeCommand::Ledger(a) => ops::run_ledger(a),
        OutcomeCommand::InstructionStaleness(a) => ops::run_instruction_staleness(a),
        OutcomeCommand::Unported(rest) => not_ported_subcommand("outcome", rest),
    }
}

fn open_workspace(target: &Path) -> Result<Workspace, CommandOutcome> {
    Workspace::open(expand_user(target))
        .map_err(|err| CommandOutcome::err(2, format!("error: {}", err.message)))
}

fn run_list(args: &OutcomeListArgs) -> CommandOutcome {
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(out) => return out,
    };
    let mut records = load_records(&workspace);
    if let Some(artifact) = &args.artifact {
        records.retain(|r| &r.artifact_id == artifact);
    }
    let total = records.len();
    if let Some(limit) = args.limit {
        if records.len() > limit {
            let start = records.len() - limit;
            records = records.split_off(start);
        }
    }
    let (last_digest, chain_error) = match validate_ledger(&workspace) {
        Ok(digest) => (digest, None),
        Err(err) => (None, Some(err.message)),
    };
    let exit_code = if chain_error.is_none() { 0 } else { 1 };

    if args.json {
        let rows: Vec<Value> = records.iter().map(|r| Value::Object(r.to_row())).collect();
        let payload = object([
            ("target", Value::str(workspace.root().display().to_string())),
            (
                "records_path",
                Value::str(workspace.outcome_records_path().display().to_string()),
            ),
            ("count", Value::int(rows.len() as i64)),
            ("total_count", Value::int(total as i64)),
            ("records", Value::Array(rows)),
            ("last_digest", last_digest.into()),
            ("chain_error", chain_error.into()),
        ]);
        return CommandOutcome {
            exit_code,
            stdout: Some(payload.to_pretty()),
            stderr: None,
        };
    }

    let mut lines = vec![
        format!("outcome records: {}", workspace.root().display()),
        format!(
            "records_path: {}",
            workspace.outcome_records_path().display()
        ),
        format!("count: {} (total: {total})", records.len()),
    ];
    if let Some(err) = chain_error {
        lines.push(format!("chain_error: {err}"));
    }
    if records.is_empty() {
        lines.push("records: none".to_string());
    } else {
        for rec in &records {
            let sign = if rec.signal_value > 0 {
                format!("+{}", rec.signal_value)
            } else {
                rec.signal_value.to_string()
            };
            lines.push(format!(
                "- {} [{}] {} signal={} source={} task={}",
                rec.ts, rec.artifact_kind, rec.artifact_id, sign, rec.source, rec.task_id
            ));
        }
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}

fn run_status(args: &OutcomeStatusArgs) -> CommandOutcome {
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(out) => return out,
    };
    let records = load_records(&workspace);
    let artifacts = load_status(&workspace);
    let (last_digest, chain_error) = match validate_ledger(&workspace) {
        Ok(digest) => (digest, None),
        Err(err) => (None, Some(err.message)),
    };
    let chain_valid = chain_error.is_none();
    let exit_code = if chain_valid { 0 } else { 1 };

    if args.json {
        let payload = object([
            ("target", Value::str(workspace.root().display().to_string())),
            (
                "records_path",
                Value::str(workspace.outcome_records_path().display().to_string()),
            ),
            (
                "status_path",
                Value::str(workspace.outcome_status_path().display().to_string()),
            ),
            ("record_count", Value::int(records.len() as i64)),
            ("status_artifact_count", Value::int(artifacts.len() as i64)),
            ("artifacts", Value::Object(artifacts)),
            ("chain_valid", Value::Bool(chain_valid)),
            ("last_digest", last_digest.into()),
            ("chain_error", chain_error.into()),
        ]);
        return CommandOutcome {
            exit_code,
            stdout: Some(payload.to_pretty()),
            stderr: None,
        };
    }

    let mut lines = vec![
        format!("outcome status: {}", workspace.root().display()),
        format!(
            "records_path: {}",
            workspace.outcome_records_path().display()
        ),
        format!("record_count: {}", records.len()),
        format!("status_artifacts: {}", artifacts.len()),
        format!("chain: {}", if chain_valid { "ok" } else { "error" }),
    ];
    if let Some(digest) = last_digest {
        lines.push(format!("last_digest: {digest}"));
    }
    if let Some(err) = chain_error {
        lines.push(format!("chain_error: {err}"));
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}

// ---------------------------------------------------------------------------
// `brigade outcome doctor`
// ---------------------------------------------------------------------------

fn diagnose_completed_ledger(root: &Path) -> SerdeValue {
    let path = root.join("memory").join("outcome").join("records.jsonl");
    let path_str = path.display().to_string();
    if !path.exists() {
        return json!({
            "status": "ok",
            "path": path_str,
        });
    }
    let raw = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) => {
            return json!({
                "status": "corrupt",
                "path": path_str,
                "kind": "unreadable",
                "line_no": 1,
                "expected_prev": SerdeValue::Null,
                "actual_prev": SerdeValue::Null,
                "suspected_cause": format!("outcome ledger unreadable: {err}"),
                "invalid_segment_start": 1,
                "invalid_segment_end": 1,
                "repair_command": "brigade outcome repair",
                "repair_requires_operator_confirm": true,
            });
        }
    };

    let raw_lines: Vec<&str> = raw.split('\n').collect();
    let line_count = if raw.ends_with('\n') {
        raw_lines.len().saturating_sub(1)
    } else {
        raw_lines.len()
    };
    let lines = &raw_lines[..line_count];

    let mut prev_digest: Option<String> = None;
    for (idx, line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let is_last = line_no == lines.len();
        if line.trim().is_empty() {
            return json!({
                "status": "corrupt",
                "path": path_str,
                "kind": "empty_line",
                "line_no": line_no,
                "expected_prev": prev_digest,
                "actual_prev": SerdeValue::Null,
                "suspected_cause": format!("blank line at line {line_no}"),
                "invalid_segment_start": line_no,
                "invalid_segment_end": lines.len(),
                "repair_command": "brigade outcome repair",
                "repair_requires_operator_confirm": true,
            });
        }
        let parsed: SerdeValue = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => {
                let kind = if is_last && !raw.ends_with('\n') {
                    "incomplete_trailing"
                } else {
                    "invalid_json"
                };
                let cause = if kind == "incomplete_trailing" {
                    "interrupted write left a truncated trailing line"
                } else {
                    "invalid JSON in ledger line"
                };
                return json!({
                    "status": "corrupt",
                    "path": path_str,
                    "kind": kind,
                    "line_no": line_no,
                    "expected_prev": prev_digest,
                    "actual_prev": SerdeValue::Null,
                    "suspected_cause": cause,
                    "invalid_segment_start": line_no,
                    "invalid_segment_end": lines.len(),
                    "repair_command": "brigade outcome repair",
                    "repair_requires_operator_confirm": true,
                });
            }
        };
        let Some(row) = parsed.as_object() else {
            return json!({
                "status": "corrupt",
                "path": path_str,
                "kind": "invalid_json",
                "line_no": line_no,
                "expected_prev": prev_digest,
                "actual_prev": SerdeValue::Null,
                "suspected_cause": "ledger line is not a JSON object",
                "invalid_segment_start": line_no,
                "invalid_segment_end": lines.len(),
                "repair_command": "brigade outcome repair",
                "repair_requires_operator_confirm": true,
            });
        };

        let recorded_digest = row.get("digest").and_then(SerdeValue::as_str);
        let recorded_prev = row.get("prev_digest");

        if recorded_digest.is_some() || recorded_prev.is_some() {
            let actual_prev = match recorded_prev {
                Some(SerdeValue::String(s)) => Some(s.clone()),
                _ => None,
            };
            let prev_ok = match (&prev_digest, recorded_prev) {
                (None, Some(SerdeValue::Null)) => true,
                (Some(exp), Some(SerdeValue::String(act))) => exp == act,
                _ => false,
            };
            if !prev_ok {
                return json!({
                    "status": "corrupt",
                    "path": path_str,
                    "kind": "digest_chain_break",
                    "line_no": line_no,
                    "expected_prev": prev_digest,
                    "actual_prev": actual_prev,
                    "suspected_cause": format!("prev_digest mismatch at line {line_no}"),
                    "invalid_segment_start": line_no,
                    "invalid_segment_end": lines.len(),
                    "repair_command": "brigade outcome repair",
                    "repair_requires_operator_confirm": true,
                });
            }
            let recomputed = canonical_json_digest(row, &["digest"]);
            if recorded_digest != Some(recomputed.as_str()) {
                return json!({
                    "status": "corrupt",
                    "path": path_str,
                    "kind": "digest_mismatch",
                    "line_no": line_no,
                    "expected_prev": prev_digest,
                    "actual_prev": actual_prev,
                    "suspected_cause": format!("digest mismatch at line {line_no}"),
                    "invalid_segment_start": line_no,
                    "invalid_segment_end": lines.len(),
                    "repair_command": "brigade outcome repair",
                    "repair_requires_operator_confirm": true,
                });
            }
            prev_digest = recorded_digest.map(str::to_string);
        }
    }

    json!({
        "status": "ok",
        "path": path_str,
    })
}

fn projection_report(root: &Path) -> SerdeValue {
    let status_path = root.join("memory").join("outcome").join("status.json");
    let decisions_dir = root.join("memory").join("outcome").join("decisions");

    let (status_valid, persisted): (bool, BTreeMap<String, Map<String, SerdeValue>>) =
        if !status_path.is_file() {
            (true, BTreeMap::new())
        } else {
            match fs::read_to_string(&status_path)
                .ok()
                .and_then(|raw| serde_json::from_str::<SerdeValue>(&raw).ok())
            {
                Some(SerdeValue::Object(obj)) => match obj.get("artifacts") {
                    Some(SerdeValue::Object(artifacts)) => {
                        let mut valid = true;
                        let mut map = BTreeMap::new();
                        for (k, v) in artifacts {
                            if let SerdeValue::Object(entry) = v {
                                map.insert(k.clone(), entry.clone());
                            } else {
                                valid = false;
                                break;
                            }
                        }
                        if valid {
                            (true, map)
                        } else {
                            (false, BTreeMap::new())
                        }
                    }
                    _ => (false, BTreeMap::new()),
                },
                _ => (false, BTreeMap::new()),
            }
        };

    struct StatusTransition {
        created_at: String,
        artifact_id: String,
        new_status: String,
        route_policy: Option<Map<String, SerdeValue>>,
    }

    let mut transitions: Vec<StatusTransition> = Vec::new();
    let mut skipped_names: Vec<String> = Vec::new();

    if decisions_dir.is_dir() {
        let mut entries: Vec<PathBuf> = fs::read_dir(&decisions_dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json") && p.is_file())
            .collect();
        entries.sort();

        for path in entries {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let parsed = fs::read_to_string(&path)
                .ok()
                .and_then(|raw| serde_json::from_str::<SerdeValue>(&raw).ok());
            let Some(SerdeValue::Object(obj)) = parsed else {
                skipped_names.push(name);
                continue;
            };
            let artifact_id = obj
                .get("artifact_id")
                .and_then(SerdeValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let new_status = obj
                .get("new_status")
                .and_then(SerdeValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let created_at = obj
                .get("created_at")
                .and_then(SerdeValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && Timestamp::parse_iso(s).is_some());
            let route_policy = match obj.get("route_policy") {
                None | Some(SerdeValue::Null) => Ok(None),
                Some(SerdeValue::Object(rp)) => Ok(Some(rp.clone())),
                _ => Err(()),
            };

            match (artifact_id, new_status, created_at, route_policy) {
                (Some(aid), Some(ns), Some(ts), Ok(rp)) => {
                    transitions.push(StatusTransition {
                        created_at: ts.to_string(),
                        artifact_id: aid.to_string(),
                        new_status: ns.to_string(),
                        route_policy: rp,
                    });
                }
                _ => skipped_names.push(name),
            }
        }
    }

    transitions.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then_with(|| a.artifact_id.cmp(&b.artifact_id))
    });
    let mut rebuilt: BTreeMap<String, Map<String, SerdeValue>> = BTreeMap::new();
    for tr in transitions {
        let mut entry = Map::new();
        entry.insert("status".into(), SerdeValue::String(tr.new_status));
        entry.insert("last_action_ts".into(), SerdeValue::String(tr.created_at));
        if let Some(rp) = tr.route_policy {
            entry.insert("route_policy".into(), SerdeValue::Object(rp));
        }
        rebuilt.insert(tr.artifact_id, entry);
    }

    let legacy = status_valid && rebuilt.is_empty() && !persisted.is_empty();
    let mut drift: Vec<SerdeValue> = Vec::new();
    if status_valid && !legacy {
        let keys: BTreeSet<&String> = rebuilt.keys().chain(persisted.keys()).collect();
        for key in keys {
            match (rebuilt.get(key), persisted.get(key)) {
                (None, Some(pers)) => {
                    drift.push(json!({
                        "artifact_id": key,
                        "kind": "only-in-status",
                        "rebuilt": SerdeValue::Null,
                        "persisted": SerdeValue::Object(pers.clone()),
                    }));
                }
                (Some(reb), None) => {
                    drift.push(json!({
                        "artifact_id": key,
                        "kind": "missing-from-status",
                        "rebuilt": SerdeValue::Object(reb.clone()),
                        "persisted": SerdeValue::Null,
                    }));
                }
                (Some(reb), Some(pers)) => {
                    let fields_match = ["status", "last_action_ts", "route_policy"]
                        .iter()
                        .all(|f| reb.get(*f) == pers.get(*f));
                    if !fields_match {
                        drift.push(json!({
                            "artifact_id": key,
                            "kind": "mismatch",
                            "rebuilt": SerdeValue::Object(reb.clone()),
                            "persisted": SerdeValue::Object(pers.clone()),
                        }));
                    }
                }
                (None, None) => {}
            }
        }
    }

    let skipped_total = skipped_names.len();
    skipped_names.sort();
    skipped_names.truncate(10);

    json!({
        "reproducible": status_valid && (legacy || drift.is_empty()),
        "legacy": legacy,
        "status_valid": status_valid,
        "rebuilt_count": rebuilt.len(),
        "persisted_count": persisted.len(),
        "drift_count": drift.len(),
        "drift": drift,
        "skipped_receipts": skipped_total,
        "skipped_receipt_names": skipped_names,
    })
}

fn run_doctor(args: &OutcomeDoctorArgs) -> CommandOutcome {
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(out) => return out,
    };
    let root = workspace.root();
    let verify_report = verify_payload(root);
    let ledger = diagnose_completed_ledger(root);
    let projection = projection_report(root);

    let mut payload = verify_report.to_json_map();
    payload.insert("completed_ledger".into(), ledger.clone());
    payload.insert("status_projection".into(), projection.clone());

    if args.json {
        return CommandOutcome::ok(json_pretty(&SerdeValue::Object(payload)));
    }

    let mut lines = vec![
        format!("outcome doctor: {}", root.display()),
        format!("summary: {}", verify_report.summary.detail()),
    ];
    for item in &verify_report.artifacts {
        let status = item
            .get("status")
            .and_then(SerdeValue::as_str)
            .unwrap_or("");
        if status != "OK" && status != "SIGNED-OK" {
            let id = item
                .get("artifact_id")
                .and_then(SerdeValue::as_str)
                .unwrap_or("");
            let check = item.get("check").and_then(SerdeValue::as_str).unwrap_or("");
            let detail = item
                .get("detail")
                .and_then(SerdeValue::as_str)
                .unwrap_or("");
            lines.push(format!("- {status} {id} [{check}] {detail}"));
        }
    }

    if ledger.get("status").and_then(SerdeValue::as_str) == Some("corrupt") {
        let kind = ledger
            .get("kind")
            .and_then(SerdeValue::as_str)
            .unwrap_or("corrupt");
        let line_no = ledger
            .get("line_no")
            .and_then(SerdeValue::as_u64)
            .unwrap_or(0);
        let cause = ledger
            .get("suspected_cause")
            .and_then(SerdeValue::as_str)
            .unwrap_or("");
        lines.push(format!(
            "completed ledger: CORRUPT ({kind}) at line {line_no}: {cause}"
        ));
        lines.push("  repair: brigade outcome repair (requires operator confirmation)".to_string());
    } else {
        lines.push("completed ledger: ok".to_string());
    }

    let status_valid = projection
        .get("status_valid")
        .and_then(SerdeValue::as_bool)
        .unwrap_or(false);
    let legacy = projection
        .get("legacy")
        .and_then(SerdeValue::as_bool)
        .unwrap_or(false);
    let drift_count = projection
        .get("drift_count")
        .and_then(SerdeValue::as_u64)
        .unwrap_or(0);
    let skipped = projection
        .get("skipped_receipts")
        .and_then(SerdeValue::as_u64)
        .unwrap_or(0);

    if !status_valid {
        lines.push("status projection: CORRUPT status.json".to_string());
    } else if legacy {
        lines.push(
            "status projection: legacy (no decision receipts; status.json is authoritative)"
                .to_string(),
        );
    } else if drift_count > 0 {
        lines.push(format!(
            "status projection: DRIFT ({drift_count} artifact(s) differ from decision receipts)"
        ));
    } else {
        lines.push("status projection: ok".to_string());
    }
    if skipped > 0 {
        lines.push(format!(
            "status projection warning: {skipped} decision receipt(s) skipped"
        ));
    }

    CommandOutcome::ok(lines.join("\n"))
}

// ---------------------------------------------------------------------------
// `brigade outcome score`
// ---------------------------------------------------------------------------

struct ArtifactScore {
    artifact_id: String,
    helped: usize,
    hurt: usize,
    observed_hurt: usize,
    neutral: usize,
    score: f64,
    last_signal_ts: Option<String>,
}

impl ArtifactScore {
    fn to_json(&self) -> SerdeValue {
        json!({
            "artifact_id": self.artifact_id,
            "helped": self.helped,
            "hurt": self.hurt,
            "observed_hurt": self.observed_hurt,
            "neutral": self.neutral,
            "score": self.score,
            "last_signal_ts": self.last_signal_ts,
        })
    }
}

fn wilson_lower_bound(helped: usize, total: usize) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let z = 1.96_f64;
    let n = total as f64;
    let p = helped as f64 / n;
    let z2 = z * z;
    let denom = 1.0 + z2 / n;
    let center = p + z2 / (2.0 * n);
    let margin = z * ((p * (1.0 - p) + z2 / (4.0 * n)) / n).sqrt();
    let lower = ((center - margin) / denom).max(0.0);
    (lower * 10_000.0).round() / 10_000.0
}

fn load_canonical_evidence_map(root: &Path) -> BTreeMap<String, String> {
    let path = root
        .join("memory")
        .join("outcome")
        .join("evidence-canonical.json");
    let Ok(raw) = fs::read_to_string(&path) else {
        return BTreeMap::new();
    };
    let Ok(SerdeValue::Object(obj)) = serde_json::from_str::<SerdeValue>(&raw) else {
        return BTreeMap::new();
    };
    let Some(SerdeValue::Object(aliases)) = obj.get("aliases") else {
        return BTreeMap::new();
    };
    aliases
        .iter()
        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
        .collect()
}

fn canonicalize_evidence_ref(record: &OutcomeRecord, aliases: &BTreeMap<String, String>) -> String {
    if record.evidence_ref.is_empty() {
        return String::new();
    }
    if let Some(mapped) = aliases.get(&record.evidence_ref) {
        return mapped.clone();
    }
    record.evidence_ref.clone()
}

fn score_records(
    records: &[OutcomeRecord],
    aliases: &BTreeMap<String, String>,
) -> Vec<ArtifactScore> {
    // Deduplicate keyed records on (artifact_id, source, canonical_evidence_ref, task_id),
    // preferring caller_typed over session_observed (matching Python `outcome.score_records`).
    let mut keyed: BTreeMap<(String, String, String, String), &OutcomeRecord> = BTreeMap::new();
    let mut unkeyed: Vec<&OutcomeRecord> = Vec::new();

    for rec in records {
        let ev = canonicalize_evidence_ref(rec, aliases);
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
                let existing_is_caller =
                    existing.attribution_source == AttributionSource::CallerTyped;
                let new_is_caller = rec.attribution_source == AttributionSource::CallerTyped;
                if new_is_caller && !existing_is_caller {
                    keyed.insert(key, rec);
                }
            }
        }
    }

    let mut grouped: BTreeMap<String, Vec<&OutcomeRecord>> = BTreeMap::new();
    for rec in keyed.into_values().chain(unkeyed) {
        grouped
            .entry(rec.artifact_id.clone())
            .or_default()
            .push(rec);
    }

    let mut out = Vec::with_capacity(grouped.len());
    for (artifact_id, recs) in grouped {
        let mut helped = 0usize;
        let mut hurt = 0usize;
        let mut observed_hurt = 0usize;
        let mut neutral = 0usize;
        let mut last_ts: Option<String> = None;

        for rec in recs {
            if !rec.ts.is_empty() && last_ts.as_deref().is_none_or(|prev| rec.ts.as_str() > prev) {
                last_ts = Some(rec.ts.clone());
            }
            // session_observed attribution is forgeable: it may lower a rank, never raise it.
            match rec.signal_value {
                v if v > 0 => {
                    if rec.attribution_source != AttributionSource::SessionObserved {
                        helped += 1;
                    }
                }
                v if v < 0 => {
                    hurt += 1;
                    if rec.attribution_source == AttributionSource::SessionObserved {
                        observed_hurt += 1;
                    }
                }
                _ => neutral += 1,
            }
        }
        let score = wilson_lower_bound(helped, helped + hurt);
        out.push(ArtifactScore {
            artifact_id,
            helped,
            hurt,
            observed_hurt,
            neutral,
            score,
            last_signal_ts: last_ts,
        });
    }
    out
}

fn run_score(args: &OutcomeScoreArgs) -> CommandOutcome {
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(out) => return out,
    };
    let mut records = load_records(&workspace);
    if let Some(ref filter) = args.artifact_id {
        records.retain(|r| &r.artifact_id == filter);
    }
    let aliases = load_canonical_evidence_map(workspace.root());
    let scores = score_records(&records, &aliases);

    if args.json {
        let payload = json!({
            "target": workspace.root().display().to_string(),
            "scores": scores.iter().map(ArtifactScore::to_json).collect::<Vec<_>>(),
        });
        return CommandOutcome::ok(json_pretty(&payload));
    }

    let mut lines = vec![format!("outcome score: {}", workspace.root().display())];
    if scores.is_empty() {
        lines.push("no outcome records".to_string());
    } else {
        for s in &scores {
            let obs = if s.observed_hurt > 0 {
                format!(" observed_hurt={}", s.observed_hurt)
            } else {
                String::new()
            };
            lines.push(format!(
                "- {}: score={:.4} helped={} hurt={}{obs} neutral={}",
                s.artifact_id, s.score, s.helped, s.hurt, s.neutral
            ));
        }
    }
    CommandOutcome::ok(lines.join("\n"))
}

// ---------------------------------------------------------------------------
// `brigade outcome capture`
// ---------------------------------------------------------------------------

fn validate_artifact_id(artifact_id: &str) -> Result<(), String> {
    if artifact_id.trim().is_empty() {
        return Err("error: artifact_id must not be empty".to_string());
    }
    for ch in artifact_id.chars() {
        if ch.is_control()
            || matches!(
                ch,
                '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
            )
        {
            return Err(format!(
                "error: artifact_id contains disallowed control or format character: {artifact_id:?}"
            ));
        }
    }
    Ok(())
}

fn safe_receipt_id(id: &str, flag: &str) -> Result<(), String> {
    if id.is_empty()
        || id == "."
        || id == ".."
        || id.contains('/')
        || id.contains('\\')
        || id.contains("..")
    {
        return Err(format!("error: invalid {flag} value: {id:?}"));
    }
    Ok(())
}

fn resolve_artifact_file(root: &Path, kind: ArtifactKind, artifact_id: &str) -> Option<PathBuf> {
    match kind {
        ArtifactKind::Skill => {
            let candidates = [
                root.join(".claude")
                    .join("skills")
                    .join(artifact_id)
                    .join("SKILL.md"),
                root.join(".codex")
                    .join("skills")
                    .join(artifact_id)
                    .join("SKILL.md"),
                root.join(".brigade")
                    .join("skills")
                    .join(artifact_id)
                    .join("SKILL.md"),
                root.join("skills").join(artifact_id).join("SKILL.md"),
            ];
            candidates.into_iter().find(|p| p.is_file())
        }
        ArtifactKind::Card => {
            let card = root
                .join("memory")
                .join("cards")
                .join(format!("{artifact_id}.md"));
            card.is_file().then_some(card)
        }
    }
}

fn latest_receipt_path(dir: &Path, filename: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    let mut items: Vec<(String, String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let child = entry.path();
        if !child.is_dir() {
            continue;
        }
        let path = child.join(filename);
        if !path.is_file() {
            continue;
        }
        let dir_name = child
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(SerdeValue::Object(obj)) = serde_json::from_str::<SerdeValue>(&raw) else {
            continue;
        };
        let sort_key = obj
            .get("started_at")
            .and_then(SerdeValue::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| dir_name.clone());
        items.push((sort_key, dir_name, path));
    }
    items.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    items.pop().map(|(_, _, p)| p)
}

fn signal_from_status(source: &str, status: &str) -> i64 {
    match source {
        "verify" => match status {
            "completed" => 1,
            "failed" | "timed_out" => -1,
            _ => 0,
        },
        "run" => match status {
            "ok" => 1,
            "error" | "failed" | "incomplete" => -1,
            _ => 0,
        },
        _ => 0,
    }
}

fn canonical_verify_receipt_path(
    root: &Path,
    initial_path: &Path,
    initial_payload: &Map<String, SerdeValue>,
) -> PathBuf {
    let verify_root = root.join(".brigade").join("work").join("verify-runs");
    let mut current_path = initial_path.to_path_buf();
    let mut current_payload = initial_payload.clone();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    loop {
        let Some(reused) = current_payload
            .get("reused_from")
            .and_then(SerdeValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return current_path;
        };
        if !seen.insert(reused.to_string()) || safe_receipt_id(reused, "reused_from").is_err() {
            return current_path;
        }
        let next_path = verify_root.join(reused).join("receipt.json");
        let Ok(raw) = fs::read_to_string(&next_path) else {
            return next_path;
        };
        let Ok(SerdeValue::Object(next_payload)) = serde_json::from_str::<SerdeValue>(&raw) else {
            return next_path;
        };
        current_path = next_path;
        current_payload = next_payload;
    }
}

fn format_evidence_ref(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .map(|rel| rel.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|_| path.display().to_string())
}

fn run_capture(args: &OutcomeCaptureArgs) -> CommandOutcome {
    if args.artifact_id == "auto" {
        if !matches!(args.kind, ArtifactKind::Skill) || args.run_receipt.is_some() {
            return CommandOutcome::err(
                1,
                "error: capture auto resolves skills for a verify run; drop --kind card and --run-receipt",
            );
        }
        let workspace = match open_workspace(&args.target) {
            Ok(ws) => ws,
            Err(out) => return out,
        };
        let plan = match crate::commands::work_verify_run::capture::resolve_capture_plan(
            workspace.root(),
            Some("auto"),
            crate::commands::work_verify_run::capture::CaptureKind::Skill,
        ) {
            Ok(Some(plan)) => plan,
            Ok(None) => {
                return CommandOutcome::err(1, "error: capture auto resolved no artifacts");
            }
            Err(err) => return CommandOutcome::err(1, format!("error: {err}")),
        };
        let attr_source = if plan.observed {
            AttributionSource::SessionObserved
        } else {
            AttributionSource::CallerTyped
        };
        let mut stdout_parts = Vec::new();
        let mut json_records: Vec<Value> = Vec::new();
        let mut stderr_parts = plan.stderr_notes;
        let mut exit_code = 0u8;
        for artifact_id in &plan.artifact_ids {
            let single = OutcomeCaptureArgs {
                artifact_id: artifact_id.clone(),
                target: args.target.clone(),
                kind: ArtifactKind::Skill,
                run_id: Some(args.run_id.clone().unwrap_or_else(|| "latest".to_string())),
                run_receipt: None,
                task_id: args.task_id.clone(),
                json: args.json,
            };
            let res = run_capture_with_attribution(&single, attr_source);
            if let Some(out) = res.stdout {
                if !out.is_empty() {
                    if args.json && plan.artifact_ids.len() > 1 {
                        if let Ok(parsed) = brigade_work::json::parse(&out) {
                            if let Some(rec) = parsed.get("record").cloned() {
                                json_records.push(rec);
                            }
                        }
                    } else {
                        stdout_parts.push(out);
                    }
                }
            }
            if let Some(err) = res.stderr {
                if !err.is_empty() {
                    stderr_parts.push(err);
                }
            }
            if res.exit_code != 0 && exit_code == 0 {
                exit_code = res.exit_code;
            }
        }
        let stdout = if args.json && plan.artifact_ids.len() > 1 && !json_records.is_empty() {
            let combined = object([
                ("target", Value::str(workspace.root().display().to_string())),
                ("records", Value::Array(json_records)),
            ]);
            Some(combined.to_pretty())
        } else {
            (!stdout_parts.is_empty()).then(|| stdout_parts.join("\n"))
        };
        return CommandOutcome {
            exit_code,
            stdout,
            stderr: (!stderr_parts.is_empty()).then(|| stderr_parts.join("\n")),
        };
    }
    run_capture_with_attribution(args, AttributionSource::CallerTyped)
}

fn run_capture_with_attribution(
    args: &OutcomeCaptureArgs,
    attribution_source: AttributionSource,
) -> CommandOutcome {
    if let Err(err) = validate_artifact_id(&args.artifact_id) {
        return CommandOutcome::err(1, err);
    }
    if args.run_id.is_some() && args.run_receipt.is_some() {
        return CommandOutcome::err(1, "error: pass either --run-id or --run-receipt, not both");
    }

    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(out) => return out,
    };
    let root = workspace.root();

    let (source, receipt_path) = if let Some(ref run_receipt) = args.run_receipt {
        let path = if run_receipt == "latest" {
            let runs_dir = root.join(".brigade").join("runs");
            let Some(p) = latest_receipt_path(&runs_dir, "run.json") else {
                return CommandOutcome::err(
                    1,
                    format!("error: no run receipts found under {}", runs_dir.display()),
                );
            };
            p
        } else {
            if let Err(err) = safe_receipt_id(run_receipt, "--run-receipt") {
                return CommandOutcome::err(1, err);
            }
            let p = root
                .join(".brigade")
                .join("runs")
                .join(run_receipt)
                .join("run.json");
            if !p.is_file() {
                return CommandOutcome::err(
                    1,
                    format!("error: run receipt not found: {}", p.display()),
                );
            }
            p
        };
        ("run", path)
    } else if let Some(ref run_id) = args.run_id {
        let path = if run_id == "latest" {
            let verify_dir = root.join(".brigade").join("work").join("verify-runs");
            let Some(p) = latest_receipt_path(&verify_dir, "receipt.json") else {
                return CommandOutcome::err(
                    1,
                    format!(
                        "error: no verify receipts found under {}",
                        verify_dir.display()
                    ),
                );
            };
            p
        } else {
            if let Err(err) = safe_receipt_id(run_id, "--run-id") {
                return CommandOutcome::err(1, err);
            }
            let p = root
                .join(".brigade")
                .join("work")
                .join("verify-runs")
                .join(run_id)
                .join("receipt.json");
            if !p.is_file() {
                return CommandOutcome::err(
                    1,
                    format!("error: verify receipt not found: {}", p.display()),
                );
            }
            p
        };
        ("verify", path)
    } else {
        let verify_dir = root.join(".brigade").join("work").join("verify-runs");
        let Some(path) = latest_receipt_path(&verify_dir, "receipt.json") else {
            return CommandOutcome::err(
                1,
                format!(
                    "error: no verify receipts found under {}",
                    verify_dir.display()
                ),
            );
        };
        ("verify", path)
    };

    let raw = match fs::read_to_string(&receipt_path) {
        Ok(text) => text,
        Err(err) => {
            return CommandOutcome::err(
                1,
                format!(
                    "error: could not read receipt {}: {err}",
                    receipt_path.display()
                ),
            );
        }
    };
    let parsed: SerdeValue = match serde_json::from_str(&raw) {
        Ok(val) => val,
        Err(err) => {
            return CommandOutcome::err(
                1,
                format!(
                    "error: receipt is not valid JSON ({}): {err}",
                    receipt_path.display()
                ),
            );
        }
    };
    let Some(payload) = parsed.as_object() else {
        return CommandOutcome::err(
            1,
            format!(
                "error: receipt JSON is not an object: {}",
                receipt_path.display()
            ),
        );
    };

    let raw_status = payload
        .get("status")
        .and_then(SerdeValue::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown");
    let status = if source == "run" {
        if payload.get("dry_run").and_then(SerdeValue::as_bool) == Some(true) {
            "dry-run"
        } else if payload.get("read_only").and_then(SerdeValue::as_bool) == Some(true) {
            "read-only"
        } else {
            raw_status
        }
    } else {
        raw_status
    };
    let signal_value = if source == "run"
        && !matches!(status, "dry-run" | "read-only")
        && payload.get("suspected_noop").and_then(SerdeValue::as_bool) == Some(true)
    {
        -1
    } else {
        signal_from_status(source, status)
    };
    let task_id = args
        .task_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_default();

    let own_ref = format_evidence_ref(root, &receipt_path);
    let (evidence_ref, reused_evidence_ref) = if source == "verify" {
        let canonical_path = canonical_verify_receipt_path(root, &receipt_path, payload);
        let canonical_ref = format_evidence_ref(root, &canonical_path);
        let reused = (own_ref != canonical_ref).then_some(own_ref);
        (canonical_ref, reused)
    } else {
        (own_ref, None)
    };

    let artifact_file = resolve_artifact_file(root, args.kind, &args.artifact_id);
    let mut warnings = Vec::new();
    if artifact_file.is_none() {
        warnings.push(format!(
            "warning: {} {:?} not found under {}; recording anyway",
            args.kind.as_str(),
            args.artifact_id,
            root.display()
        ));
    }
    let content_fingerprint = artifact_file
        .as_deref()
        .and_then(|p| file_sha256(p).ok())
        .map(|hex| format!("sha256:{hex}"));

    let ts = Timestamp::now().isoformat();
    let record = OutcomeRecord {
        ts,
        artifact_kind: args.kind.as_str().to_string(),
        artifact_id: args.artifact_id.clone(),
        task_id,
        signal_value,
        source: source.to_string(),
        evidence_ref,
        reused_evidence_ref,
        content_fingerprint,
        attribution_source,
        ..OutcomeRecord::default()
    };

    let digests = match append_records(&workspace, std::slice::from_ref(&record)) {
        Ok(digests) => digests,
        Err(err) => return CommandOutcome::err(1, format!("error: {}", err.message)),
    };
    let digest = digests.into_iter().next().unwrap_or_default();
    let mut row = record.to_row();
    row.insert("digest".into(), Value::str(digest.clone()));

    let stderr = (!warnings.is_empty()).then(|| warnings.join("\n"));

    if args.json {
        let out = object([
            ("target", Value::str(root.display().to_string())),
            ("record", Value::Object(row)),
        ]);
        return CommandOutcome {
            exit_code: 0,
            stdout: Some(out.to_pretty()),
            stderr,
        };
    }

    let sign = if signal_value > 0 {
        format!("+{signal_value}")
    } else {
        signal_value.to_string()
    };
    let text = format!(
        "captured outcome: [{}] {} signal={} source={} status={} digest={}",
        args.kind.as_str(),
        args.artifact_id,
        sign,
        source,
        status,
        &digest[..digest.len().min(12)]
    );
    CommandOutcome {
        exit_code: 0,
        stdout: Some(text),
        stderr,
    }
}
