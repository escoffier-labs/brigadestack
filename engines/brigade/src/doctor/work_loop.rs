//! Work mode, outcome loop and task ledger checks.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use brigade_memory::pytime::parse_timestamp_micros;
use brigade_work::brief::{BriefArgs, build_brief};
use brigade_work::ledger::{Ledger, resolve_readiness};
use brigade_work::outcome::load_records;
use brigade_work::workspace::Workspace;

use super::{check, plural};
use crate::commands::short_text;
use crate::commands::work_verify_push_gate_hook::py_repr;
use crate::hooks::doctor::DoctorCheck;
use crate::hooks::doctor::DoctorStatus::{Fail, Info, Ok as Pass, Warn};
use crate::work_mode::{
    MODE_OBSERVE, MODE_OFF, MODE_STRICT, canonical_mode, ignored_repo_rails_note,
    pre_push_hook_gated, rails_enabled, rails_record_path, resolve_mode, supported_config,
};

const OUTCOME_LEDGER_STALE_DAYS: i64 = 7;
const CAPTURE_HINT: &str = "with the Python CLI, run `brigade work verify run --target . --command \"<test>\" --capture auto`";
const MICROS_PER_DAY: i64 = 86_400_000_000;

/// `work_mode.doctor_checks`, without the observed-check recording probe.
pub(super) fn mode_checks(target: &Path) -> Vec<DoctorCheck> {
    let detail = match resolve_mode(target).as_str() {
        MODE_OFF => {
            "off: shared context stays on (brief, recall, Fleet Hub, Memory Handoffs for durable knowledge); checks can run directly, with optional manual receipts; `brigade work mode set strict` enables verification enforcement"
        }
        MODE_OBSERVE => {
            "observe: supported hooks record check observations. `brigade work verify run` creates a receipt"
        }
        _ => {
            "strict: checks route through `brigade work verify run` and the Stop gate wants a receipt"
        }
    };
    let mut checks = vec![check(Info, "work mode", detail)];

    let config = supported_config(target);
    let mode = config
        .as_ref()
        .and_then(|config| config.get("work")?.as_object()?.get("mode"));
    match mode {
        None => checks.push(check(
            Info,
            "work.mode",
            "unpinned; use `brigade work mode set strict` to pin it",
        )),
        Some(value) if value.as_str().and_then(canonical_mode).is_none() => checks.push(check(
            Warn,
            "work.mode",
            "invalid value ignored; using strict",
        )),
        Some(_) => {}
    }
    if let Some(note) = ignored_repo_rails_note(target) {
        checks.push(check(Warn, "work.rails", note));
    }

    let gated = pre_push_hook_gated(target);
    if rails_enabled(target) {
        let detail = if gated.is_none() {
            "on: content guard and pre-push publication checks run only when hooks/pre-push is installed; none was found here"
        } else {
            "on: content guard and pre-push publication checks run when Git is configured to use hooks/pre-push (not checked here)"
        };
        checks.push(check(Info, "safety rails", detail));
        return checks;
    }
    let record = rails_record_path().unwrap_or_default();
    let mut detail = format!(
        "off: your per-user record ({}) turns them off for this exact path; the pre-push hook does not scan for secrets, credentials, private hosts, or private paths; `brigade work rails on` restores it",
        record.display()
    );
    if gated == Some(false) {
        detail.push_str(
            "; the installed hooks/pre-push predates the rails switch and still scans, refresh it from the current Brigade template to honor rails off",
        );
    }
    checks.push(check(Warn, "safety rails", detail));
    checks
}

fn non_empty_str<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<&'a str> {
    obj.get(key)
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
}

/// Mirror Python `claude_hooks.producer_session._session_key`: reduce
/// `claude-hook:<16-lowercase-hex>` to its bare 16-hex fingerprint so producer
/// and verifier session IDs compare equal regardless of prefix spelling.
fn session_key(session_id: &str) -> &str {
    const HOOK_PRODUCER_PREFIX: &str = "claude-hook:";
    if let Some(fp) = session_id.strip_prefix(HOOK_PRODUCER_PREFIX) {
        if fp.len() == 16
            && fp
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return fp;
        }
    }
    session_id
}

/// Structural scorecard eligibility check aligned with Python `verify_trial.project_trial`.
pub(crate) fn receipt_is_scorecard_eligible(
    receipt: &serde_json::Value,
    run_dir: Option<&Path>,
) -> bool {
    let Some(obj) = receipt.as_object() else {
        return false;
    };
    let Some(binding) = obj
        .get("subject_binding")
        .and_then(serde_json::Value::as_object)
    else {
        return false;
    };

    // Every command must be verifier-authored with an allowed check_role and non-empty check_id.
    let Some(commands) = obj.get("commands").and_then(serde_json::Value::as_array) else {
        return false;
    };
    if commands.is_empty() {
        return false;
    }
    for cmd in commands {
        let Some(cmd_obj) = cmd.as_object() else {
            return false;
        };
        let role_ok = matches!(
            cmd_obj
                .get("check_role")
                .and_then(serde_json::Value::as_str),
            Some("effectiveness") | Some("utility_guardrail")
        );
        if !role_ok || non_empty_str(cmd_obj, "check_id").is_none() {
            return false;
        }
    }

    match binding
        .get("binding_mode")
        .and_then(serde_json::Value::as_str)
    {
        Some("patch_backed") => {
            let Some(patch_binding) = binding
                .get("patch_binding")
                .and_then(serde_json::Value::as_object)
            else {
                return false;
            };
            if non_empty_str(patch_binding, "subject_path").is_none()
                || non_empty_str(patch_binding, "subject_hash").is_none()
            {
                return false;
            }
            for key in [
                "baseline_commit",
                "tree_fingerprint",
                "changes_patch_sha256",
            ] {
                let Some(rv) = non_empty_str(obj, key) else {
                    return false;
                };
                if non_empty_str(patch_binding, key) != Some(rv) {
                    return false;
                }
            }
            let patch_path = run_dir
                .map(|d| d.join("changes.patch"))
                .or_else(|| non_empty_str(obj, "path").map(|p| Path::new(p).join("changes.patch")));
            let Some(patch_bytes) = patch_path.and_then(|p| std::fs::read(p).ok()) else {
                return false;
            };
            if patch_bytes.iter().all(|b| b.is_ascii_whitespace()) {
                return false;
            }
            let Some(expected_patch_sha) = non_empty_str(obj, "changes_patch_sha256") else {
                return false;
            };
            if brigade_verify_engine::sha256_hex(&patch_bytes) != expected_patch_sha {
                return false;
            }
            let Some(producer) = binding
                .get("producer_binding")
                .and_then(serde_json::Value::as_object)
            else {
                return false;
            };
            if non_empty_str(producer, "work_session_id").is_none()
                || non_empty_str(producer, "owned_delta_sha256").is_none()
            {
                return false;
            }
            if producer
                .get("subject_clean_at_start")
                .and_then(serde_json::Value::as_bool)
                != Some(true)
            {
                return false;
            }
            if binding
                .get("patch_source")
                .and_then(serde_json::Value::as_str)
                == Some("generated")
            {
                let verifier_session = binding
                    .get("verifier_identity")
                    .and_then(serde_json::Value::as_object)
                    .and_then(|v| non_empty_str(v, "session_id"));
                let producer_session = non_empty_str(producer, "work_session_id");
                match (verifier_session, producer_session) {
                    (Some(vs), Some(ps)) if session_key(vs) != session_key(ps) => {}
                    _ => return false,
                }
            }
        }
        Some("fixture_eval") => {
            let Some(fixture_binding) = binding
                .get("fixture_binding")
                .and_then(serde_json::Value::as_object)
            else {
                return false;
            };
            for key in ["manifest_id", "case_id", "check_id"] {
                if non_empty_str(fixture_binding, key).is_none() {
                    return false;
                }
            }
            if non_empty_str(binding, "content_fingerprint").is_none() {
                return false;
            }
        }
        _ => return false,
    }

    // Subject identity fields.
    for key in ["artifact_kind", "artifact_id", "content_fingerprint"] {
        if non_empty_str(binding, key).is_none() {
            return false;
        }
    }

    // Manifest binding & verifier identity structure.
    let Some(manifest_binding) = binding
        .get("manifest_binding")
        .and_then(serde_json::Value::as_object)
    else {
        return false;
    };
    let Some(manifest_id) = non_empty_str(manifest_binding, "manifest_id") else {
        return false;
    };
    if non_empty_str(manifest_binding, "payload_sha256").is_none() {
        return false;
    }
    if non_empty_str(obj, "verify_manifest_id") != Some(manifest_id) {
        return false;
    }
    let Some(verifier_identity) = binding
        .get("verifier_identity")
        .and_then(serde_json::Value::as_object)
    else {
        return false;
    };
    if non_empty_str(verifier_identity, "verifier_id").is_none()
        || non_empty_str(verifier_identity, "session_id").is_none()
    {
        return false;
    }

    // Reject unclassified failures and infrastructure failures (e.g. timeouts).
    let receipt_status = obj.get("status").and_then(serde_json::Value::as_str);
    if !matches!(receipt_status, None | Some("completed") | Some("running"))
        && obj.get("failure_class").and_then(serde_json::Value::as_str) != Some("verification")
    {
        return false;
    }
    for cmd in commands {
        let Some(cmd_obj) = cmd.as_object() else {
            return false;
        };
        let cmd_ok = cmd_obj.get("status").and_then(serde_json::Value::as_str) == Some("completed")
            && cmd_obj.get("exit_code").and_then(serde_json::Value::as_i64) == Some(0);
        if !cmd_ok
            && cmd_obj
                .get("failure_class")
                .and_then(serde_json::Value::as_str)
                != Some("verification")
        {
            return false;
        }
    }

    // Receipt digest presence.
    obj.get("digests")
        .and_then(serde_json::Value::as_object)
        .and_then(|d| non_empty_str(d, "receipt_sha256"))
        .is_some()
}

/// The dormant, half-fed, and stale findings of `_check_outcome_loop`.
pub(super) fn outcome_loop_checks(target: &Path) -> Vec<DoctorCheck> {
    if resolve_mode(target) != MODE_STRICT {
        return Vec::new();
    }
    let Ok(workspace) = Workspace::open(target) else {
        return Vec::new();
    };
    let mut checks = Vec::new();
    let mut verify_run_count = 0usize;
    let mut eligible_count = 0usize;
    if let Ok(runs) = std::fs::read_dir(workspace.verify_runs_root()) {
        for run in runs.flatten() {
            let path = run.path();
            if !path.is_dir() {
                continue;
            }
            verify_run_count += 1;
            let receipt_path = path.join("receipt.json");
            if let Ok(raw) = std::fs::read_to_string(&receipt_path) {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                    if receipt_is_scorecard_eligible(&val, Some(&path)) {
                        eligible_count += 1;
                    }
                }
            }
        }
    }
    if verify_run_count == 0 {
        checks.push(check(
            Warn,
            "outcome loop: dormant",
            format!("wired but no verify run ever captured; {CAPTURE_HINT}"),
        ));
    } else if eligible_count == 0 {
        checks.push(check(
            Warn,
            "outcome loop: half-fed",
            format!(
                "{verify_run_count} verify run(s) but 0 eligible receipt(s); ad-hoc --command/--argv-json receipts are audit-only and never score. Run `brigade work verify run --target . --manifest <id>` with a tracked manifest under verify/manifests/ so receipts carry verifier-authored subject_binding and check_role"
            ),
        ));
    }
    let stale = "outcome loop: ledger stale";
    let latest = load_records(&workspace).pop().map(|record| record.ts);
    let Some(latest) = latest.filter(|ts| !ts.is_empty()) else {
        return checks;
    };
    match parse_timestamp_micros(&latest) {
        None => checks.push(check(
            Warn,
            stale,
            format!(
                "unparseable latest outcome ledger timestamp {}; {CAPTURE_HINT}",
                py_repr(&latest)
            ),
        )),
        Some(recorded) => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_micros() as i64);
            let age = (now - recorded).div_euclid(MICROS_PER_DAY);
            if age >= OUTCOME_LEDGER_STALE_DAYS {
                checks.push(check(
                    Warn,
                    stale,
                    format!(
                        "outcome ledger empty for {age} days (threshold {OUTCOME_LEDGER_STALE_DAYS}); {CAPTURE_HINT}"
                    ),
                ));
            }
        }
    }
    checks
}

/// Task ledger, readiness and brief rows, which Python's doctor does not report.
pub(super) fn task_checks(target: &Path) -> Vec<DoctorCheck> {
    let ledger_name = "work: task ledger";
    let Ok(workspace) = Workspace::open(target) else {
        return vec![check(Fail, ledger_name, "target is not a directory")];
    };
    let path = workspace.tasks_path();
    match path.try_exists() {
        Ok(true) => {}
        Ok(false) => return vec![check(Info, ledger_name, "no task ledger yet")],
        Err(error) => {
            let detail = format!("unreadable: {}: {error}", path.display());
            return vec![check(Fail, ledger_name, detail)];
        }
    }
    let ledger = match Ledger::read(&workspace) {
        Ok(ledger) => ledger,
        Err(error) => return vec![check(Fail, ledger_name, error.to_string())],
    };
    let tasks = ledger.tasks().len();
    let readiness = resolve_readiness(&ledger);
    let (cycles, orphans) = (readiness.cycles.len(), readiness.orphans.len());
    let broken = cycles + orphans > 0;
    let mut detail = format!(
        "{} ready, {} blocked, {cycles} dependency cycle{}, {orphans} missing dependenc{}",
        readiness.ready.len(),
        readiness.blocked.len(),
        plural(cycles),
        if orphans == 1 { "y" } else { "ies" },
    );
    if broken {
        detail.push_str("; run `brigade work ready --explain`");
    }
    let mut checks = vec![
        check(
            Pass,
            ledger_name,
            format!("{} ({tasks} task{})", path.display(), plural(tasks)),
        ),
        check(if broken { Warn } else { Pass }, "work: readiness", detail),
    ];
    checks.push(match build_brief(&workspace, &BriefArgs::default()) {
        Err(error) => check(Fail, "work: brief", error.to_string()),
        Ok(brief) => {
            let (stale, skipped) = (brief.stale_claims.len(), brief.skipped_sessions);
            check(
                if stale + skipped > 0 { Warn } else { Pass },
                "work: brief",
                format!(
                    "next={} (source={}), {stale} stale claim{}, {skipped} unreadable session{}",
                    short_text(&brief.next, 120),
                    brief.next_source.as_str(),
                    plural(stale),
                    plural(skipped)
                ),
            )
        }
    });
    checks
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn receipt_eligibility_normalizes_claude_hook_session_ids_and_requires_verify_manifest_id() {
        let dir = tempfile::tempdir().unwrap();
        let patch_bytes = b"diff --git a/a.txt b/a.txt\n";
        std::fs::write(dir.path().join("changes.patch"), patch_bytes).unwrap();
        let patch_sha = brigade_verify_engine::sha256_hex(patch_bytes);

        let base_generated = |producer_sid: &str, verifier_sid: &str, include_manifest_id: bool| {
            let mut obj = json!({
                "run_id": "run-gen",
                "status": "completed",
                "baseline_commit": "0000000000000000000000000000000000000000",
                "tree_fingerprint": "sha256:tree",
                "changes_patch_sha256": patch_sha,
                "subject_binding": {
                    "binding_mode": "patch_backed",
                    "patch_source": "generated",
                    "artifact_kind": "repo",
                    "artifact_id": "demo",
                    "content_fingerprint": "sha256:1111",
                    "patch_binding": {
                        "subject_path": "a.txt",
                        "subject_hash": "sha256:subj",
                        "baseline_commit": "0000000000000000000000000000000000000000",
                        "tree_fingerprint": "sha256:tree",
                        "changes_patch_sha256": patch_sha,
                    },
                    "producer_binding": {
                        "work_session_id": producer_sid,
                        "owned_delta_sha256": "sha256:2222",
                        "subject_clean_at_start": true,
                    },
                    "manifest_binding": {
                        "manifest_id": "eval-suite",
                        "payload_sha256": "sha256:3333",
                    },
                    "verifier_identity": {
                        "verifier_id": "ver-1",
                        "session_id": verifier_sid,
                    },
                },
                "commands": [
                    {"check_role": "effectiveness", "check_id": "chk-1", "status": "completed", "exit_code": 0}
                ],
                "digests": {"receipt_sha256": "sha256:4444"},
            });
            if include_manifest_id {
                obj["verify_manifest_id"] = json!("eval-suite");
            }
            obj
        };

        // Same session via claude-hook:<16-hex> vs bare <16-hex> must be rejected.
        assert!(!receipt_is_scorecard_eligible(
            &base_generated("claude-hook:0123456789abcdef", "0123456789abcdef", true),
            Some(dir.path()),
        ));
        // Distinct 16-hex sessions are independent and eligible.
        assert!(receipt_is_scorecard_eligible(
            &base_generated("claude-hook:0123456789abcdef", "fedcba9876543210", true),
            Some(dir.path()),
        ));
        // Missing top-level verify_manifest_id must be rejected even when manifest_binding.manifest_id is set.
        assert!(!receipt_is_scorecard_eligible(
            &base_generated("claude-hook:0123456789abcdef", "fedcba9876543210", false),
            Some(dir.path()),
        ));
    }
}
