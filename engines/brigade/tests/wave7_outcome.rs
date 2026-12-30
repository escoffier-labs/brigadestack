//! Wave 7 lane Outcome-O parity tests for issue #3805:
//! - Full `verify_trial.project_trial` receipt eligibility (`scope_globs` in-scope vs out-of-scope,
//!   canonical receipt digest, manifest payload hash, required utility checks, check roles,
//!   generated-patch independent verifier, doctor & `latest_receipt_window` parity).
//! - Receipt-scorecard dual-gate skill promotion (legacy `records.jsonl` never promotes skills).
//! - End-to-end execution of the shipped `weekly-outcome-ratchet.json` runbook on the native
//!   Rust CLI, verifying `ratchet-report.json` merge and inbox proposal filing + deduplication.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use brigade_memory::pyjson::{self, Style};
use brigade_verify_engine::sha256_hex;
use serde_json::{Value, json};
use tempfile::TempDir;

fn recent_utc_iso(seconds_ago: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let secs = now.saturating_sub(seconds_ago) as i64;
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

fn brigade_bin() -> &'static str {
    env!("CARGO_BIN_EXE_brigade")
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("engines/brigade sits two levels below repo root")
        .to_path_buf()
}

fn run_brigade(args: &[&str], cwd: &Path, home: &Path) -> Output {
    Command::new(brigade_bin())
        .args(args)
        .current_dir(cwd)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .output()
        .expect("spawn brigade binary")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn canonical_digest_excluding(obj: &Value, exclude: &[&str]) -> String {
    let mut map = obj.as_object().cloned().unwrap_or_default();
    for k in exclude {
        map.remove(*k);
    }
    let rendered = pyjson::dumps(&Value::Object(map), Style::Compact);
    sha256_hex(rendered.as_bytes())
}

fn setup_git_workspace(dir: &Path) {
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-q"]);
    run(&["config", "user.email", "test@example.com"]);
    run(&["config", "user.name", "Test"]);
    fs::create_dir_all(dir.join("memory/outcome")).unwrap();
    fs::create_dir_all(dir.join(".brigade/work/verify-runs")).unwrap();
    fs::create_dir_all(dir.join(".brigade/work/sessions")).unwrap();
    fs::create_dir_all(dir.join(".brigade/verify/manifests")).unwrap();
    fs::write(dir.join(".gitignore"), ".brigade/\nmemory/\n").unwrap();
    run(&["add", ".gitignore"]);
    run(&["commit", "-q", "-m", "init"]);
}

#[derive(Clone)]
struct ScopedFixture {
    skill_rel: String,
    skill_fp: String,
    manifest_id: String,
    manifest_sha: String,
    baseline_commit: String,
    producer_session_id: String,
    verifier_session_id: String,
    verifier_id: String,
}

fn install_scoped_skill_and_manifest(
    root: &Path,
    skill_id: &str,
    skill_body: &str,
    scope_globs: &[&str],
) -> ScopedFixture {
    let skill_dir = root.join(".claude/skills").join(skill_id);
    fs::create_dir_all(&skill_dir).unwrap();
    let skill_file = skill_dir.join("SKILL.md");
    fs::write(&skill_file, skill_body).unwrap();
    let skill_rel = format!(".claude/skills/{skill_id}/SKILL.md");
    let skill_fp = sha256_hex(skill_body.as_bytes());

    // Bundled install receipt so `outcome reconcile --proposals` classifies it as bundled.
    let installs_dir = root.join(".brigade/skills/installs");
    fs::create_dir_all(&installs_dir).unwrap();
    let mut edit_buf = Vec::new();
    edit_buf.extend_from_slice(b"SKILL.md");
    edit_buf.push(0);
    edit_buf.extend_from_slice(skill_body.as_bytes());
    edit_buf.push(0);
    let edit_fp = sha256_hex(&edit_buf);
    let missing_meta_fp = sha256_hex(b"<missing>");
    let render_contract = json!({
        "schema_version": 1,
        "harness": "claude",
        "format": "skill-md",
    });
    let render_identity = format!(
        "skills-renderer:{}",
        sha256_hex(pyjson::dumps(&render_contract, Style::Compact).as_bytes())
    );
    let install_receipt = json!({
        "schema_version": 1,
        "skill_id": skill_id,
        "target": "claude",
        "source": {
            "schema_version": 1,
            "kind": "brigade-bundle",
            "reviewed": true,
            "identity": format!("brigade://bundled-skills/{skill_id}"),
            "skill_version": "1.0.0",
            "fingerprint": edit_fp,
            "metadata_fingerprint": missing_meta_fp,
            "brigade_version": "0.38.2",
        },
        "render": {
            "schema_version": 1,
            "harness": "claude",
            "format": "skill-md",
            "identity": render_identity,
            "fingerprint": skill_fp,
        },
        "installed": {
            "bundle_fingerprint": edit_fp,
            "edit_fingerprint": edit_fp,
            "skill_fingerprint": skill_fp,
            "metadata_fingerprint": missing_meta_fp,
        },
    });
    fs::write(
        installs_dir.join(format!("{skill_id}-claude.json")),
        pyjson::dumps(&install_receipt, Style::Indent2),
    )
    .unwrap();

    // Also write a clean work session at `.brigade/work/<session_id>/session.json`.
    let producer_session_id = "ws-producer-001".to_string();
    let baseline_commit = "1111111111111111111111111111111111111111".to_string();
    let session_dir = root.join(".brigade/work").join(&producer_session_id);
    fs::create_dir_all(&session_dir).unwrap();
    let session_doc = json!({
        "id": producer_session_id,
        "start": {
            "git": {
                "head": baseline_commit,
                "status_format": "z1",
                "prefix": "",
                "dirty_files": [],
            }
        },
    });
    fs::write(
        session_dir.join("session.json"),
        pyjson::dumps(&session_doc, Style::Indent2),
    )
    .unwrap();

    let manifest_id = format!("manifest-{skill_id}");
    let verifier_id = "verifier-rust-test".to_string();
    let verifier_session_id = "vs-verifier-999".to_string();
    let manifest = json!({
        "schema": "brigade.verify_manifest.v1",
        "schema_version": 1,
        "manifest_id": manifest_id,
        "binding_mode": "patch_backed",
        "patch_source": "worktree",
        "verifier_id": verifier_id,
        "subject": {
            "artifact_kind": "skill",
            "artifact_id": skill_id,
            "subject_path": skill_rel,
        },
        "scope_globs": scope_globs,
        "required_utility_check_ids": ["util-lint"],
        "checks": [
            {
                "check_id": "eff-main",
                "check_role": "effectiveness",
                "command": ["pytest", "-q"],
            },
            {
                "check_id": "util-lint",
                "check_role": "utility_guardrail",
                "command": ["ruff", "check"],
            }
        ],
    });
    let manifest_bytes = pyjson::dumps(&manifest, Style::Indent2);
    let manifest_sha = format!("sha256:{}", sha256_hex(manifest_bytes.as_bytes()));
    let manifests_dir = root.join("verify/manifests");
    fs::create_dir_all(&manifests_dir).unwrap();
    fs::write(
        manifests_dir.join(format!("{manifest_id}.json")),
        &manifest_bytes,
    )
    .unwrap();
    // Commit manifest so trusted base resolution finds it on HEAD/main.
    for args in [
        &["add", "verify/manifests"][..],
        &["commit", "-q", "-m", "add verify manifest"][..],
    ] {
        let out = Command::new("git")
            .args(args)
            .current_dir(root)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    ScopedFixture {
        skill_rel,
        skill_fp,
        manifest_id,
        manifest_sha,
        baseline_commit,
        producer_session_id,
        verifier_session_id,
        verifier_id,
    }
}

#[allow(clippy::too_many_arguments)]
fn write_patch_receipt(
    root: &Path,
    run_id: &str,
    started_at: &str,
    fix: &ScopedFixture,
    patch_text: &str,
    eff_exit_code: i64,
    include_utility: bool,
    tamper_digest: bool,
) -> PathBuf {
    let run_dir = root.join(".brigade/work/verify-runs").join(run_id);
    fs::create_dir_all(&run_dir).unwrap();
    let patch_bytes = patch_text.as_bytes();
    fs::write(run_dir.join("changes.patch"), patch_bytes).unwrap();
    let patch_sha = sha256_hex(patch_bytes);

    let empty_dirty_sha = sha256_hex(
        pyjson::dumps(&json!({"dirty_files": [], "prefix": ""}), Style::Default).as_bytes(),
    );
    let subject_hunk = format!(
        "diff --git a/{rel} b/{rel}\n--- a/{rel}\n+++ b/{rel}\n@@ -1 +1 @@\n-old\n+new\n",
        rel = fix.skill_rel
    );
    let owned_delta = sha256_hex(subject_hunk.as_bytes());

    let mut commands = vec![json!({
        "check_id": "eff-main",
        "check_role": "effectiveness",
        "argv": ["pytest", "-q"],
        "status": if eff_exit_code == 0 { "completed" } else { "failed" },
        "exit_code": eff_exit_code,
        "failure_class": if eff_exit_code == 0 { Value::Null } else { json!("verification") },
    })];
    if include_utility {
        commands.push(json!({
            "check_id": "util-lint",
            "check_role": "utility_guardrail",
            "argv": ["ruff", "check"],
            "status": "completed",
            "exit_code": 0,
        }));
    }

    let mut receipt = json!({
        "run_id": run_id,
        "started_at": started_at,
        "status": if eff_exit_code == 0 { "completed" } else { "failed" },
        "failure_class": if eff_exit_code == 0 { Value::Null } else { json!("verification") },
        "baseline_commit": fix.baseline_commit,
        "tree_fingerprint": format!("sha256:tree-{run_id}"),
        "changes_patch_sha256": patch_sha,
        "verify_manifest_id": fix.manifest_id,
        "required_utility_check_ids": ["util-lint"],
        "commands": commands,
        "subject_binding": {
            "binding_mode": "patch_backed",
            "patch_source": "worktree",
            "artifact_kind": "skill",
            "artifact_id": fix.manifest_id.strip_prefix("manifest-").unwrap(),
            "content_fingerprint": fix.skill_fp,
            "patch_binding": {
                "subject_path": fix.skill_rel,
                "subject_hash": format!("sha256:{}", fix.skill_fp),
                "baseline_commit": fix.baseline_commit,
                "tree_fingerprint": format!("sha256:tree-{run_id}"),
                "changes_patch_sha256": patch_sha,
            },
            "producer_binding": {
                "work_session_id": fix.producer_session_id,
                "owned_delta_sha256": owned_delta,
                "subject_clean_at_start": true,
                "start_git": {
                    "head": fix.baseline_commit,
                    "dirty_files": [],
                    "dirty_files_sha256": empty_dirty_sha,
                },
            },
            "manifest_binding": {
                "manifest_id": fix.manifest_id,
                "payload_sha256": fix.manifest_sha,
            },
            "verifier_identity": {
                "verifier_id": fix.verifier_id,
                "session_id": fix.verifier_session_id,
            },
        },
    });

    let mut digest = canonical_digest_excluding(&receipt, &["digests"]);
    if tamper_digest {
        digest = "0000000000000000000000000000000000000000000000000000000000000000".to_string();
    }
    receipt["digests"] = json!({"receipt_sha256": digest});

    let receipt_path = run_dir.join("receipt.json");
    fs::write(&receipt_path, pyjson::dumps(&receipt, Style::Indent2)).unwrap();
    receipt_path
}

#[test]
fn scoped_patch_qualifies_and_identical_patch_with_out_of_scope_path_is_rejected() {
    let home = TempDir::new().unwrap();

    // Workspace A: scoped patch touching only subject + `src/**` (in scope_globs).
    let ws_in = TempDir::new().unwrap();
    setup_git_workspace(ws_in.path());
    let fix_in = install_scoped_skill_and_manifest(
        ws_in.path(),
        "scoped-skill",
        "# Scoped Skill\nbody\n",
        &["src/**"],
    );
    let in_scope_patch = format!(
        "diff --git a/{rel} b/{rel}\n--- a/{rel}\n+++ b/{rel}\n@@ -1 +1 @@\n-old\n+new\n\
         diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-a\n+b\n",
        rel = fix_in.skill_rel
    );
    write_patch_receipt(
        ws_in.path(),
        "run-in-scope",
        "2026-12-30T10:00:00+00:00",
        &fix_in,
        &in_scope_patch,
        0,
        true,
        false,
    );

    let out_in = run_brigade(
        &[
            "outcome",
            "backfill",
            "scorecard",
            "--target",
            ws_in.path().to_str().unwrap(),
            "--json",
        ],
        ws_in.path(),
        home.path(),
    );
    assert_eq!(out_in.status.code(), Some(0), "stderr={}", stderr(&out_in));
    let json_in: Value = serde_json::from_str(&stdout(&out_in)).unwrap();
    assert_eq!(json_in["total_receipts"], 1);
    assert_eq!(json_in["eligible"], 1, "json={json_in}");
    assert_eq!(json_in["ineligible"], 0);
    assert_eq!(json_in["latest_receipt_window"]["eligible"], 1);
    assert_eq!(json_in["latest_receipt_window"]["ineligible"], 0);

    // Workspace B: identical patch PLUS an unrelated out-of-scope changed path.
    let ws_out = TempDir::new().unwrap();
    setup_git_workspace(ws_out.path());
    let fix_out = install_scoped_skill_and_manifest(
        ws_out.path(),
        "scoped-skill",
        "# Scoped Skill\nbody\n",
        &["src/**"],
    );
    let out_of_scope_patch = format!(
        "{in_scope_patch}diff --git a/unrelated/escape.txt b/unrelated/escape.txt\n--- a/unrelated/escape.txt\n+++ b/unrelated/escape.txt\n@@ -1 +1 @@\n-x\n+y\n"
    );
    write_patch_receipt(
        ws_out.path(),
        "run-out-of-scope",
        "2026-12-30T10:00:00+00:00",
        &fix_out,
        &out_of_scope_patch,
        0,
        true,
        false,
    );

    let out_oos = run_brigade(
        &[
            "outcome",
            "backfill",
            "scorecard",
            "--target",
            ws_out.path().to_str().unwrap(),
            "--json",
        ],
        ws_out.path(),
        home.path(),
    );
    assert_eq!(
        out_oos.status.code(),
        Some(0),
        "stderr={}",
        stderr(&out_oos)
    );
    let json_oos: Value = serde_json::from_str(&stdout(&out_oos)).unwrap();
    assert_eq!(json_oos["total_receipts"], 1);
    assert_eq!(json_oos["eligible"], 0, "json={json_oos}");
    assert_eq!(json_oos["ineligible"], 1);
    assert_eq!(
        json_oos["leading_ineligibility_reason"],
        "out_of_scope_changes"
    );
    assert_eq!(json_oos["ineligible_by_reason"]["out_of_scope_changes"], 1);
    assert_eq!(json_oos["latest_receipt_window"]["eligible"], 0);
    assert_eq!(
        json_oos["latest_receipt_window"]["leading_ineligibility_reason"],
        "out_of_scope_changes"
    );
}

#[test]
fn eligibility_rejects_tampered_digest_and_missing_required_utility_and_legacy_records_never_promote_skills()
 {
    let home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    setup_git_workspace(ws.path());
    let fix = install_scoped_skill_and_manifest(
        ws.path(),
        "guarded-skill",
        "# Guarded Skill\nbody\n",
        &["src/**"],
    );
    let patch = format!(
        "diff --git a/{rel} b/{rel}\n--- a/{rel}\n+++ b/{rel}\n@@ -1 +1 @@\n-old\n+new\n",
        rel = fix.skill_rel
    );

    // Run 1: tampered canonical receipt digest -> rejected.
    write_patch_receipt(
        ws.path(),
        "run-bad-digest",
        "2026-12-30T10:00:00+00:00",
        &fix,
        &patch,
        0,
        true,
        true,
    );
    // Run 2: missing required utility check -> rejected.
    write_patch_receipt(
        ws.path(),
        "run-no-util",
        "2026-12-30T10:05:00+00:00",
        &fix,
        &patch,
        0,
        false,
        false,
    );

    let audit = run_brigade(
        &[
            "outcome",
            "backfill",
            "scorecard",
            "--target",
            ws.path().to_str().unwrap(),
            "--json",
        ],
        ws.path(),
        home.path(),
    );
    assert_eq!(audit.status.code(), Some(0), "stderr={}", stderr(&audit));
    let audit_json: Value = serde_json::from_str(&stdout(&audit)).unwrap();
    assert_eq!(audit_json["total_receipts"], 2);
    assert_eq!(audit_json["eligible"], 0, "audit={audit_json}");
    assert_eq!(
        audit_json["ineligible_by_reason"]["receipt_digest_mismatch"],
        1
    );
    assert_eq!(
        audit_json["ineligible_by_reason"]["verifier_manifest_mismatch"],
        1
    );

    // Record 3 legacy helped signals for the skill; reconcile --apply MUST NOT promote it!
    for i in 1..=3 {
        let rec = run_brigade(
            &[
                "outcome",
                "record",
                "guarded-skill",
                "--kind",
                "skill",
                "--source",
                "verify",
                "--status",
                "passed",
                "--evidence",
                &format!("run-legacy-{i}"),
                "--target",
                ws.path().to_str().unwrap(),
            ],
            ws.path(),
            home.path(),
        );
        assert_eq!(rec.status.code(), Some(0), "stderr={}", stderr(&rec));
    }

    let reconcile = run_brigade(
        &[
            "outcome",
            "reconcile",
            "--apply",
            "--target",
            ws.path().to_str().unwrap(),
            "--json",
        ],
        ws.path(),
        home.path(),
    );
    assert_eq!(
        reconcile.status.code(),
        Some(0),
        "stderr={}",
        stderr(&reconcile)
    );
    let rec_json: Value = serde_json::from_str(&stdout(&reconcile)).unwrap();
    assert_eq!(
        rec_json["applied"],
        json!([]),
        "legacy records must never promote skills"
    );
}

#[test]
fn shipped_weekly_outcome_ratchet_runbook_runs_end_to_end_on_native_cli() {
    let runbook_path =
        repo_root().join("src/brigade/templates/memory-care/runbooks/weekly-outcome-ratchet.json");
    let runbook_raw = fs::read_to_string(&runbook_path).expect("read shipped runbook");
    let runbook: Value = serde_json::from_str(&runbook_raw).expect("parse shipped runbook");
    let steps = runbook["steps"]
        .as_array()
        .expect("runbook must have steps array");
    assert!(!steps.is_empty(), "shipped runbook has no steps");

    let home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    setup_git_workspace(ws.path());

    // 1. Set up a bundled skill with a verified failing effectiveness receipt so
    //    `outcome reconcile --target . --report --proposals` triggers `regression_hold`
    //    and files a skill revision proposal in `.brigade/skills/inbox/`.
    let fix = install_scoped_skill_and_manifest(
        ws.path(),
        "ratchet-skill",
        "# Ratchet Skill\nGuidance.\n",
        &["src/**"],
    );
    let patch = format!(
        "diff --git a/{rel} b/{rel}\n--- a/{rel}\n+++ b/{rel}\n@@ -1 +1 @@\n-old\n+new\n",
        rel = fix.skill_rel
    );
    write_patch_receipt(
        ws.path(),
        "run-ratchet-hurt-1",
        "2026-12-30T11:00:00+00:00",
        &fix,
        &patch,
        1, // failing effectiveness check -> hurt=1 -> regression_hold
        true,
        false,
    );

    // 2. Set up an AGENTS.md mentioning a retired tool (`grokbot-memory`) and a retired model
    //    configured via `.brigade/memory-care.toml` so `outcome instruction-staleness --target . --report`
    //    reports findings, merges `instruction_staleness` into `ratchet-report.json`, and files
    //    `instruction-cleanup` proposals into `.brigade/skills/inbox/`.
    let roster_path = ws.path().join(".brigade/test-roster.json");
    fs::write(
        &roster_path,
        pyjson::dumps(
            &json!({
                "retired_models": [
                    {"provider": "anthropic", "family": "claude-2.1"}
                ]
            }),
            Style::Indent2,
        ),
    )
    .unwrap();
    fs::write(
        ws.path().join(".brigade/memory-care.toml"),
        format!(
            "[instruction_staleness]\nroster_file = \"{}\"\nhome_root = \"{}\"\nworkspace_roots = [\"{}\"]\n",
            roster_path.display(),
            home.path().display(),
            ws.path().display()
        ),
    )
    .unwrap();
    fs::write(
        ws.path().join("AGENTS.md"),
        "# Agent Instructions\nDo not use grokbot-memory or claude-2.1 here.\n",
    )
    .unwrap();

    // Execute every command from the actual shipped `weekly-outcome-ratchet.json` runbook!
    let execute_runbook = || {
        for step in steps {
            let cmd = step["run"].as_str().expect("step.run string");
            let parts: Vec<&str> = cmd.split_whitespace().collect();
            assert_eq!(parts[0], "brigade", "unexpected runbook command: {cmd}");
            let out = run_brigade(&parts[1..], ws.path(), home.path());
            assert_eq!(
                out.status.code(),
                Some(0),
                "shipped runbook step `{cmd}` failed (exit={:?})\nstdout:\n{}\nstderr:\n{}",
                out.status.code(),
                stdout(&out),
                stderr(&out)
            );
        }
    };

    execute_runbook();

    // Assert ratchet-report.json exists and contains BOTH reconcile proposals AND merged instruction_staleness.
    let report_path = ws
        .path()
        .join(".brigade/memory-care/outcome/ratchet-report.json");
    assert!(report_path.is_file(), "ratchet-report.json must be written");
    let report: Value = serde_json::from_str(&fs::read_to_string(&report_path).unwrap()).unwrap();
    assert_eq!(report["summary"]["regression_holds"], 1, "report={report}");
    assert_eq!(
        report["summary"]["outcome_proposals"]["filed"], 1,
        "report={report}"
    );
    assert!(
        report.get("proposals").is_none(),
        "top-level proposals key must not be written to ratchet-report.json: {report}"
    );
    assert_eq!(
        report["instruction_staleness"]["total"], 2,
        "report={report}"
    );
    assert_eq!(report["instruction_staleness"]["counts"]["filed"], 2);
    assert_eq!(report["instruction_staleness"]["roster"], "file");

    // Assert `.brigade/skills/inbox/` has 1 regression skill proposal + 2 instruction-cleanup proposals.
    let inbox_dir = ws.path().join(".brigade/skills/inbox");
    let mut skill_proposals = Vec::new();
    let mut cleanup_proposals = Vec::new();
    for entry in fs::read_dir(&inbox_dir).unwrap().flatten() {
        let pjson = entry.path().join("proposal.json");
        if !pjson.is_file() {
            continue;
        }
        let doc: Value = serde_json::from_str(&fs::read_to_string(&pjson).unwrap()).unwrap();
        if doc.get("kind").and_then(Value::as_str) == Some("instruction-cleanup") {
            cleanup_proposals.push(doc);
        } else {
            skill_proposals.push(doc);
        }
    }
    assert_eq!(
        skill_proposals.len(),
        1,
        "expected 1 skill regression proposal"
    );
    assert_eq!(skill_proposals[0]["skill_id"], "ratchet-skill");
    assert_eq!(skill_proposals[0]["requires_revision"], true);
    assert!(
        skill_proposals[0]["dedupe_key"]
            .as_str()
            .unwrap()
            .starts_with("outcome:ratchet-skill:")
    );
    assert_eq!(
        cleanup_proposals.len(),
        2,
        "expected 2 instruction-cleanup proposals"
    );
    for cp in &cleanup_proposals {
        assert!(
            cp["dedupe_key"]
                .as_str()
                .unwrap()
                .starts_with("instruction-staleness:")
        );
    }

    // Re-running the shipped runbook must deduplicate cleanly (0 newly filed, all existing).
    execute_runbook();
    let report2: Value = serde_json::from_str(&fs::read_to_string(&report_path).unwrap()).unwrap();
    assert_eq!(
        report2["summary"]["outcome_proposals"]["filed"], 0,
        "report2={report2}"
    );
    assert_eq!(report2["summary"]["outcome_proposals"]["existing"], 1);
    assert_eq!(report2["instruction_staleness"]["counts"]["filed"], 0);
    assert_eq!(report2["instruction_staleness"]["counts"]["existing"], 2);
}

#[test]
fn doctor_outcome_loop_rejects_out_of_scope_receipt_and_dual_gate_promotes_eligible_skill() {
    let home = TempDir::new().unwrap();

    // Workspace 1: strict-mode doctor with ONLY an out-of-scope receipt -> must warn `half-fed`.
    let ws_oos = TempDir::new().unwrap();
    setup_git_workspace(ws_oos.path());
    fs::write(
        ws_oos.path().join(".brigade/config.json"),
        r#"{"version": 1, "depth": "repo", "work": {"mode": "strict"}}"#,
    )
    .unwrap();
    let fix_oos = install_scoped_skill_and_manifest(
        ws_oos.path(),
        "doc-skill",
        "# Doc Skill\nbody\n",
        &["src/**"],
    );
    let oos_patch = format!(
        "diff --git a/{rel} b/{rel}\n--- a/{rel}\n+++ b/{rel}\n@@ -1 +1 @@\n-old\n+new\n\
         diff --git a/outside/file.txt b/outside/file.txt\n--- a/outside/file.txt\n+++ b/outside/file.txt\n@@ -1 +1 @@\n-a\n+b\n",
        rel = fix_oos.skill_rel
    );
    write_patch_receipt(
        ws_oos.path(),
        "run-doc-oos",
        "2026-12-30T12:00:00+00:00",
        &fix_oos,
        &oos_patch,
        0,
        true,
        false,
    );
    let doc_oos = run_brigade(
        &[
            "doctor",
            "--target",
            ws_oos.path().to_str().unwrap(),
            "--json",
        ],
        ws_oos.path(),
        home.path(),
    );
    let doc_oos_json: Value = serde_json::from_str(&stdout(&doc_oos)).unwrap();
    let checks_oos = doc_oos_json["checks"].as_array().unwrap();
    assert!(
        checks_oos
            .iter()
            .any(|c| c["name"] == "outcome loop: half-fed"),
        "out-of-scope receipt must not count as eligible in doctor: {doc_oos_json}"
    );

    // Workspace 2: strict-mode doctor with 2 distinct eligible in-scope receipts -> NOT half-fed,
    // AND `outcome reconcile --apply` promotes the skill through the receipt-scorecard dual gate.
    let ws_ok = TempDir::new().unwrap();
    setup_git_workspace(ws_ok.path());
    fs::write(
        ws_ok.path().join(".brigade/config.json"),
        r#"{"version": 1, "depth": "repo", "work": {"mode": "strict"}}"#,
    )
    .unwrap();
    let fix_ok = install_scoped_skill_and_manifest(
        ws_ok.path(),
        "promotable-skill",
        "# Promotable Skill\nbody\n",
        &["src/**"],
    );
    let patch_1 = format!(
        "diff --git a/{rel} b/{rel}\n--- a/{rel}\n+++ b/{rel}\n@@ -1 +1 @@\n-old\n+new\n\
         diff --git a/src/a.rs b/src/a.rs\n--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1 +1 @@\n-1\n+2\n",
        rel = fix_ok.skill_rel
    );
    let patch_2 = format!(
        "diff --git a/{rel} b/{rel}\n--- a/{rel}\n+++ b/{rel}\n@@ -1 +1 @@\n-old\n+new\n\
         diff --git a/src/b.rs b/src/b.rs\n--- a/src/b.rs\n+++ b/src/b.rs\n@@ -1 +1 @@\n-3\n+4\n",
        rel = fix_ok.skill_rel
    );
    write_patch_receipt(
        ws_ok.path(),
        "run-ok-1",
        "2026-12-30T12:00:00+00:00",
        &fix_ok,
        &patch_1,
        0,
        true,
        false,
    );
    write_patch_receipt(
        ws_ok.path(),
        "run-ok-2",
        "2026-12-30T12:05:00+00:00",
        &fix_ok,
        &patch_2,
        0,
        true,
        false,
    );

    let doc_ok = run_brigade(
        &[
            "doctor",
            "--target",
            ws_ok.path().to_str().unwrap(),
            "--json",
        ],
        ws_ok.path(),
        home.path(),
    );
    let doc_ok_json: Value = serde_json::from_str(&stdout(&doc_ok)).unwrap();
    let checks_ok = doc_ok_json["checks"].as_array().unwrap();
    assert!(
        !checks_ok
            .iter()
            .any(|c| c["name"] == "outcome loop: half-fed"),
        "in-scope eligible receipts must satisfy doctor outcome loop: {doc_ok_json}"
    );

    let rec = run_brigade(
        &[
            "outcome",
            "reconcile",
            "--apply",
            "--target",
            ws_ok.path().to_str().unwrap(),
            "--json",
        ],
        ws_ok.path(),
        home.path(),
    );
    assert_eq!(rec.status.code(), Some(0), "stderr={}", stderr(&rec));
    let rec_json: Value = serde_json::from_str(&stdout(&rec)).unwrap();
    assert_eq!(rec_json["applied"], json!(["promotable-skill"]));
    let status_doc: Value = serde_json::from_str(
        &fs::read_to_string(ws_ok.path().join("memory/outcome/status.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        status_doc["artifacts"]["promotable-skill"]["status"],
        "promoted"
    );
    assert_eq!(
        status_doc["artifacts"]["promotable-skill"]["route_policy"],
        json!({
            "policy_version": "scorecard.v1",
            "route_authority": "full",
        })
    );
}

#[test]
fn hook_producer_live_ownership_rejects_bash_only_and_foreign_writes_and_accepts_owned_edit() {
    let home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    setup_git_workspace(ws.path());

    let fix = install_scoped_skill_and_manifest(
        ws.path(),
        "hook-skill",
        "# Hook Skill\nOwned by Claude hook.\n",
        &["src/**"],
    );
    let patch = format!(
        "diff --git a/{rel} b/{rel}\n--- a/{rel}\n+++ b/{rel}\n@@ -1 +1 @@\n-old\n+new\n",
        rel = fix.skill_rel
    );

    let fp = "0123456789abcdef";
    let hook_producer_id = format!("claude-hook:{fp}");
    let start_at = "2026-12-30T10:00:00+00:00";
    let git_snap = json!({
        "head": fix.baseline_commit,
        "status_format": "z1",
        "prefix": "",
        "dirty_files": [],
    });
    let git_fp = sha256_hex(
        pyjson::dumps(&json!({"prefix": "", "dirty_files": []}), Style::Default).as_bytes(),
    );
    let start_id = sha256_hex(format!("{start_at}\n{git_fp}").as_bytes())[..16].to_string();

    let hooks_dir = ws.path().join(".brigade/work/claude-hooks/sessions");
    fs::create_dir_all(&hooks_dir).unwrap();
    let own_state_path = hooks_dir.join(format!("{fp}.json"));
    let write_hook_receipt = |run_id: &str| {
        let mut hook_fix = fix.clone();
        hook_fix.producer_session_id = hook_producer_id.clone();
        write_patch_receipt(
            ws.path(),
            run_id,
            "2026-12-30T10:05:00+00:00",
            &hook_fix,
            &patch,
            0,
            true,
            false,
        );
        let receipt_path = ws
            .path()
            .join(".brigade/work/verify-runs")
            .join(run_id)
            .join("receipt.json");
        let mut receipt: Value =
            serde_json::from_str(&fs::read_to_string(&receipt_path).unwrap()).unwrap();
        let producer = receipt["subject_binding"]["producer_binding"]
            .as_object_mut()
            .unwrap();
        producer.insert("hook_ownership".into(), json!("owned"));
        producer.insert("hook_start_id".into(), json!(start_id));
        producer.insert(
            "start_git".into(),
            json!({
                "head": hook_fix.baseline_commit,
                "dirty_files": [],
                "dirty_files_sha256": git_fp,
            }),
        );
        let digest = canonical_digest_excluding(&receipt, &["digests"]);
        receipt["digests"] = json!({"receipt_sha256": digest});
        fs::write(&receipt_path, pyjson::dumps(&receipt, Style::Indent2)).unwrap();
    };

    write_hook_receipt("run-hook-1");

    // Case 1: Bash-only (no Edit/Write/NotebookEdit event on subject) -> must fail closed (`no_owned_work`).
    fs::write(
        &own_state_path,
        pyjson::dumps(
            &json!({
                "session_fingerprint": fp,
                "target": ws.path().display().to_string(),
                "start": { "id": start_id, "at": start_at, "git": git_snap },
                "write_events": [
                    { "id": "ev1", "tool": "Bash", "at": "2026-12-30T10:01:00+00:00", "path": fix.skill_rel }
                ],
            }),
            Style::Indent2,
        ),
    )
    .unwrap();
    let out1 = run_brigade(
        &[
            "outcome",
            "backfill",
            "scorecard",
            "--target",
            ws.path().to_str().unwrap(),
            "--json",
        ],
        ws.path(),
        home.path(),
    );
    assert_eq!(out1.status.code(), Some(0), "stderr={}", stderr(&out1));
    let j1: Value = serde_json::from_str(&stdout(&out1)).unwrap();
    assert_eq!(j1["eligible"], 0, "Bash-only must be ineligible: {j1}");
    assert_eq!(j1["ineligible_by_reason"]["no_owned_work"], 1, "{j1}");

    // Case 2: Own Edit event present, but a concurrent foreign session also wrote subject -> `concurrent_session_ownership`.
    fs::write(
        &own_state_path,
        pyjson::dumps(
            &json!({
                "session_fingerprint": fp,
                "target": ws.path().display().to_string(),
                "start": { "id": start_id, "at": start_at, "git": git_snap },
                "write_events": [
                    { "id": "ev2", "tool": "Edit", "at": "2026-12-30T10:02:00+00:00", "path": fix.skill_rel }
                ],
            }),
            Style::Indent2,
        ),
    )
    .unwrap();
    let foreign_path = hooks_dir.join("fedcba9876543210.json");
    fs::write(
        &foreign_path,
        pyjson::dumps(
            &json!({
                "session_fingerprint": "fedcba9876543210",
                "target": ws.path().display().to_string(),
                "write_events": [
                    { "id": "fev1", "tool": "Write", "at": "2026-12-30T10:03:00+00:00", "path": fix.skill_rel }
                ],
            }),
            Style::Indent2,
        ),
    )
    .unwrap();
    let out2 = run_brigade(
        &[
            "outcome",
            "backfill",
            "scorecard",
            "--target",
            ws.path().to_str().unwrap(),
            "--json",
        ],
        ws.path(),
        home.path(),
    );
    assert_eq!(out2.status.code(), Some(0), "stderr={}", stderr(&out2));
    let j2: Value = serde_json::from_str(&stdout(&out2)).unwrap();
    assert_eq!(j2["eligible"], 0, "foreign write must veto: {j2}");
    assert_eq!(
        j2["ineligible_by_reason"]["concurrent_session_ownership"], 1,
        "{j2}"
    );

    // Case 3: Foreign in-flight `pending_bash_commands` must also veto (`concurrent_session_ownership`).
    // Use a fresh timestamp: pending Bash markers expire after one hour.
    fs::write(
        &foreign_path,
        pyjson::dumps(
            &json!({
                "session_fingerprint": "fedcba9876543210",
                "target": ws.path().display().to_string(),
                "pending_bash_commands": {
                    "toolu_123": ["fp-abc", recent_utc_iso(300)]
                },
            }),
            Style::Indent2,
        ),
    )
    .unwrap();
    let out_bash = run_brigade(
        &[
            "outcome",
            "backfill",
            "scorecard",
            "--target",
            ws.path().to_str().unwrap(),
            "--json",
        ],
        ws.path(),
        home.path(),
    );
    assert_eq!(
        out_bash.status.code(),
        Some(0),
        "stderr={}",
        stderr(&out_bash)
    );
    let j_bash: Value = serde_json::from_str(&stdout(&out_bash)).unwrap();
    assert_eq!(
        j_bash["ineligible_by_reason"]["concurrent_session_ownership"], 1,
        "foreign pending_bash_commands must veto: {j_bash}"
    );

    // Case 4: Remove foreign session and simulate write_events eviction with `dependency_checks` fallback -> eligible!
    fs::remove_file(&foreign_path).unwrap();
    fs::write(
        &own_state_path,
        pyjson::dumps(
            &json!({
                "session_fingerprint": fp,
                "target": ws.path().display().to_string(),
                "start": { "id": start_id, "at": start_at, "git": git_snap },
                "write_events": [],
                "dependency_checks": [
                    {
                        "phase": "pre_write",
                        "tool_name": "Edit",
                        "checked_at": "2026-12-30T10:02:00+00:00",
                        "file_path": fix.skill_rel,
                    }
                ],
            }),
            Style::Indent2,
        ),
    )
    .unwrap();
    let out3 = run_brigade(
        &[
            "outcome",
            "backfill",
            "scorecard",
            "--target",
            ws.path().to_str().unwrap(),
            "--json",
        ],
        ws.path(),
        home.path(),
    );
    assert_eq!(out3.status.code(), Some(0), "stderr={}", stderr(&out3));
    let j3: Value = serde_json::from_str(&stdout(&out3)).unwrap();
    assert_eq!(
        j3["eligible"], 1,
        "dependency_checks pre_write Edit fallback must qualify: {j3}"
    );
}

#[test]
fn proposal_identity_matches_python_registry_schema_and_populates_baseline_and_rejects_legacy_receipt()
 {
    let home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    setup_git_workspace(ws.path());

    let skill_id = "id-parity-skill";
    let skill_body = "# ID Parity Skill\nVerify exact fingerprint and baseline identity.\n";
    let fix = install_scoped_skill_and_manifest(ws.path(), skill_id, skill_body, &["src/**"]);

    // Seed a registry baseline for this skill so baseline_identity + baseline_fingerprint populate.
    let reg_dir = ws.path().join(".brigade/skills/registry").join(skill_id);
    fs::create_dir_all(&reg_dir).unwrap();
    fs::write(reg_dir.join("SKILL.md"), "# Baseline\n").unwrap();

    let patch = format!(
        "diff --git a/{rel} b/{rel}\n--- a/{rel}\n+++ b/{rel}\n@@ -1 +1 @@\n-old\n+new\n",
        rel = fix.skill_rel
    );
    write_patch_receipt(
        ws.path(),
        "run-id-hurt-1",
        "2026-12-30T11:00:00+00:00",
        &fix,
        &patch,
        1,
        true,
        false,
    );

    let out = run_brigade(
        &[
            "outcome",
            "reconcile",
            "--target",
            ws.path().to_str().unwrap(),
            "--proposals",
            "--json",
        ],
        ws.path(),
        home.path(),
    );
    assert_eq!(out.status.code(), Some(0), "stderr={}", stderr(&out));

    // Read the filed proposal and verify exact Python `_files_fingerprint`, `_package_identity`, and baseline.
    let inbox_dir = ws.path().join(".brigade/skills/inbox");
    let pjson = fs::read_dir(&inbox_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path().join("proposal.json"))
        .find(|p| p.is_file())
        .expect("expected filed proposal.json");
    let doc: Value = serde_json::from_str(&fs::read_to_string(&pjson).unwrap()).unwrap();

    let mut expected_fp_buf = Vec::new();
    expected_fp_buf.extend_from_slice(b"SKILL.md");
    expected_fp_buf.push(0);
    expected_fp_buf.extend_from_slice(skill_body.as_bytes());
    expected_fp_buf.push(0);
    let expected_fp = sha256_hex(&expected_fp_buf);
    assert_eq!(doc["fingerprint"], expected_fp);
    assert_eq!(doc["unrevised_fingerprint"], expected_fp);
    assert_eq!(
        doc["candidate_identity"].as_str().unwrap().len(),
        64,
        "candidate_identity must be 64-hex canonical_json_digest: {doc}"
    );
    assert_eq!(doc["candidate_identity"], doc["unrevised_identity"]);
    assert_eq!(
        doc["baseline_identity"].as_str().unwrap().len(),
        64,
        "baseline_identity must be populated from registry: {doc}"
    );
    assert_eq!(
        doc["behavioral_contract"]["baseline_fingerprint"],
        doc["baseline_identity"]
    );
    let staged_meta: Value = serde_json::from_str(
        &fs::read_to_string(pjson.parent().unwrap().join("skill/skill.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        staged_meta["behavioral_contract"]["baseline_fingerprint"], doc["baseline_identity"],
        "staged skill.json contract baseline_fingerprint must match proposal baseline_identity: {staged_meta}"
    );

    // Replace install receipt with a legacy `files`-only receipt (no `installed`/`render`/`schema_version`):
    // must classify as `other` (skipped) rather than vouching for a bundled copy.
    let ws2 = TempDir::new().unwrap();
    setup_git_workspace(ws2.path());
    let fix2 =
        install_scoped_skill_and_manifest(ws2.path(), "legacy-rec-skill", skill_body, &["src/**"]);
    fs::write(
        ws2.path()
            .join(".brigade/skills/installs/legacy-rec-skill-claude.json"),
        pyjson::dumps(
            &json!({
                "skill_id": "legacy-rec-skill",
                "target": "claude",
                "source": {
                    "kind": "brigade-bundle",
                    "identity": "brigade://bundled-skills/legacy-rec-skill",
                },
                "files": {
                    "SKILL.md": sha256_hex(skill_body.as_bytes()),
                },
            }),
            Style::Indent2,
        ),
    )
    .unwrap();
    let patch2 = format!(
        "diff --git a/{rel} b/{rel}\n--- a/{rel}\n+++ b/{rel}\n@@ -1 +1 @@\n-old\n+new\n",
        rel = fix2.skill_rel
    );
    write_patch_receipt(
        ws2.path(),
        "run-legacy-hurt-1",
        "2026-12-30T11:00:00+00:00",
        &fix2,
        &patch2,
        1,
        true,
        false,
    );
    let out2 = run_brigade(
        &[
            "outcome",
            "reconcile",
            "--target",
            ws2.path().to_str().unwrap(),
            "--proposals",
            "--json",
        ],
        ws2.path(),
        home.path(),
    );
    assert_eq!(out2.status.code(), Some(0), "stderr={}", stderr(&out2));
    let j2: Value = serde_json::from_str(&stdout(&out2)).unwrap();
    assert_eq!(
        j2["proposals"]["filed"], 0,
        "legacy files-only receipt must not vouch for bundled copy: {j2}"
    );
    assert_eq!(j2["proposals"]["skipped"], 1, "{j2}");
}

#[test]
fn staleness_normalizes_provider_prefixed_models_and_caps_contract_fields_and_respects_report_version()
 {
    let home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    setup_git_workspace(ws.path());

    // Roster with provider-prefixed retired model (`openai` + `codex/gpt-5.4`).
    let roster_path = ws.path().join(".brigade/test-roster.json");
    fs::write(
        &roster_path,
        pyjson::dumps(
            &json!({
                "retired_models": [
                    {"provider": "openai", "family": "codex/gpt-5.4"}
                ]
            }),
            Style::Indent2,
        ),
    )
    .unwrap();
    fs::write(
        ws.path().join(".brigade/memory-care.toml"),
        format!(
            "[instruction_staleness]\nroster_file = \"{}\"\nhome_root = \"{}\"\nworkspace_roots = [\"{}\"]\n",
            roster_path.display(),
            home.path().display(),
            ws.path().display()
        ),
    )
    .unwrap();
    fs::write(
        ws.path().join("AGENTS.md"),
        "# Notes\nLegacy gpt-5.4 hint.\n",
    )
    .unwrap();

    // Pre-seed a version: 2 ratchet report: `instruction-staleness --report` must refuse and NOT overwrite it.
    let report_path = ws
        .path()
        .join(".brigade/memory-care/outcome/ratchet-report.json");
    fs::create_dir_all(report_path.parent().unwrap()).unwrap();
    fs::write(&report_path, r#"{"version": 2, "future": true}"#).unwrap();

    let out_v2 = run_brigade(
        &[
            "outcome",
            "instruction-staleness",
            "--target",
            ws.path().to_str().unwrap(),
            "--report",
            "--json",
        ],
        ws.path(),
        home.path(),
    );
    assert_ne!(
        out_v2.status.code(),
        Some(0),
        "unknown report version must fail closed rather than silently overwrite"
    );
    let report_after: Value =
        serde_json::from_str(&fs::read_to_string(&report_path).unwrap()).unwrap();
    assert_eq!(
        report_after["version"], 2,
        "unknown report version must not be overwritten: {report_after}"
    );

    // Now remove the v2 report and run `instruction-staleness --report --json` to verify
    // `codex/gpt-5.4` normalization and 4000-char contract cap.
    fs::remove_file(&report_path).unwrap();
    let out = run_brigade(
        &[
            "outcome",
            "instruction-staleness",
            "--target",
            ws.path().to_str().unwrap(),
            "--report",
            "--json",
        ],
        ws.path(),
        home.path(),
    );
    assert_eq!(out.status.code(), Some(0), "stderr={}", stderr(&out));
    let j: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(j["total"], 1, "codex/gpt-5.4 must match bare gpt-5.4: {j}");
    assert_eq!(j["findings"][0]["detail"], "gpt-5.4");

    // Verify filed cleanup proposal contract fields respect the 4000-char cap.
    let inbox_dir = ws.path().join(".brigade/skills/inbox");
    for entry in fs::read_dir(&inbox_dir).unwrap().flatten() {
        let pjson = entry.path().join("proposal.json");
        if !pjson.is_file() {
            continue;
        }
        let doc: Value = serde_json::from_str(&fs::read_to_string(&pjson).unwrap()).unwrap();
        let af = doc["behavioral_contract"]["addressed_failure"]
            .as_str()
            .unwrap();
        let desc = doc["behavioral_contract"]["expected_observable_behavior"][0]["description"]
            .as_str()
            .unwrap();
        assert!(af.chars().count() <= 4000);
        assert!(desc.chars().count() <= 4000);
    }
}

#[test]
fn scorecard_audit_classify_band_and_report_write_warning_match_python_parity() {
    let home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    setup_git_workspace(ws.path());

    // 1. Skill with helped=0, hurt=1 -> must classify as `unseen` (not `candidate`).
    let fix_hurt = install_scoped_skill_and_manifest(
        ws.path(),
        "hurt-only-skill",
        "# Hurt Only\n",
        &["src/**"],
    );
    let patch_hurt = format!(
        "diff --git a/{rel} b/{rel}\n--- a/{rel}\n+++ b/{rel}\n@@ -1 +1 @@\n-old\n+new\n",
        rel = fix_hurt.skill_rel
    );
    write_patch_receipt(
        ws.path(),
        "run-band-hurt-1",
        "2026-12-30T11:00:00+00:00",
        &fix_hurt,
        &patch_hurt,
        1,
        true,
        false,
    );

    // 2. Skill with helped=2 and 2 passing utility trials (utility complete) -> `candidate` (not `provisional`).
    let fix_cand = install_scoped_skill_and_manifest(
        ws.path(),
        "utility-complete-skill",
        "# Utility Complete\n",
        &["src/**"],
    );
    let patch_cand = format!(
        "diff --git a/{rel} b/{rel}\n--- a/{rel}\n+++ b/{rel}\n@@ -1 +1 @@\n-old\n+new\n",
        rel = fix_cand.skill_rel
    );
    for idx in 1..=2 {
        write_patch_receipt(
            ws.path(),
            &format!("run-band-cand-{idx}"),
            &format!("2026-12-30T11:0{idx}:00+00:00"),
            &fix_cand,
            &patch_cand,
            0,
            true,
            false,
        );
    }

    let audit_out = run_brigade(
        &[
            "outcome",
            "backfill",
            "scorecard",
            "--target",
            ws.path().to_str().unwrap(),
            "--json",
        ],
        ws.path(),
        home.path(),
    );
    assert_eq!(
        audit_out.status.code(),
        Some(0),
        "stderr={}",
        stderr(&audit_out)
    );
    let audit: Value = serde_json::from_str(&stdout(&audit_out)).unwrap();
    assert_eq!(
        audit["exploration_bands"]["unseen"], 1,
        "helped=0 hurt=1 must be unseen: {audit}"
    );
    assert_eq!(
        audit["exploration_bands"]["candidate"], 1,
        "helped=2 with utility complete must be candidate: {audit}"
    );
    assert_eq!(
        audit["exploration_bands"]["provisional"], 0,
        "utility complete skill must not be provisional: {audit}"
    );

    // 3. Reconcile `--report` with a symlinked report path must warn on stderr and still exit 0!
    let report_path = ws
        .path()
        .join(".brigade/memory-care/outcome/ratchet-report.json");
    fs::create_dir_all(report_path.parent().unwrap()).unwrap();
    let target_outside = home.path().join("outside-report.json");
    fs::write(&target_outside, "{}").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target_outside, &report_path).unwrap();

    let rec_out = run_brigade(
        &[
            "outcome",
            "reconcile",
            "--target",
            ws.path().to_str().unwrap(),
            "--report",
            "--json",
        ],
        ws.path(),
        home.path(),
    );
    assert_eq!(
        rec_out.status.code(),
        Some(0),
        "advisory report write error must not fail reconcile: stderr={}",
        stderr(&rec_out)
    );
    assert!(
        stderr(&rec_out).contains("warning: could not write ratchet report"),
        "expected stderr warning, got: {}",
        stderr(&rec_out)
    );
}
