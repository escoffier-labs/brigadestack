//! Integration tests for `brigade operator`.
//!
//! All tests isolate `HOME`, `XDG_*`, `PATH` (when mocking external tools), and
//! target directories under `tempfile::TempDir`.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::TempDir;

fn run_brigade(home: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let xdg_cfg = home.join(".config");
    let xdg_data = home.join(".local/share");
    let xdg_cache = home.join(".cache");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_brigade"));
    cmd.args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_DATA_HOME", &xdg_data)
        .env("XDG_CACHE_HOME", &xdg_cache)
        .env("BRIGADE_OPERATOR_DISABLE_SURFACE_PROBES", "1");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("run brigade")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

#[test]
fn operator_help_lists_all_subcommands() {
    let home = TempDir::new().unwrap();
    let out = run_brigade(home.path(), &["operator", "--help"], &[]);
    assert!(out.status.success());
    let text = stdout(&out);
    for sub in [
        "guide",
        "status",
        "doctor",
        "verify-harness",
        "checkup",
        "adopt",
        "surfaces",
        "migration",
        "sync-tools",
        "sync-mcp",
        "quickstart",
    ] {
        assert!(
            text.contains(sub),
            "missing subcommand {sub} in operator --help:\n{text}"
        );
    }
}

#[test]
fn operator_guide_supports_both_profiles_text_and_json() {
    let home = TempDir::new().unwrap();
    for profile in ["local-operator", "internal-dogfood"] {
        let out = run_brigade(
            home.path(),
            &["operator", "guide", "--profile", profile, "--json"],
            &[],
        );
        assert_eq!(out.status.code(), Some(0));
        let val: Value = serde_json::from_str(&stdout(&out)).unwrap();
        assert_eq!(val["profile"], profile);
        assert!(val["workflow"].as_array().is_some_and(|a| !a.is_empty()));

        let text = run_brigade(
            home.path(),
            &["operator", "guide", "--profile", profile],
            &[],
        );
        assert_eq!(text.status.code(), Some(0));
        assert!(stdout(&text).contains(&format!("profile: {profile}")));
    }
}

#[test]
fn operator_status_doctor_and_verify_harness_lifecycle() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let t = target.path().to_str().unwrap();

    // Fresh workspace: operator doctor fails (missing .brigade/config.json) with exit 1.
    let doc_before = run_brigade(
        home.path(),
        &[
            "operator",
            "doctor",
            "--target",
            t,
            "--profile",
            "local-operator",
            "--json",
        ],
        &[],
    );
    assert_eq!(doc_before.status.code(), Some(1));
    let doc_json: Value = serde_json::from_str(&stdout(&doc_before)).unwrap();
    assert_eq!(doc_json["ready"], false);

    // Initialize workspace via `brigade init`.
    let init = run_brigade(
        home.path(),
        &[
            "init",
            "--target",
            t,
            "--depth",
            "repo",
            "--harnesses",
            "codex",
            "--no-care",
        ],
        &[],
    );
    assert_eq!(init.status.code(), Some(0), "stderr={}", stderr(&init));

    let status = run_brigade(
        home.path(),
        &[
            "operator",
            "status",
            "--target",
            t,
            "--profile",
            "local-operator",
            "--json",
        ],
        &[],
    );
    assert_eq!(status.status.code(), Some(0));
    let st_json: Value = serde_json::from_str(&stdout(&status)).unwrap();
    assert_eq!(st_json["workspace"]["config_exists"], true);
    assert_eq!(st_json["workspace"]["depth"], "repo");

    let doc_after = run_brigade(
        home.path(),
        &[
            "operator",
            "doctor",
            "--target",
            t,
            "--profile",
            "local-operator",
            "--json",
        ],
        &[],
    );
    assert_eq!(doc_after.status.code(), Some(0));
    let doc_after_json: Value = serde_json::from_str(&stdout(&doc_after)).unwrap();
    assert_eq!(doc_after_json["ready"], true);

    // Before handoff-sources watches the codex inbox, verify-harness fails closed (exit 1).
    let vh_unwatched = run_brigade(
        home.path(),
        &[
            "operator",
            "verify-harness",
            "--target",
            t,
            "--harness",
            "codex",
            "--json",
        ],
        &[],
    );
    assert_eq!(vh_unwatched.status.code(), Some(1));
    let vhu_json: Value = serde_json::from_str(&stdout(&vh_unwatched)).unwrap();
    assert_eq!(vhu_json["ready"], false);

    // Watch the codex inbox via handoff-sources.json and ensure inbox exists.
    fs::create_dir_all(target.path().join(".codex/memory-handoffs")).unwrap();
    fs::write(
        target.path().join(".brigade/handoff-sources.json"),
        serde_json::json!({
            "version": 1,
            "sources": [{"path": ".codex/memory-handoffs", "harness": "codex"}]
        })
        .to_string(),
    )
    .unwrap();

    let vh = run_brigade(
        home.path(),
        &[
            "operator",
            "verify-harness",
            "--target",
            t,
            "--harness",
            "codex",
            "--json",
        ],
        &[],
    );
    assert_eq!(vh.status.code(), Some(0), "stdout={}", stdout(&vh));
    let vh_json: Value = serde_json::from_str(&stdout(&vh)).unwrap();
    assert_eq!(vh_json["harness"], "codex");
    assert_eq!(vh_json["ready"], true);

    // Invalid target directory returns exit 2.
    let bad_target = target.path().join("does-not-exist");
    let bad = run_brigade(
        home.path(),
        &[
            "operator",
            "status",
            "--target",
            bad_target.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn operator_checkup_surfaces_presets_and_validation() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let t = target.path().to_str().unwrap();

    let list = run_brigade(
        home.path(),
        &["operator", "checkup", "--list-surfaces", "--json"],
        &[],
    );
    assert_eq!(list.status.code(), Some(0));
    let list_json: Value = serde_json::from_str(&stdout(&list)).unwrap();
    assert!(list_json["surfaces"].as_array().unwrap().len() >= 10);
    assert!(list_json["presets"]["evidence-loop"].is_array());
    assert!(list_json["presets"]["fast"].is_array());

    let conflict = run_brigade(
        home.path(),
        &[
            "operator",
            "checkup",
            "--target",
            t,
            "--preset",
            "evidence-loop",
            "--surface",
            "doctor",
        ],
        &[],
    );
    assert_eq!(conflict.status.code(), Some(2));

    let unknown = run_brigade(
        home.path(),
        &["operator", "checkup", "--target", t, "--surface", "bogus"],
        &[],
    );
    assert_eq!(unknown.status.code(), Some(2));

    // Fresh workspace with no verify receipts fails closed on `--surface work`.
    let run = run_brigade(
        home.path(),
        &[
            "operator",
            "checkup",
            "--target",
            t,
            "--surface",
            "work",
            "--json",
        ],
        &[],
    );
    assert_eq!(run.status.code(), Some(1));
    let run_json: Value = serde_json::from_str(&stdout(&run)).unwrap();
    assert_eq!(run_json["surface_count"], 1);
    assert_eq!(run_json["surfaces"][0]["name"], "work");
    assert_eq!(run_json["surfaces"][0]["ready"], false);

    // Unported surfaces (tools/skills/security) report exit_code 3, not a false pass.
    let unported = run_brigade(
        home.path(),
        &[
            "operator",
            "checkup",
            "--target",
            t,
            "--surface",
            "tools",
            "--json",
        ],
        &[],
    );
    assert_eq!(unported.status.code(), Some(1));
    let unported_json: Value = serde_json::from_str(&stdout(&unported)).unwrap();
    assert_eq!(unported_json["surfaces"][0]["ready"], false);
    assert_eq!(unported_json["surfaces"][0]["exit_code"], 3);
}

#[test]
fn operator_adopt_surfaces_and_migration_flow() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let t = target.path().to_str().unwrap();

    let plan = run_brigade(
        home.path(),
        &["operator", "adopt", "plan", "--target", t, "--json"],
        &[],
    );
    assert_eq!(plan.status.code(), Some(0));
    let plan_json: Value = serde_json::from_str(&stdout(&plan)).unwrap();
    assert_eq!(plan_json["status"], "unmanaged");
    assert_eq!(plan_json["privacy"]["raw_crontab_lines_included"], false);

    let capture = run_brigade(
        home.path(),
        &["operator", "adopt", "capture", "--target", t, "--json"],
        &[],
    );
    assert_eq!(capture.status.code(), Some(0));
    assert!(
        target
            .path()
            .join(".brigade/operator/adoption/latest.json")
            .is_file()
    );

    // Before surface capture, surfaces list reports missing-capture and surfaces doctor exits 1.
    let list_missing = run_brigade(
        home.path(),
        &["operator", "surfaces", "list", "--target", t, "--json"],
        &[],
    );
    assert_eq!(list_missing.status.code(), Some(0));
    let lm_json: Value = serde_json::from_str(&stdout(&list_missing)).unwrap();
    assert_eq!(lm_json["status"], "missing-capture");

    let sdoc_before = run_brigade(
        home.path(),
        &["operator", "surfaces", "doctor", "--target", t, "--json"],
        &[],
    );
    assert_eq!(sdoc_before.status.code(), Some(1));

    // Capture surfaces (with probes disabled -> 0 records, ready after capture).
    let sc = run_brigade(
        home.path(),
        &["operator", "surfaces", "capture", "--target", t, "--json"],
        &[],
    );
    assert_eq!(sc.status.code(), Some(0));
    let sdoc_after = run_brigade(
        home.path(),
        &["operator", "surfaces", "doctor", "--target", t, "--json"],
        &[],
    );
    assert_eq!(sdoc_after.status.code(), Some(0));

    // Migration doctor blocks until workspace config exists.
    let mdoc_before = run_brigade(
        home.path(),
        &["operator", "migration", "doctor", "--target", t, "--json"],
        &[],
    );
    assert_eq!(mdoc_before.status.code(), Some(1));

    // Initialize workspace -> migration doctor passes.
    let init = run_brigade(
        home.path(),
        &[
            "init",
            "--target",
            t,
            "--depth",
            "repo",
            "--harnesses",
            "none",
            "--no-care",
        ],
        &[],
    );
    assert_eq!(init.status.code(), Some(0));

    let mstatus = run_brigade(
        home.path(),
        &["operator", "migration", "status", "--target", t, "--json"],
        &[],
    );
    assert_eq!(mstatus.status.code(), Some(0));
    let ms_json: Value = serde_json::from_str(&stdout(&mstatus)).unwrap();
    assert_eq!(ms_json["status"], "ready");

    let mdoc_after = run_brigade(
        home.path(),
        &["operator", "migration", "doctor", "--target", t, "--json"],
        &[],
    );
    assert_eq!(mdoc_after.status.code(), Some(0));

    // Pending JSONL work imports in .brigade/work/imports/inbox.jsonl are counted.
    let inbox_path = target.path().join(".brigade/work/imports/inbox.jsonl");
    fs::create_dir_all(inbox_path.parent().unwrap()).unwrap();
    fs::write(
        &inbox_path,
        "{\"id\":\"imp-1\",\"source\":\"operator-migration\",\"status\":\"pending\",\"metadata\":{\"surface\":\"shell_crontab\"}}\n",
    )
    .unwrap();
    let mstatus_pending = run_brigade(
        home.path(),
        &["operator", "migration", "status", "--target", t, "--json"],
        &[],
    );
    assert_eq!(mstatus_pending.status.code(), Some(0));
    let msp_json: Value = serde_json::from_str(&stdout(&mstatus_pending)).unwrap();
    assert_eq!(msp_json["status"], "in-progress");
    assert_eq!(msp_json["work"]["pending_import_count"], 1);

    let st_pending = run_brigade(
        home.path(),
        &[
            "operator",
            "status",
            "--target",
            t,
            "--profile",
            "local-operator",
            "--json",
        ],
        &[],
    );
    assert_eq!(st_pending.status.code(), Some(0));
    let stp_json: Value = serde_json::from_str(&stdout(&st_pending)).unwrap();
    assert_eq!(stp_json["work"]["pending_import_count"], 1);
}

#[cfg(unix)]
#[test]
fn operator_surfaces_capture_redacts_raw_crontab_and_supports_review() {
    use std::os::unix::fs::PermissionsExt;

    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let bin_dir = TempDir::new().unwrap();
    let t = target.path().to_str().unwrap();

    // Create a mock `crontab` binary emitting a secret-looking line.
    let mock_crontab = bin_dir.path().join("crontab");
    fs::write(
        &mock_crontab,
        "#!/bin/sh\necho '*/5 * * * * SECRET_TOKEN=supersecret123 /usr/local/bin/private-job.sh'\n",
    )
    .unwrap();
    let mut perms = fs::metadata(&mock_crontab).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&mock_crontab, perms).unwrap();

    let cap = run_brigade(
        home.path(),
        &["operator", "surfaces", "capture", "--target", t, "--json"],
        &[
            ("BRIGADE_OPERATOR_DISABLE_SURFACE_PROBES", "0"),
            ("PATH", bin_dir.path().to_str().unwrap()),
        ],
    );
    assert_eq!(cap.status.code(), Some(0), "stderr={}", stderr(&cap));
    let cap_stdout = stdout(&cap);
    let latest_raw =
        fs::read_to_string(target.path().join(".brigade/operator/surfaces/latest.json")).unwrap();
    for forbidden in ["SECRET_TOKEN", "supersecret123", "private-job.sh"] {
        assert!(!cap_stdout.contains(forbidden));
        assert!(!latest_raw.contains(forbidden));
    }

    // Reject path/secret in review reason.
    let bad_reason = run_brigade(
        home.path(),
        &[
            "operator",
            "surfaces",
            "review",
            "--target",
            t,
            "--surface",
            "shell_crontab",
            "--status",
            "external-ok",
            "--all",
            "--reason",
            "/etc/secret",
        ],
        &[],
    );
    assert_eq!(bad_reason.status.code(), Some(2));

    // Valid review classifies the captured record.
    let rev = run_brigade(
        home.path(),
        &[
            "operator",
            "surfaces",
            "review",
            "--target",
            t,
            "--surface",
            "shell_crontab",
            "--status",
            "external-ok",
            "--all",
            "--reason",
            "reviewed-external-ownership",
            "--json",
        ],
        &[],
    );
    assert_eq!(rev.status.code(), Some(0), "stderr={}", stderr(&rev));
    let rev_json: Value = serde_json::from_str(&stdout(&rev)).unwrap();
    assert_eq!(rev_json["reviewed_count"], 1);

    let reviews = run_brigade(
        home.path(),
        &[
            "operator",
            "surfaces",
            "reviews",
            "--target",
            t,
            "--surface",
            "shell_crontab",
            "--json",
        ],
        &[],
    );
    assert_eq!(reviews.status.code(), Some(0));
    let rv_json: Value = serde_json::from_str(&stdout(&reviews)).unwrap();
    assert_eq!(rv_json["reviewed_count"], 1);
    assert_eq!(rv_json["unreviewed_count"], 0);

    // A failing probe (e.g. `no crontab for <user>`) must never leak stderr into captures.
    fs::write(
        &mock_crontab,
        "#!/bin/sh\necho 'no crontab for secret-local-account' >&2\nexit 1\n",
    )
    .unwrap();
    let fail_cap = run_brigade(
        home.path(),
        &["operator", "surfaces", "capture", "--target", t, "--json"],
        &[
            ("BRIGADE_OPERATOR_DISABLE_SURFACE_PROBES", "0"),
            ("PATH", bin_dir.path().to_str().unwrap()),
        ],
    );
    assert_eq!(fail_cap.status.code(), Some(0));
    let fail_stdout = stdout(&fail_cap);
    let fail_latest =
        fs::read_to_string(target.path().join(".brigade/operator/surfaces/latest.json")).unwrap();
    assert!(!fail_stdout.contains("secret-local-account"));
    assert!(!fail_latest.contains("secret-local-account"));
}
