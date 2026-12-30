//! Integration tests for `brigade operator`.
//!
//! All tests isolate `HOME`, `XDG_*`, `PATH` (when mocking external tools), and
//! target directories under `tempfile::TempDir`.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::TempDir;

fn run_brigade(home: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let xdg_cfg = home.join(".config");
    let xdg_data = home.join(".local/share");
    let xdg_cache = home.join(".cache");
    let empty_bin = home.join(".empty-bin");
    let _ = fs::create_dir_all(&empty_bin);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_brigade"));
    cmd.args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_DATA_HOME", &xdg_data)
        .env("XDG_CACHE_HOME", &xdg_cache)
        .env("PATH", &empty_bin);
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

fn json_keys(val: &Value) -> BTreeSet<String> {
    val.as_object()
        .expect("json object")
        .keys()
        .cloned()
        .collect()
}

#[test]
fn operator_help_lists_all_subcommands_and_quickstart_defaults() {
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

    let qs_help = run_brigade(home.path(), &["operator", "quickstart", "--help"], &[]);
    assert!(qs_help.status.success());
    let qs_text = stdout(&qs_help);
    assert!(
        qs_text.contains("[default: repo]"),
        "quickstart --depth should default to repo:\n{qs_text}"
    );
    assert!(
        qs_text.contains("[default: codex]"),
        "quickstart --harnesses should default to codex:\n{qs_text}"
    );
}

#[test]
fn operator_guide_matches_python_schema_and_text() {
    let home = TempDir::new().unwrap();
    let expected_keys: BTreeSet<String> = [
        "boundaries",
        "handoff_expectations",
        "onboarding_command",
        "profile",
        "purpose",
        "startup_commands",
        "tool_sync_command",
    ]
    .into_iter()
    .map(String::from)
    .collect();

    for profile in ["local-operator", "internal-dogfood"] {
        let out = run_brigade(
            home.path(),
            &["operator", "guide", "--profile", profile, "--json"],
            &[],
        );
        assert_eq!(out.status.code(), Some(0));
        let val: Value = serde_json::from_str(&stdout(&out)).unwrap();
        assert_eq!(json_keys(&val), expected_keys);
        assert_eq!(val["profile"], profile);
        assert!(
            val["startup_commands"]
                .as_array()
                .is_some_and(|a| a.len() == 2)
        );
        assert_eq!(
            val["onboarding_command"],
            "brigade operator quickstart --target ."
        );
        assert_eq!(
            val["tool_sync_command"],
            "brigade operator sync-tools --target ."
        );

        let text = run_brigade(
            home.path(),
            &["operator", "guide", "--profile", profile],
            &[],
        );
        assert_eq!(text.status.code(), Some(0));
        let t = stdout(&text);
        assert!(t.contains("operator guide"));
        assert!(t.contains(&format!("profile: {profile}")));
        assert!(t.contains("startup:"));
        assert!(t.contains("onboard:"));
        assert!(t.contains("sync_tools:"));
        assert!(t.contains("handoffs:"));
        assert!(t.contains("boundaries:"));
    }
}

#[test]
fn operator_status_doctor_and_verify_harness_match_python_contracts() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let t = target.path().to_str().unwrap();

    // Fresh workspace with internal-dogfood profile: status exits 1 (issues > 0) and matches Python keys.
    let status_dogfood = run_brigade(
        home.path(),
        &[
            "operator",
            "status",
            "--target",
            t,
            "--profile",
            "internal-dogfood",
            "--json",
        ],
        &[],
    );
    assert_eq!(status_dogfood.status.code(), Some(1));
    let st_df: Value = serde_json::from_str(&stdout(&status_dogfood)).unwrap();
    let expected_status_keys: BTreeSet<String> = [
        "brigade",
        "checks",
        "content_guard",
        "dogfood",
        "issue_count",
        "legacy_cloud_rows",
        "machine",
        "profile",
        "repo",
        "security",
        "target",
        "top_issue",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(json_keys(&st_df), expected_status_keys);
    assert!(st_df["issue_count"].as_u64().unwrap() > 0);
    assert_eq!(st_df["dogfood"]["ready"], false);

    // Doctor with internal-dogfood fails closed and matches Python keys.
    let doc_df = run_brigade(
        home.path(),
        &[
            "operator",
            "doctor",
            "--target",
            t,
            "--profile",
            "internal-dogfood",
            "--json",
        ],
        &[],
    );
    assert_eq!(doc_df.status.code(), Some(1));
    let doc_df_json: Value = serde_json::from_str(&stdout(&doc_df)).unwrap();
    let expected_doctor_keys: BTreeSet<String> = [
        "blockers",
        "blocking_issue_count",
        "content_guard",
        "local_only_notes",
        "next_command",
        "operator_status",
        "profile",
        "ready",
        "target",
        "tool_health",
        "tracked_vs_generated",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(json_keys(&doc_df_json), expected_doctor_keys);
    assert_eq!(doc_df_json["ready"], false);
    assert!(doc_df_json["blocking_issue_count"].as_u64().unwrap() > 0);

    // Local-operator profile on fresh dir has 0 blocking issues in Python.
    let status_local = run_brigade(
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
    assert_eq!(status_local.status.code(), Some(0));
    let st_loc: Value = serde_json::from_str(&stdout(&status_local)).unwrap();
    assert_eq!(st_loc["issue_count"], 0);

    let doc_local = run_brigade(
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
    assert_eq!(doc_local.status.code(), Some(0));
    let doc_loc_json: Value = serde_json::from_str(&stdout(&doc_local)).unwrap();
    assert_eq!(doc_loc_json["ready"], true);

    // verify-harness on non-writer harness `openclaw` fails closed with supported: false.
    let vh_openclaw = run_brigade(
        home.path(),
        &[
            "operator",
            "verify-harness",
            "--target",
            t,
            "--harness",
            "openclaw",
            "--json",
        ],
        &[],
    );
    assert_eq!(vh_openclaw.status.code(), Some(1));
    let vho: Value = serde_json::from_str(&stdout(&vh_openclaw)).unwrap();
    assert_eq!(vho["supported"], false);
    assert_eq!(vho["handoff_inbox"], Value::Null);
    assert_eq!(vho["ready"], false);
    assert_eq!(vho["issue_count"], 1);
    assert_eq!(vho["checks"][0]["name"], "handoff_writer");

    // verify-harness on hermes returns exit 3 (unported adapter checks).
    let vh_hermes = run_brigade(
        home.path(),
        &[
            "operator",
            "verify-harness",
            "--target",
            t,
            "--harness",
            "hermes",
            "--json",
        ],
        &[],
    );
    assert_eq!(vh_hermes.status.code(), Some(1));
    let vh_hermes_json: Value = serde_json::from_str(&stdout(&vh_hermes)).unwrap();
    assert_eq!(vh_hermes_json["harness"], "hermes");
    assert_eq!(vh_hermes_json["ready"], false);

    // Initialize workspace and verify codex writer harness.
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
    assert_eq!(vhu_json["supported"], true);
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
    let expected_vh_keys: BTreeSet<String> = [
        "checks",
        "handoff_inbox",
        "harness",
        "issue_count",
        "local_only_notes",
        "next_command",
        "ready",
        "supported",
        "target",
        "warning_count",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(json_keys(&vh_json), expected_vh_keys);
    assert_eq!(vh_json["harness"], "codex");
    assert_eq!(vh_json["supported"], true);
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

#[cfg(unix)]
#[test]
fn operator_status_ignores_non_executable_codex_on_path() {
    use std::os::unix::fs::PermissionsExt;

    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let bin_dir = TempDir::new().unwrap();
    let fake_codex = bin_dir.path().join("codex");
    fs::write(&fake_codex, "# not executable\n").unwrap();
    fs::set_permissions(&fake_codex, fs::Permissions::from_mode(0o644)).unwrap();

    let out = run_brigade(
        home.path(),
        &[
            "operator",
            "status",
            "--target",
            target.path().to_str().unwrap(),
            "--profile",
            "internal-dogfood",
            "--json",
        ],
        &[("PATH", bin_dir.path().to_str().unwrap())],
    );
    assert_eq!(out.status.code(), Some(1));
    let val: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(val["machine"]["codex_path"], Value::Null);
}

#[test]
fn operator_checkup_catalog_conflicts_empty_selection_and_schema() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let t = target.path().to_str().unwrap();

    // --list-surfaces matches exact Python keys and only exposes evidence-loop preset.
    let list = run_brigade(
        home.path(),
        &["operator", "checkup", "--list-surfaces", "--json"],
        &[],
    );
    assert_eq!(list.status.code(), Some(0));
    let list_json: Value = serde_json::from_str(&stdout(&list)).unwrap();
    let expected_list_keys: BTreeSet<String> = [
        "default_surfaces",
        "optional_surfaces",
        "presets",
        "surface_names",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(json_keys(&list_json), expected_list_keys);
    assert_eq!(list_json["presets"].as_object().unwrap().len(), 1);
    assert!(list_json["presets"]["evidence-loop"].is_array());

    // --list-surfaces combined with --surface or --preset exits 2.
    for args in [
        &[
            "operator",
            "checkup",
            "--list-surfaces",
            "--surface",
            "doctor",
        ][..],
        &[
            "operator",
            "checkup",
            "--list-surfaces",
            "--preset",
            "evidence-loop",
        ][..],
        &[
            "operator",
            "checkup",
            "--target",
            t,
            "--preset",
            "evidence-loop",
            "--surface",
            "doctor",
        ][..],
        &["operator", "checkup", "--target", t, "--surface", ","][..],
        &["operator", "checkup", "--target", t, "--surface", "bogus"][..],
    ] {
        let res = run_brigade(home.path(), args, &[]);
        assert_eq!(
            res.status.code(),
            Some(2),
            "expected exit 2 for {args:?}, got {:?} stderr={}",
            res.status.code(),
            stderr(&res)
        );
    }

    // Scoped optional surface returns Python schema including `details` and exit_code 3.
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
    let expected_checkup_keys: BTreeSet<String> = [
        "blocking_surface_count",
        "loop",
        "next_command",
        "overall_ready",
        "profile",
        "ready",
        "selected_ready",
        "selected_surfaces",
        "skipped_surfaces",
        "surfaces",
        "target",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(json_keys(&run_json), expected_checkup_keys);
    assert_eq!(run_json["overall_ready"], Value::Null);
    assert_eq!(run_json["selected_surfaces"], serde_json::json!(["work"]));
    assert_eq!(run_json["surfaces"][0]["name"], "work");
    assert_eq!(run_json["surfaces"][0]["exit_code"], 1);
    assert!(run_json["surfaces"][0]["details"].is_object());

    // Ported default surface (tools) passes on a clean workspace without broken tools.json.
    let tools_surface = run_brigade(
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
    assert_eq!(tools_surface.status.code(), Some(0));
    let tools_json: Value = serde_json::from_str(&stdout(&tools_surface)).unwrap();
    assert_eq!(tools_json["surfaces"][0]["ready"], true);
    assert_eq!(tools_json["surfaces"][0]["exit_code"], 0);

    // Unscoped default checkup populates `loop` with graph, ledger, and context_eval.
    let full = run_brigade(
        home.path(),
        &["operator", "checkup", "--target", t, "--json"],
        &[],
    );
    assert_eq!(full.status.code(), Some(1));
    let full_json: Value = serde_json::from_str(&stdout(&full)).unwrap();
    assert!(full_json["loop"]["graph"].is_object());
    assert!(full_json["loop"]["ledger"].is_object());
    assert!(full_json["loop"]["context_eval"].is_object());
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

    // Capture surfaces (isolated empty PATH -> 0 records, ready after capture).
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

    // Pending JSONL work imports in .brigade/work/imports/inbox.jsonl are counted by migration status.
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
}

#[cfg(unix)]
#[test]
fn operator_surfaces_capture_redacts_crontab_openclaw_pm2_and_validates_secrets() {
    use std::os::unix::fs::PermissionsExt;

    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let bin_dir = TempDir::new().unwrap();
    let t = target.path().to_str().unwrap();

    // Mock crontab, openclaw, and pm2 emitting sensitive names/secrets.
    let mock_crontab = bin_dir.path().join("crontab");
    fs::write(
        &mock_crontab,
        "#!/bin/sh\necho '*/5 * * * * SECRET_TOKEN=supersecret123 /usr/local/bin/private-job.sh'\n",
    )
    .unwrap();
    fs::set_permissions(&mock_crontab, fs::Permissions::from_mode(0o755)).unwrap();

    let mock_openclaw = bin_dir.path().join("openclaw");
    fs::write(
        &mock_openclaw,
        "#!/bin/sh\necho '[{\"name\":\"secret-openclaw-job\",\"enabled\":true,\"schedule\":\"0 * * * *\"}]'\n",
    )
    .unwrap();
    fs::set_permissions(&mock_openclaw, fs::Permissions::from_mode(0o755)).unwrap();

    let mock_pm2 = bin_dir.path().join("pm2");
    fs::write(
        &mock_pm2,
        "#!/bin/sh\necho '[{\"name\":\"secret-pm2-worker\",\"pm2_env\":{\"status\":\"online\",\"exec_mode\":\"fork\"}}]'\n",
    )
    .unwrap();
    fs::set_permissions(&mock_pm2, fs::Permissions::from_mode(0o755)).unwrap();

    let cap = run_brigade(
        home.path(),
        &["operator", "surfaces", "capture", "--target", t, "--json"],
        &[("PATH", bin_dir.path().to_str().unwrap())],
    );
    assert_eq!(cap.status.code(), Some(0), "stderr={}", stderr(&cap));
    let cap_stdout = stdout(&cap);
    let latest_raw =
        fs::read_to_string(target.path().join(".brigade/operator/surfaces/latest.json")).unwrap();
    for forbidden in [
        "SECRET_TOKEN",
        "supersecret123",
        "private-job.sh",
        "secret-openclaw-job",
        "secret-pm2-worker",
    ] {
        assert!(!cap_stdout.contains(forbidden), "leaked {forbidden}");
        assert!(!latest_raw.contains(forbidden), "leaked {forbidden}");
    }

    // Reject path, colon-delimited secrets, and common token prefixes in review reason.
    let slack_sample = format!("{}{}", "xox", "b-1234567890");
    for bad in [
        "/etc/secret",
        "password: mysecret123",
        "token: abcdefghijklmnop",
        "gho_1234567890abcdef",
        "github_pat_1234567890",
        slack_sample.as_str(),
    ] {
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
                bad,
            ],
            &[],
        );
        assert_eq!(
            bad_reason.status.code(),
            Some(2),
            "expected exit 2 for secret/path reason {bad:?}"
        );
    }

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

    // A failing probe (e.g. `no crontab for <user>`) must never leak stderr into captures.
    fs::write(
        &mock_crontab,
        "#!/bin/sh\necho 'no crontab for secret-local-account' >&2\nexit 1\n",
    )
    .unwrap();
    let fail_cap = run_brigade(
        home.path(),
        &["operator", "surfaces", "capture", "--target", t, "--json"],
        &[("PATH", bin_dir.path().to_str().unwrap())],
    );
    assert_eq!(fail_cap.status.code(), Some(0));
    let fail_stdout = stdout(&fail_cap);
    let fail_latest =
        fs::read_to_string(target.path().join(".brigade/operator/surfaces/latest.json")).unwrap();
    assert!(!fail_stdout.contains("secret-local-account"));
    assert!(!fail_latest.contains("secret-local-account"));
    assert!(fail_latest.contains("\"exit 1\""));
}

#[cfg(unix)]
#[test]
fn operator_surfaces_probe_enforces_8s_timeout() {
    use std::os::unix::fs::PermissionsExt;

    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let bin_dir = TempDir::new().unwrap();
    let t = target.path().to_str().unwrap();

    // Mock crontab that hangs longer than the 8s timeout.
    let mock_crontab = bin_dir.path().join("crontab");
    fs::write(&mock_crontab, "#!/bin/sh\nexec /bin/sleep 30\n").unwrap();
    fs::set_permissions(&mock_crontab, fs::Permissions::from_mode(0o755)).unwrap();

    let cap = run_brigade(
        home.path(),
        &["operator", "surfaces", "capture", "--target", t, "--json"],
        &[("PATH", bin_dir.path().to_str().unwrap())],
    );
    assert_eq!(cap.status.code(), Some(0), "stderr={}", stderr(&cap));
    let latest_raw =
        fs::read_to_string(target.path().join(".brigade/operator/surfaces/latest.json")).unwrap();
    let latest: Value = serde_json::from_str(&latest_raw).unwrap();
    assert_eq!(
        latest["surfaces"]["shell_crontab"]["error"],
        "command timed out"
    );
}

#[test]
fn operator_doctor_unignored_config_suppressed_security_hooks_and_suffixed_secret() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let t = target.path().to_str().unwrap();

    // Initialize a git repo with an un-gitignored local operator config.
    let git_init = Command::new("git")
        .args(["init", "-q"])
        .current_dir(target.path())
        .status()
        .unwrap();
    assert!(git_init.success());
    fs::create_dir_all(target.path().join(".brigade/security/latest")).unwrap();
    fs::write(target.path().join(".brigade/handoff-sources.json"), "{}\n").unwrap();

    // Security bundle with only a suppressed finding should report 0 issues.
    fs::write(
        target
            .path()
            .join(".brigade/security/latest/security-report.json"),
        r#"{"findings":[{"id":"F1","status":"suppressed"}],"suppressed_findings":[]}"#,
    )
    .unwrap();
    fs::write(
        target
            .path()
            .join(".brigade/security/latest/security-report.md"),
        "# report\n",
    )
    .unwrap();

    let status_out = run_brigade(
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
    assert_eq!(
        status_out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        stdout(&status_out),
        stderr(&status_out)
    );
    let status_json: Value = serde_json::from_str(&stdout(&status_out)).unwrap();
    assert_eq!(status_json["security"]["issue_count"], 0);
    assert_eq!(
        status_json["content_guard"]["suggested_commands"][0],
        "brigade init --target . --depth repo"
    );

    // Doctor under local-operator must agree with status (exit 0) even with un-gitignored config.
    let doctor_out = run_brigade(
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
    assert_eq!(
        doctor_out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        stdout(&doctor_out),
        stderr(&doctor_out)
    );
    let doctor_json: Value = serde_json::from_str(&stdout(&doctor_out)).unwrap();
    assert_eq!(doctor_json["ready"], true);

    // Inherited global core.hooksPath without content-guard reports external-hooks-path.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let global_hooks = TempDir::new().unwrap();
        let pre_push = global_hooks.path().join("pre-push");
        fs::write(&pre_push, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&pre_push, fs::Permissions::from_mode(0o755)).unwrap();
        let git_cfg = home.path().join("global.gitconfig");
        fs::write(
            &git_cfg,
            format!("[core]\n\thooksPath = {}\n", global_hooks.path().display()),
        )
        .unwrap();
        let inherited_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string());
        let inherited = run_brigade(
            home.path(),
            &[
                "operator",
                "status",
                "--target",
                t,
                "--profile",
                "internal-dogfood",
                "--json",
            ],
            &[
                ("PATH", inherited_path.as_str()),
                ("GIT_CONFIG_GLOBAL", git_cfg.to_str().unwrap()),
            ],
        );
        let inherited_json: Value = serde_json::from_str(&stdout(&inherited)).unwrap();
        assert_eq!(
            inherited_json["content_guard"]["pre_push_hook_mode"],
            "external-hooks-path"
        );
        assert_eq!(
            inherited_json["content_guard"]["pre_push_hook_enabled"],
            false
        );
        assert_eq!(
            inherited_json["content_guard"]["checks"][0]["name"],
            "content_guard_hook_unrelated"
        );
    }

    // Empty segment in --surface fails with exit 2; scoped text output matches Python labels.
    let empty_seg = run_brigade(
        home.path(),
        &[
            "operator",
            "checkup",
            "--target",
            t,
            "--surface",
            "doctor,,operator",
        ],
        &[],
    );
    assert_eq!(empty_seg.status.code(), Some(2));

    let scoped_text = run_brigade(
        home.path(),
        &[
            "operator",
            "checkup",
            "--target",
            t,
            "--profile",
            "local-operator",
            "--surface",
            "doctor",
        ],
        &[],
    );
    let scoped_stdout = stdout(&scoped_text);
    assert!(scoped_stdout.contains("selected_ready:"));
    assert!(scoped_stdout.contains("overall_ready: not evaluated"));
    assert!(scoped_stdout.contains("blocking_surfaces:"));

    // Suffixed password key is rejected in surfaces review --reason, while short benign label passes.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let cron_bin = TempDir::new().unwrap();
        let mock_cron = cron_bin.path().join("crontab");
        fs::write(&mock_cron, "#!/bin/sh\necho '0 * * * * /bin/true'\n").unwrap();
        fs::set_permissions(&mock_cron, fs::Permissions::from_mode(0o755)).unwrap();
        let cap = run_brigade(
            home.path(),
            &["operator", "surfaces", "capture", "--target", t, "--json"],
            &[("PATH", cron_bin.path().to_str().unwrap())],
        );
        assert_eq!(cap.status.code(), Some(0));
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
                "db_password_old: mysecret123",
            ],
            &[],
        );
        assert_eq!(bad_reason.status.code(), Some(2));
        assert!(
            stderr(&bad_reason).contains("secret"),
            "expected secret rejection, got stderr={}",
            stderr(&bad_reason)
        );

        let benign_reason = run_brigade(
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
                "token: rotated",
            ],
            &[],
        );
        assert_eq!(
            benign_reason.status.code(),
            Some(0),
            "stderr={}",
            stderr(&benign_reason)
        );
    }

    // Tilde-expanded core.hooksPath, local missing hook suggestions, and linked worktree git-dir.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sys_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string());

        // 1. Tilde-expanded core.hooksPath under temp HOME.
        let tilde_hooks = home.path().join("my-hooks");
        fs::create_dir_all(&tilde_hooks).unwrap();
        let pre_push = tilde_hooks.join("pre-push");
        fs::write(&pre_push, "#!/bin/sh\n# brigade scrub\nexit 0\n").unwrap();
        fs::set_permissions(&pre_push, fs::Permissions::from_mode(0o755)).unwrap();
        let set_local = Command::new("git")
            .args(["config", "--local", "core.hooksPath", "~/my-hooks"])
            .current_dir(target.path())
            .status()
            .unwrap();
        assert!(set_local.success());
        let tilde_out = run_brigade(
            home.path(),
            &[
                "operator",
                "status",
                "--target",
                t,
                "--profile",
                "internal-dogfood",
                "--json",
            ],
            &[("PATH", sys_path.as_str())],
        );
        let tilde_json: Value = serde_json::from_str(&stdout(&tilde_out)).unwrap();
        assert_eq!(tilde_json["content_guard"]["pre_push_hook_enabled"], true);
        assert_eq!(
            tilde_json["content_guard"]["pre_push_hook_mode"],
            "configured-hooks-path"
        );

        // 2. Local core.hooksPath pointing to missing hook still populates suggested_commands.
        let set_missing = Command::new("git")
            .args(["config", "--local", "core.hooksPath", "missing-hooks"])
            .current_dir(target.path())
            .status()
            .unwrap();
        assert!(set_missing.success());
        let missing_out = run_brigade(
            home.path(),
            &[
                "operator",
                "status",
                "--target",
                t,
                "--profile",
                "internal-dogfood",
                "--json",
            ],
            &[("PATH", sys_path.as_str())],
        );
        let missing_json: Value = serde_json::from_str(&stdout(&missing_out)).unwrap();
        assert_eq!(
            missing_json["content_guard"]["pre_push_hook_enabled"],
            false
        );
        assert_eq!(
            missing_json["content_guard"]["suggested_commands"][0],
            "brigade init --target . --depth repo"
        );

        // 3. Linked git worktree resolves hooks via `git rev-parse --git-dir`.
        let unset = Command::new("git")
            .args(["config", "--local", "--unset", "core.hooksPath"])
            .current_dir(target.path())
            .status()
            .unwrap();
        assert!(unset.success());
        fs::write(target.path().join("README.md"), "hi\n").unwrap();
        assert!(
            Command::new("git")
                .args(["add", "README.md"])
                .current_dir(target.path())
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .args([
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.com",
                    "commit",
                    "-q",
                    "-m",
                    "init",
                ])
                .current_dir(target.path())
                .status()
                .unwrap()
                .success()
        );
        let wt_parent = TempDir::new().unwrap();
        let wt_dir = wt_parent.path().join("wt");
        assert!(
            Command::new("git")
                .args(["worktree", "add", "-q", wt_dir.to_str().unwrap(), "HEAD"])
                .current_dir(target.path())
                .status()
                .unwrap()
                .success()
        );
        let wt_git_dir_out = Command::new("git")
            .args(["-C", wt_dir.to_str().unwrap(), "rev-parse", "--git-dir"])
            .output()
            .unwrap();
        let wt_git_dir = Path::new(
            String::from_utf8_lossy(&wt_git_dir_out.stdout)
                .trim()
                .to_string()
                .as_str(),
        )
        .to_path_buf();
        let wt_hook_dir = wt_git_dir.join("hooks");
        fs::create_dir_all(&wt_hook_dir).unwrap();
        let wt_hook = wt_hook_dir.join("pre-push");
        fs::write(&wt_hook, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&wt_hook, fs::Permissions::from_mode(0o755)).unwrap();

        let wt_out = run_brigade(
            home.path(),
            &[
                "operator",
                "status",
                "--target",
                wt_dir.to_str().unwrap(),
                "--profile",
                "internal-dogfood",
                "--json",
            ],
            &[("PATH", sys_path.as_str())],
        );
        let wt_json: Value = serde_json::from_str(&stdout(&wt_out)).unwrap();
        assert_eq!(wt_json["content_guard"]["git_pre_push_hook_exists"], true);
        assert_eq!(wt_json["content_guard"]["pre_push_hook_enabled"], true);
        assert_eq!(wt_json["content_guard"]["pre_push_hook_mode"], "git-hooks");
    }
}
