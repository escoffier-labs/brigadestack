//! Integration tests for Blood (v0.0.19 pre-alpha) test discovery,
//! language-isolated TIA planning, RFC 3.3 JSONL conversion, and fail-closed
//! runner execution.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use brigade_verify_engine::{
    BLOOD_PLAN_SCHEMA, BLOOD_RUN_SCHEMA, BloodEngine, BloodEventOptions, BloodPlanRequest,
    BloodRunOptions, CanaryConfig, CommandStatus, Edge, Plan, ReceiptIndex, Selection,
    SelectionSource, VerdictKind, blood_nodeid, blood_report_to_jsonl, build_blood_argv,
    discover_blood_tests, evaluate, parse_batch, parse_blood_test_json, plan_blood,
    run_blood_tests, store_blood_receipt,
};
use tempfile::TempDir;

const FIXTURE_PASS: &str = include_str!("fixtures/blood/pass_single.json");
const FIXTURE_MIXED: &str = include_str!("fixtures/blood/mixed_pass_fail_refusal.json");
const FIXTURE_NATIVE_REFUSAL: &str = include_str!("fixtures/blood/native_clang_refusal.json");
const FIXTURE_SKIPPED: &str = include_str!("fixtures/blood/skipped_choice.json");

fn write_file(root: &Path, rel: &str, body: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&path, body).unwrap();
}

fn make_blood_fixture_repo() -> TempDir {
    let dir = TempDir::new().unwrap();
    write_file(dir.path(), "package.blood", "package probe 0.1.0;\n");
    write_file(
        dir.path(),
        "src/math.blood",
        "namespace probe.math;\n\npub fn add(a: i64, b: i64) -> i64 {\n    a + b\n}\n",
    );
    write_file(
        dir.path(),
        "src/math_tests.blood",
        r#"namespace probe.math_tests;

test "adds positive numbers" {
    assert(probe.math.add(2i64, 3i64) == 5i64);
}

test "fails on wrong sum" {
    assert(probe.math.add(2i64, 2i64) == 5i64);
}

prop "add is commutative" (a: i64, b: i64) {
    assert(probe.math.add(a, b) == probe.math.add(b, a));
}
"#,
    );
    write_file(
        dir.path(),
        "src/other_test.blood",
        r#"namespace probe.other_test;

test "independent check" {
    assert(1i64 == 1i64);
}
"#,
    );
    write_file(
        dir.path(),
        "src/empty_tests.blood",
        "namespace probe.empty_tests;\n// no explicit test declarations yet\n",
    );
    // Same-named non-Blood files for language-isolation checks.
    write_file(
        dir.path(),
        "src/math.rs",
        "pub fn add(a: i64, b: i64) -> i64 { a + b }\n",
    );
    write_file(dir.path(), "src/math_test.go", "package math\n");
    write_file(dir.path(), "src/math.test.ts", "export {};\n");
    write_file(
        dir.path(),
        "tests/test_math.py",
        "def test_add(): assert 1 + 1 == 2\n",
    );
    dir
}

#[cfg(unix)]
fn write_executable_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    fs::write(&path, body).unwrap();
    let mut perms = fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).unwrap();
    path
}

#[test]
fn tia_selects_affected_blood_tests_from_code_graph_and_isolates_languages() {
    let repo = make_blood_fixture_repo();
    let req = BloodPlanRequest {
        root: repo.path().to_path_buf(),
        changed_files: vec![
            "src/math.blood".to_string(),
            "src/math.rs".to_string(),
            "src/math.test.ts".to_string(),
        ],
        // Mix of Blood and non-Blood affected test files from code-graph.
        static_affected_files: vec![
            "src/math_tests.blood".to_string(),
            "src/math_test.go".to_string(),
            "tests/test_math.py".to_string(),
        ],
        has_static_affected_report: true,
        code_graph_missing_files: Vec::new(),
        code_graph_truncated: false,
        dynamic_edges: vec![Edge {
            nodeid: "tests/test_math.py::test_add".to_string(),
            touched: vec!["src/math.blood".to_string()],
            files: Vec::new(),
        }],
        static_edges: Vec::new(),
        ownership: Vec::new(),
        known_nodeids: vec![
            "tests/test_math.py::test_add".to_string(),
            "src/math.rs::test_add".to_string(),
        ],
        canary: CanaryConfig { bps: 0, seed: None },
    };

    let report = plan_blood(&req).unwrap();
    assert_eq!(report.schema, BLOOD_PLAN_SCHEMA);
    assert_eq!(report.plan.changed_files, vec!["src/math.blood"]);
    assert_eq!(report.selected_files, vec!["src/math_tests.blood"]);
    assert_eq!(
        report.gaps,
        vec!["blood_test_file_without_parsed_tests:src/empty_tests.blood"]
    );

    let selected: Vec<&str> = report
        .plan
        .selected
        .iter()
        .map(|s| s.nodeid.as_str())
        .collect();
    assert_eq!(
        selected,
        vec![
            "src/math_tests.blood::probe.math_tests.add is commutative",
            "src/math_tests.blood::probe.math_tests.adds positive numbers",
            "src/math_tests.blood::probe.math_tests.fails on wrong sum",
        ]
    );
    // Language isolation: non-Blood nodeids must never enter the Blood plan.
    assert!(
        selected
            .iter()
            .all(|n| n.starts_with("src/math_tests.blood::"))
    );
    assert!(!selected.iter().any(|n| n.contains("other_test.blood")));
}

#[test]
fn tia_always_selects_changed_blood_test_files_including_file_level_fallback() {
    let repo = make_blood_fixture_repo();
    let req = BloodPlanRequest {
        root: repo.path().to_path_buf(),
        changed_files: vec![
            "src/other_test.blood".to_string(),
            "src/empty_tests.blood".to_string(),
        ],
        static_affected_files: Vec::new(),
        has_static_affected_report: false,
        code_graph_missing_files: Vec::new(),
        code_graph_truncated: false,
        dynamic_edges: Vec::new(),
        static_edges: Vec::new(),
        ownership: Vec::new(),
        known_nodeids: Vec::new(),
        canary: CanaryConfig { bps: 0, seed: None },
    };

    let report = plan_blood(&req).unwrap();
    assert_eq!(
        report.selected_files,
        vec!["src/empty_tests.blood", "src/other_test.blood"]
    );
    let selected: Vec<&str> = report
        .plan
        .selected
        .iter()
        .map(|s| s.nodeid.as_str())
        .collect();
    assert_eq!(
        selected,
        vec![
            "src/empty_tests.blood",
            "src/other_test.blood::probe.other_test.independent check",
        ]
    );
    assert_eq!(
        report.gaps,
        vec!["blood_test_file_without_parsed_tests:src/empty_tests.blood"]
    );
}

#[test]
fn tia_ignores_non_blood_changes_and_records_honest_gaps_for_missing_attribution() {
    let repo = make_blood_fixture_repo();

    // Non-Blood changes only -> zero Blood selections, zero gaps.
    let non_blood = plan_blood(&BloodPlanRequest {
        root: repo.path().to_path_buf(),
        changed_files: vec![
            "src/math.rs".to_string(),
            "src/math_test.go".to_string(),
            "src/math.test.ts".to_string(),
            "tests/test_math.py".to_string(),
        ],
        static_affected_files: Vec::new(),
        has_static_affected_report: false,
        code_graph_missing_files: Vec::new(),
        code_graph_truncated: false,
        dynamic_edges: Vec::new(),
        static_edges: Vec::new(),
        ownership: Vec::new(),
        known_nodeids: Vec::new(),
        canary: CanaryConfig { bps: 0, seed: None },
    })
    .unwrap();
    assert!(non_blood.plan.selected.is_empty());
    assert_eq!(
        non_blood.gaps,
        vec!["blood_test_file_without_parsed_tests:src/empty_tests.blood"]
    );

    // Changed Blood source file without code-graph affected report -> honest gap.
    let missing_report = plan_blood(&BloodPlanRequest {
        root: repo.path().to_path_buf(),
        changed_files: vec!["src/math.blood".to_string()],
        static_affected_files: Vec::new(),
        has_static_affected_report: false,
        code_graph_missing_files: Vec::new(),
        code_graph_truncated: false,
        dynamic_edges: Vec::new(),
        static_edges: Vec::new(),
        ownership: Vec::new(),
        known_nodeids: Vec::new(),
        canary: CanaryConfig { bps: 0, seed: None },
    })
    .unwrap();
    assert!(
        missing_report
            .gaps
            .iter()
            .any(|g| g == "no_code_graph_affected_for_blood_source_changes")
    );

    // Missing/unknown Blood file reported by code-graph -> honest gap.
    let missing_file = plan_blood(&BloodPlanRequest {
        root: repo.path().to_path_buf(),
        changed_files: vec!["src/unknown.blood".to_string()],
        static_affected_files: Vec::new(),
        has_static_affected_report: true,
        code_graph_missing_files: vec!["src/unknown.blood".to_string()],
        code_graph_truncated: false,
        dynamic_edges: Vec::new(),
        static_edges: Vec::new(),
        ownership: Vec::new(),
        known_nodeids: Vec::new(),
        canary: CanaryConfig { bps: 0, seed: None },
    })
    .unwrap();
    assert!(
        missing_file
            .gaps
            .iter()
            .any(|g| g == "missing_changed_blood_source_file")
    );
    assert_eq!(missing_file.missing_files, vec!["src/unknown.blood"]);
}

#[test]
fn recorded_blood_v0019_fixtures_round_trip_through_rfc33_and_evaluate() {
    let mut name_to_files = BTreeMap::new();
    name_to_files.insert(
        "probe.math_tests.adds positive numbers".to_string(),
        vec!["src/math_tests.blood".to_string()],
    );
    name_to_files.insert(
        "probe.math_tests.fails on wrong sum".to_string(),
        vec!["src/math_tests.blood".to_string()],
    );
    name_to_files.insert(
        "probe.math_tests.add is commutative".to_string(),
        vec!["src/math_tests.blood".to_string()],
    );

    // 1. Pass fixture
    let pass_report = parse_blood_test_json(FIXTURE_PASS, "pass_single.json").unwrap();
    let pass_conv = blood_report_to_jsonl(
        &pass_report,
        &BloodEventOptions {
            name_to_files: name_to_files.clone(),
            single_target_file: None,
            env_fingerprint: Some("env-fp".to_string()),
        },
    )
    .unwrap();
    let pass_batch = parse_batch(&pass_conv.jsonl, "pass.jsonl").unwrap();
    let pass_summary = pass_batch.summarize();
    assert_eq!(
        pass_summary.passed_nodeids,
        vec!["src/math_tests.blood::probe.math_tests.adds positive numbers"]
    );
    let pass_plan = Plan {
        changed_files: vec!["src/math.blood".to_string()],
        selected: vec![Selection {
            nodeid: blood_nodeid(
                "src/math_tests.blood",
                "probe.math_tests.adds positive numbers",
            ),
            sources: vec![SelectionSource::Static],
            matched_files: vec!["src/math.blood".to_string()],
        }],
        source_counts: BTreeMap::new(),
    };
    let pass_verdict = evaluate(&pass_plan, &pass_batch);
    assert_eq!(pass_verdict.verdict, VerdictKind::Pass);
    assert_eq!(
        pass_batch.dynamic_edges(),
        vec![Edge {
            nodeid: "src/math_tests.blood::probe.math_tests.adds positive numbers".to_string(),
            touched: vec!["src/math_tests.blood".to_string()],
            files: Vec::new(),
        }]
    );

    // 2. Mixed pass + fail + refusal fixture -> Fail verdict
    let mixed_report =
        parse_blood_test_json(FIXTURE_MIXED, "mixed_pass_fail_refusal.json").unwrap();
    let mixed_conv = blood_report_to_jsonl(
        &mixed_report,
        &BloodEventOptions {
            name_to_files: name_to_files.clone(),
            single_target_file: None,
            env_fingerprint: None,
        },
    )
    .unwrap();
    let mixed_batch = parse_batch(&mixed_conv.jsonl, "mixed.jsonl").unwrap();
    let mixed_summary = mixed_batch.summarize();
    assert_eq!(
        mixed_summary.passed_nodeids,
        vec!["src/math_tests.blood::probe.math_tests.adds positive numbers"]
    );
    // Protocol EventsSummary.failed_nodeids includes both fail and error events.
    assert_eq!(
        mixed_summary.failed_nodeids,
        vec![
            "src/math_tests.blood::probe.math_tests.add is commutative",
            "src/math_tests.blood::probe.math_tests.fails on wrong sum",
        ]
    );
    assert_eq!(
        mixed_summary.error_nodeids,
        vec!["src/math_tests.blood::probe.math_tests.add is commutative"]
    );
    let mixed_plan = Plan {
        changed_files: vec!["src/math_tests.blood".to_string()],
        selected: mixed_conv
            .emitted_nodeids
            .iter()
            .map(|n| Selection {
                nodeid: n.clone(),
                sources: vec![SelectionSource::ChangedFile],
                matched_files: vec!["src/math_tests.blood".to_string()],
            })
            .collect(),
        source_counts: BTreeMap::new(),
    };
    let mixed_verdict = evaluate(&mixed_plan, &mixed_batch);
    assert_eq!(mixed_verdict.verdict, VerdictKind::Fail);

    // 3. Native Clang refusal fixture -> Fail (all choices refused -> error events)
    let refusal_report =
        parse_blood_test_json(FIXTURE_NATIVE_REFUSAL, "native_clang_refusal.json").unwrap();
    let refusal_conv = blood_report_to_jsonl(
        &refusal_report,
        &BloodEventOptions {
            name_to_files: name_to_files.clone(),
            single_target_file: None,
            env_fingerprint: None,
        },
    )
    .unwrap();
    let refusal_batch = parse_batch(&refusal_conv.jsonl, "refusal.jsonl").unwrap();
    let refusal_summary = refusal_batch.summarize();
    assert_eq!(refusal_summary.error_nodeids.len(), 3);
    assert!(refusal_summary.passed_nodeids.is_empty());

    // 4. Skipped fixture -> Indeterminate (skip never passes in fail-closed evaluator)
    let skip_report = parse_blood_test_json(FIXTURE_SKIPPED, "skipped_choice.json").unwrap();
    let skip_conv = blood_report_to_jsonl(
        &skip_report,
        &BloodEventOptions {
            name_to_files,
            single_target_file: None,
            env_fingerprint: None,
        },
    )
    .unwrap();
    let skip_batch = parse_batch(&skip_conv.jsonl, "skip.jsonl").unwrap();
    let skip_verdict = evaluate(&pass_plan, &skip_batch);
    assert_eq!(skip_verdict.verdict, VerdictKind::Indeterminate);
    assert_eq!(
        skip_verdict.skipped_nodeids,
        vec!["src/math_tests.blood::probe.math_tests.adds positive numbers"]
    );

    // 5. Malformed JSON must fail closed with an error.
    let err = parse_blood_test_json("{not valid json", "malformed.json").unwrap_err();
    assert!(err.to_string().contains("parsing blood test --json"));
}

#[test]
fn missing_blood_binary_fails_closed_with_actionable_error() {
    let repo = make_blood_fixture_repo();
    let mut opts = BloodRunOptions::new(repo.path().to_path_buf());
    opts.blood_bin = PathBuf::from("/nonexistent-path/definitely-no-blood-binary");
    opts.targets = vec!["src/math_tests.blood".to_string()];

    let report = run_blood_tests(&opts).unwrap();
    assert_eq!(report.schema, BLOOD_RUN_SCHEMA);
    assert_eq!(report.status, CommandStatus::SpawnError);
    assert_eq!(report.verdict.verdict, VerdictKind::Fail);
    let err = report.error.as_deref().unwrap_or("");
    assert!(
        err.contains("not found on PATH") && err.contains("--blood-bin"),
        "expected actionable missing-binary error, got: {err}"
    );
}

#[test]
fn build_blood_argv_supports_file_and_exact_filtering_and_fallback() {
    let db = Path::new("/tmp/fake-blood-db");

    // Exact nodeid filtering.
    let mut exact = BloodRunOptions::new(PathBuf::from("."));
    exact.engine = BloodEngine::Vm;
    exact.nodeids = vec![
        "src/math_tests.blood::probe.math_tests.adds positive numbers".to_string(),
        "src/other_test.blood::probe.other_test.independent check".to_string(),
    ];
    let argv = build_blood_argv(&exact, db).unwrap();
    assert_eq!(
        argv,
        vec![
            "blood",
            "--db",
            "/tmp/fake-blood-db",
            "test",
            "src/math_tests.blood",
            "src/other_test.blood",
            "-k",
            "probe.math_tests.adds positive numbers",
            "-k",
            "probe.other_test.independent check",
            "--exact",
            "--engine",
            "vm",
            "--json",
        ]
    );

    // File-level fallback nodeid omits `-k ... --exact` so all tests in the file run.
    let mut file_level = BloodRunOptions::new(PathBuf::from("."));
    file_level.nodeids = vec!["src/empty_tests.blood".to_string()];
    let argv_file = build_blood_argv(&file_level, db).unwrap();
    assert!(!argv_file.contains(&"-k".to_string()));
    assert!(!argv_file.contains(&"--exact".to_string()));
    assert!(argv_file.contains(&"src/empty_tests.blood".to_string()));
}

#[cfg(unix)]
#[test]
fn runner_scrubs_env_writes_jsonl_stores_receipt_and_handles_timeout_and_malformed_output() {
    let repo = make_blood_fixture_repo();
    let bin_dir = TempDir::new().unwrap();

    // Fake blood script that verifies scrubbed env & argv, then prints recorded pass JSON.
    let env_capture = bin_dir.path().join("env_capture.txt");
    let pass_script = write_executable_script(
        bin_dir.path(),
        "fake-blood-pass",
        &format!(
            "#!/bin/sh\n/usr/bin/env > '{}'\n/bin/cat <<'JSON'\n{}\nJSON\nexit 0\n",
            env_capture.display(),
            FIXTURE_PASS.trim()
        ),
    );

    let events_out = bin_dir.path().join("blood.jsonl");
    let mut opts = BloodRunOptions::new(repo.path().to_path_buf());
    opts.blood_bin = pass_script;
    opts.engine = BloodEngine::Vm;
    opts.nodeids = vec!["src/math_tests.blood::probe.math_tests.adds positive numbers".to_string()];
    opts.events_out = Some(events_out.clone());
    opts.timeout_s = 15;

    let report = run_blood_tests(&opts).unwrap();
    assert_eq!(
        report.status,
        CommandStatus::Passed,
        "error={:?}, stderr={:?}",
        report.error,
        report.stderr
    );
    assert_eq!(report.verdict.verdict, VerdictKind::Pass);
    assert_eq!(report.event_count, 3);
    assert!(events_out.exists());

    // Confirm scrubbed environment variables were applied.
    let captured_env = fs::read_to_string(&env_capture).unwrap();
    assert!(captured_env.contains("BLOOD_NO_VERDICT_CACHE=1"));
    assert!(captured_env.contains("BLOOD_TEST_TIMEOUT_MS=15000"));
    assert!(!captured_env.contains("GITHUB_TOKEN="));
    assert!(!captured_env.contains("AWS_SECRET_ACCESS_KEY="));

    // Confirm receipt storage round-trip.
    let db_path = bin_dir.path().join("receipts.db");
    store_blood_receipt(&db_path, "blood-run-1", "deadbeef", 1_700_000_000, &report).unwrap();
    let idx = ReceiptIndex::open_read_only(&db_path).unwrap();
    let stored = idx.get("blood-run-1").unwrap().expect("stored receipt");
    assert_eq!(stored.status, "blood_pass");
    assert_eq!(stored.head_sha, "deadbeef");

    // Non-zero failing test script -> Fail verdict.
    let fail_script = write_executable_script(
        bin_dir.path(),
        "fake-blood-fail",
        &format!(
            "#!/bin/sh\n/bin/cat <<'JSON'\n{}\nJSON\nexit 1\n",
            FIXTURE_MIXED.trim()
        ),
    );
    let mut fail_opts = BloodRunOptions::new(repo.path().to_path_buf());
    fail_opts.blood_bin = fail_script;
    fail_opts.targets = vec!["src/math_tests.blood".to_string()];
    let fail_report = run_blood_tests(&fail_opts).unwrap();
    assert_eq!(fail_report.status, CommandStatus::Failed);
    assert_eq!(fail_report.verdict.verdict, VerdictKind::Fail);

    // Malformed stdout -> Indeterminate fail-closed.
    let malformed_script = write_executable_script(
        bin_dir.path(),
        "fake-blood-malformed",
        "#!/bin/sh\necho 'not-json-at-all'\nexit 0\n",
    );
    let mut mal_opts = BloodRunOptions::new(repo.path().to_path_buf());
    mal_opts.blood_bin = malformed_script;
    mal_opts.targets = vec!["src/math_tests.blood".to_string()];
    let mal_report = run_blood_tests(&mal_opts).unwrap();
    assert_eq!(mal_report.status, CommandStatus::EventsInvalid);
    assert_eq!(mal_report.verdict.verdict, VerdictKind::Fail);
    assert!(
        mal_report
            .error
            .as_deref()
            .unwrap_or("")
            .contains("parsing blood test --json")
    );

    // Timeout enforcement -> TimedOut + Fail (fail-closed).
    let slow_script = write_executable_script(
        bin_dir.path(),
        "fake-blood-slow",
        "#!/bin/sh\n/bin/sleep 10\n",
    );
    let mut slow_opts = BloodRunOptions::new(repo.path().to_path_buf());
    slow_opts.blood_bin = slow_script;
    slow_opts.targets = vec!["src/math_tests.blood".to_string()];
    slow_opts.timeout_s = 1;
    let slow_report = run_blood_tests(&slow_opts).unwrap();
    assert!(slow_report.timed_out);
    assert_eq!(slow_report.status, CommandStatus::TimedOut);
    assert_eq!(slow_report.verdict.verdict, VerdictKind::Fail);
}

#[test]
fn cli_blood_discover_plan_and_parse_subcommands_work() {
    let repo = make_blood_fixture_repo();
    let bin = env!("CARGO_BIN_EXE_brigade-verify");

    let disc = Command::new(bin)
        .args(["blood", "discover", "--root"])
        .arg(repo.path())
        .output()
        .unwrap();
    assert!(
        disc.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&disc.stderr)
    );
    let disc_json: serde_json::Value = serde_json::from_slice(&disc.stdout).unwrap();
    assert_eq!(disc_json["test_files"].as_array().unwrap().len(), 3);

    // Write a code-graph affected JSON file and run `brigade-verify blood plan`.
    let affected_file = repo.path().join("affected.json");
    fs::write(
        &affected_file,
        r#"{"affected_tests":[{"file_path":"src/math_tests.blood"}],"missing_files":[]}"#,
    )
    .unwrap();
    let plan_out = Command::new(bin)
        .args(["blood", "plan", "--root"])
        .arg(repo.path())
        .args(["--changed", "src/math.blood", "--static-affected"])
        .arg(&affected_file)
        .args(["--canary-bps", "0"])
        .output()
        .unwrap();
    assert!(
        plan_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&plan_out.stderr)
    );
    let plan_json: serde_json::Value = serde_json::from_slice(&plan_out.stdout).unwrap();
    assert_eq!(
        plan_json["selected_files"],
        serde_json::json!(["src/math_tests.blood"])
    );

    // Parse recorded fixture via `brigade-verify blood parse`.
    let fixture_file = repo.path().join("pass.json");
    fs::write(&fixture_file, FIXTURE_PASS).unwrap();
    let parse_out = Command::new(bin)
        .args(["blood", "parse", "--input"])
        .arg(&fixture_file)
        .args(["--root"])
        .arg(repo.path())
        .output()
        .unwrap();
    assert!(
        parse_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&parse_out.stderr)
    );
    let jsonl = String::from_utf8(parse_out.stdout).unwrap();
    let parsed = parse_batch(&jsonl, "cli-parse.jsonl").unwrap();
    assert_eq!(
        parsed.summarize().passed_nodeids,
        vec!["src/math_tests.blood::probe.math_tests.adds positive numbers"]
    );

    // Missing binary via `brigade-verify blood run` exits 4 (fail-closed).
    let missing_run = Command::new(bin)
        .args(["blood", "run", "--root"])
        .arg(repo.path())
        .args([
            "--blood-bin",
            "/nonexistent-path/no-blood",
            "--target",
            "src/math_tests.blood",
        ])
        .output()
        .unwrap();
    assert_eq!(missing_run.status.code(), Some(4));
}

#[test]
fn discover_blood_tests_skips_blood_store_and_target_dirs() {
    let repo = make_blood_fixture_repo();
    write_file(
        repo.path(),
        ".blood/cache_tests.blood",
        "namespace ignored;\ntest \"should skip\" { assert(true); }\n",
    );
    write_file(
        repo.path(),
        "target/gen_tests.blood",
        "namespace ignored;\ntest \"should skip\" { assert(true); }\n",
    );
    let disc = discover_blood_tests(repo.path()).unwrap();
    assert!(!disc.test_files.iter().any(|f| f.contains(".blood/")));
    assert!(!disc.test_files.iter().any(|f| f.contains("target/")));
}

#[test]
fn review_regressions_tia_fallback_truncation_ownership_and_char_braces() {
    let repo = make_blood_fixture_repo();

    // BUG_0008: char literal `'{'` must not hide subsequent tests.
    write_file(
        repo.path(),
        "src/brace_tests.blood",
        "namespace probe.brace_tests;\nfn is_brace(c: char) -> bool { c == '{' }\ntest \"after brace\" { assert(is_brace('{')); }\n",
    );
    let disc = discover_blood_tests(repo.path()).unwrap();
    assert!(
        disc.known_nodeids
            .contains(&"src/brace_tests.blood::probe.brace_tests.after brace".to_string())
    );

    // BUG_0003: truncated code-graph report or missing changed Blood source fails closed (selects all).
    let truncated = plan_blood(&BloodPlanRequest {
        root: repo.path().to_path_buf(),
        changed_files: vec!["src/math.blood".to_string()],
        static_affected_files: vec!["src/math_tests.blood".to_string()],
        has_static_affected_report: true,
        code_graph_missing_files: Vec::new(),
        code_graph_truncated: true,
        dynamic_edges: Vec::new(),
        static_edges: Vec::new(),
        ownership: Vec::new(),
        known_nodeids: Vec::new(),
        canary: CanaryConfig { bps: 0, seed: None },
    })
    .unwrap();
    assert!(
        truncated
            .gaps
            .iter()
            .any(|g| g == "code_graph_affected_truncated")
    );
    assert!(
        truncated
            .selected_files
            .contains(&"src/other_test.blood".to_string())
    );

    // BUG_0004: self-only dynamic edges from prior Blood runs must not suppress Unobserved fallback.
    let prior_self_only = plan_blood(&BloodPlanRequest {
        root: repo.path().to_path_buf(),
        changed_files: vec!["src/math.blood".to_string()],
        static_affected_files: Vec::new(),
        has_static_affected_report: false,
        code_graph_missing_files: Vec::new(),
        code_graph_truncated: false,
        dynamic_edges: vec![Edge {
            nodeid: "src/math_tests.blood::probe.math_tests.adds positive numbers".to_string(),
            touched: vec!["src/math_tests.blood".to_string()],
            files: Vec::new(),
        }],
        static_edges: Vec::new(),
        ownership: Vec::new(),
        known_nodeids: Vec::new(),
        canary: CanaryConfig { bps: 0, seed: None },
    })
    .unwrap();
    assert!(
        prior_self_only
            .selected_nodeids
            .contains(&"src/math_tests.blood::probe.math_tests.adds positive numbers".to_string())
    );

    // BUG_0007: ownership rules must filter out non-Blood nodeids.
    let owned = plan_blood(&BloodPlanRequest {
        root: repo.path().to_path_buf(),
        changed_files: vec!["src/math.rs".to_string()],
        static_affected_files: Vec::new(),
        has_static_affected_report: false,
        code_graph_missing_files: Vec::new(),
        code_graph_truncated: false,
        dynamic_edges: Vec::new(),
        static_edges: Vec::new(),
        ownership: vec![brigade_verify_engine::OwnershipRule {
            prefix: "src/".to_string(),
            nodeids: vec![
                "tests/test_math.py::test_add".to_string(),
                "src/other_test.blood::probe.other_test.independent check".to_string(),
            ],
            nodeid_prefixes: Vec::new(),
        }],
        known_nodeids: Vec::new(),
        canary: CanaryConfig { bps: 0, seed: None },
    })
    .unwrap();
    assert_eq!(
        owned.selected_nodeids,
        vec!["src/other_test.blood::probe.other_test.independent check"]
    );
}

#[cfg(unix)]
#[test]
fn review_regressions_file_selection_stale_events_empty_plan_and_mixed_targets() {
    let repo = make_blood_fixture_repo();
    let bin_dir = TempDir::new().unwrap();

    // BUG_0001: file-level selection passes when emitted per-test nodeids for that file pass.
    let pass_script = write_executable_script(
        bin_dir.path(),
        "fake-blood-pass-file",
        &format!(
            "#!/bin/sh\n/bin/cat <<'JSON'\n{}\nJSON\nexit 0\n",
            FIXTURE_PASS.trim()
        ),
    );
    let events_out = bin_dir.path().join("events.jsonl");
    let mut file_opts = BloodRunOptions::new(repo.path().to_path_buf());
    file_opts.blood_bin = pass_script;
    file_opts.nodeids = vec!["src/math_tests.blood".to_string()];
    file_opts.events_out = Some(events_out.clone());
    let file_report = run_blood_tests(&file_opts).unwrap();
    assert_eq!(file_report.verdict.verdict, VerdictKind::Pass);
    assert!(events_out.exists());

    // BUG_0002: failed rerun clears stale passing events file and reports events_out = None.
    let bad_script = write_executable_script(
        bin_dir.path(),
        "fake-blood-bad",
        "#!/bin/sh\necho 'not-json'\nexit 1\n",
    );
    let mut bad_opts = BloodRunOptions::new(repo.path().to_path_buf());
    bad_opts.blood_bin = bad_script;
    bad_opts.targets = vec!["src/math_tests.blood".to_string()];
    bad_opts.events_out = Some(events_out.clone());
    let bad_report = run_blood_tests(&bad_opts).unwrap();
    assert_eq!(bad_report.verdict.verdict, VerdictKind::Fail);
    assert_eq!(bad_report.events_out, None);
    assert!(!events_out.exists());

    // BUG_0005: empty explicit plan returns fail-closed without spawning blood.
    let mut empty_opts = BloodRunOptions::new(repo.path().to_path_buf());
    empty_opts.blood_bin = PathBuf::from("/nonexistent/never-invoked");
    empty_opts.plan = Some(Plan {
        changed_files: Vec::new(),
        selected: Vec::new(),
        source_counts: BTreeMap::new(),
    });
    let empty_report = run_blood_tests(&empty_opts).unwrap();
    assert!(empty_report.argv.is_empty());
    assert_eq!(empty_report.verdict.verdict, VerdictKind::Indeterminate);

    // BUG_0006: explicit --target alongside --nodeid must not apply `-k ... --exact`.
    let mut mixed_opts = BloodRunOptions::new(repo.path().to_path_buf());
    mixed_opts.targets = vec!["src/other_test.blood".to_string()];
    mixed_opts.nodeids =
        vec!["src/math_tests.blood::probe.math_tests.adds positive numbers".to_string()];
    let mixed_argv = build_blood_argv(&mixed_opts, Path::new("/tmp/db")).unwrap();
    assert!(!mixed_argv.contains(&"-k".to_string()));
    assert!(!mixed_argv.contains(&"--exact".to_string()));
}
