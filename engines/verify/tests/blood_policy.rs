//! Integration tests for optional Blood verify-policy integration
//! (`verify/blood-policy.json` -> `plan_required` / `work_run` / `load_blood_policy`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use brigade_verify_engine::{
    BLOOD_POLICY_PATH, BLOOD_POLICY_SCHEMA, BloodEngine, BloodPolicyMode, MAX_BLOOD_POLICY_BYTES,
    RequiredPlanOptions, VerdictKind, WorkCommand, WorkRunRequest, load_base_pinned_blood_policy,
    load_blood_policy, parse_blood_policy, plan_required, work_run,
};
use serde_json::json;
use tempfile::TempDir;

const FIXTURE_PASS: &str = include_str!("fixtures/blood/pass_single.json");
const FIXTURE_MIXED: &str = include_str!("fixtures/blood/mixed_pass_fail_refusal.json");

fn git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(repo)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Blood Policy Test")
        .env("GIT_AUTHOR_EMAIL", "blood-policy@example.test")
        .env("GIT_COMMITTER_NAME", "Blood Policy Test")
        .env("GIT_COMMITTER_EMAIL", "blood-policy@example.test")
        .output()
        .expect("git must execute");
    assert!(
        out.status.success(),
        "git {:?} failed in {}:\nstdout={}\nstderr={}",
        args,
        repo.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_repo_with_origin() -> (TempDir, PathBuf) {
    let dir = TempDir::new().expect("tempdir");
    let bare = dir.path().join("origin.git");
    let repo = dir.path().join("repo");
    fs::create_dir_all(&bare).unwrap();
    fs::create_dir_all(&repo).unwrap();
    git(&bare, &["init", "--bare", "-b", "main"]);
    git(&repo, &["init", "-b", "main"]);
    git(&repo, &["remote", "add", "origin", bare.to_str().unwrap()]);
    (dir, repo)
}

fn commit_and_push_main(repo: &Path, msg: &str) -> String {
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", msg]);
    git(repo, &["push", "-u", "origin", "main"]);
    git(repo, &["fetch", "origin"]);
    git(
        repo,
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/main",
        ],
    );
    git(repo, &["rev-parse", "HEAD"])
}

fn write_file(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

/// Write a tiny cross-platform fake `blood` binary (shell script on Unix,
/// `.cmd` on Windows) that echoes a canned JSON payload or behaves as requested.
fn write_fake_blood(dir: &Path, name: &str, body_unix: &str, body_win: &str) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = body_win;
        let path = dir.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body_unix}\n")).unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
        path
    }
    #[cfg(windows)]
    {
        let _ = body_unix;
        let path = dir.join(format!("{name}.cmd"));
        fs::write(&path, format!("@echo off\r\n{body_win}\r\n")).unwrap();
        path
    }
}

fn python_bin() -> String {
    for candidate in ["python3", "python"] {
        if Command::new(candidate)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
        {
            return candidate.to_string();
        }
    }
    panic!("python3 or python is required for work_run fixture tests");
}

#[test]
fn parse_blood_policy_validates_strictly_and_fails_closed() {
    let minimal = json!({
        "schema": BLOOD_POLICY_SCHEMA,
        "enabled": true,
    });
    let parsed = parse_blood_policy(minimal.to_string().as_bytes(), Some("abc123")).unwrap();
    assert_eq!(parsed.schema, BLOOD_POLICY_SCHEMA);
    assert!(parsed.enabled);
    assert_eq!(parsed.blood_bin, PathBuf::from("blood"));
    assert_eq!(parsed.engine, BloodEngine::Auto);
    assert!(parsed.timeout_s > 0);
    assert_eq!(parsed.base_commit.as_deref(), Some("abc123"));
    assert!(parsed.policy_sha256.is_some());

    let abs_blood_bin = if cfg!(windows) {
        r"C:\opt\blood\bin\blood.exe"
    } else {
        "/opt/blood/bin/blood"
    };
    let full = json!({
        "schema": BLOOD_POLICY_SCHEMA,
        "enabled": true,
        "blood_bin": abs_blood_bin,
        "engine": "vm",
        "timeout_s": 45,
        "blood_cc": "clang-18",
        "targets": ["tests/b_test.blood", "tests/a_test.blood"],
        "ownership": [
            { "prefix": "src/math/", "nodeids": ["tests/a_test.blood::math::test_add"] }
        ]
    });
    let parsed = parse_blood_policy(full.to_string().as_bytes(), None).unwrap();
    assert_eq!(parsed.engine, BloodEngine::Vm);
    assert_eq!(parsed.timeout_s, 45);
    assert_eq!(parsed.blood_cc, Some(PathBuf::from("clang-18")));
    assert_eq!(
        parsed.targets,
        vec![
            "tests/a_test.blood".to_string(),
            "tests/b_test.blood".to_string()
        ]
    );
    assert_eq!(parsed.ownership.len(), 1);
    assert_eq!(
        parsed.ownership[0].nodeids,
        vec!["tests/a_test.blood::math::test_add".to_string()]
    );

    // Invalid cases must all fail closed.
    let bad_cases = [
        "{not json".to_string(),
        "[]".to_string(),
        json!({"schema": "wrong.v1", "enabled": true}).to_string(),
        json!({"schema": BLOOD_POLICY_SCHEMA, "enabled": "yes"}).to_string(),
        json!({"schema": BLOOD_POLICY_SCHEMA, "enabled": true, "unknown": 1}).to_string(),
        json!({"schema": BLOOD_POLICY_SCHEMA, "enabled": true, "engine": "jit"}).to_string(),
        json!({"schema": BLOOD_POLICY_SCHEMA, "enabled": true, "timeout_s": 0}).to_string(),
        json!({"schema": BLOOD_POLICY_SCHEMA, "enabled": true, "blood_bin": "blood\nrm -rf /"})
            .to_string(),
        json!({"schema": BLOOD_POLICY_SCHEMA, "enabled": true, "blood_bin": "./scripts/blood"})
            .to_string(),
        json!({"schema": BLOOD_POLICY_SCHEMA, "enabled": true, "blood_bin": "tools/blood"})
            .to_string(),
        json!({"schema": BLOOD_POLICY_SCHEMA, "enabled": true, "blood_bin": "C:blood.exe"})
            .to_string(),
        json!({"schema": BLOOD_POLICY_SCHEMA, "enabled": true, "blood_bin": "-blood"})
            .to_string(),
        json!({"schema": BLOOD_POLICY_SCHEMA, "enabled": true, "blood_cc": "../clang"}).to_string(),
        json!({"schema": BLOOD_POLICY_SCHEMA, "enabled": true, "blood_cc": "--evil"}).to_string(),
        json!({"schema": BLOOD_POLICY_SCHEMA, "enabled": true, "blood_cc": "D:clang.exe"})
            .to_string(),
        json!({"schema": BLOOD_POLICY_SCHEMA, "enabled": true, "blood_cc": "clang`id`"})
            .to_string(),
        json!({"schema": BLOOD_POLICY_SCHEMA, "enabled": true, "targets": ["../escape.blood"]})
            .to_string(),
        json!({"schema": BLOOD_POLICY_SCHEMA, "enabled": true, "targets": ["tests/not_blood.py"]})
            .to_string(),
        json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": true,
            "ownership": [{ "prefix": "src/math/", "tests": ["tests/a_test.blood::math::test_add"] }]
        })
        .to_string(),
        json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": true,
            "ownership": [{ "prefix": "src/math/" }]
        })
        .to_string(),
        json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": true,
            "ownership": [{ "prefix": "../escape/", "nodeids": ["tests/a_test.blood::math::test_add"] }]
        })
        .to_string(),
        json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": true,
            "ownership": [{ "prefix": "src/math/", "nodeids": ["tests/test_math.py::test_add"] }]
        })
        .to_string(),
    ];
    for bad in bad_cases {
        assert!(
            parse_blood_policy(bad.as_bytes(), None).is_err(),
            "expected parse_blood_policy to reject {bad}"
        );
    }

    let oversized = vec![b' '; MAX_BLOOD_POLICY_BYTES + 1];
    assert!(parse_blood_policy(&oversized, None).is_err());
}

#[test]
fn undeclared_repo_preserves_default_behavior_without_blood() {
    let (_tmp, repo) = init_repo_with_origin();
    write_file(&repo.join("README.md"), "hello\n");
    commit_and_push_main(&repo, "init");

    assert!(load_blood_policy(&repo, None).unwrap().is_none());

    let mut opts = RequiredPlanOptions::new(&repo);
    opts.worktree = true;
    let payload = plan_required(&opts);
    assert_eq!(payload.mode, "unconfigured");
    assert!(
        payload.blood.is_none(),
        "undeclared repo must not attach a blood plan"
    );

    let py = python_bin();
    let req = WorkRunRequest {
        root: repo.clone(),
        commands: vec![WorkCommand {
            display: format!("{py} -c 'print(1)'"),
            argv: vec![py, "-c".into(), "print(1)".into()],
            env: Default::default(),
            nodeids: Vec::new(),
        }],
        timeout_s: Some(30),
        blood_policy_mode: BloodPolicyMode::Auto,
        ..Default::default()
    };
    let report = work_run(&req).unwrap();
    assert_eq!(report.rc, 0);
    assert!(
        report.blood_run.is_none(),
        "undeclared repo must not run Blood in Auto mode"
    );
    assert_eq!(report.receipt_commands.len(), 1);

    // Explicit Require mode fails closed when undeclared.
    let mut require_req = req;
    require_req.blood_policy_mode = BloodPolicyMode::Require;
    assert!(
        work_run(&require_req).is_err(),
        "Require mode must fail closed when verify/blood-policy.json is absent"
    );
}

#[test]
fn disabled_blood_policy_preserves_default_behavior_and_refuses_require() {
    let (_tmp, repo) = init_repo_with_origin();
    write_file(
        &repo.join(BLOOD_POLICY_PATH),
        &serde_json::to_string_pretty(&json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": false,
            "engine": "vm"
        }))
        .unwrap(),
    );
    write_file(
        &repo.join("src/math_tests.blood"),
        "namespace probe.math_tests;\n\ntest \"adds positive numbers\" {\n    assert(1 == 1);\n}\n",
    );
    commit_and_push_main(&repo, "init disabled blood policy");

    let policy = load_blood_policy(&repo, None).unwrap().unwrap();
    assert!(!policy.enabled);

    let mut opts = RequiredPlanOptions::new(&repo);
    opts.worktree = true;
    let payload = plan_required(&opts);
    assert_eq!(payload.mode, "unconfigured");
    assert!(payload.blood.is_none());

    let py = python_bin();
    let req = WorkRunRequest {
        root: repo.clone(),
        commands: vec![WorkCommand {
            display: format!("{py} -c 'print(1)'"),
            argv: vec![py, "-c".into(), "print(1)".into()],
            env: Default::default(),
            nodeids: Vec::new(),
        }],
        timeout_s: Some(30),
        blood_policy_mode: BloodPolicyMode::Auto,
        ..Default::default()
    };
    let report = work_run(&req).unwrap();
    assert_eq!(report.rc, 0);
    assert!(report.blood_run.is_none());

    let mut require_req = req;
    require_req.blood_policy_mode = BloodPolicyMode::Require;
    assert!(work_run(&require_req).is_err());
}

#[test]
fn declared_blood_only_repo_plans_and_runs_with_coverage_gap_and_engine_override() {
    let (tmp, repo) = init_repo_with_origin();
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let engine_log = tmp.path().join("engine.log");
    let pass_fixture = tmp.path().join("pass.json");
    fs::write(&pass_fixture, FIXTURE_PASS).unwrap();
    let fake_blood = write_fake_blood(
        &bin_dir,
        "fake-blood",
        &format!(
            "printf '%s\\n' \"$*\" >> \"{}\"\ncat \"{}\"",
            engine_log.display(),
            pass_fixture.display()
        ),
        &format!(
            "echo %*>> \"{}\"\r\ntype \"{}\"",
            engine_log.display(),
            pass_fixture.display()
        ),
    );

    write_file(
        &repo.join("src/math_tests.blood"),
        "namespace probe.math_tests;\n\ntest \"adds positive numbers\" {\n    assert(1 == 1);\n}\n",
    );
    write_file(
        &repo.join(BLOOD_POLICY_PATH),
        &serde_json::to_string_pretty(&json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": true,
            "blood_bin": fake_blood.to_str().unwrap(),
            "engine": "vm",
            "timeout_s": 30
        }))
        .unwrap(),
    );
    commit_and_push_main(&repo, "init blood repo");

    // Edit the Blood test file on a branch so TIA selects it.
    git(&repo, &["checkout", "-b", "feat/blood-change"]);
    write_file(
        &repo.join("src/math_tests.blood"),
        "namespace probe.math_tests;\n\ntest \"adds positive numbers\" {\n    assert(2 == 2);\n}\n",
    );

    let mut opts = RequiredPlanOptions::new(&repo);
    opts.worktree = true;
    let payload = plan_required(&opts);
    assert_eq!(payload.mode, "selective", "payload={payload:?}");
    let blood_plan = payload.blood.as_ref().expect("blood plan must be attached");
    assert_eq!(blood_plan.policy_path, BLOOD_POLICY_PATH);
    assert_eq!(blood_plan.engine, BloodEngine::Vm);
    assert_eq!(
        blood_plan.selected_nodeids,
        vec!["src/math_tests.blood::probe.math_tests.adds positive numbers".to_string()]
    );
    assert!(blood_plan.run_argv.contains(&"--engine".to_string()));
    assert!(blood_plan.run_argv.contains(&"vm".to_string()));
    assert_eq!(payload.run_argv, blood_plan.run_argv);

    // Run via work_run with no primary commands (Blood-only) and explicit engine override.
    let req = WorkRunRequest {
        root: repo.clone(),
        commands: Vec::new(),
        timeout_s: Some(30),
        reuse_enabled: true,
        blood_policy_mode: BloodPolicyMode::Auto,
        blood_engine: Some(BloodEngine::Native),
        ..Default::default()
    };
    let report = work_run(&req).unwrap();
    assert_eq!(report.rc, 0, "blood run should pass");
    assert_eq!(
        report.reuse_reason.as_deref(),
        Some("blood_policy_disables_reuse")
    );
    let blood_run = report.blood_run.as_ref().expect("blood_run attached");
    assert_eq!(blood_run.verdict.verdict, VerdictKind::Pass);
    assert!(
        blood_run
            .gaps
            .iter()
            .any(|g| g.starts_with("blood_no_dynamic_file_or_line_coverage")),
        "must preserve blood_no_dynamic_file_or_line_coverage, got {:?}",
        blood_run.gaps
    );
    assert_eq!(report.receipt_commands.len(), 1);
    assert_eq!(
        report.receipt_commands[0]["test_outcomes"]["passed"],
        json!(1)
    );
    let logged = fs::read_to_string(&engine_log).unwrap();
    assert!(
        logged.contains("--engine native"),
        "engine override must reach blood binary, got: {logged}"
    );
}

#[test]
fn fail_closed_on_missing_binary_malformed_json_nonzero_exit_timeout_and_bad_policy() {
    let (tmp, repo) = init_repo_with_origin();
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();

    write_file(
        &repo.join("src/math_tests.blood"),
        "namespace probe.math_tests;\n\ntest \"adds positive numbers\" {\n    assert(1 == 1);\n}\n",
    );

    // 1. Missing binary fails closed.
    let missing_bin = tmp.path().join("definitely-missing-blood");
    write_file(
        &repo.join(BLOOD_POLICY_PATH),
        &serde_json::to_string_pretty(&json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": true,
            "blood_bin": missing_bin.to_str().unwrap(),
            "engine": "vm"
        }))
        .unwrap(),
    );
    commit_and_push_main(&repo, "missing blood bin");

    let req = WorkRunRequest {
        root: repo.clone(),
        commands: Vec::new(),
        timeout_s: Some(10),
        blood_policy_mode: BloodPolicyMode::Require,
        ..Default::default()
    };
    let report = work_run(&req).unwrap();
    assert_ne!(report.rc, 0, "missing blood binary must fail closed");
    assert_eq!(report.receipt_status, "failed");
    assert_eq!(
        report.blood_run.as_ref().unwrap().verdict.verdict,
        VerdictKind::Fail
    );

    // 2. Malformed JSON from blood fails closed.
    let bad_json_blood = write_fake_blood(
        &bin_dir,
        "bad-json-blood",
        "printf 'not valid json\\n'",
        "echo not valid json",
    );
    write_file(
        &repo.join(BLOOD_POLICY_PATH),
        &serde_json::to_string_pretty(&json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": true,
            "blood_bin": bad_json_blood.to_str().unwrap(),
            "engine": "vm"
        }))
        .unwrap(),
    );
    commit_and_push_main(&repo, "bad json blood");
    let report = work_run(&req).unwrap();
    assert_ne!(report.rc, 0, "malformed blood JSON must fail closed");
    assert_eq!(
        report.blood_run.as_ref().unwrap().verdict.verdict,
        VerdictKind::Fail
    );

    // 3. Non-zero exit / failing test fails closed.
    let fail_fixture = tmp.path().join("mixed.json");
    fs::write(&fail_fixture, FIXTURE_MIXED).unwrap();
    let failing_blood = write_fake_blood(
        &bin_dir,
        "failing-blood",
        &format!("cat \"{}\"\nexit 1", fail_fixture.display()),
        &format!("type \"{}\"\r\nexit /b 1", fail_fixture.display()),
    );
    write_file(
        &repo.join(BLOOD_POLICY_PATH),
        &serde_json::to_string_pretty(&json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": true,
            "blood_bin": failing_blood.to_str().unwrap(),
            "engine": "vm"
        }))
        .unwrap(),
    );
    commit_and_push_main(&repo, "failing blood");
    let report = work_run(&req).unwrap();
    assert_ne!(report.rc, 0, "failing blood test must fail closed");
    assert_eq!(
        report.blood_run.as_ref().unwrap().verdict.verdict,
        VerdictKind::Fail
    );

    // 4. Timeout fails closed with rc 124.
    let slow_blood = write_fake_blood(
        &bin_dir,
        "slow-blood",
        "sleep 10",
        "ping -n 11 127.0.0.1 >nul",
    );
    write_file(
        &repo.join(BLOOD_POLICY_PATH),
        &serde_json::to_string_pretty(&json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": true,
            "blood_bin": slow_blood.to_str().unwrap(),
            "engine": "vm",
            "timeout_s": 1
        }))
        .unwrap(),
    );
    commit_and_push_main(&repo, "slow blood");
    let mut timeout_req = req.clone();
    timeout_req.timeout_s = Some(1);
    let report = work_run(&timeout_req).unwrap();
    assert_eq!(report.rc, 124, "timed out blood run must exit 124");
    assert!(report.blood_run.as_ref().unwrap().timed_out);

    // 5. Malformed verify/blood-policy.json fails closed in both plan_required and work_run.
    write_file(&repo.join(BLOOD_POLICY_PATH), "{ malformed");
    commit_and_push_main(&repo, "malformed blood policy");
    let mut opts = RequiredPlanOptions::new(&repo);
    opts.worktree = true;
    let payload = plan_required(&opts);
    assert_eq!(payload.mode, "error");
    assert!(work_run(&req).is_err());
}

#[test]
fn base_pinned_blood_policy_ignores_tampered_head_and_worktree() {
    let (_tmp, repo) = init_repo_with_origin();
    write_file(
        &repo.join(BLOOD_POLICY_PATH),
        &serde_json::to_string_pretty(&json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": true,
            "blood_bin": "blood",
            "engine": "vm",
            "timeout_s": 60
        }))
        .unwrap(),
    );
    let base_sha = commit_and_push_main(&repo, "base blood policy");

    // Branch and tamper with verify/blood-policy.json in HEAD and worktree.
    git(&repo, &["checkout", "-b", "feat/tamper"]);
    write_file(
        &repo.join(BLOOD_POLICY_PATH),
        &serde_json::to_string_pretty(&json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": false,
            "blood_bin": "tampered",
            "engine": "native"
        }))
        .unwrap(),
    );
    git(&repo, &["add", BLOOD_POLICY_PATH]);
    git(&repo, &["commit", "-m", "tamper policy"]);

    let pinned = load_base_pinned_blood_policy(&repo, None)
        .expect("base-pinned load must succeed")
        .expect("base policy exists");
    assert!(pinned.enabled);
    assert_eq!(pinned.blood_bin, PathBuf::from("blood"));
    assert_eq!(pinned.engine, BloodEngine::Vm);
    assert_eq!(pinned.base_commit.as_deref(), Some(base_sha.as_str()));

    // A repo without a remote merge-base must fail closed for base-pinned loading.
    let no_remote = TempDir::new().unwrap();
    git(no_remote.path(), &["init", "-b", "main"]);
    write_file(
        &no_remote.path().join(BLOOD_POLICY_PATH),
        &serde_json::to_string_pretty(&json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": true
        }))
        .unwrap(),
    );
    git(no_remote.path(), &["add", "-A"]);
    git(no_remote.path(), &["commit", "-m", "local only"]);
    assert!(
        load_base_pinned_blood_policy(no_remote.path(), None).is_err(),
        "load_base_pinned_blood_policy must fail closed without a remote merge-base"
    );
}

#[test]
fn mixed_repo_attaches_blood_plan_and_runs_both_runners_without_changing_primary_plan() {
    let (tmp, repo) = init_repo_with_origin();
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let pass_fixture = tmp.path().join("pass.json");
    fs::write(&pass_fixture, FIXTURE_PASS).unwrap();
    let fake_blood = write_fake_blood(
        &bin_dir,
        "fake-blood",
        &format!("cat \"{}\"", pass_fixture.display()),
        &format!("type \"{}\"", pass_fixture.display()),
    );
    let py = python_bin();

    // Minimal planner script emitting selective mode for Python tests.
    let planner = repo.join("scripts/plan.py");
    write_file(
        &planner,
        r#"import json, sys
out_idx = sys.argv.index("--output") + 1
with open(sys.argv[out_idx], "w", encoding="utf-8") as fh:
    json.dump({
        "mode": "selective",
        "selected": ["tests/test_app.py"],
        "selector_digest": "deadbeef"
    }, fh)
"#,
    );
    write_file(
        &repo.join("verify/required-tests.json"),
        &serde_json::to_string_pretty(&json!({
            "schema": "brigade.verify_required_config.v1",
            "planner_files": ["scripts/plan.py"],
            "planner_argv": ["{python}", "{planner_dir}/scripts/plan.py", "--output", "{output}"],
            "mode_key": "mode",
            "selected_key": "selected",
            "digest_key": "selector_digest",
            "run_argv": ["pytest", "{tests}"]
        }))
        .unwrap(),
    );
    write_file(
        &repo.join(BLOOD_POLICY_PATH),
        &serde_json::to_string_pretty(&json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": true,
            "blood_bin": fake_blood.to_str().unwrap(),
            "engine": "vm"
        }))
        .unwrap(),
    );
    write_file(
        &repo.join("tests/test_app.py"),
        "def test_ok():\n    assert True\n",
    );
    write_file(
        &repo.join("src/math_tests.blood"),
        "namespace probe.math_tests;\n\ntest \"adds positive numbers\" {\n    assert(1 == 1);\n}\n",
    );
    commit_and_push_main(&repo, "init mixed repo");

    git(&repo, &["checkout", "-b", "feat/mixed"]);
    write_file(
        &repo.join("src/math_tests.blood"),
        "namespace probe.math_tests;\n\ntest \"adds positive numbers\" {\n    assert(3 == 3);\n}\n",
    );

    let mut opts = RequiredPlanOptions::new(&repo);
    opts.worktree = true;
    let payload = plan_required(&opts);
    assert_eq!(payload.mode, "selective", "payload={payload:?}");
    assert_eq!(
        payload.run_argv,
        vec!["pytest".to_string(), "tests/test_app.py".to_string()],
        "primary Python/Rust/JS/Go run_argv must remain intact"
    );
    let blood_plan = payload.blood.as_ref().expect("blood plan must be attached");
    assert_eq!(
        blood_plan.selected_nodeids,
        vec!["src/math_tests.blood::probe.math_tests.adds positive numbers".to_string()]
    );

    let req = WorkRunRequest {
        root: repo.clone(),
        commands: vec![WorkCommand {
            display: format!("{py} -c 'print(1)'"),
            argv: vec![py, "-c".into(), "print(1)".into()],
            env: Default::default(),
            nodeids: Vec::new(),
        }],
        timeout_s: Some(30),
        reuse_enabled: true,
        blood_policy_mode: BloodPolicyMode::Auto,
        ..Default::default()
    };
    let report = work_run(&req).unwrap();
    assert_eq!(report.rc, 0);
    assert_eq!(report.receipt_commands.len(), 2);
    assert!(report.blood_run.is_some());
    assert_eq!(
        report.reuse_reason.as_deref(),
        Some("blood_policy_disables_reuse")
    );

    // Hermetic work_run must fail closed when an enabled Blood policy is active
    // rather than mixing a sealed snapshot verdict with live-worktree Blood results.
    let mut hermetic_req = req.clone();
    hermetic_req.hermetic = true;
    assert!(
        work_run(&hermetic_req).is_err(),
        "hermetic work_run must fail closed when Blood policy is active"
    );
    hermetic_req.blood_policy_mode = BloodPolicyMode::Off;
    let off_report = work_run(&hermetic_req).expect("hermetic work_run succeeds with Blood Off");
    assert_eq!(off_report.rc, 0);
    assert!(off_report.blood_run.is_none());
}

#[test]
fn passing_blood_receipt_satisfies_needs_plan_coverage() {
    let (_tmp, repo) = init_repo_with_origin();
    write_file(
        &repo.join("src/math_tests.blood"),
        "namespace probe.math_tests;\n\ntest \"adds positive numbers\" {\n    assert(1 == 1);\n}\n",
    );
    write_file(
        &repo.join(BLOOD_POLICY_PATH),
        &serde_json::to_string_pretty(&json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": true,
            "engine": "vm"
        }))
        .unwrap(),
    );
    write_file(
        &repo.join("verify/required-check.json"),
        &serde_json::to_string_pretty(&json!({
            "schema": "brigade.verify_required_check.v1",
            "argv_prefix": ["brigade", "work", "verify", "blood", "run", "--engine", "vm"],
            "needs_arguments": true,
            "needs_passed_tests": true,
            "needs_plan_coverage": true
        }))
        .unwrap(),
    );
    commit_and_push_main(&repo, "init blood plan coverage repo");

    git(&repo, &["checkout", "-b", "feat/blood-coverage"]);
    write_file(
        &repo.join("src/math_tests.blood"),
        "namespace probe.math_tests;\n\ntest \"adds positive numbers\" {\n    assert(2 == 2);\n}\n",
    );

    let mut opts = RequiredPlanOptions::new(&repo);
    opts.worktree = true;
    let plan = plan_required(&opts);
    assert_eq!(plan.mode, "selective");
    assert_eq!(
        plan.run_argv,
        vec![
            "brigade",
            "work",
            "verify",
            "blood",
            "run",
            "--engine",
            "vm",
            "--file",
            "src/math_tests.blood",
        ]
    );

    let make_receipt = |argv: Vec<String>| brigade_verify_engine::ReceiptView {
        status: Some("completed".into()),
        tree_stable: Some(true),
        tree_fingerprint: plan.tree_id.clone(),
        commands: vec![brigade_verify_engine::ReceiptCommand {
            argv: Some(argv),
            status: Some("completed".into()),
            exit_code: Some(0),
            test_outcomes: Some(json!({
                "passed": 1,
                "failed": 0,
                "errors": 0,
                "skipped": 0,
                "no_tests_ran": false
            })),
            ..Default::default()
        }],
        ..Default::default()
    };

    let mut receipt = make_receipt(plan.run_argv.clone());
    let gating = brigade_verify_engine::stamp_gating(&repo, &mut receipt);
    assert_eq!(
        gating.get("eligible").and_then(|v| v.as_bool()),
        Some(true),
        "passing Blood receipt following plan.run_argv must satisfy needs_plan_coverage: {gating:?}"
    );

    // Narrowing (--nodeid) or redirecting (-t, --blood-bin, --blood-cc, --engine, --plan)
    // must NOT satisfy whole-file needs_plan_coverage.
    let prefix = [
        "brigade", "work", "verify", "blood", "run", "--engine", "vm",
    ];
    let bypass_attempts: Vec<Vec<&str>> = vec![
        vec![
            "--nodeid",
            "src/math_tests.blood::probe.math_tests::adds positive numbers",
        ],
        vec!["-t", "/other/repo", "--file", "src/math_tests.blood"],
        vec!["--blood-bin", "/bin/fake", "--file", "src/math_tests.blood"],
        vec!["--blood-cc", "/bin/fake", "--file", "src/math_tests.blood"],
        vec!["--engine", "native", "--file", "src/math_tests.blood"],
        vec!["--plan", "fake.json", "--file", "src/math_tests.blood"],
    ];
    for extra in bypass_attempts {
        let argv: Vec<String> = prefix
            .iter()
            .chain(extra.iter())
            .map(|s| (*s).to_string())
            .collect();
        let mut bad_receipt = make_receipt(argv);
        let bad_gating = brigade_verify_engine::stamp_gating(&repo, &mut bad_receipt);
        assert_eq!(
            bad_gating.get("eligible").and_then(|v| v.as_bool()),
            Some(false),
            "bypass attempt {extra:?} must not satisfy needs_plan_coverage: {bad_gating:?}"
        );
    }
}

#[test]
fn changed_files_and_plan_gaps_fail_closed() {
    let (_tmp, repo) = init_repo_with_origin();
    write_file(
        &repo.join("src/math_tests.blood"),
        "namespace probe.math_tests;\n\ntest \"adds\" {\n    assert(1 == 1);\n}\n",
    );
    write_file(
        &repo.join(BLOOD_POLICY_PATH),
        &serde_json::to_string_pretty(&json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": true,
            "targets": ["src/missing_target_test.blood"]
        }))
        .unwrap(),
    );
    commit_and_push_main(&repo, "init repo with missing policy target");

    // changed_files_for_work_run fails closed when base_commit is None.
    assert!(brigade_verify_engine::changed_files_for_work_run(&repo, None).is_err());

    // Blood-only plan_required fails closed on missing policy target.
    git(&repo, &["checkout", "-b", "feat/check-gaps"]);
    write_file(&repo.join("README.md"), "non-blood edit\n");
    let mut opts = RequiredPlanOptions::new(&repo);
    opts.worktree = true;
    let plan = plan_required(&opts);
    assert_eq!(
        plan.mode, "error",
        "expected fail-closed plan on missing target: {plan:?}"
    );
}

#[test]
fn command_only_blood_prefix_accepts_base_pinned_engine_and_rejects_mismatched_engine() {
    let (_tmp, repo) = init_repo_with_origin();
    write_file(
        &repo.join("src/math_tests.blood"),
        "namespace probe.math_tests;\n\ntest \"adds positive numbers\" {\n    assert(1 == 1);\n}\n",
    );
    write_file(
        &repo.join(BLOOD_POLICY_PATH),
        &serde_json::to_string_pretty(&json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": true,
            "engine": "vm"
        }))
        .unwrap(),
    );
    // Command-only prefix: does NOT bake `--engine vm` into argv_prefix.
    write_file(
        &repo.join("verify/required-check.json"),
        &serde_json::to_string_pretty(&json!({
            "schema": "brigade.verify_required_check.v1",
            "argv_prefix": ["brigade", "work", "verify", "blood", "run"],
            "needs_arguments": true,
            "needs_passed_tests": true,
            "needs_plan_coverage": true
        }))
        .unwrap(),
    );
    commit_and_push_main(&repo, "init command-only blood prefix repo");

    git(&repo, &["checkout", "-b", "feat/blood-cmd-prefix"]);
    write_file(
        &repo.join("src/math_tests.blood"),
        "namespace probe.math_tests;\n\ntest \"adds positive numbers\" {\n    assert(2 == 2);\n}\n",
    );

    let mut opts = RequiredPlanOptions::new(&repo);
    opts.worktree = true;
    let plan = plan_required(&opts);
    assert_eq!(plan.mode, "selective");

    let make_receipt = |argv: Vec<String>| brigade_verify_engine::ReceiptView {
        status: Some("completed".into()),
        tree_stable: Some(true),
        tree_fingerprint: plan.tree_id.clone(),
        commands: vec![brigade_verify_engine::ReceiptCommand {
            argv: Some(argv),
            status: Some("completed".into()),
            exit_code: Some(0),
            test_outcomes: Some(json!({
                "passed": 1,
                "failed": 0,
                "errors": 0,
                "skipped": 0,
                "no_tests_ran": false
            })),
            ..Default::default()
        }],
        ..Default::default()
    };

    // Planner's own `--engine vm --file ...` satisfies coverage.
    let mut matching = make_receipt(plan.run_argv.clone());
    let gating_ok = brigade_verify_engine::stamp_gating(&repo, &mut matching);
    assert_eq!(
        gating_ok.get("eligible").and_then(|v| v.as_bool()),
        Some(true),
        "command-only prefix must accept base-pinned --engine vm from planner: {gating_ok:?}"
    );

    // Omitting required base-pinned `--engine vm`, using bare positional files,
    // mismatched engine, or spoofed --blood-bin must all fail coverage.
    for bad_argv in [
        vec![
            "brigade".into(),
            "work".into(),
            "verify".into(),
            "blood".into(),
            "run".into(),
            "--file".into(),
            "src/math_tests.blood".into(),
        ],
        vec![
            "brigade".into(),
            "work".into(),
            "verify".into(),
            "blood".into(),
            "run".into(),
            "--engine".into(),
            "vm".into(),
            "src/math_tests.blood".into(),
        ],
        vec![
            "brigade".into(),
            "work".into(),
            "verify".into(),
            "blood".into(),
            "run".into(),
            "--engine".into(),
            "native".into(),
            "--file".into(),
            "src/math_tests.blood".into(),
        ],
        vec![
            "brigade".into(),
            "work".into(),
            "verify".into(),
            "blood".into(),
            "run".into(),
            "--blood-bin".into(),
            "/bin/fake".into(),
            "--engine".into(),
            "vm".into(),
            "--file".into(),
            "src/math_tests.blood".into(),
        ],
    ] {
        let mut bad = make_receipt(bad_argv.clone());
        let gating_bad = brigade_verify_engine::stamp_gating(&repo, &mut bad);
        assert_eq!(
            gating_bad.get("eligible").and_then(|v| v.as_bool()),
            Some(false),
            "mismatched/spoofed Blood policy flag {bad_argv:?} must fail coverage: {gating_bad:?}"
        );
    }
}

#[test]
fn blood_helper_without_tests_does_not_abort_required_planning() {
    let (_tmp, repo) = init_repo_with_origin();
    write_file(
        &repo.join("tests/helpers.blood"),
        "namespace probe.helpers;\n\npub fn answer() -> i64 { 42i64 }\n",
    );
    write_file(
        &repo.join("tests/math_tests.blood"),
        "namespace probe.math_tests;\n\ntest \"adds\" {\n    assert(1 == 1);\n}\n",
    );
    write_file(
        &repo.join(BLOOD_POLICY_PATH),
        &serde_json::to_string_pretty(&json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": true
        }))
        .unwrap(),
    );
    commit_and_push_main(&repo, "init repo with tests helper blood file");

    git(&repo, &["checkout", "-b", "feat/edit-math-test"]);
    write_file(
        &repo.join("tests/math_tests.blood"),
        "namespace probe.math_tests;\n\ntest \"adds\" {\n    assert(2 == 2);\n}\n",
    );

    let mut opts = RequiredPlanOptions::new(&repo);
    opts.worktree = true;
    let plan = plan_required(&opts);
    assert_eq!(
        plan.mode, "selective",
        "unchanged tests/helpers.blood discovery fallback must not abort planning: {plan:?}"
    );
    assert_eq!(plan.tests, vec!["tests/math_tests.blood".to_string()]);
}

#[test]
fn deleting_blood_test_still_triggers_ownership_regression_tests() {
    let (_tmp, repo) = init_repo_with_origin();
    write_file(
        &repo.join("tests/old_tests.blood"),
        "namespace probe.old_tests;\n\ntest \"legacy\" {\n    assert(1 == 1);\n}\n",
    );
    write_file(
        &repo.join("tests/regression_tests.blood"),
        "namespace probe.regression_tests;\n\ntest \"stays green\" {\n    assert(1 == 1);\n}\n",
    );
    write_file(
        &repo.join(BLOOD_POLICY_PATH),
        &serde_json::to_string_pretty(&json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": true,
            "ownership": [
                {
                    "prefix": "tests/",
                    "nodeids": ["tests/regression_tests.blood::probe.regression_tests.stays green"]
                }
            ]
        }))
        .unwrap(),
    );
    commit_and_push_main(&repo, "init repo with ownership over deleted blood test");

    git(&repo, &["checkout", "-b", "feat/delete-old-blood-test"]);
    std::fs::remove_file(repo.join("tests/old_tests.blood")).unwrap();

    let mut opts = RequiredPlanOptions::new(&repo);
    opts.worktree = true;
    let plan = plan_required(&opts);
    assert_eq!(
        plan.mode, "selective",
        "deleting tests/old_tests.blood should select surviving owned regression tests: {plan:?}"
    );
    assert_eq!(plan.tests, vec!["tests/regression_tests.blood".to_string()]);
}

#[test]
fn parse_blood_policy_accepts_nodeid_prefix_with_double_colon_separator() {
    let valid = json!({
        "schema": BLOOD_POLICY_SCHEMA,
        "enabled": true,
        "ownership": [
            {
                "prefix": "src/math/",
                "nodeid_prefixes": [
                    "src/math_tests.blood::",
                    "src/math_tests.blood",
                    "tests/"
                ]
            }
        ]
    });
    let parsed = parse_blood_policy(serde_json::to_vec(&valid).unwrap().as_slice(), None)
        .expect("nodeid_prefixes at path or :: boundary must be accepted");
    assert_eq!(parsed.ownership.len(), 1);
    assert_eq!(
        parsed.ownership[0].nodeid_prefixes,
        vec![
            "src/math_tests.blood::".to_string(),
            "src/math_tests.blood".to_string(),
            "tests/".to_string(),
        ]
    );

    for bad_prefix in [
        "C:tests/",
        "../escape.blood::",
        "tests/not_blood.py::",
        "tests/not_blood.py",
        "src/lib.rs",
        "-flag.BLOOD",
        "src/math_tests.blood::probe.math_tests.",
        "src\\math_tests.blood::",
    ] {
        let invalid = json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": true,
            "ownership": [
                {
                    "prefix": "src/math/",
                    "nodeid_prefixes": [bad_prefix]
                }
            ]
        });
        assert!(
            parse_blood_policy(serde_json::to_vec(&invalid).unwrap().as_slice(), None).is_err(),
            "invalid nodeid_prefix {bad_prefix:?} must be rejected"
        );
    }

    for bad_nodeid in [
        "src\\math_tests.blood::probe.math_tests.adds",
        "src/math_tests.blood::",
    ] {
        let invalid = json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": true,
            "ownership": [
                {
                    "prefix": "src/math/",
                    "nodeids": [bad_nodeid]
                }
            ]
        });
        assert!(
            parse_blood_policy(serde_json::to_vec(&invalid).unwrap().as_slice(), None).is_err(),
            "invalid nodeid {bad_nodeid:?} must be rejected"
        );
    }
}

#[test]
fn run_blood_for_policy_fails_closed_on_missing_source_even_with_selected_tests_or_targets() {
    let (_tmp, repo) = init_repo_with_origin();
    write_file(
        &repo.join("src/math_tests.blood"),
        "namespace probe.math_tests;\n\ntest \"adds\" {\n    assert(1 == 1);\n}\n",
    );
    let policy = parse_blood_policy(
        serde_json::to_vec(&json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": true,
            "targets": ["src/math_tests.blood"]
        }))
        .unwrap()
        .as_slice(),
        None,
    )
    .unwrap();

    // Deleted Blood source file alongside edited test file + non-empty policy.targets
    // must fail closed before executing tests.
    let err = brigade_verify_engine::run_blood_for_policy(
        &repo,
        &policy,
        &[
            "src/missing_source.blood".to_string(),
            "src/math_tests.blood".to_string(),
        ],
        None,
        None,
        true,
    )
    .expect_err("missing Blood source file must fail closed in run_blood_for_policy");
    assert!(
        err.to_string().contains("failed closed"),
        "unexpected error: {err}"
    );
}

#[test]
fn run_blood_for_policy_ignores_gitignored_invalid_blood_files() {
    let (_tmp, repo) = init_repo_with_origin();
    let bin_dir = tempfile::tempdir().unwrap();
    let pass_fixture = bin_dir.path().join("pass.json");
    fs::write(&pass_fixture, FIXTURE_PASS).unwrap();
    let fake_blood = write_fake_blood(
        bin_dir.path(),
        "fake-blood",
        &format!("cat \"{}\"", pass_fixture.display()),
        &format!("type \"{}\"", pass_fixture.display()),
    );
    write_file(&repo.join(".gitignore"), "scratch/\n");
    write_file(
        &repo.join("src/math_tests.blood"),
        "namespace probe.math_tests;\n\ntest \"adds positive numbers\" {\n    assert(1 == 1);\n}\n",
    );
    write_file(
        &repo.join("scratch/broken.blood"),
        "namespace probe.broken;\n\ntest \"wip\" {\n    \"unterminated\n",
    );
    let policy = parse_blood_policy(
        serde_json::to_vec(&json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": true,
            "blood_bin": fake_blood.to_string_lossy().to_string(),
        }))
        .unwrap()
        .as_slice(),
        None,
    )
    .unwrap();

    let report = brigade_verify_engine::run_blood_for_policy(
        &repo,
        &policy,
        &["src/math_tests.blood".to_string()],
        None,
        None,
        true,
    )
    .expect("Git-ignored invalid .blood file must not block run_blood_for_policy")
    .expect("selected Blood tests should run");
    assert_eq!(report.exit_code, Some(0));
}

#[test]
fn explicit_default_blood_policy_flags_in_prefix_satisfy_coverage() {
    let (_tmp, repo) = init_repo_with_origin();
    write_file(
        &repo.join("src/math_tests.blood"),
        "namespace probe.math_tests;\n\ntest \"adds positive numbers\" {\n    assert(1 == 1);\n}\n",
    );
    write_file(
        &repo.join("verify/required-check.json"),
        &serde_json::to_string_pretty(&json!({
            "schema": "brigade.verify_required_check.v1",
            "argv_prefix": ["brigade", "work", "verify", "blood", "run", "--engine", "auto"],
            "needs_arguments": true,
            "needs_passed_tests": true,
            "needs_plan_coverage": true
        }))
        .unwrap(),
    );
    write_file(
        &repo.join(BLOOD_POLICY_PATH),
        &serde_json::to_string_pretty(&json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": true,
            "engine": "auto"
        }))
        .unwrap(),
    );
    commit_and_push_main(&repo, "init explicit default blood prefix repo");

    git(&repo, &["checkout", "-b", "feat/blood-explicit-auto"]);
    write_file(
        &repo.join("src/math_tests.blood"),
        "namespace probe.math_tests;\n\ntest \"adds positive numbers\" {\n    assert(2 == 2);\n}\n",
    );

    let mut opts = RequiredPlanOptions::new(&repo);
    opts.worktree = true;
    let plan = plan_required(&opts);
    assert_eq!(plan.mode, "selective");

    let make_receipt = |argv: Vec<String>| brigade_verify_engine::ReceiptView {
        status: Some("completed".into()),
        tree_stable: Some(true),
        tree_fingerprint: plan.tree_id.clone(),
        commands: vec![brigade_verify_engine::ReceiptCommand {
            argv: Some(argv),
            status: Some("completed".into()),
            exit_code: Some(0),
            test_outcomes: Some(json!({
                "passed": 1,
                "failed": 0,
                "errors": 0,
                "skipped": 0,
                "no_tests_ran": false
            })),
            ..Default::default()
        }],
        ..Default::default()
    };

    // Explicit `--engine auto` (plus default `--blood-bin blood --timeout-s 900`)
    // matches the auto-engine policy and must satisfy needs_plan_coverage.
    let mut explicit_defaults = make_receipt(vec![
        "brigade".into(),
        "work".into(),
        "verify".into(),
        "blood".into(),
        "run".into(),
        "--engine".into(),
        "auto".into(),
        "--blood-bin".into(),
        "blood".into(),
        "--timeout-s".into(),
        brigade_verify_engine::DEFAULT_COMMAND_TIMEOUT_SECS.to_string(),
        "--file".into(),
        "src/math_tests.blood".into(),
    ]);
    let gating_ok = brigade_verify_engine::stamp_gating(&repo, &mut explicit_defaults);
    assert_eq!(
        gating_ok.get("eligible").and_then(|v| v.as_bool()),
        Some(true),
        "explicit default Blood flags must satisfy coverage under auto policy: {gating_ok:?}"
    );

    // Non-default `--timeout-s 10` under a default-timeout policy must still be rejected.
    let mut bad_timeout = make_receipt(vec![
        "brigade".into(),
        "work".into(),
        "verify".into(),
        "blood".into(),
        "run".into(),
        "--engine".into(),
        "auto".into(),
        "--timeout-s".into(),
        "10".into(),
        "--file".into(),
        "src/math_tests.blood".into(),
    ]);
    let gating_bad = brigade_verify_engine::stamp_gating(&repo, &mut bad_timeout);
    assert_eq!(
        gating_bad.get("eligible").and_then(|v| v.as_bool()),
        Some(false),
        "non-default --timeout-s must fail coverage: {gating_bad:?}"
    );
}

#[cfg(unix)]
#[test]
fn run_blood_for_policy_skips_parent_directory_symlink_escape() {
    use std::os::unix::fs::symlink;

    let (_tmp, repo) = init_repo_with_origin();
    let outside = tempfile::tempdir().unwrap();
    write_file(
        &outside.path().join("escaped.blood"),
        "namespace probe.escaped;\n\ntest \"bad\" {\n    \"unterminated\n",
    );

    let bin_dir = tempfile::tempdir().unwrap();
    let pass_fixture = bin_dir.path().join("pass.json");
    fs::write(&pass_fixture, FIXTURE_PASS).unwrap();
    let fake_blood = write_fake_blood(
        bin_dir.path(),
        "fake-blood",
        &format!("cat \"{}\"", pass_fixture.display()),
        &format!("type \"{}\"", pass_fixture.display()),
    );

    write_file(
        &repo.join("src/math_tests.blood"),
        "namespace probe.math_tests;\n\ntest \"adds positive numbers\" {\n    assert(1 == 1);\n}\n",
    );
    write_file(
        &repo.join("linked/escaped.blood"),
        "namespace probe.linked;\n",
    );
    commit_and_push_main(&repo, "track linked blood file");

    // Replace tracked `linked/` directory with a symlink pointing outside `repo`.
    fs::remove_dir_all(repo.join("linked")).unwrap();
    symlink(outside.path(), repo.join("linked")).unwrap();

    let policy = parse_blood_policy(
        serde_json::to_vec(&json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": true,
            "blood_bin": fake_blood.to_string_lossy().to_string(),
        }))
        .unwrap()
        .as_slice(),
        None,
    )
    .unwrap();

    // If `materialize_git_blood_files` followed the parent symlink, it would copy
    // `outside/escaped.blood` (unterminated string) and fail planning closed.
    let report = brigade_verify_engine::run_blood_for_policy(
        &repo,
        &policy,
        &["src/math_tests.blood".to_string()],
        None,
        None,
        true,
    )
    .expect("parent-directory symlink escaping repo must not be copied into planning temp dir")
    .expect("selected Blood tests should run");
    assert_eq!(report.exit_code, Some(0));
}
