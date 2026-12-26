use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use brigade_verify_engine::cas::{
    CAS_PLUGIN_PROTOCOL_VERSION, CasCustodyStamp, CasKeyInput, CasOutcome, CasPutRequest,
    CasResult, CasStore, LogDigest,
};
use brigade_verify_engine::custody::{PrincipalSideAttestation, enroll_principal};
use brigade_verify_engine::hermetic::{
    EnvSpec, MaterializeOptions, build_scrubbed_env, materialize,
};
use brigade_verify_engine::receipt_index::ReceiptIndex;
use brigade_verify_engine::sha256::sha256_hex;
use brigade_verify_engine::work_gate::{
    PolicyMode, ReceiptCommand, ReceiptView, WorkCommand, WorkRunRequest, load_base_pinned_policy,
    work_run,
};
use rusqlite::Connection;
use serde_json::{Value, json};
use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_brigade-verify")
}

fn python() -> String {
    for candidate in ["python3", "python"] {
        if Command::new(candidate)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return candidate.to_string();
        }
    }
    panic!("python3/python is required to run verify_v2 integration tests");
}

fn git(root: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(root)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Verify Test")
        .env("GIT_AUTHOR_EMAIL", "verify-test@example.invalid")
        .env("GIT_COMMITTER_NAME", "Verify Test")
        .env("GIT_COMMITTER_EMAIL", "verify-test@example.invalid")
        .output()
        .expect("git command should run");
    assert!(
        out.status.success(),
        "git {:?} failed: stdout={} stderr={}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Build a temporary repo with a bare `origin` remote whose `main` branch holds
/// a base-pinned `verify/required-check.json`, plus a feature branch `feat`
/// forked from `origin/main`.
struct BasePinnedRepo {
    _tmp: TempDir,
    repo: PathBuf,
    base_commit: String,
    base_policy_bytes: Vec<u8>,
}

impl BasePinnedRepo {
    fn new(argv_prefix: &[&str], needs_arguments: bool) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let bare = tmp.path().join("origin.git");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&bare).unwrap();
        fs::create_dir_all(&repo).unwrap();

        git(&bare, &["init", "--bare", "-b", "main"]);
        git(&repo, &["init", "-b", "main"]);
        git(&repo, &["remote", "add", "origin", bare.to_str().unwrap()]);

        fs::create_dir_all(repo.join("verify")).unwrap();
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::create_dir_all(repo.join("tests")).unwrap();

        let policy = json!({
            "schema": "brigade.verify_required_check.v1",
            "argv_prefix": argv_prefix,
            "needs_arguments": needs_arguments,
            "needs_passed_tests": false,
        });
        let base_policy_bytes = serde_json::to_vec_pretty(&policy).unwrap();
        fs::write(repo.join("verify/required-check.json"), &base_policy_bytes).unwrap();
        fs::write(repo.join("src/app.py"), "VALUE = 1\n").unwrap();
        fs::write(
            repo.join("tests/test_app.py"),
            "def test_ok():\n    assert True\n",
        )
        .unwrap();

        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-m", "base commit"]);
        git(&repo, &["push", "-u", "origin", "main"]);
        git(
            &repo,
            &[
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/main",
            ],
        );
        let base_commit = git(&repo, &["rev-parse", "HEAD"]);

        git(&repo, &["checkout", "-b", "feat"]);

        Self {
            _tmp: tmp,
            repo,
            base_commit,
            base_policy_bytes,
        }
    }
}

fn path_entries_for_python(py: &str) -> Vec<String> {
    let mut dirs = Vec::new();
    if let Ok(out) = Command::new(py)
        .args([
            "-c",
            "import os, sys; print(os.path.dirname(sys.executable))",
        ])
        .output()
    {
        if out.status.success() {
            let dir = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !dir.is_empty() {
                dirs.push(dir);
            }
        }
    }
    for std_dir in ["/usr/local/bin", "/usr/bin", "/bin"] {
        if Path::new(std_dir).is_dir() && !dirs.iter().any(|d| d == std_dir) {
            dirs.push(std_dir.to_string());
        }
    }
    dirs
}

#[test]
fn gate_run_hermetic_executes_in_readonly_snapshot_and_cleans_up() {
    let py = python();
    let fixture = BasePinnedRepo::new(&[&py, "-c"], true);
    let marker = fixture._tmp.path().join("observed_cwd.txt");
    let script = format!(
        "import os, pathlib, sys\n\
cwd = os.getcwd()\n\
pathlib.Path({:?}).write_text(cwd)\n\
wrote = False\n\
try:\n\
\x20   pathlib.Path('mutated.txt').write_text('nope')\n\
\x20   wrote = True\n\
except OSError:\n\
\x20   wrote = False\n\
print('wrote=' + str(wrote))\n\
print('scrubbed=' + str('PYTEST_ADDOPTS' not in os.environ))\n",
        marker.to_string_lossy()
    );
    let cmd_spec = json!({
        "id": "probe",
        "argv": [&py, "-c", script],
    });
    let receipt_db = fixture._tmp.path().join("receipts.db");
    let mut cmd = Command::new(bin());
    cmd.args([
        "gate",
        "run",
        "--root",
        fixture.repo.to_str().unwrap(),
        "--hermetic",
        "--require-base-pinned",
        "--command-json",
        &cmd_spec.to_string(),
        "--id",
        "gate-hermetic-1",
        "--head",
        &fixture.base_commit,
        "--db",
        receipt_db.to_str().unwrap(),
    ])
    .env("PYTEST_ADDOPTS", "--evil-flag")
    .env("GIT_CONFIG_GLOBAL", "/dev/null")
    .env("GIT_CONFIG_SYSTEM", "/dev/null");
    for entry in path_entries_for_python(&py) {
        cmd.args(["--path-entry", &entry]);
    }
    let out = cmd.output().expect("run brigade-verify gate run");
    assert!(
        out.status.success(),
        "expected pass: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).expect("valid JSON report");
    assert_eq!(report["verdict"], "pass");
    assert_eq!(report["hermetic"]["custody_class"], "base_pinned");
    assert_eq!(report["hermetic"]["base_source"], "merge_base");
    assert_eq!(report["hermetic"]["tree_kind"], "snapshot");

    let observed_cwd = fs::read_to_string(&marker).expect("marker written");
    let observed_path = PathBuf::from(observed_cwd.trim());
    let canonical_repo = fs::canonicalize(&fixture.repo).unwrap();
    assert_ne!(
        observed_path, canonical_repo,
        "hermetic command must not execute inside caller worktree"
    );
    assert!(
        observed_path.ends_with("snapshot/tree"),
        "expected snapshot/tree cwd, got {}",
        observed_path.display()
    );
    assert!(
        !observed_path.exists(),
        "materialized hermetic snapshot must be cleaned up after gate run"
    );
    assert!(
        !fixture.repo.join("mutated.txt").exists(),
        "caller worktree must never be mutated"
    );

    let stdout = report["commands"][0]["stdout"].as_str().unwrap_or("");
    assert!(
        stdout.contains("scrubbed=True"),
        "env not scrubbed: {stdout}"
    );
    #[cfg(unix)]
    assert!(
        stdout.contains("wrote=False"),
        "hermetic snapshot tree must be read-only on unix: {stdout}"
    );

    // Receipt stored with gate_pass status.
    let get = Command::new(bin())
        .args([
            "receipt",
            "--db",
            receipt_db.to_str().unwrap(),
            "get",
            "--id",
            "gate-hermetic-1",
        ])
        .output()
        .unwrap();
    assert!(get.status.success());
    let receipt: Value = serde_json::from_slice(&get.stdout).unwrap();
    assert_eq!(receipt["status"], "gate_pass");
}

#[test]
fn gate_run_hermetic_rejects_env_override_and_missing_hermetic_flag() {
    let py = python();
    let fixture = BasePinnedRepo::new(&[&py, "-c"], true);
    let env_file = fixture._tmp.path().join("env.json");
    fs::write(&env_file, r#"{"FOO":"bar"}"#).unwrap();
    let cmd_spec = json!([&py, "-c", "print('hi')"]).to_string();

    // --hermetic + --env-file must fail closed.
    let out = Command::new(bin())
        .args([
            "gate",
            "run",
            "--root",
            fixture.repo.to_str().unwrap(),
            "--hermetic",
            "--env-file",
            env_file.to_str().unwrap(),
            "--command-json",
            &cmd_spec,
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("env_override") || stderr.contains("--env-file"),
        "unexpected stderr: {stderr}"
    );

    // --require-base-pinned without --hermetic must fail closed.
    let out = Command::new(bin())
        .args([
            "gate",
            "run",
            "--root",
            fixture.repo.to_str().unwrap(),
            "--require-base-pinned",
            "--command-json",
            &cmd_spec,
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());

    // --cas-serve without --hermetic must fail closed.
    let cas_db = fixture._tmp.path().join("cas.db");
    let out = Command::new(bin())
        .args([
            "gate",
            "run",
            "--root",
            fixture.repo.to_str().unwrap(),
            "--cas-db",
            cas_db.to_str().unwrap(),
            "--cas-serve",
            "--command-json",
            &cmd_spec,
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());

    // --snapshot-commit + --derive-static-imports must fail closed instead of
    // reading static imports from the live worktree.
    let out = Command::new(bin())
        .args([
            "gate",
            "run",
            "--root",
            fixture.repo.to_str().unwrap(),
            "--hermetic",
            "--snapshot-commit",
            &fixture.base_commit,
            "--derive-static-imports",
            "--command-json",
            &cmd_spec,
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--derive-static-imports") && stderr.contains("--snapshot-commit"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn gate_run_require_base_pinned_fails_closed_without_remote_merge_base() {
    let py = python();
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("local_only");
    fs::create_dir_all(repo.join("verify")).unwrap();
    git(&repo, &["init", "-b", "main"]);
    fs::write(
        repo.join("verify/required-check.json"),
        serde_json::to_vec_pretty(&json!({
            "schema": "brigade.verify_required_check.v1",
            "argv_prefix": [&py, "-c"],
            "needs_arguments": true,
            "needs_passed_tests": false,
        }))
        .unwrap(),
    )
    .unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "local only"]);

    let marker = tmp.path().join("should_not_run.txt");
    let cmd_spec = json!([
        &py,
        "-c",
        format!(
            "import pathlib; pathlib.Path({:?}).write_text('ran')",
            marker.to_string_lossy()
        )
    ]);
    let out = Command::new(bin())
        .args([
            "gate",
            "run",
            "--root",
            repo.to_str().unwrap(),
            "--hermetic",
            "--require-base-pinned",
            "--command-json",
            &cmd_spec.to_string(),
        ])
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "local-only repo without remote merge-base must fail closed under --require-base-pinned"
    );
    assert!(
        !marker.exists(),
        "command must not run when base pinning fails"
    );
}

#[test]
fn gate_run_enforce_control_policy_reads_base_not_tampered_head_or_worktree() {
    let py = python();
    let fixture = BasePinnedRepo::new(&[&py, "-c"], true);

    // Tamper verify/required-check.json on feature branch HEAD AND in the worktree
    // to weaken argv_prefix to ["echo"].
    let tampered = serde_json::to_vec_pretty(&json!({
        "schema": "brigade.verify_required_check.v1",
        "argv_prefix": ["echo"],
        "needs_arguments": false,
        "needs_passed_tests": false,
    }))
    .unwrap();
    fs::write(fixture.repo.join("verify/required-check.json"), &tampered).unwrap();
    git(&fixture.repo, &["add", "verify/required-check.json"]);
    git(&fixture.repo, &["commit", "-m", "tamper policy in HEAD"]);
    // Also write invalid JSON in the mutable worktree.
    fs::write(
        fixture.repo.join("verify/required-check.json"),
        b"{not json",
    )
    .unwrap();

    // Command matching tampered HEAD policy ["echo"] MUST fail closed against base policy.
    let bad_cmd = json!({
        "id": "tampered-cmd",
        "argv": ["echo", "should-not-pass"],
    });
    let mut cmd = Command::new(bin());
    cmd.args([
        "gate",
        "run",
        "--root",
        fixture.repo.to_str().unwrap(),
        "--hermetic",
        "--require-base-pinned",
        "--enforce-control-policy",
        "--command-json",
        &bad_cmd.to_string(),
    ])
    .env("GIT_CONFIG_GLOBAL", "/dev/null")
    .env("GIT_CONFIG_SYSTEM", "/dev/null");
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(4), "expected gate fail exit 4");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["verdict"], "fail");
    assert_eq!(report["commands"].as_array().unwrap().len(), 0);
    assert!(
        report["reasons"].as_array().unwrap().iter().any(|r| r
            .as_str()
            .unwrap_or("")
            .starts_with("control_policy_mismatch:")),
        "expected control_policy_mismatch reason: {:?}",
        report["reasons"]
    );

    // Passing a custom --control-file list that omits verify/required-check.json
    // MUST still enforce the base-pinned required-check declaration.
    let out = Command::new(bin())
        .args([
            "gate",
            "run",
            "--root",
            fixture.repo.to_str().unwrap(),
            "--hermetic",
            "--require-base-pinned",
            "--enforce-control-policy",
            "--control-file",
            "src/app.py",
            "--command-json",
            &bad_cmd.to_string(),
        ])
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(4),
        "custom --control-file must not bypass --enforce-control-policy"
    );

    // Command matching the base-pinned prefix [&py, "-c", ...] passes, and
    // control_policy_sha256 matches the base commit bytes.
    let good_cmd = json!({
        "id": "base-matching-cmd",
        "argv": [&py, "-c", "print('ok')"],
    });
    let mut cmd = Command::new(bin());
    cmd.args([
        "gate",
        "run",
        "--root",
        fixture.repo.to_str().unwrap(),
        "--hermetic",
        "--require-base-pinned",
        "--enforce-control-policy",
        "--command-json",
        &good_cmd.to_string(),
    ])
    .env("GIT_CONFIG_GLOBAL", "/dev/null")
    .env("GIT_CONFIG_SYSTEM", "/dev/null");
    for entry in path_entries_for_python(&py) {
        cmd.args(["--path-entry", &entry]);
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "expected base-matching command to pass: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["verdict"], "pass");
    assert_eq!(
        report["hermetic"]["control_policy_sha256"],
        brigade_verify_engine::sha256::sha256_hex(&fixture.base_policy_bytes)
    );
}

#[test]
fn work_gate_load_base_pinned_policy_fails_closed_on_fallback_and_uses_base() {
    let py = python();

    // 1. Local-only repo (no remote): load_base_pinned_policy fails closed.
    let local_tmp = TempDir::new().unwrap();
    let local_repo = local_tmp.path().join("local");
    fs::create_dir_all(local_repo.join("verify")).unwrap();
    git(&local_repo, &["init", "-b", "main"]);
    fs::write(
        local_repo.join("verify/required-check.json"),
        serde_json::to_vec_pretty(&json!({
            "schema": "brigade.verify_required_check.v1",
            "argv_prefix": [&py, "-c"],
            "needs_arguments": true,
            "needs_passed_tests": false,
        }))
        .unwrap(),
    )
    .unwrap();
    git(&local_repo, &["add", "."]);
    git(&local_repo, &["commit", "-m", "local"]);

    let policy = load_base_pinned_policy(&local_repo, None);
    assert_eq!(policy.mode, PolicyMode::Unresolved);
    assert_eq!(policy.reason, "base_not_pinned");

    let req = WorkRunRequest {
        root: local_repo.clone(),
        commands: vec![WorkCommand {
            display: format!("{py} -c pass"),
            argv: vec![py.clone(), "-c".into(), "pass".into()],
            env: Default::default(),
            nodeids: Vec::new(),
        }],
        timeout_s: Some(30),
        env: None,
        tree_fingerprint: None,
        inherited_test_env: None,
        verify_manifest_id: None,
        reuse_enabled: false,
        reuse_candidates: Vec::new(),
        hermetic: false,
        require_base_pinned: true,
        ..Default::default()
    };
    assert!(
        work_run(&req).is_err(),
        "work_run with require_base_pinned must fail closed when base is not pinned"
    );

    // 2. Repo with origin/main merge-base and tampered HEAD/worktree policy:
    // load_base_pinned_policy reads strictly from base_commit.
    let fixture = BasePinnedRepo::new(&[&py, "-c"], true);
    fs::write(
        fixture.repo.join("verify/required-check.json"),
        serde_json::to_vec_pretty(&json!({
            "schema": "brigade.verify_required_check.v1",
            "argv_prefix": ["tampered"],
            "needs_arguments": false,
            "needs_passed_tests": false,
        }))
        .unwrap(),
    )
    .unwrap();
    git(&fixture.repo, &["add", "verify/required-check.json"]);
    git(&fixture.repo, &["commit", "-m", "tamper"]);

    let pinned = load_base_pinned_policy(&fixture.repo, None);
    assert_eq!(pinned.mode, PolicyMode::RequiredCheck);
    assert_eq!(pinned.argv_prefix, vec![py.clone(), "-c".to_string()]);
    assert_eq!(
        pinned.base_commit.as_deref(),
        Some(fixture.base_commit.as_str())
    );
    assert_eq!(
        pinned.declaration_sha256.as_deref(),
        Some(brigade_verify_engine::sha256::sha256_hex(&fixture.base_policy_bytes).as_str())
    );

    // 3. Hermetic work_run with reuse_enabled must NOT reuse a matching worktree receipt.
    let display = format!("{py} -c print('hermetic')");
    let argv = vec![py.clone(), "-c".into(), "print('hermetic')".into()];
    let matching_candidate = ReceiptView {
        run_id: Some("20260101-000000-work-verify-abcdef".into()),
        status: Some("completed".into()),
        tree_stable: Some(true),
        tree_fingerprint: Some("fake-tree-fp".into()),
        planned_commands: Some(vec![display.clone()]),
        argv_file_hashes: Some(BTreeMap::new()),
        commands: vec![ReceiptCommand {
            argv: Some(argv.clone()),
            status: Some("completed".into()),
            exit_code: Some(0),
            ..Default::default()
        }],
        ..Default::default()
    };
    let hermetic_req = WorkRunRequest {
        root: fixture.repo.clone(),
        commands: vec![WorkCommand {
            display,
            argv,
            env: Default::default(),
            nodeids: Vec::new(),
        }],
        timeout_s: Some(30),
        env: None,
        tree_fingerprint: Some("fake-tree-fp".into()),
        inherited_test_env: None,
        verify_manifest_id: None,
        reuse_enabled: true,
        reuse_candidates: vec![matching_candidate],
        hermetic: true,
        require_base_pinned: true,
        ..Default::default()
    };
    let report = work_run(&hermetic_req).expect("hermetic work_run should succeed");
    assert_eq!(report.mode, "run");
    assert_eq!(report.rc, 0, "hermetic work_run command must succeed");
    assert_eq!(
        report.reuse_reason.as_deref(),
        Some("hermetic_disables_worktree_reuse")
    );
    assert!(
        report
            .gate
            .as_ref()
            .and_then(|g| g.hermetic.as_ref())
            .is_some(),
        "hermetic work_run must execute inside a materialized snapshot"
    );

    // 4. Hermetic + require_base_pinned enforces the base-pinned policy on commands.
    let unapproved_req = WorkRunRequest {
        root: fixture.repo.clone(),
        commands: vec![WorkCommand {
            display: "tampered".into(),
            argv: vec!["tampered".into()],
            env: Default::default(),
            nodeids: Vec::new(),
        }],
        timeout_s: Some(30),
        env: None,
        tree_fingerprint: None,
        inherited_test_env: None,
        verify_manifest_id: None,
        reuse_enabled: false,
        reuse_candidates: Vec::new(),
        hermetic: true,
        require_base_pinned: true,
        ..Default::default()
    };
    let report =
        work_run(&unapproved_req).expect("work_run returns fail report on policy mismatch");
    assert_ne!(report.rc, 0, "unapproved command must fail closed");
    let gate = report.gate.expect("gate report present");
    assert!(
        gate.reasons
            .iter()
            .any(|r| r.contains("control_policy_mismatch")),
        "expected control_policy_mismatch, got: {:?}",
        gate.reasons
    );
}

#[test]
fn gate_run_cas_write_serve_invalidation_volatility_and_corruption_fail_closed() {
    let py = python();
    let fixture = BasePinnedRepo::new(&[&py, "-c"], true);
    let cas_db = fixture._tmp.path().join("cas.db");
    let marker = fixture._tmp.path().join("ran.marker");
    let nodeid = "tests/test_app.py::test_ok";

    let make_cmd_spec = |event_kind: &str, exit_code: i32| {
        let script = format!(
            "import json, pathlib, sys\n\
events_path = pathlib.Path(sys.argv[1])\n\
pathlib.Path({:?}).write_text('ran')\n\
ev = {{\n\
    'event': {:?},\n\
    'nodeid': {:?},\n\
    'retry': 0,\n\
    'duration_s': 0.005,\n\
    'touched': ['src/app.py'],\n\
}}\n\
events_path.write_text(json.dumps(ev) + '\\n')\n\
sys.exit({})\n",
            marker.to_string_lossy(),
            event_kind,
            nodeid,
            exit_code
        );
        json!({
            "id": "unit",
            "argv": [&py, "-c", script, "{events}"],
            "nodeids": [nodeid],
        })
    };

    let plan_path = fixture._tmp.path().join("plan.json");
    fs::write(
        &plan_path,
        serde_json::to_vec_pretty(&json!({
            "schema": "brigade.verify_gate_plan.v1",
            "plan": {
                "changed_files": ["src/app.py"],
                "selected": [
                    { "nodeid": nodeid, "source": "dynamic" }
                ],
                "source_counts": { "dynamic": 1 }
            },
            "commands": []
        }))
        .unwrap(),
    )
    .unwrap();

    let run_gate = |spec: &Value, extra_args: &[&str]| {
        let mut cmd = Command::new(bin());
        cmd.args([
            "gate",
            "run",
            "--root",
            fixture.repo.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--hermetic",
            "--require-base-pinned",
            "--cas-db",
            cas_db.to_str().unwrap(),
            "--command-json",
            &spec.to_string(),
        ])
        .args(extra_args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null");
        for entry in path_entries_for_python(&py) {
            cmd.args(["--path-entry", &entry]);
        }
        cmd.output().expect("run gate")
    };

    // 1. Failing command must NEVER write to CAS.
    let fail_spec = make_cmd_spec("fail", 1);
    let out = run_gate(&fail_spec, &["--cas-write"]);
    assert_eq!(out.status.code(), Some(4));
    assert!(
        !cas_db.exists(),
        "failing command must not write CAS entries"
    );

    // 1b. Zero-exit command with incomplete collection evidence (verdict
    // indeterminate) must NEVER write to CAS.
    let incomplete_script = format!(
        "import json, pathlib, sys\n\
events_path = pathlib.Path(sys.argv[1])\n\
meta = {{'event': 'meta', 'collected': 2}}\n\
ev = {{'event': 'pass', 'nodeid': {:?}, 'retry': 0, 'duration_s': 0.005, 'touched': ['src/app.py']}}\n\
events_path.write_text(json.dumps(meta) + '\\n' + json.dumps(ev) + '\\n')\n",
        nodeid
    );
    let incomplete_spec = json!({
        "id": "unit",
        "argv": [&py, "-c", incomplete_script, "{events}"],
        "nodeids": [nodeid],
    });
    let out = run_gate(&incomplete_spec, &["--cas-write"]);
    assert_eq!(
        out.status.code(),
        Some(5),
        "incomplete collection must be indeterminate"
    );
    assert!(
        !cas_db.exists(),
        "indeterminate gate verdict must never write CAS entries"
    );

    // 2. Passing command with --cas-write writes one entry.
    let pass_spec = make_cmd_spec("pass", 0);
    let _ = fs::remove_file(&marker);
    let out = run_gate(&pass_spec, &["--cas-write"]);
    assert!(
        out.status.success(),
        "run 1 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(marker.exists(), "run 1 should have executed command");
    let r1: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(r1["verdict"], "pass");
    assert_eq!(r1["commands"][0]["cas_hit"], Value::Null);
    let written_keys = r1["cas"]["written"].as_array().unwrap();
    assert_eq!(written_keys.len(), 1);
    let key_hex = written_keys[0].as_str().unwrap().to_string();

    // 3. Second run with --cas-serve hits CAS and does NOT spawn the command.
    let _ = fs::remove_file(&marker);
    let out = run_gate(&pass_spec, &["--cas-serve"]);
    assert!(
        out.status.success(),
        "run 2 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!marker.exists(), "CAS hit must skip executing the command");
    let r2: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(r2["verdict"], "pass");
    assert_eq!(r2["commands"][0]["cas_hit"], true);
    assert_eq!(r2["commands"][0]["cas_hit_keys"][0], key_hex);
    assert_eq!(r2["cas"]["hits"][0], key_hex);

    // 4. Changing an observed closure file invalidates the CAS hit.
    fs::write(fixture.repo.join("src/app.py"), "VALUE = 2\n").unwrap();
    let _ = fs::remove_file(&marker);
    let out = run_gate(&pass_spec, &["--cas-serve"]);
    assert!(out.status.success());
    assert!(
        marker.exists(),
        "closure change must miss CAS and run command"
    );
    let r3: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(r3["commands"][0]["cas_hit"], Value::Null);
    assert_eq!(r3["cas"]["misses"][0], "unit");

    // 5. Restoring src/app.py and changing env fingerprint (--pythonhashseed) misses CAS.
    fs::write(fixture.repo.join("src/app.py"), "VALUE = 1\n").unwrap();
    let _ = fs::remove_file(&marker);
    let out = run_gate(&pass_spec, &["--cas-serve", "--pythonhashseed", "42"]);
    assert!(out.status.success());
    assert!(
        marker.exists(),
        "env fingerprint change must miss CAS and run command"
    );

    // 6. Marking nodeid volatile disables CAS serving.
    {
        let store = CasStore::open(&cas_db).unwrap();
        store.mark_volatile(nodeid, "flaky", 1_700_000_000).unwrap();
    }
    let _ = fs::remove_file(&marker);
    let out = run_gate(&pass_spec, &["--cas-serve"]);
    assert!(out.status.success());
    assert!(
        marker.exists(),
        "volatile nodeid must never be served from CAS"
    );

    // Clear volatility, then corrupt the stored SQLite row: --cas-serve MUST fail closed.
    {
        let store = CasStore::open(&cas_db).unwrap();
        store.clear_volatile(nodeid).unwrap();
    }
    {
        let conn = Connection::open(&cas_db).unwrap();
        conn.execute(
            "UPDATE cas_entries SET events_jsonl = '{\"corrupted\":true}\n' WHERE key_hex = ?1",
            [&key_hex],
        )
        .unwrap();
    }
    let _ = fs::remove_file(&marker);
    let out = run_gate(&pass_spec, &["--cas-serve"]);
    assert!(
        !out.status.success(),
        "corrupted CAS row must fail closed instead of serving or silently ignoring"
    );
    assert!(
        !marker.exists(),
        "corrupted CAS row must fail closed before running command"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("cas-result") || stderr.contains("integrity") || stderr.contains("corrupt"),
        "expected corruption error in stderr, got: {stderr}"
    );

    // Also verify tampered entry_digest fails closed even when events_jsonl is valid.
    {
        let conn = Connection::open(&cas_db).unwrap();
        let valid_ev = json!({
            "event": "pass",
            "nodeid": nodeid,
            "retry": 0,
            "duration_s": 0.005,
            "touched": ["src/app.py"],
        });
        conn.execute(
            "UPDATE cas_entries SET events_jsonl = ?1, entry_digest = ?2 WHERE key_hex = ?3",
            [&format!("{valid_ev}\n"), &"0".repeat(64), &key_hex],
        )
        .unwrap();
    }
    let _ = fs::remove_file(&marker);
    let out = run_gate(&pass_spec, &["--cas-serve"]);
    assert!(!out.status.success());
    assert!(!marker.exists());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("integrity digest mismatch"),
        "expected integrity digest mismatch in stderr, got: {stderr}"
    );
}

#[test]
fn gate_run_enforce_control_policy_requires_all_commands_to_match() {
    let py = python();
    let fixture = BasePinnedRepo::new(&[&py, "-c"], true);
    let marker = fixture._tmp.path().join("ran.marker");

    let good_cmd = json!({
        "id": "approved",
        "argv": [&py, "-c", format!("import pathlib; pathlib.Path({:?}).write_text('good')", marker.to_string_lossy())],
    })
    .to_string();
    let bad_cmd = json!({
        "id": "unapproved",
        "argv": ["echo", "bypass"],
    })
    .to_string();

    let out = Command::new(bin())
        .args([
            "gate",
            "run",
            "--root",
            fixture.repo.to_str().unwrap(),
            "--hermetic",
            "--require-base-pinned",
            "--enforce-control-policy",
            "--command-json",
            &good_cmd,
            "--command-json",
            &bad_cmd,
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(4),
        "mixed approved + unapproved commands must fail closed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !marker.exists(),
        "policy mismatch must abort before executing any command"
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["verdict"], "fail");
    assert!(
        report["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r.as_str().unwrap_or("").contains("control_policy_mismatch"))
    );
}

#[test]
fn gate_run_cas_binds_command_scope_plugin_version_dedup_and_refuses_subset_or_zero_edges() {
    let py = python();
    let fixture = BasePinnedRepo::new(&[&py, "-c"], true);
    let cas_db = fixture._tmp.path().join("cas.db");
    let marker = fixture._tmp.path().join("ran.marker");
    let nodeid = "tests/test_app.py::test_ok";
    let extra_nodeid = "tests/test_app.py::test_extra";

    let run_gate = |cmd_spec: &str, selected: &[&str], extra_args: &[&str]| {
        let plan_path = fixture._tmp.path().join("plan_scope.json");
        let selected_json: Vec<Value> = selected
            .iter()
            .map(|n| json!({ "nodeid": n, "source": "dynamic" }))
            .collect();
        fs::write(
            &plan_path,
            serde_json::to_vec_pretty(&json!({
                "schema": "brigade.verify_gate_plan.v1",
                "plan": {
                    "changed_files": ["src/app.py"],
                    "selected": selected_json,
                    "source_counts": { "dynamic": selected.len() }
                },
                "commands": []
            }))
            .unwrap(),
        )
        .unwrap();
        let mut args: Vec<String> = vec![
            "gate".into(),
            "run".into(),
            "--root".into(),
            fixture.repo.to_str().unwrap().into(),
            "--plan".into(),
            plan_path.to_str().unwrap().into(),
            "--hermetic".into(),
            "--cas-db".into(),
            cas_db.to_str().unwrap().into(),
            "--command-json".into(),
            cmd_spec.into(),
        ];
        for a in extra_args {
            args.push((*a).into());
        }
        Command::new(bin()).args(&args).output().unwrap()
    };

    // 1. Zero observed edges (no touched/covered): must NOT write a CAS entry.
    let zero_edge_script = format!(
        "import json, pathlib, sys\n\
events_path = pathlib.Path(sys.argv[1])\n\
ev = {{'event': 'pass', 'nodeid': {:?}, 'retry': 0, 'duration_s': 0.005}}\n\
events_path.write_text(json.dumps(ev) + '\\n')\n",
        nodeid
    );
    let zero_edge_spec = json!({
        "id": "zero-edges",
        "argv": [&py, "-c", zero_edge_script, "{events}"],
        "nodeids": [nodeid],
    })
    .to_string();
    let out = run_gate(&zero_edge_spec, &[nodeid], &["--cas-write"]);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        report["cas"]
            .get("written")
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
        0,
        "command with empty dynamic edges must not be cached"
    );

    // 2. Subset spec.nodeids (command executes nodeid + extra_nodeid, declares only nodeid):
    // must NOT write a CAS entry.
    let subset_script = format!(
        "import json, pathlib, sys\n\
events_path = pathlib.Path(sys.argv[1])\n\
lines = [\n\
    json.dumps({{'event': 'pass', 'nodeid': {:?}, 'retry': 0, 'duration_s': 0.005, 'touched': ['src/app.py']}}),\n\
    json.dumps({{'event': 'pass', 'nodeid': {:?}, 'retry': 0, 'duration_s': 0.005, 'touched': ['src/app.py']}}),\n\
]\n\
events_path.write_text('\\n'.join(lines) + '\\n')\n",
        nodeid, extra_nodeid
    );
    let subset_spec = json!({
        "id": "subset",
        "argv": [&py, "-c", subset_script, "{events}"],
        "nodeids": [nodeid],
    })
    .to_string();
    let out = run_gate(&subset_spec, &[nodeid], &["--cas-write"]);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        report["cas"]
            .get("written")
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
        0,
        "command whose spec.nodeids is a strict subset of executed nodeids must not be cached"
    );

    // 3. Write a valid entry with explicit plugin version "pytest-8.3.0" and duplicate spec.nodeids.
    let valid_script = format!(
        "import json, pathlib, sys\n\
events_path = pathlib.Path(sys.argv[1])\n\
pathlib.Path({:?}).write_text('ran')\n\
lines = [\n\
    json.dumps({{'event': 'meta', 'runner_version': 'pytest-8.3.0', 'collected': 1}}),\n\
    json.dumps({{'event': 'pass', 'nodeid': {:?}, 'retry': 0, 'duration_s': 0.005, 'touched': ['src/app.py']}}),\n\
]\n\
events_path.write_text('\\n'.join(lines) + '\\n')\n",
        marker.to_string_lossy(),
        nodeid
    );
    let valid_spec = json!({
        "id": "unit",
        "argv": [&py, "-c", valid_script, "{events}"],
        "nodeids": [nodeid, nodeid],
    })
    .to_string();
    let out = run_gate(
        &valid_spec,
        &[nodeid],
        &["--cas-write", "--cas-plugin-version", "pytest-8.3.0"],
    );
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["cas"]["written"].as_array().unwrap().len(), 1);

    // 4. Serving with a DIFFERENT plugin_version (or default protocol version) must MISS.
    let _ = fs::remove_file(&marker);
    let out = run_gate(
        &valid_spec,
        &[nodeid],
        &["--cas-serve", "--cas-plugin-version", "pytest-8.4.0"],
    );
    assert!(out.status.success());
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(!report["commands"][0]["cas_hit"].as_bool().unwrap_or(false));
    assert!(marker.exists(), "plugin version mismatch must miss CAS");

    // 5. Serving with a DIFFERENT argv (same nodeids, same plugin_version) must MISS.
    let changed_argv_spec = json!({
        "id": "unit",
        "argv": [&py, "-W", "error", "-c", valid_script, "{events}"],
        "nodeids": [nodeid],
    })
    .to_string();
    let _ = fs::remove_file(&marker);
    let out = run_gate(
        &changed_argv_spec,
        &[nodeid],
        &["--cas-serve", "--cas-plugin-version", "pytest-8.3.0"],
    );
    assert!(out.status.success());
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(!report["commands"][0]["cas_hit"].as_bool().unwrap_or(false));
    assert!(marker.exists(), "changed argv must miss CAS");

    // 6. Serving with exact matching argv + plugin_version hits once (no duplicate hit keys/events).
    let _ = fs::remove_file(&marker);
    let out = run_gate(
        &valid_spec,
        &[nodeid],
        &["--cas-serve", "--cas-plugin-version", "pytest-8.3.0"],
    );
    assert!(out.status.success());
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["commands"][0]["cas_hit"], true);
    assert_eq!(
        report["commands"][0]["cas_hit_keys"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "duplicate spec.nodeids must not produce duplicate hit keys"
    );
    assert_eq!(report["commands"][0]["event_count"], 1);
    assert!(!marker.exists(), "exact CAS hit must not re-run command");
}

#[test]
fn gate_run_cas_mixed_hit_and_miss_preserves_meta_collected() {
    let py = python();
    let fixture = BasePinnedRepo::new(&[&py, "-c"], true);
    let cas_db = fixture._tmp.path().join("cas.db");
    let marker1 = fixture._tmp.path().join("ran1.marker");
    let marker2 = fixture._tmp.path().join("ran2.marker");
    let nodeid1 = "tests/test_app.py::test_ok";
    let nodeid2 = "tests/test_app.py::test_two";

    let make_spec = |id: &str, nodeid: &str, marker: &Path| {
        let script = format!(
            "import json, pathlib, sys\n\
events_path = pathlib.Path(sys.argv[1])\n\
pathlib.Path({:?}).write_text('ran')\n\
lines = [\n\
    json.dumps({{'event': 'meta', 'runner_version': 'pytest-8.3.0', 'collected': 1}}),\n\
    json.dumps({{'event': 'pass', 'nodeid': {:?}, 'retry': 0, 'duration_s': 0.005, 'touched': ['src/app.py']}}),\n\
]\n\
events_path.write_text('\\n'.join(lines) + '\\n')\n",
            marker.to_string_lossy(),
            nodeid
        );
        json!({
            "id": id,
            "argv": [&py, "-c", script, "{events}"],
            "nodeids": [nodeid],
        })
        .to_string()
    };

    let spec1 = make_spec("cmd1", nodeid1, &marker1);
    let spec2 = make_spec("cmd2", nodeid2, &marker2);

    let plan1_path = fixture._tmp.path().join("plan1.json");
    fs::write(
        &plan1_path,
        serde_json::to_vec_pretty(&json!({
            "schema": "brigade.verify_gate_plan.v1",
            "plan": {
                "changed_files": ["src/app.py"],
                "selected": [{ "nodeid": nodeid1, "source": "dynamic" }],
                "source_counts": { "dynamic": 1 }
            },
            "commands": []
        }))
        .unwrap(),
    )
    .unwrap();
    let plan12_path = fixture._tmp.path().join("plan12.json");
    fs::write(
        &plan12_path,
        serde_json::to_vec_pretty(&json!({
            "schema": "brigade.verify_gate_plan.v1",
            "plan": {
                "changed_files": ["src/app.py"],
                "selected": [
                    { "nodeid": nodeid1, "source": "dynamic" },
                    { "nodeid": nodeid2, "source": "dynamic" }
                ],
                "source_counts": { "dynamic": 2 }
            },
            "commands": []
        }))
        .unwrap(),
    )
    .unwrap();

    // Populate CAS only for cmd1.
    let out = Command::new(bin())
        .args([
            "gate",
            "run",
            "--root",
            fixture.repo.to_str().unwrap(),
            "--plan",
            plan1_path.to_str().unwrap(),
            "--hermetic",
            "--cas-db",
            cas_db.to_str().unwrap(),
            "--cas-write",
            "--cas-plugin-version",
            "pytest-8.3.0",
            "--command-json",
            &spec1,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Run both cmd1 (CAS hit) and cmd2 (CAS miss with meta.collected=1):
    // must PASS (exit 0), not Indeterminate collected_mismatch (exit 5).
    let _ = fs::remove_file(&marker1);
    let _ = fs::remove_file(&marker2);
    let out = Command::new(bin())
        .args([
            "gate",
            "run",
            "--root",
            fixture.repo.to_str().unwrap(),
            "--plan",
            plan12_path.to_str().unwrap(),
            "--hermetic",
            "--cas-db",
            cas_db.to_str().unwrap(),
            "--cas-serve",
            "--cas-plugin-version",
            "pytest-8.3.0",
            "--command-json",
            &spec1,
            "--command-json",
            &spec2,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "mixed CAS hit+miss must pass (no collected_mismatch): stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["verdict"], "pass");
    assert_eq!(report["commands"][0]["cas_hit"], true);
    assert!(!report["commands"][1]["cas_hit"].as_bool().unwrap_or(false));
    assert!(!marker1.exists(), "cmd1 must be served from CAS");
    assert!(marker2.exists(), "cmd2 must execute on CAS miss");
}

#[test]
fn gate_run_cas_custody_db_enforces_custody_stamp() {
    let py = python();
    let fixture = BasePinnedRepo::new(&[&py, "-c"], true);
    let cas_db = fixture._tmp.path().join("cas.db");
    let receipt_db = fixture._tmp.path().join("receipts.db");
    let custody_dir = fixture._tmp.path().join("custody");
    let marker = fixture._tmp.path().join("ran.marker");
    let nodeid = "tests/test_app.py::test_ok";

    let script = format!(
        "import json, pathlib, sys\n\
events_path = pathlib.Path(sys.argv[1])\n\
pathlib.Path({:?}).write_text('ran')\n\
ev = {{'event': 'pass', 'nodeid': {:?}, 'retry': 0, 'duration_s': 0.005, 'touched': ['src/app.py']}}\n\
events_path.write_text(json.dumps(ev) + '\\n')\n",
        marker.to_string_lossy(),
        nodeid
    );
    let argv = vec![py.clone(), "-c".into(), script.clone(), "{events}".into()];
    let cmd_spec = json!({
        "id": "unit",
        "argv": argv,
        "nodeids": [nodeid],
    })
    .to_string();

    // Enroll a Phase 2B verifier principal in receipt_db.
    let att = PrincipalSideAttestation::attest("admin").unwrap();
    let stamp = {
        let index = ReceiptIndex::open(&receipt_db).unwrap();
        let (record, policy) = enroll_principal(
            &index,
            &custody_dir,
            None,
            &att,
            "verifier-gate-cas",
            "policy-gate-cas",
            10,
            Some([77u8; 32]),
        )
        .unwrap();
        CasCustodyStamp {
            principal_id: record.principal_id,
            key_id: record.key_id,
            generation: policy.generation,
            policy_digest: policy.policy_digest,
        }
    };

    let plan_path = fixture._tmp.path().join("plan_custody.json");
    fs::write(
        &plan_path,
        serde_json::to_vec_pretty(&json!({
            "schema": "brigade.verify_gate_plan.v1",
            "plan": {
                "changed_files": ["src/app.py"],
                "selected": [{ "nodeid": nodeid, "source": "dynamic" }],
                "source_counts": { "dynamic": 1 }
            },
            "commands": []
        }))
        .unwrap(),
    )
    .unwrap();

    // 1. Write an unsigned entry via --cas-write; serving with --cas-custody-db must MISS.
    let out = Command::new(bin())
        .args([
            "gate",
            "run",
            "--root",
            fixture.repo.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--hermetic",
            "--cas-db",
            cas_db.to_str().unwrap(),
            "--cas-write",
            "--command-json",
            &cmd_spec,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let _ = fs::remove_file(&marker);
    let out = Command::new(bin())
        .args([
            "gate",
            "run",
            "--root",
            fixture.repo.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--hermetic",
            "--cas-db",
            cas_db.to_str().unwrap(),
            "--cas-serve",
            "--cas-custody-db",
            receipt_db.to_str().unwrap(),
            "--command-json",
            &cmd_spec,
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        !report["commands"][0]["cas_hit"].as_bool().unwrap_or(false),
        "unsigned CAS entry must not be served when --cas-custody-db is set"
    );
    assert!(marker.exists());

    // 2. Replace the entry with a custody-stamped entry; serving with --cas-custody-db must HIT.
    let snap_tmp = tempfile::tempdir().unwrap();
    let caller_env = brigade_verify_engine::hermetic::process_env();
    let manifest = materialize(&MaterializeOptions {
        root: fixture.repo.clone(),
        out: snap_tmp.path().join("snap"),
        commit: None,
        default_ref: None,
        control_files: Vec::new(),
        env_spec: EnvSpec::default(),
        caller_env: caller_env.clone(),
    })
    .unwrap();
    let scrubbed = build_scrubbed_env(&EnvSpec::default(), &caller_env);
    let file_hashes: BTreeMap<String, String> = manifest
        .files
        .iter()
        .map(|f| (f.path.clone(), f.sha256.clone()))
        .collect();
    let scope_payload = serde_json::to_vec(&json!({
        "schema": "brigade.verify.cas_command_scope.v1",
        "argv": argv,
        "nodeids": [nodeid],
    }))
    .unwrap();
    let scope_digest = sha256_hex(&scope_payload);
    let ev_line = format!(
        "{}\n",
        json!({
            "event": "pass",
            "nodeid": nodeid,
            "retry": 0,
            "duration_s": 0.005,
            "touched": ["src/app.py"],
        })
    );
    let mut key_input = CasKeyInput::with_current_versions(
        nodeid,
        vec!["src/app.py".into()],
        file_hashes,
        &scrubbed,
    );
    key_input.plugin_version = CAS_PLUGIN_PROTOCOL_VERSION.to_string();
    let stamped_req = CasPutRequest {
        key_input,
        result: CasResult {
            outcome: CasOutcome::Pass,
            events_jsonl: ev_line,
            log_digests: vec![LogDigest {
                label: "command_scope".into(),
                sha256: scope_digest,
            }],
        },
        manifest,
        custody: Some(stamp),
        created_at_unix: None,
    };
    {
        let _ = fs::remove_file(&cas_db);
        let store = CasStore::open(&cas_db).unwrap();
        let index = ReceiptIndex::open_read_only(&receipt_db).unwrap();
        store.put_with_custody(&stamped_req, &index).unwrap();
    }
    let _ = brigade_verify_engine::hermetic::unseal_writable(&snap_tmp.path().join("snap"));

    let _ = fs::remove_file(&marker);
    let out = Command::new(bin())
        .args([
            "gate",
            "run",
            "--root",
            fixture.repo.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--hermetic",
            "--cas-db",
            cas_db.to_str().unwrap(),
            "--cas-serve",
            "--cas-custody-db",
            receipt_db.to_str().unwrap(),
            "--command-json",
            &cmd_spec,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["commands"][0]["cas_hit"], true);
    assert!(
        !marker.exists(),
        "custody-stamped CAS entry must be served when --cas-custody-db validates it"
    );

    // 3. Running `--cas-write` for a command sharing the same key_hex must NOT
    //    error on the existing custody-stamped row and must preserve custody.
    let other_cmd_spec = json!({
        "id": "custody-other-scope",
        "argv": [&py, "-c", &script, "{events}", "--other-flag"],
        "nodeids": [nodeid],
    })
    .to_string();
    let out = Command::new(bin())
        .args([
            "gate",
            "run",
            "--root",
            fixture.repo.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--hermetic",
            "--cas-db",
            cas_db.to_str().unwrap(),
            "--cas-write",
            "--command-json",
            &other_cmd_spec,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "unsigned --cas-write must skip overwriting custody-stamped row instead of failing gate: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["verdict"], "pass");
    assert_eq!(
        report["cas"]["written"]
            .as_array()
            .map(Vec::len)
            .unwrap_or(0),
        0,
        "custody-stamped row must not be overwritten by unsigned write"
    );
}

#[cfg(unix)]
#[test]
fn gate_run_hermetic_signal_during_pipe_drain_cleans_up_snapshot() {
    use std::os::unix::process::ExitStatusExt;
    use std::time::{Duration, Instant};

    let py = python();
    let fixture = BasePinnedRepo::new(&[&py, "-c"], true);
    let ready_file = fixture._tmp.path().join("ready.txt");
    let snap_path_file = fixture._tmp.path().join("snap_path.txt");

    // Child records its snapshot parent temp dir, spawns a detached pipe-holder
    // grandchild that keeps stdout open, writes ready_file, and exits immediately
    // so gate run enters collect_reader (pipe-drain phase).
    let script = format!(
        "import os, pathlib, subprocess, sys\n\
snap_tree = pathlib.Path.cwd()\n\
pathlib.Path({:?}).write_text(str(snap_tree.parent.parent))\n\
subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'], close_fds=False)\n\
pathlib.Path({:?}).write_text('ready')\n\
sys.exit(0)\n",
        snap_path_file.to_string_lossy(),
        ready_file.to_string_lossy()
    );
    let cmd_spec = json!({
        "id": "pipe-drain-sig",
        "argv": [&py, "-c", script],
    })
    .to_string();

    let mut child = Command::new(bin())
        .args([
            "gate",
            "run",
            "--root",
            fixture.repo.to_str().unwrap(),
            "--hermetic",
            "--command-json",
            &cmd_spec,
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready_file.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(ready_file.exists(), "child did not reach pipe-drain phase");
    // Give the direct child a moment to exit so gate run is in collect_reader.
    std::thread::sleep(Duration::from_millis(150));

    let gate_pid = child.id() as libc::pid_t;
    unsafe {
        libc::kill(gate_pid, libc::SIGTERM);
    }
    let status = child.wait().unwrap();
    assert_eq!(
        status.signal(),
        Some(libc::SIGTERM),
        "gate run should re-raise SIGTERM during pipe drain"
    );
    let temp_dir = PathBuf::from(fs::read_to_string(&snap_path_file).unwrap().trim());
    assert!(
        !temp_dir.exists(),
        "sealed hermetic snapshot dir {} must be cleaned up on SIGTERM during pipe drain",
        temp_dir.display()
    );
}

#[test]
fn gate_run_hermetic_rejects_per_command_env_and_cas_requires_explicit_nodeids_handles_bom_and_preserves_scope_and_custody()
 {
    let py = python();
    let fixture = BasePinnedRepo::new(&[&py, "-c"], true);
    let nodeid = "tests/test_app.py::test_ok";
    let cas_db = fixture._tmp.path().join("cas-pass2.sqlite");

    let plan_path = fixture._tmp.path().join("plan-pass2.json");
    fs::write(
        &plan_path,
        serde_json::to_vec(&json!({
            "changed_files": ["src/app.py"],
            "selected": [{
                "nodeid": nodeid,
                "source": "dynamic"
            }],
            "source_counts": {"dynamic": 1},
            "gaps": []
        }))
        .unwrap(),
    )
    .unwrap();

    // 1. Per-command `spec.env` must be refused fail-closed under `--hermetic`
    //    (even when `--enforce-control-policy` is set and argv matches prefix).
    let env_spec = json!({
        "id": "env-bypass",
        "argv": [&py, "-c", "import sys; sys.exit(0)"],
        "env": {"PYTEST_ADDOPTS": "--override-ini=foo=bar"},
    })
    .to_string();
    let env_out = Command::new(bin())
        .args([
            "gate",
            "run",
            "--root",
            fixture.repo.to_str().unwrap(),
            "--hermetic",
            "--require-base-pinned",
            "--enforce-control-policy",
            "--command-json",
            &env_spec,
        ])
        .output()
        .unwrap();
    assert!(
        !env_out.status.success(),
        "per-command env must be rejected under --hermetic: {}",
        String::from_utf8_lossy(&env_out.stdout)
    );
    let env_stderr = String::from_utf8_lossy(&env_out.stderr);
    assert!(
        env_stderr.contains("per-command env"),
        "expected per-command env refusal error, got: {env_stderr}"
    );

    // 2. Command with empty `spec.nodeids` (even when plan.commands.len() == 1
    //    and plan.plan.selected has 1 nodeid) must NOT write or serve CAS.
    let bom_script = format!(
        "import json, pathlib, sys\n\
out = pathlib.Path(sys.argv[1])\n\
ev = {{'event': 'pass', 'nodeid': {nodeid:?}, 'retry': 0, 'duration_s': 0.005, 'touched': ['src/app.py']}}\n\
out.write_text('\\ufeff' + json.dumps(ev) + '\\n', encoding='utf-8')\n"
    );
    let empty_nodeids_spec = json!({
        "id": "discovery-cmd",
        "argv": [&py, "-c", &bom_script, "{events}"],
    })
    .to_string();
    let empty_write = Command::new(bin())
        .args([
            "gate",
            "run",
            "--root",
            fixture.repo.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--hermetic",
            "--cas-db",
            cas_db.to_str().unwrap(),
            "--cas-write",
            "--command-json",
            &empty_nodeids_spec,
        ])
        .output()
        .unwrap();
    assert!(
        empty_write.status.success(),
        "empty nodeids command should still pass: {}",
        String::from_utf8_lossy(&empty_write.stderr)
    );
    let empty_write_report: Value = serde_json::from_slice(&empty_write.stdout).unwrap();
    assert_eq!(empty_write_report["verdict"], "pass");
    assert_eq!(
        empty_write_report["cas"]["written"]
            .as_array()
            .map(Vec::len)
            .unwrap_or(0),
        0,
        "command with empty spec.nodeids must not write CAS entries"
    );

    // 3. Explicit `spec.nodeids` + UTF-8 BOM in events.jsonl writes cleanly to CAS.
    let scope_a_spec = json!({
        "id": "scope-a",
        "argv": [&py, "-c", &bom_script, "{events}", "--scope-a"],
        "nodeids": [nodeid],
    })
    .to_string();
    let write_a = Command::new(bin())
        .args([
            "gate",
            "run",
            "--root",
            fixture.repo.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--hermetic",
            "--cas-db",
            cas_db.to_str().unwrap(),
            "--cas-write",
            "--command-json",
            &scope_a_spec,
        ])
        .output()
        .unwrap();
    assert!(
        write_a.status.success(),
        "BOM events.jsonl with explicit nodeids must write CAS cleanly: {}",
        String::from_utf8_lossy(&write_a.stderr)
    );
    let write_a_report: Value = serde_json::from_slice(&write_a.stdout).unwrap();
    assert_eq!(write_a_report["verdict"], "pass");
    assert_eq!(
        write_a_report["cas"]["written"]
            .as_array()
            .map(Vec::len)
            .unwrap_or(0),
        1,
        "BOM events.jsonl should write 1 CAS entry"
    );

    // 4. Empty `spec.nodeids` must still MISS on --cas-serve even though CAS has the nodeid.
    let empty_serve = Command::new(bin())
        .args([
            "gate",
            "run",
            "--root",
            fixture.repo.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--hermetic",
            "--cas-db",
            cas_db.to_str().unwrap(),
            "--cas-serve",
            "--command-json",
            &empty_nodeids_spec,
        ])
        .output()
        .unwrap();
    assert!(empty_serve.status.success());
    let empty_serve_report: Value = serde_json::from_slice(&empty_serve.stdout).unwrap();
    assert!(
        !empty_serve_report["commands"][0]["cas_hit"]
            .as_bool()
            .unwrap_or(false),
        "empty spec.nodeids must not hit CAS"
    );

    // 5. Second command with a DIFFERENT argv (`--scope-b`) sharing the same
    //    RFC 3.5 key_hex must NOT overwrite scope-a's cached entry.
    let scope_b_spec = json!({
        "id": "scope-b",
        "argv": [&py, "-c", &bom_script, "{events}", "--scope-b"],
        "nodeids": [nodeid],
    })
    .to_string();
    let write_b = Command::new(bin())
        .args([
            "gate",
            "run",
            "--root",
            fixture.repo.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--hermetic",
            "--cas-db",
            cas_db.to_str().unwrap(),
            "--cas-write",
            "--command-json",
            &scope_b_spec,
        ])
        .output()
        .unwrap();
    assert!(write_b.status.success());
    let write_b_report: Value = serde_json::from_slice(&write_b.stdout).unwrap();
    assert_eq!(write_b_report["verdict"], "pass");
    assert_eq!(
        write_b_report["cas"]["written"]
            .as_array()
            .map(Vec::len)
            .unwrap_or(0),
        0,
        "distinct command_scope must not overwrite existing entry for same key_hex"
    );

    // Verify scope-a STILL hits CAS (not evicted by scope-b).
    let serve_a = Command::new(bin())
        .args([
            "gate",
            "run",
            "--root",
            fixture.repo.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--hermetic",
            "--cas-db",
            cas_db.to_str().unwrap(),
            "--cas-serve",
            "--command-json",
            &scope_a_spec,
        ])
        .output()
        .unwrap();
    assert!(serve_a.status.success());
    let serve_a_report: Value = serde_json::from_slice(&serve_a.stdout).unwrap();
    assert_eq!(
        serve_a_report["commands"][0]["cas_hit"], true,
        "scope-a must still hit CAS after scope-b ran with --cas-write"
    );
}
