use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use brigade_verify_engine::cas::CasStore;
use brigade_verify_engine::work_gate::{
    PolicyMode, WorkCommand, WorkRunRequest, load_base_pinned_policy, work_run,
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

    // 3. Hermetic work_run with reuse_enabled must NOT reuse a worktree receipt.
    let hermetic_req = WorkRunRequest {
        root: fixture.repo.clone(),
        commands: vec![WorkCommand {
            display: format!("{py} -c print('hermetic')"),
            argv: vec![py.clone(), "-c".into(), "print('hermetic')".into()],
            env: Default::default(),
            nodeids: Vec::new(),
        }],
        timeout_s: Some(30),
        env: None,
        tree_fingerprint: Some("fake-tree-fp".into()),
        inherited_test_env: None,
        verify_manifest_id: None,
        reuse_enabled: true,
        reuse_candidates: Vec::new(),
        hermetic: true,
        require_base_pinned: true,
    };
    let report = work_run(&hermetic_req).expect("hermetic work_run should succeed");
    assert_eq!(report.mode, "run");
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
