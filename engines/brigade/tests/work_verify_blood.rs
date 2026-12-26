//! CLI integration tests for optional Blood verify-policy integration in
//! `brigade work verify required` and `brigade work verify run`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use brigade_verify_engine::{BLOOD_POLICY_PATH, BLOOD_POLICY_SCHEMA};
use serde_json::{Value, json};
use tempfile::TempDir;

#[cfg(unix)]
const FIXTURE_PASS: &str = include_str!("../../verify/tests/fixtures/blood/pass_single.json");
#[cfg(unix)]
const FIXTURE_MIXED: &str =
    include_str!("../../verify/tests/fixtures/blood/mixed_pass_fail_refusal.json");

fn brigade(args: &[&str], home: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_brigade"))
        .args(args)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .stdin(Stdio::null())
        .output()
        .expect("run brigade")
}

fn stdout(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8(o.stderr.clone()).unwrap()
}

fn git(root: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(root)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn write_file(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn init_repo_with_origin() -> (TempDir, PathBuf, PathBuf) {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let origin = tmp.path().join("origin.git");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&origin).unwrap();
    fs::create_dir_all(&repo).unwrap();
    git(&origin, &["init", "--bare", "-b", "main"]);
    git(&repo, &["init", "-b", "main"]);
    git(&repo, &["config", "user.name", "Test"]);
    git(&repo, &["config", "user.email", "test@example.com"]);
    git(
        &repo,
        &["remote", "add", "origin", origin.to_str().unwrap()],
    );
    (tmp, repo, home)
}

fn commit_and_push_main(repo: &Path, msg: &str) {
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", msg]);
    git(repo, &["push", "-u", "origin", "main"]);
    git(repo, &["remote", "set-head", "origin", "main"]);
}

#[cfg(unix)]
fn write_fake_blood(dir: &Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    write_file(&path, body);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[test]
fn cli_work_verify_required_and_run_policy_validation() {
    let (_tmp, repo, home) = init_repo_with_origin();
    write_file(&repo.join("README.md"), "hello\n");
    commit_and_push_main(&repo, "init undeclared");

    // --blood on undeclared repo fails closed (exit 2).
    let out = brigade(
        &[
            "work",
            "verify",
            "run",
            "--target",
            repo.to_str().unwrap(),
            "--blood",
        ],
        &home,
    );
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("does not exist"),
        "stderr: {}",
        stderr(&out)
    );

    // Invalid --blood-engine fails closed (exit 2).
    let out = brigade(
        &[
            "work",
            "verify",
            "run",
            "--target",
            repo.to_str().unwrap(),
            "--blood",
            "--blood-engine",
            "jit",
        ],
        &home,
    );
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("unsupported --blood-engine"),
        "stderr: {}",
        stderr(&out)
    );

    // Disabled policy refuses --blood (exit 2).
    write_file(
        &repo.join(BLOOD_POLICY_PATH),
        &serde_json::to_string_pretty(&json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": false
        }))
        .unwrap(),
    );
    commit_and_push_main(&repo, "add disabled policy");
    let out = brigade(
        &[
            "work",
            "verify",
            "run",
            "--target",
            repo.to_str().unwrap(),
            "--blood",
        ],
        &home,
    );
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("enabled=false"),
        "stderr: {}",
        stderr(&out)
    );

    // Enabled policy surfaces in `brigade work verify required` (JSON + human).
    write_file(
        &repo.join("src/math_tests.blood"),
        "namespace probe.math_tests;\n\ntest \"adds\" {\n    assert(1 == 1);\n}\n",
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
    commit_and_push_main(&repo, "enable blood policy");

    git(&repo, &["checkout", "-b", "feat/blood-edit"]);
    write_file(
        &repo.join("src/math_tests.blood"),
        "namespace probe.math_tests;\n\ntest \"adds\" {\n    assert(2 == 2);\n}\n",
    );

    let out_json = brigade(
        &[
            "work",
            "verify",
            "required",
            "--target",
            repo.to_str().unwrap(),
            "--worktree",
            "--json",
        ],
        &home,
    );
    assert!(out_json.status.success(), "stderr: {}", stderr(&out_json));
    let payload: Value = serde_json::from_str(&stdout(&out_json)).unwrap();
    assert_eq!(payload["mode"], "selective");
    assert_eq!(payload["blood"]["policy_path"], BLOOD_POLICY_PATH);
    assert_eq!(payload["blood"]["engine"], "vm");
    assert_eq!(
        payload["blood"]["selected_files"],
        json!(["src/math_tests.blood"])
    );

    let out_human = brigade(
        &[
            "work",
            "verify",
            "required",
            "--target",
            repo.to_str().unwrap(),
            "--worktree",
        ],
        &home,
    );
    assert!(out_human.status.success(), "stderr: {}", stderr(&out_human));
    assert!(
        stdout(&out_human).contains("Blood policy (verify/blood-policy.json, engine=vm)"),
        "stdout: {}",
        stdout(&out_human)
    );
}

#[cfg(unix)]
#[test]
fn cli_work_verify_run_mixed_commands_parity_and_failures() {
    let (tmp, repo, home) = init_repo_with_origin();
    let pass_fixture = tmp.path().join("pass.json");
    let fail_fixture = tmp.path().join("fail.json");
    write_file(&pass_fixture, FIXTURE_PASS);
    write_file(&fail_fixture, FIXTURE_MIXED);

    let pass_bin = write_fake_blood(
        tmp.path(),
        "fake-blood-pass",
        &format!("#!/bin/sh\ncat \"{}\"\nexit 0\n", pass_fixture.display()),
    );
    let fail_bin = write_fake_blood(
        tmp.path(),
        "fake-blood-fail",
        &format!("#!/bin/sh\ncat \"{}\"\nexit 1\n", fail_fixture.display()),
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
            "blood_bin": pass_bin.to_str().unwrap(),
            "engine": "vm"
        }))
        .unwrap(),
    );
    commit_and_push_main(&repo, "init mixed blood cli repo");

    git(&repo, &["checkout", "-b", "feat/mixed-cli"]);
    write_file(
        &repo.join("src/math_tests.blood"),
        "namespace probe.math_tests;\n\ntest \"adds positive numbers\" {\n    assert(2 == 2);\n}\n",
    );

    // 1. Mixed run with primary command + active Blood policy records BOTH commands
    // in `commands` and `planned_commands` (1:1 parity) and populates `blood_run`.
    let out = brigade(
        &[
            "work",
            "verify",
            "run",
            "--target",
            repo.to_str().unwrap(),
            "--command",
            "true",
            "--json",
        ],
        &home,
    );
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let receipt: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(receipt["status"], "completed");
    assert_eq!(receipt["commands"].as_array().unwrap().len(), 2);
    assert_eq!(receipt["planned_commands"].as_array().unwrap().len(), 2);
    assert!(receipt["blood_run"].is_object());

    // 2. Blood-only run with `--blood --blood-engine vm` passes and records 1 command.
    let out_blood = brigade(
        &[
            "work",
            "verify",
            "run",
            "--target",
            repo.to_str().unwrap(),
            "--blood",
            "--blood-engine",
            "vm",
            "--json",
        ],
        &home,
    );
    assert!(
        out_blood.status.success(),
        "stdout: {}\nstderr: {}",
        stdout(&out_blood),
        stderr(&out_blood)
    );
    let blood_receipt: Value = serde_json::from_str(&stdout(&out_blood)).unwrap();
    assert_eq!(blood_receipt["status"], "completed");
    assert_eq!(blood_receipt["commands"].as_array().unwrap().len(), 1);
    assert_eq!(
        blood_receipt["planned_commands"].as_array().unwrap().len(),
        1
    );

    // 3. Failing Blood runner in a mixed run fails closed with status="failed",
    // non-zero exit, and keeps both command records in the receipt.
    git(&repo, &["checkout", "main"]);
    write_file(
        &repo.join(BLOOD_POLICY_PATH),
        &serde_json::to_string_pretty(&json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": true,
            "blood_bin": fail_bin.to_str().unwrap(),
            "engine": "vm"
        }))
        .unwrap(),
    );
    commit_and_push_main(&repo, "switch to failing blood bin");
    git(&repo, &["checkout", "-b", "feat/mixed-fail"]);
    write_file(
        &repo.join("src/math_tests.blood"),
        "namespace probe.math_tests;\n\ntest \"adds\" {\n    assert(3 == 3);\n}\n",
    );

    let out_fail = brigade(
        &[
            "work",
            "verify",
            "run",
            "--target",
            repo.to_str().unwrap(),
            "--command",
            "true",
            "--json",
        ],
        &home,
    );
    assert!(
        !out_fail.status.success(),
        "expected non-zero exit on Blood failure: {}",
        stdout(&out_fail)
    );
    assert_ne!(out_fail.status.code(), Some(75));
    let fail_receipt: Value = serde_json::from_str(&stdout(&out_fail)).unwrap();
    assert_eq!(fail_receipt["status"], "failed");
    assert_eq!(fail_receipt["commands"].as_array().unwrap().len(), 2);
    assert_eq!(
        fail_receipt["planned_commands"].as_array().unwrap().len(),
        2
    );
    assert!(fail_receipt["blood_run"].is_object());
}
