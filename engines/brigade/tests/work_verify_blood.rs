//! CLI integration tests for `brigade work verify blood`.

use std::fs;
use std::path::Path;

use brigade_cli::{Cli, CommandOutcome, run};
use clap::Parser;
use tempfile::TempDir;

fn run_from<const N: usize>(argv: [&str; N]) -> CommandOutcome {
    let cli = Cli::try_parse_from(argv).expect("cli parse");
    run(&cli)
}

fn write_file(root: &Path, rel: &str, body: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&path, body).unwrap();
}

#[test]
fn work_verify_blood_discover_plan_and_missing_binary_run() {
    let repo = TempDir::new().unwrap();
    write_file(repo.path(), "package.blood", "package demo 0.1.0;\n");
    write_file(
        repo.path(),
        "src/math.blood",
        "namespace demo.math;\npub fn add(a: i64, b: i64) -> i64 { a + b }\n",
    );
    write_file(
        repo.path(),
        "src/math_tests.blood",
        "namespace demo.math_tests;\ntest \"adds\" { assert(demo.math.add(1i64, 2i64) == 3i64); }\n",
    );
    let affected = repo.path().join("affected.json");
    fs::write(
        &affected,
        r#"{"affected_tests":[{"file_path":"src/math_tests.blood"}],"missing_files":[]}"#,
    )
    .unwrap();

    // Discover
    let disc = run_from([
        "brigade",
        "work",
        "verify",
        "blood",
        "discover",
        "--target",
        repo.path().to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(disc.exit_code, 0, "stderr: {:?}", disc.stderr);
    let disc_json: serde_json::Value =
        serde_json::from_str(disc.stdout.as_deref().unwrap()).unwrap();
    assert_eq!(
        disc_json["known_nodeids"],
        serde_json::json!(["src/math_tests.blood::demo.math_tests.adds"])
    );

    // Plan
    let plan = run_from([
        "brigade",
        "work",
        "verify",
        "blood",
        "plan",
        "--target",
        repo.path().to_str().unwrap(),
        "--changed",
        "src/math.blood",
        "--static-affected",
        affected.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(plan.exit_code, 0, "stderr: {:?}", plan.stderr);
    let plan_json: serde_json::Value =
        serde_json::from_str(plan.stdout.as_deref().unwrap()).unwrap();
    assert_eq!(
        plan_json["selected_files"],
        serde_json::json!(["src/math_tests.blood"])
    );

    // Run with missing binary -> exit 4 (fail-closed)
    let run = run_from([
        "brigade",
        "work",
        "verify",
        "blood",
        "run",
        "--target",
        repo.path().to_str().unwrap(),
        "--blood-bin",
        "/nonexistent-path/no-blood",
        "--file",
        "src/math_tests.blood",
        "--json",
    ]);
    assert_eq!(run.exit_code, 4, "stdout: {:?}", run.stdout);
    let run_json: serde_json::Value = serde_json::from_str(run.stdout.as_deref().unwrap()).unwrap();
    assert_eq!(run_json["verdict"]["verdict"], "fail");

    // Human-readable output for discover and plan
    let disc_human = run_from([
        "brigade",
        "work",
        "verify",
        "blood",
        "discover",
        "--target",
        repo.path().to_str().unwrap(),
    ]);
    assert_eq!(disc_human.exit_code, 0);
    assert!(
        disc_human
            .stdout
            .as_deref()
            .unwrap_or("")
            .contains("Blood test files: 1")
    );

    let plan_human = run_from([
        "brigade",
        "work",
        "verify",
        "blood",
        "plan",
        "--target",
        repo.path().to_str().unwrap(),
        "--changed",
        "src/math.blood",
        "--static-affected",
        affected.to_str().unwrap(),
    ]);
    assert_eq!(plan_human.exit_code, 0);
    assert!(
        plan_human
            .stdout
            .as_deref()
            .unwrap_or("")
            .contains("Blood TIA plan: 1 selected nodeid(s)")
    );

    // Run with --plan (from saved plan JSON) -> exit 4 with missing binary
    let plan_file = repo.path().join("plan.json");
    fs::write(&plan_file, plan.stdout.as_deref().unwrap()).unwrap();
    let run_plan = run_from([
        "brigade",
        "work",
        "verify",
        "blood",
        "run",
        "--target",
        repo.path().to_str().unwrap(),
        "--blood-bin",
        "/nonexistent-path/no-blood",
        "--plan",
        plan_file.to_str().unwrap(),
    ]);
    assert_eq!(run_plan.exit_code, 4);
    assert!(
        run_plan
            .stdout
            .as_deref()
            .unwrap_or("")
            .contains("Blood verify verdict: fail")
    );

    // Malformed `truncated` type is rejected (schema-drift fail-closed).
    let bad_affected = repo.path().join("bad_affected.json");
    fs::write(
        &bad_affected,
        r#"{"affected_tests":[],"missing_files":[],"truncated":"yes"}"#,
    )
    .unwrap();
    let bad_plan = run_from([
        "brigade",
        "work",
        "verify",
        "blood",
        "plan",
        "--target",
        repo.path().to_str().unwrap(),
        "--changed",
        "src/math.blood",
        "--static-affected",
        bad_affected.to_str().unwrap(),
    ]);
    assert_eq!(bad_plan.exit_code, 1);
}
