//! End-to-end CLI tests for Memory M3 commands (`brigade memory care`,
//! `brigade memory compact`, `brigade memory anchor`) using temporary fixtures.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn brigade_bin() -> &'static str {
    env!("CARGO_BIN_EXE_brigade")
}

fn temp_fixture(label: &str) -> (PathBuf, PathBuf) {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root =
        std::env::temp_dir().join(format!("brigade-cli-m3-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let home = root.join("home");
    let target = root.join("target");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&target).unwrap();
    (home, target)
}

fn run_brigade(home: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(brigade_bin())
        .args(args)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .output()
        .expect("run brigade");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

#[test]
fn cli_memory_care_daily_loop() {
    let (home, target) = temp_fixture("care-loop");
    let t = target.to_str().unwrap();
    fs::create_dir_all(target.join("memory/cards")).unwrap();
    fs::write(
        target.join("MEMORY.md"),
        "# Memory\n\n- [Alpha](memory/cards/alpha.md) - Alpha\n",
    )
    .unwrap();
    fs::write(
        target.join("memory/cards/alpha.md"),
        "---\ntitle: Alpha\nlast_reviewed: 2026-12-20\nconfidence: high\nevidence: [pr:42]\n---\n\nClaim.\n",
    )
    .unwrap();

    let (rc, stdout, stderr) = run_brigade(&home, &["memory", "care", "init", "--target", t]);
    assert_eq!(rc, 0, "stderr: {stderr}");
    assert!(stdout.contains("memory_care_config:"));

    let (rc, stdout, stderr) = run_brigade(
        &home,
        &[
            "memory",
            "care",
            "scan",
            "--target",
            t,
            "--json",
            "--no-tend",
        ],
    );
    assert_eq!(rc, 0, "stderr: {stderr}");
    let scan_json: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(scan_json["card_count"], 1);
    assert_eq!(scan_json["counts"]["missing-freshness"], 1);

    let (rc, stdout, stderr) = run_brigade(
        &home,
        &[
            "memory",
            "care",
            "plan-fixes",
            "--target",
            t,
            "--apply",
            "--json",
        ],
    );
    assert_eq!(rc, 0, "stderr: {stderr}");
    let fix_json: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(fix_json["applied_count"], 1);

    let (rc, _, _) = run_brigade(&home, &["memory", "care", "scan", "--target", t]);
    assert_eq!(rc, 0);

    let (rc, stdout, stderr) = run_brigade(
        &home,
        &["memory", "care", "closeout", "--target", t, "--json"],
    );
    assert_eq!(rc, 0, "stderr: {stderr}");
    let close_json: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(close_json["status"], "reviewed");

    let (rc, stdout, _) = run_brigade(
        &home,
        &["memory", "care", "status", "--target", t, "--json"],
    );
    assert_eq!(rc, 0);
    let status_json: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(status_json["valid"], true);

    let (rc, stdout, _) = run_brigade(&home, &["memory", "care", "doctor", "--target", t]);
    assert_eq!(rc, 0);
    assert!(stdout.contains("memory care doctor:"));

    let (rc, stdout, _) = run_brigade(
        &home,
        &[
            "memory",
            "care",
            "tend",
            "--target",
            t,
            "--stage",
            "fixes",
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(rc, 0);
    let tend_json: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(tend_json["results"]["fixes"]["status"], "ok");

    let (rc, stdout, _) = run_brigade(
        &home,
        &[
            "memory", "care", "backfill", "--target", t, "--apply", "--json",
        ],
    );
    assert_eq!(rc, 0);
    let bf_json: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(bf_json["updated_count"], 1);

    let _ = fs::remove_dir_all(home.parent().unwrap());
}

#[test]
fn cli_memory_compact_and_anchor() {
    let (home, target) = temp_fixture("compact-anchor");
    let t = target.to_str().unwrap();
    let mem_dir = target.join("memory");
    fs::create_dir_all(mem_dir.join("cards")).unwrap();
    fs::write(mem_dir.join("topic.md"), "# Topic\n\nBody.\n").unwrap();
    fs::write(
        mem_dir.join("MEMORY.md"),
        "# Memory\n\n- [Topic](topic.md) - hook\n  - nested line\n",
    )
    .unwrap();
    fs::write(
        mem_dir.join("cards/c1.md"),
        "---\ntitle: C1\n---\n\nFirst claim.\n",
    )
    .unwrap();

    let (rc, stdout, stderr) = run_brigade(
        &home,
        &[
            "memory",
            "compact",
            "--memory-dir",
            mem_dir.to_str().unwrap(),
            "--apply",
            "--no-commit",
        ],
    );
    assert_eq!(rc, 0, "stderr: {stderr}");
    assert!(stdout.contains("Applied. MEMORY.md now"));

    let (rc, stdout, stderr) = run_brigade(
        &home,
        &["memory", "anchor", "--target", t, "--apply", "--json"],
    );
    assert_eq!(rc, 0, "stderr: {stderr}");
    let anchor_json: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(anchor_json["schema"], "brigade.memory-anchor.v1");
    assert_eq!(anchor_json["files_changed"], 1);
    assert_eq!(anchor_json["blocks_anchored"], 1);

    // Unported care subcommands still exit 3.
    let (rc, _, _) = run_brigade(&home, &["memory", "care", "schedule", "--target", t]);
    assert_eq!(rc, 3);

    let _ = fs::remove_dir_all(home.parent().unwrap());
}
