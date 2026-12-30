//! End-to-end CLI tests for Memory M6b commands:
//! - `brigade memory proposal create|show|review|reject|apply` (v1, v2, replace-preference)
//! - `brigade memory care init --with-runbooks`
//! - `brigade memory care clear-read-recorder`
//! - `brigade memory care import-issues`
//! - `brigade memory care archive|undo|recover`
//! - `brigade memory care rollback-preview`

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
    let root = std::env::temp_dir().join(format!(
        "brigade-cli-m6b-{label}-{}-{n}",
        std::process::id()
    ));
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
        .output()
        .expect("spawn brigade");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

#[test]
fn proposal_v2_consolidate_anchor_review_apply_and_idempotent_replay() {
    let (home, target) = temp_fixture("proposal-v2");
    let cards_dir = target.join("memory/cards");
    fs::create_dir_all(&cards_dir).unwrap();
    fs::write(
        cards_dir.join("alpha.md"),
        "---\ntitle: Alpha\n---\n\nAlways run tests before merging.\n",
    )
    .unwrap();
    let t = target.to_str().unwrap();

    // Create v2 consolidate proposal with --anchor-blocks
    let (code, out, err) = run_brigade(
        &home,
        &[
            "memory",
            "proposal",
            "create",
            "--target",
            t,
            "--relation",
            "consolidate",
            "--source",
            "memory/cards/alpha.md",
            "--anchor-blocks",
            "--reason",
            "Add deterministic claim anchors",
            "--json",
        ],
    );
    assert_eq!(code, 0, "stderr: {err}\nstdout: {out}");
    let created: Value = serde_json::from_str(&out).unwrap();
    let pid = created["id"].as_str().unwrap().to_string();
    let digest = created["digest"].as_str().unwrap().to_string();
    assert_eq!(created["schema"], "brigade.memory-proposal.v2");

    // Show proposal
    let (code, show_out, err) = run_brigade(
        &home,
        &["memory", "proposal", "show", &pid, "--target", t, "--json"],
    );
    assert_eq!(code, 0, "stderr: {err}");
    let shown: Value = serde_json::from_str(&show_out).unwrap();
    assert_eq!(shown["digest"], digest);

    // Apply before review must fail closed (exit 1)
    let (code, apply_early, _) = run_brigade(
        &home,
        &[
            "memory", "proposal", "apply", &pid, "--target", t, "--digest", &digest, "--json",
        ],
    );
    assert_eq!(code, 1);
    assert!(apply_early.contains("not been accepted"));

    // Review with wrong digest fails closed (exit 1)
    let wrong_digest = "0".repeat(64);
    let (code, _, _) = run_brigade(
        &home,
        &[
            "memory",
            "proposal",
            "review",
            &pid,
            "--target",
            t,
            "--digest",
            &wrong_digest,
            "--reason",
            "wrong",
            "--json",
        ],
    );
    assert_eq!(code, 1);

    // Review with exact digest
    let (code, rev_out, err) = run_brigade(
        &home,
        &[
            "memory",
            "proposal",
            "review",
            &pid,
            "--target",
            t,
            "--digest",
            &digest,
            "--reason",
            "looks good",
            "--json",
        ],
    );
    assert_eq!(code, 0, "stderr: {err}\nstdout: {rev_out}");
    let rev: Value = serde_json::from_str(&rev_out).unwrap();
    assert_eq!(rev["status"], "accepted");

    // Apply succeeds and adds ^c-xxxxxx anchor
    let (code, app_out, err) = run_brigade(
        &home,
        &[
            "memory", "proposal", "apply", &pid, "--target", t, "--digest", &digest, "--json",
        ],
    );
    assert_eq!(code, 0, "stderr: {err}\nstdout: {app_out}");
    let app: Value = serde_json::from_str(&app_out).unwrap();
    assert_eq!(app["status"], "committed");
    let updated_card = fs::read_to_string(cards_dir.join("alpha.md")).unwrap();
    assert!(
        updated_card.contains("^c-"),
        "card should have anchor: {updated_card}"
    );

    // Second apply is idempotent ("already-applied")
    let (code, replay_out, err) = run_brigade(
        &home,
        &[
            "memory", "proposal", "apply", &pid, "--target", t, "--digest", &digest, "--json",
        ],
    );
    assert_eq!(code, 0, "stderr: {err}\nstdout: {replay_out}");
    let replay: Value = serde_json::from_str(&replay_out).unwrap();
    assert_eq!(replay["status"], "already-applied");
}

#[test]
fn proposal_reject_is_terminal_and_preference_replace_works() {
    let (home, target) = temp_fixture("proposal-pref-reject");
    fs::write(
        target.join("USER.md"),
        "# User\n\nPrefer concise replies.\n",
    )
    .unwrap();
    fs::create_dir_all(target.join("handoffs")).unwrap();
    fs::write(
        target.join("handoffs/pref.md"),
        "## Type\npreference\n\n## Recommended Memory Action\nno-card\n\n## Target Document\nUSER.md\n\n## Superseded Preference\nPrefer concise replies.\n\n## Suggested Document Content\nPrefer detailed technical replies.\n",
    )
    .unwrap();
    let t = target.to_str().unwrap();

    // Create replace-preference proposal (human output includes markdown diff table)
    let (code, out, err) = run_brigade(
        &home,
        &[
            "memory",
            "proposal",
            "create",
            "--target",
            t,
            "--relation",
            "replace-preference",
            "--handoff",
            "handoffs/pref.md",
            "--reason",
            "Update reply style",
        ],
    );
    assert_eq!(code, 0, "stderr: {err}\nstdout: {out}");
    assert!(out.contains("| Old preference | New preference |"));
    let json_start = out.find('{').unwrap();
    let created: Value = serde_json::from_str(&out[json_start..]).unwrap();
    let pid = created["id"].as_str().unwrap().to_string();
    let digest = created["digest"].as_str().unwrap().to_string();

    // Reject is terminal
    let (code, rej_out, err) = run_brigade(
        &home,
        &[
            "memory", "proposal", "reject", &pid, "--target", t, "--digest", &digest, "--reason",
            "not now", "--json",
        ],
    );
    assert_eq!(code, 0, "stderr: {err}");
    let rej: Value = serde_json::from_str(&rej_out).unwrap();
    assert_eq!(rej["status"], "rejected");

    // Reviewing a rejected proposal fails closed
    let (code, _, _) = run_brigade(
        &home,
        &[
            "memory",
            "proposal",
            "review",
            &pid,
            "--target",
            t,
            "--digest",
            &digest,
            "--reason",
            "change mind",
            "--json",
        ],
    );
    assert_eq!(code, 1);
}

#[test]
fn care_init_with_runbooks_and_clear_read_recorder() {
    let (home, target) = temp_fixture("care-runbooks-clear");
    let t = target.to_str().unwrap();

    // Put a small executable `brigade` stub on PATH so runbook executable pinning
    // doesn't hash the 250 MB unoptimized debug binary four times in debug tests.
    let bin_dir = home.join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let stub = bin_dir.join("brigade");
    fs::write(&stub, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let path_env = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out_cmd = Command::new(brigade_bin())
        .args(["memory", "care", "init", "--target", t, "--with-runbooks"])
        .env("HOME", &home)
        .env("PATH", &path_env)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .expect("spawn brigade");
    let code = out_cmd.status.code().unwrap_or(-1);
    let out = String::from_utf8_lossy(&out_cmd.stdout).to_string();
    let err = String::from_utf8_lossy(&out_cmd.stderr).to_string();
    assert_eq!(code, 0, "stderr: {err}\nstdout: {out}");
    assert!(out.contains("memory_care_runbooks:"));
    assert!(
        target
            .join(".brigade/memory-care/runbooks/daily-care-pass.json")
            .is_file()
    );
    assert!(
        target
            .join(".brigade/memory-care/runbooks/lesson-review.json")
            .is_file()
    );

    // clear-read-recorder requires --confirm
    fs::write(
        target.join(".brigade-read-recorder-disabled"),
        "disk full\n",
    )
    .unwrap();
    let (code, _, err) = run_brigade(
        &home,
        &["memory", "care", "clear-read-recorder", "--target", t],
    );
    assert_eq!(code, 2);
    assert!(err.contains("--confirm"));

    // With --confirm, clears sentinel and writes receipt
    let (code, out, err) = run_brigade(
        &home,
        &[
            "memory",
            "care",
            "clear-read-recorder",
            "--target",
            t,
            "--confirm",
        ],
    );
    assert_eq!(code, 0, "stderr: {err}\nstdout: {out}");
    assert!(!target.join(".brigade-read-recorder-disabled").exists());
    assert!(
        target
            .join(".brigade/memory/read-recorder-cleared.json")
            .is_file()
    );
}

#[test]
fn care_import_issues_archive_undo_recover_and_rollback_preview() {
    let (home, target) = temp_fixture("care-ops");
    let cards_dir = target.join("memory/cards");
    fs::create_dir_all(&cards_dir).unwrap();
    fs::write(
        cards_dir.join("stale.md"),
        "---\ntitle: Stale Card\n---\n\nOld deployment note.\n",
    )
    .unwrap();
    fs::write(
        cards_dir.join("pinned.md"),
        "---\ntitle: Pinned Card\narchive: never\n---\n\nKeep forever.\n",
    )
    .unwrap();
    fs::write(
        target.join("MEMORY.md"),
        "# Memory\n\n- [Stale Card](memory/cards/stale.md)\n- [Pinned Card](memory/cards/pinned.md)\n",
    )
    .unwrap();
    let t = target.to_str().unwrap();

    // import-issues from refresh-queue.json
    let decay_dir = target.join(".brigade/memory-care/decay");
    fs::create_dir_all(&decay_dir).unwrap();
    fs::write(
        decay_dir.join("refresh-queue.json"),
        r#"{"cards":[{"file":"memory/cards/stale.md","reason":"outdated"}]}"#,
    )
    .unwrap();
    let (code, out, err) = run_brigade(
        &home,
        &["memory", "care", "import-issues", "--target", t, "--json"],
    );
    assert_eq!(code, 0, "stderr: {err}\nstdout: {out}");
    let imp: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(imp["imported"], 1);
    assert_eq!(imp["skipped_duplicates"], 0);

    // Second run deduplicates
    let (code, out2, _) = run_brigade(
        &home,
        &["memory", "care", "import-issues", "--target", t, "--json"],
    );
    assert_eq!(code, 0);
    let imp2: Value = serde_json::from_str(&out2).unwrap();
    assert_eq!(imp2["imported"], 0);
    assert_eq!(imp2["skipped_duplicates"], 1);

    // archive manifest: stale.md archived, pinned.md refused (archive: never)
    let manifest = target.join("archive-manifest.jsonl");
    fs::write(
        &manifest,
        "{\"card\":\"memory/cards/stale.md\",\"reason\":\"retired\"}\n{\"card\":\"memory/cards/pinned.md\",\"reason\":\"try\"}\n",
    )
    .unwrap();
    let (code, arch_out, err) = run_brigade(
        &home,
        &[
            "memory",
            "care",
            "archive",
            "--target",
            t,
            "--from-file",
            manifest.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(code, 0, "stderr: {err}\nstdout: {arch_out}");
    let arch: Value = serde_json::from_str(&arch_out).unwrap();
    assert_eq!(arch["archived"], 1);
    assert_eq!(arch["refused"].as_array().unwrap().len(), 1);
    assert!(!cards_dir.join("stale.md").exists());
    assert!(target.join("memory/archive/cards/stale.md").is_file());
    let mem_md = fs::read_to_string(target.join("MEMORY.md")).unwrap();
    assert!(!mem_md.contains("memory/cards/stale.md"));

    let decision_id = arch["decision_ids"][0].as_str().unwrap().to_string();

    // recover on committed decision returns empty recovery list cleanly
    let (code, rec_out, err) = run_brigade(
        &home,
        &[
            "memory",
            "care",
            "recover",
            &decision_id,
            "--target",
            t,
            "--json",
        ],
    );
    assert_eq!(code, 0, "stderr: {err}");
    let rec: Value = serde_json::from_str(&rec_out).unwrap();
    assert_eq!(rec["recovery"].as_array().unwrap().len(), 0);

    // undo restores stale.md and MEMORY.md link
    let (code, undo_out, err) = run_brigade(
        &home,
        &[
            "memory",
            "care",
            "undo",
            &decision_id,
            "--target",
            t,
            "--json",
        ],
    );
    assert_eq!(code, 0, "stderr: {err}\nstdout: {undo_out}");
    assert!(cards_dir.join("stale.md").is_file());
    assert!(!target.join("memory/archive/cards/stale.md").exists());
    let mem_md_restored = fs::read_to_string(target.join("MEMORY.md")).unwrap();
    assert!(mem_md_restored.contains("memory/cards/stale.md"));

    // rollback-preview invalid subject exits 2
    let (code, _, _) = run_brigade(
        &home,
        &[
            "memory",
            "care",
            "rollback-preview",
            "bad-subject",
            "--target",
            t,
        ],
    );
    assert_eq!(code, 2);

    // rollback-preview valid subject returns schema v1 partial coverage
    let (code, rp_out, err) = run_brigade(
        &home,
        &[
            "memory",
            "care",
            "rollback-preview",
            "run:run-123",
            "--target",
            t,
            "--json",
        ],
    );
    assert_eq!(code, 0, "stderr: {err}\nstdout: {rp_out}");
    let rp: Value = serde_json::from_str(&rp_out).unwrap();
    assert_eq!(rp["schema"], "brigade.memory_rollback_preview.v1");
    assert_eq!(rp["coverage"]["status"], "partial");
}

#[test]
fn proposal_v1_merge_and_stale_drift_refusal() {
    let (home, target) = temp_fixture("proposal-v1-merge");
    let cards_dir = target.join("memory/cards");
    fs::create_dir_all(&cards_dir).unwrap();
    fs::write(
        cards_dir.join("primary.md"),
        "---\nid: card-primary\ntitle: Primary\n---\n\nPrimary deployment rule.\n",
    )
    .unwrap();
    fs::write(
        cards_dir.join("dup.md"),
        "---\nid: card-dup\ntitle: Duplicate\n---\n\nDuplicate deployment rule.\n",
    )
    .unwrap();
    let decay_dir = target.join(".brigade/memory-care/decay");
    fs::create_dir_all(&decay_dir).unwrap();
    let t = target.to_str().unwrap();
    fs::write(
        decay_dir.join("scan-latest.json"),
        serde_json::json!({
            "target": t,
            "issues": [
                {
                    "id": "dup-001",
                    "issue_type": "contradictory",
                    "source_fingerprint": "fp-dup-001",
                    "evidence_references": ["memory/cards/primary.md", "memory/cards/dup.md"]
                }
            ]
        })
        .to_string(),
    )
    .unwrap();

    // Create v1 merge proposal
    let (code, out, err) = run_brigade(
        &home,
        &[
            "memory",
            "proposal",
            "create",
            "--target",
            t,
            "--relation",
            "merge",
            "--issue",
            "dup-001",
            "--survivor",
            "memory/cards/primary.md",
            "--reason",
            "Consolidate duplicate deployment cards",
            "--json",
        ],
    );
    assert_eq!(code, 0, "stderr: {err}\nstdout: {out}");
    let created: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(created["schema"], "brigade.memory-proposal.v1");
    let pid = created["id"].as_str().unwrap().to_string();
    let digest = created["digest"].as_str().unwrap().to_string();

    // Review succeeds
    let (code, _, err) = run_brigade(
        &home,
        &[
            "memory", "proposal", "review", &pid, "--target", t, "--digest", &digest, "--reason",
            "approved", "--json",
        ],
    );
    assert_eq!(code, 0, "stderr: {err}");

    // Mutating source card after review causes apply to fail closed (stale drift)
    fs::write(
        cards_dir.join("dup.md"),
        "---\nid: card-dup\ntitle: Duplicate\n---\n\nEdited externally.\n",
    )
    .unwrap();
    let (code, drift_out, _) = run_brigade(
        &home,
        &[
            "memory", "proposal", "apply", &pid, "--target", t, "--digest", &digest, "--json",
        ],
    );
    assert_eq!(code, 1);
    assert!(
        drift_out.contains("drift")
            || drift_out.contains("changed")
            || drift_out.contains("mismatch")
    );

    // Restoring original bytes allows apply to succeed
    fs::write(
        cards_dir.join("dup.md"),
        "---\nid: card-dup\ntitle: Duplicate\n---\n\nDuplicate deployment rule.\n",
    )
    .unwrap();
    let (code, app_out, err) = run_brigade(
        &home,
        &[
            "memory", "proposal", "apply", &pid, "--target", t, "--digest", &digest, "--json",
        ],
    );
    assert_eq!(code, 0, "stderr: {err}\nstdout: {app_out}");
    let dup_after = fs::read_to_string(cards_dir.join("dup.md")).unwrap();
    assert!(dup_after.contains("merged_into: memory/cards/primary.md"));
    let prim_after = fs::read_to_string(cards_dir.join("primary.md")).unwrap();
    assert!(prim_after.contains("card-dup"));
}
