//! Integration tests for Memory M3 (`brigade-memory::care`):
//! init, scan, status, doctor, backfill, plan-fixes, closeout, tend, compact, and anchor.

use brigade_memory::care::{
    anchor, backfill, closeout, compact, init, plan_fixes, scan, status, tend,
};
use brigade_memory::doctor::PathConfig;
use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "brigade-memory-m3-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn daily_care_init_scan_plan_closeout_tend_flow() {
    let target = temp_dir("daily-flow");
    fs::create_dir_all(target.join("memory/cards")).unwrap();
    fs::write(
        target.join("MEMORY.md"),
        "# Memory\n\n- [Alpha](memory/cards/alpha.md) - Alpha card\n",
    )
    .unwrap();
    fs::write(
        target.join("memory/cards/alpha.md"),
        "---\ntitle: Alpha\nlast_reviewed: 2026-12-20\nconfidence: high\nevidence: [pr:123]\n---\n\nAlpha claim.\n",
    )
    .unwrap();

    // 1. init
    let init_res = init::init(&target, false, true, false);
    assert_eq!(init_res.exit_code, 0, "stderr: {}", init_res.stderr);
    assert!(target.join(".brigade/memory-care.toml").is_file());
    assert!(target.join(".gitignore").is_file());

    // Re-init without --force refuses with exit 1.
    let init_dup = init::init(&target, false, true, false);
    assert_eq!(init_dup.exit_code, 1);

    // 2. scan
    let scan_res = scan::scan(&target, true);
    assert_eq!(scan_res.exit_code, 0, "stderr: {}", scan_res.stderr);
    let scan_json: Value = serde_json::from_str(&scan_res.stdout).unwrap();
    assert_eq!(scan_json["card_count"], 1);
    assert_eq!(scan_json["counts"]["missing-freshness"], 1);
    assert!(
        target
            .join(".brigade/memory-care/decay/scan-latest.json")
            .is_file()
    );
    assert!(
        target
            .join(".brigade/memory-care/decay/refresh-queue.json")
            .is_file()
    );

    // 3. plan-fixes dry-run + apply
    let plan_res = plan_fixes::plan_fixes(&target, true, false);
    assert_eq!(plan_res.exit_code, 0);
    let plan_json: Value = serde_json::from_str(&plan_res.stdout).unwrap();
    assert_eq!(plan_json["plan_count"], 1);
    assert_eq!(plan_json["would_write"], false);
    assert_eq!(plan_json["items"][0]["field"], "fresh_until");

    let apply_res = plan_fixes::plan_fixes(&target, true, true);
    assert_eq!(apply_res.exit_code, 0);
    let apply_json: Value = serde_json::from_str(&apply_res.stdout).unwrap();
    assert_eq!(apply_json["applied_count"], 1);
    let updated_card = fs::read_to_string(target.join("memory/cards/alpha.md")).unwrap();
    assert!(updated_card.contains("fresh_until: "));

    // 4. re-scan should now be clean (0 issues)
    let rescan = scan::scan(&target, true);
    assert_eq!(rescan.exit_code, 0);
    let rescan_json: Value = serde_json::from_str(&rescan.stdout).unwrap();
    assert_eq!(rescan_json["issue_count"], 0);

    // 5. closeout on clean queue succeeds
    let close_res = closeout::closeout(&target, "", false, false, true);
    assert_eq!(close_res.exit_code, 0, "stderr: {}", close_res.stderr);
    let close_json: Value = serde_json::from_str(&close_res.stdout).unwrap();
    assert_eq!(close_json["status"], "reviewed");
    assert_eq!(close_json["candidate_count"], 0);

    // 6. status & doctor
    let st = status::status(&target, true);
    assert_eq!(st.exit_code, 0);
    let st_json: Value = serde_json::from_str(&st.stdout).unwrap();
    assert_eq!(st_json["valid"], true);
    assert_eq!(st_json["queue_count"], 0);

    let doc = status::doctor(&target, false);
    assert_eq!(doc.exit_code, 0);
    assert!(doc.stdout.contains("memory care doctor:"));

    // 7. tend (fixes stage + unknown stage refusal)
    let tend_ok = tend::tend(&target, &["fixes".to_string()], true, true);
    assert_eq!(tend_ok.exit_code, 0);
    let tend_json: Value = serde_json::from_str(&tend_ok.stdout).unwrap();
    assert_eq!(tend_json["enabled"], true);
    assert_eq!(tend_json["dry_run"], true);
    assert_eq!(tend_json["results"]["fixes"]["status"], "ok");

    let tend_bad = tend::tend(&target, &["bogus".to_string()], true, false);
    assert_eq!(tend_bad.exit_code, 2);

    let _ = fs::remove_dir_all(&target);
}

#[test]
fn closeout_fail_closed_and_defer_quiets_queue() {
    let target = temp_dir("closeout-defer");
    fs::create_dir_all(target.join("memory/cards")).unwrap();
    fs::write(target.join("memory/cards/unlinked.md"), "No frontmatter.\n").unwrap();

    let scan_res = scan::scan(&target, true);
    assert_eq!(scan_res.exit_code, 0);

    // Reviewed closeout refuses when unresolved candidates exist.
    let refused = closeout::closeout(&target, "", false, false, false);
    assert_eq!(refused.exit_code, 2);

    // Deferred closeout refuses blank reason.
    let blank_defer = closeout::closeout(&target, "   ", true, false, false);
    assert_eq!(blank_defer.exit_code, 2);

    // Dry-run always exits 0 and reports would_block.
    let dry = closeout::closeout(&target, "", false, true, true);
    assert_eq!(dry.exit_code, 0);
    let dry_json: Value = serde_json::from_str(&dry.stdout).unwrap();
    assert_eq!(dry_json["status"], "dry-run");
    assert_eq!(dry_json["would_block"], true);

    // Deferred closeout with reason succeeds and quiets queue in status.
    let deferred = closeout::closeout(&target, "waiting on upstream review", true, false, true);
    assert_eq!(deferred.exit_code, 0);
    let st = status::status(&target, true);
    let st_json: Value = serde_json::from_str(&st.stdout).unwrap();
    assert_eq!(st_json["queue_count"], 0);

    let _ = fs::remove_dir_all(&target);
}

#[test]
fn backfill_mints_stable_id_and_fingerprint() {
    let target = temp_dir("backfill");
    fs::create_dir_all(target.join("memory/cards")).unwrap();
    fs::write(
        target.join("memory/cards/topic.md"),
        "---\ntitle: Topic\nlast_reviewed: 2026-12-01\n---\n\nBody content here.\n",
    )
    .unwrap();

    let dry = backfill::backfill(&target, false, true);
    assert_eq!(dry.exit_code, 0);
    let dry_json: Value = serde_json::from_str(&dry.stdout).unwrap();
    assert_eq!(dry_json["candidate_count"], 1);
    assert_eq!(dry_json["updated_count"], 0);

    let applied = backfill::backfill(&target, true, true);
    assert_eq!(applied.exit_code, 0);
    let applied_json: Value = serde_json::from_str(&applied.stdout).unwrap();
    assert_eq!(applied_json["updated_count"], 1);
    assert!(
        target
            .join(".brigade/memory-care/backfill/identity-mapping.json")
            .is_file()
    );

    let text = fs::read_to_string(target.join("memory/cards/topic.md")).unwrap();
    assert!(text.contains("id: card-"));
    assert!(text.contains("fingerprint: "));
    assert!(text.contains("fresh_until: "));

    // Second run is idempotent.
    let again = backfill::backfill(&target, false, true);
    let again_json: Value = serde_json::from_str(&again.stdout).unwrap();
    assert_eq!(again_json["candidate_count"], 0);

    let _ = fs::remove_dir_all(&target);
}

#[test]
fn compact_flattens_and_refuses_missing_target() {
    let target = temp_dir("compact");
    let mem_dir = target.join("memory");
    fs::create_dir_all(&mem_dir).unwrap();
    fs::write(mem_dir.join("topic.md"), "# Topic\n\nExisting notes.\n").unwrap();
    fs::write(
        mem_dir.join("MEMORY.md"),
        "# Index\n\n- [Topic](topic.md) \u{2014} summary\n  - detail line one\n  - detail line two\n",
    )
    .unwrap();

    let cfg = PathConfig {
        memory_dir: mem_dir.clone(),
        handoffs_dir: target.join("handoffs"),
        max_lines: 180,
        max_bytes: 24_000,
    };

    let dry = compact::run(&cfg, false, false, None, compact::DEFAULT_MAX_HOOK_CHARS);
    assert_eq!(dry.exit_code, 0);
    assert!(dry.stdout.contains("Flatten candidates:"));

    let applied = compact::run(&cfg, true, false, None, compact::DEFAULT_MAX_HOOK_CHARS);
    assert_eq!(applied.exit_code, 0);
    let index = fs::read_to_string(mem_dir.join("MEMORY.md")).unwrap();
    assert!(!index.contains("detail line one"));
    assert!(!index.contains('\u{2014}'));
    let topic = fs::read_to_string(mem_dir.join("topic.md")).unwrap();
    assert!(topic.contains("compact:flatten:"));
    assert!(topic.contains("detail line one"));

    // Missing target refuses with exit 2.
    fs::write(
        mem_dir.join("MEMORY.md"),
        "# Index\n\n- [Missing](missing.md) - summary\n  - orphaned detail\n",
    )
    .unwrap();
    let refused = compact::run(&cfg, false, false, None, compact::DEFAULT_MAX_HOOK_CHARS);
    assert_eq!(refused.exit_code, 2);
    assert!(refused.stdout.contains("Refusing to compact"));

    let _ = fs::remove_dir_all(&target);
}

#[test]
fn anchor_dry_run_apply_idempotent_and_skips() {
    let target = temp_dir("anchor");
    fs::create_dir_all(target.join("memory/cards")).unwrap();
    fs::write(
        target.join("memory/cards/a.md"),
        "---\ntitle: A\n---\n\nFirst claim paragraph.\n\n- Bullet claim\n",
    )
    .unwrap();
    fs::write(
        target.join("memory/cards/private.md"),
        "---\ntitle: Secret\nvisibility: private\n---\n\nPrivate claim.\n",
    )
    .unwrap();
    fs::write(
        target.join("memory/cards/bom.md"),
        "\u{feff}---\ntitle: BOM\n---\n\nClaim.\n",
    )
    .unwrap();

    let dry = anchor::run(&target, false, &[], None, true);
    assert_eq!(dry.exit_code, 0);
    let dry_json: Value = serde_json::from_str(&dry.stdout).unwrap();
    assert_eq!(dry_json["schema"], "brigade.memory-anchor.v1");
    assert_eq!(dry_json["mode"], "dry-run");
    assert_eq!(dry_json["files_to_change"], 1);
    assert_eq!(dry_json["blocks_to_anchor"], 2);
    assert_eq!(dry_json["files_skipped"]["withheld"], 1);
    assert_eq!(dry_json["files_skipped"]["byte-order-mark"], 1);

    let applied = anchor::run(&target, true, &[], None, true);
    assert_eq!(applied.exit_code, 0);
    let applied_json: Value = serde_json::from_str(&applied.stdout).unwrap();
    assert_eq!(applied_json["files_changed"], 1);
    assert_eq!(applied_json["blocks_anchored"], 2);
    let anchored = fs::read_to_string(target.join("memory/cards/a.md")).unwrap();
    assert!(anchored.contains("claim_anchor_ids:"));
    assert!(anchored.contains("^c-"));

    // Idempotent second run.
    let again = anchor::run(&target, true, &[], None, true);
    let again_json: Value = serde_json::from_str(&again.stdout).unwrap();
    assert_eq!(again_json["files_already_anchored"], 1);
    assert_eq!(again_json["files_changed"], 0);

    // Unsafe --path pattern refuses with exit 2.
    let unsafe_pat = anchor::run(&target, false, &["../escape.md".to_string()], None, false);
    assert_eq!(unsafe_pat.exit_code, 2);

    let _ = fs::remove_dir_all(&target);
}
