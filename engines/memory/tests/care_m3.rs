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

    // Reviewed closeout refuses with exit 1 when unresolved candidates exist.
    let refused = closeout::closeout(&target, "", false, false, false);
    assert_eq!(refused.exit_code, 1);

    // Blocked --json closeout emits structured JSON status="blocked" and exit 1.
    let refused_json_res = closeout::closeout(&target, "", false, false, true);
    assert_eq!(refused_json_res.exit_code, 1);
    let refused_json: Value = serde_json::from_str(&refused_json_res.stdout).unwrap();
    assert_eq!(refused_json["status"], "blocked");
    assert!(refused_json["candidate_count"].as_u64().unwrap() >= 1);

    // Deferred closeout refuses blank reason with exit 1.
    let blank_defer = closeout::closeout(&target, "   ", true, false, false);
    assert_eq!(blank_defer.exit_code, 1);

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
    let receipt_path = applied_json["identity_mapping_path"]
        .as_str()
        .expect("receipt path");
    assert!(receipt_path.contains(".brigade/memory-care/backfills/"));
    assert!(std::path::Path::new(receipt_path).is_file());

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
    assert!(topic.contains("<!-- compact:"));
    assert!(!topic.contains("compact:flatten:"));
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

#[test]
fn anchor_matches_python_golden_vectors_and_safety_rules() {
    // Finding 1: exact byte-for-byte match against Python `memory_proposal_v2_ops.anchor_text`.
    let card = "---\ntitle: Golden Card\n---\n\nFirst claim line.\n\n- Bullet claim.\n";
    let (anchored, added) = anchor::anchor_text(card, "memory/cards/golden.md").unwrap();
    assert_eq!(added, 2);
    assert_eq!(
        anchored,
        "---\ntitle: Golden Card\nclaim_anchor_ids: [\"c-276b3b\", \"c-6176c0\"]\n---\n\nFirst claim line. ^c-276b3b\n\n- Bullet claim. ^c-6176c0\n"
    );

    // Finding 2: fail-closed `is_withheld` parity with `memory_hub_sync.withheld`.
    assert!(anchor::is_withheld("---\nvisibility: \"\"\n---\n\nBody.\n"));
    assert!(anchor::is_withheld(
        "---\nvisibility: restricted\n---\n\nBody.\n"
    ));
    assert!(anchor::is_withheld(
        "---\n\"visibility\": private\n---\n\nBody.\n"
    ));
    assert!(anchor::is_withheld(
        "---\nvisibility: private\nvisibility: public\n---\n\nBody.\n"
    ));
    assert!(anchor::is_withheld(
        "\n---\nvisibility: public\n---\n\nBody.\n"
    ));
    assert!(anchor::is_withheld(
        "---\nvisibility: public\nBody without closing fence.\n"
    ));
    assert!(!anchor::is_withheld(
        "---\nvisibility: public\n---\n\nBody.\n"
    ));
    assert!(!anchor::is_withheld("---\ntitle: Plain\n---\n\nBody.\n"));

    // Findings 3 & 9: unclosed frontmatter, YAML block-list claim_anchor_ids, opaque markdown.
    assert_eq!(
        anchor::anchor_text("---\ntitle: Unclosed\nBody line.\n", "memory/cards/u.md"),
        Err("unsupported-frontmatter")
    );
    assert_eq!(
        anchor::anchor_text(
            "---\nclaim_anchor_ids:\n  - c-123456\n---\n\nClaim.\n",
            "memory/cards/b.md"
        ),
        Err("unsupported-frontmatter")
    );
    assert_eq!(
        anchor::anchor_text(
            "---\ntitle: Opaque\n---\n\npreviously old claim\n\n<pre>\nnot a claim\n</pre>\n\nSetext Heading\n==============\n\n    indented code\n\ncol1 | col2\n--- | ---\na | b\n",
            "memory/cards/o.md"
        ),
        Err("opaque")
    );

    // Finding 4: MAX_CARD_BYTES = 256 KiB and post-anchor size limit check.
    assert_eq!(anchor::MAX_CARD_BYTES, 256 * 1024);
    let target = temp_dir("anchor-limit");
    fs::create_dir_all(target.join("memory/cards")).unwrap();
    let pad = "a".repeat(anchor::MAX_CARD_BYTES - 10);
    fs::write(target.join("memory/cards/near_max.md"), format!("{pad}\n")).unwrap();
    let res = anchor::run(&target, false, &[], None, true);
    let j: Value = serde_json::from_str(&res.stdout).unwrap();
    assert_eq!(j["files_skipped"]["too-large"], 1);
    let _ = fs::remove_dir_all(&target);
}

#[test]
fn compact_matches_python_markers_cards_prefix_and_fragments() {
    let target = temp_dir("compact-parity");
    let mem_dir = target.join("memory");
    fs::create_dir_all(&mem_dir).unwrap();
    fs::write(mem_dir.join("topic-a.md"), "# Topic A\n").unwrap();
    fs::write(mem_dir.join("topic-b.md"), "# Topic B\n").unwrap();
    fs::write(
        mem_dir.join("MEMORY.md"),
        "# Index\n\n- [Topic A](cards/topic-a.md#sec) short summary\n  detail one\n  detail two\n- [Topic B](topic-b.md) This is a very long hook text that exceeds the limit\n",
    )
    .unwrap();

    let cfg = PathConfig {
        memory_dir: mem_dir.clone(),
        handoffs_dir: target.join("handoffs"),
        max_lines: 180,
        max_bytes: 24_000,
    };

    let applied = compact::run(&cfg, true, false, None, 40);
    assert_eq!(applied.exit_code, 0, "stderr: {}", applied.stderr);
    let topic_a = fs::read_to_string(mem_dir.join("topic-a.md")).unwrap();
    let topic_b = fs::read_to_string(mem_dir.join("topic-b.md")).unwrap();
    // Golden SHA-256 prefixes from Python `memory_doctor.compact` (date-independent hash check).
    assert!(topic_a.contains(":5421e6e7ead8 -->"), "topic_a={topic_a}");
    assert!(topic_b.contains(":3040dac7861f -->"), "topic_b={topic_b}");
    let _ = fs::remove_dir_all(&target);
}

#[test]
fn backfill_refuses_collisions_and_falls_back_to_mtime() {
    let target = temp_dir("backfill-collision");
    fs::create_dir_all(target.join("memory/cards")).unwrap();
    // Two cards claiming the same explicit id -> collision refuses --apply with exit 2.
    let dup = "---\nid: card-11111111-1111-4111-8111-111111111111\ntitle: Dup\n---\n\nBody.\n";
    fs::write(target.join("memory/cards/one.md"), dup).unwrap();
    fs::write(target.join("memory/cards/two.md"), dup).unwrap();

    let refused = backfill::backfill(&target, true, true);
    assert_eq!(refused.exit_code, 2);
    let j: Value = serde_json::from_str(&refused.stdout).unwrap();
    assert_eq!(j["written_count"], 0);
    assert_eq!(
        fs::read_to_string(target.join("memory/cards/one.md")).unwrap(),
        dup
    );

    // Outside git, single card falls back to file mtime for last_reviewed.
    fs::remove_file(target.join("memory/cards/two.md")).unwrap();
    let res = backfill::backfill(&target, true, true);
    assert_eq!(res.exit_code, 0);
    let updated = fs::read_to_string(target.join("memory/cards/one.md")).unwrap();
    assert!(updated.contains("last_reviewed: "));
    assert!(updated.contains("fresh_until: "));
    let _ = fs::remove_dir_all(&target);
}

#[test]
fn plan_fixes_blocks_operator_freshness_index_and_undone_and_missing_scan_exit2() {
    let target = temp_dir("plan-fixes-safety");
    fs::create_dir_all(target.join("memory/cards")).unwrap();
    // Missing scan-latest.json exits 2.
    let missing = plan_fixes::plan_fixes(&target, true, false);
    assert_eq!(missing.exit_code, 2);

    // Card with operator text `fresh_until: never` blocks with `requires-operator-freshness-date`.
    fs::write(
        target.join("memory/cards/never.md"),
        "---\ntitle: Never\nlast_reviewed: 2026-12-01\nfresh_until: never\nconfidence: high\nevidence: [\"ref:1\"]\n---\n\nBody.\n",
    )
    .unwrap();
    // Card that would normally be fixable, plus an undone fix-journal record.
    let undone_bytes = "---\ntitle: Undone\nlast_reviewed: 2026-12-01\nconfidence: high\nevidence: [\"ref:1\"]\n---\n\nBody.\n";
    fs::write(target.join("memory/cards/undone.md"), undone_bytes).unwrap();
    let jdir = target.join(".brigade/memory-care/fix-journal/fix-deadbeef0001");
    fs::create_dir_all(&jdir).unwrap();
    fs::write(jdir.join("before.md"), undone_bytes).unwrap();
    fs::write(
        jdir.join("decision.json"),
        "{\"decision_id\":\"fix-deadbeef0001\",\"status\":\"undone\",\"file\":\"memory/cards/undone.md\",\"issue_type\":\"missing-freshness\",\"field\":\"fresh_until\"}\n",
    )
    .unwrap();

    let sc = scan::scan(&target, true);
    assert_eq!(sc.exit_code, 0);
    let plan = plan_fixes::plan_fixes(&target, true, false);
    assert_eq!(plan.exit_code, 0);
    let pj: Value = serde_json::from_str(&plan.stdout).unwrap();
    assert_eq!(pj["plan_count"], 0);
    let reasons: Vec<&str> = pj["block_reasons"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(reasons.contains(&"requires-operator-freshness-date"));
    assert!(reasons.contains(&"undone"));

    let _ = fs::remove_dir_all(&target);
}

#[test]
fn closeout_cross_runtime_ordering_and_scan_confinement_and_glob() {
    let target = temp_dir("closeout-scan-parity");
    fs::create_dir_all(target.join("memory/cards")).unwrap();

    // Cross-runtime closeout ordering: newer Python timestamp-leading dir wins over older Rust legacy dir.
    let old_rust = target.join(".brigade/memory-care/closeouts/closeout-20260101T000000Z-abcdef01");
    let new_py =
        target.join(".brigade/memory-care/closeouts/2026-12-20T000000Z-memory-care-closeout");
    fs::create_dir_all(&old_rust).unwrap();
    fs::create_dir_all(&new_py).unwrap();
    fs::write(
        old_rust.join("closeout.json"),
        "{\"closeout_id\":\"closeout-20260101T000000Z-abcdef01\",\"created_at\":\"2026-01-01T00:00:00Z\",\"status\":\"reviewed\"}\n",
    )
    .unwrap();
    fs::write(
        new_py.join("closeout.json"),
        "{\"closeout_id\":\"2026-12-20T000000Z-memory-care-closeout\",\"created_at\":\"2026-12-20T00:00:00Z\",\"status\":\"deferred\",\"reason\":\"ok\"}\n",
    )
    .unwrap();
    let latest = closeout::latest_closeout(&target).expect("latest closeout");
    assert_eq!(latest["created_at"], "2026-12-20T00:00:00Z");

    // Finding 13: unconfined `file:/etc/passwd` evidence ref is rejected as missing (does not probe host).
    fs::write(
        target.join("memory/cards/escape_ev.md"),
        "---\ntitle: Escape\nlast_reviewed: 2026-12-01\nfresh_until: 2099-01-01\nconfidence: high\nevidence: [\"file:/etc/passwd\"]\n---\n\nBody.\n",
    )
    .unwrap();
    let sc = scan::scan(&target, true);
    let sj: Value = serde_json::from_str(&sc.stdout).unwrap();
    let has_missing_ev = sj["issues"].as_array().unwrap().iter().any(|i| {
        i["issue_type"] == "missing-evidence-ref" && i["file"] == "memory/cards/escape_ev.md"
    });
    assert!(has_missing_ev);

    // Finding 15: negated char class `[!]]` treats leading `]` as literal member.
    assert!(!scan::glob_match("[!]]", "]"));
    assert!(scan::glob_match("[!]]", "a"));

    let _ = fs::remove_dir_all(&target);
}

#[cfg(unix)]
#[test]
fn init_refuses_symlinked_gitignore_and_config() {
    use std::os::unix::fs::symlink;
    let target = temp_dir("init-symlink");
    let outside = temp_dir("init-outside");
    let victim = outside.join("victim.txt");
    fs::write(&victim, "keep\n").unwrap();
    symlink(&victim, target.join(".gitignore")).unwrap();

    let res = init::init(&target, false, true, false);
    assert_eq!(res.exit_code, 1);
    assert_eq!(fs::read_to_string(&victim).unwrap(), "keep\n");
    assert!(
        !target.join(".brigade/memory-care.toml").exists(),
        "must not partially create config when .gitignore is a symlink"
    );

    // Symlinked .brigade directory also refuses cleanly.
    let target2 = temp_dir("init-symlink-dir");
    symlink(&outside, target2.join(".brigade")).unwrap();
    let res2 = init::init(&target2, false, false, false);
    assert_eq!(res2.exit_code, 1);

    let _ = fs::remove_dir_all(&target);
    let _ = fs::remove_dir_all(&target2);
    let _ = fs::remove_dir_all(&outside);
}

#[cfg(unix)]
#[test]
fn anchor_readonly_hardlink_and_utf8_visibility_edges() {
    use std::os::unix::fs::PermissionsExt;

    // Multi-byte UTF-8 character straddling byte 10 in frontmatter does not panic.
    assert!(!anchor::is_withheld(
        "---\ntitle: \"caf\u{00e9} \u{2014} na\u{00ef}ve\"\n---\n\nBody.\n"
    ));

    // Read-only (0o444) card can be locked and replaced with mode preserved; hard-linked (nlink > 1) card fails closed.
    let target = temp_dir("anchor-fd-edges");
    fs::create_dir_all(target.join("memory/cards")).unwrap();
    let ro_path = target.join("memory/cards/ro.md");
    fs::write(&ro_path, "---\ntitle: RO\n---\n\nRead-only claim.\n").unwrap();
    fs::set_permissions(&ro_path, fs::Permissions::from_mode(0o444)).unwrap();

    let applied = anchor::run(&target, true, &[], None, true);
    assert_eq!(applied.exit_code, 0, "stderr: {}", applied.stderr);
    let mode = fs::symlink_metadata(&ro_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o444);
    assert!(fs::read_to_string(&ro_path).unwrap().contains("^c-"));

    // Restore writable mode for cleanup and test hard-linked card refusal.
    fs::set_permissions(&ro_path, fs::Permissions::from_mode(0o644)).unwrap();
    let hl_path = target.join("memory/cards/hl.md");
    let hl_alias = target.join("hl-alias.md");
    fs::write(&hl_path, "---\ntitle: HL\n---\n\nHardlink claim.\n").unwrap();
    fs::hard_link(&hl_path, &hl_alias).unwrap();

    let hl_res = anchor::run(
        &target,
        true,
        &["memory/cards/hl.md".to_string()],
        None,
        true,
    );
    assert_eq!(hl_res.exit_code, 1);
    assert!(!fs::read_to_string(&hl_path).unwrap().contains("^c-"));

    let _ = fs::remove_dir_all(&target);
}

#[test]
fn plan_fixes_journal_fail_closed_python_before_idx_and_care_lock() {
    let target = temp_dir("plan-fixes-journal-edges");
    fs::create_dir_all(target.join("memory/cards")).unwrap();
    let card_a = "---\ntitle: A\nlast_reviewed: 2026-12-01\nconfidence: high\nevidence: [\"ref:1\"]\n---\n\nBody A.\n";
    let card_b = "---\ntitle: B\nlast_reviewed: 2026-12-01\nconfidence: high\nevidence: [\"ref:1\"]\n---\n\nBody B.\n";
    fs::write(target.join("memory/cards/a.md"), card_a).unwrap();
    fs::write(target.join("memory/cards/b.md"), card_b).unwrap();

    // Multi-path Python journal decision: only index 0 (a.md) matches before/0.bin; b.md has different before/1.bin.
    let py_jdir = target.join(".brigade/memory-care/journal/20261220T000000Z-fix-0001");
    fs::create_dir_all(py_jdir.join("before")).unwrap();
    fs::write(py_jdir.join("before/0.bin"), card_a).unwrap();
    fs::write(py_jdir.join("before/1.bin"), "different bytes\n").unwrap();
    fs::write(
        py_jdir.join("decision.json"),
        "{\"decision_id\":\"20261220T000000Z-fix-0001\",\"kind\":\"fix\",\"status\":\"committed\",\"undone_by\":\"undo-1\",\"reason\":\"missing-freshness: backfill\",\"paths\":[\"memory/cards/a.md\",\"memory/cards/b.md\"]}\n",
    )
    .unwrap();

    assert_eq!(scan::scan(&target, true).exit_code, 0);
    let plan = plan_fixes::plan_fixes(&target, true, false);
    assert_eq!(plan.exit_code, 0);
    let pj: Value = serde_json::from_str(&plan.stdout).unwrap();
    // a.md is blocked as undone; b.md is planned!
    assert_eq!(pj["plan_count"], 1);
    assert_eq!(pj["items"][0]["file"], "memory/cards/b.md");

    // Apply uses shared `.brigade/memory-care/care.lock` and commits decision.json.
    let applied = plan_fixes::plan_fixes(&target, true, true);
    assert_eq!(applied.exit_code, 0);
    assert!(target.join(".brigade/memory-care/care.lock").exists());

    // Corrupt decision.json in Python journal fails closed (blocks remaining fixable card).
    fs::write(
        target.join("memory/cards/c.md"),
        "---\ntitle: C\nlast_reviewed: 2026-12-01\nconfidence: high\nevidence: [\"ref:1\"]\n---\n\nBody C.\n",
    )
    .unwrap();
    let bad_dir = target.join(".brigade/memory-care/journal/20261221T000000Z-bad");
    fs::create_dir_all(&bad_dir).unwrap();
    fs::write(bad_dir.join("decision.json"), "{not valid json").unwrap();
    assert_eq!(scan::scan(&target, true).exit_code, 0);
    let blocked = plan_fixes::plan_fixes(&target, true, false);
    let bj: Value = serde_json::from_str(&blocked.stdout).unwrap();
    assert_eq!(bj["plan_count"], 0);

    let _ = fs::remove_dir_all(&target);
}

#[test]
fn compact_tighten_separator_unicode_dangling_symlink_and_closeout_missing_queue_json() {
    let target = temp_dir("compact-unicode-edges");
    let mem_dir = target.join("memory");
    fs::create_dir_all(&mem_dir).unwrap();
    fs::write(mem_dir.join("topic-u.md"), "# Topic U\n").unwrap();
    fs::write(
        mem_dir.join("MEMORY.md"),
        "# Index\n\n- [Topic U](topic-u.md) \u{2014} Flow A \u{2192} Flow B is a long hook that exceeds forty characters\n",
    )
    .unwrap();

    let cfg = PathConfig {
        memory_dir: mem_dir.clone(),
        handoffs_dir: target.join("handoffs"),
        max_lines: 180,
        max_bytes: 24_000,
    };
    let applied = compact::run(&cfg, true, false, None, 40);
    assert_eq!(applied.exit_code, 0, "stderr: {}", applied.stderr);
    let topic_u = fs::read_to_string(mem_dir.join("topic-u.md")).unwrap();
    // Exact Python golden marker for separator + Unicode-normalized tighten hook.
    assert!(topic_u.contains(":55de48788186 -->"), "topic_u={topic_u}");
    let index = fs::read_to_string(mem_dir.join("MEMORY.md")).unwrap();
    assert!(
        index.contains("- [Topic U](topic-u.md) - Flow A ->"),
        "index={index}"
    );
    assert!(!index.contains("- -"), "must not double separator: {index}");

    // Dangling symlinked MEMORY.md refuses with exit 2.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let target2 = temp_dir("compact-dangling");
        let mem_dir2 = target2.join("memory");
        fs::create_dir_all(&mem_dir2).unwrap();
        symlink(
            target2.join("does-not-exist.md"),
            mem_dir2.join("MEMORY.md"),
        )
        .unwrap();
        let cfg2 = PathConfig {
            memory_dir: mem_dir2,
            handoffs_dir: target2.join("handoffs"),
            max_lines: 180,
            max_bytes: 24_000,
        };
        let res2 = compact::run(&cfg2, false, false, None, 40);
        assert_eq!(res2.exit_code, 2);
        let _ = fs::remove_dir_all(&target2);
    }

    // Missing queue with --json on closeout returns exit 1 and JSON status="blocked".
    let c = closeout::closeout(&target, "", false, false, true);
    assert_eq!(c.exit_code, 1);
    let cj: Value = serde_json::from_str(&c.stdout).unwrap();
    assert_eq!(cj["status"], "blocked");

    let _ = fs::remove_dir_all(&target);
}
