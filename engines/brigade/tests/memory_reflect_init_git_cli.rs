//! End-to-end CLI tests for `brigade memory init-git` and `brigade memory reflect`.

use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};
use tempfile::TempDir;

fn brigade_bin() -> &'static str {
    env!("CARGO_BIN_EXE_brigade")
}

fn run_brigade(args: &[&str]) -> std::process::Output {
    Command::new(brigade_bin())
        .args(args)
        .env("GIT_AUTHOR_NAME", "Brigade Test")
        .env("GIT_AUTHOR_EMAIL", "test@brigade.invalid")
        .env("GIT_COMMITTER_NAME", "Brigade Test")
        .env("GIT_COMMITTER_EMAIL", "test@brigade.invalid")
        .output()
        .expect("run brigade binary")
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write file");
}

#[test]
fn init_git_initializes_repo_with_python_compatible_commit() {
    let dir = TempDir::new().expect("tempdir");
    let mem = dir.path().join("memory");
    write_file(&mem.join("MEMORY.md"), "# Memory Index\n");
    write_file(
        &mem.join("alpha.md"),
        "---\nid: alpha\ntitle: Alpha\n---\nAlpha body.\n",
    );
    write_file(
        &mem.join("beta.md"),
        "---\nid: beta\ntitle: Beta\n---\nBeta body.\n",
    );

    let out = run_brigade(&[
        "memory",
        "init-git",
        "--target",
        dir.path().to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("brigade memory init-git: initialized"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains(" at "), "stdout: {stdout}");
    assert!(mem.join(".git").is_dir());
    assert!(mem.join(".gitignore").is_file());

    let log = Command::new("git")
        .args(["-C", mem.to_str().unwrap(), "log", "-1", "--format=%s"])
        .output()
        .expect("git log");
    assert_eq!(
        String::from_utf8_lossy(&log.stdout).trim(),
        "memory: initial import (2 cards, MEMORY.md)"
    );

    // Re-running on an already initialized repo refuses with exit 2.
    let second = run_brigade(&[
        "memory",
        "init-git",
        "--target",
        dir.path().to_str().unwrap(),
    ]);
    assert_eq!(second.status.code(), Some(2));
}

#[test]
fn init_git_fails_on_missing_memory_dir() {
    let dir = TempDir::new().expect("tempdir");
    let out = run_brigade(&[
        "memory",
        "init-git",
        "--target",
        dir.path().to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
}

fn setup_reflect_workspace() -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();

    // Minimal .brigade/memory-care.toml pointing at memory/cards.
    write_file(
        &root.join(".brigade/memory-care.toml"),
        "schema = 1\ncard_roots = [\"memory/cards\"]\n",
    );

    // Evidence files under an allowlisted root.
    write_file(
        &root.join(".brigade/receipts/ev-1.json"),
        "{\"ok\": true}\n",
    );
    write_file(
        &root.join(".brigade/receipts/ev-2.json"),
        "{\"ok\": true}\n",
    );
    write_file(
        &root.join(".brigade/receipts/ev-contra.json"),
        "{\"ok\": false}\n",
    );

    // Card 1: eligible for reinforce + stale-newer-evidence (tier 0).
    write_file(
        &root.join("memory/cards/card-one.md"),
        "---\nid: card-one\ntitle: Card One\nlast_consolidated: 2026-01-01T00:00:00Z\nevidence: [\".brigade/receipts/ev-1.json\"]\nproof_count: 1\n---\nAlways pin lockfiles in CI.\n",
    );

    // Card 2: has opposite-polarity contrary evidence (tier 2).
    write_file(
        &root.join("memory/cards/card-two.md"),
        "---\nid: card-two\ntitle: Card Two\nlast_consolidated: 2026-01-01T00:00:00Z\nevidence: [\".brigade/receipts/ev-1.json\"]\nproof_count: 1\n---\nUnique claim with contrary evidence.\n",
    );

    // Cards 3 & 4: exact normalized duplicates (tier 2).
    write_file(
        &root.join("memory/cards/dup-a.md"),
        "---\nid: dup-a\ntitle: Dup A\nevidence: [\".brigade/receipts/ev-1.json\"]\n---\nNormalized duplicate claim body.\n",
    );
    write_file(
        &root.join("memory/cards/dup-b.md"),
        "---\nid: dup-b\ntitle: Dup B\nevidence: [\".brigade/receipts/ev-1.json\"]\n---\nnormalized duplicate claim body!\n",
    );

    // Evidence log referencing card-one (outcome) and card-two (opposite-polarity).
    let row1 = json!({
        "ts": "2026-06-01T12:00:00Z",
        "card_id": "card-one",
        "card_path": "memory/cards/card-one.md",
        "evidence_id": ".brigade/receipts/ev-2.json",
        "kind": "outcome",
        "similarity": 0.92
    });
    let row2 = json!({
        "ts": "2026-06-01T12:05:00Z",
        "card_id": "card-two",
        "card_path": "memory/cards/card-two.md",
        "evidence_id": ".brigade/receipts/ev-contra.json",
        "kind": "opposite-polarity",
        "similarity": 0.88
    });
    write_file(
        &root.join(".brigade/memory/reflect/evidence-log.jsonl"),
        &format!("{row1}\n{row2}\n"),
    );

    dir
}

#[test]
fn reflect_end_to_end_local_workflow() {
    let dir = setup_reflect_workspace();
    let t = dir.path().to_str().unwrap();

    // 1. status before any runs.
    let st0 = run_brigade(&["memory", "reflect", "status", "--target", t, "--json"]);
    assert_eq!(st0.status.code(), Some(0));
    let st0_json: Value = serde_json::from_slice(&st0.stdout).expect("status json");
    assert_eq!(st0_json["run_count"], 0);
    assert!(st0_json["latest_run"].is_null());

    // 2. run local reflect.
    let run = run_brigade(&["memory", "reflect", "run", "--target", t, "--json"]);
    assert_eq!(
        run.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let run_json: Value = serde_json::from_slice(&run.stdout).expect("run json");
    assert_eq!(run_json["status"], "completed");
    let run_id = run_json["run_id"].as_str().expect("run_id");
    assert!(
        dir.path()
            .join(format!(
                ".brigade/memory/reflect/runs/{run_id}/receipt.json"
            ))
            .is_file()
    );
    assert!(
        dir.path()
            .join(format!(
                ".brigade/memory/reflect/runs/{run_id}/candidates.jsonl"
            ))
            .is_file()
    );

    let cands = run_json["candidates"].as_array().expect("candidates array");
    let kinds: Vec<&str> = cands.iter().filter_map(|c| c["kind"].as_str()).collect();
    assert!(kinds.contains(&"reinforce"), "kinds: {kinds:?}");
    assert!(kinds.contains(&"stale-newer-evidence"), "kinds: {kinds:?}");
    assert!(kinds.contains(&"opposite-polarity"), "kinds: {kinds:?}");
    assert!(kinds.contains(&"duplicate"), "kinds: {kinds:?}");

    // 3. status now sees 1 run.
    let st1 = run_brigade(&["memory", "reflect", "status", "--target", t, "--json"]);
    assert_eq!(st1.status.code(), Some(0));
    let st1_json: Value = serde_json::from_slice(&st1.stdout).expect("status json");
    assert_eq!(st1_json["run_count"], 1);
    assert_eq!(st1_json["latest_run"]["run_id"], run_id);

    // 4. candidates lists persisted candidates.
    let list = run_brigade(&["memory", "reflect", "candidates", "--target", t, "--json"]);
    assert_eq!(list.status.code(), Some(0));
    let list_json: Value = serde_json::from_slice(&list.stdout).expect("candidates json");
    assert_eq!(list_json["run_id"], run_id);
    assert_eq!(
        list_json["candidates"].as_array().unwrap().len(),
        cands.len()
    );

    // Pick a Tier 0 reinforce candidate and a Tier 2 opposite-polarity candidate.
    let reinforce_id = cands.iter().find(|c| c["kind"] == "reinforce").unwrap()["candidate_id"]
        .as_str()
        .unwrap();
    let contra_id = cands
        .iter()
        .find(|c| c["kind"] == "opposite-polarity")
        .unwrap()["candidate_id"]
        .as_str()
        .unwrap();

    // 5. show candidate.
    let show = run_brigade(&[
        "memory",
        "reflect",
        "show",
        reinforce_id,
        "--target",
        t,
        "--json",
    ]);
    assert_eq!(show.status.code(), Some(0));
    let show_json: Value = serde_json::from_slice(&show.stdout).expect("show json");
    assert_eq!(show_json["candidate_id"], reinforce_id);

    // Missing candidate returns exit 2.
    let missing = run_brigade(&[
        "memory",
        "reflect",
        "show",
        "candidate-000000000000000000000000",
        "--target",
        t,
        "--json",
    ]);
    assert_eq!(missing.status.code(), Some(2));

    // 6. preflight: observational fail-closed contract (eligible=false, diagnostic_only=true).
    let pf_ok = run_brigade(&[
        "memory",
        "reflect",
        "preflight",
        reinforce_id,
        "--target",
        t,
        "--json",
    ]);
    assert_eq!(
        pf_ok.status.code(),
        Some(0),
        "stdout: {}",
        String::from_utf8_lossy(&pf_ok.stdout)
    );
    let pf_ok_json: Value = serde_json::from_slice(&pf_ok.stdout).expect("preflight json");
    assert_eq!(pf_ok_json["schema"], "brigade.memory-tier0-preflight.v1");
    assert_eq!(pf_ok_json["eligible"], false);
    assert_eq!(pf_ok_json["diagnostic_only"], true);
    assert_eq!(pf_ok_json["status"], "held");
    assert_eq!(pf_ok_json["policy_limits"]["enabled_classes"], json!([]));
    assert!(pf_ok_json["run_id"].as_str().is_some());
    assert!(pf_ok_json["candidate_sha256"].as_str().is_some());
    assert!(pf_ok_json["workspace_fingerprint"].as_str().is_some());
    assert!(pf_ok_json["evaluation_sha256"].as_str().is_some());
    let pf_checks = pf_ok_json["checks"].as_array().expect("checks array");
    for gate in [
        "policy",
        "evidence_authority",
        "owner_authority",
        "retrieval_eval",
        "cooldown_history",
    ] {
        assert!(
            pf_checks.iter().any(|c| c["gate"] == gate),
            "missing gate {gate} in {pf_checks:?}"
        );
    }

    // Valid Python policy file with enabled_classes: [] holds with class_disabled.
    let empty_policy = dir.path().join("policy-empty.json");
    fs::write(
        &empty_policy,
        serde_json::to_string(&json!({
            "schema": "brigade.memory-tier0-preflight-policy.v1",
            "enabled_classes": [],
            "minimum_evidence_ids": 3,
            "minimum_source_groups": 2,
            "max_changed_paths": 1,
            "cooldown_seconds": 86400
        }))
        .unwrap(),
    )
    .unwrap();
    let pf_empty_pol = run_brigade(&[
        "memory",
        "reflect",
        "preflight",
        reinforce_id,
        "--policy",
        "policy-empty.json",
        "--target",
        t,
        "--json",
    ]);
    assert_eq!(pf_empty_pol.status.code(), Some(0));
    let pf_empty_json: Value =
        serde_json::from_slice(&pf_empty_pol.stdout).expect("empty policy json");
    assert_eq!(pf_empty_json["eligible"], false);
    assert_eq!(pf_empty_json["status"], "held");
    assert!(
        pf_empty_json["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["gate"] == "policy" && c["code"] == "class_disabled"),
        "expected class_disabled in {:?}",
        pf_empty_json["checks"]
    );

    // Malformed policy (unknown key) refuses with exit 2.
    let bad_policy = dir.path().join("policy-bad.json");
    fs::write(
        &bad_policy,
        serde_json::to_string(&json!({
            "schema": "brigade.memory-tier0-preflight-policy.v1",
            "enabled_classes": ["reinforce"],
            "unknown_extra_key": true
        }))
        .unwrap(),
    )
    .unwrap();
    let pf_bad_pol = run_brigade(&[
        "memory",
        "reflect",
        "preflight",
        reinforce_id,
        "--policy",
        "policy-bad.json",
        "--target",
        t,
        "--json",
    ]);
    assert_eq!(pf_bad_pol.status.code(), Some(2));
    let pf_bad_pol_json: Value =
        serde_json::from_slice(&pf_bad_pol.stdout).expect("bad policy json");
    assert_eq!(pf_bad_pol_json["status"], "refused");
    assert_eq!(pf_bad_pol_json["eligible"], false);

    // Tier 2 candidate is held with tier_requires_review and eligible=false.
    let pf_bad = run_brigade(&[
        "memory",
        "reflect",
        "preflight",
        contra_id,
        "--target",
        t,
        "--json",
    ]);
    assert_eq!(pf_bad.status.code(), Some(0));
    let pf_bad_json: Value = serde_json::from_slice(&pf_bad.stdout).expect("preflight json");
    assert_eq!(pf_bad_json["eligible"], false);
    assert_eq!(pf_bad_json["status"], "held");
    assert!(
        pf_bad_json["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["gate"] == "candidate" && c["code"] == "tier_requires_review"),
        "expected tier_requires_review in {:?}",
        pf_bad_json["checks"]
    );

    // 7. propose: creates v2 proposal for Tier 0, refuses Tier 2.
    let prop_ok = run_brigade(&[
        "memory",
        "reflect",
        "propose",
        reinforce_id,
        "--reason",
        "incorporate verified receipt",
        "--target",
        t,
        "--json",
    ]);
    assert_eq!(
        prop_ok.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&prop_ok.stdout),
        String::from_utf8_lossy(&prop_ok.stderr)
    );
    let prop_json: Value = serde_json::from_slice(&prop_ok.stdout).expect("propose json");
    let prop_path = prop_json["proposal_path"].as_str().expect("proposal_path");
    let prop_file = dir.path().join(prop_path);
    assert!(prop_file.is_file());
    let persisted_prop: Value =
        serde_json::from_str(&fs::read_to_string(&prop_file).unwrap()).unwrap();
    assert_eq!(persisted_prop["reflect"]["candidate_id"], reinforce_id);
    assert!(
        persisted_prop["reflect"]["run_id"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "reflect metadata: {:?}",
        persisted_prop["reflect"]
    );

    let prop_bad = run_brigade(&[
        "memory",
        "reflect",
        "propose",
        contra_id,
        "--reason",
        "should refuse tier 2",
        "--target",
        t,
        "--json",
    ]);
    assert_eq!(prop_bad.status.code(), Some(2));

    // 8. auto-apply policy toggle.
    let aa_off = run_brigade(&[
        "memory",
        "reflect",
        "auto-apply",
        "off",
        "--target",
        t,
        "--json",
    ]);
    assert_eq!(aa_off.status.code(), Some(0));
    let aa_off_json: Value = serde_json::from_slice(&aa_off.stdout).expect("auto-apply json");
    assert_eq!(aa_off_json["policy"]["auto_apply"], false);

    let aa_on = run_brigade(&[
        "memory",
        "reflect",
        "auto-apply",
        "on",
        "--target",
        t,
        "--json",
    ]);
    assert_eq!(aa_on.status.code(), Some(0));
    let aa_on_json: Value = serde_json::from_slice(&aa_on.stdout).expect("auto-apply json");
    assert_eq!(aa_on_json["policy"]["auto_apply"], true);

    // 9. run --apply in local mode records automatic.json with local_authority_unbound.
    let run_apply = run_brigade(&[
        "memory", "reflect", "run", "--apply", "--target", t, "--json",
    ]);
    assert_eq!(run_apply.status.code(), Some(0));
    let apply_json: Value = serde_json::from_slice(&run_apply.stdout).expect("apply run json");
    let apply_run_id = apply_json["run_id"].as_str().unwrap();
    assert!(
        dir.path()
            .join(format!(
                ".brigade/memory/reflect/runs/{apply_run_id}/automatic.json"
            ))
            .is_file()
    );
    let auto_arr = apply_json["automatic"].as_array().expect("automatic array");
    assert!(
        auto_arr
            .iter()
            .any(|item| item["reason"] == "local_authority_unbound"),
        "automatic: {auto_arr:?}"
    );

    // 10. Invalid limit refuses with exit 2.
    let bad_limit = run_brigade(&[
        "memory", "reflect", "run", "--limit", "0", "--target", t, "--json",
    ]);
    assert_eq!(bad_limit.status.code(), Some(2));

    // 11. Unported hub surfaces return explicit exit 3 (NotPorted).
    let hub_run = run_brigade(&["memory", "reflect", "run", "--hub", "--target", t]);
    assert_eq!(hub_run.status.code(), Some(3));

    let rollback = run_brigade(&[
        "memory",
        "reflect",
        "rollback",
        "proposal-0000000000000000",
        "--target",
        t,
    ]);
    assert_eq!(rollback.status.code(), Some(3));
}

#[test]
fn reflect_rejects_frontmatterless_cards_and_detects_nested_trust_labels() {
    let dir = TempDir::new().expect("tempdir");
    let t = dir.path().to_str().unwrap();

    // Frontmatter-less markdown file must be skipped as malformed canonical frontmatter.
    write_file(
        &dir.path().join("memory/cards/no-frontmatter.md"),
        "# Just a README without frontmatter\n\nSome body text.\n",
    );

    write_file(
        &dir.path().join(".brigade/receipts/ev-dup.json"),
        "{\"ok\": true}\n",
    );

    // Two duplicate cards whose trust labels differ only inside nested provenance/metadata.
    let shared_body = "# Shared Duplicate Rule\n\nAlways validate checksums before deploying artifacts to production clusters.\n";
    write_file(
        &dir.path().join("memory/cards/dup-a.md"),
        &format!(
            "---\n\
             id: dup-a\n\
             title: Shared Duplicate Rule\n\
             scope: repo\n\
             kind: rule\n\
             status: active\n\
             evidence: [\".brigade/receipts/ev-dup.json\"]\n\
             provenance: '{{\"trust\": {{\"label\": \"verified\"}}}}'\n\
             ---\n\n{shared_body}"
        ),
    );
    write_file(
        &dir.path().join("memory/cards/dup-b.md"),
        &format!(
            "---\n\
             id: dup-b\n\
             title: Shared Duplicate Rule\n\
             scope: repo\n\
             kind: rule\n\
             status: active\n\
             evidence: [\".brigade/receipts/ev-dup.json\"]\n\
             metadata: '{{\"trust_label\": \"untrusted\"}}'\n\
             ---\n\n{shared_body}"
        ),
    );

    let run = run_brigade(&["memory", "reflect", "run", "--target", t, "--json"]);
    assert_eq!(
        run.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let run_json: Value = serde_json::from_slice(&run.stdout).expect("run json");

    let skipped = run_json["skipped_cards"].as_array().expect("skipped_cards");
    assert!(
        skipped.iter().any(|s| {
            s["path"] == "memory/cards/no-frontmatter.md"
                && s["reason"] == "malformed canonical frontmatter"
        }),
        "expected no-frontmatter.md skipped: {skipped:?}"
    );

    let candidates = run_json["candidates"].as_array().expect("candidates");
    let dup = candidates
        .iter()
        .find(|c| c["kind"] == "duplicate")
        .expect("expected duplicate candidate");
    assert_eq!(
        dup["tier"], 2,
        "cross-trust duplicate via nested provenance/metadata must be tier 2: {dup:?}"
    );
}

#[test]
fn reflect_fails_closed_on_malformed_hub_config() {
    let dir = TempDir::new().expect("tempdir");
    let t = dir.path().to_str().unwrap();
    write_file(
        &dir.path().join(".brigade/memory-care.toml"),
        "[hub\nbroken toml = \n",
    );

    let run = run_brigade(&["memory", "reflect", "run", "--target", t, "--json"]);
    assert_eq!(
        run.status.code(),
        Some(2),
        "malformed hub config must fail closed, got stdout: {} stderr: {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let run_json: Value = serde_json::from_slice(&run.stdout).expect("run json");
    assert_eq!(run_json["status"], "refused");
}

#[test]
fn reflect_propose_blocks_cited_negative_outcome_and_uncited_near_match() {
    let dir = TempDir::new().expect("tempdir");
    let t = dir.path().to_str().unwrap();

    let r1 = ".brigade/receipts/ev-1.json";
    let r2 = ".brigade/receipts/ev-2.json";
    write_file(&dir.path().join(r1), "{\"ok\": true}\n");
    write_file(&dir.path().join(r2), "{\"ok\": true}\n");

    write_file(
        &dir.path().join("memory/cards/card.md"),
        &format!(
            "---\n\
             id: guarded-card\n\
             title: Guarded Rule\n\
             scope: repo\n\
             kind: rule\n\
             status: active\n\
             last_consolidated: 2026-04-01T00:00:00Z\n\
             evidence: [\"{r2}\"]\n\
             ---\n\n# Guarded Rule\n\nKeep evidence clean.\n"
        ),
    );

    let log_path = dir
        .path()
        .join(".brigade/memory/reflect/evidence-log.jsonl");
    let initial_row = json!({
        "ts": "2026-04-10T12:00:00Z",
        "card_id": "guarded-card",
        "card_path": "memory/cards/card.md",
        "kind": "outcome",
        "evidence_id": r1,
        "similarity": 0.92
    });
    write_file(
        &log_path,
        &format!("{}\n", serde_json::to_string(&initial_row).unwrap()),
    );

    let run = run_brigade(&["memory", "reflect", "run", "--target", t, "--json"]);
    assert_eq!(run.status.code(), Some(0));
    let run_json: Value = serde_json::from_slice(&run.stdout).unwrap();
    let cand_id = run_json["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["kind"] == "reinforce")
        .expect("reinforce candidate")["candidate_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Append a live pending near-match row after reflect run: propose must refuse!
    let near_row = json!({
        "ts": "2026-04-12T12:00:00Z",
        "card_id": "guarded-card",
        "card_path": "memory/cards/card.md",
        "kind": "near-match",
        "evidence_id": r1,
        "similarity": 0.72
    });
    write_file(
        &log_path,
        &format!(
            "{}\n{}\n",
            serde_json::to_string(&initial_row).unwrap(),
            serde_json::to_string(&near_row).unwrap()
        ),
    );

    let prop_near = run_brigade(&[
        "memory", "reflect", "propose", &cand_id, "--reason", "test", "--target", t, "--json",
    ]);
    assert_eq!(
        prop_near.status.code(),
        Some(2),
        "live near-match must block propose: {}",
        String::from_utf8_lossy(&prop_near.stdout)
    );

    // Replace near-match with a CITED negative-outcome row: propose must STILL refuse!
    let neg_row = json!({
        "ts": "2026-04-12T12:00:00Z",
        "card_id": "guarded-card",
        "card_path": "memory/cards/card.md",
        "kind": "negative-outcome",
        "evidence_id": r2,
        "similarity": 0.90
    });
    write_file(
        &log_path,
        &format!(
            "{}\n{}\n",
            serde_json::to_string(&initial_row).unwrap(),
            serde_json::to_string(&neg_row).unwrap()
        ),
    );

    let prop_neg = run_brigade(&[
        "memory", "reflect", "propose", &cand_id, "--reason", "test", "--target", t, "--json",
    ]);
    assert_eq!(
        prop_neg.status.code(),
        Some(2),
        "cited negative-outcome must still block propose: {}",
        String::from_utf8_lossy(&prop_neg.stdout)
    );
}

#[test]
fn reflect_prune_refuses_unexpected_files_with_retention_warning() {
    let dir = TempDir::new().expect("tempdir");
    let t = dir.path().to_str().unwrap();

    // Seed an old completed run directory (> 30 days old) containing an unexpected file.
    let old_run = dir
        .path()
        .join(".brigade/memory/reflect/runs/20200101-000000-000000-deadbeef");
    fs::create_dir_all(&old_run).unwrap();
    fs::write(old_run.join("receipt.json"), "{}\n").unwrap();
    fs::write(old_run.join("unexpected.txt"), "do not delete me\n").unwrap();

    let run = run_brigade(&["memory", "reflect", "run", "--target", t, "--json"]);
    assert_eq!(run.status.code(), Some(0));
    let run_json: Value = serde_json::from_slice(&run.stdout).unwrap();
    assert_eq!(
        run_json["retention_warning"],
        "reflect history could not be pruned safely"
    );
    assert!(
        old_run.join("unexpected.txt").is_file(),
        "unexpected file must not be deleted during pruning"
    );
}

#[test]
fn reflect_last_consolidated_refuses_corrupt_log_and_hiding_pending_evidence() {
    let dir = TempDir::new().expect("tempdir");
    let t = dir.path().to_str().unwrap();

    let r1 = ".brigade/receipts/ev-1.json";
    let r2 = ".brigade/receipts/ev-2.json";
    write_file(&dir.path().join(r1), "{\"ok\": true}\n");
    write_file(&dir.path().join(r2), "{\"ok\": true}\n");

    write_file(
        &dir.path().join("memory/cards/lc.md"),
        "---\n\
         id: lc-card\n\
         title: Consolidation Safety\n\
         scope: repo\n\
         kind: rule\n\
         status: active\n\
         last_consolidated: 2026-04-01T00:00:00Z\n\
         ---\n\n# Consolidation Safety\n\nBody.\n",
    );

    // Two pending outcome rows: r1 (2026-04-10) and r2 (2026-04-11).
    let log_path = dir
        .path()
        .join(".brigade/memory/reflect/evidence-log.jsonl");
    let row1 = json!({
        "ts": "2026-04-10T12:00:00Z",
        "card_id": "lc-card",
        "card_path": "memory/cards/lc.md",
        "kind": "outcome",
        "evidence_id": r1,
        "similarity": 0.92
    });
    let row2 = json!({
        "ts": "2026-04-11T12:00:00Z",
        "card_id": "lc-card",
        "card_path": "memory/cards/lc.md",
        "kind": "outcome",
        "evidence_id": r2,
        "similarity": 0.92
    });
    write_file(
        &log_path,
        &format!(
            "{}\n{}\n",
            serde_json::to_string(&row1).unwrap(),
            serde_json::to_string(&row2).unwrap()
        ),
    );

    let run = run_brigade(&["memory", "reflect", "run", "--target", t, "--json"]);
    assert_eq!(run.status.code(), Some(0));
    let run_json: Value = serde_json::from_slice(&run.stdout).unwrap();
    let cand_id = run_json["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["kind"] == "stale-newer-evidence" || c["kind"] == "reinforce")
        .expect("expected candidate")["candidate_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Corrupt the evidence log with an invalid JSON line: reflect propose must fail closed!
    write_file(
        &log_path,
        &format!(
            "{}\nnot valid json line\n",
            serde_json::to_string(&row1).unwrap()
        ),
    );
    let prop_corrupt = run_brigade(&[
        "memory", "reflect", "propose", &cand_id, "--reason", "test", "--target", t, "--json",
    ]);
    assert_eq!(
        prop_corrupt.status.code(),
        Some(2),
        "corrupt evidence log must fail closed: {}",
        String::from_utf8_lossy(&prop_corrupt.stdout)
    );
}

#[test]
fn reflect_evidence_tampered_verify_receipt_digest_fails_closed() {
    let dir = TempDir::new().expect("tempdir");
    let t = dir.path().to_str().unwrap();

    // Write a verify receipt with a tampered digests.receipt_sha256.
    let bad_rel = ".brigade/verify/runs/20260410-120000-000009-112233/receipt.json";
    let bad_receipt = json!({
        "schema_version": 1,
        "status": "completed",
        "run_id": "20260410-120000-000009-112233",
        "started_at": "2026-04-10T12:00:00Z",
        "completed_at": "2026-04-10T12:01:00Z",
        "commands": [
            {"command": "pytest", "status": "completed", "exit_code": 0}
        ],
        "digests": {
            "receipt_sha256": "0000000000000000000000000000000000000000000000000000000000000000"
        }
    });
    write_file(
        &dir.path().join(bad_rel),
        &serde_json::to_string_pretty(&bad_receipt).unwrap(),
    );

    write_file(
        &dir.path().join("memory/cards/tampered.md"),
        "---\nid: tampered\ntitle: Tampered Check\nscope: repo\nkind: rule\nstatus: active\nlast_reviewed: 2026-04-01\n---\n\n# Tampered Check\n\nBody.\n",
    );

    let row = json!({
        "ts": "2026-04-10T12:05:00Z",
        "card_id": "tampered",
        "card_path": "memory/cards/tampered.md",
        "kind": "reinforced",
        "evidence_id": bad_rel,
        "similarity": 0.95
    });
    write_file(
        &dir.path()
            .join(".brigade/memory/reflect/evidence-log.jsonl"),
        &format!("{}\n", serde_json::to_string(&row).unwrap()),
    );

    let run = run_brigade(&["memory", "reflect", "run", "--target", t, "--json"]);
    assert_eq!(run.status.code(), Some(0));
    let run_json: Value = serde_json::from_slice(&run.stdout).unwrap();
    // Tampered receipt must NOT produce a Tier 0 reinforce candidate.
    let candidates = run_json["candidates"].as_array().unwrap();
    assert!(
        !candidates.iter().any(|c| c["kind"] == "reinforce"),
        "tampered verify receipt must fail closed and not generate reinforce candidate: {candidates:?}"
    );
}
