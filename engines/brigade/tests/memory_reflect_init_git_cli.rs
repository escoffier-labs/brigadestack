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

    // 6. preflight: eligible for Tier 0, refused (exit 2) for Tier 2.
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
    assert_eq!(pf_ok_json["eligible"], true);

    let pf_bad = run_brigade(&[
        "memory",
        "reflect",
        "preflight",
        contra_id,
        "--target",
        t,
        "--json",
    ]);
    assert_eq!(pf_bad.status.code(), Some(2));
    let pf_bad_json: Value = serde_json::from_slice(&pf_bad.stdout).expect("preflight json");
    assert_eq!(pf_bad_json["eligible"], false);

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
    assert!(dir.path().join(prop_path).is_file());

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
