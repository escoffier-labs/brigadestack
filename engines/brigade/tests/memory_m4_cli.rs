//! End-to-end CLI tests for Memory M4:
//! `brigade ingest`, `brigade handoff {archive,closeout,reconcile,migrate,receipt,sources init}`.

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

fn run_brigade(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_brigade"))
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .args(args)
        .output()
        .expect("run brigade")
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

#[test]
fn cli_ingest_happy_path_dry_run_and_error_codes() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let target = tmp.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&target).unwrap();
    let t = target.to_str().unwrap();

    // Missing inbox -> exit 2.
    let no_inbox = run_brigade(&home, &["ingest", "--target", t, "--no-tend"]);
    assert_eq!(no_inbox.status.code(), Some(2));
    assert!(stderr(&no_inbox).contains("no handoff inbox"));

    // Invalid handoff-sources.json -> exit 3.
    fs::create_dir_all(target.join(".brigade")).unwrap();
    fs::write(target.join(".brigade/handoff-sources.json"), "not-json").unwrap();
    let bad_cfg = run_brigade(&home, &["ingest", "--target", t, "--no-tend"]);
    assert_eq!(bad_cfg.status.code(), Some(3));
    fs::remove_file(target.join(".brigade/handoff-sources.json")).unwrap();

    // Create inbox + private key + unstamped card draft.
    let inbox = target.join(".claude/memory-handoffs");
    fs::create_dir_all(&inbox).unwrap();
    fs::create_dir_all(target.join("memory/cards")).unwrap();
    let key_path = target.join(".brigade/receipt-signing-key");
    fs::write(
        &key_path,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
    )
    .unwrap();
    #[cfg(unix)]
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

    let draft_path = inbox.join("20260401-120000-cli-card.md");
    fs::write(
        &draft_path,
        "# Memory Handoff\n\n## Type\n\nworkflow\n\n## Title\n\nCLI Card\n\n\
         ## Summary\n\nCLI test.\n\n## Durable facts\n\n- Works.\n\n\
         ## Recommended memory action\n\ncreate-card\n\n## Target card\n\ncli-card.md\n\n\
         ## Suggested card content\n\n---\ntitle: CLI Card\ncategory: ops\ntags: [cli]\n---\n\n\
         Body text.\n",
    )
    .unwrap();

    // Dry run exits 0 and prints [dry-run].
    let dry = run_brigade(
        &home,
        &[
            "ingest",
            "--target",
            t,
            "--dry-run",
            "--promote-cards",
            "--no-tend",
        ],
    );
    assert_eq!(dry.status.code(), Some(0), "stderr={}", stderr(&dry));
    assert!(stdout(&dry).contains("[dry-run] Processed 1"));
    assert!(!target.join("memory/cards/cli-card.md").exists());

    // Real run promotes via content policy and archives handoff.
    let real = run_brigade(
        &home,
        &["ingest", "--target", t, "--promote-cards", "--no-tend"],
    );
    assert_eq!(real.status.code(), Some(0), "stderr={}", stderr(&real));
    assert!(
        stdout(&real).contains("Processed 1  Promoted 1"),
        "stdout={}\nstderr={}",
        stdout(&real),
        stderr(&real)
    );
    assert!(stdout(&real).contains("Status ok"));
    assert!(target.join("memory/cards/cli-card.md").is_file());
    assert!(!draft_path.exists());

    // Second run with empty inbox prints NO_UPDATES.
    let empty = run_brigade(&home, &["ingest", "--target", t, "--no-tend"]);
    assert_eq!(empty.status.code(), Some(0));
    assert!(stdout(&empty).contains("NO_UPDATES"));
}

#[test]
fn cli_handoff_m4_subcommands_text_json_and_refusals() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let target = tmp.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&target).unwrap();
    let t = target.to_str().unwrap();

    // sources init (--json)
    let init = run_brigade(
        &home,
        &[
            "handoff",
            "sources",
            "init",
            "--target",
            t,
            "--harnesses",
            "codex",
            "--json",
        ],
    );
    assert_eq!(init.status.code(), Some(0), "stderr={}", stderr(&init));
    let init_json: Value = serde_json::from_str(&stdout(&init)).unwrap();
    assert_eq!(init_json["written"], true);

    // draft a valid handoff
    let draft = run_brigade(
        &home,
        &[
            "handoff",
            "draft",
            "--target",
            t,
            "--inbox",
            "codex",
            "--title",
            "CLI Lifecycle",
            "--summary",
            "Testing CLI M4 commands.",
            "--content=- CLI M4 bullet.",
            "--json",
        ],
    );
    assert_eq!(draft.status.code(), Some(0), "stderr={}", stderr(&draft));
    let draft_json: Value = serde_json::from_str(&stdout(&draft)).unwrap();
    let draft_id = draft_json["id"].as_str().unwrap();
    let draft_path = draft_json["path"].as_str().unwrap();

    // receipt plan (--json) + refusal on conflicting flags
    let conflict = run_brigade(
        &home,
        &[
            "handoff",
            "receipt",
            "plan",
            draft_id,
            "--all-reviewed",
            "--target",
            t,
        ],
    );
    assert_eq!(conflict.status.code(), Some(2));

    let plan = run_brigade(
        &home,
        &[
            "handoff",
            "receipt",
            "plan",
            "--all-reviewed",
            "--target",
            t,
            "--run-id",
            "cli-run-1",
            "--json",
        ],
    );
    assert_eq!(plan.status.code(), Some(0), "stderr={}", stderr(&plan));
    let plan_json: Value = serde_json::from_str(&stdout(&plan)).unwrap();
    assert_eq!(plan_json["would_write"], false);
    assert_eq!(plan_json["run"]["run_id"], "cli-run-1");

    // receipt record (text) + duplicate refusal (exit 2)
    let rec = run_brigade(
        &home,
        &[
            "handoff",
            "receipt",
            "record",
            "--all-reviewed",
            "--target",
            t,
            "--run-id",
            "cli-run-1",
        ],
    );
    assert_eq!(rec.status.code(), Some(0), "stderr={}", stderr(&rec));
    assert!(stdout(&rec).contains("handoff receipt record:"));

    let dup = run_brigade(
        &home,
        &[
            "handoff",
            "receipt",
            "record",
            "--all-reviewed",
            "--target",
            t,
            "--run-id",
            "cli-run-1",
        ],
    );
    assert_eq!(dup.status.code(), Some(2));

    // closeout (--json)
    let co = run_brigade(
        &home,
        &[
            "handoff", "closeout", "--target", t, "--defer", "--reason", "later", "--json",
        ],
    );
    assert_eq!(co.status.code(), Some(0), "stderr={}", stderr(&co));
    let co_json: Value = serde_json::from_str(&stdout(&co)).unwrap();
    assert_eq!(co_json["status"], "deferred");

    // archive (--json) + missing draft exit 1
    let arch = run_brigade(
        &home,
        &[
            "handoff", "archive", draft_id, "--target", t, "--reason", "done", "--json",
        ],
    );
    assert_eq!(arch.status.code(), Some(0), "stderr={}", stderr(&arch));
    let arch_json: Value = serde_json::from_str(&stdout(&arch)).unwrap();
    assert_eq!(arch_json["archived"], 1);

    let missing_arch = run_brigade(
        &home,
        &["handoff", "archive", "does-not-exist", "--target", t],
    );
    assert_eq!(missing_arch.status.code(), Some(1));

    // reconcile (missing log -> exit 1, present log -> exit 0)
    let rec_missing = run_brigade(&home, &["handoff", "reconcile", "--target", t]);
    assert_eq!(rec_missing.status.code(), Some(1));

    let log_path = target.join(".brigade/handoff-ingest/latest.log");
    fs::create_dir_all(log_path.parent().unwrap()).unwrap();
    fs::write(
        &log_path,
        format!("routed {draft_path} -> .learnings/LEARNINGS.md\n"),
    )
    .unwrap();
    let reconc = run_brigade(&home, &["handoff", "reconcile", "--target", t, "--json"]);
    assert_eq!(reconc.status.code(), Some(0), "stderr={}", stderr(&reconc));
    let reconc_json: Value = serde_json::from_str(&stdout(&reconc)).unwrap();
    assert_eq!(
        reconc_json["run"]["processed_handoff_paths"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // migrate (text + --apply --json)
    let loose = target.join(".codex/memory-handoffs/homegrown.md");
    fs::write(
        &loose,
        "- Type: workflow\n- Title: Migrated\n- Summary: Short.\n\
         - Recommended memory action: no-card\n- Target document: .learnings/LEARNINGS.md\n\n\
         ## Suggested document content\n\n- Migrated bullet.\n",
    )
    .unwrap();
    let mig = run_brigade(
        &home,
        &["handoff", "migrate", "--target", t, "--apply", "--json"],
    );
    assert_eq!(mig.status.code(), Some(0), "stderr={}", stderr(&mig));
    let mig_json: Value = serde_json::from_str(&stdout(&mig)).unwrap();
    assert_eq!(mig_json["migrated_count"], 1);

    // Residual work-ledger subcommands stay NotPorted (exit 3).
    for sub in ["import-issues", "sync-issues"] {
        let out = run_brigade(&home, &["handoff", sub, "--target", t]);
        assert_eq!(out.status.code(), Some(3), "sub={sub}");
    }
}
