//! Integration tests for `brigade_memory::vault` (M5b vault slice).

use brigade_memory::vault::{config, fs as vfs, project, propose, read, redact};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn write_vault_toml(target: &Path, vault: &Path, roots: &[(&str, &str, bool)]) {
    let mut toml = format!(
        "schema_version = 1\nvault = {:?}\n\n",
        vault.to_string_lossy().as_ref()
    );
    for (scope, path, optional) in roots {
        toml.push_str(&format!(
            "[[roots]]\nscope = {scope:?}\npath = {path:?}\noptional = {optional}\n\n"
        ));
    }
    write_file(&target.join(".brigade/vault.toml"), &toml);
}

fn setup_workspace_and_vault() -> (TempDir, PathBuf, PathBuf) {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("workspace");
    let vault = tmp.path().join("vault");
    fs::create_dir_all(&target).unwrap();
    fs::create_dir_all(&vault).unwrap();
    (tmp, target, vault)
}

#[test]
fn config_validation_rejects_bad_schema_paths_and_scopes() {
    let (_tmp, target, vault) = setup_workspace_and_vault();

    // Missing config returns Ok(None).
    assert!(config::load_config(&target).unwrap().is_none());

    // Unsupported schema_version.
    write_file(
        &target.join(".brigade/vault.toml"),
        &format!(
            "schema_version = 2\nvault = {:?}\n",
            vault.to_string_lossy()
        ),
    );
    let err = config::load_config(&target).unwrap_err().to_string();
    assert!(err.contains("unsupported vault schema_version"), "{err}");

    // Absolute root path rejected.
    write_vault_toml(&target, &vault, &[("notes", "/etc/passwd", false)]);
    let err = config::load_config(&target).unwrap_err().to_string();
    assert!(err.contains("relative"), "{err}");

    // Traversal root path rejected.
    write_vault_toml(&target, &vault, &[("notes", "../escape", false)]);
    let err = config::load_config(&target).unwrap_err().to_string();
    assert!(err.contains(".."), "{err}");

    // Home-relative root path rejected.
    write_vault_toml(&target, &vault, &[("notes", "~/secrets", false)]);
    let err = config::load_config(&target).unwrap_err().to_string();
    assert!(err.contains("relative"), "{err}");

    // Path-like scope rejected.
    write_vault_toml(&target, &vault, &[("a/b", "Notes", false)]);
    let err = config::load_config(&target).unwrap_err().to_string();
    assert!(err.contains("must be a name, not a path"), "{err}");

    // Duplicate scope rejected.
    write_vault_toml(
        &target,
        &vault,
        &[("notes", "Notes", false), ("notes", "More", false)],
    );
    let err = config::load_config(&target).unwrap_err().to_string();
    assert!(err.contains("duplicate root scope"), "{err}");

    // Dot-prefixed relative root (./Notes) is accepted and indexed cleanly.
    write_file(&vault.join("Notes/dot.md"), "# Dot Root\n\nBody.\n");
    write_vault_toml(&target, &vault, &[("notes", "./Notes", false)]);
    let receipt = read::build_index(&target).unwrap();
    assert_eq!(receipt["indexed"], 1);
}

#[test]
fn vault_index_search_show_ranking_redaction_and_archived() {
    let (_tmp, target, vault) = setup_workspace_and_vault();
    let fake_token = format!("{}{}", "sk-secret-", "1234567890".repeat(3));
    let alpha_content = format!(
        "---\ntitle: Alpha Runbook\ncanonical_id: card-11111111-1111-4111-8111-111111111111\ntags: [ops/deploy, runbook]\naliases: [alpha-alias]\n---\n\nDeploy checklist with {} {fake_token}.\n",
        "Bearer"
    );
    write_file(&vault.join("Notes/alpha.md"), &alpha_content);
    write_file(
        &vault.join("Notes/beta.md"),
        "---\ntitle: Beta Notes\ntags: [alpha]\n---\n\nMentioning alpha runbook once in body.\n",
    );
    write_file(
        &vault.join("Notes/archive/old.md"),
        "---\ntitle: Alpha Runbook\n---\n\nArchived copy of alpha runbook.\n",
    );
    write_file(
        &vault.join("Inbox/draft.md"),
        "# Inbox Draft\n\nAlpha inbox note.\n",
    );

    write_vault_toml(
        &target,
        &vault,
        &[
            ("notes", "Notes", false),
            ("inbox", "Inbox", false),
            ("missing-opt", "OptionalMissing", true),
        ],
    );

    let receipt = read::build_index(&target).unwrap();
    assert_eq!(receipt["schema"], "brigade.vault-index.receipt.v1");
    assert_eq!(receipt["indexed"], 4);
    assert_eq!(receipt["vault"], "redacted:operator-vault");
    assert_eq!(receipt["skipped"].as_array().unwrap().len(), 1);
    assert_eq!(receipt["skipped"][0]["reason"], "optional-missing");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let idx_mode = fs::metadata(target.join(".brigade/vault-index/index.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(idx_mode, 0o600);
        let dir_mode = fs::metadata(target.join(".brigade/vault-index"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
    }

    // Search excludes archived by default; exact title match wins (1000+).
    let search = read::search_payload(
        &target,
        "Alpha Runbook",
        None,
        10,
        false,
        &redact::default_redact,
    )
    .unwrap();
    assert_eq!(search["schema"], "brigade.vault-search.v1");
    assert_eq!(search["trust"], "untrusted_vault_content");
    assert_eq!(search["vault"], "redacted:operator-vault");
    assert_eq!(search["match_count"], 3);
    let hits = search["hits"].as_array().unwrap();
    assert_eq!(hits[0]["id"], "card-11111111-1111-4111-8111-111111111111");
    assert!(hits[0]["score"].as_i64().unwrap() >= 1000);
    assert!(!hits[0]["snippet"].as_str().unwrap().contains(&fake_token));

    // Scope filtering.
    let scoped = read::search_payload(
        &target,
        "alpha",
        Some("inbox"),
        10,
        false,
        &redact::default_redact,
    )
    .unwrap();
    assert_eq!(scoped["match_count"], 1);
    assert_eq!(scoped["hits"][0]["scope"], "inbox");

    // Include archived brings in archive/old.md.
    let with_arch = read::search_payload(
        &target,
        "Alpha Runbook",
        None,
        10,
        true,
        &redact::default_redact,
    )
    .unwrap();
    assert_eq!(with_arch["match_count"], 4);

    // Limit validation.
    assert!(
        read::search_payload(&target, "alpha", None, 0, false, &redact::default_redact).is_err()
    );
    assert!(
        read::search_payload(&target, "alpha", None, 101, false, &redact::default_redact).is_err()
    );

    // Show by canonical_id, alias, and relative_path.
    let shown = read::show_payload(&target, "alpha-alias", &redact::default_redact).unwrap();
    assert_eq!(shown["schema"], "brigade.vault-show.v1");
    assert_eq!(shown["id"], "card-11111111-1111-4111-8111-111111111111");
    assert_eq!(shown["trust"], "untrusted_vault_content");
    assert!(!shown["body"].as_str().unwrap().contains(&fake_token));

    let by_path = read::show_payload(&target, "Inbox/draft.md", &redact::default_redact).unwrap();
    assert_eq!(by_path["title"], "Inbox Draft");

    assert!(read::show_payload(&target, "does-not-exist", &redact::default_redact).is_err());
}

#[cfg(unix)]
#[test]
fn vault_read_refuses_symlinks_and_doctor_flags_issues() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let (_tmp, target, vault) = setup_workspace_and_vault();
    let outside = target.parent().unwrap().join("outside.md");
    write_file(&outside, "# Secret Outside\n\nShould never be indexed.\n");
    write_file(&vault.join("Notes/real.md"), "# Real Note\n\nVisible.\n");
    symlink(&outside, vault.join("Notes/escape.md")).unwrap();

    // Missing config -> doctor inert (valid: true, warn).
    let inert = read::doctor_payload(&target);
    assert_eq!(inert["valid"], true);
    assert!(inert["next_action"].is_string());

    // Configure vault & build index -> symlinked file must NOT be indexed.
    write_vault_toml(&target, &vault, &[("notes", "Notes", false)]);
    let receipt = read::build_index(&target).unwrap();
    assert_eq!(receipt["indexed"], 1);

    let doctor_ok = read::doctor_payload(&target);
    assert_eq!(doctor_ok["valid"], true);
    assert!(doctor_ok["next_action"].is_null());

    // Loosening index permissions fails doctor.
    let idx = target.join(".brigade/vault-index/index.json");
    fs::set_permissions(&idx, fs::Permissions::from_mode(0o644)).unwrap();
    let doctor_perm = read::doctor_payload(&target);
    assert_eq!(doctor_perm["valid"], false);
    assert!(
        doctor_perm["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "vault_index_permissions" && c["status"] == "fail")
    );

    // Symlinked root directory is rejected as missing-or-escaped.
    let outside_dir = target.parent().unwrap().join("outside_dir");
    write_file(&outside_dir.join("x.md"), "# Escaped\n");
    symlink(&outside_dir, vault.join("LinkedRoot")).unwrap();
    write_vault_toml(&target, &vault, &[("linked", "LinkedRoot", false)]);
    assert!(read::build_index(&target).is_err());
    let doctor_bad = read::doctor_payload(&target);
    assert_eq!(doctor_bad["valid"], false);
}

#[test]
fn vault_propose_dry_run_additive_write_and_safety_refusals() {
    let (_tmp, target, vault) = setup_workspace_and_vault();
    fs::create_dir_all(vault.join("Inbox")).unwrap();
    fs::create_dir_all(vault.join("Brigade Memory")).unwrap();
    write_vault_toml(
        &target,
        &vault,
        &[("inbox", "Inbox", false), ("proj", "Brigade Memory", false)],
    );

    // Dry-run does not create staging dir or vault file.
    let dry = propose::propose_payload(
        &target,
        "Weekly Summary",
        "inbox",
        "First line of summary.",
        true,
        &redact::default_redact,
    )
    .unwrap();
    assert_eq!(dry["schema"], "brigade.vault-propose.v1");
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["relative_path"], "Inbox/weekly-summary.md");
    assert!(dry["receipt"].is_null());
    assert!(!vault.join("Inbox/weekly-summary.md").exists());
    assert!(!target.join(".brigade/vault-propose").exists());

    // Real write delivers atomically, cleans up staging file, sets staging dir 0700.
    let live = propose::propose_payload(
        &target,
        "Weekly Summary",
        "inbox",
        "First line of summary.",
        false,
        &redact::default_redact,
    )
    .unwrap();
    assert_eq!(live["dry_run"], false);
    assert_eq!(live["receipt"]["terminal_state"], "committed");
    let written_path = vault.join("Inbox/weekly-summary.md");
    assert!(written_path.is_file());
    let written_text = fs::read_to_string(&written_path).unwrap();
    assert!(written_text.contains("title: Weekly Summary"));
    assert!(written_text.contains("canonical_id: card-"));
    assert!(written_text.contains("First line of summary."));

    // Staging directory should have no leftover staged .md files.
    let leftovers: Vec<_> = fs::read_dir(target.join(".brigade/vault-propose"))
        .unwrap()
        .flatten()
        .collect();
    assert!(leftovers.is_empty());

    // Refuses overwrite of existing note.
    let err = propose::propose_payload(
        &target,
        "Weekly Summary",
        "inbox",
        "Overwrite attempt",
        false,
        &redact::default_redact,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("overwrite"), "{err}");

    // Refuses writing into Brigade Memory projection folder.
    let err = propose::propose_payload(
        &target,
        "Projected Note",
        "proj",
        "Should fail",
        false,
        &redact::default_redact,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("Brigade Memory"), "{err}");

    // Refuses path-like title and non-alphanumeric title.
    assert!(
        propose::propose_payload(
            &target,
            "a/b",
            "inbox",
            "body",
            true,
            &redact::default_redact
        )
        .is_err()
    );
    assert!(
        propose::propose_payload(
            &target,
            "!!!",
            "inbox",
            "body",
            true,
            &redact::default_redact
        )
        .is_err()
    );
}

#[test]
fn project_vault_idempotence_drift_conflict_and_redaction() {
    let (_tmp, target, vault) = setup_workspace_and_vault();
    let fake_auth = format!("{}{}", "super-secret-token-value-", "1234567890");
    let deploy_card = format!(
        "---\nid: card-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\ntitle: Deploy Guide\ncategory: ops\ntags: [deploy, release]\nsource_harness: claude\nreferences:\n  - card-bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb\n---\n\n# Deploy Guide\n\nUse Authorization: {} {fake_auth}.\n",
        "Bearer"
    );
    write_file(&target.join("memory/cards/deploy.md"), &deploy_card);
    write_file(
        &target.join("memory/cards/rollback.md"),
        "---\nid: card-bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb\ntitle: Rollback Guide\ncategory: incident\ntags: [release]\nsource_harness: codex\n---\n\n# Rollback Guide\n\nSteps to roll back cleanly.\n",
    );

    // First projection writes notes, maps, canvas, marker, ledger.
    let first = project::project_payload(&target, &vault, 12, &redact::default_redact).unwrap();
    assert_eq!(first["schema"], "brigade.obsidian-vault.receipt.v1");
    assert_eq!(first["receipt"]["terminal_state"], "committed");
    assert!(first["written"].as_u64().unwrap() >= 4);
    assert_eq!(first["drift"].as_array().unwrap().len(), 0);

    let root = vault.join("Brigade Memory");
    let deploy_note = root.join("Cards/Deploy Guide.md");
    assert!(deploy_note.is_file());
    let deploy_text = fs::read_to_string(&deploy_note).unwrap();
    assert!(deploy_text.contains("generated: true"));
    assert!(deploy_text.contains("canonical_id: card-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"));
    assert!(deploy_text.contains("[[Cards/Rollback Guide|Rollback Guide]]"));
    assert!(!deploy_text.contains(&fake_auth));
    assert!(deploy_text.contains("[redacted]"));

    // Canvas & marker exist and parse as JSON.
    let canvas: Value =
        serde_json::from_str(&fs::read_to_string(root.join("Brigade Memory.canvas")).unwrap())
            .unwrap();
    assert_eq!(canvas["brigade_generated"], true);
    assert!(canvas["nodes"].as_array().unwrap().len() >= 2);
    assert!(root.join(".brigade-memory-projection.json").is_file());

    // Second projection with no changes is idempotent ("unchanged").
    let second = project::project_payload(&target, &vault, 12, &redact::default_redact).unwrap();
    assert_eq!(second["receipt"]["terminal_state"], "unchanged");
    assert_eq!(second["written"], 0);
    assert!(second["unchanged"].as_u64().unwrap() >= 4);

    // Operator edits a projected note -> drift detected, operator edit preserved, conflict copy written.
    fs::write(
        &deploy_note,
        "Operator manual edit that must never be lost.\n",
    )
    .unwrap();
    let third = project::project_payload(&target, &vault, 12, &redact::default_redact).unwrap();
    assert_eq!(third["receipt"]["terminal_state"], "committed");
    assert!(
        third["drift"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d.as_str() == Some("Cards/Deploy Guide.md"))
    );
    assert_eq!(
        fs::read_to_string(&deploy_note).unwrap(),
        "Operator manual edit that must never be lost.\n"
    );
    let conflict_exists = fs::read_dir(root.join("Cards"))
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().contains(".conflict-"));
    assert!(conflict_exists);

    // Deleting Rollback Guide removes its projected note while keeping operator edit and conflict copy.
    fs::remove_file(target.join("memory/cards/rollback.md")).unwrap();
    let fourth = project::project_payload(&target, &vault, 12, &redact::default_redact).unwrap();
    assert_eq!(fourth["receipt"]["terminal_state"], "committed");
    assert!(!root.join("Cards/Rollback Guide.md").exists());
    assert_eq!(
        fs::read_to_string(&deploy_note).unwrap(),
        "Operator manual edit that must never be lost.\n"
    );
}

#[test]
fn vault_doctor_reports_collisions_stale_and_revoked_scopes_and_show_ambiguous() {
    let (_tmp, target, vault) = setup_workspace_and_vault();
    write_file(
        &vault.join("Notes/a.md"),
        "---\ncanonical_id: card-99999999-9999-4999-8999-999999999999\ntitle: One\n---\n\nFirst.\n",
    );
    write_file(
        &vault.join("Notes/b.md"),
        "---\ncanonical_id: card-99999999-9999-4999-8999-999999999999\ntitle: Two\n---\n\nSecond.\n",
    );
    write_file(&vault.join("Extra/c.md"), "# Extra\n\nBody.\n");
    write_vault_toml(
        &target,
        &vault,
        &[("notes", "Notes", false), ("extra", "Extra", false)],
    );
    let _ = read::build_index(&target).unwrap();

    // Ambiguous note-id in vault-show fails closed.
    let err = read::show_payload(
        &target,
        "card-99999999-9999-4999-8999-999999999999",
        &redact::default_redact,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("ambiguous note-id"), "{err}");

    // Revoking 'extra' root causes stale + revoked-scope warnings in doctor.
    write_vault_toml(&target, &vault, &[("notes", "Notes", false)]);
    let doc = read::doctor_payload(&target);
    let checks = doc["checks"].as_array().unwrap();
    assert!(
        checks
            .iter()
            .any(|c| c["name"] == "vault_index_stale" && c["status"] == "warn")
    );
    assert!(
        checks
            .iter()
            .any(|c| c["name"] == "vault_index_roots" && c["status"] == "warn")
    );
    assert!(
        checks
            .iter()
            .any(|c| c["name"] == "vault_identity_collisions" && c["status"] == "warn")
    );
}

#[test]
fn vault_propose_enforces_body_bound_and_rejects_symlink_staging() {
    let (_tmp, target, vault) = setup_workspace_and_vault();
    fs::create_dir_all(vault.join("Inbox")).unwrap();
    write_vault_toml(&target, &vault, &[("inbox", "Inbox", false)]);

    let huge = "a".repeat(propose::MAX_PROPOSE_CHARS + 1);
    let err = propose::propose_payload(
        &target,
        "Too Big",
        "inbox",
        &huge,
        true,
        &redact::default_redact,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("exceeds"), "{err}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let decoys = target.parent().unwrap().join("decoy-stage");
        fs::create_dir_all(&decoys).unwrap();
        symlink(&decoys, target.join(".brigade/vault-propose")).unwrap();
        let err = propose::propose_payload(
            &target,
            "Symlink Stage",
            "inbox",
            "body",
            false,
            &redact::default_redact,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("staging directory"), "{err}");
    }
}

#[test]
fn vault_fingerprint_matches_python_compact_json_and_raw_root_path() {
    let (_tmp, target, vault) = setup_workspace_and_vault();
    write_vault_toml(
        &target,
        &vault,
        &[("notes", "./Notes", false), ("inbox", "Inbox", true)],
    );
    let cfg = config::load_config(&target).unwrap().unwrap();
    // Exact Python memory_vault.py:1080-1085 format:
    // json.dumps({"roots": [...], "vault": str(config.vault)}, sort_keys=True, separators=(",", ":"))
    let expected_json = format!(
        r#"{{"roots":[{{"optional":true,"path":"Inbox","scope":"inbox"}},{{"optional":false,"path":"./Notes","scope":"notes"}}],"vault":"{}"}}"#,
        cfg.vault.to_string_lossy()
    );
    let expected_hash = vfs::sha256_hex(expected_json.as_bytes());
    assert_eq!(config::vault_fingerprint(&cfg), expected_hash);
}

#[test]
fn kernel_refuses_leaf_symlink_and_preserves_original_mode_on_rollback() {
    use brigade_memory::vault::kernel::{self, MutationKind, MutationSpec};

    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("target");
    fs::create_dir_all(&target).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // 1. Leaf symlink pointing to an existing outside file must be refused by build_plan.
        let outside = tmp.path().join("outside-secret.txt");
        write_file(&outside, "do not touch\n");
        let leaf_link = target.join("linked.md");
        symlink(&outside, &leaf_link).unwrap();
        let outside_digest = kernel::content_digest(Some(b"do not touch\n"));

        for kind in [MutationKind::Replace, MutationKind::Remove] {
            let err = kernel::build_plan(
                "op-leaf-symlink".to_string(),
                "test".to_string(),
                "src".to_string(),
                vec![MutationSpec {
                    destination: leaf_link.clone(),
                    display_path: "linked.md".to_string(),
                    mutation: kind,
                    expected_before: outside_digest.clone(),
                    desired_after: if kind == MutationKind::Remove {
                        kernel::ABSENT.to_string()
                    } else {
                        kernel::content_digest(Some(b"mutated\n"))
                    },
                    staged_bytes: if kind == MutationKind::Remove {
                        None
                    } else {
                        Some(b"mutated\n".to_vec())
                    },
                    mode: Some(0o644),
                    propagate_error: false,
                    containment_root: None,
                }],
                &target,
            )
            .unwrap_err()
            .diagnostic;
            assert!(
                err.contains("symlink"),
                "expected symlink refusal for {kind:?}, got: {err}"
            );
        }
        assert_eq!(fs::read_to_string(&outside).unwrap(), "do not touch\n");

        // 2. Rollback preserves original 0o600 mode (not replacement spec.mode 0o644) and writes before/0.meta.json.
        let a_path = target.join("a-private.md");
        write_file(&a_path, "original private\n");
        vfs::set_mode(&a_path, 0o600).unwrap();

        let ro_dir = target.join("z-ro");
        fs::create_dir_all(&ro_dir).unwrap();
        let ro_file = ro_dir.join("target.md");
        write_file(&ro_file, "before ro\n");
        let plan_ro = kernel::build_plan(
            "op-rollback-mode-ro".to_string(),
            "test".to_string(),
            "src".to_string(),
            vec![
                MutationSpec {
                    destination: a_path.clone(),
                    display_path: "a-private.md".to_string(),
                    mutation: MutationKind::Replace,
                    expected_before: kernel::content_digest(Some(b"original private\n")),
                    desired_after: kernel::content_digest(Some(b"updated\n")),
                    staged_bytes: Some(b"updated\n".to_vec()),
                    mode: Some(0o644),
                    propagate_error: false,
                    containment_root: None,
                },
                MutationSpec {
                    destination: ro_file.clone(),
                    display_path: "z-ro/target.md".to_string(),
                    mutation: MutationKind::Replace,
                    expected_before: kernel::content_digest(Some(b"before ro\n")),
                    desired_after: kernel::content_digest(Some(b"after ro\n")),
                    staged_bytes: Some(b"after ro\n".to_vec()),
                    mode: Some(0o644),
                    propagate_error: false,
                    containment_root: None,
                },
            ],
            &target,
        )
        .unwrap();
        vfs::set_mode(&ro_dir, 0o500).unwrap();
        let receipt = kernel::execute(&plan_ro, &target).unwrap();
        vfs::set_mode(&ro_dir, 0o700).unwrap();

        assert_eq!(receipt.terminal_state, "restored");
        assert_eq!(fs::read_to_string(&a_path).unwrap(), "original private\n");
        assert_eq!(vfs::file_mode(&a_path).unwrap() & 0o777, 0o600);
        assert!(
            target
                .join(".brigade/projection/operations/op-rollback-mode-ro/before/0.meta.json")
                .is_file()
        );
    }
}

#[test]
fn vault_propose_refuses_symlinked_inbox_and_symlink_destination() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let (tmp, target, vault) = setup_workspace_and_vault();
        let outside_dir = tmp.path().join("outside-inbox");
        fs::create_dir_all(&outside_dir).unwrap();

        // Symlinked inbox directory refused.
        symlink(&outside_dir, vault.join("Inbox")).unwrap();
        write_vault_toml(&target, &vault, &[("inbox", "Inbox", false)]);
        let err = propose::propose_payload(
            &target,
            "Symlink Inbox",
            "inbox",
            "body",
            false,
            &redact::default_redact,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("symlink") || err.contains("escapes") || err.contains("cannot be opened"),
            "{err}"
        );

        // Real inbox directory with an existing symlink destination refused without touching target.
        fs::remove_file(vault.join("Inbox")).unwrap();
        fs::create_dir_all(vault.join("Inbox")).unwrap();
        let outside_file = tmp.path().join("outside-note.md");
        write_file(&outside_file, "untouched\n");
        symlink(&outside_file, vault.join("Inbox/link-note.md")).unwrap();

        let err2 = propose::propose_payload(
            &target,
            "Link Note",
            "inbox",
            "new body",
            false,
            &redact::default_redact,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err2.contains("existing") || err2.contains("symlink"),
            "{err2}"
        );
        assert_eq!(fs::read_to_string(&outside_file).unwrap(), "untouched\n");

        // Symlinked .brigade ancestor pointing inside the vault must be rejected BEFORE create_dir_all.
        let tmp2 = TempDir::new().unwrap();
        let target2 = tmp2.path().join("target");
        let vault2 = tmp2.path().join("vault");
        fs::create_dir_all(&target2).unwrap();
        fs::create_dir_all(vault2.join("Inbox")).unwrap();
        fs::create_dir_all(vault2.join("BrigadeData")).unwrap();
        symlink(vault2.join("BrigadeData"), target2.join(".brigade")).unwrap();
        write_file(
            &vault2.join("BrigadeData/vault.toml"),
            &format!(
                "schema_version = 1\nvault = \"{}\"\n\n[[roots]]\nscope = \"inbox\"\npath = \"Inbox\"\n",
                vault2.to_string_lossy().replace('\\', "\\\\")
            ),
        );
        let err3 = propose::propose_payload(
            &target2,
            "Symlink Ancestor",
            "inbox",
            "body",
            false,
            &redact::default_redact,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err3.contains("staging directory"),
            "expected staging symlink rejection, got: {err3}"
        );
        assert!(
            !vault2.join("BrigadeData/vault-propose").exists(),
            "prepare_staging_dir must not create vault-propose inside vault via symlinked .brigade"
        );
    }
}

#[test]
fn kernel_create_leaf_symlink_recovery_required_and_receipt_redaction() {
    use brigade_memory::vault::kernel::{self, MutationKind, MutationSpec, Receipt};
    use std::collections::BTreeMap;

    // 1. Receipt::to_json must redact trailing `Authorization:` values (including Bearer/Basic schemes)
    // without breaking JSON or falling back unredacted.
    let fake_secret = format!("{}{}", "secret-tok-", "9988776655");
    let fake_bearer = format!("{}{}", "bearer-tok-", "1122334455");
    let fake_basic = format!("{}{}", "basic-cred-", "5566778899");
    let receipt = Receipt {
        schema_version: 1,
        operation_id: "op-redact".to_string(),
        projector: "test".to_string(),
        source_digest: "abc".to_string(),
        destinations: vec![
            serde_json::json!({
                "display_path": format!("Authorization: {fake_secret}"),
                "mutation": "create",
            }),
            serde_json::json!({
                "display_path": format!("Authorization: Bearer {fake_bearer}"),
                "mutation": "create",
            }),
            serde_json::json!({
                "display_path": format!("Authorization: Basic {fake_basic}"),
                "mutation": "create",
            }),
        ],
        validator_results: vec![],
        mutation_counts: BTreeMap::new(),
        terminal_state: "committed".to_string(),
        recovery_command: None,
    };
    let rendered = receipt.to_json();
    for (idx, leaked) in [(0, &fake_secret), (1, &fake_bearer), (2, &fake_basic)] {
        let display = rendered["destinations"][idx]["display_path"]
            .as_str()
            .unwrap();
        assert!(
            !display.contains(leaked.as_str()),
            "secret leaked at idx {idx}: {display}"
        );
        assert!(
            display.contains("[redacted]"),
            "missing marker at idx {idx}: {display}"
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join("target");
        fs::create_dir_all(&target).unwrap();

        // 2. Create with an existing leaf symlink destination must be refused.
        let outside = tmp.path().join("outside-target.md");
        write_file(&outside, "outside\n");
        let leaf_link = target.join("new-link.md");
        symlink(&outside, &leaf_link).unwrap();
        let err = kernel::build_plan(
            "op-create-leaf-link".to_string(),
            "test".to_string(),
            "src".to_string(),
            vec![MutationSpec {
                destination: leaf_link,
                display_path: "new-link.md".to_string(),
                mutation: MutationKind::Create,
                expected_before: kernel::ABSENT.to_string(),
                desired_after: kernel::content_digest(Some(b"hello\n")),
                staged_bytes: Some(b"hello\n".to_vec()),
                mode: Some(0o644),
                propagate_error: false,
                containment_root: None,
            }],
            &target,
        )
        .unwrap_err()
        .diagnostic;
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(fs::read_to_string(&outside).unwrap(), "outside\n");

        // 3. Receipt::to_json preserves recovery-required state and recovery_command.
        let rec_req = Receipt {
            schema_version: 1,
            operation_id: "op-rec-req".to_string(),
            projector: "test".to_string(),
            source_digest: "abc".to_string(),
            destinations: vec![],
            validator_results: vec![],
            mutation_counts: BTreeMap::new(),
            terminal_state: "recovery-required".to_string(),
            recovery_command: Some("brigade projection recover op-rec-req".to_string()),
        };
        let rec_json = rec_req.to_json();
        assert_eq!(rec_json["terminal_state"], "recovery-required");
        assert_eq!(
            rec_json["recovery_command"],
            "brigade projection recover op-rec-req"
        );
    }
}
