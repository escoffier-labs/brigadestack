//! End-to-end CLI tests for `brigade memory` M5b vault commands:
//! `project-vault`, `vault-index`, `vault-search`, `vault-show`,
//! `vault-doctor`, and `vault-propose`.

use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

fn brigade_bin() -> &'static str {
    env!("CARGO_BIN_EXE_brigade")
}

fn run_cli(tmp_home: &Path, args: &[&str], stdin_data: Option<&str>) -> Output {
    let xdg_config = tmp_home.join(".config");
    let xdg_data = tmp_home.join(".local/share");
    let xdg_cache = tmp_home.join(".cache");
    let _ = fs::create_dir_all(&xdg_config);
    let _ = fs::create_dir_all(&xdg_data);
    let _ = fs::create_dir_all(&xdg_cache);

    let mut cmd = Command::new(brigade_bin());
    cmd.args(args)
        .env("HOME", tmp_home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_DATA_HOME", &xdg_data)
        .env("XDG_CACHE_HOME", &xdg_cache)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(input) = stdin_data {
        cmd.stdin(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn brigade");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().expect("wait brigade")
    } else {
        cmd.stdin(Stdio::null());
        cmd.output().expect("run brigade")
    }
}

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

#[test]
fn cli_vault_index_search_show_doctor_text_and_json() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let target = tmp.path().join("target");
    let vault = tmp.path().join("vault");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&target).unwrap();
    fs::create_dir_all(&vault).unwrap();

    // Doctor before config: exit 0, valid: true, warning.
    let out = run_cli(
        &home,
        &[
            "memory",
            "vault-doctor",
            "-t",
            target.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(out.status.code(), Some(0));
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["schema"], "brigade.vault-doctor.v1");
    assert_eq!(doc["valid"], true);

    // Populate vault and configure.
    let fake_gh_token = format!("{}{}1234", "ghp_", "1234567890abcdef".repeat(2));
    let ops_note = format!(
        "---\ntitle: Operations Guide\ncanonical_id: card-12345678-1234-4123-8123-123456789abc\ntags: [ops]\n---\n\nAlways check health with {fake_gh_token}.\n"
    );
    write_file(&vault.join("Notes/ops.md"), &ops_note);
    write_vault_toml(&target, &vault, &[("notes", "Notes", false)]);

    // vault-index --json & text
    let out = run_cli(
        &home,
        &[
            "memory",
            "vault-index",
            "-t",
            target.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(out.status.code(), Some(0));
    let idx: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(idx["schema"], "brigade.vault-index.receipt.v1");
    assert_eq!(idx["indexed"], 1);

    let out_txt = run_cli(
        &home,
        &["memory", "vault-index", "-t", target.to_str().unwrap()],
        None,
    );
    assert_eq!(out_txt.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out_txt.stdout).contains("memory vault-index: indexed=1"));

    // vault-search --json & text (verifies brigade-guard redaction)
    let out = run_cli(
        &home,
        &[
            "memory",
            "vault-search",
            "Operations Guide",
            "-t",
            target.to_str().unwrap(),
            "--scope",
            "notes",
            "--limit",
            "5",
            "--json",
        ],
        None,
    );
    assert_eq!(out.status.code(), Some(0));
    let search: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(search["schema"], "brigade.vault-search.v1");
    assert_eq!(search["match_count"], 1);
    assert_eq!(search["trust"], "untrusted_vault_content");
    let snippet = search["hits"][0]["snippet"].as_str().unwrap();
    assert!(!snippet.contains(&fake_gh_token));

    let out_txt = run_cli(
        &home,
        &[
            "memory",
            "vault-search",
            "Operations Guide",
            "-t",
            target.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(out_txt.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&out_txt.stdout)
            .contains("memory vault-search: Operations Guide (1 hit(s))")
    );

    // vault-show --json & text
    let out = run_cli(
        &home,
        &[
            "memory",
            "vault-show",
            "card-12345678-1234-4123-8123-123456789abc",
            "-t",
            target.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(out.status.code(), Some(0));
    let show: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(show["schema"], "brigade.vault-show.v1");
    assert!(!show["body"].as_str().unwrap().contains(&fake_gh_token));

    let out_txt = run_cli(
        &home,
        &[
            "memory",
            "vault-show",
            "Notes/ops.md",
            "-t",
            target.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(out_txt.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out_txt.stdout).contains("memory vault-show:"));

    // vault-doctor fails with exit 1 on bad config.
    write_file(
        &target.join(".brigade/vault.toml"),
        "schema_version = 99\nvault = \"/tmp\"\n",
    );
    let bad_doc = run_cli(
        &home,
        &[
            "memory",
            "vault-doctor",
            "-t",
            target.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(bad_doc.status.code(), Some(1));
    let bad_json: Value = serde_json::from_slice(&bad_doc.stdout).unwrap();
    assert_eq!(bad_json["valid"], false);
}

#[test]
fn cli_vault_flag_rejection_and_propose_stdin_and_body_file() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let target = tmp.path().join("target");
    let vault = tmp.path().join("vault");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&target).unwrap();
    fs::create_dir_all(vault.join("Inbox")).unwrap();
    write_vault_toml(&target, &vault, &[("inbox", "Inbox", false)]);

    // Read/propose commands must reject --vault with exit 2.
    for cmd_args in [
        vec!["memory", "vault-index", "--vault", vault.to_str().unwrap()],
        vec![
            "memory",
            "vault-search",
            "q",
            "--vault",
            vault.to_str().unwrap(),
        ],
        vec![
            "memory",
            "vault-show",
            "id",
            "--vault",
            vault.to_str().unwrap(),
        ],
        vec!["memory", "vault-doctor", "--vault", vault.to_str().unwrap()],
        vec![
            "memory",
            "vault-propose",
            "--title",
            "Title",
            "--scope",
            "inbox",
            "--vault",
            vault.to_str().unwrap(),
        ],
    ] {
        let out = run_cli(&home, &cmd_args, None);
        assert_eq!(out.status.code(), Some(2), "args={cmd_args:?}");
    }

    // Invalid --limit rejected with exit 2.
    let bad_limit = run_cli(
        &home,
        &[
            "memory",
            "vault-search",
            "test",
            "-t",
            target.to_str().unwrap(),
            "--limit",
            "0",
        ],
        None,
    );
    assert_eq!(bad_limit.status.code(), Some(2));

    // --title + piped stdin writes proposal.
    let out = run_cli(
        &home,
        &[
            "memory",
            "vault-propose",
            "--title",
            "Stdin Note",
            "-t",
            target.to_str().unwrap(),
            "--scope",
            "inbox",
            "--json",
        ],
        Some("Body from stdin.\n"),
    );
    assert_eq!(out.status.code(), Some(0));
    let payload: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(payload["schema"], "brigade.vault-propose.v1");
    assert_eq!(payload["receipt"]["terminal_state"], "committed");
    assert!(
        fs::read_to_string(vault.join("Inbox/stdin-note.md"))
            .unwrap()
            .contains("Body from stdin.")
    );

    // --dry-run text output with piped stdin does not write to vault.
    let dry = run_cli(
        &home,
        &[
            "memory",
            "vault-propose",
            "--title",
            "Dry Note",
            "-t",
            target.to_str().unwrap(),
            "--scope",
            "inbox",
            "--dry-run",
        ],
        Some("Dry run body.\n"),
    );
    assert_eq!(dry.status.code(), Some(0));
    let txt = String::from_utf8_lossy(&dry.stdout);
    assert!(txt.contains("memory vault-propose dry-run: Inbox/dry-note.md"));
    assert!(txt.contains("Dry run body."));
    assert!(!vault.join("Inbox/dry-note.md").exists());
}

#[test]
fn cli_project_vault_end_to_end_and_validation() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let target = tmp.path().join("target");
    let vault = tmp.path().join("vault");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&target).unwrap();
    fs::create_dir_all(&vault).unwrap();

    write_file(
        &target.join("memory/cards/one.md"),
        "---\nid: card-11111111-2222-4333-8444-555555555555\ntitle: Card One\ncategory: design\ntags: [rust]\n---\n\n# Card One\n\nProjected body.\n",
    );

    let out = run_cli(
        &home,
        &[
            "memory",
            "project-vault",
            "-t",
            target.to_str().unwrap(),
            "--vault",
            vault.to_str().unwrap(),
            "--max-related",
            "6",
            "--json",
        ],
        None,
    );
    assert_eq!(out.status.code(), Some(0));
    let payload: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(payload["schema"], "brigade.obsidian-vault.receipt.v1");
    assert_eq!(payload["receipt"]["terminal_state"], "committed");
    assert!(vault.join("Brigade Memory/Cards/Card One.md").is_file());

    // Text mode on idempotent second run.
    let second = run_cli(
        &home,
        &[
            "memory",
            "project-vault",
            "-t",
            target.to_str().unwrap(),
            "--vault",
            vault.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(second.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&second.stdout).contains("memory vault projection: written=0"));

    // Invalid --max-related 0 exits 2.
    let bad = run_cli(
        &home,
        &[
            "memory",
            "project-vault",
            "-t",
            target.to_str().unwrap(),
            "--vault",
            vault.to_str().unwrap(),
            "--max-related",
            "0",
        ],
        None,
    );
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn cli_vault_show_redacts_secret_after_multibyte_utf8_prefix() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let target = tmp.path().join("target");
    let vault = tmp.path().join("vault");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&target).unwrap();
    fs::create_dir_all(vault.join("Notes")).unwrap();

    // Runtime-constructed fake GitHub token preceded by multi-byte UTF-8 characters.
    let fake_gh_token = format!("{}{}9876", "ghp_", "abcdef1234567890".repeat(2));
    let prefix = "Café 日本語 — secret follows: ";
    write_file(
        &vault.join("Notes/utf8-secret.md"),
        &format!("# UTF-8 Secret\n\n{prefix}{fake_gh_token} end.\n"),
    );
    write_vault_toml(&target, &vault, &[("notes", "Notes", false)]);

    let idx = run_cli(
        &home,
        &["memory", "vault-index", "-t", target.to_str().unwrap()],
        None,
    );
    assert_eq!(idx.status.code(), Some(0));

    let show = run_cli(
        &home,
        &[
            "memory",
            "vault-show",
            "Notes/utf8-secret.md",
            "-t",
            target.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(show.status.code(), Some(0));
    let payload: Value = serde_json::from_slice(&show.stdout).unwrap();
    let body = payload["body"].as_str().unwrap();
    assert!(!body.contains(&fake_gh_token), "token leaked: {body}");
    assert!(body.contains(prefix), "UTF-8 prefix corrupted: {body}");
    assert!(body.contains(" end."), "suffix corrupted: {body}");
}

#[test]
fn cli_vault_show_records_projected_card_reads_in_signed_ledger() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let target = tmp.path().join("target");
    let vault = tmp.path().join("vault");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&target).unwrap();
    fs::create_dir_all(&vault).unwrap();

    // Provision owner-only workspace signing key.
    let key_path = target.join(".brigade/receipt-signing-key");
    write_file(&key_path, &format!("{}\n", "c3d4".repeat(16)));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let card_uuid = "card-22222222-3333-4444-8555-666666666666";
    write_file(
        &target.join("memory/cards/gamma.md"),
        &format!(
            "---\nid: {card_uuid}\ntitle: Gamma Runbook\ntags: [runbook]\n---\n\nCheck disk pressure.\n"
        ),
    );

    // Project card into vault and add an ordinary note outside Brigade Memory/.
    let proj = run_cli(
        &home,
        &[
            "memory",
            "project-vault",
            "-t",
            target.to_str().unwrap(),
            "--vault",
            vault.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(proj.status.code(), Some(0));

    write_file(
        &vault.join("Notes/plain.md"),
        "---\ntitle: Plain Note\n---\n\nJust a note.\n",
    );
    write_vault_toml(
        &target,
        &vault,
        &[
            ("memory", "Brigade Memory", false),
            ("notes", "Notes", false),
        ],
    );

    let idx = run_cli(
        &home,
        &["memory", "vault-index", "-t", target.to_str().unwrap()],
        None,
    );
    assert_eq!(idx.status.code(), Some(0));

    // Showing an ordinary note must not create card-reads.json.
    let ordinary = run_cli(
        &home,
        &[
            "memory",
            "vault-show",
            "Notes/plain.md",
            "-t",
            target.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(ordinary.status.code(), Some(0));
    let ledger_path = target.join(".brigade/memory/card-reads.json");
    assert!(!ledger_path.exists());

    // Showing the projected canonical card must create a signed card-reads.json.
    let show = run_cli(
        &home,
        &[
            "memory",
            "vault-show",
            card_uuid,
            "-t",
            target.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(show.status.code(), Some(0));
    assert!(ledger_path.is_file());
    let doc: Value = serde_json::from_slice(&fs::read(&ledger_path).unwrap()).unwrap();
    assert_eq!(doc["mac"].as_str().map(str::len), Some(64));
    assert!(doc["last_read"].get("memory/cards/gamma.md").is_some());
    assert!(doc["last_read"].get(card_uuid).is_some());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&ledger_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
