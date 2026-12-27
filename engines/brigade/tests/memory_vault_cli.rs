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
    write_file(
        &vault.join("Notes/ops.md"),
        "---\ntitle: Operations Guide\ncanonical_id: card-12345678-1234-4123-8123-123456789abc\ntags: [ops]\n---\n\nAlways check health with ghp_1234567890abcdef1234567890abcdef1234.\n",
    );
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
    assert!(!snippet.contains("ghp_1234567890abcdef1234567890abcdef1234"));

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
    assert!(
        !show["body"]
            .as_str()
            .unwrap()
            .contains("ghp_1234567890abcdef")
    );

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

    // Passing both --body and --body-file rejected with exit 2.
    let conflict = run_cli(
        &home,
        &[
            "memory",
            "vault-propose",
            "Conflict Test",
            "-t",
            target.to_str().unwrap(),
            "--scope",
            "inbox",
            "--body",
            "inline",
            "--body-file",
            "-",
        ],
        Some("stdin"),
    );
    assert_eq!(conflict.status.code(), Some(2));

    // --body-file - reads stdin and writes proposal.
    let out = run_cli(
        &home,
        &[
            "memory",
            "vault-propose",
            "Stdin Note",
            "-t",
            target.to_str().unwrap(),
            "--scope",
            "inbox",
            "--body-file",
            "-",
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

    // --body-file <path> with --dry-run text output.
    let body_path = tmp.path().join("body.md");
    write_file(&body_path, "From file body.\n");
    let dry = run_cli(
        &home,
        &[
            "memory",
            "vault-propose",
            "File Note",
            "-t",
            target.to_str().unwrap(),
            "--scope",
            "inbox",
            "--body-file",
            body_path.to_str().unwrap(),
            "--dry-run",
        ],
        None,
    );
    assert_eq!(dry.status.code(), Some(0));
    let txt = String::from_utf8_lossy(&dry.stdout);
    assert!(txt.contains("memory vault-propose dry-run: Inbox/file-note.md"));
    assert!(txt.contains("From file body."));
    assert!(!vault.join("Inbox/file-note.md").exists());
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
