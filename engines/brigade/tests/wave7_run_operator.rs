use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::{Value, json};
use tempfile::TempDir;

fn brigade_bin() -> &'static str {
    env!("CARGO_BIN_EXE_brigade")
}

fn run_brigade(home: &Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(brigade_bin());
    cmd.args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("CURSOR_API_KEY")
        .env_remove("CURSOR_CLOUD_API_KEY")
        .env_remove("CURSOR_API_BASE")
        .env_remove("DEVIN_API_KEY")
        .env_remove("DEVIN_ORG_ID")
        .env_remove("DEVIN_API_BASE")
        .env_remove("BRIGADE_FLEET_HUB_URL")
        .env_remove("BRIGADE_FLEET_TOKEN")
        .env_remove("BRIGADE_FLEET_NODE_TOKEN")
        .env_remove("BRIGADE_HOME")
        .env_remove("BRIGADE_ATTESTATION_KEY_FILE");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn brigade")
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

fn parse_json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON ({e}):\nstdout:\n{}\nstderr:\n{}",
            stdout_str(out),
            stderr_str(out)
        )
    })
}

fn init_workspace(home: &Path, target: &Path) {
    let out = run_brigade(
        home,
        &[
            "init",
            "--target",
            target.to_str().unwrap(),
            "--harnesses",
            "claude,codex,cursor",
        ],
        &[],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "init failed: {}",
        stderr_str(&out)
    );
}

#[test]
fn operator_sync_tools_dry_run_apply_conflict_and_force() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    init_workspace(home.path(), target.path());
    let t = target.path().to_str().unwrap();

    // Dry run plans defaults and projections without writing .brigade/tools.toml.
    let dry = run_brigade(
        home.path(),
        &[
            "operator",
            "sync-tools",
            "--target",
            t,
            "--dry-run",
            "--json",
        ],
        &[],
    );
    let dry_doc = parse_json(&dry);
    assert_eq!(dry_doc["defaults"]["valid"], json!(true));
    assert!(!target.path().join(".brigade/tools.toml").exists());

    // Apply writes catalog, default source files, and projections.
    let apply = run_brigade(
        home.path(),
        &["operator", "sync-tools", "--target", t, "--json"],
        &[],
    );
    assert_eq!(
        apply.status.code(),
        Some(0),
        "stdout={}",
        stdout_str(&apply)
    );
    let apply_doc = parse_json(&apply);
    assert_eq!(apply_doc["status"], json!("ok"));
    let tools_toml = target.path().join(".brigade/tools.toml");
    assert!(tools_toml.is_file());
    let tools_raw = fs::read_to_string(&tools_toml).unwrap();
    assert!(
        tools_raw.contains("[[tool]]"),
        "Python-compatible [[tool]] schema required:\n{tools_raw}"
    );
    assert!(
        !tools_raw.contains("[[tools]]"),
        "must not write legacy [[tools]] schema:\n{tools_raw}"
    );
    let parsed_tools: toml::Value = toml::from_str(&tools_raw).unwrap();
    assert!(
        parsed_tools
            .get("tool")
            .and_then(toml::Value::as_array)
            .is_some()
    );
    assert!(target.path().join("tools/simplify.md").is_file());
    assert!(target.path().join(".claude/commands/simplify.md").is_file());

    // Re-running is idempotent (unchanged).
    let again = run_brigade(
        home.path(),
        &["operator", "sync-tools", "--target", t, "--json"],
        &[],
    );
    assert_eq!(again.status.code(), Some(0));
    let again_doc = parse_json(&again);
    assert_eq!(again_doc["apply"]["applied_count"], json!(0));
    assert_eq!(again_doc["apply"]["conflict_count"], json!(0));

    // Hand-editing a managed projection causes a fail-closed conflict (exit 1).
    let proj = target.path().join(".claude/commands/simplify.md");
    let mut raw = fs::read_to_string(&proj).unwrap();
    raw.push_str("\nmanual drift\n");
    fs::write(&proj, raw).unwrap();

    let conflict = run_brigade(
        home.path(),
        &["operator", "sync-tools", "--target", t, "--json"],
        &[],
    );
    assert_eq!(conflict.status.code(), Some(1));
    let conflict_doc = parse_json(&conflict);
    assert_eq!(conflict_doc["status"], json!("warn"));
    assert!(conflict_doc["apply"]["conflict_count"].as_u64().unwrap() >= 1);

    // --force resolves the conflict.
    let forced = run_brigade(
        home.path(),
        &["operator", "sync-tools", "--target", t, "--force", "--json"],
        &[],
    );
    assert_eq!(forced.status.code(), Some(0));
    assert_eq!(parse_json(&forced)["status"], json!("ok"));
}

#[test]
fn operator_sync_mcp_doctor_write_conflict_prune_and_user_scope_gate() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    init_workspace(home.path(), target.path());
    let t = target.path().to_str().unwrap();

    // Missing .brigade/mcp.json fails closed (exit 1).
    let missing = run_brigade(
        home.path(),
        &["operator", "sync-mcp", "--target", t, "--json"],
        &[],
    );
    assert_eq!(missing.status.code(), Some(1));
    assert_eq!(parse_json(&missing)["doctor"]["valid"], json!(false));

    // Write canonical .brigade/mcp.json using env ref (never raw secret literal).
    let mcp_cfg = json!({
        "version": 1,
        "servers": {
            "docs": {
                "transport": "stdio",
                "command": "npx",
                "args": ["-y", "@example/docs-mcp"],
                "env": {
                    "DOCS_API_KEY": {"ref": "DOCS_API_KEY"}
                },
                "timeout": 30
            }
        }
    });
    fs::write(
        target.path().join(".brigade/mcp.json"),
        serde_json::to_string_pretty(&mcp_cfg).unwrap(),
    )
    .unwrap();

    // Default is dry-run: plans without writing native files.
    let dry = run_brigade(
        home.path(),
        &["operator", "sync-mcp", "--target", t, "--json"],
        &[],
    );
    assert_eq!(dry.status.code(), Some(0));
    let dry_doc = parse_json(&dry);
    assert_eq!(dry_doc["write"], json!(false));
    assert_eq!(dry_doc["sync"]["wrote"], json!(false));
    assert!(!target.path().join(".mcp.json").exists());

    // --write projects to .mcp.json, .cursor/mcp.json, .codex/config.toml and state.
    let write_out = run_brigade(
        home.path(),
        &["operator", "sync-mcp", "--target", t, "--write", "--json"],
        &[],
    );
    assert_eq!(
        write_out.status.code(),
        Some(0),
        "stdout={}",
        stdout_str(&write_out)
    );
    let write_doc = parse_json(&write_out);
    assert_eq!(write_doc["sync"]["wrote"], json!(true));
    assert!(target.path().join(".mcp.json").is_file());
    assert!(target.path().join(".cursor/mcp.json").is_file());
    assert!(target.path().join(".codex/config.toml").is_file());
    let codex_toml = fs::read_to_string(target.path().join(".codex/config.toml")).unwrap();
    assert!(
        codex_toml.contains("${DOCS_API_KEY}"),
        "Codex passthrough env must retain ${{VAR}} references:\n{codex_toml}"
    );
    let state_path = target.path().join(".brigade/mcp/state.json");
    assert!(state_path.is_file());
    let state: Value = serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    let rec = &state["ownership"]["claude"][".mcp.json"]["docs"];
    let canon_fp = rec["canonical_fingerprint"]
        .as_str()
        .unwrap_or_else(|| panic!("missing canonical_fingerprint in state: {state}"));
    let proj_fp = rec["projected_fingerprint"]
        .as_str()
        .unwrap_or_else(|| panic!("missing projected_fingerprint in state: {state}"));
    assert_eq!(
        canon_fp.len(),
        16,
        "Python-compatible 16-hex canonical fingerprint: {canon_fp}"
    );
    assert_eq!(
        proj_fp.len(),
        16,
        "Python-compatible 16-hex projected fingerprint: {proj_fp}"
    );
    assert!(canon_fp.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(proj_fp.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(rec.get("canon_fp").is_none() && rec.get("proj_fp").is_none());
    assert!(state["ownership"]["codex"][".codex/config.toml"]["docs"].is_object());
    // Rust updates preserve Python provenance fields on existing ownership records.
    let mut state_with_provenance = state.clone();
    state_with_provenance["ownership"]["claude"][".mcp.json"]["docs"]["generic_header_fingerprints"] =
        json!({"X-Test": "abcd1234abcd1234"});
    fs::write(
        &state_path,
        serde_json::to_string_pretty(&state_with_provenance).unwrap(),
    )
    .unwrap();

    // External edit conflict fails closed without --force.
    fs::write(
        target.path().join(".mcp.json"),
        r#"{"mcpServers": {"docs": {"command": "tampered"}}}"#,
    )
    .unwrap();
    let conflict = run_brigade(
        home.path(),
        &["operator", "sync-mcp", "--target", t, "--write", "--json"],
        &[],
    );
    assert_eq!(conflict.status.code(), Some(1));
    assert!(
        parse_json(&conflict)["sync"]["counts"]["conflict"]
            .as_u64()
            .unwrap()
            >= 1
    );

    // --force overwrites conflict.
    let forced = run_brigade(
        home.path(),
        &[
            "operator", "sync-mcp", "--target", t, "--write", "--force", "--json",
        ],
        &[],
    );
    assert_eq!(forced.status.code(), Some(0));
    let state_after_force: Value =
        serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    assert_eq!(
        state_after_force["ownership"]["claude"][".mcp.json"]["docs"]["generic_header_fingerprints"]
            ["X-Test"],
        json!("abcd1234abcd1234"),
        "provenance fields must survive ownership updates: {state_after_force}"
    );

    // --user-scope refuses stdio server without --allow-global-stdio.
    let gated = run_brigade(
        home.path(),
        &[
            "operator",
            "sync-mcp",
            "--target",
            t,
            "--user-scope",
            "--write",
            "--json",
        ],
        &[],
    );
    assert_eq!(gated.status.code(), Some(1));
    let gated_doc = parse_json(&gated);
    assert!(
        gated_doc["sync"]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| {
                e.as_str()
                    .unwrap_or("")
                    .contains("stdio MCP server(s) to user-scoped config")
            })
    );

    // Removing server from canonical and passing --prune removes orphan.
    fs::write(
        target.path().join(".brigade/mcp.json"),
        r#"{"version": 1, "servers": {}}"#,
    )
    .unwrap();
    let pruned = run_brigade(
        home.path(),
        &[
            "operator", "sync-mcp", "--target", t, "--write", "--prune", "--json",
        ],
        &[],
    );
    assert_eq!(pruned.status.code(), Some(0));
    assert!(
        parse_json(&pruned)["sync"]["counts"]["remove"]
            .as_u64()
            .unwrap()
            >= 1
    );
}

#[test]
fn operator_quickstart_imports_tool_and_skill_packs_and_full_bootstrap() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let tool_pack = TempDir::new().unwrap();
    let skill_pack = TempDir::new().unwrap();

    // Build a valid tool pack fixture.
    fs::create_dir_all(tool_pack.path().join("source-files/tools")).unwrap();
    fs::write(
        tool_pack.path().join("source-files/tools/custom-lint.md"),
        "# custom-lint\n\nRun custom lint.\n",
    )
    .unwrap();
    fs::write(
        tool_pack.path().join("tool-pack.json"),
        serde_json::to_string_pretty(&json!({
            "pack_id": "test-tools",
            "portable_catalog": {
                "entries": [{
                    "id": "custom-lint",
                    "description": "Custom lint tool",
                    "source_path": "tools/custom-lint.md",
                    "supported_harnesses": ["claude"],
                    "projections": {
                        "claude": ".claude/commands/custom-lint.md"
                    },
                    "enabled": true
                }]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // Build a valid skill pack fixture.
    fs::create_dir_all(skill_pack.path().join("skills/my_skill.v2")).unwrap();
    fs::write(
        skill_pack.path().join("skill-pack.json"),
        serde_json::to_string_pretty(&json!({"pack_id": "test-skills"})).unwrap(),
    )
    .unwrap();
    fs::write(
        skill_pack.path().join("skills/my_skill.v2/skill.json"),
        serde_json::to_string_pretty(&json!({"id": "my_skill.v2", "name": "My Skill"})).unwrap(),
    )
    .unwrap();
    fs::write(
        skill_pack.path().join("skills/my_skill.v2/SKILL.md"),
        "# My Skill\n",
    )
    .unwrap();

    let t = target.path().to_str().unwrap();
    let tp = tool_pack.path().to_str().unwrap();
    let sp = skill_pack.path().to_str().unwrap();

    // Dry-run plans without mutating.
    let dry = run_brigade(
        home.path(),
        &[
            "operator",
            "quickstart",
            "--target",
            t,
            "--harnesses",
            "claude",
            "--tool-pack",
            tp,
            "--skill-pack",
            sp,
            "--dry-run",
            "--json",
        ],
        &[],
    );
    assert_eq!(dry.status.code(), Some(0), "stdout={}", stdout_str(&dry));
    assert!(!target.path().join("tools/custom-lint.md").exists());

    // Live run imports both packs and projects tools.
    let live = run_brigade(
        home.path(),
        &[
            "operator",
            "quickstart",
            "--target",
            t,
            "--harnesses",
            "claude",
            "--tool-pack",
            tp,
            "--skill-pack",
            sp,
            "--json",
        ],
        &[],
    );
    assert_eq!(live.status.code(), Some(0), "stdout={}", stdout_str(&live));
    assert!(target.path().join("tools/custom-lint.md").is_file());
    assert!(
        target
            .path()
            .join(".claude/commands/custom-lint.md")
            .is_file()
    );
    assert!(
        target
            .path()
            .join(".brigade/skills/registry/my_skill.v2/SKILL.md")
            .is_file()
    );
}

#[test]
fn operator_sync_tools_refuses_symlinked_catalog_path() {
    use std::os::unix::fs::symlink;

    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    init_workspace(home.path(), target.path());
    let outside_catalog = outside.path().join("tools.toml");
    symlink(&outside_catalog, target.path().join(".brigade/tools.toml")).unwrap();
    let out = run_brigade(
        home.path(),
        &[
            "operator",
            "sync-tools",
            "--target",
            target.path().to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(1), "stdout={}", stdout_str(&out));
    let doc = parse_json(&out);
    assert_eq!(doc["defaults"]["valid"], json!(false));
    assert!(
        doc["defaults"]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e.as_str().unwrap_or("").contains("symlink")),
        "expected symlink refusal: {doc}"
    );
    assert!(!outside_catalog.exists());
    assert!(!target.path().join("tools/simplify.md").exists());

    // Dry-run/read paths also refuse to follow the symlinked catalog.
    let dry = run_brigade(
        home.path(),
        &[
            "operator",
            "sync-tools",
            "--target",
            target.path().to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
        &[],
    );
    assert_eq!(dry.status.code(), Some(1), "stdout={}", stdout_str(&dry));
    let dry_doc = parse_json(&dry);
    assert!(
        dry_doc["defaults"]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e.as_str().unwrap_or("").contains("symlink")),
        "expected symlink refusal on dry-run: {dry_doc}"
    );
}

#[test]
fn operator_sync_mcp_projects_native_auth_and_refuses_unrepresentable_headers() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    init_workspace(home.path(), target.path());
    let t = target.path().to_str().unwrap();
    let mcp_cfg = json!({
        "version": 1,
        "servers": {
            "remote-docs": {
                "transport": "http",
                "url": "https://mcp.example.com/mcp",
                "headers": {
                    "X-Generic": {"ref": "GEN_TOKEN"},
                    "X-Promo": {"literal": "${PROMO_TOKEN}"},
                    "X-Api-Key": {"literal": "static-key"}
                },
                "http_headers": {"X-Static": "static"},
                "env_http_headers": {"X-Env": "ENV_TOKEN"},
                "bearer_token_env_var": "BEARER_TOKEN",
                "timeout": 30
            }
        }
    });
    fs::write(
        target.path().join(".brigade/mcp.json"),
        serde_json::to_string_pretty(&mcp_cfg).unwrap(),
    )
    .unwrap();
    let out = run_brigade(
        home.path(),
        &["operator", "sync-mcp", "--target", t, "--write", "--json"],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "stdout={}", stdout_str(&out));
    let claude: Value =
        serde_json::from_str(&fs::read_to_string(target.path().join(".mcp.json")).unwrap())
            .unwrap();
    let headers = &claude["mcpServers"]["remote-docs"]["headers"];
    assert_eq!(headers["X-Generic"], json!("${GEN_TOKEN}"));
    assert_eq!(headers["X-Static"], json!("static"));
    assert_eq!(headers["X-Env"], json!("${ENV_TOKEN}"));
    assert_eq!(headers["Authorization"], json!("Bearer ${BEARER_TOKEN}"));
    let codex_toml = fs::read_to_string(target.path().join(".codex/config.toml")).unwrap();
    assert!(
        codex_toml.contains("PROMO_TOKEN")
            && codex_toml.contains("type = \"http\"")
            && codex_toml.contains("X-Promo = \"PROMO_TOKEN\"")
            && codex_toml.contains("X-Api-Key = \"static-key\"")
            && codex_toml.contains("X-Env = \"ENV_TOKEN\"")
            && codex_toml.contains("X-Static = \"static\"")
            && codex_toml.contains("bearer_token_env_var = \"BEARER_TOKEN\""),
        "Codex remote auth/type projection:\n{codex_toml}"
    );

    // Owned Codex remote auth entries can be updated and pruned without --force.
    let updated_cfg = json!({
        "version": 1,
        "servers": {
            "remote-docs": {
                "transport": "http",
                "url": "https://mcp.example.com/mcp",
                "headers": {
                    "X-Generic": {"ref": "GEN_TOKEN"},
                    "X-Promo": {"literal": "${PROMO_TOKEN}"},
                    "X-Api-Key": {"literal": "static-key"}
                },
                "http_headers": {"X-Static": "static"},
                "env_http_headers": {"X-Env": "ENV_TOKEN"},
                "bearer_token_env_var": "BEARER_TOKEN",
                "timeout": 31
            }
        }
    });
    fs::write(
        target.path().join(".brigade/mcp.json"),
        serde_json::to_string_pretty(&updated_cfg).unwrap(),
    )
    .unwrap();
    let updated = run_brigade(
        home.path(),
        &["operator", "sync-mcp", "--target", t, "--write", "--json"],
        &[],
    );
    assert_eq!(
        updated.status.code(),
        Some(0),
        "stdout={}",
        stdout_str(&updated)
    );
    fs::write(
        target.path().join(".brigade/mcp.json"),
        r#"{"version":1,"servers":{}}"#,
    )
    .unwrap();
    let pruned = run_brigade(
        home.path(),
        &[
            "operator", "sync-mcp", "--target", t, "--write", "--prune", "--json",
        ],
        &[],
    );
    assert_eq!(
        pruned.status.code(),
        Some(0),
        "stdout={}",
        stdout_str(&pruned)
    );
    assert!(
        !fs::read_to_string(target.path().join(".codex/config.toml"))
            .unwrap()
            .contains("remote-docs")
    );

    // Unrepresentable duplicate native auth carrier fails closed as a conflict.
    let bad_cfg = json!({
        "version": 1,
        "servers": {
            "bad": {
                "transport": "http",
                "url": "https://mcp.example.com/mcp",
                "http_headers": {"X-Dup": "a"},
                "env_http_headers": {"x-dup": "DUP_TOKEN"},
                "timeout": 30
            }
        }
    });
    fs::write(
        target.path().join(".brigade/mcp.json"),
        serde_json::to_string_pretty(&bad_cfg).unwrap(),
    )
    .unwrap();
    let refused = run_brigade(
        home.path(),
        &["operator", "sync-mcp", "--target", t, "--write", "--json"],
        &[],
    );
    assert_eq!(refused.status.code(), Some(1));
    let refused_doc = parse_json(&refused);
    assert!(
        refused_doc["sync"]["counts"]["conflict"].as_u64().unwrap() >= 1,
        "{refused_doc}"
    );
}

#[test]
fn operator_quickstart_rejects_invalid_skill_ids_and_state_root_symlink_packs() {
    use std::os::unix::fs::symlink;

    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    init_workspace(home.path(), target.path());
    let registry = target.path().join(".brigade/skills/registry");
    fs::create_dir_all(&registry).unwrap();
    fs::write(registry.join(".sentinel"), "keep").unwrap();
    let pack = TempDir::new().unwrap();
    fs::create_dir_all(pack.path().join("skills/dot-dir")).unwrap();
    fs::write(
        pack.path().join("skill-pack.json"),
        serde_json::to_string_pretty(&json!({"pack_id": "bad-skills"})).unwrap(),
    )
    .unwrap();
    fs::write(
        pack.path().join("skills/dot-dir/skill.json"),
        serde_json::to_string_pretty(&json!({"id": "."})).unwrap(),
    )
    .unwrap();
    fs::write(pack.path().join("skills/dot-dir/SKILL.md"), "# Bad\n").unwrap();
    let out = run_brigade(
        home.path(),
        &[
            "operator",
            "quickstart",
            "--target",
            target.path().to_str().unwrap(),
            "--skill-pack",
            pack.path().to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(1), "stdout={}", stdout_str(&out));
    assert!(
        registry.join(".sentinel").is_file(),
        "registry contents must not be deleted by id '.'"
    );
    assert!(
        !registry.join("SKILL.md").exists(),
        "dot id must never copy into the registry root"
    );

    // A symlinked state-root pack path is refused before canonicalization.
    let state_packs = target.path().join(".brigade/skills/packs");
    fs::create_dir_all(&state_packs).unwrap();
    let linked_pack = state_packs.join("evil");
    symlink(pack.path(), &linked_pack).unwrap();
    let refused = run_brigade(
        home.path(),
        &[
            "operator",
            "quickstart",
            "--target",
            target.path().to_str().unwrap(),
            "--skill-pack",
            linked_pack.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(
        refused.status.code(),
        Some(1),
        "stdout={}",
        stdout_str(&refused)
    );
    let refused_doc = parse_json(&refused);
    assert!(
        stdout_str(&refused).contains("state-root pack path"),
        "expected state-root refusal: {refused_doc}"
    );
}

#[test]
fn operator_sync_mcp_fails_closed_on_python_native_metadata() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    init_workspace(home.path(), target.path());
    let t = target.path().to_str().unwrap();
    let mcp_cfg = json!({
        "version": 1,
        "servers": {
            "docs": {
                "transport": "stdio",
                "command": "npx",
                "args": ["-y", "@example/docs-mcp"],
                "timeout": 30
            }
        }
    });
    fs::write(
        target.path().join(".brigade/mcp.json"),
        serde_json::to_string_pretty(&mcp_cfg).unwrap(),
    )
    .unwrap();
    let first = run_brigade(
        home.path(),
        &["operator", "sync-mcp", "--target", t, "--write", "--json"],
        &[],
    );
    assert_eq!(
        first.status.code(),
        Some(0),
        "stdout={}",
        stdout_str(&first)
    );
    let state_path = target.path().join(".brigade/mcp/state.json");
    let mut state: Value = serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    state["ownership"]["codex"][".codex/config.toml"]["docs"]["native_auth_keys"] =
        json!(["generic_header_fingerprints"]);
    fs::write(&state_path, serde_json::to_string_pretty(&state).unwrap()).unwrap();
    let refused = run_brigade(
        home.path(),
        &["operator", "sync-mcp", "--target", t, "--write", "--json"],
        &[],
    );
    assert_eq!(refused.status.code(), Some(1));
    let refused_doc = parse_json(&refused);
    assert!(
        refused_doc["sync"]["errors"].as_array().unwrap().is_empty(),
        "metadata guard should block in planning as conflict, not write: {refused_doc}"
    );
}
