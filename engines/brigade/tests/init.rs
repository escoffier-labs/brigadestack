//! Integration tests for `brigade init`.
//!
//! All tests isolate `HOME`, `XDG_*`, and target directories under `tempfile::TempDir`.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::TempDir;

fn run_brigade(home: &Path, args: &[&str]) -> Output {
    let xdg_cfg = home.join(".config");
    let xdg_data = home.join(".local/share");
    let xdg_cache = home.join(".cache");
    Command::new(env!("CARGO_BIN_EXE_brigade"))
        .args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_DATA_HOME", &xdg_data)
        .env("XDG_CACHE_HOME", &xdg_cache)
        .output()
        .expect("run brigade")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

#[test]
fn init_help_lists_expected_flags() {
    let home = TempDir::new().unwrap();
    let out = run_brigade(home.path(), &["init", "--help"]);
    assert!(out.status.success());
    let text = stdout(&out);
    for flag in [
        "--target",
        "--force",
        "--allow-home",
        "--no-gitignore",
        "--no-wire",
        "--git-exclude",
        "--dry-run",
        "--no-care",
        "--json",
        "--profile",
        "--depth",
        "--harnesses",
        "--owner",
        "--include",
        "--full",
        "--off",
        "--strict",
        "--observe",
    ] {
        assert!(
            text.contains(flag),
            "missing {flag} in init --help:\n{text}"
        );
    }
}

#[test]
fn init_refuses_home_without_allow_home_and_allows_with_flag() {
    let home = TempDir::new().unwrap();
    let home_str = home.path().to_str().unwrap();

    let blocked = run_brigade(
        home.path(),
        &[
            "init",
            "--target",
            home_str,
            "--depth",
            "repo",
            "--harnesses",
            "none",
            "--no-care",
        ],
    );
    assert_eq!(blocked.status.code(), Some(5));
    assert!(
        stderr(&blocked).contains("refusing to install directly into $HOME"),
        "expected $HOME refusal, got: {}",
        stderr(&blocked)
    );
    assert!(!home.path().join(".brigade/config.json").exists());

    let allowed = run_brigade(
        home.path(),
        &[
            "init",
            "--target",
            home_str,
            "--allow-home",
            "--depth",
            "repo",
            "--harnesses",
            "none",
            "--no-care",
            "--json",
        ],
    );
    assert_eq!(
        allowed.status.code(),
        Some(0),
        "stderr={}",
        stderr(&allowed)
    );
    let parsed: Value = serde_json::from_str(&stdout(&allowed)).unwrap();
    assert_eq!(parsed["exit_code"], 0);
    assert!(home.path().join(".brigade/config.json").is_file());
}

#[test]
fn init_fresh_repo_writes_config_gitignore_and_respects_dry_run() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let target_str = target.path().to_str().unwrap();

    let dry = run_brigade(
        home.path(),
        &[
            "init",
            "--target",
            target_str,
            "--depth",
            "repo",
            "--harnesses",
            "codex",
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(dry.status.code(), Some(0), "stderr={}", stderr(&dry));
    let dry_json: Value = serde_json::from_str(&stdout(&dry)).unwrap();
    assert_eq!(dry_json["exit_code"], 0);
    assert!(!target.path().join(".brigade/config.json").exists());

    let out = run_brigade(
        home.path(),
        &[
            "init",
            "--target",
            target_str,
            "--depth",
            "repo",
            "--harnesses",
            "codex",
            "--no-care",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr={}", stderr(&out));
    let parsed: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(parsed["exit_code"], 0);

    let cfg_path = target.path().join(".brigade/config.json");
    assert!(cfg_path.is_file());
    let cfg: Value = serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert_eq!(cfg["depth"], "repo");
    assert_eq!(cfg["harnesses"], serde_json::json!(["codex"]));
    assert_eq!(cfg["work"]["mode"], "off");

    let gitignore = fs::read_to_string(target.path().join(".gitignore")).unwrap();
    assert!(gitignore.contains("# >>> brigade gitignore block >>>"));
    assert!(gitignore.contains("# <<< brigade gitignore block <<<"));
}

#[test]
fn init_existing_workspace_preserves_files_without_force_and_never_overwrites_skill() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let target_str = target.path().to_str().unwrap();

    let first = run_brigade(
        home.path(),
        &[
            "init",
            "--target",
            target_str,
            "--depth",
            "repo",
            "--harnesses",
            "codex",
            "--strict",
            "--no-care",
        ],
    );
    assert_eq!(first.status.code(), Some(0), "stderr={}", stderr(&first));
    let cfg: Value = serde_json::from_str(
        &fs::read_to_string(target.path().join(".brigade/config.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(cfg["work"]["mode"], "strict");

    // Customize a wired skill file and verify `--force` never overwrites it.
    let skill_path = target.path().join(".agents/skills/brigade-work/SKILL.md");
    fs::create_dir_all(skill_path.parent().unwrap()).unwrap();
    fs::write(&skill_path, "# custom operator skill\n").unwrap();

    let second = run_brigade(
        home.path(),
        &[
            "init",
            "--target",
            target_str,
            "--depth",
            "repo",
            "--harnesses",
            "codex",
            "--force",
            "--observe",
            "--no-care",
        ],
    );
    assert_eq!(second.status.code(), Some(0), "stderr={}", stderr(&second));
    assert_eq!(
        fs::read_to_string(&skill_path).unwrap(),
        "# custom operator skill\n"
    );
    let cfg2: Value = serde_json::from_str(
        &fs::read_to_string(target.path().join(".brigade/config.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(cfg2["work"]["mode"], "observe");
}

#[test]
fn init_rejects_invalid_arguments_with_exit_2() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let t = target.path().to_str().unwrap();

    let cases: &[&[&str]] = &[
        &[
            "init",
            "--target",
            t,
            "--profile",
            "repo-claude",
            "--depth",
            "repo",
        ],
        &[
            "init",
            "--target",
            t,
            "--depth",
            "repo",
            "--harnesses",
            "nonexistent-harness",
        ],
        &[
            "init",
            "--target",
            t,
            "--depth",
            "repo",
            "--harnesses",
            "codex",
            "--owner",
            "claude",
        ],
        &[
            "init",
            "--target",
            t,
            "--depth",
            "repo",
            "--harnesses",
            "codex",
            "--include",
            "nonexistent-addon",
        ],
        &[
            "init",
            "--target",
            t,
            "--depth",
            "repo",
            "--harnesses",
            "none",
            "--off",
            "--strict",
        ],
    ];
    for args in cases {
        let out = run_brigade(home.path(), args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {args:?}, got {:?} stderr={}",
            out.status.code(),
            stderr(&out)
        );
    }
}

#[cfg(unix)]
#[test]
fn init_refuses_symlinked_brigade_dir() {
    use std::os::unix::fs::symlink;

    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    symlink(outside.path(), target.path().join(".brigade")).unwrap();

    let out = run_brigade(
        home.path(),
        &[
            "init",
            "--target",
            target.path().to_str().unwrap(),
            "--depth",
            "repo",
            "--harnesses",
            "none",
            "--no-care",
        ],
    );
    assert_ne!(out.status.code(), Some(0));
    assert!(!outside.path().join("config.json").exists());
}

#[test]
fn init_wired_json_uses_python_skills_schema_and_preserves_existing_records() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let t = target.path().to_str().unwrap();

    // Pre-populate a Python-written wired.json record and ensure Rust preserves it.
    let wired_path = target.path().join(".brigade/skills/wired.json");
    fs::create_dir_all(wired_path.parent().unwrap()).unwrap();
    fs::write(
        &wired_path,
        serde_json::json!({
            "version": 1,
            "skills": {
                ".claude/skills/existing-skill/SKILL.md": {
                    "harness": "claude",
                    "skill_id": "existing-skill",
                    "sha256": "deadbeef",
                    "brigade_version": "0.9.0",
                    "template_sha256": "deadbeef"
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    let out = run_brigade(
        home.path(),
        &[
            "init",
            "--target",
            t,
            "--depth",
            "repo",
            "--harnesses",
            "codex",
            "--no-care",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr={}", stderr(&out));

    let wired: Value = serde_json::from_str(&fs::read_to_string(&wired_path).unwrap()).unwrap();
    assert!(
        wired.get("files").is_none(),
        "wired.json must not use legacy 'files' key"
    );
    let skills = wired["skills"].as_object().expect("wired.json skills map");
    assert!(
        skills.contains_key(".claude/skills/existing-skill/SKILL.md"),
        "re-init must preserve existing Python wired.json records"
    );
    let codex_entry = skills
        .iter()
        .find(|(k, _)| k.starts_with(".codex/skills/") && k.ends_with("/SKILL.md"))
        .map(|(_, v)| v)
        .expect("at least one codex skill wired");
    assert_eq!(codex_entry["harness"], "codex");
    assert!(
        codex_entry["skill_id"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(
        codex_entry["sha256"]
            .as_str()
            .is_some_and(|s| s.len() == 64)
    );
    assert!(
        codex_entry["template_sha256"]
            .as_str()
            .is_some_and(|s| s.len() == 64)
    );
    assert!(
        codex_entry["brigade_version"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
}

#[cfg(unix)]
#[test]
fn init_tracked_repo_files_use_0644_and_refuse_symlinked_gitignore_or_exclude() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let t = target.path().to_str().unwrap();

    let out = run_brigade(
        home.path(),
        &[
            "init",
            "--target",
            t,
            "--depth",
            "repo",
            "--harnesses",
            "codex",
            "--no-care",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr={}", stderr(&out));

    for rel in [".gitignore", ".brigade/config.json"] {
        let mode = fs::metadata(target.path().join(rel))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o644, "expected 0644 on {rel}, got {mode:o}");
    }

    // Symlinked .gitignore must be refused.
    let target_sym = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    let outside_file = outside.path().join("outside-gitignore");
    fs::write(&outside_file, "original\n").unwrap();
    symlink(&outside_file, target_sym.path().join(".gitignore")).unwrap();
    let sym_out = run_brigade(
        home.path(),
        &[
            "init",
            "--target",
            target_sym.path().to_str().unwrap(),
            "--depth",
            "repo",
            "--harnesses",
            "none",
            "--no-care",
        ],
    );
    assert_ne!(sym_out.status.code(), Some(0));
    assert_eq!(fs::read_to_string(&outside_file).unwrap(), "original\n");

    // Symlinked .git/info/exclude must be refused under --git-exclude.
    let target_ex = TempDir::new().unwrap();
    fs::create_dir_all(target_ex.path().join(".git/info")).unwrap();
    let outside_ex = outside.path().join("outside-exclude");
    fs::write(&outside_ex, "original-ex\n").unwrap();
    symlink(&outside_ex, target_ex.path().join(".git/info/exclude")).unwrap();
    let ex_out = run_brigade(
        home.path(),
        &[
            "init",
            "--target",
            target_ex.path().to_str().unwrap(),
            "--depth",
            "repo",
            "--harnesses",
            "none",
            "--git-exclude",
            "--no-care",
        ],
    );
    assert_ne!(ex_out.status.code(), Some(0));
    assert_eq!(fs::read_to_string(&outside_ex).unwrap(), "original-ex\n");
}

#[test]
fn init_profile_no_wire_no_gitignore_git_exclude_and_antigravity_warning() {
    let home = TempDir::new().unwrap();

    // --profile repo-claude + --no-gitignore + --no-wire
    let t1 = TempDir::new().unwrap();
    let out1 = run_brigade(
        home.path(),
        &[
            "init",
            "--target",
            t1.path().to_str().unwrap(),
            "--profile",
            "repo-claude",
            "--no-gitignore",
            "--no-wire",
            "--no-care",
        ],
    );
    assert_eq!(out1.status.code(), Some(0), "stderr={}", stderr(&out1));
    assert!(!t1.path().join(".gitignore").exists());
    assert!(!t1.path().join(".brigade/skills/wired.json").exists());

    // --git-exclude writes .git/info/exclude instead of .gitignore
    let t2 = TempDir::new().unwrap();
    fs::create_dir_all(t2.path().join(".git/info")).unwrap();
    let out2 = run_brigade(
        home.path(),
        &[
            "init",
            "--target",
            t2.path().to_str().unwrap(),
            "--depth",
            "repo",
            "--harnesses",
            "antigravity",
            "--git-exclude",
            "--no-care",
        ],
    );
    assert_eq!(out2.status.code(), Some(0), "stderr={}", stderr(&out2));
    assert!(!t2.path().join(".gitignore").exists());
    assert!(t2.path().join(".git/info/exclude").is_file());
    assert!(
        stderr(&out2).contains("Antigravity presence hook"),
        "expected Antigravity warning, got stderr={}",
        stderr(&out2)
    );
}

#[test]
fn init_hooks_cursor_mode_0644_and_identical_wired_json_not_rewritten() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let t = target.path().to_str().unwrap();

    // 1. Wire claude + cursor hooks and verify .cursor/hooks.json mode 0o644 on Unix.
    let out1 = run_brigade(
        home.path(),
        &[
            "init",
            "--target",
            t,
            "--depth",
            "repo",
            "--harnesses",
            "claude,cursor",
            "--no-care",
        ],
    );
    assert_eq!(out1.status.code(), Some(0), "stderr={}", stderr(&out1));
    let cursor_hooks = target.path().join(".cursor/hooks.json");
    assert!(cursor_hooks.is_file());
    assert!(target.path().join(".claude/settings.json").is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&cursor_hooks).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644, "expected .cursor/hooks.json mode 0644");
    }

    // 2. Identical SKILL.md on re-init (and --no-wire) must not rewrite wired.json at all.
    let wired_path = target.path().join(".brigade/skills/wired.json");
    let mut wired: Value = serde_json::from_str(&fs::read_to_string(&wired_path).unwrap()).unwrap();
    let first_key = wired["skills"]
        .as_object()
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone();
    wired["skills"][&first_key]["brigade_version"] = Value::String("0.0.1-preserved".to_string());
    wired["custom_extra"] = Value::Bool(true);
    let custom_raw = serde_json::to_string(&wired).unwrap();
    fs::write(&wired_path, &custom_raw).unwrap();

    let out2 = run_brigade(
        home.path(),
        &[
            "init",
            "--target",
            t,
            "--depth",
            "repo",
            "--harnesses",
            "claude,cursor",
            "--no-care",
        ],
    );
    assert_eq!(out2.status.code(), Some(0), "stderr={}", stderr(&out2));
    assert_eq!(
        fs::read_to_string(&wired_path).unwrap(),
        custom_raw,
        "wired.json must not be rewritten when all SKILL.md files are identical"
    );

    let out3 = run_brigade(
        home.path(),
        &[
            "init",
            "--target",
            t,
            "--depth",
            "repo",
            "--harnesses",
            "claude,cursor",
            "--no-wire",
            "--no-care",
        ],
    );
    assert_eq!(out3.status.code(), Some(0), "stderr={}", stderr(&out3));
    assert_eq!(
        fs::read_to_string(&wired_path).unwrap(),
        custom_raw,
        "wired.json must not be rewritten on --no-wire"
    );
}
