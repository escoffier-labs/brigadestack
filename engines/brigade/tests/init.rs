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
