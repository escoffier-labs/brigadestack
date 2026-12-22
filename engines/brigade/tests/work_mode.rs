//! `brigade work mode show|set` against temporary workspaces and homes.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{Value, json};
use tempfile::TempDir;

struct Fixture {
    _root: TempDir,
    home: PathBuf,
    target: PathBuf,
}

impl Fixture {
    fn new(config: Option<&str>) -> Self {
        let root = TempDir::new().unwrap();
        let base = root.path().canonicalize().unwrap();
        let (home, target) = (base.join("home"), base.join("repo"));
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(target.join(".brigade")).unwrap();
        let fixture = Self {
            _root: root,
            home,
            target,
        };
        if let Some(text) = config {
            fs::write(fixture.config_path(), text).unwrap();
        }
        fixture
    }

    fn config_path(&self) -> PathBuf {
        self.target.join(".brigade/config.json")
    }

    fn config(&self) -> String {
        fs::read_to_string(self.config_path()).unwrap()
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_brigade"))
            .args(["work"])
            .args(args)
            .arg("--target")
            .arg(&self.target)
            .current_dir(&self.home)
            .env("HOME", &self.home)
            .env("USERPROFILE", &self.home)
            .env("LOCALAPPDATA", self.home.join("local"))
            .env("CLAUDE_CONFIG_DIR", self.home.join(".claude"))
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("CODEX_HOME")
            .env_remove("BRIGADE_RECALL_AUDIENCE")
            .env_remove("CLAUDE_CODE_REMOTE")
            .output()
            .unwrap()
    }

    fn set(&self, mode: &str) -> Output {
        self.run(&["mode", "set", mode])
    }

    fn home_is_empty(&self) -> bool {
        fs::read_dir(&self.home).unwrap().next().is_none()
    }

    fn line(&self, mode: &str, rails: &str) -> String {
        format!(
            "work mode: {mode}; safety rails: {rails} ({})\n",
            self.target.display()
        )
    }
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

fn read_json(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

const REPO: &str = r#"{"version": 1, "depth": "repo", "harnesses": []}"#;

#[test]
fn set_accepts_canonical_modes_and_legacy_aliases() {
    let fixture = Fixture::new(Some(REPO));
    for (given, stored) in [
        ("observe", "observe"),
        ("strict", "strict"),
        ("off", "off"),
        ("engineer", "strict"),
        ("yolo", "off"),
        ("enforced", "strict"),
    ] {
        let output = fixture.set(given);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        assert_eq!(stdout(&output), fixture.line(stored, "on"));
        assert_eq!(stderr(&output), "");
        assert_eq!(
            read_json(&fixture.config_path())["work"]["mode"],
            stored,
            "{given}"
        );
        assert_eq!(
            stdout(&fixture.run(&["mode", "show"])),
            fixture.line(stored, "on")
        );
    }
    assert!(fixture.home_is_empty());
}

#[test]
fn set_leaves_the_rest_of_the_config_untouched() {
    let before = "{\n    \"zeta\": {\"b\": [1, \"}\"], \"a\": null},\n    \"version\": 1,\n    \"depth\": \"repo\",\n    \"harnesses\": [],\n    \"work\": {\"custom\": \"\\u00e9\", \"mode\": \"strict\"},\n    \"verify_runs_keep\": 9\n}\n";
    let fixture = Fixture::new(Some(before));
    assert_eq!(fixture.set("observe").status.code(), Some(0));
    assert_eq!(
        fixture.config(),
        before.replace("\"strict\"", "\"observe\"")
    );

    let leftovers: Vec<_> = fs::read_dir(fixture.target.join(".brigade"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(leftovers, ["config.json"], "no temporary file remains");
}

#[cfg(unix)]
#[test]
fn set_keeps_the_config_file_mode() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = Fixture::new(Some(REPO));
    for mode in [0o600, 0o640, 0o664] {
        let next = if mode == 0o640 { "off" } else { "observe" };
        fs::set_permissions(fixture.config_path(), fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(fixture.set(next).status.code(), Some(0));
        let actual = fs::metadata(fixture.config_path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(actual & 0o777, mode);
    }
}

#[test]
fn json_output_matches_python_key_order_and_spacing() {
    let fixture = Fixture::new(Some(REPO));
    let expected = |mode: &str| {
        format!(
            "{{\"mode\": \"{mode}\", \"observe_hooks\": {{\"codex\": false}}, \"rails\": \"on\", \"target\": {}}}\n",
            json!(fixture.target.to_str().unwrap())
        )
    };
    assert_eq!(
        stdout(&fixture.run(&["mode", "show", "--json"])),
        expected("strict")
    );
    assert_eq!(
        stdout(&fixture.run(&["mode", "set", "off", "--json"])),
        expected("off")
    );
}

#[test]
fn invalid_input_exits_2_and_writes_nothing() {
    let fixture = Fixture::new(Some(REPO));
    let output = fixture.set("loud");
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        stderr(&output),
        "error: mode must be one of: strict, observe, off\n"
    );
    assert_eq!(fixture.config(), REPO);

    for (config, detail) in [
        ("{", "EOF while parsing an object at line 1 column 1"),
        ("[]", "config must be a JSON object"),
        (
            r#"{"version": 2}"#,
            "unsupported config version: 2 (supported: (1,))",
        ),
        (
            r#"{"version": 1, "depth": "deep"}"#,
            "unknown depth: 'deep' (valid: ('repo', 'workspace'))",
        ),
        (
            r#"{"version": 1, "depth": "repo", "harnesses": [], "owner": "claude"}"#,
            "owner 'claude' not in selected harnesses []",
        ),
    ] {
        let fixture = Fixture::new(Some(config));
        let output = fixture.set("off");
        assert_eq!(output.status.code(), Some(2), "{config}");
        assert_eq!(
            stderr(&output),
            format!("error: unable to load Brigade config: {detail}\n")
        );
        assert_eq!(fixture.config(), config);
        let shown = fixture.run(&["mode", "show"]);
        assert_eq!(shown.status.code(), Some(0));
        assert_eq!(stdout(&shown), fixture.line("strict", "on"), "{config}");
    }
}

#[test]
fn set_refuses_an_unwired_target() {
    let fixture = Fixture::new(None);
    let output = fixture.set("off");
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        stderr(&output),
        format!(
            "error: target is not Brigade-wired (no .brigade/config.json): {}; run brigade init first\n",
            fixture.target.display()
        )
    );
    assert!(!fixture.config_path().exists());
}

#[test]
fn unknown_persisted_mode_reads_as_strict() {
    let fixture = Fixture::new(Some(
        r#"{"version": 1, "depth": "repo", "harnesses": [], "work": {"mode": "loud"}}"#,
    ));
    assert_eq!(
        stdout(&fixture.run(&["mode", "show"])),
        fixture.line("strict", "on")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn show_reports_rails_off_only_for_the_recorded_path() {
    let fixture = Fixture::new(Some(REPO));
    let record = fixture.home.join(".config/brigade/work-rails.json");
    fs::create_dir_all(record.parent().unwrap()).unwrap();
    let write = |version: u8, path: &Path| {
        let data = json!({"version": version, "rails_off": {path.to_str().unwrap(): {}}});
        fs::write(&record, data.to_string()).unwrap();
        stdout(&fixture.run(&["mode", "show"]))
    };
    assert_eq!(write(1, &fixture.target), fixture.line("strict", "off"));
    assert_eq!(write(1, &fixture.home), fixture.line("strict", "on"));
    assert_eq!(write(2, &fixture.target), fixture.line("strict", "on"));
    fs::write(&record, "{").unwrap();
    assert_eq!(
        stdout(&fixture.run(&["mode", "show"])),
        fixture.line("strict", "on")
    );
}

#[test]
fn rails_commands_and_unknown_mode_subcommands_are_not_ported() {
    let fixture = Fixture::new(Some(REPO));
    let rails = fixture.run(&["rails", "off"]);
    assert_eq!(rails.status.code(), Some(3), "{}", stderr(&rails));
    assert!(stderr(&rails).contains("is not ported yet"));
    assert_eq!(
        fixture.run(&["mode", "reset"]).status.code(),
        Some(2),
        "Python has no other mode subcommand, so this is a usage error"
    );
    assert_eq!(fixture.config(), REPO);
    assert!(fixture.home_is_empty());
}

#[test]
fn observe_adds_codex_hooks_and_other_modes_remove_only_those() {
    let fixture = Fixture::new(Some(
        r#"{"version": 1, "depth": "repo", "harnesses": ["codex"], "owner": "codex"}"#,
    ));
    let hooks = fixture.target.join(".codex/hooks.json");
    let mine = json!({
        "note": "mine",
        "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "echo mine"}]}]}
    });
    fs::create_dir_all(hooks.parent().unwrap()).unwrap();
    fs::write(&hooks, mine.to_string()).unwrap();

    let output = fixture.run(&["mode", "set", "observe", "--json"]);
    assert_eq!(stderr(&output), "");
    let payload: Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(payload["observe_hooks"]["codex"], true);
    let installed = read_json(&hooks);
    assert_eq!(installed["note"], "mine");
    assert_eq!(installed["hooks"]["Stop"].as_array().unwrap().len(), 2);
    assert_eq!(
        installed["hooks"]["PostToolUse"][0]["matcher"],
        "^(Bash|apply_patch)$"
    );

    fixture.set("observe");
    assert_eq!(read_json(&hooks), installed, "a second set changes nothing");

    let output = fixture.run(&["mode", "set", "strict", "--json"]);
    let payload: Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(payload["observe_hooks"]["codex"], false);
    let removed = read_json(&hooks);
    assert_eq!(removed["note"], "mine");
    assert_eq!(removed["hooks"]["Stop"], mine["hooks"]["Stop"]);
}

#[test]
fn observe_creates_a_missing_codex_directory_only_when_codex_is_selected() {
    let fixture = Fixture::new(Some(REPO));
    fixture.set("observe");
    assert!(!fixture.target.join(".codex").exists());

    let fixture = Fixture::new(Some(
        r#"{"version": 1, "depth": "repo", "harnesses": ["codex"]}"#,
    ));
    let output = fixture.set("observe");
    assert_eq!(stderr(&output), "");
    assert!(fixture.target.join(".codex/hooks.json").is_file());
}

#[test]
fn a_broken_codex_hooks_file_warns_but_keeps_the_mode() {
    let fixture = Fixture::new(Some(
        r#"{"version": 1, "depth": "repo", "harnesses": ["codex"]}"#,
    ));
    let hooks = fixture.target.join(".codex/hooks.json");
    fs::create_dir_all(hooks.parent().unwrap()).unwrap();
    fs::write(&hooks, "{").unwrap();
    let output = fixture.set("observe");
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stdout(&output), fixture.line("observe", "on"));
    assert_eq!(
        stderr(&output),
        "warning: unable to reconcile Codex observe hooks; check .codex/hooks.json\n"
    );
    assert_eq!(fs::read_to_string(&hooks).unwrap(), "{");
}

#[test]
fn set_repairs_an_existing_claude_install_and_never_creates_one() {
    let fixture = Fixture::new(Some(
        r#"{"version": 1, "depth": "repo", "harnesses": ["claude"]}"#,
    ));
    let settings = fixture.target.join(".claude/settings.json");
    fixture.set("off");
    assert!(!settings.exists());

    let install = fixture.run(&["hooks", "install"]);
    assert_eq!(install.status.code(), Some(0), "{}", stderr(&install));
    let installed = read_json(&settings);
    let mut partial = installed.clone();
    partial["hooks"].as_object_mut().unwrap().remove("Stop");
    fs::write(&settings, partial.to_string()).unwrap();
    let output = fixture.set("strict");
    assert_eq!(stderr(&output), "");
    assert_eq!(read_json(&settings), installed);

    fs::remove_file(fixture.target.join(".brigade/claude-hooks.json")).unwrap();
    let output = fixture.set("off");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        stderr(&output).starts_with(
            "warning: unable to reconcile Claude hooks; managed Claude hooks exist without .brigade/claude-hooks.json"
        ),
        "{}",
        stderr(&output)
    );
}

#[cfg(unix)]
#[test]
fn set_refuses_config_symlink_that_escapes_target() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new(None);
    let other = fixture._root.path().join("other-workspace");
    fs::create_dir_all(&other).unwrap();
    let other_config = other.join("config.json");
    fs::write(&other_config, REPO).unwrap();
    symlink(&other_config, fixture.config_path()).unwrap();

    let out = fixture.set("off");
    assert_eq!(out.status.code(), Some(2), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("refusing to write Brigade config outside target"),
        "{}",
        stderr(&out)
    );
    assert_eq!(
        fs::read_to_string(&other_config).unwrap(),
        REPO,
        "outside workspace config must remain untouched"
    );
}
