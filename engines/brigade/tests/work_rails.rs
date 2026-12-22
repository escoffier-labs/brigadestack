//! `brigade work rails show|on|off|check` against temporary workspaces and homes.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{Value, json};
use tempfile::TempDir;

const REPO: &str = r#"{"version": 1, "depth": "repo", "harnesses": []}"#;

struct Fixture {
    _root: TempDir,
    base: PathBuf,
    home: PathBuf,
    target: PathBuf,
    config_root: Option<PathBuf>,
}

impl Fixture {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let base = root.path().canonicalize().unwrap();
        let (home, target) = (base.join("home"), base.join("repo"));
        fs::create_dir_all(&home).unwrap();
        let fixture = Self {
            _root: root,
            base,
            home,
            target,
            config_root: None,
        };
        wire(&fixture.target);
        fixture
    }

    fn command(&self, target: &Path, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_brigade"));
        command
            .args(["work", "rails"])
            .args(args)
            .arg("--target")
            .arg(target)
            .current_dir(&self.home)
            .env("HOME", &self.home)
            .env("USERPROFILE", &self.home)
            .env("LOCALAPPDATA", self.home.join("local"))
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env_remove("XDG_CONFIG_HOME");
        if let Some(root) = &self.config_root {
            command.env("XDG_CONFIG_HOME", root);
        }
        command
    }

    fn run_at(&self, target: &Path, args: &[&str]) -> Output {
        self.command(target, args).output().unwrap()
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_at(&self.target, args)
    }

    /// The record path the command itself reports, which differs by platform.
    fn record(&self) -> PathBuf {
        let shown: Value = serde_json::from_str(&stdout(&self.run(&["show", "--json"]))).unwrap();
        PathBuf::from(shown["rails_record"].as_str().unwrap())
    }

    fn write_record(&self, text: &str) -> PathBuf {
        let record = self.record();
        fs::create_dir_all(record.parent().unwrap()).unwrap();
        fs::write(&record, text).unwrap();
        record
    }

    fn check(&self) -> i32 {
        let output = self.run(&["check"]);
        assert_eq!((stdout(&output), stderr(&output)), Default::default());
        output.status.code().unwrap()
    }

    fn line(&self, rails: &str) -> String {
        format!(
            "work mode: strict; safety rails: {rails} ({})\n",
            self.target.display()
        )
    }
}

fn wire(target: &Path) {
    fs::create_dir_all(target.join(".brigade")).unwrap();
    fs::write(target.join(".brigade/config.json"), REPO).unwrap();
}

fn git_init(target: &Path) {
    let status = Command::new("git")
        .args(["init", "-q"])
        .arg(target)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .status()
        .unwrap();
    assert!(status.success());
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

/// Every file under `dir` with its bytes.
fn tree(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(tree(&path));
        } else {
            files.push((path.clone(), fs::read(path).unwrap()));
        }
    }
    files.sort();
    files
}

#[test]
fn off_and_on_round_trip_without_touching_the_repository() {
    let fixture = Fixture::new();
    let before = tree(&fixture.target);
    assert_eq!(fixture.check(), 0);
    assert_eq!(stdout(&fixture.run(&["show"])), fixture.line("on"));
    assert!(!fixture.record().exists(), "reading creates nothing");

    let off = fixture.run(&["off"]);
    assert_eq!(off.status.code(), Some(0), "{}", stderr(&off));
    assert_eq!(stdout(&off), fixture.line("off"));
    assert_eq!(
        stderr(&off),
        format!(
            "warning: safety rails are off for {}. Brigade's pre-push hook no longer scans for secrets, credentials, private hosts, or private paths before a push, and the history scan of pushed commits is skipped. Guard policies and baselines are unchanged; `brigade work rails on` restores the previous checks.\n",
            fixture.target.display()
        )
    );
    assert_eq!(fixture.check(), 3);
    assert_eq!(stderr(&fixture.run(&["off"])), "", "warns only on a change");

    let on = fixture.run(&["on"]);
    assert_eq!(
        (on.status.code(), stdout(&on)),
        (Some(0), fixture.line("on"))
    );
    assert_eq!(fixture.check(), 0);
    assert_eq!(
        fs::read_to_string(fixture.record()).unwrap(),
        "{\n  \"rails_off\": {},\n  \"version\": 1\n}\n"
    );
    assert_eq!(tree(&fixture.target), before);
}

#[test]
fn json_output_matches_python() {
    let fixture = Fixture::new();
    let record = fixture.record();
    let output = fixture.run(&["off", "--json"]);
    assert_eq!(
        stdout(&output),
        format!(
            "{{\"mode\": \"strict\", \"rails\": \"off\", \"rails_record\": {}, \"target\": {}}}\n",
            json!(record.to_str().unwrap()),
            json!(fixture.target.to_str().unwrap())
        )
    );
}

#[test]
fn writes_preserve_unrelated_entries() {
    let fixture = Fixture::new();
    let text = "{\"version\": 1, \"note\": \"mine\", \"rails_off\": {\"/other/\\u00e9\": {\"n\": 123456789012345678901234567890}, \"/null\": null}}";
    let record = fixture.write_record(text);
    assert_eq!(fixture.run(&["off"]).status.code(), Some(0));
    let written = fs::read_to_string(&record).unwrap();
    assert!(
        written.contains("123456789012345678901234567890"),
        "{written}"
    );
    assert!(written.contains("/other/\\u00e9"), "{written}");
    let data = read_json(&record);
    assert_eq!(data["note"], "mine");
    assert_eq!(data["rails_off"].as_object().unwrap().len(), 3);

    assert_eq!(fixture.run(&["on"]).status.code(), Some(0));
    let left = read_json(&record);
    let keys: Vec<&String> = left["rails_off"].as_object().unwrap().keys().collect();
    assert_eq!(keys, ["/null", "/other/é"]);

    let names: Vec<_> = fs::read_dir(record.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, ["work-rails.json"], "no temporary file remains");
}

#[test]
fn an_unusable_record_keeps_rails_on_and_is_not_replaced() {
    let fixture = Fixture::new();
    let key = json!(fixture.target.to_str().unwrap());
    for text in [
        "not json".to_string(),
        "[]".to_string(),
        format!("{{\"version\": 2, \"rails_off\": {{{key}: {{}}}}}}"),
        "{\"version\": 1, \"rails_off\": []}".to_string(),
    ] {
        let record = fixture.write_record(&text);
        assert_eq!(fixture.check(), 0, "{text}");
        let off = fixture.run(&["off"]);
        assert_eq!(off.status.code(), Some(2), "{text}");
        assert!(stderr(&off).starts_with("error: refusing to replace the per-user rails record"));
        assert_eq!(fixture.run(&["on"]).status.code(), Some(0), "{text}");
        assert_eq!(fs::read_to_string(&record).unwrap(), text);
    }
}

#[test]
fn rails_apply_to_the_exact_path_only() {
    let fixture = Fixture::new();
    let child = fixture.target.join("src");
    let sibling = fixture.base.join("repo-2");
    fs::create_dir_all(&child).unwrap();
    wire(&sibling);
    fixture.run(&["off"]);
    for other in [&child, &sibling, &fixture.base] {
        assert_eq!(fixture.run_at(other, &["check"]).status.code(), Some(0));
    }
}

#[test]
fn off_needs_a_wired_target_and_on_does_not() {
    let fixture = Fixture::new();
    let config = fixture.target.join(".brigade/config.json");
    for (text, detail) in [
        (
            None,
            "target is not Brigade-wired (no .brigade/config.json)",
        ),
        (
            Some("[]"),
            "unable to load Brigade config: config must be a JSON object",
        ),
    ] {
        match text {
            Some(text) => fs::write(&config, text).unwrap(),
            None => fs::remove_file(&config).unwrap(),
        }
        let off = fixture.run(&["off"]);
        assert_eq!((off.status.code(), stdout(&off)), (Some(2), String::new()));
        assert!(
            stderr(&off).starts_with(&format!("error: {detail}")),
            "{}",
            stderr(&off)
        );
        assert_eq!(fixture.run(&["on"]).status.code(), Some(0));
        assert_eq!(fixture.check(), 0);
    }
    assert!(!fixture.record().exists());
}

#[test]
fn in_repository_rails_are_ignored_with_a_warning() {
    let fixture = Fixture::new();
    fs::write(
        fixture.target.join(".brigade/config.json"),
        r#"{"version": 1, "depth": "repo", "harnesses": [], "work": {"rails": "off"}}"#,
    )
    .unwrap();
    assert_eq!(fixture.check(), 0);
    let shown = fixture.run(&["show"]);
    assert_eq!(stdout(&shown), fixture.line("on"));
    assert!(
        stderr(&shown)
            .starts_with("warning: .brigade/config.json sets work.rails, which is ignored"),
        "{}",
        stderr(&shown)
    );
}

#[test]
fn off_warns_when_the_pre_push_hook_predates_the_switch() {
    let fixture = Fixture::new();
    let hook = fixture.target.join("hooks/pre-push");
    fs::create_dir_all(hook.parent().unwrap()).unwrap();
    for (text, warns) in [
        ("#!/bin/sh\n", true),
        ("#!/bin/sh\nbrigade work rails check\n", false),
    ] {
        fs::write(&hook, text).unwrap();
        fixture.run(&["on"]);
        let off = fixture.run(&["off"]);
        assert_eq!(
            stderr(&off).contains("warning: hooks/pre-push predates the rails switch"),
            warns
        );
    }
}

#[test]
fn off_in_a_subdirectory_warns_about_the_hook_root() {
    let fixture = Fixture::new();
    git_init(&fixture.target);
    let package = fixture.target.join("pkg");
    wire(&package);
    let root_off = fixture.run(&["off"]);
    assert!(!stderr(&root_off).contains("repository root"));
    fixture.run(&["on"]);
    for _ in 0..2 {
        let off = fixture.run_at(&package, &["off"]);
        let err = stderr(&off);
        assert!(
            err.contains("the pre-push hook checks the repository root"),
            "{err}"
        );
        assert!(err.contains("still active there"), "{err}");
        assert!(!err.contains("work rails off --target"), "{err}");
    }
    assert_eq!(fixture.check(), 0);
}

#[test]
fn usage_errors_never_exit_with_the_rails_off_status() {
    let fixture = Fixture::new();
    for args in [&["reset"][..], &["check", "--force"], &[]] {
        assert_eq!(fixture.run(args).status.code(), Some(2), "{args:?}");
    }
}

#[cfg(unix)]
#[test]
fn a_symlinked_target_shares_the_real_repository_entry() {
    let fixture = Fixture::new();
    let alias = fixture.base.join("alias");
    std::os::unix::fs::symlink(&fixture.target, &alias).unwrap();
    assert_eq!(fixture.run_at(&alias, &["off"]).status.code(), Some(0));
    assert_eq!(fixture.check(), 3);
    assert_eq!(fixture.run_at(&alias, &["on"]).status.code(), Some(0));
    assert_eq!(fixture.check(), 0);
}

#[cfg(unix)]
#[test]
fn the_record_is_owner_only_under_any_umask() {
    use std::os::unix::fs::PermissionsExt;

    for umask in ["000", "002", "022", "077"] {
        let fixture = Fixture::new();
        let output = Command::new("sh")
            .args(["-c", "umask \"$1\"; shift; exec \"$@\"", "sh", umask])
            .arg(env!("CARGO_BIN_EXE_brigade"))
            .args(["work", "rails", "off", "--target"])
            .arg(&fixture.target)
            .env("HOME", &fixture.home)
            .env_remove("XDG_CONFIG_HOME")
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", stderr(&output));
        let mode = fs::metadata(fixture.record()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "umask {umask}");
    }
}

#[cfg(target_os = "linux")]
mod record_location {
    use std::os::unix::fs::symlink;

    use super::*;

    fn assert_refused(fixture: &Fixture, detail: &str) {
        let before = tree(&fixture.target);
        assert_eq!(fixture.check(), 0);
        let off = fixture.run(&["off"]);
        assert_eq!(off.status.code(), Some(2));
        assert!(stderr(&off).contains(detail), "{}", stderr(&off));
        assert_eq!(tree(&fixture.target), before);
    }

    fn entry_for(fixture: &Fixture) -> String {
        json!({"version": 1, "rails_off": {fixture.target.to_str().unwrap(): {}}}).to_string()
    }

    #[test]
    fn inside_the_target_is_ignored_and_refused() {
        let mut fixture = Fixture::new();
        fixture.config_root = Some(fixture.target.join("config-home"));
        fixture.write_record(&entry_for(&fixture));
        assert_refused(&fixture, "sits inside the repository at or above");
    }

    #[test]
    fn linked_into_an_enclosing_checkout_is_ignored_and_refused() {
        let mut fixture = Fixture::new();
        let outer = fixture.base.join("outer");
        fixture.target = outer.join("nested/repo");
        wire(&fixture.target);
        git_init(&outer);
        fs::create_dir_all(outer.join("settings")).unwrap();
        let link = fixture.base.join("config-home");
        symlink(outer.join("settings"), &link).unwrap();
        fixture.config_root = Some(link);
        let record = fixture.write_record(&entry_for(&fixture));
        assert_refused(&fixture, "sits inside the repository at or above");
        assert_eq!(fs::read_to_string(record).unwrap(), entry_for(&fixture));
    }

    #[test]
    fn a_link_held_inside_the_target_is_refused_even_when_it_points_outside() {
        let mut fixture = Fixture::new();
        let outside = fixture.base.join("outside.json");
        fs::write(&outside, entry_for(&fixture)).unwrap();
        let dir = fixture.target.join("config-home/brigade");
        fs::create_dir_all(&dir).unwrap();
        symlink(&outside, dir.join("work-rails.json")).unwrap();
        fixture.config_root = Some(fixture.target.join("config-home"));
        assert_refused(&fixture, "sits inside the repository at or above");
        assert_eq!(fs::read_to_string(&outside).unwrap(), entry_for(&fixture));
    }

    #[test]
    fn a_linked_record_is_read_but_never_replaced() {
        let fixture = Fixture::new();
        let real = fixture.base.join("dotfiles.json");
        fs::write(&real, entry_for(&fixture)).unwrap();
        let record = fixture.record();
        fs::create_dir_all(record.parent().unwrap()).unwrap();
        symlink(&real, &record).unwrap();
        assert_eq!(fixture.check(), 3);
        for action in ["on", "off"] {
            let output = fixture.run(&[action]);
            assert_eq!(output.status.code(), Some(2));
            assert!(stderr(&output).contains("it is a symbolic link"));
        }
        assert!(fs::symlink_metadata(&record).unwrap().is_symlink());
        assert_eq!(fs::read_to_string(&real).unwrap(), entry_for(&fixture));
    }

    #[test]
    fn a_missing_config_root_is_an_error_only_for_changes() {
        let fixture = Fixture::new();
        for (action, code) in [("check", 0), ("show", 0), ("off", 2), ("on", 2)] {
            let mut command = fixture.command(&fixture.target, &[action]);
            let output = command.env_remove("HOME").output().unwrap();
            assert_eq!(output.status.code(), Some(code), "{action}");
        }
    }
}

#[cfg(unix)]
#[test]
fn a_symlinked_ancestor_inside_target_cannot_hide_the_rails_record() {
    use std::os::unix::fs::symlink;

    let mut fixture = Fixture::new();
    let outside = fixture.base.join("outside-config");
    fs::create_dir_all(outside.join("brigade")).unwrap();
    let entry = json!({"version": 1, "rails_off": {fixture.target.to_str().unwrap(): {}}});
    let record = outside.join("brigade/work-rails.json");
    fs::write(&record, entry.to_string()).unwrap();
    symlink(&outside, fixture.target.join("config-home")).unwrap();
    fixture.config_root = Some(fixture.target.join("config-home"));

    let off = fixture.run(&["off"]);
    assert_eq!(off.status.code(), Some(2), "{}", stderr(&off));
    assert!(
        stderr(&off).contains("sits inside the repository at or above"),
        "{}",
        stderr(&off)
    );
    assert_eq!(fs::read_to_string(&record).unwrap(), entry.to_string());
}
