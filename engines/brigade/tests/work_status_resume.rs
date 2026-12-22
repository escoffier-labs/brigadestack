//! `brigade work status` and `brigade work resume` against temporary workspaces and homes.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{Value, json};
use tempfile::TempDir;

struct Fixture {
    _root: TempDir,
    base: PathBuf,
    home: PathBuf,
    target: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let base = root.path().canonicalize().unwrap();
        let (home, target) = (base.join("home"), base.join("repo"));
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&target).unwrap();
        Self {
            _root: root,
            base,
            home,
            target,
        }
    }

    fn write(&self, rel: &str, text: &str) -> PathBuf {
        write(&self.target.join(rel), text)
    }

    fn json(&self, rel: &str, value: Value) -> PathBuf {
        self.write(rel, &value.to_string())
    }

    fn git(&self, args: &[&str]) {
        let status = Command::new("git")
            .arg("-C")
            .arg(&self.target)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?}");
    }

    fn command(&self, args: &[&str]) -> Command {
        let bin = self.base.join("bin");
        fs::create_dir_all(&bin).unwrap();
        #[cfg(unix)]
        let path = {
            let git = bin.join("git");
            if !git.exists() {
                if let Some(found) =
                    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
                        .map(|dir| dir.join("git"))
                        .find(|candidate| candidate.is_file())
                {
                    std::os::unix::fs::symlink(found, &git).unwrap();
                }
            }
            vec![bin.clone()]
        };
        #[cfg(not(unix))]
        let path = {
            let mut path = vec![bin];
            path.extend(
                std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
                    .filter(|dir| !dir.join("codex").exists()),
            );
            path
        };
        let mut command = Command::new(env!("CARGO_BIN_EXE_brigade"));
        command
            .arg("work")
            .args(args)
            .arg("--target")
            .arg(&self.target)
            .current_dir(&self.home)
            .env("PATH", std::env::join_paths(path).unwrap())
            .env("HOME", &self.home)
            .env("USERPROFILE", &self.home)
            .env("LOCALAPPDATA", self.home.join("local"))
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env_remove("XDG_CONFIG_HOME");
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    fn text(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        stdout(&output)
    }

    fn payload(&self, command: &str) -> Value {
        serde_json::from_str(&self.text(&[command, "--json"])).unwrap()
    }

    fn path(&self, rel: &str) -> String {
        self.target.join(rel).display().to_string()
    }

    #[cfg(unix)]
    fn add_codex(&self) -> String {
        use std::os::unix::fs::PermissionsExt;
        let codex = write(&self.base.join("bin/codex"), "#!/bin/sh\n");
        fs::set_permissions(&codex, fs::Permissions::from_mode(0o755)).unwrap();
        codex.display().to_string()
    }

    fn add_run(&self, name: &str, started: &str, final_text: &str) {
        self.json(
            &format!(".brigade/runs/{name}/run.json"),
            json!({"started_at": started, "status": "ok", "task": "review"}),
        );
        self.write(&format!(".brigade/runs/{name}/final.txt"), final_text);
    }

    fn add_session(&self, id: &str, fields: Value) {
        let mut payload = json!({"id": id});
        let extra = fields.as_object().unwrap().clone();
        payload.as_object_mut().unwrap().extend(extra);
        self.json(&format!(".brigade/work/{id}/session.json"), payload);
    }

    fn add_tasks(&self) {
        self.json(
            ".brigade/work/tasks.json",
            json!({"version": 2, "edges": [
                {"source": "t1", "target": "t2", "type": "blocks"},
                {"source": "t9", "target": "t2", "type": "blocks"}
            ], "tasks": [
                {"id": "t1", "text": "Ready one", "status": "pending", "created_at": "2026-01-01"},
                {"id": "t2", "text": "Waiting", "status": "pending", "created_at": "2026-01-02"},
                {"id": "t3", "text": "Held  long ago", "status": "in_progress", "assignee": "ada",
                 "created_at": "2026-01-03",
                 "claim": {"actor": "ada", "claim_id": "c1", "claimed_at": "2026-01-03T00:00:00+00:00"}},
                {"id": "t4", "text": "Finished", "status": "done", "created_at": "2026-01-04"}
            ]}),
        );
    }
}

fn write(path: &Path, text: &str) -> PathBuf {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
    path.to_path_buf()
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

/// Every path under `dir` with its bytes, to prove a command wrote nothing.
fn tree(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.push((path.clone(), Vec::new()));
            found.extend(tree(&path));
        } else {
            found.push((path.clone(), fs::read(path).unwrap()));
        }
    }
    found.sort();
    found
}

#[track_caller]
fn has(text: &str, line: &str) {
    assert!(
        text.lines().any(|found| found == line),
        "no {line:?} in\n{text}"
    );
}

#[test]
fn resume_reports_an_empty_unwired_target() {
    let fixture = Fixture::new();
    let target = fixture.target.display();
    assert_eq!(
        fixture.text(&["resume"]),
        format!(
            "work resume: {target}\nactive_session: none\nlatest_session: none ({})\ndogfood_ready: False\ndogfood_target: {target}\ndogfood_artifacts: {}\nlatest_run: none\nnext: none\nsuggested_command: brigade work next --target {target}\n",
            fixture.path(".brigade/work"),
            fixture.path(".brigade/runs"),
        )
    );
    let payload = fixture.payload("resume");
    for key in [
        "active_session",
        "latest_session",
        "next",
        "session_resume",
        "brief_error",
    ] {
        assert_eq!(payload[key], Value::Null, "{key}");
    }
    assert_eq!(
        payload["suggested_command"],
        format!("brigade work next --target {}", fixture.target.display())
    );
    assert_eq!(payload["brief"]["next_source"], "default_review");
    assert_eq!(tree(&fixture.target), [], "nothing is created");
}

#[test]
fn resume_reports_the_active_session_and_harness_pointer() {
    let fixture = Fixture::new();
    fixture.add_run(
        "r1",
        "2026-05-26T12:10:00Z",
        "Done.\n\nNext step: Build resume.\n",
    );
    fixture.add_session(
        "s1",
        json!({"status": "ended", "title": "Earlier", "started_at": "2026-05-25", "ended_at": "2026-05-25T09"}),
    );
    fixture.add_session(
        "s2",
        json!({"status": "active", "title": "Active Work", "started_at": "2026-05-26",
               "notes": [{"text": "one"}, {"text": "two\nlines"}]}),
    );
    fixture.write(".brigade/work/current", "s2\n");
    let project = fixture.home.join(".claude/projects/p");
    let cwd = fixture.target.to_str().unwrap();
    write(
        &project.join("mine.jsonl"),
        &format!(
            "{}\nprivate body\n",
            json!({"sessionId": "claude-1", "cwd": cwd})
        ),
    );
    write(
        &project.join("other.jsonl"),
        &json!({"sessionId": "claude-2", "cwd": fixture.home}).to_string(),
    );
    write(&project.join("bad.jsonl"), "not json\n");

    let text = fixture.text(&["resume"]);
    let session = fixture.path(".brigade/work/s2");
    let expected = format!(
        "active_session: {session}\nactive_session_status: active\nactive_session_title: Active Work\nactive_session_started: 2026-05-26\nactive_session_notes: 2\nactive_session_latest_note: two lines\ndogfood_ready: False\n"
    );
    assert!(text.contains(&expected), "{text}");
    has(&text, "next: Build resume.");
    has(
        &text,
        &format!(
            "suggested_command: brigade work end --target {} --note \"...\" --handoff",
            fixture.target.display()
        ),
    );
    assert!(
        !text.contains("claude"),
        "Python prints no harness pointer here"
    );

    let raw = fixture.text(&["resume", "--json"]);
    assert!(!raw.contains("private body"));
    let payload: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(payload["active_session"]["valid"], true);
    assert_eq!(payload["active_session"]["latest_note"], "two\nlines");
    assert_eq!(
        payload["session_resume"],
        json!({"harness": "claude", "session_id": "claude-1", "command": "claude --resume claude-1",
               "metadata": "~/.claude/projects/p/mine.jsonl"})
    );
}

#[test]
fn resume_suggests_the_latest_next_step_and_carries_the_task_brief() {
    let fixture = Fixture::new();
    fixture.add_run("old", "2026-05-01", "Next step: Old.\n");
    fixture.add_run("new", "2026-05-02", "Finished.\n");
    fixture.write(
        ".brigade/runs/new/summary.md",
        "## Next\n\nShip it, don't wait\n",
    );
    fixture.add_session(
        "s1",
        json!({"status": "ended", "title": "Ended Work", "started_at": "a", "ended_at": "b",
               "note": "done", "handoff": "/inbox/x.md"}),
    );
    fixture.write(".brigade/work/broken/session.json", "{");
    fixture.add_tasks();

    let output = fixture.run(&["resume"]);
    let text = stdout(&output);
    assert_eq!(stderr(&output), "skipped: 1\n");
    has(&text, "active_session: none");
    has(&text, "latest_session_title: Ended Work");
    has(&text, "latest_session_note: done");
    has(&text, "latest_session_handoff: /inbox/x.md");
    has(&text, "next: Ship it, don't wait");
    has(&text, "suggested_command: none");
    assert!(!text.contains("brigade work next"));

    let payload = fixture.payload("resume");
    assert_eq!(payload["suggested_command"], Value::Null);
    assert_eq!(payload["dogfood"]["next_source"], "summary");
    assert_eq!(payload["skipped_sessions"], 1);
    assert_eq!(payload["brief"]["task_id"], "t1");
    assert_eq!(payload["brief"]["next"], "Ready one");

    // `work status` reads the final report only, as Python does.
    has(&fixture.text(&["status"]), "next: none");
}

#[test]
fn unreadable_state_is_reported_as_invalid_or_an_error() {
    let fixture = Fixture::new();
    fixture.write(".brigade/work/current", "gone");
    fixture.write(".brigade/work/tasks.json", "{");
    fixture.write(".brigade/dogfood.toml", "handoff = 'yes'\n");
    let text = fixture.text(&["resume"]);
    has(
        &text,
        &format!(
            "active_session: invalid ({})",
            fixture.path(".brigade/work/gone")
        ),
    );
    has(&text, "dogfood_error: handoff must be true or false");
    has(
        &text,
        &format!(
            "suggested_command: brigade work next --target {}",
            fixture.target.display()
        ),
    );
    let payload = fixture.payload("resume");
    assert_eq!(payload["active_session"]["valid"], false);
    assert_eq!(payload["brief"], Value::Null);
    assert!(payload["brief_error"].as_str().unwrap().contains("corrupt"));
    assert_eq!(payload["dogfood"]["ready"], false);

    let status = fixture.run(&["status"]);
    assert_eq!(status.status.code(), Some(2));
    assert!(stderr(&status).contains("task ledger is corrupt"));
    assert_eq!(
        stdout(&status),
        format!("work: {}\ngit: unavailable\n", fixture.target.display())
    );
    let status = fixture.run(&["status", "--json"]);
    assert_eq!(status.status.code(), Some(2));
    let error: Value = serde_json::from_str(&stdout(&status)).unwrap();
    assert!(
        error.get("tasks").is_none(),
        "no counts for a broken ledger"
    );
}

#[test]
fn a_missing_target_and_bad_flags_exit_2() {
    let fixture = Fixture::new();
    fs::remove_dir(&fixture.target).unwrap();
    for command in ["resume", "status"] {
        let output = fixture.run(&[command, "--json"]);
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(
            stderr(&output),
            format!(
                "error: --target is not a directory: {}\n",
                fixture.target.display()
            )
        );
        let output = fixture.run(&[command, "--campaign", "x"]);
        assert_eq!(output.status.code(), Some(2), "Python has no such flag");
    }
    for limit in ["0", "-1"] {
        let output = fixture.run(&["status", "--limit", limit]);
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(
            stderr(&output),
            "error: --limit must be a positive integer\n"
        );
    }
    let unported = fixture.run(&["doctor"]);
    assert_eq!(
        unported.status.code(),
        Some(3),
        "`work doctor` is not ported"
    );
}

#[cfg(unix)]
#[test]
fn status_text_reports_repo_claims_dogfood_and_work_state() {
    let fixture = Fixture::new();
    fixture.git(&["init", "-q", "-b", "trunk"]);
    fixture.write(".gitignore", ".brigade/\n");
    let tracked = fixture.write("tracked.txt", "one\n");
    fixture.git(&["add", "."]);
    fixture.git(&["commit", "-q", "-m", "x"]);
    fs::write(tracked, "two\n").unwrap();
    fixture.write("a.txt", "");
    fixture.write("b.txt", "");
    let codex = fixture.add_codex();
    fixture.json(
        ".brigade/config.json",
        json!({"version": 1, "depth": "repo", "harnesses": [], "work": {"mode": "observe"}}),
    );
    fixture.write(".brigade/dogfood.toml", "timeout_seconds = 33\n");
    fixture.add_run(
        "r1",
        "2026-05-26T12:00:00Z",
        "Done.\n\nNext step: Build work start.\n",
    );
    fixture.add_tasks();
    fixture.json(
        ".brigade/work/verify-runs/v1/receipt.json",
        json!({"run_id": "v1", "status": "completed", "started_at": "2026-05-26T13:00:00Z"}),
    );
    fs::create_dir_all(fixture.target.join(".brigade/work/verify-runs/v2")).unwrap();

    let before = (tree(&fixture.target), tree(&fixture.home));
    let text = fixture.text(&["status", "--limit", "2"]);
    let target = fixture.target.display();
    let head = format!(
        "work: {target}\nrepo: {target}\nbranch: trunk\ndirty_files: 3\n   M tracked.txt\n  ?? a.txt\n  ... 1 more\nstale_claims: 1 (after 24h)\n- claim t3 holder=ada age_hours="
    );
    assert!(text.starts_with(&head), "{text}");
    for line in [
        "dogfood: ready".to_string(),
        format!("dogfood_config: {}", fixture.path(".brigade/dogfood.toml")),
        format!("codex: {codex}"),
        format!("handoff_inbox: {}", fixture.path(".codex/memory-handoffs")),
        format!(
            "latest_run: 2026-05-26T12:00:00Z [ok] {}",
            fixture.path(".brigade/runs/r1")
        ),
        "latest_task: review".to_string(),
        "next: Build work start.".to_string(),
        "work_mode: observe".to_string(),
        "safety_rails: on".to_string(),
        "active_claims: 1".to_string(),
        "task_next: Ready one (source=task_ledger)".to_string(),
        "active_session: none".to_string(),
        "verify_receipts: 1 saved, 1 unreadable; latest v1 [completed] 2026-05-26T13:00:00Z"
            .to_string(),
    ] {
        has(&text, &line);
    }
    assert!(text.contains(
        "tasks: 4 total, 2 pending, 1 ready, 1 blocked, 0 cycles, 1 missing dependencies\n"
    ));
    assert!(text.contains("\nnot_checked: verify receipt signatures"));
    fixture.text(&["status", "--json"]);
    fixture.text(&["resume"]);
    assert_eq!((tree(&fixture.target), tree(&fixture.home)), before);
}

#[cfg(unix)]
#[test]
fn status_never_runs_the_configured_fsmonitor() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = Fixture::new();
    let marker = fixture.base.join("ran");
    let hook = write(
        &fixture.base.join("monitor"),
        &format!("#!/bin/sh\ntouch '{}'\n", marker.display()),
    );
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    fixture.git(&["init", "-q"]);
    fixture.write("a.txt", "");
    fixture.git(&["add", "a.txt"]);
    let config = fixture.target.join(".git/config");
    let text = fs::read_to_string(&config).unwrap();
    let setting = format!("{text}[core]\n\tfsmonitor = {}\n", hook.display());
    fs::write(&config, setting).unwrap();
    fixture.git(&["status", "--short"]);
    assert!(marker.exists(), "plain git status runs the hook");
    fs::remove_file(&marker).unwrap();

    has(&fixture.text(&["status"]), "  A  a.txt");
    assert!(!marker.exists());
}

#[test]
fn status_json_marks_unknown_values_as_null_not_zero() {
    let fixture = Fixture::new();
    let payload = fixture.payload("status");
    assert_eq!(payload["git"], json!({"available": false}));
    assert_eq!(payload["config_loaded"], false);
    assert_eq!(payload["work_mode"], "strict");
    assert_eq!(payload["rails"], "on");
    assert_eq!(payload["tasks"]["exists"], false);
    assert_eq!(payload["verify"]["latest"], Value::Null);
    assert_eq!(payload["next_source"], "default_review");
    assert!(payload["not_checked"].as_array().unwrap().len() > 3);
    let text = fixture.text(&["status"]);
    has(
        &text,
        "work_mode: strict (default: no readable .brigade/config.json)",
    );
    has(
        &text,
        &format!(
            "dogfood_config: {} (missing)",
            fixture.path(".brigade/dogfood.toml")
        ),
    );
    has(&text, "codex: missing");

    // A corrupt index makes `git status` fail while the repository is still found.
    fixture.git(&["init", "-q"]);
    fixture.write(".git/index", "garbage");
    let payload = fixture.payload("status");
    assert_eq!(payload["git"]["available"], true);
    assert_eq!(payload["git"]["dirty_count"], Value::Null);
    has(
        &fixture.text(&["status"]),
        "dirty_files: unknown (git status failed)",
    );
}

#[test]
fn status_json_reports_claims_sessions_and_rails() {
    let fixture = Fixture::new();
    fixture.add_tasks();
    fixture.json(
        ".brigade/config.json",
        json!({"version": 1, "depth": "repo", "harnesses": [], "work": {"rails": "off"}}),
    );
    fixture.add_session(
        "s1",
        json!({"status": "active", "started_at": "2026-01-01"}),
    );
    fixture.write(".brigade/work/current", "s1");
    let off = fixture.run(&["rails", "off"]);
    assert_eq!(off.status.code(), Some(0), "{}", stderr(&off));

    let payload = fixture.payload("status");
    assert_eq!(payload["rails"], "off");
    assert!(
        payload["rails_warning"]
            .as_str()
            .unwrap()
            .contains("is ignored")
    );
    assert_eq!(payload["claims"]["active"][0]["assignee"], "ada");
    assert_eq!(payload["claims"]["stale"][0]["task_id"], "t3");
    assert_eq!(payload["active_session"]["id"], "s1");
    assert_eq!(payload["latest_session"]["id"], "s1");
    assert_eq!(payload["task_id"], "t1");
    assert_eq!(
        payload["suggested_command"],
        format!(
            "brigade work end --target {} --note \"...\" --handoff",
            fixture.target.display()
        )
    );
    let output = fixture.run(&["status"]);
    has(&stdout(&output), "safety_rails: off");
    assert!(stderr(&output).starts_with("warning: .brigade/config.json sets work.rails"));
}

#[test]
fn a_dogfood_config_can_point_at_another_workspace() {
    let fixture = Fixture::new();
    let other = fixture.base.join("other");
    fs::create_dir_all(&other).unwrap();
    fixture.write(
        ".brigade/dogfood.toml",
        "target = '../other'\nartifacts_dir = './out//runs'\nhandoff = False\n",
    );
    let text = fixture.text(&["status"]);
    has(&text, &format!("dogfood_target: {}", other.display()));
    has(
        &text,
        &format!("dogfood_artifacts: {}", fixture.path("out/runs")),
    );
    assert!(!text.contains("handoff_inbox:"));

    fixture.write(".brigade/dogfood.toml", "agent_cli = 'nope'\n");
    has(
        &fixture.text(&["status"]),
        "dogfood: not ready (agent_cli is unknown: 'nope')",
    );
}

#[cfg(unix)]
#[test]
fn resume_refuses_unconfined_pointer_and_dangling_pointer_symlink() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    let outside = fixture.base.join("outside-session");
    write(
        &outside.join("session.json"),
        &json!({"id": "secret", "status": "active", "title": "OUTSIDE_SECRET_TITLE"}).to_string(),
    );
    fs::create_dir_all(fixture.target.join(".brigade/work")).unwrap();

    for pointer in [
        "../outside-session".to_string(),
        outside.display().to_string(),
        "   ".to_string(),
        ".".to_string(),
        "..".to_string(),
    ] {
        fixture.write(".brigade/work/current", &pointer);
        let text = fixture.text(&["resume"]);
        assert!(
            text.contains("active_session: invalid"),
            "pointer {pointer:?} must be invalid:\n{text}"
        );
        assert!(
            !text.contains("OUTSIDE_SECRET_TITLE"),
            "pointer {pointer:?} leaked outside session:\n{text}"
        );
    }

    fs::remove_file(fixture.target.join(".brigade/work/current")).unwrap();
    symlink(
        fixture.base.join("missing-target"),
        fixture.target.join(".brigade/work/current"),
    )
    .unwrap();
    let text = fixture.text(&["resume"]);
    assert!(
        text.contains("active_session: invalid"),
        "dangling pointer symlink must be invalid, not none:\n{text}"
    );
}

#[test]
fn status_surfaces_invalid_work_mode_warning() {
    let fixture = Fixture::new();
    fixture.json(
        ".brigade/config.json",
        json!({"version": 1, "depth": "repo", "harnesses": [], "work": {"mode": "bogus"}}),
    );
    let payload = fixture.payload("status");
    assert_eq!(payload["work_mode"], "strict");
    assert!(
        payload["work_mode_warning"]
            .as_str()
            .is_some_and(|warning| warning.contains("work.mode is invalid")),
        "{payload}"
    );
    has(
        &fixture.text(&["status"]),
        "work_mode_warning: work.mode is invalid; using strict",
    );
}

#[test]
fn next_with_ready_work_does_not_suggest_itself() {
    let fixture = Fixture::new();
    fixture.add_tasks();
    let output = fixture.run(&["next"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    has(&text, "suggested_command: none");
    assert!(!text.contains("brigade work next --target"));
    let payload = fixture.payload("next");
    assert_eq!(payload["suggested_command"], Value::Null);
    assert_eq!(payload["next_source"], "task_ledger");
}

#[test]
fn resume_ignores_inline_placeholder_next_steps() {
    let fixture = Fixture::new();
    fixture.add_tasks();
    fixture.add_run("r1", "2026-05-01", "Done.\n\nNext step: None\n");

    // An inline placeholder is not a real step, so the ledger fallback applies.
    let payload = fixture.payload("resume");
    assert_eq!(payload["next"], Value::Null);
    assert_eq!(
        payload["suggested_command"],
        format!("brigade work next --target {}", fixture.target.display())
    );

    // A real summary step is still preferred, with the ledger command omitted.
    fixture.write(
        ".brigade/runs/r1/summary.md",
        "## Next\n\nShip summary step\n",
    );
    let payload = fixture.payload("resume");
    assert_eq!(payload["next"], "Ship summary step");
    assert_eq!(payload["suggested_command"], Value::Null);
}
