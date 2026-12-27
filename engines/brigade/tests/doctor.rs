//! `brigade doctor` against temporary workspaces and homes.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use brigade_cli::doctor::DEFERRED;
use serde_json::{Value, json};
use tempfile::TempDir;

const SKILL: &str = include_str!("../../../src/brigade/templates/skills/brigade-work/SKILL.md");

struct Fixture {
    root: TempDir,
    home: PathBuf,
    target: PathBuf,
}

impl Fixture {
    fn empty() -> Self {
        let root = TempDir::new().unwrap();
        let base = root.path().canonicalize().unwrap();
        let (home, target) = (base.join("home"), base.join("repo"));
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&target).unwrap();
        // The recall-audience check warns about group-writable homes, which umask 0002 creates.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self { root, home, target }
    }

    /// A Claude workspace that passes every ported check except the unwired push gate.
    fn wired() -> Self {
        let fixture = Self::empty();
        fixture.config(json!({"mode": "off"}));
        for (path, text) in [
            (
                "AGENTS.md",
                "# Rules\n\n## Definition of Done\n\nWrite a memory handoff.\n",
            ),
            ("CLAUDE.md", "@AGENTS.md\n"),
            ("MEMORY.md", "- [One](memory/cards/one.md)\n"),
            ("TOOLS.md", "tools\n"),
            ("USER.md", "user\n"),
            ("SAFETY_RULES.md", "rules\n"),
            ("INSTALL_FOR_AGENTS.md", "install\n"),
            ("memory/cards/one.md", "# One\n"),
            (".claude/skills/brigade-work/SKILL.md", SKILL),
            (".claude/skills/ultra-work-scout/SKILL.md", "scout\n"),
            (".claude/memory-handoffs/TEMPLATE.md", "template\n"),
            (".claude/memory-handoffs/processed/.gitkeep", ""),
            ("hooks/pre-push", "#!/bin/sh\nbrigade work rails check\n"),
        ] {
            fixture.write(path, text);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let hook = fixture.target.join("hooks/pre-push");
            fs::set_permissions(hook, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let install = fixture.brigade(&["work", "hooks", "install"]);
        assert_eq!(install.status.code(), Some(0), "{install:?}");
        fixture
    }

    fn config(&self, work: Value) {
        let config = json!({
            "version": 1, "depth": "repo", "harnesses": ["claude"], "owner": "claude",
            "includes": [], "work": work
        });
        self.write(".brigade/config.json", &config.to_string());
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.target.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn brigade(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_brigade"))
            .args(args)
            .arg("--target")
            .arg(&self.target)
            .current_dir(&self.home)
            .env("HOME", &self.home)
            .env("USERPROFILE", &self.home)
            .env("LOCALAPPDATA", self.home.join("local"))
            .env("CLAUDE_CONFIG_DIR", self.home.join(".claude"))
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CEILING_DIRECTORIES", self.root.path())
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("CODEX_HOME")
            .env_remove("BRIGADE_RECALL_AUDIENCE")
            .env_remove("CLAUDE_CODE_REMOTE")
            .output()
            .unwrap()
    }

    fn doctor(&self) -> (Option<i32>, Value) {
        let output = self.brigade(&["doctor", "--json"]);
        assert_eq!(String::from_utf8_lossy(&output.stderr), "");
        (
            output.status.code(),
            serde_json::from_slice(&output.stdout).unwrap(),
        )
    }

    /// The statuses and joined details of every row called `name`.
    fn row(&self, name: &str) -> (String, String) {
        find(&self.doctor().1, name)
    }
}

fn find(report: &Value, name: &str) -> (String, String) {
    let rows: Vec<&Value> = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["name"] == name)
        .collect();
    assert_eq!(rows.len(), 1, "{name} in {report:#}");
    let field = |key: &str| rows[0][key].as_str().unwrap().to_string();
    (field("status"), field("detail"))
}

fn with_status(report: &Value, status: &str) -> Vec<String> {
    let rows = report["checks"].as_array().unwrap().iter();
    rows.filter(|row| row["status"] == status)
        .map(|row| row["name"].as_str().unwrap().to_string())
        .collect()
}

fn snapshot(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut found = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path.clone());
                found.insert(path, None);
            } else {
                let bytes = fs::read(&path).unwrap();
                found.insert(path, Some(bytes));
            }
        }
    }
    found
}

#[test]
fn healthy_workspace_exits_0_and_writes_nothing() {
    let fixture = Fixture::wired();
    let before = snapshot(fixture.root.path());
    let (code, report) = fixture.doctor();
    let text = fixture.brigade(&["doctor", "--full"]);
    assert_eq!(snapshot(fixture.root.path()), before);

    assert_eq!(code, Some(0), "{report:#}");
    assert_eq!(text.status.code(), Some(0));
    assert_eq!(with_status(&report, "FAIL"), [""; 0]);
    assert_eq!(
        with_status(&report, "WARN"),
        [
            "security: config",
            "security: evidence bundle",
            "security: evidence ignored",
        ]
    );
    assert_eq!(
        find(&report, "config: .brigade/config.json"),
        (
            "OK".to_string(),
            format!(
                "{}/.brigade/config.json (depth=repo, harnesses=claude, owner=claude, includes=(none), work.mode=off)",
                fixture.target.display()
            )
        )
    );
}

#[test]
fn json_report_has_the_python_schema_and_names_what_was_not_checked() {
    let fixture = Fixture::wired();
    let (_, report) = fixture.doctor();
    let keys: Vec<&String> = report.as_object().unwrap().keys().collect();
    let mut expected = vec![
        "checks",
        "depth",
        "harnesses",
        "not_ported",
        "operator",
        "owner",
        "ready",
        "summary",
        "target",
    ];
    expected.sort_unstable();
    let mut actual: Vec<&str> = keys.iter().map(|key| key.as_str()).collect();
    actual.sort_unstable();
    assert_eq!(actual, expected);
    assert_eq!(report["target"], fixture.target.to_str().unwrap());
    assert_eq!(report["harnesses"], json!(["claude"]));
    assert_eq!(
        (&report["owner"], &report["depth"], &report["operator"]),
        (&json!("claude"), &json!("repo"), &json!(false))
    );
    assert_eq!(report["ready"], true);
    assert_eq!(report["not_ported"], json!(DEFERRED));

    let checks = report["checks"].as_array().unwrap();
    assert_eq!(report["summary"]["total"], checks.len());
    assert_eq!(report["summary"]["manual"], 0);
    let ok = with_status(&report, "OK").len();
    assert_eq!(report["summary"]["ok"], ok);
    for row in checks {
        assert_eq!(row["scope"], "target");
        let detail = row["detail"].as_str().unwrap();
        assert!(detail.contains(fixture.target.to_str().unwrap()), "{row}");
    }

    let (status, detail) = find(&report, "not checked by the Rust CLI");
    assert_eq!(status, "INFO");
    for name in DEFERRED {
        assert!(detail.contains(name));
        assert!(!with_status(&report, "OK").iter().any(|row| row == name));
    }
}

#[test]
fn text_report_condenses_to_actionable_checks_unless_full() {
    let fixture = Fixture::wired();
    fs::remove_file(fixture.target.join("USER.md")).unwrap();
    let render = |args: &[&str]| {
        let output = fixture.brigade(args);
        assert_eq!(output.status.code(), Some(0));
        String::from_utf8(output.stdout).unwrap()
    };
    let target = fixture.target.display();
    let short = render(&["doctor"]);
    assert!(short.starts_with(&format!(
        "brigade doctor: target {target}\n  harnesses: claude (owner=claude, depth=repo)\n"
    )));
    assert!(short.contains("\nwarnings:\n  [warn] bootstrap: USER.md "));
    assert!(short.contains("not checked by the Rust CLI"));
    assert!(short.contains("showing 4 actionable checks; run `brigade doctor --full`"));
    assert!(short.ends_with(" checks, 0 failed, 0 manual\n"));
    assert!(!short.contains("\nok:\n"));

    let full = render(&["doctor", "--full"]);
    assert!(full.contains("\nok:\n  [ok]   "));
    assert!(!full.contains("actionable checks"));
}

#[test]
fn unwired_target_fails_on_the_missing_agents_file() {
    let fixture = Fixture::empty();
    let (code, report) = fixture.doctor();
    assert_eq!(code, Some(1));
    assert_eq!(report["ready"], false);
    assert_eq!(with_status(&report, "FAIL"), ["bootstrap: AGENTS.md"]);
    assert_eq!(report["owner"], Value::Null);
    assert_eq!(report["harnesses"], json!([]));
    assert_eq!(find(&report, "config: .brigade/config.json").0, "WARN");
    assert_eq!(snapshot(&fixture.home), BTreeMap::new());
    assert_eq!(snapshot(&fixture.target), BTreeMap::new());
}

#[test]
fn invalid_config_is_a_failure() {
    let fixture = Fixture::wired();
    for (text, detail) in [
        ("{", "invalid: "),
        (
            r#"{"version": 1, "depth": "deep"}"#,
            "unknown depth: 'deep'",
        ),
        (
            r#"{"version": 1, "depth": "repo", "harnesses": ["nope"]}"#,
            "unknown harness: 'nope'",
        ),
    ] {
        fixture.write(".brigade/config.json", text);
        assert_eq!(fixture.doctor().0, Some(1), "{text}");
        let row = fixture.row("config: .brigade/config.json");
        assert_eq!(row.0, "FAIL");
        assert!(row.1.contains(detail), "{}", row.1);
    }
}

#[test]
fn work_mode_rows_report_the_mode_and_bad_values() {
    let fixture = Fixture::wired();
    assert!(fixture.row("work mode").1.contains(": off: "));
    fixture.config(json!({"mode": "loud", "rails": "off"}));
    let (_, report) = fixture.doctor();
    assert!(find(&report, "work mode").1.contains(": strict: "));
    assert_eq!(find(&report, "work.mode").0, "WARN");
    assert_eq!(find(&report, "work.rails").0, "WARN");
    let rails = find(&report, "safety rails");
    assert_eq!(rails.0, "INFO");
    assert!(rails.1.contains("on: "));
    assert!(
        rails
            .1
            .contains("when Git is configured to use hooks/pre-push")
    );
    fixture.config(json!({}));
    assert_eq!(fixture.row("work.mode").0, "INFO");
}

#[test]
fn hook_checks_are_wired_into_the_report() {
    let fixture = Fixture::wired();
    fixture.config(json!({"mode": "strict"}));
    let (_, report) = fixture.doctor();
    let clean = find(&report, "claude work loop");
    assert!(clean.1.contains("dormancy not checked"), "{}", clean.1);
    assert!(
        !clean.1.contains("state=enforced"),
        "dormancy is not checked, so enforcement is not claimed"
    );
    assert!(
        report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["name"].as_str().unwrap().contains("recall audience"))
    );
    let dormant = find(&report, "outcome loop: dormant");
    assert_eq!(dormant.0, "WARN");
    assert!(dormant.1.contains("with the Python CLI, run"));

    fixture.write("CLAUDE.md", "nothing\n");
    fixture.write(".claude/skills/brigade-work/SKILL.md", "old\n");
    let stale = fixture.row("claude work loop");
    assert_eq!(stale.0, "WARN");
    assert!(stale.1.contains("missing instruction import @AGENTS.md"));
    assert!(stale.1.contains("stale skill"));

    fixture.write(".claude/settings.json", "{");
    let (code, report) = fixture.doctor();
    assert_eq!(code, Some(1));
    let broken = find(&report, "claude work loop");
    assert_eq!(broken.0, "FAIL");
    assert!(broken.1.contains("hook settings error"));
}

#[test]
fn memory_and_inbox_problems_are_reported() {
    let fixture = Fixture::wired();
    fixture.write("memory/cards/big.md", &"x".repeat(200_000));
    fixture.write("memory/cards/blank.md", "");
    fixture.write("MEMORY.md", "[gone](memory/cards/gone.md)\n");
    fixture.write(".pi/memory-handoffs/TEMPLATE.md", "x\n");
    fs::remove_dir_all(fixture.target.join(".claude/memory-handoffs")).unwrap();
    let (code, report) = fixture.doctor();
    assert_eq!(code, Some(1));
    for (name, status, detail) in [
        ("memory-card: budget", "FAIL", "big.md"),
        ("memory-card: empty", "WARN", "blank.md"),
        (
            "memory-index: card links",
            "FAIL",
            "1 broken link: memory/cards/gone.md",
        ),
        ("adapter: orphan: pi inbox", "WARN", "not in config"),
        ("adapter: handoff: claude inbox", "FAIL", "missing at"),
    ] {
        let row = find(&report, name);
        assert_eq!(row.0, status, "{name}");
        assert!(row.1.contains(detail), "{name}: {}", row.1);
    }
}

#[test]
fn task_ledger_readiness_and_brief_are_reported() {
    let fixture = Fixture::wired();
    assert_eq!(fixture.row("work: task ledger").0, "INFO");

    let task = |id: &str, needs: Value| {
        json!({
            "id": id, "text": id, "status": "pending",
            "created_at": "2026-01-01T00:00:00+00:00", "metadata": {"depends_on": needs}
        })
    };
    let write = |tasks: Value| {
        let ledger = json!({"version": 1, "tasks": tasks});
        fixture.write(".brigade/work/tasks.json", &ledger.to_string());
    };
    write(json!([task("a", json!([])), task("b", json!([]))]));
    let (code, report) = fixture.doctor();
    assert_eq!(code, Some(0), "{report:#}");
    assert!(find(&report, "work: task ledger").1.contains("(2 tasks)"));
    assert!(find(&report, "work: readiness").1.contains("2 ready"));
    assert!(find(&report, "work: brief").1.contains("next="));

    fixture.write(".brigade/work/tasks.json", "{");
    let (code, report) = fixture.doctor();
    assert_eq!(code, Some(1));
    assert_eq!(find(&report, "work: task ledger").0, "FAIL");
}

/// Runs `check` with `dir` unreadable; skipped when permissions do not bind, as for root.
#[cfg(unix)]
fn with_unreadable(dir: &Path, check: impl FnOnce()) {
    use std::os::unix::fs::PermissionsExt;
    let set = |mode| fs::set_permissions(dir, fs::Permissions::from_mode(mode)).unwrap();
    set(0o000);
    if fs::read_dir(dir).is_err() {
        check();
    }
    set(0o700);
}

#[cfg(unix)]
#[test]
fn unreadable_task_directory_is_a_failure() {
    let fixture = Fixture::wired();
    fixture.write(".brigade/work/tasks.json", r#"{"version": 1, "tasks": []}"#);
    with_unreadable(&fixture.target.join(".brigade/work"), || {
        let (code, report) = fixture.doctor();
        assert_eq!(code, Some(1));
        let row = find(&report, "work: task ledger");
        assert_eq!(row.0, "FAIL");
        assert!(row.1.contains("unreadable: "), "{}", row.1);
    });
}

#[cfg(unix)]
#[test]
fn unreadable_card_directories_are_a_failure() {
    let fixture = Fixture::wired();
    fixture.write("memory/cards/deep/two.md", "# Two\n");
    for dir in ["memory/cards", "memory/cards/deep"] {
        with_unreadable(&fixture.target.join(dir), || {
            let (code, report) = fixture.doctor();
            assert_eq!(code, Some(1), "{dir}");
            let row = find(&report, "memory: cards/");
            assert_eq!(row.0, "FAIL", "{dir}");
            assert!(row.1.contains("unreadable: "), "{}", row.1);
            assert!(!report.to_string().contains("memory-card: budget"));
        });
    }
}

#[test]
fn git_worktree_and_push_gate_are_reported() {
    let fixture = Fixture::wired();
    assert_eq!(fixture.row("git: worktree").0, "INFO");
    let init = Command::new("git")
        .args(["init", "-q"])
        .arg(&fixture.target)
        .env("HOME", &fixture.home)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .status()
        .unwrap();
    assert!(init.success());
    let (_, report) = fixture.doctor();
    let worktree = find(&report, "git: worktree");
    assert_eq!(worktree.0, "OK");
    assert!(worktree.1.contains("main work tree at"));
    let gate = find(&report, "verify push gate");
    assert_eq!(gate.0, "INFO");
    assert!(gate.1.contains("mode=off"));
}

/// A stand-in `git` that translates its errors, since CI hosts may lack other locales.
#[cfg(unix)]
#[test]
fn a_translated_git_still_reports_a_missing_repository() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::wired();
    let bin = fixture.root.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let git = bin.join("git");
    fs::write(
        &git,
        "#!/bin/sh\n\
         if [ \"$LC_ALL\" = C ]; then echo 'fatal: not a git repository' >&2\n\
         else echo 'Schwerwiegend: Kein Git-Repository' >&2; fi\n\
         exit 128\n",
    )
    .unwrap();
    fs::set_permissions(&git, fs::Permissions::from_mode(0o755)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_brigade"))
        .args(["doctor", "--json", "--target"])
        .arg(&fixture.target)
        .env("HOME", &fixture.home)
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .env("LC_ALL", "de_DE.UTF-8")
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let worktree = find(&report, "git: worktree");
    assert_eq!(worktree.0, "INFO", "{}", worktree.1);
    assert!(!report.to_string().contains("could not inspect the hook"));
}

#[test]
fn ported_flags_work_and_unknown_flags_exit_2() {
    let fixture = Fixture::wired();
    for flags in [
        &["--operator"][..],
        &["--agent"],
        &["--agent", "--json"],
        &["--cwd", "."],
        &["--harness", "codex"],
        &["--harness", "openclaw"],
        &["--harness", "hermes"],
        &["--harness", "generic"],
    ] {
        let output = fixture.brigade(&[&["doctor"], flags].concat());
        let code = output.status.code();
        assert!(
            matches!(code, Some(0) | Some(1)),
            "{flags:?}: exit={code:?} stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stderr.is_empty(), "{flags:?}");
        assert!(!output.stdout.is_empty(), "{flags:?}");
    }
    for flags in [&["--bogus"][..], &["--harness", "claude"]] {
        let output = fixture.brigade(&[&["doctor"], flags].concat());
        assert_eq!(output.status.code(), Some(2), "{flags:?}");
    }
}

#[test]
fn operator_flag_includes_host_global_checks_and_openclaw_config() {
    let fixture = Fixture::empty();
    fixture.write("AGENTS.md", "# Project\n\n## Commands\n\n- test\n");
    let openclaw_dir = fixture.home.join(".openclaw");
    fs::create_dir_all(&openclaw_dir).unwrap();
    fs::write(
        openclaw_dir.join("openclaw.json"),
        r#"{"plugins":{"entries":{"a":{}}},"agents":{"defaults":{"model":{"primary":"test-model"}}}}"#,
    )
    .unwrap();

    let output = fixture.brigade(&["doctor", "--harness", "openclaw", "--operator", "--json"]);
    assert_eq!(output.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["operator"], true);
    assert_eq!(find(&report, "openclaw: config").0, "OK");
    assert_eq!(find(&report, "openclaw: primary model").1, "test-model");
    assert!(
        report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["scope"] == "operator")
    );
}

#[test]
fn agent_mode_emits_structured_json_and_text() {
    let fixture = Fixture::wired();
    let json_out = fixture.brigade(&["doctor", "--agent", "--json"]);
    assert_eq!(json_out.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(report["mode"], "agent");
    assert_eq!(report["ready"], true);
    assert!(report["summary"]["line"].is_string());
    assert!(report["findings"].is_array());

    let text_out = fixture.brigade(&["doctor", "--agent"]);
    assert_eq!(text_out.status.code(), Some(0));
    let text = String::from_utf8(text_out.stdout).unwrap();
    assert!(text.contains("brigade doctor --agent: target "));
    assert!(text.contains("summary:"));
}

#[test]
fn hermes_codex_mcp_receipts_and_budget_checks_run() {
    let fixture = Fixture::empty();
    fixture.write("AGENTS.md", "# Project\n\n## Commands\n\n- test\n");
    fixture.write(
        ".brigade/mcp.json",
        r#"{"mcpServers":{"local":{"command":"echo"}}}"#,
    );
    fixture.write(".brigade/handoff-sources.json", r#"{"sources":["claude"]}"#);
    fixture.write(
        ".brigade/hermes/workspace.harness.json",
        r#"{"workspace":{"handoff_inbox":".hermes/memory-handoffs"}}"#,
    );
    fixture.write(
        ".brigade/hermes/memory-handoff.harness.json",
        r#"{"memory_handoff":{"inbox_dir":".hermes/memory-handoffs","processed_dir":".hermes/memory-handoffs/processed"}}"#,
    );
    fixture.write(".brigade/hermes/model-lanes.harness.json", "{}");
    fixture.write(".brigade/hermes/README.md", "# Hermes\n");

    let hermes_out = fixture.brigade(&["doctor", "--harness", "hermes", "--json"]);
    assert!(matches!(hermes_out.status.code(), Some(0) | Some(1)));
    let hermes: Value = serde_json::from_slice(&hermes_out.stdout).unwrap();
    assert_eq!(find(&hermes, "hermes: workspace handoff inbox").0, "OK");
    assert_eq!(find(&hermes, "hermes: memory handoff inbox").0, "OK");
    assert_eq!(find(&hermes, "hermes: processed handoff inbox").0, "OK");
    assert_eq!(find(&hermes, "mcp: catalog").0, "OK");
    assert_eq!(find(&hermes, "handoff: sources").0, "OK");
    assert_eq!(find(&hermes, "receipts: verify").0, "OK");
    assert_eq!(find(&hermes, "bootstrap-budget: AGENTS.md").0, "OK");

    let sub = fixture.target.join("nested");
    fs::create_dir_all(&sub).unwrap();
    fs::write(sub.join("AGENTS.md"), "# Nested\n").unwrap();
    let codex_out = fixture.brigade(&[
        "doctor",
        "--harness",
        "codex",
        "--cwd",
        sub.to_str().unwrap(),
        "--json",
    ]);
    assert!(matches!(codex_out.status.code(), Some(0) | Some(1)));
    let codex: Value = serde_json::from_slice(&codex_out.stdout).unwrap();
    let chain = find(&codex, "instruction-chain: codex");
    assert_eq!(chain.0, "OK");
    assert!(chain.1.contains("2 file(s)"), "{}", chain.1);
}

#[test]
fn helium_review_regressions_doctor_agent_legacy_key_codex_cwd_and_openclaw_gating() {
    // 1. doctor --agent --json emits severity == "error" for failing checks + full summary keys
    let bad = Fixture::empty();
    bad.write(
        ".brigade/handoff-sources.json",
        r#"{"sources": "not-an-array"}"#,
    );
    let legacy_key = concat!("graph", "trail_delta_timeout_seconds");
    bad.write(
        ".brigade/config.json",
        &format!(
            r#"{{"version":1,"depth":"minimal","harnesses":[],"owner":"solo","{legacy_key}":0.5}}"#
        ),
    );
    let agent_out = bad.brigade(&["doctor", "--agent", "--json"]);
    assert_eq!(agent_out.status.code(), Some(1));
    let av: Value = serde_json::from_slice(&agent_out.stdout).unwrap();
    assert_eq!(av["ready"], false);
    assert!(av["summary"]["passed"].is_u64());
    assert!(av["summary"]["findings"].is_u64());
    assert!(av["summary"]["suppressed"].is_u64());
    assert!(av["summary"]["info"].is_u64());
    let findings = av["findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|f| f["severity"] == "error"),
        "expected severity='error' on failing check, got {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f["name"] == "unknown config key"
            && f["observed"].as_str().unwrap_or("").contains(legacy_key)),
        "expected legacy timeout key warning, got {findings:?}"
    );

    // 2. doctor --harness codex --cwd ../x returns MANUAL (cwd_parent_component_not_evaluated)
    let codex_bad = bad.brigade(&[
        "doctor",
        "--harness",
        "codex",
        "--cwd",
        "../escape",
        "--json",
    ]);
    assert!(matches!(codex_bad.status.code(), Some(0) | Some(1)));
    let cv: Value = serde_json::from_slice(&codex_bad.stdout).unwrap();
    let chain = find(&cv, "instruction-chain: codex");
    assert_eq!(chain.0, "MANUAL");
    assert!(
        chain.1.contains("cwd_parent_component_not_evaluated"),
        "{}",
        chain.1
    );

    // 3. doctor --harness openclaw without --operator does not emit operator checks
    let oc_no_op = bad.brigade(&["doctor", "--harness", "openclaw", "--json"]);
    let ov: Value = serde_json::from_slice(&oc_no_op.stdout).unwrap();
    let oc_checks = ov["checks"].as_array().unwrap();
    assert!(
        !oc_checks
            .iter()
            .any(|c| c["name"].as_str().unwrap_or("").starts_with("openclaw:")),
        "openclaw operator checks should not run without --operator"
    );

    // 4. hermes: handoff inbox ignored is OK in a git repo when .gitignore has trailing slash
    //    and .hermes/memory-handoffs does not yet exist on disk.
    let hermes_git = Fixture::empty();
    let init = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&hermes_git.target)
        .status()
        .unwrap();
    assert!(init.success());
    hermes_git.write(".gitignore", ".hermes/memory-handoffs/\n");
    hermes_git.write(
        ".brigade/hermes/workspace.harness.json",
        r#"{"workspace":{"handoff_inbox":".hermes/memory-handoffs"}}"#,
    );
    hermes_git.write(
        ".brigade/hermes/memory-handoff.harness.json",
        r#"{"memory_handoff":{"inbox_dir":".hermes/memory-handoffs","processed_dir":".hermes/memory-handoffs/processed"}}"#,
    );
    hermes_git.write(".brigade/hermes/model-lanes.harness.json", "{}");
    hermes_git.write(".brigade/hermes/README.md", "# Hermes\n");
    let hg_out = hermes_git.brigade(&["doctor", "--harness", "hermes", "--json"]);
    let hgv: Value = serde_json::from_slice(&hg_out.stdout).unwrap();
    assert_eq!(find(&hgv, "hermes: handoff inbox ignored").0, "OK");
}
