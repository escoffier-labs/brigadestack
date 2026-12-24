//! Integration tests for C1 verbs: `code`, `evidence`, `guard`, and `completions`.

use std::io::Write;
use std::process::{Command, Output, Stdio};

use brigade_cli::EXIT_NOT_PORTED;
use tempfile::TempDir;

fn brigade_cmd() -> Command {
    Command::new(env!("CARGO_BIN_EXE_brigade"))
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

#[cfg(unix)]
fn write_stub_script(dir: &std::path::Path, name: &str, body: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&path, perms).unwrap();
    path
}

#[test]
fn help_shows_subcommands_for_new_verbs() {
    let cases: &[(&[&str], &[&str])] = &[
        (&["code", "--help"], &["sync", "search", "impact", "export"]),
        (
            &["evidence", "--help"],
            &["init", "search", "show", "doctor", "gitlog"],
        ),
        (&["guard", "--help"], &["scan", "check"]),
        (&["completions", "--help"], &["bash", "zsh", "fish"]),
    ];
    for (args, expected) in cases {
        let output = brigade_cmd().args(*args).output().expect("run brigade");
        assert!(
            output.status.success(),
            "{args:?} failed: {}",
            stderr(&output)
        );
        let help = stdout(&output);
        for token in *expected {
            assert!(
                help.contains(token),
                "expected {token:?} in `{args:?}` help:\n{help}"
            );
        }
    }
}

#[test]
fn verbs_are_no_longer_unported() {
    for args in [
        &["code", "--help"][..],
        &["evidence", "--help"],
        &["guard", "--help"],
        &["completions", "bash"],
    ] {
        let output = brigade_cmd().args(args).output().expect("run brigade");
        assert_ne!(
            output.status.code(),
            Some(i32::from(EXIT_NOT_PORTED)),
            "{args:?} unexpectedly exited 3"
        );
    }
}

#[cfg(unix)]
#[test]
fn code_passthrough_preserves_argv_streams_exit_code_and_target() {
    let tmp = TempDir::new().unwrap();
    let work_dir = tmp.path().join("repo");
    std::fs::create_dir(&work_dir).unwrap();
    let stub = write_stub_script(
        tmp.path(),
        "stub-code-graph",
        r#"
printf 'cwd=%s\n' "$(pwd)"
printf 'argv=%s\n' "$*"
printf 'Usage: brigade-code-graph search <QUERY>\n' >&2
exit 42
"#,
    );

    let output = brigade_cmd()
        .env("BRIGADE_CODE_GRAPH_BIN", &stub)
        .args([
            "code",
            "search",
            "--target",
            work_dir.to_str().unwrap(),
            "my_symbol",
            "--json",
            "--limit",
            "5",
        ])
        .output()
        .expect("run brigade code");

    assert_eq!(output.status.code(), Some(42));
    let out = stdout(&output);
    let canonical_work = work_dir.canonicalize().unwrap();
    assert!(
        out.contains(&format!("cwd={}", canonical_work.display())),
        "expected cwd in stdout:\n{out}"
    );
    assert!(
        out.contains("argv=search my_symbol --json --limit 5"),
        "expected forwarded argv in stdout:\n{out}"
    );
    assert_eq!(
        stderr(&output),
        "Usage: brigade code search <QUERY>\n",
        "expected rebranded usage on stderr"
    );
}

#[test]
fn code_missing_binary_fails_closed_with_actionable_error() {
    let tmp = TempDir::new().unwrap();
    let missing = tmp.path().join("does-not-exist-code-graph");
    let output = brigade_cmd()
        .env("BRIGADE_CODE_GRAPH_BIN", &missing)
        .args(["code", "stats"])
        .output()
        .expect("run brigade code");

    assert_eq!(output.status.code(), Some(127));
    assert!(stdout(&output).is_empty());
    let err = stderr(&output);
    assert!(
        err.contains("BRIGADE_CODE_GRAPH_BIN") && err.contains("missing or non-executable"),
        "unexpected stderr: {err}"
    );

    let empty_override = brigade_cmd()
        .env("BRIGADE_CODE_GRAPH_BIN", "")
        .args(["code", "stats"])
        .output()
        .expect("run brigade code with empty override");
    assert_eq!(empty_override.status.code(), Some(127));
    assert!(stderr(&empty_override).contains("BRIGADE_CODE_GRAPH_BIN"));

    // Managed `brigade setup` bin directory fallback (`$XDG_DATA_HOME/brigade/bin`).
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let managed_data = tmp.path().join("xdg-data");
        let managed_bin_dir = managed_data.join("brigade").join("bin");
        std::fs::create_dir_all(&managed_bin_dir).unwrap();
        write_stub_script(
            &managed_bin_dir,
            "brigade-code-graph",
            "printf 'managed-bin-ok:%s\\n' \"$*\"\n",
        );
        let exe_dir = std::path::PathBuf::from(env!("CARGO_BIN_EXE_brigade"))
            .parent()
            .unwrap()
            .to_path_buf();
        let has_sibling = exe_dir.join("brigade-code-graph").exists()
            || exe_dir
                .parent()
                .map(|p| p.join("brigade-code-graph").exists())
                .unwrap_or(false);
        if !has_sibling {
            let managed = brigade_cmd()
                .env_remove("BRIGADE_CODE_GRAPH_BIN")
                .env("PATH", tmp.path())
                .env("XDG_DATA_HOME", &managed_data)
                .args(["code", "stats"])
                .output()
                .expect("run brigade code stats via managed bin");
            assert_eq!(managed.status.code(), Some(0));
            assert_eq!(stdout(&managed), "managed-bin-ok:stats\n");
        }
    }
}

#[test]
fn code_export_json_and_bad_target_fail_explicitly() {
    let output = brigade_cmd()
        .args(["code", "export", "--json"])
        .output()
        .expect("run brigade code export --json");
    assert_eq!(output.status.code(), Some(i32::from(EXIT_NOT_PORTED)));
    assert!(stderr(&output).contains("not ported yet"));

    let bad_target = brigade_cmd()
        .args(["code", "stats", "--target"])
        .output()
        .expect("run brigade code stats --target");
    assert_eq!(bad_target.status.code(), Some(2));
    assert!(stderr(&bad_target).contains("--target requires a directory"));
}

#[cfg(unix)]
#[test]
fn evidence_and_gitlog_passthrough_preserve_argv_streams_and_exit_code() {
    let tmp = TempDir::new().unwrap();
    let ev_stub = write_stub_script(
        tmp.path(),
        "brigade-evidence",
        r#"
printf 'ev-out:%s\n' "$*"
printf 'ev-err:warn\n' >&2
exit 17
"#,
    );
    let gitlog_stub = write_stub_script(
        tmp.path(),
        "brigade-evidence-gitlog",
        r#"
printf 'gitlog-out:%s\n' "$*"
printf 'gitlog-err:note\n' >&2
exit 9
"#,
    );

    let output = brigade_cmd()
        .env("BRIGADE_EVIDENCE_BIN", &ev_stub)
        .args(["evidence", "search", "receipt", "--json"])
        .output()
        .expect("run brigade evidence search");
    assert_eq!(output.status.code(), Some(17));
    assert_eq!(stdout(&output), "ev-out:search receipt --json\n");
    assert_eq!(stderr(&output), "ev-err:warn\n");

    // Sibling resolution: BRIGADE_EVIDENCE_GITLOG_BIN unset, found next to BRIGADE_EVIDENCE_BIN.
    let gitlog_sibling = brigade_cmd()
        .env("BRIGADE_EVIDENCE_BIN", &ev_stub)
        .env_remove("BRIGADE_EVIDENCE_GITLOG_BIN")
        .args(["evidence", "gitlog", ".", "--source", "gitlog", "--json"])
        .output()
        .expect("run brigade evidence gitlog via sibling");
    assert_eq!(gitlog_sibling.status.code(), Some(9));
    assert_eq!(
        stdout(&gitlog_sibling),
        "gitlog-out:. --source gitlog --json\n"
    );
    assert_eq!(stderr(&gitlog_sibling), "gitlog-err:note\n");

    // Explicit env override for gitlog.
    let gitlog_env = brigade_cmd()
        .env("BRIGADE_EVIDENCE_GITLOG_BIN", &gitlog_stub)
        .args(["evidence", "gitlog", "--help"])
        .output()
        .expect("run brigade evidence gitlog via env");
    assert_eq!(gitlog_env.status.code(), Some(9));
    assert_eq!(stdout(&gitlog_env), "gitlog-out:--help\n");

    // Stdin forwarding: `brigade evidence import adapter -` receives piped stdin.
    let stdin_stub = write_stub_script(
        tmp.path(),
        "brigade-evidence-stdin",
        r#"
input=$(cat)
printf 'argv:%s|stdin:%s\n' "$*" "$input"
"#,
    );
    let mut child = brigade_cmd()
        .env("BRIGADE_EVIDENCE_BIN", &stdin_stub)
        .args(["evidence", "import", "adapter", "-", "--source", "gitlog"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn brigade evidence import");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"{\"record\":1}\n")
        .unwrap();
    let piped = child.wait_with_output().unwrap();
    assert_eq!(piped.status.code(), Some(0));
    assert_eq!(
        stdout(&piped),
        "argv:import adapter - --source gitlog|stdin:{\"record\":1}\n"
    );
}

#[test]
fn evidence_missing_binary_and_unported_subcommands_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let missing = tmp.path().join("missing-evidence-bin");
    let output = brigade_cmd()
        .env("BRIGADE_EVIDENCE_BIN", &missing)
        .args(["evidence", "status"])
        .output()
        .expect("run brigade evidence status");
    assert_eq!(output.status.code(), Some(127));
    assert!(stdout(&output).is_empty());
    assert!(stderr(&output).contains("BRIGADE_EVIDENCE_BIN"));

    for args in [
        &["evidence", "crawl", "plan"][..],
        &["evidence", "controls"],
        &["evidence", "export", "plan"],
    ] {
        let res = brigade_cmd().args(args).output().expect("run brigade");
        assert_eq!(
            res.status.code(),
            Some(i32::from(EXIT_NOT_PORTED)),
            "{args:?}"
        );
        assert!(stderr(&res).contains("not ported yet"));
    }
}

#[test]
fn guard_scan_and_check_run_in_process_engine_on_fixtures() {
    let tmp = TempDir::new().unwrap();

    // 1. Clean file -> exit 0.
    let clean = tmp.path().join("clean.md");
    std::fs::write(&clean, "# Clean note\nNothing sensitive here.\n").unwrap();
    let clean_out = brigade_cmd()
        .args(["guard", "scan", clean.to_str().unwrap()])
        .output()
        .expect("run guard scan clean");
    assert_eq!(clean_out.status.code(), Some(0));
    assert!(stdout(&clean_out).contains("Clean."));

    // 2. Blocked file -> exit 1 with JSON report.
    let dirty = tmp.path().join("dirty.md");
    let ip = concat!("10.", "42.0.7");
    std::fs::write(&dirty, format!("Internal server: {ip}\n")).unwrap();
    let dirty_json = brigade_cmd()
        .args(["guard", "scan", dirty.to_str().unwrap(), "--json"])
        .output()
        .expect("run guard scan dirty --json");
    assert_eq!(dirty_json.status.code(), Some(1));
    let payload: serde_json::Value = serde_json::from_str(&stdout(&dirty_json)).unwrap();
    assert_eq!(payload["ok"], false);
    assert_eq!(payload["blocked"], true);
    assert_eq!(payload["changed"], true);
    assert_eq!(payload["counts_by_action"]["block"], 1);
    assert_eq!(payload["findings"][0]["rule_id"], "private-ipv4");
    assert_eq!(payload["findings"][0]["start"], 17);
    assert_eq!(payload["findings"][0]["end"], 17 + ip.len());
    assert!(
        payload["findings"][0]["replacement"]
            .as_str()
            .is_some_and(|r| !r.is_empty())
    );

    // 2b. CRLF files normalize line endings so offsets match Python `Path.read_text()`.
    let crlf_file = tmp.path().join("crlf.txt");
    std::fs::write(&crlf_file, format!("line1\r\nHost: {ip}\r\n")).unwrap();
    let crlf_json = brigade_cmd()
        .args(["guard", "scan", crlf_file.to_str().unwrap(), "--json"])
        .output()
        .expect("run guard scan crlf --json");
    assert_eq!(crlf_json.status.code(), Some(1));
    let crlf_payload: serde_json::Value = serde_json::from_str(&stdout(&crlf_json)).unwrap();
    // "line1\nHost: " is 12 characters after universal-newline normalization.
    assert_eq!(crlf_payload["findings"][0]["line"], 2);
    assert_eq!(crlf_payload["findings"][0]["start"], 12);
    assert_eq!(crlf_payload["findings"][0]["end"], 12 + ip.len());

    // 3. `check` alias behaves identically.
    let check_out = brigade_cmd()
        .args(["guard", "check", dirty.to_str().unwrap()])
        .output()
        .expect("run guard check dirty");
    assert_eq!(check_out.status.code(), Some(1));
    assert!(stdout(&check_out).contains("infrastructure/private-ipv4"));

    // 4. Stdin scan works.
    let mut child = brigade_cmd()
        .args(["guard", "scan", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn guard scan stdin");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(format!("Host: {ip}\n").as_bytes())
        .unwrap();
    let stdin_out = child.wait_with_output().unwrap();
    assert_eq!(stdin_out.status.code(), Some(1));
    assert!(stdout(&stdin_out).contains("<stdin>:"));

    // 5. `--skip-code-blocks` skips fenced blocks; `--scan-frontmatter` scans YAML frontmatter.
    let fenced = tmp.path().join("fenced.md");
    std::fs::write(&fenced, format!("---\nhost: {ip}\n---\n```\n{ip}\n```\n")).unwrap();
    let skipped = brigade_cmd()
        .args([
            "guard",
            "scan",
            fenced.to_str().unwrap(),
            "--skip-code-blocks",
        ])
        .output()
        .expect("run guard scan --skip-code-blocks");
    assert_eq!(skipped.status.code(), Some(0));

    let with_fm = brigade_cmd()
        .args([
            "guard",
            "scan",
            fenced.to_str().unwrap(),
            "--skip-code-blocks",
            "--scan-frontmatter",
        ])
        .output()
        .expect("run guard scan --scan-frontmatter");
    assert_eq!(with_fm.status.code(), Some(1));

    // 5b. `--no-allow-comments` still scans lines containing `content-guard:`.
    let directive_line = tmp.path().join("directive.txt");
    std::fs::write(
        &directive_line,
        format!("Host {ip} # content-guard: allow private-ipv4\n"),
    )
    .unwrap();
    let allowed = brigade_cmd()
        .args(["guard", "scan", directive_line.to_str().unwrap()])
        .output()
        .expect("run guard scan honoring allow comment");
    assert_eq!(allowed.status.code(), Some(0));
    let strict = brigade_cmd()
        .args([
            "guard",
            "scan",
            directive_line.to_str().unwrap(),
            "--no-allow-comments",
        ])
        .output()
        .expect("run guard scan --no-allow-comments");
    assert_eq!(strict.status.code(), Some(1));

    // 6. Directory scan walks markdown files (including symlinked `.md` regular files).
    #[cfg(unix)]
    {
        let symlink_target = TempDir::new().unwrap();
        let linked_src = symlink_target.path().join("external.md");
        std::fs::write(&linked_src, format!("Linked host: {ip}\n")).unwrap();
        let link_dir = TempDir::new().unwrap();
        std::os::unix::fs::symlink(&linked_src, link_dir.path().join("linked.md")).unwrap();
        let link_out = brigade_cmd()
            .args(["guard", "scan", link_dir.path().to_str().unwrap(), "--json"])
            .output()
            .expect("run guard scan dir with symlink");
        assert_eq!(link_out.status.code(), Some(1));
        let link_payload: serde_json::Value = serde_json::from_str(&stdout(&link_out)).unwrap();
        assert_eq!(link_payload["files_scanned"], 1);
        assert_eq!(link_payload["blocked"], true);
    }

    let dir_out = brigade_cmd()
        .args(["guard", "scan", tmp.path().to_str().unwrap(), "--json"])
        .output()
        .expect("run guard scan dir");
    assert_eq!(dir_out.status.code(), Some(1));
    let dir_payload: serde_json::Value = serde_json::from_str(&stdout(&dir_out)).unwrap();
    assert_eq!(dir_payload["files_scanned"], 3);
    assert_eq!(dir_payload["blocked"], true);

    // 7. Unported flags and subcommands fail closed with exit 3.
    for args in [
        &["guard", "scan", clean.to_str().unwrap(), "--opf"][..],
        &[
            "guard",
            "scan",
            clean.to_str().unwrap(),
            "--baseline",
            "b.json",
        ],
        &["guard", "redact", clean.to_str().unwrap()],
        &["guard", "git"],
    ] {
        let res = brigade_cmd()
            .args(args)
            .output()
            .expect("run brigade guard");
        assert_eq!(
            res.status.code(),
            Some(i32::from(EXIT_NOT_PORTED)),
            "{args:?} stderr={}",
            stderr(&res)
        );
    }
}

#[test]
fn completions_generate_valid_scripts_for_bash_zsh_and_fish() {
    for (shell, marker) in [
        ("bash", "complete -F _brigade_complete brigade"),
        ("zsh", "bashcompinit"),
        ("fish", "complete -c brigade -f -n __fish_use_subcommand"),
    ] {
        let output = brigade_cmd()
            .args(["completions", shell])
            .output()
            .expect("run brigade completions");
        assert!(
            output.status.success(),
            "completions {shell} failed: {}",
            stderr(&output)
        );
        let script = stdout(&output);
        assert!(!script.trim().is_empty(), "empty script for {shell}");
        assert!(
            script.contains(marker),
            "missing marker {marker:?} in {shell} script:\n{script}"
        );
        for expected in [
            "code",
            "evidence",
            "guard",
            "completions",
            "doctor",
            "work",
            "sync",
            "gitlog",
            "scan",
            "check",
        ] {
            assert!(
                script.contains(expected),
                "missing command {expected:?} in {shell} script"
            );
        }
    }

    let bad = brigade_cmd()
        .args(["completions", "powershell"])
        .output()
        .expect("run brigade completions powershell");
    assert_eq!(bad.status.code(), Some(2));
}
