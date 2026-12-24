use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

// frozen identifier: see docs/phase-engine-rename.md; persisted adapter.v1 contract.
const ADAPTER_SCHEMA_V1: &str = "miseledger.adapter.v1";

fn gitlog_bin() -> &'static str {
    env!("CARGO_BIN_EXE_brigade-evidence-gitlog")
}

fn run_git(repo: &Path, args: &[&str], env_extra: &[(&str, &str)]) -> String {
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(repo)
        .args(["-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0");
    for (k, v) in env_extra {
        cmd.env(k, v);
    }
    let output = cmd.output().expect("spawn git");
    assert!(
        output.status.success(),
        "git {:?} failed: stdout={} stderr={}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn commit(
    repo: &Path,
    message: &str,
    author_name: &str,
    author_email: &str,
    author_date: &str,
    committer_date: &str,
    extra_args: &[&str],
) -> String {
    let mut args = vec!["commit", "-q", "-m", message];
    args.extend_from_slice(extra_args);
    run_git(
        repo,
        &args,
        &[
            ("GIT_AUTHOR_NAME", author_name),
            ("GIT_AUTHOR_EMAIL", author_email),
            ("GIT_AUTHOR_DATE", author_date),
            ("GIT_COMMITTER_NAME", author_name),
            ("GIT_COMMITTER_EMAIL", author_email),
            ("GIT_COMMITTER_DATE", committer_date),
        ],
    );
    run_git(repo, &["rev-parse", "HEAD"], &[])
}

fn init_repo() -> TempDir {
    let tmp = TempDir::new().expect("tempdir");
    run_git(tmp.path(), &["init", "-q", "-b", "main"], &[]);
    tmp
}

fn canonical_path_str(path: &Path) -> String {
    let raw = fs::canonicalize(path)
        .expect("canonicalize")
        .to_string_lossy()
        .into_owned();
    #[cfg(windows)]
    let cleaned = raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_string();
    #[cfg(not(windows))]
    let cleaned = raw;
    cleaned
}

fn parse_jsonl(stdout: &str) -> Vec<Value> {
    stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("valid JSONL line"))
        .collect()
}

#[test]
fn golden_two_commit_repo_matches_sourceharvest_contract_and_is_deterministic() {
    let tmp = init_repo();
    let repo = tmp.path();
    let repo_abs = canonical_path_str(repo);

    fs::write(repo.join("a.txt"), "first\n").unwrap();
    run_git(repo, &["add", "a.txt"], &[]);
    let sha1 = commit(
        repo,
        "first commit",
        "Test",
        "test@example.com",
        "2026-01-01T00:00:00+00:00",
        "2026-01-01T00:00:00+00:00",
        &[],
    );

    fs::write(repo.join("a.txt"), "first\nsecond\n").unwrap();
    run_git(repo, &["add", "a.txt"], &[]);
    let sha2 = commit(
        repo,
        "second commit",
        "Test",
        "test@example.com",
        "2026-01-02T00:00:00+00:00",
        "2026-01-02T00:00:00+00:00",
        &[],
    );

    let run1 = Command::new(gitlog_bin())
        .arg(repo)
        .args([
            "--source",
            "gitlog",
            "--collection",
            "repo:test",
            "--out",
            "-",
        ])
        .output()
        .expect("run emitter");
    assert!(
        run1.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&run1.stderr)
    );

    let run2 = Command::new(gitlog_bin())
        .arg(repo)
        .args([
            "--source",
            "gitlog",
            "--collection",
            "repo:test",
            "--out",
            "-",
        ])
        .output()
        .expect("run emitter twice");
    assert!(run2.status.success());
    assert_eq!(
        run1.stdout, run2.stdout,
        "output must be byte-deterministic"
    );

    let stdout = String::from_utf8(run1.stdout).unwrap();
    let records = parse_jsonl(&stdout);
    assert_eq!(records.len(), 2);

    // Newest-first, ordinal 1-based.
    let newest = &records[0];
    assert_eq!(newest["schema"], ADAPTER_SCHEMA_V1);
    assert_eq!(newest["source"]["kind"], "gitlog");
    assert_eq!(newest["source"]["name"], "gitlog");
    assert_eq!(newest["source"]["version"], "");
    assert_eq!(newest["collection"]["external_id"], "repo:test");
    assert_eq!(newest["collection"]["kind"], "git_repository");
    assert_eq!(newest["collection"]["name"], "repo:test");
    assert_eq!(newest["collection"]["metadata"]["repo"], repo_abs);

    assert_eq!(
        newest["item"]["external_id"],
        format!("gitlog:commit:{sha2}")
    );
    assert_eq!(newest["item"]["kind"], "event");
    assert_eq!(newest["item"]["created_at"], "2026-01-02T00:00:00+00:00");
    assert_eq!(newest["item"]["updated_at"], "");
    assert_eq!(newest["item"]["text"], "second commit");
    assert!(newest["item"]["summary"].is_null());
    assert_eq!(
        newest["item"]["tags"],
        serde_json::json!(["gitlog", "gitlog"])
    );
    assert_eq!(newest["item"]["metadata"]["commit"], sha2);
    assert_eq!(newest["item"]["metadata"]["repo"], repo_abs);
    assert_eq!(
        newest["item"]["metadata"]["changed_files"],
        serde_json::json!([{"status": "M", "path": "a.txt"}])
    );

    let actor_id = newest["actor"]["external_id"].as_str().unwrap();
    assert!(actor_id.starts_with("gitlog:author:"));
    assert_eq!(actor_id.len(), "gitlog:author:".len() + 24);
    assert_eq!(newest["actor"]["type"], "human");
    assert_eq!(newest["actor"]["name"], "Test");
    assert_eq!(newest["actor"]["metadata"]["email"], "test@example.com");

    let artifacts = newest["artifacts"].as_array().unwrap();
    assert_eq!(artifacts.len(), 2);
    assert_eq!(artifacts[0]["kind"], "repo");
    assert_eq!(artifacts[0]["path"], repo_abs);
    assert_eq!(artifacts[0]["external_id"].as_str().unwrap().len(), 24);
    assert_eq!(artifacts[0]["metadata"]["commit"], sha2);
    assert_eq!(artifacts[1]["kind"], "file");
    assert_eq!(artifacts[1]["path"], "a.txt");
    assert_eq!(artifacts[1]["external_id"].as_str().unwrap().len(), 24);
    assert_eq!(artifacts[1]["metadata"]["commit"], sha2);
    assert_eq!(artifacts[1]["metadata"]["status"], "M");

    assert_eq!(newest["links"], serde_json::json!([]));
    assert_eq!(newest["relations"], serde_json::json!([]));
    assert_eq!(newest["raw"]["format"], "text/git-log");
    assert!(
        newest["raw"]["hash"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );
    assert_eq!(newest["raw"]["hash"].as_str().unwrap().len(), 7 + 64);
    assert_eq!(newest["raw"]["path"], repo_abs);
    assert_eq!(newest["raw"]["ordinal"], 1);

    // Root/initial commit (ordinal 2) must include added file status A.
    let oldest = &records[1];
    assert_eq!(
        oldest["item"]["external_id"],
        format!("gitlog:commit:{sha1}")
    );
    assert_eq!(oldest["item"]["created_at"], "2026-01-01T00:00:00+00:00");
    assert_eq!(oldest["item"]["text"], "first commit");
    assert_eq!(
        oldest["item"]["metadata"]["changed_files"],
        serde_json::json!([{"status": "A", "path": "a.txt"}])
    );
    assert_eq!(oldest["raw"]["ordinal"], 2);
}

#[test]
fn handles_statuses_body_empty_commit_merge_limit_out_and_json_summary() {
    let tmp = init_repo();
    let repo = tmp.path();

    // 1) Root commit with two files.
    fs::write(repo.join("keep.txt"), "keep line 1\nkeep line 2\n").unwrap();
    fs::write(repo.join("remove.txt"), "bye\n").unwrap();
    run_git(repo, &["add", "keep.txt", "remove.txt"], &[]);
    let root_sha = commit(
        repo,
        "root subject\n\nDetailed root body line.",
        "Alice",
        "alice@example.com",
        "2026-02-01T10:00:00+00:00",
        "2026-02-01T10:00:00+00:00",
        &[],
    );

    // 2) Branch + commit for merge coverage.
    run_git(repo, &["checkout", "-q", "-b", "side"], &[]);
    fs::write(repo.join("side.txt"), "side branch\n").unwrap();
    run_git(repo, &["add", "side.txt"], &[]);
    let _side_sha = commit(
        repo,
        "side change",
        "Bob",
        "bob@example.com",
        "2026-02-02T10:00:00+00:00",
        "2026-02-02T10:00:00+00:00",
        &[],
    );

    // Back to main: delete + rename.
    run_git(repo, &["checkout", "-q", "main"], &[]);
    run_git(repo, &["rm", "-q", "remove.txt"], &[]);
    run_git(repo, &["mv", "keep.txt", "renamed.txt"], &[]);
    let rename_sha = commit(
        repo,
        "rename and delete",
        "Alice",
        "alice@example.com",
        "2026-02-03T10:00:00+00:00",
        "2026-02-03T10:00:00+00:00",
        &[],
    );

    // 3) Merge side into main.
    run_git(
        repo,
        &["merge", "-q", "--no-ff", "side", "-m", "merge side branch"],
        &[
            ("GIT_AUTHOR_NAME", "Alice"),
            ("GIT_AUTHOR_EMAIL", "alice@example.com"),
            ("GIT_AUTHOR_DATE", "2026-02-04T10:00:00+00:00"),
            ("GIT_COMMITTER_NAME", "Alice"),
            ("GIT_COMMITTER_EMAIL", "alice@example.com"),
            ("GIT_COMMITTER_DATE", "2026-02-04T10:00:00+00:00"),
        ],
    );
    let merge_sha = run_git(repo, &["rev-parse", "HEAD"], &[]);

    // 4) Empty commit.
    let empty_sha = commit(
        repo,
        "empty checkpoint",
        "Alice",
        "alice@example.com",
        "2026-02-05T10:00:00+00:00",
        "2026-02-05T10:00:00+00:00",
        &["--allow-empty"],
    );

    // Emit full history to file with --json summary.
    let out_file = tmp.path().join("out.jsonl");
    let full = Command::new(gitlog_bin())
        .arg(repo)
        .args([
            "--source",
            "gitlog",
            "--collection",
            "repo:complex",
            "--out",
            out_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("emit to file");
    assert!(
        full.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&full.stderr)
    );

    let summary: Value = serde_json::from_slice(&full.stdout).expect("summary JSON on stdout");
    assert_eq!(summary["source"], "gitlog");
    assert_eq!(summary["collection"], "repo:complex");
    assert_eq!(summary["records"], 5);

    let file_text = fs::read_to_string(&out_file).unwrap();
    let records = parse_jsonl(&file_text);
    assert_eq!(records.len(), 5);

    // Verify empty commit has 0 changed files and only repo artifact.
    let empty_rec = &records[0];
    assert_eq!(
        empty_rec["item"]["external_id"],
        format!("gitlog:commit:{empty_sha}")
    );
    assert_eq!(
        empty_rec["item"]["metadata"]["changed_files"],
        serde_json::json!([])
    );
    assert_eq!(empty_rec["artifacts"].as_array().unwrap().len(), 1);
    assert_eq!(empty_rec["artifacts"][0]["kind"], "repo");

    // Verify merge commit is emitted cleanly with first-parent changed files.
    let merge_rec = records
        .iter()
        .find(|r| r["item"]["metadata"]["commit"] == merge_sha)
        .expect("merge commit present");
    assert_eq!(merge_rec["item"]["text"], "merge side branch");
    let merge_cf = merge_rec["item"]["metadata"]["changed_files"]
        .as_array()
        .unwrap();
    assert!(
        merge_cf
            .iter()
            .any(|f| f["status"] == "A" && f["path"] == "side.txt"),
        "expected merge commit to include side.txt, got {merge_cf:?}"
    );

    // Verify --rev A..B range works cleanly.
    let range = Command::new(gitlog_bin())
        .arg(repo)
        .args(["--rev", &format!("{root_sha}..{rename_sha}")])
        .output()
        .expect("emit with rev range");
    assert!(
        range.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&range.stderr)
    );
    let range_records = parse_jsonl(&String::from_utf8(range.stdout).unwrap());
    assert_eq!(range_records.len(), 1);
    assert_eq!(range_records[0]["item"]["metadata"]["commit"], rename_sha);

    // Verify --rev rejects existing file paths that are not revisions.
    let path_as_rev = Command::new(gitlog_bin())
        .arg(repo)
        .args(["--rev", "side.txt"])
        .output()
        .expect("emit with path as rev");
    assert!(
        !path_as_rev.status.success(),
        "expected --rev side.txt to fail"
    );

    // Verify rename + delete commit.
    let rename_rec = records
        .iter()
        .find(|r| r["item"]["metadata"]["commit"] == rename_sha)
        .expect("rename commit present");
    let cf = rename_rec["item"]["metadata"]["changed_files"]
        .as_array()
        .unwrap();
    assert!(
        cf.iter()
            .any(|f| f["status"] == "D" && f["path"] == "remove.txt"),
        "expected deletion entry, got {cf:?}"
    );
    assert!(
        cf.iter()
            .any(|f| f["status"].as_str().unwrap().starts_with('R')
                && f["path"] == "renamed.txt"
                && f["old_path"] == "keep.txt"),
        "expected rename entry, got {cf:?}"
    );

    // Verify multi-line body preserved on root commit.
    let root_rec = records
        .iter()
        .find(|r| r["item"]["metadata"]["commit"] == root_sha)
        .expect("root commit present");
    assert_eq!(
        root_rec["item"]["text"],
        "root subject\n\nDetailed root body line."
    );

    // Verify --limit 2 emits only the 2 newest commits with ordinals 1..=2.
    let limited = Command::new(gitlog_bin())
        .arg(repo)
        .args(["--limit", "2", "--json"])
        .output()
        .expect("emit with limit");
    assert!(limited.status.success());
    let limited_records = parse_jsonl(&String::from_utf8(limited.stdout).unwrap());
    assert_eq!(limited_records.len(), 2);
    assert_eq!(limited_records[0]["raw"]["ordinal"], 1);
    assert_eq!(limited_records[1]["raw"]["ordinal"], 2);
    let stderr_summary: Value =
        serde_json::from_slice(&limited.stderr).expect("summary JSON on stderr when --out -");
    assert_eq!(stderr_summary["records"], 2);
}

#[test]
fn empty_repo_emits_zero_records_and_non_repo_fails_closed() {
    let empty_repo = init_repo();
    let res = Command::new(gitlog_bin())
        .arg(empty_repo.path())
        .output()
        .expect("run on empty repo");
    assert!(res.status.success());
    assert!(String::from_utf8_lossy(&res.stdout).trim().is_empty());

    let non_repo = TempDir::new().expect("tempdir");
    let bad = Command::new(gitlog_bin())
        .arg(non_repo.path())
        .output()
        .expect("run on non-repo");
    assert!(!bad.status.success());
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(
        stderr.contains("not a git repository"),
        "expected clear diagnostic, got: {stderr}"
    );
}
