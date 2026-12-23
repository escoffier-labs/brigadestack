use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use rusqlite::Connection;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
}

fn goldens_dir() -> PathBuf {
    fixtures_dir().join("goldens")
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_brigade-evidence")
}

fn load_manifest() -> BTreeMap<String, String> {
    let raw = fs::read_to_string(fixtures_dir().join("manifest.json")).expect("read manifest.json");
    serde_json::from_str(&raw).expect("parse manifest.json")
}

fn setup_canonical_temp_home() -> (TempDir, PathBuf) {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = tmp.path().join(".local/share/brigade/evidence");
    let config_dir = tmp.path().join(".config/brigade/evidence");
    let cache_dir = tmp.path().join(".cache/brigade/evidence");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&config_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    let db_path = data_dir.join("evidence.db");
    fs::copy(fixtures_dir().join("archive_v5.db"), &db_path).expect("copy fixture db");
    (tmp, db_path)
}

fn run_bin(home: &Path, args: &[&str]) -> (i32, String, String) {
    let output = Command::new(bin_path())
        .args(args)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .output()
        .expect("run brigade-evidence");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    (code, stdout, stderr)
}

fn normalize_output(raw: &str, home: &Path) -> String {
    let replaced = raw.replace(&home.to_string_lossy().into_owned(), "__TMP_HOME__");
    let re = regex::Regex::new(r#"("generated_at": ")[^"]+(")"#).unwrap();
    re.replace_all(&replaced, "${1}__GENERATED_AT__${2}")
        .into_owned()
}

fn file_sha256(path: &Path) -> String {
    let bytes = fs::read(path).expect("read file for sha256");
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[test]
fn golden_parity_all_37_cases_and_archive_unchanged() {
    let (tmp, db_path) = setup_canonical_temp_home();
    let manifest = load_manifest();

    let hash_before = file_sha256(&db_path);
    let mtime_before = fs::metadata(&db_path).unwrap().modified().unwrap();

    let eligible_id = manifest["fixture:eligible:1"].as_str();
    let ineligible_id = manifest["fixture:ineligible:1"].as_str();
    let mismatch_id = manifest["fixture:mismatch:1"].as_str();
    let legacy_id = manifest["fixture:legacy:1"].as_str();

    let cases: Vec<(&str, Vec<&str>)> = vec![
        ("status.json", vec!["status", "--json"]),
        ("status.txt", vec!["status"]),
        (
            "search_rare.json",
            vec!["search", "quartz-needle", "--json"],
        ),
        ("search_rare.txt", vec!["search", "quartz-needle"]),
        (
            "search_broad.json",
            vec!["search", "evidence parity", "--json"],
        ),
        ("search_broad.txt", vec!["search", "evidence parity"]),
        (
            "search_filtered.json",
            vec![
                "search",
                "evidence",
                "--source",
                "discrawl",
                "--kind",
                "message",
                "--actor-type",
                "human",
                "--project",
                "brigadestack",
                "--tags",
                "brigade",
                "--from",
                "2026-06-03",
                "--to",
                "2026-06-05",
                "--limit",
                "5",
                "--json",
            ],
        ),
        (
            "search_filtered.txt",
            vec![
                "search",
                "evidence",
                "--source",
                "discrawl",
                "--kind",
                "message",
                "--actor-type",
                "human",
                "--project",
                "brigadestack",
                "--tags",
                "brigade",
                "--from",
                "2026-06-03",
                "--to",
                "2026-06-05",
                "--limit",
                "5",
            ],
        ),
        (
            "search_fts_reserved.json",
            vec!["search", "AND OR NOT NEAR", "--json"],
        ),
        ("search_fts_reserved.txt", vec!["search", "AND OR NOT NEAR"]),
        (
            "search_provenance.json",
            vec![
                "search",
                "evidence",
                "--origin",
                "operator-input",
                "--modality",
                "human-written",
                "--trust-label",
                "verified",
                "--json",
            ],
        ),
        (
            "search_mismatch.json",
            vec!["search", "integrity-sentinel", "--json"],
        ),
        ("search_mismatch.txt", vec!["search", "integrity-sentinel"]),
        ("show_eligible.json", vec!["show", eligible_id, "--json"]),
        ("show_eligible.txt", vec!["show", eligible_id]),
        (
            "show_ineligible.json",
            vec!["show", ineligible_id, "--json"],
        ),
        ("show_ineligible.txt", vec!["show", ineligible_id]),
        (
            "show_ineligible_reveal.json",
            vec!["show", ineligible_id, "--include-untrusted-body", "--json"],
        ),
        (
            "show_ineligible_reveal.txt",
            vec!["show", ineligible_id, "--include-untrusted-body"],
        ),
        ("show_mismatch.json", vec!["show", mismatch_id, "--json"]),
        ("show_mismatch.txt", vec!["show", mismatch_id]),
        (
            "show_mismatch_forensic.json",
            vec!["show", mismatch_id, "--forensic-content", "--json"],
        ),
        (
            "show_mismatch_forensic.txt",
            vec!["show", mismatch_id, "--forensic-content"],
        ),
        ("show_legacy.json", vec!["show", legacy_id, "--json"]),
        ("show_legacy.txt", vec!["show", legacy_id]),
        (
            "show_legacy_reveal.json",
            vec!["show", legacy_id, "--include-untrusted-body", "--json"],
        ),
        (
            "show_legacy_reveal.txt",
            vec!["show", legacy_id, "--include-untrusted-body"],
        ),
        (
            "explain_broad.json",
            vec!["explain", "evidence parity", "--json"],
        ),
        ("explain_broad.txt", vec!["explain", "evidence parity"]),
        ("stats.json", vec!["stats", "--json"]),
        ("stats.txt", vec!["stats"]),
        (
            "sql_select.json",
            vec![
                "sql",
                "SELECT external_id, kind FROM items ORDER BY external_id",
                "--json",
            ],
        ),
        (
            "sql_select.csv",
            vec![
                "sql",
                "SELECT external_id, kind FROM items ORDER BY external_id",
            ],
        ),
        (
            "sql_with_cte.json",
            vec![
                "sql",
                "WITH cnt AS (SELECT COUNT(*) AS n FROM items) SELECT n FROM cnt",
                "--json",
            ],
        ),
        (
            "sql_pragma_user_version.json",
            vec!["sql", "PRAGMA user_version", "--json"],
        ),
        (
            "sql_empty.json",
            vec![
                "sql",
                "SELECT external_id FROM items WHERE external_id = 'no-such-row'",
                "--json",
            ],
        ),
        (
            "sql_empty.csv",
            vec![
                "sql",
                "SELECT external_id FROM items WHERE external_id = 'no-such-row'",
            ],
        ),
    ];

    let mut failures = Vec::new();
    for (golden_name, args) in &cases {
        let expected = fs::read_to_string(goldens_dir().join(golden_name))
            .unwrap_or_else(|e| panic!("read golden {golden_name}: {e}"));
        let (code, stdout, stderr) = run_bin(tmp.path(), args);
        if code != 0 {
            failures.push(format!("{golden_name}: exit={code} stderr={stderr}"));
            continue;
        }
        let actual = normalize_output(&stdout, tmp.path());
        if actual != expected {
            failures.push(format!(
                "{golden_name}: output mismatch\n--- EXPECTED ---\n{expected}\n--- ACTUAL ---\n{actual}"
            ));
        }
    }

    assert!(
        failures.is_empty(),
        "{} golden mismatches:\n\n{}",
        failures.len(),
        failures.join("\n\n")
    );

    // DELETE-mode fixture: verify archive bytes, mtime, and no WAL/SHM
    // sidecar files created by read-only commands.
    let hash_after = file_sha256(&db_path);
    let mtime_after = fs::metadata(&db_path).unwrap().modified().unwrap();
    assert_eq!(hash_before, hash_after, "archive bytes must not change");
    assert_eq!(mtime_before, mtime_after, "archive mtime must not change");
    assert!(!db_path.with_extension("db-wal").exists());
    assert!(!db_path.with_extension("db-shm").exists());
}

#[test]
fn legacy_miseledger_path_fallback_reads_without_modifying_archive() {
    let tmp = TempDir::new().unwrap();
    let legacy_data = tmp.path().join(".local/share/miseledger");
    fs::create_dir_all(&legacy_data).unwrap();
    let db_path = legacy_data.join("miseledger.db");
    fs::copy(fixtures_dir().join("archive_v5.db"), &db_path).unwrap();

    let hash_before = file_sha256(&db_path);
    let mtime_before = fs::metadata(&db_path).unwrap().modified().unwrap();

    let (code, stdout, stderr) = run_bin(tmp.path(), &["status", "--json"]);
    assert_eq!(code, 0, "stderr={stderr}");
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["schema_version"], 5);
    assert_eq!(v["paths"]["db_path"], db_path.to_string_lossy().as_ref());

    let (code, stdout, stderr) = run_bin(tmp.path(), &["search", "quartz-needle", "--json"]);
    assert_eq!(code, 0, "stderr={stderr}");
    let s: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(s["results"].as_array().unwrap().len(), 1);

    assert_eq!(hash_before, file_sha256(&db_path));
    assert_eq!(
        mtime_before,
        fs::metadata(&db_path).unwrap().modified().unwrap()
    );
}

#[test]
fn sql_rejects_mutations_multiple_statements_and_unsafe_pragmas() {
    let (tmp, db_path) = setup_canonical_temp_home();
    let hash_before = file_sha256(&db_path);

    let rejected = [
        "DELETE FROM items",
        "UPDATE items SET text = 'x'",
        "INSERT INTO items (id) VALUES ('x')",
        "DROP TABLE items",
        "ATTACH DATABASE ':memory:' AS x",
        "PRAGMA writable_schema = ON",
        "SELECT 1; SELECT 2",
        "SELECT 1; DELETE FROM items",
        "   ",
    ];

    for q in rejected {
        let (code, stdout, stderr) = run_bin(tmp.path(), &["sql", q]);
        assert_eq!(code, 1, "expected rejection for query: {q}");
        assert!(stdout.is_empty(), "expected empty stdout for query: {q}");
        assert!(
            stderr.contains("sql:"),
            "expected sql error on stderr for query: {q}, got: {stderr}"
        );
    }

    assert_eq!(hash_before, file_sha256(&db_path));
}

#[test]
fn rejects_missing_corrupt_and_unsupported_schema_archives() {
    // 1) Missing DB
    let tmp_missing = TempDir::new().unwrap();
    let (code, _out, stderr) = run_bin(tmp_missing.path(), &["status"]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("archive database not found"),
        "stderr={stderr}"
    );
    assert!(
        !tmp_missing
            .path()
            .join(".local/share/brigade/evidence/evidence.db")
            .exists()
    );

    // 2) Corrupt DB
    let tmp_corrupt = TempDir::new().unwrap();
    let data_dir = tmp_corrupt.path().join(".local/share/brigade/evidence");
    fs::create_dir_all(&data_dir).unwrap();
    fs::write(data_dir.join("evidence.db"), b"not a sqlite file").unwrap();
    let (code, _out, stderr) = run_bin(tmp_corrupt.path(), &["status"]);
    assert_eq!(code, 1);
    assert!(stderr.contains("status:"), "stderr={stderr}");

    // 3) Unsupported schema versions (v4 and v99)
    for ver in [4, 99] {
        let tmp_ver = TempDir::new().unwrap();
        let data_dir = tmp_ver.path().join(".local/share/brigade/evidence");
        fs::create_dir_all(&data_dir).unwrap();
        let db = data_dir.join("evidence.db");
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(&format!("PRAGMA user_version = {ver};"))
            .unwrap();
        drop(conn);

        let (code, _out, stderr) = run_bin(tmp_ver.path(), &["status"]);
        assert_eq!(code, 1);
        assert!(
            stderr.contains("unsupported archive schema version"),
            "ver={ver} stderr={stderr}"
        );
    }
}

#[test]
fn unported_commands_exit_with_explicit_not_ported_status() {
    let tmp = TempDir::new().unwrap();
    for cmd in [
        "crawl",
        "trust",
        "evidence",
        "prune",
        "compact",
        "mcp",
        "serve",
        "relations",
    ] {
        let (code, stdout, stderr) = run_bin(tmp.path(), &[cmd]);
        assert_eq!(code, 2, "cmd={cmd}");
        assert!(stdout.is_empty(), "cmd={cmd}");
        assert!(
            stderr.contains("not ported in Rust S2"),
            "cmd={cmd} stderr={stderr}"
        );
    }
    for sub in ["codex", "claude", "stationtrail", "discovered"] {
        let (code, stdout, stderr) = run_bin(tmp.path(), &["import", sub]);
        assert_eq!(code, 2, "import {sub}");
        assert!(stdout.is_empty(), "import {sub}");
        assert!(
            stderr.contains("not ported in Rust S2"),
            "import {sub} stderr={stderr}"
        );
    }
}

#[test]
fn stats_respects_short_budget_under_exclusive_lock() {
    let (tmp, db_path) = setup_canonical_temp_home();
    let locker = Connection::open(&db_path).unwrap();
    locker.execute_batch("BEGIN EXCLUSIVE;").unwrap();

    let started = std::time::Instant::now();
    let (code, stdout, stderr) = run_bin(tmp.path(), &["stats", "--budget", "50ms", "--json"]);
    let elapsed = started.elapsed();

    let _ = locker.execute_batch("ROLLBACK;");
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "stats exceeded short budget: elapsed={elapsed:?}"
    );
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["timed_out"], true);
    assert!(
        v.get("db_size_bytes").is_none(),
        "open timeout partial stats must omit db_size_bytes: {v}"
    );
}
