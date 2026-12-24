use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use brigade_evidence::archive::{open_migrated, open_writable};
use brigade_evidence::export_md::{
    EXPORT_MANIFEST_NAME, EXPORT_STAGE_DIR_NAME, export_markdown, export_markdown_with_basename,
};
use brigade_evidence::maintenance::{
    compact_archive, default_retention_policy, load_retention_policy, normalize_date_time,
    prune_imports, prune_scans, run_prune_policy, run_relations_backfill,
};
use brigade_evidence::migrate::{
    DEFAULT_TEXT_CAP, TRUNCATION_MARKER, migrate_codex_arguments,
    migrate_codex_arguments_with_batch_size, truncate_text,
};
use brigade_evidence::provenance::{content_sha256, sha256_bytes};
use flate2::read::GzDecoder;
use rusqlite::{Connection, params};
use serde_json::{Value, json};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

struct TempHome {
    root: PathBuf,
}

impl TempHome {
    fn new(label: &str) -> Self {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "brigade-evidence-s4a-{}-{}-{}",
            label,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("data")).unwrap();
        fs::create_dir_all(root.join("config")).unwrap();
        fs::create_dir_all(root.join("cache")).unwrap();
        Self { root }
    }

    fn db_path(&self) -> PathBuf {
        self.root.join("data/brigade/evidence/evidence.db")
    }

    fn run(&self, args: &[&str]) -> Output {
        let bin = env!("CARGO_BIN_EXE_brigade-evidence");
        Command::new(bin)
            .args(args)
            .env("HOME", &self.root)
            .env("XDG_DATA_HOME", self.root.join("data"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("XDG_CACHE_HOME", self.root.join("cache"))
            .env_remove("BRIGADE_EVIDENCE_DB")
            .output()
            .expect("run brigade-evidence")
    }

    fn run_ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "command {:?} failed ({:?}):\nstdout: {}\nstderr: {}",
            args,
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).expect("utf8 stdout")
    }

    fn run_json(&self, args: &[&str]) -> Value {
        let stdout = self.run_ok(args);
        serde_json::from_str(&stdout).unwrap_or_else(|e| {
            panic!("invalid json for {:?}: {}\nstdout: {}", args, e, stdout);
        })
    }

    fn init(&self) {
        self.run_ok(&["init"]);
    }

    fn import_records(&self, name: &str, records: &[Value], source: &str) {
        let path = self.root.join(name);
        let mut content = String::new();
        for rec in records {
            content.push_str(&serde_json::to_string(rec).unwrap());
            content.push('\n');
        }
        fs::write(&path, content).unwrap();
        self.run_ok(&[
            "import",
            "adapter",
            path.to_str().unwrap(),
            "--source",
            source,
            "--json",
        ]);
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn adapter_schema() -> String {
    format!("{}{}", "mise", "ledger.adapter.v1")
}

fn sha256_hex(s: &str) -> String {
    sha256_bytes(s.as_bytes())
}

fn sample_retention_records() -> Vec<Value> {
    let schema = adapter_schema();
    vec![
        json!({
            "schema": schema,
            "source": {"kind": "codex", "name": "Codex", "version": "1.0.0"},
            "collection": {"external_id": "codex:s4a:session", "kind": "agent_session", "name": "s4a+alpha"},
            "actor": {"external_id": "codex:assistant", "name": "assistant", "type": "agent"},
            "item": {
                "external_id": "s4a:old-tool",
                "kind": "tool_call",
                "created_at": "2020-01-02T00:00:00Z",
                "summary": "old tool",
                "text": "old operational tool output to prune",
                "tags": ["noise", "codex"],
                "metadata": {"call_id": "c-old"}
            },
            "artifacts": [
                {"external_id": "art-old-1", "kind": "stdout", "mime_type": "text/plain", "text": "old stdout"}
            ],
            "relations": [],
            "raw": {"path": "s4a/retention.jsonl", "ordinal": 1, "format": "json"}
        }),
        json!({
            "schema": schema,
            "source": {"kind": "codex", "name": "Codex", "version": "1.0.0"},
            "collection": {"external_id": "codex:s4a:session", "kind": "agent_session", "name": "s4a+alpha"},
            "actor": {"external_id": "codex:user", "name": "operator", "type": "human"},
            "item": {
                "external_id": "s4a:old-message",
                "kind": "message",
                "created_at": "2020-01-03T00:00:00Z",
                "summary": "keep msg",
                "text": "important historical message to keep",
                "tags": ["keep"],
                "metadata": {"session_id": "s4a"}
            },
            "relations": [
                {"target_external_id": "s4a:old-tool", "type": "mentions"}
            ],
            "raw": {"path": "s4a/retention.jsonl", "ordinal": 2, "format": "json"}
        }),
        json!({
            "schema": schema,
            "source": {"kind": "codex", "name": "Codex", "version": "1.0.0"},
            "collection": {"external_id": "codex:s4a:session-2", "kind": "agent_session", "name": "s4a-alpha"},
            "actor": {"external_id": "codex:assistant", "name": "assistant", "type": "agent"},
            "item": {
                "external_id": "s4a:fresh-tool",
                "kind": "tool_call",
                "created_at": "2030-01-02T00:00:00Z",
                "text": "fresh operational tool output to keep",
                "tags": ["fresh"]
            },
            "raw": {"path": "s4a/retention.jsonl", "ordinal": 3, "format": "json"}
        }),
    ]
}

#[test]
fn prune_imports_dry_run_and_apply_and_cutoff_normalization() {
    assert_eq!(
        normalize_date_time("2021-01-01").unwrap(),
        "2021-01-01T00:00:00Z"
    );
    assert_eq!(
        normalize_date_time("2021-01-01T12:30:00Z").unwrap(),
        "2021-01-01T12:30:00Z"
    );
    assert!(normalize_date_time("not-a-date").is_err());

    let home = TempHome::new("prune-imports");
    home.init();

    let conn = open_writable(&home.db_path()).unwrap();
    conn.execute(
        "insert into imports(id, source_kind, source_path, source_hash, started_at, completed_at, item_count, warning_count)
         values('imp-old', 'codex', 'old.jsonl', 'sha256:old', '2020-01-01T00:00:00Z', '2020-01-01T00:01:00Z', 1, 1)",
        [],
    )
    .unwrap();
    conn.execute(
        "insert into import_warnings(import_id, ordinal, warning) values('imp-old', 1, 'old warn')",
        [],
    )
    .unwrap();
    conn.execute(
        "insert into imports(id, source_kind, source_path, source_hash, started_at, completed_at, item_count, warning_count)
         values('imp-incomplete', 'codex', 'inc.jsonl', 'sha256:inc', '2020-01-01T00:00:00Z', null, 0, 0)",
        [],
    )
    .unwrap();
    conn.execute(
        "insert into imports(id, source_kind, source_path, source_hash, started_at, completed_at, item_count, warning_count)
         values('imp-new', 'codex', 'new.jsonl', 'sha256:new', '2025-01-01T00:00:00Z', '2025-01-01T00:01:00Z', 1, 0)",
        [],
    )
    .unwrap();
    drop(conn);

    // Dry run counts only
    let dry = home.run_json(&[
        "prune",
        "imports",
        "--before",
        "2021-01-01",
        "--dry-run",
        "--json",
    ]);
    assert_eq!(dry["matched_imports"], 1);
    assert_eq!(dry["matched_warnings"], 1);
    assert_eq!(dry["dry_run"], true);

    // Still present after dry-run
    let conn = open_writable(&home.db_path()).unwrap();
    let count: i64 = conn
        .query_row("select count(*) from imports", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 3);
    drop(conn);

    // Apply deletes only completed old import + its warning
    let applied = home.run_json(&["prune", "imports", "--before", "2021-01-01", "--json"]);
    assert_eq!(applied["deleted_imports"], 1);
    assert_eq!(applied["deleted_warnings"], 1);
    assert_eq!(applied["dry_run"], false);

    let conn = open_writable(&home.db_path()).unwrap();
    let remaining: Vec<String> = conn
        .prepare("select id from imports order by id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(remaining, vec!["imp-incomplete", "imp-new"]);
    let warn_count: i64 = conn
        .query_row("select count(*) from import_warnings", [], |r| r.get(0))
        .unwrap();
    assert_eq!(warn_count, 0);

    // Direct library call also works
    let mut conn = conn;
    let rep = prune_imports(&mut conn, &home.db_path(), "2030-01-01", true).unwrap();
    assert_eq!(rep.matched_imports, 1);
}

#[test]
fn prune_scans_missing_dry_run_and_apply() {
    let home = TempHome::new("prune-scans");
    home.init();

    let existing = home.root.join("exists.jsonl");
    let missing = home.root.join("gone.jsonl");
    fs::write(&existing, "{}\n").unwrap();

    let mut conn = open_writable(&home.db_path()).unwrap();
    conn.execute(
        "insert into source_scans(id, source_kind, path, size, mtime, content_hash, generated_hash, first_seen_at, last_seen_at, records_generated, warnings)
         values('scan-keep', 'codex', ?1, 3, '2026-01-01T00:00:00Z', 'sha256:k', 'sha256:gk', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1, 0)",
        params![existing.to_str().unwrap()],
    )
    .unwrap();
    conn.execute(
        "insert into source_scans(id, source_kind, path, size, mtime, content_hash, generated_hash, first_seen_at, last_seen_at, records_generated, warnings)
         values('scan-miss', 'codex', ?1, 3, '2026-01-01T00:00:00Z', 'sha256:m', 'sha256:gm', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1, 0)",
        params![missing.to_str().unwrap()],
    )
    .unwrap();

    let dry = prune_scans(&mut conn, true).unwrap();
    assert_eq!(dry.matched_scans, 1);
    assert_eq!(dry.scans.len(), 1);
    assert_eq!(
        dry.scans[0].get("id").and_then(Value::as_str),
        Some("scan-miss")
    );
    drop(conn);

    // Without --missing must fail
    let bad = home.run(&["prune", "scans"]);
    assert!(!bad.status.success());

    // CLI dry-run then apply
    let cli_dry = home.run_json(&["prune", "scans", "--missing", "--dry-run", "--json"]);
    assert_eq!(cli_dry["matched_scans"], 1);
    let cli_apply = home.run_json(&["prune", "scans", "--missing", "--json"]);
    assert_eq!(cli_apply["deleted_scans"], 1);

    let conn = open_writable(&home.db_path()).unwrap();
    let remaining: Vec<String> = conn
        .prepare("select id from source_scans order by id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(remaining, vec!["scan-keep"]);
}

#[test]
fn prune_policy_dry_run_apply_export_cascades_tombstones_and_validation() {
    let home = TempHome::new("prune-policy");
    home.init();
    home.import_records("retention.jsonl", &sample_retention_records(), "codex");

    // Dry run reports operational noise only (old tool_call), leaves old message + fresh tool_call untouched
    let dry = home.run_json(&["prune", "policy", "--dry-run", "--json"]);
    assert_eq!(dry["matched_items"], 1);
    assert_eq!(dry["deleted_items"], 0);
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["operations"], json!(["dry_run"]));
    assert_eq!(dry["tiers"][0]["tier"], "default-operational-noise");
    assert_eq!(dry["tiers"][0]["item_kind"], "tool_call");

    // --apply without --export must fail and delete nothing
    let no_export = home.run(&["prune", "policy", "--apply"]);
    assert!(!no_export.status.success());

    // --apply with an unwritable export path (a directory) must fail before deleting anything
    let bad_export = home.run(&[
        "prune",
        "policy",
        "--apply",
        "--export",
        home.root.to_str().unwrap(),
    ]);
    assert!(!bad_export.status.success());
    let conn_check = open_writable(&home.db_path()).unwrap();
    let count_before: i64 = conn_check
        .query_row("select count(*) from items", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count_before, 3, "failed export must not delete any items");
    drop(conn_check);

    // Apply with valid .gz export
    let export_gz = home.root.join("pruned.jsonl.gz");
    let applied = home.run_json(&[
        "prune",
        "policy",
        "--apply",
        "--export",
        export_gz.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(applied["matched_items"], 1);
    assert_eq!(applied["exported_items"], 1);
    assert_eq!(applied["deleted_items"], 1);
    assert_eq!(applied["deleted_tags"], 2);
    assert_eq!(applied["deleted_artifacts"], 1);
    assert_eq!(applied["deleted_events"], 1);
    assert_eq!(applied["deleted_fts_rows"], 1);
    assert_eq!(applied["tombstoned_relations"], 1);
    assert_eq!(
        applied["operations"],
        json!(["export", "delete", "fts_optimize", "wal_checkpoint"])
    );

    // Verify private permissions on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&export_gz).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "gzip export must have 0600 permissions");
    }

    // Verify gzipped JSONL contents contain the pruned raw_json
    let gz_file = fs::File::open(&export_gz).unwrap();
    let mut dec = GzDecoder::new(gz_file);
    let mut decoded = String::new();
    dec.read_to_string(&mut decoded).unwrap();
    let lines: Vec<Value> = decoded
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["item"]["external_id"], "s4a:old-tool");

    // Verify DB state: item deleted, cascaded tables cleaned, incoming relation tombstoned (target_item_id = NULL)
    let conn = open_writable(&home.db_path()).unwrap();
    let remaining_ext: Vec<String> = conn
        .prepare("select external_id from items order by external_id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(remaining_ext, vec!["s4a:fresh-tool", "s4a:old-message"]);

    let target_item_id: Option<String> = conn
        .query_row(
            "select target_item_id from relations where target_external_id = 's4a:old-tool'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        target_item_id.is_none(),
        "incoming relation to pruned item must be tombstoned"
    );

    let art_count: i64 = conn
        .query_row("select count(*) from artifacts", [], |r| r.get(0))
        .unwrap();
    assert_eq!(art_count, 0);
}

#[test]
fn prune_policy_custom_file_and_validation() {
    let home = TempHome::new("prune-policy-custom");
    home.init();
    home.import_records("retention.jsonl", &sample_retention_records(), "codex");

    // Custom policy matching old messages too
    let custom_path = home.root.join("custom-policy.json");
    fs::write(
        &custom_path,
        serde_json::to_string_pretty(&json!({
            "tiers": [
                {
                    "name": "custom-messages",
                    "item_kinds": ["message"],
                    "older_than_days": 30,
                    "action": "delete"
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let policy = load_retention_policy(custom_path.to_str().unwrap()).unwrap();
    let mut conn = open_writable(&home.db_path()).unwrap();
    let summary = run_prune_policy(&mut conn, &home.db_path(), &policy, false, "").unwrap();
    assert_eq!(summary.matched_items, 1);
    assert_eq!(
        summary.tiers[0].get("tier").and_then(Value::as_str),
        Some("custom-messages")
    );
    assert_eq!(
        summary.tiers[0].get("item_kind").and_then(Value::as_str),
        Some("message")
    );

    // Invalid policy (empty tiers) must error
    let invalid_path = home.root.join("invalid-policy.json");
    fs::write(&invalid_path, r#"{"tiers":[]}"#).unwrap();
    assert!(load_retention_policy(invalid_path.to_str().unwrap()).is_err());

    // Default policy sanity
    let def = default_retention_policy();
    assert_eq!(def.tiers.len(), 1);
    assert_eq!(def.tiers[0].older_than_days, 90);
}

#[test]
fn compact_and_relations_backfill() {
    let home = TempHome::new("compact-backfill");
    home.init();
    home.import_records("retention.jsonl", &sample_retention_records(), "codex");

    // Clear target_item_id on relation so backfill has work to do
    let mut conn = open_writable(&home.db_path()).unwrap();
    conn.execute("update relations set target_item_id = null", [])
        .unwrap();

    let bf = run_relations_backfill(&mut conn).unwrap();
    assert_eq!(bf.unresolved_before, 1);
    assert_eq!(bf.resolved, 1);
    assert_eq!(bf.unresolved_after, 0);

    // Compact report via library and CLI
    let comp = compact_archive(&conn, &home.db_path()).unwrap();
    assert!(comp.ok);
    assert_eq!(
        comp.operations,
        vec!["wal_checkpoint", "analyze", "vacuum", "optimize"]
    );
    assert!(comp.after_size_bytes > 0);
    assert!(comp.after_page_stats.page_size > 0);
    drop(conn);

    let cli_comp = home.run_json(&["compact", "--json"]);
    assert_eq!(cli_comp["ok"], true);
    assert_eq!(
        cli_comp["operations"],
        json!(["wal_checkpoint", "analyze", "vacuum", "optimize"])
    );

    let cli_bf = home.run_json(&["relations", "backfill", "--json"]);
    assert_eq!(cli_bf["ok"], true);
    assert_eq!(cli_bf["unresolved_after"], 0);
}

#[test]
fn export_markdown_collision_resistant_manifest_perms_and_cleanup() {
    let home = TempHome::new("export-md");
    home.init();
    home.import_records("retention.jsonl", &sample_retention_records(), "codex");

    let out_dir = home.root.join("md-out");
    fs::create_dir_all(&out_dir).unwrap();
    // User-owned file must survive export
    let user_file = out_dir.join("README.md");
    fs::write(&user_file, "user notes\n").unwrap();

    let rep = home.run_json(&["export", "markdown", "--out", out_dir.to_str().unwrap()]);
    assert_eq!(rep["ok"], true);
    assert_eq!(rep["files"], 2);

    // Both s4a+alpha and s4a-alpha produced distinct SHA-256 filenames
    let md_files: Vec<String> = fs::read_dir(&out_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.ends_with(".md") && n != "README.md")
        .collect();
    assert_eq!(md_files.len(), 2);
    assert!(
        md_files
            .iter()
            .all(|n| n.starts_with("codex-agent_session-s4a-alpha-")),
        "expected collision-resistant filenames, got {:?}",
        md_files
    );

    // User-owned file preserved
    assert_eq!(fs::read_to_string(&user_file).unwrap(), "user notes\n");

    // Manifest exists and stage dir is gone
    let manifest_path = out_dir.join(EXPORT_MANIFEST_NAME);
    assert!(manifest_path.exists());
    assert!(!out_dir.join(EXPORT_STAGE_DIR_NAME).exists());

    // Private permissions on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for f in &md_files {
            let mode = fs::metadata(out_dir.join(f)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let mmode = fs::metadata(&manifest_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mmode, 0o600);
    }

    // Outside ../escape.md in manifest must never be deleted
    let outside_file = home.root.join("escape.md");
    fs::write(&outside_file, "keep me\n").unwrap();
    let mut manifest_body = fs::read_to_string(&manifest_path).unwrap();
    manifest_body.push_str("../escape.md\n");
    fs::write(&manifest_path, manifest_body).unwrap();

    let mut conn = open_writable(&home.db_path()).unwrap();
    let count = export_markdown(&mut conn, &out_dir).unwrap();
    assert_eq!(count, 2);
    assert!(
        outside_file.exists(),
        "outside ../escape.md must never be deleted"
    );

    // Collection name containing ".." (foo..bar) gets sanitized to a valid managed basename and cleaned when tombstoned
    let dotdot_home = TempHome::new("export-dotdot");
    dotdot_home.init();
    dotdot_home.import_records(
        "dotdot.jsonl",
        &[json!({
            "schema": adapter_schema(),
            "source": {"kind": "codex", "name": "Codex", "version": "1.0.0"},
            "collection": {"external_id": "codex:dd:1", "kind": "agent_session", "name": "foo..bar"},
            "actor": {"external_id": "codex:assistant", "name": "assistant", "type": "agent"},
            "item": {
                "external_id": "dd:1",
                "kind": "message",
                "created_at": "2026-01-01T00:00:00Z",
                "text": "DOTDOT_EXPORT_BODY"
            },
            "raw": {"path": "dd.jsonl", "ordinal": 1, "format": "json"}
        })],
        "codex",
    );
    let dd_out = dotdot_home.root.join("dd-out");
    let mut dd_conn = open_writable(&dotdot_home.db_path()).unwrap();
    assert_eq!(export_markdown(&mut dd_conn, &dd_out).unwrap(), 1);
    let dd_file: String = fs::read_dir(&dd_out)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .find(|n| n.ends_with(".md"))
        .unwrap();
    assert!(brigade_evidence::export_md::is_managed_export_basename(
        &dd_file
    ));
    dd_conn
        .execute("update items set tombstoned_at = 'test'", [])
        .unwrap();
    assert_eq!(export_markdown(&mut dd_conn, &dd_out).unwrap(), 0);
    assert!(
        !dd_out.join(&dd_file).exists(),
        "obsolete managed export for foo..bar must be cleaned after tombstoning"
    );

    // Basename collision fails before staging and leaves existing output untouched
    let err = export_markdown_with_basename(&mut conn, &out_dir, |_| "same".to_string());
    assert!(err.is_err());
    assert!(!out_dir.join(EXPORT_STAGE_DIR_NAME).exists());
    assert_eq!(fs::read_to_string(&user_file).unwrap(), "user notes\n");
}

#[test]
fn export_markdown_eligibility_and_superseded_tombstoned_filtering() {
    let home = TempHome::new("export-eligibility");
    home.init();
    home.import_records("retention.jsonl", &sample_retention_records(), "codex");

    // Mark s4a:old-message provenance reviewed + injection-clean so its body is eligible;
    // tombstone s4a:fresh-tool so its collection is omitted entirely.
    let mut conn = open_writable(&home.db_path()).unwrap();
    let (msg_id, meta_str): (String, String) = conn
        .query_row(
            "select id, metadata_json from items where external_id = 's4a:old-message'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let mut meta_val: Value = serde_json::from_str(&meta_str).unwrap();
    meta_val["provenance"]["trust"]["label"] = json!("reviewed");
    meta_val["provenance"]["trust"]["injection"]["status"] = json!("clean");
    conn.execute(
        "update items set metadata_json = ?1 where id = ?2",
        params![serde_json::to_string(&meta_val).unwrap(), msg_id],
    )
    .unwrap();
    conn.execute(
        "update items set tombstoned_at = '2026-01-01T00:00:00Z' where external_id = 's4a:fresh-tool'",
        [],
    )
    .unwrap();

    let out_dir = home.root.join("md-elig");
    let count = export_markdown(&mut conn, &out_dir).unwrap();
    assert_eq!(count, 1, "superseded collection should be omitted");

    let md_path = fs::read_dir(&out_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("md"))
        .unwrap();
    let content = fs::read_to_string(&md_path).unwrap();
    assert!(
        content.contains("important historical message to keep"),
        "eligible curated item body must be rendered:\n{}",
        content
    );
    assert!(
        content.contains("- Content omitted: metadata only"),
        "quarantined item must omit body:\n{}",
        content
    );
    assert!(
        !content.contains("old operational tool output to prune"),
        "quarantined item body must not leak:\n{}",
        content
    );
}

#[test]
fn migrate_codex_arguments_dry_run_apply_idempotency_and_provenance() {
    let home = TempHome::new("migrate-basic");
    home.init();

    let big_arg = format!(
        "{{\"cmd\":\"exec_prefix {} UNICORN_TOKEN_PAST_CAP\"}}",
        "a".repeat(DEFAULT_TEXT_CAP + 750)
    );
    let expected_digest = sha256_hex(&big_arg);
    let rec = json!({
        "schema": adapter_schema(),
        "source": {"kind": "codex", "name": "Codex", "version": "1.0.0"},
        "collection": {"external_id": "codex:mig:s1", "kind": "agent_session", "name": "mig-s1"},
        "actor": {"external_id": "codex:assistant", "name": "assistant", "type": "agent"},
        "item": {
            "external_id": "codex:call:mig-1",
            "kind": "tool_call",
            "created_at": "2026-07-14T19:29:50Z",
            "text": format!("function_call\nexec_command\nmig-1\n{}", big_arg),
            "tags": ["codex"],
            "metadata": {"call_id": "mig-1", "harness": "codex", "arguments": big_arg}
        },
        "raw": {"path": "s4a/mig.jsonl", "ordinal": 1, "format": "json", "hash": "sha256:mig1"}
    });
    home.import_records("mig.jsonl", &[rec], "codex");

    // Dry run reports match but leaves DB untouched
    let dry = home.run_json(&["migrate", "codex-arguments", "--dry-run", "--json"]);
    assert_eq!(dry["matched"], 1);
    assert_eq!(dry["dry_run"], true);
    assert!(dry["bytes_saved"].as_i64().unwrap() > 0);

    // Apply truncates and updates metadata, text, raw_json, provenance hashes, and FTS
    let apply = home.run_json(&["migrate", "codex-arguments", "--apply", "--json"]);
    assert_eq!(apply["matched"], 1);
    assert_eq!(apply["dry_run"], false);
    assert_eq!(apply["fts_missing"], 0);

    let conn = open_writable(&home.db_path()).unwrap();
    let (item_id, text, raw_json, metadata_json): (String, String, String, String) = conn
        .query_row(
            "select id, text, raw_json, metadata_json from items where external_id = 'codex:call:mig-1'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();

    assert!(text.contains(TRUNCATION_MARKER));
    assert!(!text.contains("UNICORN_TOKEN_PAST_CAP"));
    let meta_val: Value = serde_json::from_str(&metadata_json).unwrap();
    let hashes = &meta_val["provenance"]["hashes"];
    assert_eq!(hashes["content"].as_str().unwrap(), content_sha256(&text));
    assert_eq!(
        hashes["raw"].as_str().unwrap(),
        sha256_bytes(raw_json.as_bytes())
    );

    assert_eq!(
        meta_val["arguments_digest"].as_str().unwrap(),
        expected_digest
    );
    let _ = item_id;

    let unicorn_hits: i64 = conn
        .query_row(
            "select count(*) from item_fts where item_fts match 'UNICORN_TOKEN_PAST_CAP'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(unicorn_hits, 0);
    let prefix_hits: i64 = conn
        .query_row(
            "select count(*) from item_fts where item_fts match 'exec_prefix'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(prefix_hits, 1);

    // Idempotent second run matches 0
    let second = home.run_json(&["migrate", "codex-arguments", "--apply", "--json"]);
    assert_eq!(second["matched"], 0);
}

#[test]
fn migrate_codex_arguments_keyset_paging_multibyte_and_fts_edge_cases() {
    // Multibyte rune truncation never splits UTF-8 codepoints
    let emoji_str = "🔥".repeat(DEFAULT_TEXT_CAP + 50);
    let truncated = truncate_text(&emoji_str, DEFAULT_TEXT_CAP);
    assert!(truncated.ends_with(TRUNCATION_MARKER));
    assert_eq!(
        truncated.chars().count(),
        DEFAULT_TEXT_CAP + TRUNCATION_MARKER.chars().count()
    );

    let home = TempHome::new("migrate-paging");
    let mut conn = open_migrated(&home.db_path()).unwrap();

    // Seed 25 oversized rows and migrate with batch_size = 7 to exercise multi-page keyset paging,
    // plus decoupled item_fts.rowid != items.rowid and a missing item_fts row.
    conn.execute(
        "insert into sources(id, kind, name, version, created_at, updated_at) values('src-1', 'codex', 'Codex', '1.0', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
        [],
    )
    .unwrap();
    conn.execute(
        "insert into collections(id, source_id, external_id, kind, name, created_at) values('col-1', 'src-1', 'c1', 'agent_session', 's1', '2026-01-01T00:00:00Z')",
        [],
    )
    .unwrap();

    let big_mb = format!("prefix {} 末尾", "é".repeat(DEFAULT_TEXT_CAP + 100));
    for i in 0..25 {
        let id = format!("item-{:03}", i);
        let text = format!("function_call\nexec\nc{}\n{}", i, big_mb);
        let raw = serde_json::to_string(&json!({
            "item": {
                "text": text,
                "metadata": {"arguments": big_mb}
            }
        }))
        .unwrap();
        let meta = serde_json::to_string(&json!({"arguments": big_mb})).unwrap();
        conn.execute(
            "insert into items(id, source_id, collection_id, external_id, kind, created_at, summary, text, raw_json, metadata_json, content_hash)
             values(?1, 'src-1', 'col-1', ?1, 'tool_call', '2026-01-01T00:00:00Z', '', ?2, ?3, ?4, ?1)",
            params![id, text, raw, meta],
        )
        .unwrap();
        conn.execute(
            "insert into item_metadata(item_id, key, value) values(?1, 'arguments', ?2)",
            params![id, big_mb],
        )
        .unwrap();
        // Skip FTS row for item-000 (missing FTS case); offset FTS rowid for others
        if i > 0 {
            let custom_rowid = (i as i64) + 500;
            conn.execute(
                "insert into item_fts(rowid, item_id, source_kind, collection_kind, item_kind, actor_type, body) values(?1, ?2, 'codex', 'agent_session', 'tool_call', 'agent', ?3)",
                params![custom_rowid, id, text],
            )
            .unwrap();
        }
    }

    let rep = migrate_codex_arguments_with_batch_size(&mut conn, false, 7).unwrap();
    assert_eq!(rep.matched, 25);
    assert_eq!(rep.fts_missing, 1);
    assert!(rep.bytes_saved > 0);

    // Re-running with default batch size matches 0
    let rep2 = migrate_codex_arguments(&mut conn, false).unwrap();
    assert_eq!(rep2.matched, 0);
}

#[test]
fn migrate_codex_arguments_default_batch_over_1000_rows() {
    let home = TempHome::new("migrate-1005");
    let mut conn = open_migrated(&home.db_path()).unwrap();
    let big_arg = "x".repeat(DEFAULT_TEXT_CAP + 20);
    let raw = serde_json::to_string(&json!({
        "item": {
            "text": big_arg,
            "metadata": {"arguments": big_arg}
        }
    }))
    .unwrap();
    let meta = serde_json::to_string(&json!({"arguments": big_arg})).unwrap();

    let tx = conn.transaction().unwrap();
    tx.execute(
        "insert into sources(id, kind, name, version, created_at, updated_at) values('src-1', 'codex', 'Codex', '1.0', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
        [],
    )
    .unwrap();
    tx.execute(
        "insert into collections(id, source_id, external_id, kind, name, created_at) values('col-1', 'src-1', 'c1', 'agent_session', 's1', '2026-01-01T00:00:00Z')",
        [],
    )
    .unwrap();
    for i in 0..1005 {
        let id = format!("row-{:04}", i);
        tx.execute(
            "insert into items(id, source_id, collection_id, external_id, kind, created_at, summary, text, raw_json, metadata_json, content_hash)
             values(?1, 'src-1', 'col-1', ?1, 'tool_call', '2026-01-01T00:00:00Z', '', ?2, ?3, ?4, ?1)",
            params![id, big_arg, raw, meta],
        )
        .unwrap();
        tx.execute(
            "insert into item_fts(item_id, source_kind, collection_kind, item_kind, actor_type, body)
             values(?1, 'codex', 'agent_session', 'tool_call', 'agent', ?2)",
            params![id, big_arg],
        )
        .unwrap();
    }
    tx.commit().unwrap();

    let rep = migrate_codex_arguments(&mut conn, false).unwrap();
    assert_eq!(rep.matched, 1005);
    assert_eq!(rep.fts_missing, 0);
    let rep2 = migrate_codex_arguments(&mut conn, false).unwrap();
    assert_eq!(rep2.matched, 0);
}

#[test]
fn migrate_codex_arguments_cli_flags_and_help() {
    let home = TempHome::new("migrate-cli");
    home.init();

    // Help variants
    for args in [
        &["migrate", "--help"][..],
        &["migrate", "-h"][..],
        &["migrate", "help"][..],
        &["migrate", "codex-arguments", "--help"][..],
    ] {
        let out = home.run(args);
        assert!(out.status.success(), "help {:?} should succeed", args);
    }

    // Conflicting --dry-run and --apply must fail
    let conflict = home.run(&["migrate", "codex-arguments", "--dry-run", "--apply"]);
    assert!(!conflict.status.success());

    // Unknown flag must fail
    let unknown = home.run(&["migrate", "codex-arguments", "--bogus"]);
    assert!(!unknown.status.success());

    // Positional args after -- must fail
    let extra = home.run(&["migrate", "codex-arguments", "--", "extra"]);
    assert!(!extra.status.success());
}

#[test]
fn golden_s4a_parity_fixture_matches_rust_without_go() {
    let golden_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/s4a/maintenance_parity.json");
    let expected: Value =
        serde_json::from_str(&fs::read_to_string(&golden_path).expect("read s4a golden"))
            .expect("parse s4a golden");

    let home = TempHome::new("golden-replay");
    home.init();

    // Import identical retention + migrate fixtures as verify_maintenance_parity.sh
    home.import_records("retention.jsonl", &sample_retention_records(), "codex");

    let big_arg = format!(
        "{{\"cmd\":\"exec_prefix {} UNICORN_TOKEN_PAST_CAP\"}}",
        "a".repeat(4200)
    );
    let schema = adapter_schema();
    let mig_records = vec![
        json!({
            "schema": schema,
            "source": {"kind": "codex", "name": "Codex", "version": "1.0.0"},
            "collection": {"external_id": "codex:mig:s1", "kind": "agent_session", "name": "mig-s1"},
            "actor": {"external_id": "codex:assistant", "name": "assistant", "type": "agent"},
            "item": {
                "external_id": "codex:call:mig-1",
                "kind": "tool_call",
                "created_at": "2026-07-14T19:29:50Z",
                "text": format!("function_call\nexec_command\nmig-1\n{}", big_arg),
                "tags": ["codex"],
                "metadata": {"call_id": "mig-1", "harness": "codex", "arguments": big_arg}
            },
            "raw": {"path": "s4a/mig.jsonl", "ordinal": 1, "format": "json", "hash": "sha256:mig1"}
        }),
        json!({
            "schema": schema,
            "source": {"kind": "codex", "name": "Codex", "version": "1.0.0"},
            "collection": {"external_id": "codex:mig:s1", "kind": "agent_session", "name": "mig-s1"},
            "actor": {"external_id": "codex:assistant", "name": "assistant", "type": "agent"},
            "item": {
                "external_id": "codex:call:mig-2",
                "kind": "tool_call",
                "created_at": "2026-07-14T19:29:51Z",
                "text": "function_call\nexec_command\nmig-2\n{\"cmd\":\"ls -la\"}",
                "tags": ["codex"],
                "metadata": {"call_id": "mig-2", "harness": "codex", "arguments": "{\"cmd\":\"ls -la\"}"}
            },
            "raw": {"path": "s4a/mig.jsonl", "ordinal": 2, "format": "json", "hash": "sha256:mig2"}
        }),
    ];
    home.import_records("migrate.jsonl", &mig_records, "codex");

    // Seed imports, import_warnings, source_scans, and unresolved relation
    let existing_scan = home.root.join("existing-scan.jsonl");
    let missing_scan = home.root.join("missing-scan.jsonl");
    fs::write(&existing_scan, "{}\n").unwrap();
    let conn = Connection::open(home.db_path()).unwrap();
    conn.execute(
        "insert into imports(id, source_kind, source_path, source_hash, started_at, completed_at, item_count, warning_count)
         values('imp-old', 'codex', 'old.jsonl', 'sha256:oldimp', '2020-01-01T00:00:00Z', '2020-01-01T00:01:00Z', 1, 1)",
        [],
    )
    .unwrap();
    conn.execute(
        "insert into import_warnings(import_id, ordinal, warning) values('imp-old', 1, 'old warning')",
        [],
    )
    .unwrap();
    conn.execute(
        "insert into source_scans(id, source_kind, path, size, mtime, content_hash, generated_hash, first_seen_at, last_seen_at, records_generated, warnings)
         values('scan-keep', 'codex', ?1, 3, '2026-01-01T00:00:00Z', 'sha256:keep', 'sha256:gkeep', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1, 0)",
        params![existing_scan.to_str().unwrap()],
    )
    .unwrap();
    conn.execute(
        "insert into source_scans(id, source_kind, path, size, mtime, content_hash, generated_hash, first_seen_at, last_seen_at, records_generated, warnings)
         values('scan-missing', 'codex', ?1, 3, '2026-01-01T00:00:00Z', 'sha256:miss', 'sha256:gmiss', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1, 0)",
        params![missing_scan.to_str().unwrap()],
    )
    .unwrap();
    conn.execute(
        "update relations set target_item_id = null where relation_type = 'mentions'",
        [],
    )
    .unwrap();
    drop(conn);

    // 1. relations backfill
    let bf = home.run_json(&["relations", "backfill", "--json"]);
    assert_eq!(bf, expected["relations_backfill"]);

    // 2. export markdown
    let md_dir = home.root.join("md");
    let exp = home.run_json(&["export", "markdown", "--out", md_dir.to_str().unwrap()]);
    assert_eq!(exp["ok"], expected["export_markdown"]["ok"]);
    assert_eq!(exp["files"], expected["export_markdown"]["files"]);
    let exp_md = expected["markdown_files"].as_object().unwrap();
    for (fname, expected_body) in exp_md {
        let actual_body = fs::read_to_string(md_dir.join(fname)).unwrap();
        assert_eq!(
            actual_body,
            expected_body.as_str().unwrap(),
            "markdown mismatch for {}",
            fname
        );
    }

    // 3. migrate dry + apply
    let mig_dry = home.run_json(&["migrate", "codex-arguments", "--dry-run", "--json"]);
    assert_eq!(mig_dry, expected["migrate_dry"]);
    let mig_apply = home.run_json(&["migrate", "codex-arguments", "--apply", "--json"]);
    assert_eq!(mig_apply, expected["migrate_apply"]);

    // 4. prune imports dry + apply
    let pi_dry = home.run_json(&[
        "prune",
        "imports",
        "--before",
        "2021-01-01",
        "--dry-run",
        "--json",
    ]);
    assert_eq!(pi_dry, expected["prune_imports_dry"]);
    let pi_apply = home.run_json(&["prune", "imports", "--before", "2021-01-01", "--json"]);
    assert_eq!(pi_apply, expected["prune_imports_apply"]);

    // 5. prune scans dry + apply
    let ps_dry = home.run_json(&["prune", "scans", "--missing", "--dry-run", "--json"]);
    assert_eq!(
        ps_dry["matched_scans"],
        expected["prune_scans_dry"]["matched_scans"]
    );
    let ps_apply = home.run_json(&["prune", "scans", "--missing", "--json"]);
    assert_eq!(
        ps_apply["deleted_scans"],
        expected["prune_scans_apply"]["deleted_scans"]
    );

    // 6. prune policy dry + apply
    let pp_dry = home.run_json(&["prune", "policy", "--dry-run", "--json"]);
    assert_eq!(
        pp_dry["matched_items"],
        expected["prune_policy_dry"]["matched_items"]
    );
    assert_eq!(pp_dry["tiers"], expected["prune_policy_dry"]["tiers"]);
    let gz_out = home.root.join("pruned.jsonl.gz");
    let pp_apply = home.run_json(&[
        "prune",
        "policy",
        "--apply",
        "--export",
        gz_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        pp_apply["deleted_items"],
        expected["prune_policy_apply"]["deleted_items"]
    );
    assert_eq!(
        pp_apply["deleted_artifacts"],
        expected["prune_policy_apply"]["deleted_artifacts"]
    );
    assert_eq!(
        pp_apply["deleted_events"],
        expected["prune_policy_apply"]["deleted_events"]
    );
    assert_eq!(
        pp_apply["deleted_fts_rows"],
        expected["prune_policy_apply"]["deleted_fts_rows"]
    );
    assert_eq!(
        pp_apply["deleted_metadata"],
        expected["prune_policy_apply"]["deleted_metadata"]
    );
    assert_eq!(
        pp_apply["deleted_tags"],
        expected["prune_policy_apply"]["deleted_tags"]
    );
    assert_eq!(
        pp_apply["tombstoned_relations"],
        expected["prune_policy_apply"]["tombstoned_relations"]
    );

    // 7. compact
    let comp = home.run_json(&["compact", "--json"]);
    assert_eq!(comp["ok"], expected["compact"]["ok"]);
    assert_eq!(comp["operations"], expected["compact"]["operations"]);
}
