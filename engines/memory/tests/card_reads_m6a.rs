//! Unit, integration, security, and Python-interoperability tests for the
//! M6a signed memory read-recorder (`brigade_memory::card_reads`) and
//! `vault::read::show_payload` projected-card read recording.

use brigade_memory::card_reads::{
    CLEARED_REL, COVERAGE_REL, DISABLED_REL, FAILURES_REL, QUARANTINE_REL, READS_REL, authenticate,
    authenticated, coverage_policy, covered, disabled_sentinel, last_read, load_at, record,
    record_content_at,
};
use brigade_memory::pytime::{format_iso_date, parse_iso_date, today_utc_days};
use brigade_memory::vault::project as vault_project;
use brigade_memory::vault::read as vault_read;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn install_signing_key(target: &Path) -> PathBuf {
    let dir = target.join(".brigade");
    fs::create_dir_all(&dir).unwrap();
    let key_path = dir.join("receipt-signing-key");
    let key_hex = format!("{}\n", "a1b2".repeat(16));
    fs::write(&key_path, key_hex).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    key_path
}

fn day(iso: &str) -> i64 {
    parse_iso_date(iso).expect("valid iso date")
}

fn write_vault_toml(target: &Path, vault: &Path, roots: &[(&str, &str, bool)]) {
    let mut toml = format!(
        "schema_version = 1\nvault = {:?}\n\n",
        vault.to_string_lossy().as_ref()
    );
    for (scope, path, optional) in roots {
        toml.push_str(&format!(
            "[[roots]]\nscope = {scope:?}\npath = {path:?}\noptional = {optional}\n\n"
        ));
    }
    write_file(&target.join(".brigade/vault.toml"), &toml);
}

fn noop_redactor(s: &str) -> String {
    s.to_string()
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn parity_python() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("BRIGADE_PARITY_PYTHON") {
        return Some(PathBuf::from(path));
    }
    let venv = repo_root().join(".venv/bin/python");
    if venv.is_file() {
        return Some(venv);
    }
    eprintln!("card_reads_m6a: no Python with brigade found; skipping live Python interop.");
    None
}

#[test]
fn round_trip_coverage_and_corrupt_reset() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path();
    install_signing_key(target);

    let d1 = day("2026-01-01");
    let d2 = day("2026-01-04");
    let d3 = day("2026-02-01");

    assert!(record(target, ["a"], Some(d1)));
    assert!(record(target, ["b"], Some(d2)));
    let ledger = load_at(target, d2);
    assert!(!ledger.recorder_error);
    assert_eq!(ledger.tracking_since, d1);
    assert_eq!(ledger.healthy_since, Some(d1));
    assert_eq!(ledger.heartbeat, Some(d2));
    assert!(covered(&ledger, d2, 3));
    assert!(!covered(&ledger, d2, 4));
    assert_eq!(last_read(&ledger, ["a", "b"], Some(d2)), Some(d2));
    assert_eq!(last_read(&ledger, ["a"], Some(d2)), Some(d1));

    // Gap beyond heartbeat_gap_allowance_days (default 4 -> max step 5) resets healthy_since
    // while preserving tracking_since.
    assert!(record(target, ["c"], Some(d3)));
    let after_gap = load_at(target, d3);
    assert!(!after_gap.recorder_error);
    assert_eq!(after_gap.tracking_since, d1);
    assert_eq!(after_gap.healthy_since, Some(d3));
    assert_eq!(after_gap.heartbeat, Some(d3));
    assert_eq!(last_read(&after_gap, ["a"], Some(d3)), Some(d1));

    // Corrupt ledger resets tracking_since on next record.
    fs::write(target.join(READS_REL), "broken").unwrap();
    let corrupt = load_at(target, d3);
    assert!(corrupt.recorder_error);
    assert!(corrupt.last_read.is_empty());

    let d4 = day("2026-03-01");
    assert!(record(target, ["d"], Some(d4)));
    let recovered = load_at(target, d4);
    assert!(!recovered.recorder_error);
    assert_eq!(recovered.tracking_since, d4);
    assert_eq!(recovered.healthy_since, Some(d4));
    assert_eq!(last_read(&recovered, ["d"], Some(d4)), Some(d4));
    assert_eq!(last_read(&recovered, ["a"], Some(d4)), None);

    #[cfg(unix)]
    {
        let mode = fs::metadata(target.join(READS_REL))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "card-reads.json must be owner-only 0600");
    }
}

#[test]
fn signature_tampering_and_key_permissions_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path();
    let key_path = install_signing_key(target);
    let d1 = day("2026-04-01");

    assert!(record(target, ["card-x"], Some(d1)));
    let mut doc: Value =
        serde_json::from_slice(&fs::read(target.join(READS_REL)).unwrap()).unwrap();
    let mac = doc["mac"].as_str().unwrap().to_string();
    let mut unsigned = doc.as_object().unwrap().clone();
    unsigned.remove("mac");
    let unsigned_val = Value::Object(unsigned.clone());
    assert!(authenticated(target, READS_REL, &unsigned_val, Some(&mac)));
    assert_eq!(
        authenticate(target, READS_REL, &unsigned_val).as_deref(),
        Some(mac.as_str())
    );

    // Tamper with last_read -> load must reject.
    doc["last_read"]["forged"] = json!("2026-04-01");
    fs::write(target.join(READS_REL), serde_json::to_string(&doc).unwrap()).unwrap();
    let tampered = load_at(target, d1);
    assert!(tampered.recorder_error);
    assert!(tampered.last_read.is_empty());

    // Re-record cleanly, then loosen key permissions to 0644 -> must refuse and record failure.
    assert!(record(target, ["card-x"], Some(d1)));
    #[cfg(unix)]
    {
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!record(target, ["card-y"], Some(d1)));
        assert!(
            target.join(FAILURES_REL).join("2026-04-01.json").is_file(),
            "inaccessible/non-private key must leave a failure marker"
        );
        // Restore key perms -> load still sees recorder_error due to failure marker.
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_at(target, d1).recorder_error);
        // Next record consumes the failure marker and starts a clean window.
        assert!(record(target, ["card-y"], Some(d1)));
        assert!(!load_at(target, d1).recorder_error);
    }
    #[cfg(not(unix))]
    let _ = key_path;
}

#[test]
fn missing_workspace_key_returns_false_silently_without_failure_marker() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path();
    let d1 = day("2026-05-01");

    assert!(!record(target, ["card-1"], Some(d1)));
    assert!(!target.join(READS_REL).exists());
    assert!(!target.join(FAILURES_REL).exists());
    assert!(!target.join(COVERAGE_REL).exists());
    assert!(!target.join(DISABLED_REL).exists());
}

#[test]
fn disabled_sentinel_and_malformed_intent_quarantine_and_cleared_floor() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path();
    install_signing_key(target);

    let d1 = day("2026-06-01");
    let d2 = day("2026-06-02");
    let d3 = day("2026-06-03");
    assert!(record(target, ["card-a"], Some(d1)));
    assert!(record(target, ["card-a"], Some(d2)));
    assert_eq!(load_at(target, d2).healthy_since, Some(d1));

    // Malformed pending intent gets quarantined with body-free receipt and resets healthy_since.
    write_file(
        &target.join(COVERAGE_REL).join("bad-intent.json"),
        "{\"state\":\"bogus\",\"attacker\":\"secret-payload\"}\n",
    );
    assert!(load_at(target, d2).recorder_error);
    assert!(record(target, ["card-a"], Some(d3)));
    assert!(!target.join(COVERAGE_REL).join("bad-intent.json").exists());
    let q_entries: Vec<_> = fs::read_dir(target.join(QUARANTINE_REL))
        .unwrap()
        .flatten()
        .collect();
    assert_eq!(q_entries.len(), 1);
    let q_text = fs::read_to_string(q_entries[0].path()).unwrap();
    assert!(q_text.contains("malformed-intent"));
    assert!(!q_text.contains("secret-payload"));
    assert!(!q_text.contains("bad-intent"));
    assert_eq!(load_at(target, d3).healthy_since, Some(d3));

    // Cleared record clamps healthy_since forward.
    let d4 = day("2026-06-04");
    assert!(record(target, ["card-a"], Some(d4)));
    assert_eq!(load_at(target, d4).healthy_since, Some(d3));
    write_file(
        &target.join(CLEARED_REL),
        "{\"day\":\"2026-06-04\",\"sentinel\":\".brigade-read-recorder-disabled\"}\n",
    );
    assert_eq!(load_at(target, d4).healthy_since, Some(d4));

    // Untrusted cleared record fails closed.
    write_file(&target.join(CLEARED_REL), "{not-json");
    assert!(load_at(target, d4).recorder_error);
    fs::remove_file(target.join(CLEARED_REL)).unwrap();

    // Disabled sentinel stops recording and surfaces cause.
    write_file(&target.join(DISABLED_REL), "recorder-error\n");
    let sentinel = disabled_sentinel(target);
    assert!(sentinel.present);
    assert_eq!(sentinel.cause.as_deref(), Some("recorder-error"));
    assert!(load_at(target, d4).recorder_error);
    assert!(!record(target, ["card-b"], Some(d4)));
    assert_eq!(last_read(&load_at(target, d4), ["card-b"], Some(d4)), None);
}

#[test]
fn coverage_policy_from_memory_care_toml() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path();
    install_signing_key(target);

    // Default policy.
    let def = coverage_policy(target).unwrap();
    assert_eq!(def.heartbeat_gap_allowance_days, 4);
    assert_eq!(def.pending_intent_max_age_days, 1);

    // Custom valid policy with larger gap allowance and floored stale/archive.
    write_file(
        &target.join(".brigade/memory-care.toml"),
        "[lifecycle]\nheartbeat_gap_allowance_days = 10\nstale_after_days = 5\n",
    );
    let custom = coverage_policy(target).unwrap();
    assert_eq!(custom.heartbeat_gap_allowance_days, 10);
    assert_eq!(custom.stale_after_days, 30);
    assert_eq!(custom.archive_after_days, 90);

    let d1 = day("2026-07-01");
    let d2 = day("2026-07-10"); // 9-day gap allowed when allowance == 10
    assert!(record(target, ["k"], Some(d1)));
    assert!(record(target, ["k"], Some(d2)));
    let ledger = load_at(target, d2);
    assert!(!ledger.recorder_error);
    assert_eq!(ledger.healthy_since, Some(d1));

    // Invalid lifecycle key fails closed.
    write_file(
        &target.join(".brigade/memory-care.toml"),
        "[lifecycle]\nunknown_key = 1\n",
    );
    assert!(coverage_policy(target).is_err());
    assert!(load_at(target, d2).recorder_error);
}

#[cfg(unix)]
#[test]
fn symlink_safety_blocks_escape_and_records_failure() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let outside = tmp.path().join("outside");
    let target = tmp.path().join("workspace");
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(&target).unwrap();

    // Symlinked .brigade/memory directory must never be written through.
    install_signing_key(&target);
    symlink(&outside, target.join(".brigade/memory")).unwrap();
    let d1 = day("2026-08-01");
    assert!(!record(target.as_path(), ["card-1"], Some(d1)));
    assert!(!outside.join("card-reads.json").exists());
    assert!(
        target.join(FAILURES_REL).join("2026-08-01.json").is_file()
            || target.join(DISABLED_REL).is_file(),
        "symlink escape attempt must record failure or disabled sentinel"
    );

    // Dangling symlink at .brigade/receipt-signing-key must not be treated as absent.
    let target2 = tmp.path().join("workspace2");
    fs::create_dir_all(target2.join(".brigade")).unwrap();
    symlink(
        outside.join("nonexistent-key"),
        target2.join(".brigade/receipt-signing-key"),
    )
    .unwrap();
    assert!(!record(target2.as_path(), ["card-1"], Some(d1)));
    assert!(
        target2.join(FAILURES_REL).join("2026-08-01.json").is_file(),
        "dangling key symlink must record a failure marker"
    );

    // Symlinked disabled sentinel is still treated as present with problem cause.
    let target3 = tmp.path().join("workspace3");
    fs::create_dir_all(&target3).unwrap();
    symlink(outside.join("target"), target3.join(DISABLED_REL)).unwrap();
    let s = disabled_sentinel(&target3);
    assert!(s.present);
    assert_eq!(s.cause.as_deref(), Some("not a regular file"));
}

#[test]
fn vault_show_records_projected_cards_only_and_ignores_ordinary_notes_and_maps() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("workspace");
    let vault = tmp.path().join("vault");
    fs::create_dir_all(&target).unwrap();
    fs::create_dir_all(&vault).unwrap();
    install_signing_key(&target);

    let card_uuid = "card-11111111-2222-4333-8444-555555555555";
    write_file(
        &target.join("memory/cards/alpha.md"),
        &format!(
            "---\nid: {card_uuid}\ntitle: Alpha Policy\ntags: [rotation]\nsummary: Rotation rules\n---\n\nAlways rotate keys quarterly.\n"
        ),
    );

    // Project canonical cards into vault/Brigade Memory/.
    vault_project::project_payload(&target, &vault, 5, &noop_redactor).unwrap();

    // Add a map note inside Brigade Memory/ (no canonical card matches it).
    write_file(
        &vault.join("Brigade Memory/Maps/rotation-map.md"),
        "---\ntitle: Rotation Map\ntags: [map]\n---\n\nOverview of rotation cards.\n",
    );

    // Add an ordinary vault note outside Brigade Memory/ whose canonical_id
    // matches the card id: opening it must NOT record a canonical card read.
    write_file(
        &vault.join("Notes/ordinary.md"),
        &format!(
            "---\ntitle: Ordinary Note\ncanonical_id: {card_uuid}\ntags: [notes]\n---\n\nNot a Brigade projection.\n"
        ),
    );

    write_vault_toml(
        &target,
        &vault,
        &[
            ("memory", "Brigade Memory", false),
            ("notes", "Notes", false),
        ],
    );
    vault_read::build_index(&target).unwrap();

    // 1. vault-search must NOT record reads.
    let search = vault_read::search_payload(
        &target,
        "rotation",
        Some("memory"),
        10,
        false,
        &noop_redactor,
    )
    .unwrap();
    let hits = search["hits"].as_array().unwrap();
    assert!(!hits.is_empty());
    assert!(!target.join(READS_REL).exists());

    // 2. vault-show on ordinary note outside Brigade Memory/ must NOT record reads.
    let ordinary = vault_read::show_payload(&target, "Notes/ordinary.md", &noop_redactor).unwrap();
    assert_eq!(ordinary["scope"], "notes");
    assert!(!target.join(READS_REL).exists());

    // 3. vault-show on projected map/home note under Brigade Memory/ must NOT record reads.
    let index_doc: Value =
        serde_json::from_slice(&fs::read(target.join(".brigade/vault-index/index.json")).unwrap())
            .unwrap();
    let map_rel = index_doc["notes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["scope"].as_str() == Some("memory") && n["id"].as_str() != Some(card_uuid))
        .expect("projected map/index note must exist")["relative_path"]
        .as_str()
        .unwrap()
        .to_string();
    let map_note = vault_read::show_payload(&target, &map_rel, &noop_redactor).unwrap();
    assert_eq!(map_note["scope"], "memory");
    assert!(!target.join(READS_REL).exists());

    // 4. vault-show on projected canonical card MUST record both card path and canonical id.
    let projected_hit = hits
        .iter()
        .find(|h| h["id"].as_str() == Some(card_uuid))
        .expect("projected card hit");
    let shown = vault_read::show_payload(
        &target,
        projected_hit["relative_path"].as_str().unwrap(),
        &noop_redactor,
    )
    .unwrap();
    assert_eq!(shown["id"], card_uuid);

    let today = today_utc_days();
    let ledger = load_at(&target, today);
    assert!(!ledger.recorder_error);
    assert_eq!(
        last_read(&ledger, ["memory/cards/alpha.md"], Some(today)),
        Some(today)
    );
    assert_eq!(last_read(&ledger, [card_uuid], Some(today)), Some(today));
}

#[test]
fn python_and_rust_ledger_interoperability() {
    let Some(python) = parity_python() else {
        return;
    };
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("workspace");
    let vault = tmp.path().join("vault");
    let home = tmp.path().join("home");
    fs::create_dir_all(&target).unwrap();
    fs::create_dir_all(&vault).unwrap();
    fs::create_dir_all(&home).unwrap();
    install_signing_key(&target);

    let card_uuid = "card-aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    write_file(
        &target.join("memory/cards/beta.md"),
        &format!(
            "---\nid: {card_uuid}\ntitle: Beta Guide\ntags: [interop]\n---\n\nRust and Python share one ledger.\n"
        ),
    );
    vault_project::project_payload(&target, &vault, 5, &noop_redactor).unwrap();
    write_vault_toml(&target, &vault, &[("memory", "Brigade Memory", false)]);
    vault_read::build_index(&target).unwrap();

    // 1. Rust vault-show writes card-reads.json -> Python memory_card_reads.load verifies it.
    let shown = vault_read::show_payload(&target, card_uuid, &noop_redactor).unwrap();
    assert_eq!(shown["id"], card_uuid);

    let py_check = r#"
import json, sys
from datetime import date
from pathlib import Path
from brigade import memory_card_reads as reads

target = Path(sys.argv[1])
card_id = sys.argv[2]
ledger = reads.load(target)
today = reads._day()
print(json.dumps({
    "recorder_error": ledger.recorder_error,
    "tracking_since": ledger.tracking_since.isoformat(),
    "healthy_since": ledger.healthy_since.isoformat() if ledger.healthy_since else None,
    "heartbeat": ledger.heartbeat.isoformat() if ledger.heartbeat else None,
    "last_read_path": reads.last_read(ledger, ["memory/cards/beta.md"], today=today).isoformat() if reads.last_read(ledger, ["memory/cards/beta.md"], today=today) else None,
    "last_read_id": reads.last_read(ledger, [card_id], today=today).isoformat() if reads.last_read(ledger, [card_id], today=today) else None,
}))
"#;
    let out = Command::new(&python)
        .args(["-c", py_check, target.to_str().unwrap(), card_uuid])
        .env("HOME", &home)
        .env("PYTHONPATH", repo_root().join("src"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "python verify failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    let today_str = format_iso_date(today_utc_days());
    assert_eq!(parsed["recorder_error"], false);
    assert_eq!(parsed["last_read_path"], today_str);
    assert_eq!(parsed["last_read_id"], today_str);

    // 2. Python writes day 1 -> Rust appends day 2 -> Python verifies multi-day coverage.
    let target2 = tmp.path().join("workspace2");
    fs::create_dir_all(&target2).unwrap();
    install_signing_key(&target2);
    let py_write = r#"
import sys
from datetime import date
from pathlib import Path
from brigade import memory_card_reads as reads

target = Path(sys.argv[1])
assert reads.record(target, ["memory/cards/py.md", "py-card"], today=date(2026, 9, 1))
"#;
    let out = Command::new(&python)
        .args(["-c", py_write, target2.to_str().unwrap()])
        .env("HOME", &home)
        .env("PYTHONPATH", repo_root().join("src"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "python write failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let d1 = day("2026-09-01");
    let d2 = day("2026-09-03");
    let from_py = load_at(&target2, d1);
    assert!(!from_py.recorder_error);
    assert_eq!(from_py.healthy_since, Some(d1));
    assert_eq!(last_read(&from_py, ["py-card"], Some(d1)), Some(d1));

    record_content_at(
        &target2,
        "---\nid: card-12345678-1234-4123-8123-123456789abc\n---\nBody\n",
        "memory/cards/rs.md",
        Some(d2),
    );
    let after_rs = load_at(&target2, d2);
    assert!(!after_rs.recorder_error);
    assert_eq!(after_rs.healthy_since, Some(d1));
    assert!(covered(&after_rs, d2, 2));

    let py_verify_multi = r#"
import json, sys
from datetime import date
from pathlib import Path
from brigade import memory_card_reads as reads

target = Path(sys.argv[1])
ledger = reads.load(target)
d2 = date(2026, 9, 3)
print(json.dumps({
    "recorder_error": ledger.recorder_error,
    "covered_2": reads.covered(ledger, today=d2, days=2),
    "py_read": reads.last_read(ledger, ["py-card"], today=d2).isoformat(),
    "rs_read": reads.last_read(ledger, ["card-12345678-1234-4123-8123-123456789abc"], today=d2).isoformat(),
}))
"#;
    let out = Command::new(&python)
        .args(["-c", py_verify_multi, target2.to_str().unwrap()])
        .env("HOME", &home)
        .env("PYTHONPATH", repo_root().join("src"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "python multi-day verify failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let multi: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(multi["recorder_error"], false);
    assert_eq!(multi["covered_2"], true);
    assert_eq!(multi["py_read"], "2026-09-01");
    assert_eq!(multi["rs_read"], "2026-09-03");
}

#[test]
fn vault_show_skips_unrelated_unreadable_card_when_recording_reads() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("workspace");
    let vault = tmp.path().join("vault");
    fs::create_dir_all(&target).unwrap();
    fs::create_dir_all(&vault).unwrap();
    install_signing_key(&target);

    let card_uuid = "card-22222222-3333-4444-8555-666666666666";
    write_file(
        &target.join("memory/cards/zeta.md"),
        &format!(
            "---\nid: {card_uuid}\ntitle: Zeta Policy\ntags: [zeta]\nsummary: Zeta rules\n---\n\nKeep keys safe.\n"
        ),
    );
    vault_project::project_payload(&target, &vault, 5, &noop_redactor).unwrap();

    // Place an unrelated non-UTF-8 card that sorts before zeta.md.
    fs::write(target.join("memory/cards/00-broken.md"), [0xff, 0xfe, 0xfd]).unwrap();

    write_vault_toml(&target, &vault, &[("memory", "Brigade Memory", false)]);
    vault_read::build_index(&target).unwrap();

    let index_doc: Value =
        serde_json::from_slice(&fs::read(target.join(".brigade/vault-index/index.json")).unwrap())
            .unwrap();
    let card_rel = index_doc["notes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"].as_str() == Some(card_uuid))
        .expect("projected card must exist")["relative_path"]
        .as_str()
        .unwrap()
        .to_string();

    vault_read::show_payload(&target, &card_rel, &noop_redactor).unwrap();
    let ledger = brigade_memory::card_reads::load(&target);
    assert!(!ledger.recorder_error);
    assert!(ledger.last_read.contains_key("memory/cards/zeta.md"));
    assert!(ledger.last_read.contains_key(card_uuid));
}

#[cfg(unix)]
#[test]
fn pending_intent_symlink_and_hardlink_fail_closed_without_quarantine_or_unlink() {
    use std::os::unix::fs::symlink;

    // 1. Symlink inside .brigade/memory/read-coverage/ must fail closed (return false),
    //    write a failure marker, leave no quarantine receipt, and keep the symlink in place.
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("workspace");
    let outside = tmp.path().join("outside.json");
    fs::create_dir_all(target.join(COVERAGE_REL)).unwrap();
    fs::write(&outside, r#"{"state":"pending","day":"2026-08-01"}"#).unwrap();
    install_signing_key(&target);

    let link_path = target.join(COVERAGE_REL).join("link.json");
    symlink(&outside, &link_path).unwrap();

    let d1 = day("2026-08-02");
    assert!(!record(&target, ["memory/cards/a.md"], Some(d1)));
    assert!(
        link_path
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink(),
        "symlink must not be unlinked as malformed-intent"
    );
    assert!(
        !target.join(QUARANTINE_REL).exists()
            || fs::read_dir(target.join(QUARANTINE_REL))
                .unwrap()
                .next()
                .is_none(),
        "symlink refusal must not write a malformed-intent quarantine receipt"
    );
    assert!(
        fs::read_dir(target.join(FAILURES_REL))
            .unwrap()
            .next()
            .is_some(),
        "symlink refusal must record a failure marker"
    );

    // 2. Hardlink inside .brigade/memory/read-coverage/ must also fail closed without quarantining.
    let tmp2 = TempDir::new().unwrap();
    let target2 = tmp2.path().join("workspace");
    let extra = tmp2.path().join("extra.json");
    fs::create_dir_all(target2.join(COVERAGE_REL)).unwrap();
    fs::write(&extra, r#"{"state":"pending","day":"2026-08-01"}"#).unwrap();
    install_signing_key(&target2);

    let hlink_path = target2.join(COVERAGE_REL).join("hlink.json");
    fs::hard_link(&extra, &hlink_path).unwrap();

    assert!(!record(&target2, ["memory/cards/a.md"], Some(d1)));
    assert!(hlink_path.exists(), "hardlink must not be unlinked");
    assert!(
        !target2.join(QUARANTINE_REL).exists()
            || fs::read_dir(target2.join(QUARANTINE_REL))
                .unwrap()
                .next()
                .is_none(),
        "hardlink refusal must not write a malformed-intent quarantine receipt"
    );
    assert!(
        fs::read_dir(target2.join(FAILURES_REL))
            .unwrap()
            .next()
            .is_some(),
        "hardlink refusal must record a failure marker"
    );
}

#[test]
fn heartbeat_gap_allowance_i64_max_does_not_overflow() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("workspace");
    fs::create_dir_all(&target).unwrap();
    install_signing_key(&target);

    write_file(
        &target.join(".brigade/memory-care.toml"),
        &format!("[lifecycle]\nheartbeat_gap_allowance_days = {}\n", i64::MAX),
    );

    let d1 = day("2026-08-01");
    let d2 = day("2026-08-20");
    assert!(record(&target, ["memory/cards/a.md"], Some(d1)));
    assert!(record(&target, ["memory/cards/a.md"], Some(d2)));
    let ledger = load_at(&target, d2);
    assert!(!ledger.recorder_error);
    assert_eq!(ledger.healthy_since, Some(d1));
    assert!(covered(&ledger, d2, 14));
}
