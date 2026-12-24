from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sqlite3
import stat
import sys
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "engines" / "evidence" / "scripts" / "evidence_cutover_rehearsal.py"


def _load_module() -> Any:
    spec = importlib.util.spec_from_file_location("evidence_cutover_rehearsal", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _create_synthetic_v5_db(db_path: Path, *, wal: bool = False) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        if wal:
            conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA user_version = 5")
        conn.executescript(
            """
            CREATE TABLE sources (id TEXT PRIMARY KEY, kind TEXT);
            CREATE TABLE collections (id TEXT PRIMARY KEY, external_id TEXT);
            CREATE TABLE actors (id TEXT PRIMARY KEY, name TEXT);
            CREATE TABLE items (
                id TEXT PRIMARY KEY,
                text TEXT,
                created_at TEXT,
                tombstoned_at TEXT
            );
            CREATE TABLE events (id TEXT PRIMARY KEY);
            CREATE TABLE artifacts (id TEXT PRIMARY KEY);
            CREATE TABLE relations (id TEXT PRIMARY KEY);
            CREATE TABLE imports (id TEXT PRIMARY KEY);
            CREATE TABLE import_warnings (id TEXT PRIMARY KEY);
            CREATE TABLE item_tags (item_id TEXT, tag TEXT);
            CREATE TABLE item_metadata (item_id TEXT, key TEXT, value TEXT);
            CREATE TABLE source_scans (id TEXT PRIMARY KEY);
            CREATE TABLE source_scan_runs (id TEXT PRIMARY KEY);
            CREATE TABLE source_scan_observed (id TEXT PRIMARY KEY);
            CREATE TABLE provenance_events (id TEXT PRIMARY KEY);
            CREATE TABLE used_capabilities (name TEXT PRIMARY KEY);
            CREATE VIRTUAL TABLE item_fts USING fts5(text);
            INSERT INTO sources (id, kind) VALUES ('src1', 'gitlog');
            INSERT INTO items (id, text, created_at, tombstoned_at)
                VALUES ('item1', 'Deterministic cutover rehearsal needle', '2026-06-01T00:00:00Z', NULL);
            INSERT INTO item_fts (text) VALUES ('Deterministic cutover rehearsal needle');
            """
        )
        conn.commit()
    finally:
        conn.close()


def _write_stub_binary(
    path: Path,
    *,
    generated_at: str,
    db_size_bytes: int,
    search_score: str = "-1.250000",
    status_items: int = 1,
    exit_code: int = 0,
    stats_timed_out: bool = False,
    invalid_json: bool = False,
    sleep_secs: float = 0.0,
    mutate_db: bool = False,
) -> Path:
    script = f"""#!{sys.executable}
import json, os, sys, time

args = sys.argv[1:]
if {sleep_secs!r} > 0:
    time.sleep({sleep_secs!r})
if {exit_code} != 0:
    print("simulated failure", file=sys.stderr)
    sys.exit({exit_code})

home = os.environ["HOME"]
db_path = os.path.join(home, ".local", "share", "brigade", "evidence", "evidence.db")
if not os.path.exists(db_path):
    print("isolated db missing: " + db_path, file=sys.stderr)
    sys.exit(2)

if {mutate_db!r}:
    with open(db_path, "ab") as fh:
        fh.write(b"mutated")

if {invalid_json!r}:
    print("not valid json {{")
    sys.exit(0)

if args[:2] == ["status", "--json"]:
    payload = {{
        "schema_version": 5,
        "paths": {{
            "config_path": os.path.join(home, ".config", "brigade", "evidence", "config.toml"),
            "data_dir": os.path.join(home, ".local", "share", "brigade", "evidence"),
            "db_path": db_path,
            "cache_dir": os.path.join(home, ".cache", "brigade", "evidence"),
        }},
        "sources": 1,
        "items": {status_items},
        "fts": "ok",
    }}
elif args[:2] == ["stats", "--json"]:
    if {stats_timed_out!r}:
        payload = {{
            "db_path": db_path,
            "generated_at": {generated_at!r},
            "timed_out": True,
        }}
    else:
        payload = {{
            "db_path": db_path,
            "db_size_bytes": {db_size_bytes},
            "generated_at": {generated_at!r},
            "timed_out": False,
            "totals": {{"items": 1, "sources": 1}},
        }}
elif len(args) == 4 and args[:3] == ["search", "--json", "--"]:
    query = args[3]
    payload = {{
        "query": query,
        "results": [
            {{
                "id": "item1",
                "source_kind": "gitlog",
                "snippet": "Deterministic [cutover] rehearsal needle",
                "score": {search_score!r},
            }}
        ],
    }}
else:
    print("unexpected args: " + repr(args), file=sys.stderr)
    sys.exit(2)

print(json.dumps(payload))
"""
    if sys.platform == "win32":
        py_path = path.with_suffix(".py")
        cmd_path = path.with_suffix(".cmd")
        py_path.write_text(script, encoding="utf-8")
        cmd_path.write_text(f'@echo off\r\n"{sys.executable}" "{py_path}" %*\r\n', encoding="utf-8")
        return cmd_path
    path.write_text(script, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def test_rehearsal_passes_on_wal_archive_with_normalization(tmp_path: Path) -> None:
    mod = _load_module()
    source_db = tmp_path / "source.db"
    _create_synthetic_v5_db(source_db, wal=True)

    go_bin = _write_stub_binary(
        tmp_path / "go-evidence",
        generated_at="2026-12-23T10:00:00Z",
        db_size_bytes=40960,
    )
    rust_bin = _write_stub_binary(
        tmp_path / "rust-evidence",
        generated_at="2026-12-23T10:00:02Z",
        db_size_bytes=36864,
    )
    report_path = tmp_path / "report.json"

    rc = mod.main(
        [
            "--source-db",
            str(source_db),
            "--go-bin",
            str(go_bin),
            "--rust-bin",
            str(rust_bin),
            "--report",
            str(report_path),
            "--query",
            "cutover",
            "--json",
        ]
    )
    assert rc == 0
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["ok"] is True
    assert report["source_unchanged"] is True
    assert report["rust_copy_unchanged"] is True
    assert report["db_check"]["user_version"] == 5
    assert report["db_check"]["fts_ok"] is True
    assert report["db_check"]["row_counts"]["items"] == 1
    assert report["comparisons"]["status"]["matched"] is True
    assert report["comparisons"]["stats"]["matched"] is True
    assert report["comparisons"]["stats"]["go_db_size_bytes"] == 40960
    assert report["comparisons"]["stats"]["rust_db_size_bytes"] == 36864
    assert len(report["comparisons"]["search"]) == 1
    assert report["comparisons"]["search"][0]["matched"] is True
    assert report["work_dir_cleaned"] is True


def test_rehearsal_vacuum_into_and_keep_backup(tmp_path: Path) -> None:
    mod = _load_module()
    source_db = tmp_path / "source_vac.db"
    _create_synthetic_v5_db(source_db, wal=True)
    go_bin = _write_stub_binary(
        tmp_path / "go-evidence",
        generated_at="2026-12-23T10:00:00Z",
        db_size_bytes=40960,
    )
    rust_bin = _write_stub_binary(
        tmp_path / "rust-evidence",
        generated_at="2026-12-23T10:00:01Z",
        db_size_bytes=40960,
    )
    work_dir = tmp_path / "work"

    report = mod.run_rehearsal(
        source_db=source_db,
        go_bin=go_bin,
        rust_bin=rust_bin,
        work_dir=work_dir,
        queries=[],
        backup_method="vacuum-into",
        keep_backup=True,
    )
    assert report["ok"] is True
    assert report["backup"]["method"] == "vacuum-into"
    assert Path(report["backup"]["dest_path"]).exists()
    assert len(report["comparisons"]["search"]) >= 1
    assert report["work_dir_cleaned"] is False


def test_rehearsal_fails_closed_on_parity_mismatch(tmp_path: Path) -> None:
    mod = _load_module()
    source_db = tmp_path / "source.db"
    _create_synthetic_v5_db(source_db)
    go_bin = _write_stub_binary(
        tmp_path / "go-evidence",
        generated_at="2026-12-23T10:00:00Z",
        db_size_bytes=40960,
        search_score="-1.250000",
        status_items=1,
    )
    rust_bin = _write_stub_binary(
        tmp_path / "rust-evidence",
        generated_at="2026-12-23T10:00:00Z",
        db_size_bytes=40960,
        search_score="-2.500000",
        status_items=2,
    )
    report_path = tmp_path / "mismatch.json"

    rc = mod.main(
        [
            "--source-db",
            str(source_db),
            "--go-bin",
            str(go_bin),
            "--rust-bin",
            str(rust_bin),
            "--query",
            "cutover",
            "--report",
            str(report_path),
        ]
    )
    assert rc == 1
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["ok"] is False
    assert report["comparisons"]["status"]["matched"] is False
    assert report["comparisons"]["search"][0]["matched"] is False
    assert any("status --json mismatch" in err for err in report["errors"])
    assert any("search('cutover') --json mismatch" in err for err in report["errors"])


def test_rehearsal_dry_run_and_fail_closed_validation(tmp_path: Path) -> None:
    mod = _load_module()
    source_db = tmp_path / "source.db"
    _create_synthetic_v5_db(source_db)

    # Dry-run succeeds without binaries or copying.
    rc = mod.main(["--source-db", str(source_db), "--dry-run", "--json"])
    assert rc == 0

    # Missing source DB fails closed.
    rc_missing = mod.main(
        [
            "--source-db",
            str(tmp_path / "nope.db"),
            "--dry-run",
        ]
    )
    assert rc_missing == 1

    # Missing binary fails closed.
    rc_bin = mod.main(
        [
            "--source-db",
            str(source_db),
            "--go-bin",
            str(tmp_path / "missing-go"),
            "--rust-bin",
            str(tmp_path / "missing-rust"),
        ]
    )
    assert rc_bin == 1

    # Wrong schema user_version fails closed.
    bad_db = tmp_path / "bad_v4.db"
    _create_synthetic_v5_db(bad_db)
    conn = sqlite3.connect(str(bad_db))
    conn.execute("PRAGMA user_version = 4")
    conn.commit()
    conn.close()

    go_bin = _write_stub_binary(
        tmp_path / "go-evidence",
        generated_at="2026-12-23T10:00:00Z",
        db_size_bytes=40960,
    )
    rust_bin = _write_stub_binary(
        tmp_path / "rust-evidence",
        generated_at="2026-12-23T10:00:00Z",
        db_size_bytes=40960,
    )
    rc_bad_schema = mod.main(
        [
            "--source-db",
            str(bad_db),
            "--go-bin",
            str(go_bin),
            "--rust-bin",
            str(rust_bin),
        ]
    )
    assert rc_bad_schema == 1

    # Non-zero binary exit fails closed.
    failing_bin = _write_stub_binary(
        tmp_path / "failing-rust",
        generated_at="2026-12-23T10:00:00Z",
        db_size_bytes=40960,
        exit_code=2,
    )
    rc_fail_bin = mod.main(
        [
            "--source-db",
            str(source_db),
            "--go-bin",
            str(go_bin),
            "--rust-bin",
            str(failing_bin),
        ]
    )
    assert rc_fail_bin == 1


def test_rehearsal_hardening_permissions_uri_self_overwrite_and_sentinel_search(
    tmp_path: Path,
) -> None:
    mod = _load_module()

    # 1) Archive path with '#' and spaces opens cleanly via percent-encoded SQLite URI.
    tricky_dir = tmp_path / "dir#1 space"
    tricky_dir.mkdir()
    source_db = tricky_dir / "archive#v5.db"
    _create_synthetic_v5_db(source_db)
    # Remove items so auto-selection yields empty list and sentinel search must run.
    conn = sqlite3.connect(str(source_db))
    conn.execute("DELETE FROM items")
    conn.commit()
    conn.close()

    go_bin = _write_stub_binary(
        tmp_path / "go-evidence",
        generated_at="2026-12-23T10:00:00Z",
        db_size_bytes=40960,
    )
    rust_bin = _write_stub_binary(
        tmp_path / "rust-evidence",
        generated_at="2026-12-23T10:00:01Z",
        db_size_bytes=40960,
    )
    work_dir = tmp_path / "rehearsal-work"
    report_path = tmp_path / "private-report.json"

    rc = mod.main(
        [
            "--source-db",
            str(source_db),
            "--go-bin",
            str(go_bin),
            "--rust-bin",
            str(rust_bin),
            "--work-dir",
            str(work_dir),
            "--report",
            str(report_path),
            "--keep-backup",
        ]
    )
    assert rc == 0
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert len(report["comparisons"]["search"]) == 1
    assert report["comparisons"]["search"][0]["query"] == "evidence"

    # POSIX permission checks (0o700 dirs, 0o600 backup & report).
    if sys.platform != "win32":
        backup_db = Path(report["backup"]["dest_path"])
        assert (work_dir.stat().st_mode & 0o777) == 0o700
        assert (backup_db.parent.stat().st_mode & 0o777) == 0o700
        assert (backup_db.stat().st_mode & 0o777) == 0o600
        assert (report_path.stat().st_mode & 0o777) == 0o600

        # Pre-existing shared --work-dir must keep its existing mode while backup/ is 0o700.
        shared_work = tmp_path / "shared-work"
        shared_work.mkdir(mode=0o755)
        shared_work.chmod(0o755)
        rc_shared = mod.main(
            [
                "--source-db",
                str(source_db),
                "--go-bin",
                str(go_bin),
                "--rust-bin",
                str(rust_bin),
                "--work-dir",
                str(shared_work),
                "--keep-backup",
            ]
        )
        assert rc_shared == 0
        assert (shared_work.stat().st_mode & 0o777) == 0o755
        assert ((shared_work / "backup").stat().st_mode & 0o777) == 0o700

    # 2) --report pointing to --source-db fails closed without modifying source_db.
    before_bytes = source_db.read_bytes()
    rc_same_report = mod.main(
        [
            "--source-db",
            str(source_db),
            "--report",
            str(source_db),
            "--dry-run",
        ]
    )
    assert rc_same_report == 1
    assert source_db.read_bytes() == before_bytes

    # 3) Rehearsing from the retained backup in the same --work-dir refuses to unlink source.
    retained_backup = work_dir / "backup" / "evidence.backup.db"
    backup_before = retained_backup.read_bytes()
    rc_same_backup = mod.main(
        [
            "--source-db",
            str(retained_backup),
            "--go-bin",
            str(go_bin),
            "--rust-bin",
            str(rust_bin),
            "--work-dir",
            str(work_dir),
        ]
    )
    assert rc_same_backup == 1
    assert retained_backup.exists()
    assert retained_backup.read_bytes() == backup_before


def test_rehearsal_fails_closed_on_stats_timeout_mutation_bad_json_and_subprocess_timeout(
    tmp_path: Path,
) -> None:
    mod = _load_module()
    source_db = tmp_path / "source.db"
    _create_synthetic_v5_db(source_db)

    # 1) Both binaries returning stats.timed_out=True must fail closed even when payloads match.
    go_to = _write_stub_binary(
        tmp_path / "go-to",
        generated_at="2026-12-23T10:00:00Z",
        db_size_bytes=40960,
        stats_timed_out=True,
    )
    rust_to = _write_stub_binary(
        tmp_path / "rust-to",
        generated_at="2026-12-23T10:00:00Z",
        db_size_bytes=40960,
        stats_timed_out=True,
    )
    rep_to = mod.run_rehearsal(
        source_db=source_db,
        go_bin=go_to,
        rust_bin=rust_to,
        work_dir=None,
        queries=["-dash-query"],
    )
    assert rep_to["ok"] is False
    assert rep_to["comparisons"]["stats"]["matched"] is False
    assert any("timed out" in e for e in rep_to["errors"])
    # Dash-prefixed query was safely passed after '--' and compared cleanly.
    assert rep_to["comparisons"]["search"][0]["query"] == "-dash-query"
    assert rep_to["comparisons"]["search"][0]["matched"] is True

    # 2) Rust binary mutating its DB copy fails closed with rust_copy_unchanged == False.
    go_ok = _write_stub_binary(
        tmp_path / "go-ok",
        generated_at="2026-12-23T10:00:00Z",
        db_size_bytes=40960,
    )
    rust_mut = _write_stub_binary(
        tmp_path / "rust-mut",
        generated_at="2026-12-23T10:00:00Z",
        db_size_bytes=40960,
        mutate_db=True,
    )
    rep_mut = mod.run_rehearsal(source_db=source_db, go_bin=go_ok, rust_bin=rust_mut, work_dir=None, queries=["q"])
    assert rep_mut["ok"] is False
    assert rep_mut["rust_copy_unchanged"] is False
    assert any("modified its read-only DB copy" in e for e in rep_mut["errors"])

    # 3) Invalid JSON fails closed.
    rust_bad_json = _write_stub_binary(
        tmp_path / "rust-bad-json",
        generated_at="2026-12-23T10:00:00Z",
        db_size_bytes=40960,
        invalid_json=True,
    )
    assert mod.main(["--source-db", str(source_db), "--go-bin", str(go_ok), "--rust-bin", str(rust_bad_json)]) == 1

    # 4) Subprocess timeout fails closed.
    rust_slow = _write_stub_binary(
        tmp_path / "rust-slow",
        generated_at="2026-12-23T10:00:00Z",
        db_size_bytes=40960,
        sleep_secs=1.5,
    )
    assert (
        mod.main(
            [
                "--source-db",
                str(source_db),
                "--go-bin",
                str(go_ok),
                "--rust-bin",
                str(rust_slow),
                "--timeout",
                "0.2",
            ]
        )
        == 1
    )


def test_rehearsal_schema_integrity_sidecars_symlinks_and_real_v5_fixture(tmp_path: Path) -> None:
    mod = _load_module()

    # 1) Missing required table (or view masquerading as table) fails closed.
    view_db = tmp_path / "view_table.db"
    _create_synthetic_v5_db(view_db)
    conn = sqlite3.connect(str(view_db))
    conn.execute("DROP TABLE used_capabilities")
    conn.execute("CREATE VIEW used_capabilities AS SELECT 'x' AS name")
    conn.commit()
    conn.close()
    check_view = mod.inspect_archive_db(view_db)
    assert check_view["ok"] is False
    assert any("used_capabilities" in e for e in check_view["errors"])

    # 2) Corrupt database (non-SQLite garbage) fails closed.
    corrupt_db = tmp_path / "corrupt.db"
    corrupt_db.write_bytes(b"not a valid sqlite database" * 64)
    assert (
        mod.main(
            [
                "--source-db",
                str(corrupt_db),
                "--go-bin",
                str(_write_stub_binary(tmp_path / "go-c", generated_at="2026-12-23T10:00:00Z", db_size_bytes=1)),
                "--rust-bin",
                str(_write_stub_binary(tmp_path / "rust-c", generated_at="2026-12-23T10:00:00Z", db_size_bytes=1)),
            ]
        )
        == 1
    )

    # 2b) Real PRAGMA integrity_check non-"ok" failure (index/table mismatch in valid SQLite DB).
    bad_page_db = tmp_path / "bad_integrity.db"
    _create_synthetic_v5_db(bad_page_db)
    idx_conn = sqlite3.connect(str(bad_page_db))
    idx_conn.execute("CREATE INDEX idx_items_text_test ON items(text)")
    idx_conn.commit()
    idx_conn.close()
    raw = bytearray(bad_page_db.read_bytes())
    needle = b"Deterministic cutover rehearsal needle"
    first_pos = raw.find(needle)
    assert first_pos != -1
    # Mutate only the first occurrence so the table and secondary index disagree.
    raw[first_pos : first_pos + len(needle)] = b"Xeterministic cutover rehearsal needle"
    bad_page_db.write_bytes(bytes(raw))
    bad_page_check = mod.inspect_archive_db(bad_page_db)
    assert bad_page_check["ok"] is False
    assert bad_page_check["integrity_check"] != ["ok"]
    assert any("PRAGMA integrity_check failed" in e for e in bad_page_check["errors"])

    # 2c) Corrupt FTS5 shadow table fails closed (fts_ok is False).
    bad_fts_db = tmp_path / "bad_fts.db"
    _create_synthetic_v5_db(bad_fts_db)
    fts_conn = sqlite3.connect(str(bad_fts_db))
    fts_conn.execute("UPDATE item_fts_data SET block = X'deadbeef' WHERE id > 1")
    fts_conn.commit()
    fts_conn.close()
    bad_fts_check = mod.inspect_archive_db(bad_fts_db)
    assert bad_fts_check["ok"] is False
    assert bad_fts_check["fts_ok"] is False

    # 3) --report pointing to a source WAL sidecar fails closed without modifying WAL.
    wal_db = tmp_path / "live.db"
    _create_synthetic_v5_db(wal_db, wal=True)
    wal_sidecar = Path(f"{wal_db}-wal")
    wal_sidecar.write_bytes(b"wal-sentinel")
    assert mod.main(["--source-db", str(wal_db), "--report", str(wal_sidecar), "--dry-run"]) == 1
    assert wal_sidecar.read_bytes() == b"wal-sentinel"

    # 4) --source-db inside --work-dir/home-go/.../evidence.db fails closed without overwriting.
    nested_work = tmp_path / "nested-work"
    nested_source = nested_work / "home-go" / ".local" / "share" / "brigade" / "evidence" / "evidence.db"
    nested_source.parent.mkdir(parents=True, exist_ok=True)
    _create_synthetic_v5_db(nested_source)
    nested_before = nested_source.read_bytes()
    go_ok = _write_stub_binary(tmp_path / "go-n", generated_at="2026-12-23T10:00:00Z", db_size_bytes=40960)
    rust_ok = _write_stub_binary(tmp_path / "rust-n", generated_at="2026-12-23T10:00:00Z", db_size_bytes=40960)
    assert (
        mod.main(
            [
                "--source-db",
                str(nested_source),
                "--go-bin",
                str(go_ok),
                "--rust-bin",
                str(rust_ok),
                "--work-dir",
                str(nested_work),
            ]
        )
        == 1
    )
    assert nested_source.read_bytes() == nested_before

    # 5) Symlinked --report fails closed without overwriting target (POSIX).
    if sys.platform != "win32":
        real_target = tmp_path / "precious.txt"
        real_target.write_text("keep-me", encoding="utf-8")
        sym_report = tmp_path / "report-link.json"
        sym_report.symlink_to(real_target)
        assert mod.main(["--source-db", str(wal_db), "--report", str(sym_report), "--dry-run"]) == 1
        assert real_target.read_text(encoding="utf-8") == "keep-me"

    # 6) Real repo schema-v5 fixture exists, is copied before inspection, and passes rehearsal.
    real_fixture = REPO_ROOT / "engines" / "evidence" / "tests" / "fixtures" / "archive_v5.db"
    assert real_fixture.exists(), f"missing checked-in fixture: {real_fixture}"
    fixture_copy = tmp_path / "archive_v5_copy.db"
    fixture_copy.write_bytes(real_fixture.read_bytes())
    real_check = mod.inspect_archive_db(fixture_copy)
    assert real_check["ok"] is True
    assert real_check["user_version"] == 5
    assert real_check["fts_ok"] is True
    real_rep = mod.run_rehearsal(
        source_db=fixture_copy,
        go_bin=go_ok,
        rust_bin=rust_ok,
        work_dir=None,
        queries=[],
    )
    assert real_rep["ok"] is True
    assert real_rep["source_unchanged"] is True

    # 7) Reused --work-dir clears stale sidecars in isolated home-go before copying backup DB.
    reused_work = tmp_path / "reused-work"
    stale_go_dir = reused_work / "home-go" / ".local" / "share" / "brigade" / "evidence"
    stale_go_dir.mkdir(parents=True, exist_ok=True)
    stale_wal = stale_go_dir / "evidence.db-wal"
    stale_shm = stale_go_dir / "evidence.db-shm"
    stale_wal.write_bytes(b"stale-wal-frames")
    stale_shm.write_bytes(b"stale-shm-frames")
    reused_rep = mod.run_rehearsal(
        source_db=fixture_copy,
        go_bin=go_ok,
        rust_bin=rust_ok,
        work_dir=reused_work,
        queries=["evidence"],
    )
    assert reused_rep["ok"] is True
    assert not stale_wal.exists()
    assert not stale_shm.exists()

    # 8) --source-db placed at an isolated home's sidecar path (evidence.db-wal) fails closed without unlinking.
    sidecar_work = tmp_path / "sidecar-overlap-work"
    sidecar_source = sidecar_work / "home-go" / ".local" / "share" / "brigade" / "evidence" / "evidence.db-wal"
    sidecar_source.parent.mkdir(parents=True, exist_ok=True)
    _create_synthetic_v5_db(sidecar_source)
    sidecar_before = sidecar_source.read_bytes()
    assert (
        mod.main(
            [
                "--source-db",
                str(sidecar_source),
                "--go-bin",
                str(go_ok),
                "--rust-bin",
                str(rust_ok),
                "--work-dir",
                str(sidecar_work),
            ]
        )
        == 1
    )
    assert sidecar_source.exists()
    assert sidecar_source.read_bytes() == sidecar_before


def test_rehearsal_non_json_stderr_includes_report_write_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    mod = _load_module()
    missing_db = tmp_path / "does-not-exist.db"
    report_dir = tmp_path / "report-is-a-directory"
    report_dir.mkdir()
    go_ok = _write_stub_binary(tmp_path / "go-e", generated_at="2026-12-23T10:00:00Z", db_size_bytes=1)
    rust_ok = _write_stub_binary(tmp_path / "rust-e", generated_at="2026-12-23T10:00:00Z", db_size_bytes=1)
    rc = mod.main(
        [
            "--source-db",
            str(missing_db),
            "--go-bin",
            str(go_ok),
            "--rust-bin",
            str(rust_ok),
            "--report",
            str(report_dir),
        ]
    )
    assert rc == 1
    stderr = capsys.readouterr().err
    assert "source archive not found" in stderr
    assert "report-is-a-directory" in stderr
