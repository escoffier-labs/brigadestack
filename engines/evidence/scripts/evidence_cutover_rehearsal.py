#!/usr/bin/env python3
"""Non-destructive host cutover rehearsal for Go vs Rust brigade-evidence.

Creates a consistent backup copy of an existing SQLite schema-v5 evidence
archive without modifying the source database, verifies SQLite integrity,
schema version, required tables, row counts, and FTS5 health, then runs both
the Go and Rust ``brigade-evidence`` binaries against separate isolated
temporary HOME/XDG directories pointing at copies of the backup.

Never reads or writes real user HOME/XDG directories or mutates the source DB.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from typing import Any

TARGET_SCHEMA_VERSION = 5

REQUIRED_TABLES: tuple[str, ...] = (
    "sources",
    "collections",
    "actors",
    "items",
    "events",
    "artifacts",
    "relations",
    "imports",
    "import_warnings",
    "item_tags",
    "item_metadata",
    "source_scans",
    "source_scan_runs",
    "source_scan_observed",
    "provenance_events",
    "used_capabilities",
    "item_fts",
)

_TOKEN_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{3,24}")
_STOPWORDS = frozenset(
    {
        "this",
        "that",
        "with",
        "from",
        "have",
        "were",
        "been",
        "will",
        "would",
        "could",
        "should",
        "about",
        "there",
        "their",
        "which",
        "where",
        "when",
        "what",
        "into",
        "then",
        "than",
        "them",
        "they",
        "some",
        "more",
        "only",
        "also",
        "just",
        "like",
        "true",
        "false",
        "null",
        "none",
    }
)


class RehearsalError(RuntimeError):
    """Fail-closed operational or validation error during rehearsal."""


def _restrict_dir_permissions(path: Path) -> None:
    if os.name == "posix":
        os.chmod(path, 0o700)


def _restrict_file_permissions(path: Path) -> None:
    if os.name == "posix":
        os.chmod(path, 0o600)


def _write_private_json(path: Path, payload: dict[str, Any]) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise RehearsalError(f"failed to write report {path}: {exc}") from exc
    text = json.dumps(payload, indent=2) + "\n"
    if os.name == "posix":
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(path, flags, 0o600)
        except OSError as exc:
            raise RehearsalError(f"refusing to write report {path}: {exc}") from exc
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                if hasattr(os, "fchmod"):
                    os.fchmod(fh.fileno(), 0o600)
                fh.write(text)
        except OSError as exc:
            raise RehearsalError(f"failed to write report {path}: {exc}") from exc
    else:
        if path.is_symlink():
            raise RehearsalError(f"refusing to write report to symlink: {path}")
        try:
            path.write_text(text, encoding="utf-8")
        except OSError as exc:
            raise RehearsalError(f"failed to write report {path}: {exc}") from exc


def _paths_refer_to_same_file(first: Path, second: Path) -> bool:
    first_resolved = first.expanduser().resolve()
    second_resolved = second.expanduser().resolve()
    if first_resolved == second_resolved:
        return True
    try:
        return (
            first_resolved.exists()
            and second_resolved.exists()
            and os.path.samefile(first_resolved, second_resolved)
        )
    except OSError:
        return False


def _sqlite_sidecars(db_path: Path) -> tuple[Path, ...]:
    return tuple(Path(f"{db_path}{suffix}") for suffix in ("-wal", "-shm", "-journal"))


def _path_overlaps_source(source_db: Path, candidate: Path) -> bool:
    if _paths_refer_to_same_file(source_db, candidate):
        return True
    return any(_paths_refer_to_same_file(sidecar, candidate) for sidecar in _sqlite_sidecars(source_db))


def _sqlite_ro_uri(path: Path) -> str:
    # Path.as_uri() percent-encodes '#', '?', '%', spaces, etc. per RFC 8089.
    return f"{path.resolve().as_uri()}?mode=ro"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_executable(path: Path, label: str) -> Path:
    resolved = path.expanduser().resolve()
    if not resolved.exists():
        raise RehearsalError(f"{label} binary not found: {resolved}")
    if resolved.is_dir():
        raise RehearsalError(f"{label} binary path is a directory: {resolved}")
    if not os.access(resolved, os.X_OK):
        raise RehearsalError(f"{label} binary is not executable: {resolved}")
    return resolved


def _validate_source_db(path: Path) -> Path:
    resolved = path.expanduser().resolve()
    if not resolved.exists():
        raise RehearsalError(f"source archive not found: {resolved}")
    if resolved.is_dir():
        raise RehearsalError(f"source archive path is a directory: {resolved}")
    if not os.access(resolved, os.R_OK):
        raise RehearsalError(f"source archive is not readable: {resolved}")
    return resolved


def create_sqlite_backup(
    source_db: Path,
    dest_db: Path,
    *,
    method: str = "backup",
) -> dict[str, Any]:
    """Create a standalone backup copy without modifying ``source_db``.

    ``backup`` uses SQLite's online backup API over a read-only URI connection
    (handles WAL archives safely without mutating the source). ``vacuum-into``
    executes ``VACUUM INTO`` over a read-only URI connection when supported.
    """
    if _path_overlaps_source(source_db, dest_db) or any(
        _path_overlaps_source(source_db, sidecar) for sidecar in _sqlite_sidecars(dest_db)
    ):
        raise RehearsalError(
            f"backup destination or its sidecars must not overlap source archive: {dest_db}"
        )
    dest_db.parent.mkdir(parents=True, exist_ok=True)
    _restrict_dir_permissions(dest_db.parent)
    if dest_db.exists():
        dest_db.unlink()
    for stale_sidecar in _sqlite_sidecars(dest_db):
        if stale_sidecar.exists():
            stale_sidecar.unlink()

    uri = _sqlite_ro_uri(source_db)
    src_conn: sqlite3.Connection | None = None
    dst_conn: sqlite3.Connection | None = None
    used_method = method
    try:
        src_conn = sqlite3.connect(uri, uri=True, timeout=15.0)
        if method == "vacuum-into":
            # mode=ro guarantees source_db is never written; query_only must
            # stay off so SQLite can create and populate dest_db.
            escaped = str(dest_db).replace("'", "''")
            src_conn.execute(f"VACUUM INTO '{escaped}'")
        elif method == "backup":
            src_conn.execute("PRAGMA query_only = ON")
            dst_conn = sqlite3.connect(str(dest_db))
            src_conn.backup(dst_conn)
            dst_conn.commit()
        else:
            raise RehearsalError(f"unsupported backup method: {method}")
    except sqlite3.Error as exc:
        raise RehearsalError(f"SQLite backup ({used_method}) failed for {source_db}: {exc}") from exc
    finally:
        if dst_conn is not None:
            dst_conn.close()
        if src_conn is not None:
            src_conn.close()

    # Ensure backup copy is a clean single-file DELETE-mode database.
    clean_conn = sqlite3.connect(str(dest_db))
    try:
        clean_conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        clean_conn.execute("PRAGMA journal_mode = DELETE")
        clean_conn.commit()
    except sqlite3.Error as exc:
        raise RehearsalError(f"failed to finalize backup copy {dest_db}: {exc}") from exc
    finally:
        clean_conn.close()

    for sidecar in _sqlite_sidecars(dest_db):
        if sidecar.exists():
            sidecar.unlink()
    _restrict_file_permissions(dest_db)

    return {
        "method": used_method,
        "dest_path": str(dest_db),
        "size_bytes": dest_db.stat().st_size,
        "sha256": _sha256_file(dest_db),
    }


def inspect_archive_db(db_path: Path) -> dict[str, Any]:
    """Verify PRAGMA integrity_check, user_version, required tables, row counts, and FTS5."""
    errors: list[str] = []
    conn = sqlite3.connect(_sqlite_ro_uri(db_path), uri=True, timeout=15.0)
    try:
        conn.execute("PRAGMA query_only = ON")
        integrity_rows = [row[0] for row in conn.execute("PRAGMA integrity_check").fetchall()]
        integrity_ok = integrity_rows == ["ok"]
        if not integrity_ok:
            errors.append(f"PRAGMA integrity_check failed: {integrity_rows}")

        user_version = int(conn.execute("PRAGMA user_version").fetchone()[0])
        if user_version != TARGET_SCHEMA_VERSION:
            errors.append(
                f"expected schema user_version={TARGET_SCHEMA_VERSION}, got {user_version}"
            )

        existing_tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        missing_tables = [t for t in REQUIRED_TABLES if t not in existing_tables]
        if missing_tables:
            errors.append(f"missing required tables: {', '.join(missing_tables)}")

        row_counts: dict[str, int] = {}
        for table in REQUIRED_TABLES:
            if table in existing_tables:
                try:
                    count = int(conn.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0])
                    row_counts[table] = count
                except sqlite3.Error as exc:
                    errors.append(f"failed counting rows in {table}: {exc}")

        fts_ok = False
        fts_error: str | None = None
        if "item_fts" in existing_tables:
            try:
                conn.execute("SELECT COUNT(*) FROM item_fts").fetchone()
                fts_ok = True
            except sqlite3.Error as exc:
                fts_error = str(exc)
                errors.append(f"FTS5 table query failed: {exc}")
        else:
            fts_error = "item_fts table missing"
    except sqlite3.Error as exc:
        raise RehearsalError(f"failed inspecting archive {db_path}: {exc}") from exc
    finally:
        conn.close()

    # Run FTS5 built-in integrity-check on a separate read-write check only if FTS table exists.
    fts_integrity_ok = False
    if fts_ok:
        rw_conn = sqlite3.connect(str(db_path), timeout=15.0)
        try:
            rw_conn.execute("INSERT INTO item_fts(item_fts) VALUES('integrity-check')")
            fts_integrity_ok = True
        except sqlite3.Error as exc:
            fts_error = str(exc)
            errors.append(f"FTS5 integrity-check failed: {exc}")
        finally:
            rw_conn.close()

    return {
        "ok": not errors,
        "integrity_check": integrity_rows,
        "user_version": user_version,
        "missing_tables": missing_tables,
        "row_counts": row_counts,
        "fts_ok": fts_ok and fts_integrity_ok,
        "fts_error": fts_error,
        "errors": errors,
    }


def select_representative_queries(db_path: Path, max_queries: int = 3) -> list[str]:
    """Select up to ``max_queries`` deterministic search tokens from live items."""
    conn = sqlite3.connect(_sqlite_ro_uri(db_path), uri=True, timeout=15.0)
    try:
        conn.execute("PRAGMA query_only = ON")
        rows = conn.execute(
            "SELECT text FROM items WHERE tombstoned_at IS NULL AND length(trim(text)) > 0 "
            "ORDER BY created_at DESC, id ASC LIMIT 200"
        ).fetchall()
    except sqlite3.Error:
        return []
    finally:
        conn.close()

    selected: list[str] = []
    seen: set[str] = set()
    for (text,) in rows:
        if not isinstance(text, str):
            continue
        for match in _TOKEN_RE.findall(text):
            low = match.lower()
            if low in _STOPWORDS or low in seen:
                continue
            seen.add(low)
            selected.append(low)
            if len(selected) >= max_queries:
                return selected
    return selected


def _prepare_isolated_home(home_dir: Path, backup_db: Path) -> Path:
    data_dir = home_dir / ".local" / "share" / "brigade" / "evidence"
    config_dir = home_dir / ".config" / "brigade" / "evidence"
    cache_dir = home_dir / ".cache" / "brigade" / "evidence"
    home_dir.mkdir(parents=True, exist_ok=True)
    _restrict_dir_permissions(home_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    config_dir.mkdir(parents=True, exist_ok=True)
    cache_dir.mkdir(parents=True, exist_ok=True)
    target_db = data_dir / "evidence.db"
    for stale_sidecar in _sqlite_sidecars(target_db):
        if stale_sidecar.exists():
            stale_sidecar.unlink()
    shutil.copy2(backup_db, target_db)
    _restrict_file_permissions(target_db)
    return target_db


def _isolated_env(home_dir: Path) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(home_dir),
        "XDG_CONFIG_HOME": str(home_dir / ".config"),
        "XDG_DATA_HOME": str(home_dir / ".local" / "share"),
        "XDG_CACHE_HOME": str(home_dir / ".cache"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }
    if os.name == "nt":
        for key in ("SYSTEMROOT", "COMSPEC", "PATHEXT", "WINDIR", "TEMP", "TMP"):
            if key in os.environ:
                env[key] = os.environ[key]
    return env


def _run_json_command(
    binary: Path,
    args: list[str],
    *,
    home_dir: Path,
    timeout_secs: float,
    label: str,
) -> tuple[Any, str]:
    cmd = [str(binary), *args]
    try:
        proc = subprocess.run(
            cmd,
            env=_isolated_env(home_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout_secs,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RehearsalError(f"{label} timed out after {timeout_secs}s: {args}") from exc
    except OSError as exc:
        raise RehearsalError(f"failed to execute {label} ({binary}): {exc}") from exc

    if proc.returncode != 0:
        raise RehearsalError(
            f"{label} exited with code {proc.returncode} for {args}: "
            f"{proc.stderr.strip() or proc.stdout.strip()}"
        )
    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RehearsalError(
            f"{label} emitted invalid JSON for {args}: {exc}: {proc.stdout[:200]!r}"
        ) from exc
    return parsed, proc.stdout


def normalize_payload(
    value: Any,
    *,
    home_dir: Path,
    normalize_db_size: bool = False,
) -> Any:
    """Apply documented parity normalizations to JSON payloads.

    Normalizes:
    - Isolated ``home_dir`` substrings -> ``__TMP_HOME__``
    - ``generated_at`` fields -> ``__GENERATED_AT__``
    - Optional ``db_size_bytes`` -> ``__DB_SIZE_BYTES__`` (Go opens archives
      read-write and may switch journal mode/page count, while Rust opens
      strictly read-only).
    """
    home_str = str(home_dir)
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if key == "generated_at" and isinstance(item, str):
                out[key] = "__GENERATED_AT__"
            elif normalize_db_size and key == "db_size_bytes" and isinstance(item, int):
                out[key] = "__DB_SIZE_BYTES__"
            else:
                out[key] = normalize_payload(
                    item,
                    home_dir=home_dir,
                    normalize_db_size=normalize_db_size,
                )
        return out
    if isinstance(value, list):
        return [
            normalize_payload(item, home_dir=home_dir, normalize_db_size=normalize_db_size)
            for item in value
        ]
    if isinstance(value, str):
        return value.replace(home_str, "__TMP_HOME__")
    return value


def _diff_json(go_val: Any, rust_val: Any, path: str = "$") -> list[str]:
    diffs: list[str] = []
    if type(go_val) is not type(rust_val):
        diffs.append(
            f"{path}: type mismatch go={type(go_val).__name__}({go_val!r}) "
            f"rust={type(rust_val).__name__}({rust_val!r})"
        )
        return diffs
    if isinstance(go_val, dict):
        keys = sorted(set(go_val.keys()) | set(rust_val.keys()))
        for key in keys:
            if key not in go_val:
                diffs.append(f"{path}.{key}: missing in Go, present in Rust ({rust_val[key]!r})")
            elif key not in rust_val:
                diffs.append(f"{path}.{key}: present in Go ({go_val[key]!r}), missing in Rust")
            else:
                diffs.extend(_diff_json(go_val[key], rust_val[key], f"{path}.{key}"))
        return diffs
    if isinstance(go_val, list):
        if len(go_val) != len(rust_val):
            diffs.append(f"{path}: length mismatch go={len(go_val)} rust={len(rust_val)}")
        for idx, (g_item, r_item) in enumerate(zip(go_val, rust_val)):
            diffs.extend(_diff_json(g_item, r_item, f"{path}[{idx}]"))
        return diffs
    if go_val != rust_val:
        diffs.append(f"{path}: value mismatch go={go_val!r} rust={rust_val!r}")
    return diffs


def _compare_search_results(go_norm: Any, rust_norm: Any) -> dict[str, Any]:
    diffs = _diff_json(go_norm, rust_norm)
    go_results = go_norm.get("results", []) if isinstance(go_norm, dict) else []
    rust_results = rust_norm.get("results", []) if isinstance(rust_norm, dict) else []
    go_ids = [r.get("id") for r in go_results if isinstance(r, dict)]
    rust_ids = [r.get("id") for r in rust_results if isinstance(r, dict)]
    return {
        "matched": not diffs,
        "go_count": len(go_results),
        "rust_count": len(rust_results),
        "ids_match": go_ids == rust_ids,
        "diffs": diffs[:25],
    }


def run_rehearsal(
    *,
    source_db: Path,
    go_bin: Path | None,
    rust_bin: Path | None,
    work_dir: Path | None,
    queries: list[str],
    backup_method: str = "backup",
    timeout_secs: float = 30.0,
    keep_backup: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    started_at = datetime.now(timezone.utc).isoformat()
    resolved_source = _validate_source_db(source_db)
    resolved_go = _validate_executable(go_bin, "Go") if go_bin is not None else None
    resolved_rust = _validate_executable(rust_bin, "Rust") if rust_bin is not None else None

    if not dry_run:
        if resolved_go is None:
            raise RehearsalError("--go-bin is required unless --dry-run is set")
        if resolved_rust is None:
            raise RehearsalError("--rust-bin is required unless --dry-run is set")

    report: dict[str, Any] = {
        "schema": "brigade.evidence.cutover-rehearsal.v1",
        "started_at": started_at,
        "dry_run": dry_run,
        "source_db": str(resolved_source),
        "go_bin": str(resolved_go) if resolved_go else None,
        "rust_bin": str(resolved_rust) if resolved_rust else None,
        "backup_method": backup_method,
        "normalizations": [
            "isolated HOME path -> __TMP_HOME__",
            "generated_at -> __GENERATED_AT__",
            "stats.db_size_bytes -> __DB_SIZE_BYTES__ (raw values recorded separately)",
        ],
        "ok": False,
        "errors": [],
    }

    if dry_run:
        report["planned_steps"] = [
            f"backup {resolved_source} via SQLite {backup_method} without modifying source",
            "verify PRAGMA integrity_check, user_version=5, required 17 tables, row counts, and FTS5 integrity",
            "run Go and Rust binaries in separate isolated temp HOME/XDG directories on copies of backup",
            "compare status --json, stats --json, and representative search --json outputs",
            "verify Rust binary did not modify its read-only DB copy",
        ]
        report["queries"] = queries or ["<auto-selected from live items>"]
        report["ok"] = True
        return report

    assert resolved_go is not None and resolved_rust is not None

    created_temp = work_dir is None
    active_work_dir = (
        Path(tempfile.mkdtemp(prefix="evidence-cutover-rehearsal-"))
        if work_dir is None
        else work_dir.expanduser().resolve()
    )
    work_dir_existed = active_work_dir.exists()
    active_work_dir.mkdir(parents=True, exist_ok=True)
    if created_temp or not work_dir_existed:
        _restrict_dir_permissions(active_work_dir)
    report["work_dir"] = str(active_work_dir)

    try:
        source_sha_before = _sha256_file(resolved_source)
        backup_db = active_work_dir / "backup" / "evidence.backup.db"
        backup_info = create_sqlite_backup(resolved_source, backup_db, method=backup_method)
        report["backup"] = backup_info

        source_sha_after = _sha256_file(resolved_source)
        source_unchanged = source_sha_before == source_sha_after
        report["source_unchanged"] = source_unchanged
        if not source_unchanged:
            report["errors"].append("source archive SHA-256 changed during backup")

        db_check = inspect_archive_db(backup_db)
        report["db_check"] = db_check
        if not db_check["ok"]:
            report["errors"].extend(db_check["errors"])
            return report

        go_home = active_work_dir / "home-go"
        rust_home = active_work_dir / "home-rust"
        for isolated_home in (go_home, rust_home):
            isolated_db = isolated_home / ".local" / "share" / "brigade" / "evidence" / "evidence.db"
            if _path_overlaps_source(resolved_source, isolated_db) or any(
                _path_overlaps_source(resolved_source, sidecar)
                for sidecar in _sqlite_sidecars(isolated_db)
            ):
                raise RehearsalError(
                    f"isolated home archive path or its sidecars overlap source archive: {isolated_db}"
                )
        _prepare_isolated_home(go_home, backup_db)
        rust_db = _prepare_isolated_home(rust_home, backup_db)
        rust_sha_before = _sha256_file(rust_db)

        comparisons: dict[str, Any] = {}

        # 1) status --json
        go_status, _ = _run_json_command(
            resolved_go, ["status", "--json"], home_dir=go_home, timeout_secs=timeout_secs, label="Go status"
        )
        rust_status, _ = _run_json_command(
            resolved_rust,
            ["status", "--json"],
            home_dir=rust_home,
            timeout_secs=timeout_secs,
            label="Rust status",
        )
        go_status_norm = normalize_payload(go_status, home_dir=go_home)
        rust_status_norm = normalize_payload(rust_status, home_dir=rust_home)
        status_diffs = _diff_json(go_status_norm, rust_status_norm)
        comparisons["status"] = {
            "matched": not status_diffs,
            "diffs": status_diffs[:25],
        }
        if status_diffs:
            report["errors"].append(f"status --json mismatch ({len(status_diffs)} diffs)")

        # 2) stats --json
        go_stats, _ = _run_json_command(
            resolved_go, ["stats", "--json"], home_dir=go_home, timeout_secs=timeout_secs, label="Go stats"
        )
        rust_stats, _ = _run_json_command(
            resolved_rust,
            ["stats", "--json"],
            home_dir=rust_home,
            timeout_secs=timeout_secs,
            label="Rust stats",
        )
        go_stats_norm = normalize_payload(go_stats, home_dir=go_home, normalize_db_size=True)
        rust_stats_norm = normalize_payload(rust_stats, home_dir=rust_home, normalize_db_size=True)
        stats_diffs = _diff_json(go_stats_norm, rust_stats_norm)
        go_timed_out = isinstance(go_stats, dict) and bool(go_stats.get("timed_out"))
        rust_timed_out = isinstance(rust_stats, dict) and bool(rust_stats.get("timed_out"))
        comparisons["stats"] = {
            "matched": (not stats_diffs) and (not go_timed_out) and (not rust_timed_out),
            "go_timed_out": go_timed_out,
            "rust_timed_out": rust_timed_out,
            "go_db_size_bytes": go_stats.get("db_size_bytes") if isinstance(go_stats, dict) else None,
            "rust_db_size_bytes": (
                rust_stats.get("db_size_bytes") if isinstance(rust_stats, dict) else None
            ),
            "diffs": stats_diffs[:25],
        }
        if go_timed_out or rust_timed_out:
            report["errors"].append(
                f"stats --json timed out (go_timed_out={go_timed_out}, rust_timed_out={rust_timed_out})"
            )
        if stats_diffs:
            report["errors"].append(f"stats --json mismatch ({len(stats_diffs)} diffs)")

        # 3) search --json -- <query> (always run at least one sentinel query)
        active_queries = list(queries) if queries else select_representative_queries(backup_db)
        if not active_queries:
            active_queries = ["evidence"]
        search_checks: list[dict[str, Any]] = []
        for query in active_queries:
            go_search, _ = _run_json_command(
                resolved_go,
                ["search", "--json", "--", query],
                home_dir=go_home,
                timeout_secs=timeout_secs,
                label=f"Go search({query!r})",
            )
            rust_search, _ = _run_json_command(
                resolved_rust,
                ["search", "--json", "--", query],
                home_dir=rust_home,
                timeout_secs=timeout_secs,
                label=f"Rust search({query!r})",
            )
            go_search_norm = normalize_payload(go_search, home_dir=go_home)
            rust_search_norm = normalize_payload(rust_search, home_dir=rust_home)
            entry = {"query": query, **_compare_search_results(go_search_norm, rust_search_norm)}
            search_checks.append(entry)
            if not entry["matched"]:
                report["errors"].append(
                    f"search({query!r}) --json mismatch ({len(entry['diffs'])} diffs)"
                )
        comparisons["search"] = search_checks
        report["comparisons"] = comparisons

        rust_sha_after = _sha256_file(rust_db)
        rust_readonly_ok = rust_sha_before == rust_sha_after
        report["rust_copy_unchanged"] = rust_readonly_ok
        if not rust_readonly_ok:
            report["errors"].append("Rust binary modified its read-only DB copy")

        report["ok"] = not report["errors"]
        return report
    finally:
        if created_temp and not keep_backup:
            shutil.rmtree(active_work_dir, ignore_errors=True)
            report["work_dir_cleaned"] = True
        else:
            report["work_dir_cleaned"] = False


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Non-destructive host cutover rehearsal comparing Go and Rust "
            "brigade-evidence binaries on a backup copy of a schema-v5 SQLite archive."
        )
    )
    parser.add_argument(
        "--source-db",
        type=Path,
        required=True,
        help="Path to the source SQLite evidence archive (opened read-only; never modified).",
    )
    parser.add_argument(
        "--go-bin",
        type=Path,
        default=None,
        help="Path to the Go brigade-evidence binary.",
    )
    parser.add_argument(
        "--rust-bin",
        type=Path,
        default=None,
        help="Path to the Rust brigade-evidence binary.",
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        default=None,
        help="Working directory for backup copy and isolated temp HOMEs (default: temp dir).",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="Write the JSON rehearsal report to this path.",
    )
    parser.add_argument(
        "--query",
        action="append",
        default=[],
        help="Representative search query to compare (repeatable; auto-selected if omitted).",
    )
    parser.add_argument(
        "--backup-method",
        choices=("backup", "vacuum-into"),
        default="backup",
        help="SQLite backup strategy (default: backup).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Per-command timeout in seconds (default: 30).",
    )
    parser.add_argument(
        "--keep-backup",
        action="store_true",
        help="Keep the temporary work directory and backup DB after exit.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate inputs and print planned steps without copying or executing binaries.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the full JSON report to stdout.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.report is not None and _path_overlaps_source(args.source_db, args.report):
        msg = f"--report path must not overlap --source-db or its sidecars: {args.report}"
        if args.json:
            print(
                json.dumps(
                    {
                        "schema": "brigade.evidence.cutover-rehearsal.v1",
                        "ok": False,
                        "errors": [msg],
                    },
                    indent=2,
                )
            )
        else:
            print(f"rehearsal failed: {msg}", file=sys.stderr)
        return 1

    try:
        report = run_rehearsal(
            source_db=args.source_db,
            go_bin=args.go_bin,
            rust_bin=args.rust_bin,
            work_dir=args.work_dir,
            queries=args.query,
            backup_method=args.backup_method,
            timeout_secs=args.timeout,
            keep_backup=args.keep_backup,
            dry_run=args.dry_run,
        )
    except RehearsalError as exc:
        err_report: dict[str, Any] = {
            "schema": "brigade.evidence.cutover-rehearsal.v1",
            "ok": False,
            "errors": [str(exc)],
        }
        if args.report is not None:
            try:
                _write_private_json(args.report, err_report)
            except RehearsalError as report_exc:
                err_report["errors"].append(str(report_exc))
        if args.json:
            print(json.dumps(err_report, indent=2))
        else:
            for err in err_report["errors"]:
                print(f"rehearsal failed: {err}", file=sys.stderr)
        return 1

    if args.report is not None:
        try:
            _write_private_json(args.report, report)
        except RehearsalError as exc:
            print(f"rehearsal failed: {exc}", file=sys.stderr)
            return 1

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        status_word = "PASS" if report["ok"] else "FAIL"
        print(f"evidence cutover rehearsal: {status_word}")
        if report.get("dry_run"):
            print(f"source_db={report['source_db']} (dry-run; no files copied)")
        else:
            db_check = report.get("db_check", {})
            print(
                f"schema=v{db_check.get('user_version')} "
                f"items={db_check.get('row_counts', {}).get('items', 'n/a')} "
                f"fts_ok={db_check.get('fts_ok')} "
                f"source_unchanged={report.get('source_unchanged')} "
                f"rust_copy_unchanged={report.get('rust_copy_unchanged')}"
            )
        for err in report.get("errors", []):
            print(f"error: {err}", file=sys.stderr)

    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
