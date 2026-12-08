"""Provenance of the installed Brigade distribution.

The build is informational. It is read only from the package metadata that
sits next to the imported ``brigade`` package, with a size cap, and nothing
uses it to decide a verdict.
"""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path
from threading import Lock

from . import __version__

SOURCES = frozenset({"vcs", "editable", "archive", "index", "unknown"})
MAX_DIRECT_URL_BYTES = 8192
_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_provenance: dict[str, str | None] | None = None
_provenance_lock = Lock()


def _package_root() -> Path:
    """Return the directory that holds the imported ``brigade`` package."""
    from . import __file__ as package_init

    return Path(package_init).resolve().parent.parent


def _read_direct_url(dist_info: Path) -> bytes | None:
    """Read ``direct_url.json`` as a bounded regular file, or None when absent."""
    path = dist_info / "direct_url.json"
    try:
        os.lstat(path)
    except FileNotFoundError:
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_DIRECT_URL_BYTES:
            raise ValueError("direct_url.json is not a small regular file")
        data = os.read(fd, MAX_DIRECT_URL_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_DIRECT_URL_BYTES:
        raise ValueError("direct_url.json is too large")
    return data


def _classify(payload: object) -> tuple[str, str | None]:
    if not isinstance(payload, dict):
        return "unknown", None
    if "vcs_info" in payload:
        vcs = payload["vcs_info"]
        commit = vcs.get("commit_id") if isinstance(vcs, dict) else None
        if isinstance(commit, str) and _COMMIT.fullmatch(commit):
            return "vcs", commit
        return "unknown", None
    if "dir_info" in payload:
        directory = payload["dir_info"]
        if isinstance(directory, dict) and directory.get("editable") is True:
            return "editable", None
        return "unknown", None
    if isinstance(payload.get("archive_info"), dict):
        return "archive", None
    return "unknown", None


def installed_build() -> dict[str, str | None]:
    """Return the build identity recorded next to the imported package."""
    global _provenance
    with _provenance_lock:
        if _provenance is not None:
            return _provenance

        result: dict[str, str | None] = {"version": __version__, "source_commit": None, "source": "unknown"}
        try:
            root = _package_root()
            candidates = [
                path for path in root.glob("brigadestack-*.dist-info") if stat.S_ISDIR(os.lstat(path).st_mode)
            ]
            if len(candidates) == 1:
                data = _read_direct_url(candidates[0])
                if data is None:
                    result["source"] = "index"
                else:
                    source, commit = _classify(json.loads(data.decode("utf-8")))
                    result.update(source=source, source_commit=commit)
        except Exception:
            # Metadata is optional and must not interfere with verification or pushes.
            pass
        _provenance = result
        return result


def _clean(value: dict) -> dict[str, str | None]:
    """Keep only the three known keys, each with a valid value."""
    version = value.get("version")
    source = value.get("source")
    commit = value.get("source_commit")
    source = source if isinstance(source, str) and source in SOURCES else "unknown"
    valid_commit = source == "vcs" and isinstance(commit, str) and _COMMIT.fullmatch(commit) is not None
    return {
        "version": version if isinstance(version, str) else None,
        "source": source if valid_commit or source != "vcs" else "unknown",
        "source_commit": commit if valid_commit else None,
    }


def stamp(receipt: dict, reused_from: dict | None = None) -> None:
    """Record the build that ran the commands a receipt stands for.

    A fresh run records the installed build. A reused receipt runs no commands,
    so it carries the build recorded on the receipt it reuses, and no field when
    that receipt has none. It never records the build doing the reuse.
    """
    if reused_from is None:
        receipt["brigade_install"] = dict(installed_build())
        return
    source = reused_from.get("brigade_install")
    if isinstance(source, dict):
        receipt["brigade_install"] = _clean(source)
    else:
        receipt.pop("brigade_install", None)
