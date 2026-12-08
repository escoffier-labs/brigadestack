"""Decode local receipt JSON within the nesting budget of recursive reporters."""

from __future__ import annotations

import json
import os
import stat
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

# Receipt fields are shallow. Bound nested metadata independently of the
# interpreter's recursion limit so a successful decode is still safe to report.
MAX_NESTING = 128


def read(path: Path) -> Any:
    """Read JSON, raising normal I/O/decoder errors or ValueError for deep data."""
    return _decode(path.read_text(encoding="utf-8"))


def _decode(text: str) -> Any:
    payload = json.loads(text)
    frames: list[Iterator[Any]] = [iter((payload,))]
    while frames:
        try:
            value = next(frames[-1])
        except StopIteration:
            frames.pop()
            continue
        if not isinstance(value, (dict, list)):
            continue
        if len(frames) > MAX_NESTING:
            raise ValueError("receipt JSON nesting exceeds 128 containers")
        frames.append(iter(value.values() if isinstance(value, dict) else value))
    return payload


def _file_version(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _file_info(fd: int) -> os.stat_result | None:
    try:
        return os.fstat(fd)
    except OSError:
        return None


class PreflightReceiptReads:
    """Share successful payload reads across retry and reuse within one preflight."""

    def __init__(self, max_files: int) -> None:
        self._max_files = max_files
        self._bytes_remaining = 2 * 1024 * 1024
        self._entries: dict[Path, tuple[tuple[int, ...], dict[str, Any]]] = {}

    def read(self, path: Path, *, remember: bool = False) -> Any:
        cached = self._entries.get(path)
        if cached is None and (not remember or len(self._entries) >= self._max_files or not self._bytes_remaining):
            return read(path)
        # Reopen the live path so deletion, replacement and loss of access
        # still take effect. Brigade publishes receipts by atomic replacement.
        with path.open(encoding="utf-8") as stream:
            info = _file_info(stream.fileno())
            if info is None:
                return _decode(stream.read())
            version = _file_version(info)
            if cached is not None and version == cached[0]:
                return cached[1]
            payload = _decode(stream.read())
            if (
                remember
                and cached is None
                and stat.S_ISREG(info.st_mode)
                and info.st_ino != 0
                and 0 < info.st_size <= self._bytes_remaining
                and isinstance(payload, dict)
                and (after := _file_info(stream.fileno())) is not None
                and _file_version(after) == version
            ):
                self._entries[path] = (version, payload)
                self._bytes_remaining -= info.st_size
            return payload


def read_for_export(path: Path, *, label: str) -> tuple[dict[str, Any] | None, str | None]:
    """Classify local receipt errors while retaining export diagnostics."""
    try:
        payload = read(path)
    except OSError as exc:
        print(f"warning: skipped unreadable receipt {label}: {exc}", file=sys.stderr)
        return None, "unreadable"
    except json.JSONDecodeError as exc:
        print(f"warning: skipped malformed receipt {label}: {exc}", file=sys.stderr)
        return None, "malformed"
    except (ValueError, RecursionError):
        print(
            f"warning: skipped malformed receipt {label}: invalid JSON encoding, number, or nesting",
            file=sys.stderr,
        )
        return None, "malformed"
    if not isinstance(payload, dict):
        print(f"warning: skipped malformed receipt {label}: JSON is not an object", file=sys.stderr)
        return None, "malformed"
    return payload, None
