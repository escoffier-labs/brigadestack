"""Select verification reuse candidates and bind them to files named by argv.

Hash all existing file arguments, even when Git also covers them. This avoids
assuming that containment means coverage (ignored paths and symlink targets do
not necessarily contribute bytes to the Git tree). Reads are capped at 16 MiB
per file. Uncovered directories, other non-regular files, unreadable files and
larger inputs disable reuse. Non-ignored in-tree directories use the tree
fingerprint. Bare program names use PATH and are not file bindings.
This covers direct argv paths, not files loaded transitively by a script.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
from collections.abc import Callable, Iterator
from heapq import nlargest
from itertools import groupby
from pathlib import Path
from typing import Any

from .. import receipt_json
from ..localio import check_git_ignored
from . import helpers

MAX_ARGV_FILE_BYTES = 16 * 1024 * 1024
MAX_REUSE_RECEIPTS = 64
_RUN_NAME = re.compile(r"[0-9]{8}-[0-9]{6}-work-verify-[0-9a-f]{6}")


def _verify_read_receipt(path: Path, *, read_json: Callable[[Path], Any] | None = None) -> dict[str, Any] | None:
    receipt = path / "receipt.json" if path.is_dir() else path
    if not receipt.is_file():
        return None
    try:
        data = (read_json or receipt_json.read)(receipt)
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    data.setdefault("path", str(receipt.parent))
    return data


def _verify_receipts(
    target: Path, *, read_receipt: Callable[[Path], dict[str, Any] | None] | None = None
) -> list[dict[str, Any]]:
    from . import verification

    root = helpers._verify_runs_root(target)
    if not root.is_dir():
        return []
    read_receipt = read_receipt or verification._verify_read_receipt
    receipts = [read_receipt(path) for path in root.iterdir() if path.is_dir()]
    valid = [item for item in receipts if isinstance(item, dict)]
    valid.sort(key=lambda item: str(item.get("started_at") or item.get("run_id") or ""), reverse=True)
    return valid


def _recent_receipts(
    target: Path, read_receipt: Callable[[Path], dict[str, Any] | None] | None = None
) -> Iterator[dict[str, Any]]:
    from . import verification

    read_receipt = read_receipt or verification._verify_read_receipt
    root = helpers._verify_runs_root(target)
    try:
        with os.scandir(root) as entries:
            names = nlargest(
                MAX_REUSE_RECEIPTS + 1,
                (entry.name for entry in entries if entry.is_dir()),
                key=lambda name: (_RUN_NAME.fullmatch(name) is None, name),
            )
    except OSError:
        return
    if not names:
        return

    # Writer names sort by start second. Legacy names have no such ordering,
    # so compare their recorded start times only if the whole store fits.
    legacy = _RUN_NAME.fullmatch(names[0]) is None
    if len(names) > MAX_REUSE_RECEIPTS:
        if legacy:
            return
        boundary_second = names.pop()[:15]
        # Random suffixes cannot order runs started within the cutoff second.
        # Omit that whole group so an unread failure cannot hide behind a pass.
        names = [name for name in names if name[:15] != boundary_second]
    for _, group in groupby(names, key=lambda name: "" if legacy else name[:15]):
        receipts = []
        for name in group:
            receipt = read_receipt(root / name)
            if receipt is None or not verification._receipt_planned_commands_identity(receipt, require_complete=True):
                # An unreadable receipt or unknown command makes this group ambiguous.
                return
            receipts.append(receipt)
        yield from sorted(
            receipts,
            key=lambda receipt: str(receipt.get("started_at") or receipt.get("run_id") or ""),
            reverse=True,
        )


def select_reuse_receipt(
    target: Path,
    commands: list[str | list[str]],
    planned_display: list[str],
    planned_identity: list[str],
    fingerprint: str | None,
    *,
    read_receipt: Callable[[Path], dict[str, Any] | None] | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Consider the newest relevant execution within the bounded local history."""
    from . import verification

    if fingerprint is None:
        return None, None
    for index, receipt in enumerate(_recent_receipts(target, read_receipt)):
        if receipt.get("tree_fingerprint") != fingerprint:
            continue
        if verification._receipt_planned_commands_identity(receipt) != planned_identity:
            continue
        if index and receipt.get("status") == "completed" and "reused_from" in receipt:
            continue
        # A matching newer failure or refusal blocks an older pass. Likewise,
        # any input or command mismatch here requires a fresh execution.
        for command in commands:
            argv, _, _ = (
                verification._verify_parse_argv(command, target)
                if isinstance(command, list)
                else verification._verify_parse_command(command, target)
            )
            if argv is None:
                return None, None
        reusable, reason = reusable_receipt(target, commands, planned_display, fingerprint, receipt)
        return (receipt if reusable else None), reason
    return None, None


def argv_file_hashes(target: Path, commands: list[str | list[str]]) -> tuple[dict[str, str] | None, str | None]:
    """Return SHA-256 bindings and an optional reason when hashing is refused."""
    from . import verification

    hashes: dict[str, str] = {}
    try:
        for command in commands:
            # Execution validation belongs to verification's preflight. Binding
            # inputs must not depend on the current PATH or program version.
            argv = list(command) if isinstance(command, list) else verification._verification_split_command(command)
            if isinstance(command, str):
                while argv and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[0]):
                    argv.pop(0)
            if not argv:
                return None, None
            for index, arg in enumerate(argv):
                if index == 0 and not verification._verify_token_is_path(arg):
                    continue
                path = Path(arg).expanduser()
                if not path.is_absolute():
                    path = target / path
                try:
                    info = path.stat()
                except FileNotFoundError:
                    if index == 0:
                        return None, None
                    continue
                if stat.S_ISDIR(info.st_mode):
                    if check_git_ignored(target.resolve(), path.resolve()) != "no":
                        return None, None
                    continue
                if not stat.S_ISREG(info.st_mode):
                    return None, None
                if info.st_size > MAX_ARGV_FILE_BYTES:
                    return None, "argv_file_too_large"
                path = path.resolve()
                key = str(path)
                if key not in hashes:
                    with path.open("rb") as stream:
                        data = stream.read(MAX_ARGV_FILE_BYTES + 1)
                    if len(data) > MAX_ARGV_FILE_BYTES:
                        return None, "argv_file_too_large"
                    hashes[key] = hashlib.sha256(data).hexdigest()
    except (OSError, ValueError, RuntimeError):
        return None, None
    return hashes, None


def reusable_receipt(
    target: Path,
    commands: list[str | list[str]],
    planned_display: list[str],
    fingerprint: str | None,
    latest: dict[str, Any] | None,
) -> tuple[bool, str | None]:
    if (
        fingerprint is None
        or latest is None
        or latest.get("status") != "completed"
        or latest.get("tree_stable") is False
        or latest.get("tree_fingerprint") != fingerprint
        or latest.get("planned_commands") != planned_display
    ):
        return False, None
    records = latest.get("commands")
    if (
        not isinstance(records, list)
        or not records
        or len(records) != len(planned_display)
        or any(
            not isinstance(record, dict) or record.get("status") != "completed" or record.get("exit_code") != 0
            for record in records
        )
    ):
        return False, None
    hashes, skip_reason = argv_file_hashes(target, commands)
    # Legacy receipts remain eligible only when no file arguments need binding.
    return hashes is not None and latest.get("argv_file_hashes", {}) == hashes, skip_reason
