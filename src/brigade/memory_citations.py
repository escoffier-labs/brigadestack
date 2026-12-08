"""Resolve explicit local search citation hints to pinned Python declarations."""

from __future__ import annotations

import ast
import json
import re
import subprocess
from collections import Counter, defaultdict
from collections.abc import Iterable
from pathlib import Path
from time import monotonic
from typing import Any

from .handoff_worktrees import _bounded_git_output, sanitized_git_env

_MAX_MANIFEST_BYTES = 32 * 1024
_MAX_ENTRIES = 32
_MAX_BLOB_BYTES = 256 * 1024
_GIT_BUDGET_SECONDS = 3
_OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_SOURCE_PATH = re.compile(r"(?:[A-Za-z0-9_][A-Za-z0-9_.-]*/)*[A-Za-z0-9_][A-Za-z0-9_.-]*\.py")


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate manifest field")
    return fields


def _load_manifest(manifest: Path) -> tuple[str, dict[str, tuple[str, str]]] | None:
    try:
        manifest = manifest.expanduser()
        if not manifest.is_file():
            return None
        with manifest.open("rb") as stream:
            raw = stream.read(_MAX_MANIFEST_BYTES + 1)
        if len(raw) > _MAX_MANIFEST_BYTES:
            return None
        data = json.loads(raw, object_pairs_hook=_unique_fields)
    except (OSError, RuntimeError, ValueError):
        return None
    if not isinstance(data, dict) or data.keys() != {"revision", "paths", "hints"}:
        return None
    revision, paths, rows = data["revision"], data["paths"], data["hints"]
    if not isinstance(revision, str) or not _OID.fullmatch(revision):
        return None
    if not isinstance(paths, list) or not isinstance(rows, list) or max(len(paths), len(rows)) > _MAX_ENTRIES:
        return None
    allowed = {path for path in paths if isinstance(path, str) and len(path) <= 240 and _SOURCE_PATH.fullmatch(path)}
    ids = Counter(row["card_id"] for row in rows if isinstance(row, dict) and isinstance(row.get("card_id"), str))
    hints = {}
    for row in rows:
        if not isinstance(row, dict) or row.keys() != {"card_id", "path", "symbol"}:
            continue
        card_id, path, symbol = row["card_id"], row["path"], row["symbol"]
        if (
            not isinstance(card_id, str)
            or not 0 < len(card_id) <= 128
            or not card_id.isprintable()
            or ids[card_id] != 1
        ):
            continue
        if not isinstance(path, str) or path not in allowed:
            continue
        if isinstance(symbol, str) and len(symbol) <= 128 and all(part.isidentifier() for part in symbol.split(".")):
            hints[card_id] = (path, symbol)
    return revision, hints


def _git(target: Path, deadline: float, *args: str) -> bytes | None:
    remaining = deadline - monotonic()
    if remaining <= 0:
        return None
    try:
        return _bounded_git_output(
            target,
            ["--no-replace-objects", "--literal-pathspecs", "--git-dir=.git", *args],
            _MAX_BLOB_BYTES,
            timeout=remaining,
            env={**sanitized_git_env(), "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""},
        )
    except (OSError, subprocess.SubprocessError):
        return None


def _read_source(target: Path, deadline: float, revision: str, path: str) -> bytes | None:
    # Listing the exact tree entry first excludes Git symlinks and submodules.
    entry = _git(target, deadline, "ls-tree", "-l", "-z", revision, "--", path)
    if not entry:
        return None
    metadata, _, entry_path = entry.partition(b"\t")
    fields = metadata.split()
    if entry_path != path.encode("ascii") + b"\0" or len(fields) != 4:
        return None
    mode, kind, oid, size = fields
    if mode not in (b"100644", b"100755") or kind != b"blob":
        return None
    if not re.fullmatch(rb"[0-9]{1,6}", size) or int(size) > _MAX_BLOB_BYTES:
        return None
    if len(oid) != len(revision) or not re.fullmatch(rb"[0-9a-f]+", oid):
        return None
    source = _git(target, deadline, "cat-file", "blob", oid.decode("ascii"))
    return source if source is not None and len(source) == int(size) else None


def _declarations(source: bytes) -> dict[str, int]:
    definitions: dict[str, list[int | None]] = defaultdict(list)

    def visit(node: ast.AST, prefix: str, *, direct: bool) -> None:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            name = prefix + node.name
            definitions[name].append(node.lineno if direct else None)
            if isinstance(node, ast.ClassDef):
                for child in node.body:
                    visit(child, name + ".", direct=direct)
            return
        # A conditional definition can shadow a direct declaration. Function
        # bodies are excluded because their local names have a separate scope.
        for descendant in ast.iter_child_nodes(node):
            if isinstance(descendant, (ast.stmt, ast.ExceptHandler, ast.match_case)):
                visit(descendant, prefix, direct=False)

    try:
        for node in ast.parse(source).body:
            visit(node, "", direct=True)
    except (ValueError, SyntaxError, RecursionError):
        return {}
    unique = {name: lines[0] for name, lines in definitions.items() if len(lines) == 1 and lines[0] is not None}
    return {
        name: line
        for name, line in unique.items()
        if all(name[:index] in unique for index, char in enumerate(name) if char == ".")
    }


def repair(target: Path, manifest: Path, matches: list[dict[str, Any]], eligible_ids: Iterable[str]) -> None:
    """Attach citations after ranking, consulting only hinted, returned card IDs."""
    if not matches or (spec := _load_manifest(manifest)) is None:
        return
    revision, hints = spec
    counts = Counter(eligible_ids)
    candidates = [match for match in matches if match["card_id"] in hints and counts[match["card_id"]] == 1]
    if not candidates:
        return
    deadline = monotonic() + _GIT_BUDGET_SECONDS
    resolved = _git(target, deadline, "rev-parse", "--verify", f"{revision}^{{commit}}")
    if resolved != revision.encode("ascii") + b"\n":
        return
    cache: dict[str, dict[str, int]] = {}
    for match in candidates:
        path, symbol = hints[match["card_id"]]
        if path not in cache:
            source = _read_source(target, deadline, revision, path)
            cache[path] = _declarations(source) if source is not None else {}
        if (line := cache[path].get(symbol)) is not None:
            match["citation"] = {"revision": revision, "path": path, "symbol": symbol, "line": line}
