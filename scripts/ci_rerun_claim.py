"""Bounded reader for one manually supplied rerun claim in a pull request description.

Internal building block only. Nothing here runs a command, reads a file, touches
the network or writes a record, and every name is private to this module.

The description is untrusted text. A claim is one fenced block whose info string
is exactly ``brigade-rerun-claim`` and whose body is one JSON object. No fence is
the normal case and reads as absent. More than one approved fence, a fence that
never closes, or anything the contract below does not name reads as rejected.

The caller supplies the exact head commit the claim must be bound to. A valid
claim carries the exact bytes of its body and one digest over those bytes and
that head. A rejection carries a closed reason and, at most, the name of one
approved claim key. It never carries text from the description.

The environment and test outcome shapes are read by the same private parsers the
comparison uses (``work_cmd.rerun_compare``), so the two sides cannot drift.

Limits, kept here on purpose:

* The claim names no run id, stability flag, command status, inline environment
  names or argv file hashes. A caller cannot build a comparison input from it
  alone, and nothing here invents those fields.
* ``py_set`` can only be true or absent. Without a plan stamp, absent is
  ambiguous to the comparison, so a claim cannot show ``PY`` clear.
* Presence of ``PYTHONPATH`` is a flag only, never a value.
"""

from __future__ import annotations

import enum
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

# Tests import this file as a module; direct runs need the repository on the path.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from brigade.work_cmd import rerun_compare as _rc

_FENCE_NAME = "brigade-rerun-claim"
_KEYS = (
    "head",
    "receipt_sha256",
    "tree_fingerprint",
    "snapshot_tree",
    "argv",
    "required_files",
    "inherited_test_env",
    "exit_code",
    "test_outcomes",
    "reused_from",
)
# reused_from is the only key a claim may leave out (an executed original has none).
_REQUIRED = tuple(key for key in _KEYS if key != "reused_from")
_ENV_KEYS = frozenset({"pythonpath_set", "py_set", "PYTEST_ADDOPTS", "PYTEST_PLUGINS"})
_DESCRIPTION_LIMIT = 65536
_BODY_LIMIT = 16384
_ARGV_ITEMS = 64
_REQUIRED_FILE_ITEMS = 256
_TEXT_LIMIT = 512
_COUNT_LIMIT = 10_000_000
_EXIT_LIMIT = 255
_HEAD = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_DRIVE = re.compile(r"[A-Za-z]:")
# Text that a shell would act on. The claim is data and is never run, but it is also never allowed to look like a command line.
_SHELL_CHARS = frozenset("`$;|&<>")
_BIND_PREFIX = b"brigade-rerun-claim\x00"


class _Status(enum.Enum):
    ABSENT = "absent"
    VALID = "valid"
    REJECTED = "rejected"


class _Reason(enum.Enum):
    TOO_LARGE = "too_large"
    BAD_HEAD = "bad_head"
    FENCE = "fence"
    DUPLICATE_FENCE = "duplicate_fence"
    UNTERMINATED_FENCE = "unterminated_fence"
    NOT_JSON = "not_json"
    DUPLICATE_KEY = "duplicate_key"
    NOT_OBJECT = "not_object"
    UNKNOWN_KEY = "unknown_key"
    MISSING_KEY = "missing_key"
    BAD_TYPE = "bad_type"
    BAD_VALUE = "bad_value"
    UNSAFE_TEXT = "unsafe_text"
    UNSAFE_PATH = "unsafe_path"
    HEAD_MISMATCH = "head_mismatch"


@dataclass(frozen=True)
class _Snapshot:
    """The exact bytes of the claim body and the digest binding them to one head."""

    data: bytes
    digest: str


@dataclass(frozen=True)
class _Claim:
    head: str
    receipt_sha256: str
    tree_fingerprint: str
    snapshot_tree: str | None
    argv: tuple[str, ...]
    required_files: tuple[str, ...]
    pythonpath_set: bool
    py_set: bool
    pytest_addopts: str | None
    pytest_plugins: str | None
    exit_code: int
    test_outcomes: tuple[int, ...]
    no_tests_ran: bool
    reused_from: str | None


@dataclass(frozen=True)
class _Result:
    status: _Status
    reason: _Reason | None = None
    # Only ever an approved claim key, never text taken from the description.
    key: str | None = None
    claim: _Claim | None = None
    snapshot: _Snapshot | None = None


class _Reject(Exception):
    def __init__(self, reason: _Reason, key: str | None = None) -> None:
        super().__init__(reason.value)
        self.reason = reason
        self.key = key


def _fail(reason: _Reason, key: str | None = None) -> NoReturn:
    raise _Reject(reason, key)


def _digest(head: str, body: bytes) -> str:
    return hashlib.sha256(_BIND_PREFIX + head.encode("ascii") + b"\x00" + body).hexdigest()


def _fence_marker(line: str) -> tuple[str, int, str] | None:
    """Return the fence character, its length and the info string of a fence line, else None."""
    stripped = line.lstrip(" ")
    if len(line) - len(stripped) > 3 or not stripped or stripped[0] not in "`~":
        return None
    char = stripped[0]
    length = len(stripped) - len(stripped.lstrip(char))
    if length < 3:
        return None
    return char, length, stripped[length:].strip()


def _find_body(description: str) -> str | None:
    """Return the body of the one approved fence, None when there is none."""
    lines = description.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    found: list[str] | None = None
    open_char: str | None = None
    open_len = 0
    approved = False
    current: list[str] = []
    for line in lines:
        marker = _fence_marker(line)
        if open_char is None:
            if marker is None:
                continue
            char, length, info = marker
            if info.split(" ", 1)[0] == _FENCE_NAME or info == _FENCE_NAME:
                # Only an unindented, exact fence is approved. A lookalike is ambiguous, not a claim.
                if line != f"```{_FENCE_NAME}" or char != "`" or length != 3:
                    _fail(_Reason.FENCE)
                if found is not None:
                    _fail(_Reason.DUPLICATE_FENCE)
                approved = True
            else:
                approved = False
            open_char, open_len, current = char, length, []
            continue
        closes = marker is not None and marker[0] == open_char and marker[1] >= open_len and marker[2] == ""
        if closes:
            if approved:
                found = current
            open_char = None
            continue
        current.append(line)
    if open_char is not None and approved:
        _fail(_Reason.UNTERMINATED_FENCE)
    return None if found is None else "\n".join(found)


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            _fail(_Reason.DUPLICATE_KEY)
        seen[key] = value
    return seen


def _no_constant(_name: str) -> NoReturn:
    _fail(_Reason.NOT_JSON)


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _safe_text(value: object, key: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        _fail(_Reason.BAD_TYPE, key)
    if len(value) > _TEXT_LIMIT or (not value and not allow_empty):
        _fail(_Reason.BAD_VALUE, key)
    if not value.isascii() or not value.isprintable() or any(char in _SHELL_CHARS for char in value):
        _fail(_Reason.UNSAFE_TEXT, key)
    return value


def _private_path(value: str) -> bool:
    """Whether a path is not a plain relative, forward-slash, in-tree path."""
    if value.startswith(("/", "~", "\\")) or "\\" in value or _DRIVE.match(value):
        return True
    return any(part in ("", ".", "..") for part in value.split("/"))


def _argv_item(value: object) -> str:
    text = _safe_text(value, "argv")
    # An option's value (--rootdir=/x) is a path too. Plain words such as -k expressions have no slash.
    candidate = text.split("=", 1)[1] if text.startswith("-") and "=" in text else text
    if text.startswith("-") and "=" not in text:
        return text
    if ("/" in candidate or "\\" in candidate or candidate.startswith("~")) and _private_path(candidate.rstrip("/")):
        _fail(_Reason.UNSAFE_PATH, "argv")
    return text


def _required_file(value: object) -> str:
    text = _safe_text(value, "required_files")
    if _private_path(text):
        _fail(_Reason.UNSAFE_PATH, "required_files")
    return text


def _text_list(raw: object, key: str, limit: int, item: Any, *, allow_empty: bool) -> tuple[str, ...]:
    if not isinstance(raw, list):
        _fail(_Reason.BAD_TYPE, key)
    if len(raw) > limit or (not raw and not allow_empty):
        _fail(_Reason.BAD_VALUE, key)
    return tuple(item(entry) for entry in raw)


def _tree(value: object, key: str) -> str:
    if not isinstance(value, str):
        _fail(_Reason.BAD_TYPE, key)
    if not _rc._TREE.fullmatch(value):
        _fail(_Reason.BAD_VALUE, key)
    return value


def _environment(raw: object) -> tuple[bool, bool, str | None, str | None]:
    if not isinstance(raw, dict):
        _fail(_Reason.BAD_TYPE, "inherited_test_env")
    if set(raw) - _ENV_KEYS:
        _fail(_Reason.UNKNOWN_KEY, "inherited_test_env")
    if "pythonpath_set" not in raw:
        _fail(_Reason.MISSING_KEY, "inherited_test_env")
    # The comparison's reader accepts 1 where it means True, so insist on the real boolean here.
    if "py_set" in raw and raw["py_set"] is not True:
        _fail(_Reason.BAD_VALUE, "inherited_test_env")
    # The comparison's own reader decides shape. Omitted PY is ambiguous there, so no plan stamp is claimed.
    env, malformed = _rc._read_env(raw, False)
    if env is None or malformed:
        _fail(_Reason.BAD_VALUE, "inherited_test_env")
    for name in ("PYTEST_ADDOPTS", "PYTEST_PLUGINS"):
        value = raw.get(name)
        if value is None:
            continue
        # The writer cuts these at the limit, so a longer value is not its output.
        if len(value) > _rc._ENV_VALUE_LIMIT:
            _fail(_Reason.BAD_VALUE, "inherited_test_env")
        if not value.isascii() or not value.isprintable() or any(char in _SHELL_CHARS for char in value):
            _fail(_Reason.UNSAFE_TEXT, "inherited_test_env")
        for token in value.split():
            if _private_path(token) and ("/" in token or "\\" in token or token.startswith("~")):
                _fail(_Reason.UNSAFE_PATH, "inherited_test_env")
    return env.pythonpath_set, raw.get("py_set") is True, env.addopts, env.plugins


def _outcomes(raw: object) -> tuple[tuple[int, ...], bool]:
    if not isinstance(raw, dict):
        _fail(_Reason.BAD_TYPE, "test_outcomes")
    if set(raw) != {*_rc._COUNT_KEYS, "no_tests_ran"}:
        _fail(
            _Reason.UNKNOWN_KEY if set(raw) - {*_rc._COUNT_KEYS, "no_tests_ran"} else _Reason.MISSING_KEY,
            "test_outcomes",
        )
    outcomes, malformed = _rc._read_outcomes(raw)
    if outcomes is None or malformed:
        _fail(_Reason.BAD_VALUE, "test_outcomes")
    if any(count > _COUNT_LIMIT for count in outcomes.counts):
        _fail(_Reason.BAD_VALUE, "test_outcomes")
    return outcomes.counts, outcomes.no_tests_ran


def _read_claim(raw: object, head: str) -> _Claim:
    if not isinstance(raw, dict):
        _fail(_Reason.NOT_OBJECT)
    if set(raw) - set(_KEYS):
        _fail(_Reason.UNKNOWN_KEY)
    for key in _REQUIRED:
        if key not in raw:
            _fail(_Reason.MISSING_KEY, key)
    claim_head = raw["head"]
    if not isinstance(claim_head, str) or not _HEAD.fullmatch(claim_head):
        _fail(_Reason.BAD_VALUE, "head")
    if claim_head != head:
        _fail(_Reason.HEAD_MISMATCH, "head")
    receipt = raw["receipt_sha256"]
    if not isinstance(receipt, str) or not _rc._SHA256.fullmatch(receipt):
        _fail(_Reason.BAD_VALUE, "receipt_sha256")
    tree = _tree(raw["tree_fingerprint"], "tree_fingerprint")
    snapshot = raw["snapshot_tree"]
    snapshot = None if snapshot is None else _tree(snapshot, "snapshot_tree")
    argv = _text_list(raw["argv"], "argv", _ARGV_ITEMS, _argv_item, allow_empty=False)
    files = _text_list(raw["required_files"], "required_files", _REQUIRED_FILE_ITEMS, _required_file, allow_empty=True)
    if len(set(files)) != len(files):
        _fail(_Reason.BAD_VALUE, "required_files")
    pythonpath_set, py_set, addopts, plugins = _environment(raw["inherited_test_env"])
    exit_code = raw["exit_code"]
    if not _is_int(exit_code):
        _fail(_Reason.BAD_TYPE, "exit_code")
    if not -_EXIT_LIMIT <= exit_code <= _EXIT_LIMIT:
        _fail(_Reason.BAD_VALUE, "exit_code")
    counts, no_tests_ran = _outcomes(raw["test_outcomes"])
    reused = raw.get("reused_from")
    if reused is not None:
        if not isinstance(reused, str):
            _fail(_Reason.BAD_TYPE, "reused_from")
        if not _RUN_ID.fullmatch(reused):
            _fail(_Reason.BAD_VALUE, "reused_from")
    return _Claim(
        head=claim_head,
        receipt_sha256=receipt,
        tree_fingerprint=tree,
        snapshot_tree=snapshot,
        argv=argv,
        required_files=tuple(sorted(files)),
        pythonpath_set=pythonpath_set,
        py_set=py_set,
        pytest_addopts=addopts,
        pytest_plugins=plugins,
        exit_code=exit_code,
        test_outcomes=counts,
        no_tests_ran=no_tests_ran,
        reused_from=reused,
    )


def _parse_description(description: object, head: object) -> _Result:
    """Read the one approved fenced claim in ``description``, bound to the exact ``head``.

    Absent text, an empty description and a description with no approved fence all
    read as absent. Odd input produces a rejection, never an exception.
    """
    try:
        if not isinstance(head, str) or not _HEAD.fullmatch(head):
            _fail(_Reason.BAD_HEAD)
        if description is None:
            return _Result(_Status.ABSENT)
        if not isinstance(description, str):
            _fail(_Reason.BAD_VALUE)
        if len(description) > _DESCRIPTION_LIMIT:
            _fail(_Reason.TOO_LARGE)
        body = _find_body(description)
        if body is None:
            return _Result(_Status.ABSENT)
        try:
            data = body.encode("utf-8")
        except UnicodeEncodeError:
            _fail(_Reason.NOT_JSON)
        if len(data) > _BODY_LIMIT:
            _fail(_Reason.TOO_LARGE)
        try:
            raw = json.loads(body, object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
        except (ValueError, RecursionError):
            _fail(_Reason.NOT_JSON)
        claim = _read_claim(raw, head)
        return _Result(_Status.VALID, claim=claim, snapshot=_Snapshot(data, _digest(head, data)))
    except _Reject as rejected:
        return _Result(_Status.REJECTED, reason=rejected.reason, key=rejected.key)
