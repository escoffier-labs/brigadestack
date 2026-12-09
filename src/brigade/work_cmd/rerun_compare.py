"""Pure comparison of one claimed verify invocation with one independent observation.

Internal building block only. Nothing here reads files, runs a command, touches
the network or writes a record, and every name is private to this module.

Inputs are in-memory mappings shaped like ``brigade.work_verify_receipt``
version 2 as ``verification.py`` writes it. The observation is a receipt-shaped
mapping from the independent run, so both sides are read by the same code.

What the comparison reads, per side (a side is a receipt plus the index of one
entry of its ``commands``):

* ``tree_fingerprint``, ``tree_stable`` and ``gating.plan.snapshot_tree``
* ``commands[i]``: ``argv``, ``env`` (inline assignment names), ``status``,
  ``exit_code`` and ``test_outcomes``
* ``inherited_test_env`` and ``gating.plan.required_files``
* ``run_id``, ``reused_from`` and ``bookkeeping_error``

Two questions stay apart. ``_Comparison.blockers`` says why the pair cannot
support any verdict (wrong tree, other invocation, unknown or incompatible
environment, missing or malformed evidence, unresolved reuse, no fresh
observation). ``_Comparison.differences`` lists observed results that differ
and is filled in only when nothing blocks. A positive match is a comparable
pair with no differences. Equal test counts never match on their own.

Limits, kept here on purpose:

* The writer records inline environment assignments as names only. Their values
  cannot be compared, so ``X=1 cmd`` and ``X=2 cmd`` look alike.
* The writer records no interpreter version or operating system. Only the
  ``inherited_test_env`` facts stand in for "the environment".
* ``PYTEST_ADDOPTS`` and ``PYTEST_PLUGINS`` are cut at 2048 characters by the
  writer. Two equal values at the cut cannot be shown equal, so they are unknown.
* ``argv_file_hashes`` is not read. File evidence is the plan's
  ``required_files`` list, and only when the claim carries a plan.
* A claim without a plan compares no planned files, and a plan with
  ``missing_files`` is not treated as a problem with the claim.
* Test outcomes are pytest summary counts. Equal counts can come from different
  tests, which is why argv, environment and planned files must also agree.
* Reuse is resolved one hop only, from a source receipt the caller supplies.
"""

from __future__ import annotations

import enum
import re
from dataclasses import dataclass
from typing import Any, Mapping, NamedTuple

# Mirrors verify_receipt_details._ENV_VALUE_LIMIT, which the writer applies.
_ENV_VALUE_LIMIT = 2048
_TREE = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_COUNT_KEYS = ("passed", "failed", "errors", "skipped", "xfailed", "xpassed", "deselected")
_RAN_KEYS = ("passed", "failed", "errors", "skipped", "xfailed", "xpassed")
_RUN_STATUSES = ("completed", "failed", "timed_out")
_NOT_RUN_STATUSES = ("rejected", "busy", "interrupted")
_PLAN_MODES = ("selective", "ci_required", "unconfigured", "not_checked")


class _Party(enum.Enum):
    CLAIM = "claim"
    OBSERVED = "observed"


class _Code(enum.Enum):
    ABSENT = "absent"
    MALFORMED = "malformed"
    NOT_EXECUTED = "not_executed"
    UNSTABLE_TREE = "unstable_tree"
    TREE_UNKNOWN = "tree_unknown"
    TREE_MISMATCH = "tree_mismatch"
    SNAPSHOT_UNKNOWN = "snapshot_unknown"
    SNAPSHOT_MISMATCH = "snapshot_mismatch"
    ARGV_MISMATCH = "argv_mismatch"
    AMBIGUOUS_PAIR = "ambiguous_pair"
    ENV_UNKNOWN = "env_unknown"
    ENV_INCOMPATIBLE = "env_incompatible"
    PLAN_UNUSABLE = "plan_unusable"
    PLAN_FILES_UNKNOWN = "plan_files_unknown"
    PLAN_FILES_MISMATCH = "plan_files_mismatch"
    REUSE_UNRESOLVED = "reuse_unresolved"
    NOT_FRESH = "not_fresh"
    OUTCOMES_MISSING = "outcomes_missing"
    NO_MEANINGFUL_OUTCOMES = "no_meaningful_outcomes"


class _Difference(enum.Enum):
    STATUS = "status"
    EXIT_CODE = "exit_code"
    TEST_OUTCOMES = "test_outcomes"


class _Blocker(NamedTuple):
    code: _Code
    party: _Party | None = None


@dataclass(frozen=True)
class _Comparison:
    blockers: tuple[_Blocker, ...]
    differences: tuple[_Difference, ...]

    @property
    def comparable(self) -> bool:
        return not self.blockers

    @property
    def matches(self) -> bool:
        return self.comparable and not self.differences


@dataclass(frozen=True)
class _Env:
    pythonpath_set: bool
    py_set: bool
    addopts: str | None
    plugins: str | None


@dataclass(frozen=True)
class _Plan:
    snapshot_tree: str | None
    required_files: tuple[str, ...]


@dataclass(frozen=True)
class _Outcomes:
    counts: tuple[int, ...]
    no_tests_ran: bool


@dataclass
class _Side:
    run_id: str | None = None
    reused_from: str | None = None
    tree: str | None = None
    argv: tuple[str, ...] | None = None
    inline_env: tuple[str, ...] | None = None
    env: _Env | None = None
    plan: _Plan | None = None
    status: str | None = None
    exit_code: int | None = None
    outcomes: _Outcomes | None = None


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _str_list(value: object) -> tuple[str, ...] | None:
    if not isinstance(value, (list, tuple)) or not all(isinstance(item, str) for item in value):
        return None
    return tuple(value)


def _read_env(raw: object) -> tuple[_Env | None, bool]:
    """Return the environment and whether the field was present but malformed."""
    if raw is None:
        return None, False
    if not isinstance(raw, Mapping) or not isinstance(raw.get("pythonpath_set"), bool):
        return None, True
    py_set = raw.get("py_set", False)
    addopts = raw.get("PYTEST_ADDOPTS")
    plugins = raw.get("PYTEST_PLUGINS")
    if not isinstance(py_set, bool) or not all(value is None or isinstance(value, str) for value in (addopts, plugins)):
        return None, True
    return _Env(raw["pythonpath_set"], py_set, addopts, plugins), False


def _read_outcomes(raw: object) -> tuple[_Outcomes | None, bool]:
    """Return outcomes and whether the field was present but malformed."""
    if raw is None:
        return None, False
    if not isinstance(raw, Mapping) or not isinstance(raw.get("no_tests_ran"), bool):
        return None, True
    counts = [raw.get(key) for key in _COUNT_KEYS]
    if not all(isinstance(count, int) and not isinstance(count, bool) and count >= 0 for count in counts):
        return None, True
    by_key = dict(zip(_COUNT_KEYS, counts, strict=True))
    # The writer derives the flag from the counts, so a disagreement is not its output.
    if raw["no_tests_ran"] != (sum(by_key[key] for key in _RAN_KEYS) == 0):  # type: ignore[misc]
        return None, True
    return _Outcomes(tuple(counts), raw["no_tests_ran"]), False  # type: ignore[arg-type]


def _read_plan(gating: object) -> tuple[_Plan | None, _Code | None]:
    """Return the plan (None when the receipt has none) and a code when it is unusable."""
    plan = gating.get("plan") if isinstance(gating, Mapping) else None
    if plan is None:
        return None, None
    if not isinstance(plan, Mapping):
        return None, _Code.MALFORMED
    if plan.get("mode") == "error":
        return None, _Code.PLAN_UNUSABLE
    snapshot = plan.get("snapshot_tree")
    files = _str_list(plan.get("required_files"))
    snapshot_ok = snapshot is None or (isinstance(snapshot, str) and _TREE.fullmatch(snapshot) is not None)
    if plan.get("mode") not in _PLAN_MODES or not snapshot_ok or files is None:
        return None, _Code.MALFORMED
    return _Plan(snapshot, tuple(sorted(files))), None


def _read_side(receipt: object, index: object) -> tuple[_Side | None, list[_Code]]:
    """Read one receipt entry. The side is only usable when no code comes back."""
    commands = receipt.get("commands") if isinstance(receipt, Mapping) else None
    if not isinstance(commands, list) or not isinstance(index, int) or isinstance(index, bool):
        return None, [_Code.ABSENT]
    if not 0 <= index < len(commands):
        return None, [_Code.ABSENT]
    command = commands[index]
    if not isinstance(command, Mapping):
        return None, [_Code.MALFORMED]
    assert isinstance(receipt, Mapping)

    codes: list[_Code] = []

    def add(code: _Code) -> None:
        if code not in codes:
            codes.append(code)

    side = _Side()
    for key in ("run_id", "reused_from"):
        value = receipt.get(key)
        if value is not None and not isinstance(value, str):
            add(_Code.MALFORMED)
        else:
            setattr(side, key, value)
    if receipt.get("bookkeeping_error"):
        add(_Code.MALFORMED)
    if receipt.get("tree_stable") is False:
        add(_Code.UNSTABLE_TREE)

    tree = receipt.get("tree_fingerprint")
    if tree is None:
        add(_Code.TREE_UNKNOWN)
    elif isinstance(tree, str) and _TREE.fullmatch(tree):
        side.tree = tree
    else:
        add(_Code.MALFORMED)

    status = command.get("status")
    exit_code = command.get("exit_code")
    if status in _NOT_RUN_STATUSES:
        add(_Code.NOT_EXECUTED)
    elif status not in _RUN_STATUSES:
        add(_Code.MALFORMED)
    else:
        # completed is exit 0, a spawn failure or timeout records no code, a failure is anything else.
        consistent = {
            "completed": _is_int(exit_code) and exit_code == 0,
            "failed": exit_code is None or (_is_int(exit_code) and exit_code != 0),
            "timed_out": exit_code is None,
        }[status]
        if consistent:
            side.status = status
            side.exit_code = exit_code
        else:
            add(_Code.MALFORMED)

    argv = _str_list(command.get("argv"))
    if argv:
        side.argv = argv
    elif status not in _NOT_RUN_STATUSES:
        add(_Code.MALFORMED)

    # The writer always records inline assignment names, [] when there are none.
    inline = command.get("env")
    names = _str_list(inline)
    if inline is None:
        add(_Code.ENV_UNKNOWN)
    elif names is None:
        add(_Code.MALFORMED)
    else:
        side.inline_env = tuple(sorted(names))

    env, env_bad = _read_env(receipt.get("inherited_test_env"))
    if env_bad:
        add(_Code.MALFORMED)
    elif env is None:
        add(_Code.ENV_UNKNOWN)
    side.env = env

    side.plan, plan_code = _read_plan(receipt.get("gating"))
    if plan_code is not None:
        add(plan_code)

    outcomes, outcomes_bad = _read_outcomes(command.get("test_outcomes"))
    if outcomes_bad:
        add(_Code.MALFORMED)
    elif outcomes is None:
        add(_Code.OUTCOMES_MISSING)
    side.outcomes = outcomes
    return side, codes


def _compare_env(claim: _Env, observed: _Env) -> _Code | None:
    if (claim.pythonpath_set, claim.py_set) != (observed.pythonpath_set, observed.py_set):
        return _Code.ENV_INCOMPATIBLE
    cut = False
    for left, right in ((claim.addopts, observed.addopts), (claim.plugins, observed.plugins)):
        if left != right:
            return _Code.ENV_INCOMPATIBLE
        cut = cut or (left is not None and len(left) >= _ENV_VALUE_LIMIT)
    return _Code.ENV_UNKNOWN if cut else None


def _shares_argv(receipt: object, index: int) -> bool:
    """Whether another command of the receipt has the same argv, so one entry cannot be singled out."""
    commands = receipt["commands"]  # type: ignore[index]
    argv = commands[index]["argv"]
    return any(
        position != index and isinstance(other, Mapping) and other.get("argv") == argv
        for position, other in enumerate(commands)
    )


def _resolve_reuse(receipt: Mapping[str, Any], source: object) -> Mapping[str, Any] | None:
    """Return the receipt whose run produced the claim, or None when a reused claim has no usable source."""
    reused = receipt.get("reused_from")
    if reused is None:
        return receipt
    if not isinstance(reused, str) or not reused or not isinstance(source, Mapping):
        return None
    # One hop only. A source that was itself reused executed nothing either.
    if source.get("run_id") != reused or source.get("reused_from") is not None:
        return None
    if source.get("tree_fingerprint") != receipt.get("tree_fingerprint"):
        return None
    # The writer copies the source's commands verbatim into the reused receipt.
    if receipt.get("commands") != source.get("commands"):
        return None
    return source


def _compare_invocation(
    claim_receipt: object,
    claim_index: object,
    observed_receipt: object,
    observed_index: object,
    *,
    claim_source: object = None,
) -> _Comparison:
    """Compare ``claim_receipt["commands"][claim_index]`` with one independent observation.

    ``claim_source`` is the receipt named by ``reused_from`` when the claim was
    reused, and is read for nothing else. Odd input produces blockers, never an exception.
    """
    blockers: list[_Blocker] = []

    def block(code: _Code, party: _Party | None = None) -> None:
        item = _Blocker(code, party)
        if item not in blockers:
            blockers.append(item)

    def done() -> _Comparison:
        return _Comparison(tuple(blockers), ())

    source_receipt: object = claim_receipt
    own_run_ids: set[str] = set()
    if isinstance(claim_receipt, Mapping):
        if isinstance(claim_receipt.get("run_id"), str):
            own_run_ids.add(claim_receipt["run_id"])
        resolved = _resolve_reuse(claim_receipt, claim_source)
        if resolved is None:
            block(_Code.REUSE_UNRESOLVED, _Party.CLAIM)
            return done()
        source_receipt = resolved
        if isinstance(resolved.get("run_id"), str):
            own_run_ids.add(resolved["run_id"])

    claim, claim_codes = _read_side(source_receipt, claim_index)
    observed, observed_codes = _read_side(observed_receipt, observed_index)
    for code in claim_codes:
        block(code, _Party.CLAIM)
    for code in observed_codes:
        block(code, _Party.OBSERVED)
    if claim is None or observed is None:
        return done()

    # Reuse is never an observation. The observed run must name itself, have executed, and not be the claim's run.
    if observed.reused_from is not None or observed.run_id is None or observed.run_id in own_run_ids:
        block(_Code.NOT_FRESH, _Party.OBSERVED)

    if claim.argv is not None and observed.argv is not None:
        if claim.argv != observed.argv:
            block(_Code.ARGV_MISMATCH)
        elif _shares_argv(source_receipt, claim_index) or _shares_argv(observed_receipt, observed_index):  # type: ignore[arg-type]
            block(_Code.AMBIGUOUS_PAIR)

    # A reused receipt's own tree equals its source's (checked while resolving), so one comparison covers both.
    if claim.tree is not None and observed.tree is not None and claim.tree != observed.tree:
        block(_Code.TREE_MISMATCH)

    if claim.plan is not None:
        if claim.plan.snapshot_tree is not None:
            if observed.plan is None or observed.plan.snapshot_tree is None:
                block(_Code.SNAPSHOT_UNKNOWN)
            elif observed.plan.snapshot_tree != claim.plan.snapshot_tree:
                block(_Code.SNAPSHOT_MISMATCH)
        if observed.plan is None:
            block(_Code.PLAN_FILES_UNKNOWN)
        elif observed.plan.required_files != claim.plan.required_files:
            block(_Code.PLAN_FILES_MISMATCH)

    if claim.inline_env is not None and observed.inline_env is not None and claim.inline_env != observed.inline_env:
        block(_Code.ENV_INCOMPATIBLE)
    if claim.env is not None and observed.env is not None:
        env_code = _compare_env(claim.env, observed.env)
        if env_code is not None:
            block(env_code)

    if claim.outcomes is not None and observed.outcomes is not None:
        if claim.outcomes.no_tests_ran and observed.outcomes.no_tests_ran:
            block(_Code.NO_MEANINGFUL_OUTCOMES)

    if blockers:
        return done()

    differences: list[_Difference] = []
    if claim.status != observed.status:
        differences.append(_Difference.STATUS)
    if claim.exit_code != observed.exit_code:
        differences.append(_Difference.EXIT_CODE)
    if claim.outcomes != observed.outcomes:
        differences.append(_Difference.TEST_OUTCOMES)
    return _Comparison((), tuple(differences))
