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

* The writer records inline environment assignments as names only. Values are
  not comparable, so a pair whose inline names include one that can change test
  selection (``PYTEST_*``, ``PYTHON*``, ``PY``) is declined as unverifiable.
  Other inline names still agree by name alone, so ``X=1 cmd`` and ``X=2 cmd``
  look alike.
* The writer records no interpreter version or operating system. Only the
  ``inherited_test_env`` facts stand in for "the environment".
* ``pythonpath_set`` and ``py_set`` are presence only. Set on both sides is
  unknown, never equal. The writer emits ``py_set`` only as true and drops it
  again when plan coverage is off, so an omitted ``py_set`` counts as clear only
  beside a ``gating.plan`` stamp (schema 1). Otherwise it is ambiguous, and so is
  every legacy receipt. Explicit false is not writer output and is malformed.
* ``PYTEST_ADDOPTS`` and ``PYTEST_PLUGINS`` are cut at 2048 characters by the
  writer. Two equal values at the cut cannot be shown equal, so they are unknown.
* ``argv_file_hashes`` is required on both sides and must be equal once keys are
  made relative to each receipt's ``target``. A key outside the target stays
  absolute. A missing hash map (the writer refused to hash) is unknown. Selectors
  that name no existing file, such as node ids, are not hashed, so argv equality
  alone carries them.
* The writer stamps a failed or incomplete run with a ``not_checked`` plan that
  names no files. A plan speaks about required files only in ``selective`` or
  ``ci_required`` mode, so a pass observed against a failure still compares on
  argv, file hashes and environment. Planned files are compared when both sides
  have them, and a plan on one side only is unknown.
* ``missing_files`` in a plan is not treated as a problem with the claim.
* An executed claim or observation needs a nonblank ``run_id`` and
  ``tree_stable`` true. A reuse envelope records ``tree_stable`` None, so it is
  only ever a link in a chain. The executed original must be reached.
* Reuse chains resolve through caller-supplied receipts, at most 16 hops, by
  exact ``reused_from`` to ``run_id``. Each hop must share tree, commands,
  planned commands, argv file hashes and inherited environment. A cycle, a
  missing or duplicated source run id, or a link that does not fit refuses.
* A command whose test outcomes were not parsed has none to compare. A
  differing status or exit code is still reported. Equal status with no outcomes
  blocks.
* Test outcomes are pytest summary counts. Equal counts can come from different
  tests, which is why argv, file hashes, environment and planned files must also
  agree.
"""

from __future__ import annotations

import enum
import re
from dataclasses import dataclass
from pathlib import PurePath
from typing import Any, Mapping, NamedTuple

# Mirrors verify_receipt_details._ENV_VALUE_LIMIT, which the writer applies.
_ENV_VALUE_LIMIT = 2048
_TREE = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_COUNT_KEYS = ("passed", "failed", "errors", "skipped", "xfailed", "xpassed", "deselected")
_RAN_KEYS = ("passed", "failed", "errors", "skipped", "xfailed", "xpassed")
_RUN_STATUSES = ("completed", "failed", "timed_out")
_NOT_RUN_STATUSES = ("rejected", "busy", "interrupted")
_PLAN_MODES = ("selective", "ci_required", "unconfigured", "not_checked")
# Plan modes that name the files a run was required to cover.
_PLAN_FILE_MODES = ("selective", "ci_required")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_MAX_REUSE_HOPS = 16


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
    ARGV_FILES_UNKNOWN = "argv_files_unknown"
    ARGV_FILES_MISMATCH = "argv_files_mismatch"
    INLINE_ENV_UNVERIFIABLE = "inline_env_unverifiable"
    RUN_ID_UNKNOWN = "run_id_unknown"
    STABILITY_UNKNOWN = "stability_unknown"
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
    # "set", "clear" (omitted, with the writer's plan-coverage stamp as evidence) or "ambiguous".
    py: str
    addopts: str | None
    plugins: str | None


@dataclass(frozen=True)
class _Plan:
    mode: str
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
    files: dict[str, str] | None = None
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


def _read_env(raw: object, py_omission_is_clear: bool) -> tuple[_Env | None, bool]:
    """Return the environment and whether the field was present but malformed.

    The writer emits ``py_set`` only as true, and stamping drops it again when plan
    coverage is off. So an omitted ``py_set`` is a clear ``PY`` only when the
    receipt also carries the plan stamp that proves coverage was on.
    """
    if raw is None:
        return None, False
    if not isinstance(raw, Mapping) or not isinstance(raw.get("pythonpath_set"), bool):
        return None, True
    py_set = raw.get("py_set")
    addopts = raw.get("PYTEST_ADDOPTS")
    plugins = raw.get("PYTEST_PLUGINS")
    if py_set not in (None, True) or not all(value is None or isinstance(value, str) for value in (addopts, plugins)):
        return None, True
    py = "set" if py_set else "clear" if py_omission_is_clear else "ambiguous"
    return _Env(raw["pythonpath_set"], py, addopts, plugins), False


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
    return _Plan(plan["mode"], snapshot, tuple(sorted(files))), None


def _selects_tests(name: str) -> bool:
    """Whether an inline assignment of this name can change which tests pytest runs."""
    upper = name.upper()
    return upper == "PY" or upper.startswith(("PYTEST_", "PYTHON"))


def _read_files(receipt: Mapping[str, Any]) -> tuple[dict[str, str] | None, bool]:
    """Return argv file hashes keyed by path relative to the receipt's target, and whether they were malformed.

    The writer stores absolute paths. Paths outside the target stay absolute, so
    they only agree across machines when the files sit at the same place.
    """
    raw = receipt.get("argv_file_hashes")
    if raw is None:
        return None, False
    if not isinstance(raw, Mapping) or not all(
        isinstance(key, str) and isinstance(value, str) and _SHA256.fullmatch(value) for key, value in raw.items()
    ):
        return None, True
    target = receipt.get("target")
    files: dict[str, str] = {}
    for key, value in raw.items():
        name = key
        if isinstance(target, str) and target.strip():
            try:
                name = PurePath(key).relative_to(PurePath(target)).as_posix()
            except ValueError:
                pass
        files[name] = value
    return files, False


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
    run_id = receipt.get("run_id")
    if isinstance(run_id, str) and run_id.strip():
        side.run_id = run_id.strip()
    else:
        add(_Code.RUN_ID_UNKNOWN)
    reused_from = receipt.get("reused_from")
    if reused_from is not None and not isinstance(reused_from, str):
        add(_Code.MALFORMED)
    else:
        side.reused_from = reused_from
    if receipt.get("bookkeeping_error"):
        add(_Code.MALFORMED)
    # Only a run that executed and saw its tree unchanged supports a claim. A reuse envelope records None.
    stable = receipt.get("tree_stable")
    if stable is False:
        add(_Code.UNSTABLE_TREE)
    elif stable is not True:
        add(_Code.STABILITY_UNKNOWN)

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

    # Inline values are not recorded, so a name that can change which tests run cannot be shown equal.
    if side.inline_env is not None and any(_selects_tests(name) for name in side.inline_env):
        add(_Code.INLINE_ENV_UNVERIFIABLE)

    files, files_bad = _read_files(receipt)
    if files_bad:
        add(_Code.MALFORMED)
    elif files is None:
        add(_Code.ARGV_FILES_UNKNOWN)
    side.files = files

    env, env_bad = _read_env(receipt.get("inherited_test_env"), _plan_coverage_stamped(receipt))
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


def _plan_coverage_stamped(receipt: Mapping[str, Any]) -> bool:
    gating = receipt.get("gating")
    plan = gating.get("plan") if isinstance(gating, Mapping) else None
    return isinstance(plan, Mapping) and plan.get("schema_version") == 1


def _compare_env(claim: _Env, observed: _Env) -> _Code | None:
    """Compare inherited test environments. A difference outranks unknown.

    ``PYTHONPATH`` and ``PY`` are recorded as presence only, so two receipts that
    both have one set cannot be shown to hold the same value.
    """
    unknown = claim.pythonpath_set and observed.pythonpath_set
    if claim.pythonpath_set != observed.pythonpath_set:
        return _Code.ENV_INCOMPATIBLE
    states = {claim.py, observed.py}
    if states == {"set", "clear"}:
        return _Code.ENV_INCOMPATIBLE
    unknown = unknown or "set" in states or "ambiguous" in states
    for left, right in ((claim.addopts, observed.addopts), (claim.plugins, observed.plugins)):
        if left != right:
            return _Code.ENV_INCOMPATIBLE
        unknown = unknown or (left is not None and len(left) >= _ENV_VALUE_LIMIT)
    return _Code.ENV_UNKNOWN if unknown else None


def _shares_argv(receipt: object, index: int) -> bool:
    """Whether another command of the receipt has the same argv, so one entry cannot be singled out."""
    commands = receipt["commands"]  # type: ignore[index]
    argv = commands[index]["argv"]
    return any(
        position != index and isinstance(other, Mapping) and other.get("argv") == argv
        for position, other in enumerate(commands)
    )


def _resolve_claim(receipt: Mapping[str, Any], sources: object) -> tuple[Mapping[str, Any] | None, set[str]]:
    """Follow ``reused_from`` through caller-supplied receipts to the run that executed the claim.

    Returns the executed receipt (or None when the chain cannot be proven) and the
    run ids met on the way. Every hop must name its source exactly, share its
    tree, commands, planned commands, argv file hashes and inherited environment,
    and the traversal is bounded. A missing, duplicated or cyclic link refuses.
    """
    by_id: dict[str, Mapping[str, Any]] = {}
    ambiguous: set[str] = set()
    for item in sources if isinstance(sources, (list, tuple)) else ():
        run_id = item.get("run_id") if isinstance(item, Mapping) else None
        if isinstance(run_id, str):
            if run_id in by_id:
                ambiguous.add(run_id)
            by_id[run_id] = item
    ids: set[str] = set()
    current = receipt
    for _ in range(_MAX_REUSE_HOPS + 1):
        run_id = current.get("run_id")
        if isinstance(run_id, str) and run_id.strip():
            if run_id.strip() in ids:
                return None, ids
            ids.add(run_id.strip())
        reused = current.get("reused_from")
        if reused is None:
            return current, ids
        # A reuse envelope executed nothing: its run id is its own and its stability was not observed.
        if not isinstance(run_id, str) or not run_id.strip():
            return None, ids
        if current.get("status") != "completed" or current.get("tree_stable") is not None:
            return None, ids
        if not isinstance(reused, str) or not reused.strip() or reused in ambiguous or reused not in by_id:
            return None, ids
        source = by_id[reused]
        tree = current.get("tree_fingerprint")
        linked = (
            isinstance(tree, str)
            and source.get("tree_fingerprint") == tree
            and source.get("status") == "completed"
            and current.get("commands") == source.get("commands")
            and current.get("planned_commands") == source.get("planned_commands")
            and current.get("inherited_test_env") == source.get("inherited_test_env")
            and current.get("argv_file_hashes") == source.get("argv_file_hashes", {})
        )
        if not linked:
            return None, ids
        current = source
    return None, ids


def _compare_invocation(
    claim_receipt: object,
    claim_index: object,
    observed_receipt: object,
    observed_index: object,
    *,
    claim_sources: object = (),
) -> _Comparison:
    """Compare ``claim_receipt["commands"][claim_index]`` with one independent observation.

    ``claim_sources`` is a sequence of receipts the claim may have been reused
    from, directly or through earlier reuses. It is read for nothing else. Odd
    input produces blockers, never an exception.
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
        resolved, own_run_ids = _resolve_claim(claim_receipt, claim_sources)
        if resolved is None:
            block(_Code.REUSE_UNRESOLVED, _Party.CLAIM)
            return done()
        source_receipt = resolved

    claim, claim_codes = _read_side(source_receipt, claim_index)
    observed, observed_codes = _read_side(observed_receipt, observed_index)
    # A command with no parsed test outcome can still differ in status. Decide that after the rest.
    outcomes_missing = [
        party
        for party, codes in ((_Party.CLAIM, claim_codes), (_Party.OBSERVED, observed_codes))
        if _Code.OUTCOMES_MISSING in codes
    ]
    for code in claim_codes:
        if code is not _Code.OUTCOMES_MISSING:
            block(code, _Party.CLAIM)
    for code in observed_codes:
        if code is not _Code.OUTCOMES_MISSING:
            block(code, _Party.OBSERVED)
    if claim is None or observed is None:
        return done()

    # Reuse is never an observation. The observed run must have executed and not be the claim's run or one it reused.
    if observed.reused_from is not None or (observed.run_id is not None and observed.run_id in own_run_ids):
        block(_Code.NOT_FRESH, _Party.OBSERVED)

    if claim.argv is not None and observed.argv is not None:
        if claim.argv != observed.argv:
            block(_Code.ARGV_MISMATCH)
        elif _shares_argv(source_receipt, claim_index) or _shares_argv(observed_receipt, observed_index):  # type: ignore[arg-type]
            block(_Code.AMBIGUOUS_PAIR)

    # The chain was linked on one tree while resolving, so one comparison covers the envelope and the original.
    if claim.tree is not None and observed.tree is not None and claim.tree != observed.tree:
        block(_Code.TREE_MISMATCH)

    # Files named by argv (selectors, -c config) are the selection evidence, hashed by the writer.
    if claim.files is not None and observed.files is not None and claim.files != observed.files:
        block(_Code.ARGV_FILES_MISMATCH)

    # A failed run stamps a not_checked plan with no files, so a plan only speaks when it names files.
    # The argv and its file hashes carry the selection then. One side having no plan at all is not that case.
    if (claim.plan is None) != (observed.plan is None):
        block(_Code.PLAN_FILES_UNKNOWN)
    if claim.plan is not None and claim.plan.snapshot_tree is not None:
        if observed.plan is None or observed.plan.snapshot_tree is None:
            block(_Code.SNAPSHOT_UNKNOWN)
        elif observed.plan.snapshot_tree != claim.plan.snapshot_tree:
            block(_Code.SNAPSHOT_MISMATCH)
    if (
        claim.plan is not None
        and observed.plan is not None
        and claim.plan.mode in _PLAN_FILE_MODES
        and observed.plan.mode in _PLAN_FILE_MODES
        and claim.plan.required_files != observed.plan.required_files
    ):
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
    if outcomes_missing:
        # Without parsed outcomes on both sides nothing can match. A differing status is still a real difference.
        if not differences:
            for party in outcomes_missing:
                block(_Code.OUTCOMES_MISSING, party)
            return done()
    elif claim.outcomes != observed.outcomes:
        differences.append(_Difference.TEST_OUTCOMES)
    return _Comparison((), tuple(differences))
