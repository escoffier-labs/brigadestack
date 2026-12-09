"""Pure decision for one claimed check against one independently observed check.

Internal building block only. Nothing here reads a file, runs a command, touches
the network or writes a record, and every name is private to this module.

The claim comes from the bounded pull request description reader. The
observation is what a trusted observer established on its own: the files it
confirmed, the environment it could reproduce, and the exit code and counts it
saw. A claim is never copied into an observation.

``_decide`` answers with one outcome and one reason, checked in this order, so
the first failing question names the reason:

1. no claim, or a claim the reader rejected
2. a claim that is not bound to this head and tree
3. a reused claim whose original receipt is not available
4. an invocation the observer does not support
5. a requested environment setting the observer could not reproduce
6. required files that were not confirmed or that differ
7. an observation that is unstable or incomplete, or where neither side ran a test
8. otherwise the exit code and the seven counts decide Match or Mismatch

Only the last step can return Match or Mismatch. Everything else that cannot be
compared is Not re-runnable, and a setting that could not be reproduced is
Environment differs. An omitted ``py_set`` claims nothing, so a clean baseline
is enough for it. A claimed ``pythonpath_set`` or ``py_set`` is a presence flag
without a value, so no observer can reproduce it and it always differs.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass

from brigade.work_cmd import rerun_compare as _rc

_ENV_VALUE_LIMIT = _rc._ENV_VALUE_LIMIT


class _Outcome(enum.Enum):
    MATCH = "Match"
    MISMATCH = "Mismatch"
    CLAIM_MISSING = "Claim missing"
    NOT_RERUNNABLE = "Not re-runnable"
    ENVIRONMENT_DIFFERS = "Environment differs"


class _Reason(enum.Enum):
    NO_CLAIM = "no_claim"
    UNREADABLE = "unreadable"
    UNBOUND = "unbound"
    NO_RECEIPT = "no_receipt"
    UNSUPPORTED = "unsupported"
    ENVIRONMENT = "environment"
    FILES = "files"
    INCOMPLETE = "incomplete"
    AGREE = "agree"
    DIFFER = "differ"


@dataclass(frozen=True)
class _Claimed:
    """The parts of an accepted claim the decision reads."""

    required_files: tuple[str, ...]
    pythonpath_set: bool
    py_set: bool
    pytest_addopts: str | None
    pytest_plugins: str | None
    exit_code: int
    counts: tuple[int, ...]
    no_tests_ran: bool
    reused: bool


@dataclass(frozen=True)
class _Observed:
    """What the observer established. ``None`` or false means it could not."""

    supported: bool
    # Required files the observer resolved inside the checkout, None when it could not confirm them.
    files: tuple[str, ...] | None
    # The environment it actually applied to the checked command.
    pythonpath_set: bool
    py_set: bool
    pytest_addopts: str | None
    pytest_plugins: str | None
    # Ran to completion, in time, with bounded output, and the tree was unchanged afterwards.
    complete: bool
    stable: bool
    exit_code: int | None
    counts: tuple[int, ...] | None
    no_tests_ran: bool | None


@dataclass(frozen=True)
class _Decision:
    outcome: _Outcome
    reason: _Reason


def _environment_differs(claimed: _Claimed, observed: _Observed) -> bool:
    """Whether a setting the claim names, or one it leaves clear, is not what the observer applied."""
    # Presence flags carry no value, so a claimed one cannot be reproduced. An omitted py_set claims nothing.
    if claimed.pythonpath_set or claimed.py_set:
        return True
    if observed.pythonpath_set or observed.py_set:
        return True
    for want, got in (
        (claimed.pytest_addopts, observed.pytest_addopts),
        (claimed.pytest_plugins, observed.pytest_plugins),
    ):
        # A value cut at the writer's limit cannot be shown equal to anything.
        if want is not None and len(want) >= _ENV_VALUE_LIMIT:
            return True
        if want != got:
            return True
    return False


def _decide(
    *,
    present: bool,
    accepted: bool,
    bound: bool,
    receipt_available: bool,
    claimed: _Claimed | None,
    observed: _Observed | None,
) -> _Decision:
    """Decide one outcome. Odd input never raises and never reaches Match."""
    if not present:
        return _Decision(_Outcome.CLAIM_MISSING, _Reason.NO_CLAIM)
    if not accepted or claimed is None:
        return _Decision(_Outcome.NOT_RERUNNABLE, _Reason.UNREADABLE)
    if not bound:
        return _Decision(_Outcome.NOT_RERUNNABLE, _Reason.UNBOUND)
    if claimed.reused and not receipt_available:
        return _Decision(_Outcome.NOT_RERUNNABLE, _Reason.NO_RECEIPT)
    if observed is None or not observed.supported:
        return _Decision(_Outcome.NOT_RERUNNABLE, _Reason.UNSUPPORTED)
    if _environment_differs(claimed, observed):
        return _Decision(_Outcome.ENVIRONMENT_DIFFERS, _Reason.ENVIRONMENT)
    if observed.files is None or tuple(sorted(observed.files)) != tuple(sorted(claimed.required_files)):
        return _Decision(_Outcome.NOT_RERUNNABLE, _Reason.FILES)
    if (
        not observed.complete
        or not observed.stable
        or observed.exit_code is None
        or observed.counts is None
        or observed.no_tests_ran is None
        or len(observed.counts) != len(_rc._COUNT_KEYS)
        or (observed.no_tests_ran and claimed.no_tests_ran)
    ):
        return _Decision(_Outcome.NOT_RERUNNABLE, _Reason.INCOMPLETE)
    if observed.exit_code == claimed.exit_code and observed.counts == claimed.counts:
        return _Decision(_Outcome.MATCH, _Reason.AGREE)
    return _Decision(_Outcome.MISMATCH, _Reason.DIFFER)
