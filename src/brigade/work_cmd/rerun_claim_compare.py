"""Pure decision for one claimed check against one independently observed check.

Internal building block only. Nothing here reads a file, runs a command, touches
the network or writes a record, and every name is private to this module.

The claim comes from the bounded pull request description reader. The
observation is what a trusted observer saw in one run: the files pytest actually
selected, the environment the run saw, and its exit code and counts. A claim is
never copied into an observation, and an intended setting is never an observed
one.

``_decide`` answers with one outcome and one reason, checked in this order, so
the first failing question names the reason:

1. no claim, or a claim the reader rejected
2. a claim that is not bound to this head and tree
3. a reused claim whose original receipt is not available
4. an invocation the observer does not support
5. a requested environment setting the observer cannot apply
6. a run that is missing, incomplete or on an unstable checkout
7. an environment the run saw that differs from the claim
8. selected files, seen in the run, that differ from the claimed files
9. a result that is not comparable: only exit 0 and an ordinary failure exit 1
    with counts that fit the exit code, and tests that ran on both sides
10. otherwise the exit code and the seven counts decide Match or Mismatch

Only the last step can return Match or Mismatch. A collection interruption, an
internal or usage error, a timeout or an empty selection is Not re-runnable. An
omitted ``py_set`` claims nothing. A claimed ``pythonpath_set`` or ``py_set`` is
a presence flag without a value, so no observer can apply it.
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
    """What one run showed. ``None`` or false means the run did not show it."""

    # Files pytest selected in the run, relative to the checkout.
    files: tuple[str, ...] | None
    # The environment the run saw.
    pythonpath_set: bool | None
    py_set: bool | None
    pytest_addopts: str | None
    pytest_plugins: str | None
    # Ran to completion, in time, with bounded output, and the tree was unchanged before and after.
    complete: bool
    stable: bool
    exit_code: int | None
    counts: tuple[int, ...] | None
    no_tests_ran: bool | None


@dataclass(frozen=True)
class _Decision:
    outcome: _Outcome
    reason: _Reason


# Exit 0 and the ordinary failure exit 1 are the only comparable pytest exits.
_COMPARABLE_EXITS = (0, 1)


def _can_apply(claimed: _Claimed) -> bool:
    """Whether the observer can apply every setting the claim names."""
    if claimed.pythonpath_set or claimed.py_set:
        return False
    # A value cut at the writer's limit cannot be shown equal to anything.
    return all(
        value is None or len(value) < _ENV_VALUE_LIMIT for value in (claimed.pytest_addopts, claimed.pytest_plugins)
    )


def _saw_other_environment(claimed: _Claimed, observed: _Observed) -> bool:
    """Whether the run saw a setting the claim does not name, or a different value for one it does."""
    if observed.pythonpath_set is not False or observed.py_set is not False:
        return True
    return claimed.pytest_addopts != observed.pytest_addopts or claimed.pytest_plugins != observed.pytest_plugins


def _fits(exit_code: int, counts: tuple[int, ...]) -> bool:
    """Whether counts fit an exit code: exit 0 has no failures or errors, exit 1 has at least one."""
    failures = counts[_rc._COUNT_KEYS.index("failed")] + counts[_rc._COUNT_KEYS.index("errors")]
    return failures == 0 if exit_code == 0 else failures > 0


def _comparable(claimed: _Claimed, observed: _Observed) -> bool:
    if observed.exit_code is None or observed.counts is None or observed.no_tests_ran is None:
        return False
    if len(observed.counts) != len(_rc._COUNT_KEYS) or len(claimed.counts) != len(_rc._COUNT_KEYS):
        return False
    if observed.no_tests_ran or claimed.no_tests_ran:
        return False
    if observed.exit_code not in _COMPARABLE_EXITS or claimed.exit_code not in _COMPARABLE_EXITS:
        return False
    return _fits(observed.exit_code, observed.counts) and _fits(claimed.exit_code, claimed.counts)


def _decide(
    *,
    present: bool,
    accepted: bool,
    bound: bool,
    receipt_available: bool,
    claimed: _Claimed | None,
    supported: bool,
    environment_available: bool,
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
    if not supported:
        return _Decision(_Outcome.NOT_RERUNNABLE, _Reason.UNSUPPORTED)
    if not environment_available or not _can_apply(claimed):
        return _Decision(_Outcome.ENVIRONMENT_DIFFERS, _Reason.ENVIRONMENT)
    if observed is None or not observed.complete or not observed.stable:
        return _Decision(_Outcome.NOT_RERUNNABLE, _Reason.INCOMPLETE)
    if _saw_other_environment(claimed, observed):
        return _Decision(_Outcome.ENVIRONMENT_DIFFERS, _Reason.ENVIRONMENT)
    if observed.files is None or tuple(sorted(observed.files)) != tuple(sorted(claimed.required_files)):
        return _Decision(_Outcome.NOT_RERUNNABLE, _Reason.FILES)
    if not _comparable(claimed, observed):
        return _Decision(_Outcome.NOT_RERUNNABLE, _Reason.INCOMPLETE)
    if observed.exit_code == claimed.exit_code and observed.counts == claimed.counts:
        return _Decision(_Outcome.MATCH, _Reason.AGREE)
    return _Decision(_Outcome.MISMATCH, _Reason.DIFFER)
