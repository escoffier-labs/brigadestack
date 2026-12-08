"""Project caller-supplied GitHub thread disposition onto normalized inline comments."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal, cast

from brigade.claude_review_evidence import _head, _object_id

THREAD_ENDPOINT = "github-graphql:PullRequest.reviewThreads"
MAX_RECORDS = 1000

_REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}")
_DATABASE_ID = re.compile(r"[1-9][0-9]{0,18}")
_THREAD_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_+/=-]{0,255}")
_COLLECTOR_REASON = re.compile(r"[a-z][a-z0-9-]{0,63}:(?:[1-9][0-9]{0,18}:)?[a-z][a-z0-9-]{0,63}")
Reason = Literal["access-denied", "conflicting", "malformed", "missing", "partial", "truncated"]
_Coverage = Literal["complete", "partial", "truncated", "missing", "access-denied", "malformed", "conflicting"]
_UNMATCHED_REASONS: tuple[Reason, ...] = ("truncated", "partial", "malformed", "conflicting")


@dataclass(frozen=True)
class InlineThreadDisposition:
    provider_id: str
    reviewed_head: str | None
    current_head: str
    head_coverage: Literal["current", "stale", "unknown"]
    provider_identity: Literal["verified-app", "unverified"]
    thread_id: str | None
    provider_resolved: bool | None
    reason: Reason | None


@dataclass(frozen=True)
class ThreadProjection:
    repository: str | None
    pr_number: int | None
    endpoint: str | None
    reasons: tuple[Reason, ...]
    records: tuple[InlineThreadDisposition, ...]

    @property
    def complete(self) -> bool:
        return not self.reasons


@dataclass(frozen=True)
class _Binding:
    thread_id: str | None
    reviewed_head: str | None
    resolved: bool | None


def _repository(value: object) -> str | None:
    if not isinstance(value, str) or not _REPOSITORY.fullmatch(value) or value.endswith(("/.", "/..")):
        return None
    return value.lower()


def _comment_id(value: object) -> int | None:
    # GitHub GraphQL's BigInt is encoded as a string. Never coerce another scalar or opaque node ID.
    if isinstance(value, str) and _DATABASE_ID.fullmatch(value):
        return _object_id(int(value))
    return None


def _bounded_rows(value: object, reasons: set[Reason]) -> list[object]:
    if not isinstance(value, (list, tuple)):
        reasons.add("missing" if value is None else "malformed")
        return []
    if len(value) > MAX_RECORDS:
        reasons.add("truncated")
    return list(value[:MAX_RECORDS])


def _binding_index(rows: object, reasons: set[Reason]) -> tuple[dict[int, _Binding], set[int], set[str]]:
    bindings: dict[int, _Binding] = {}
    conflicted: set[int] = set()
    thread_states: dict[str, bool] = {}
    conflicting_threads: set[str] = set()
    for row in _bounded_rows(rows, reasons):
        if not isinstance(row, Mapping):
            reasons.add("malformed")
            continue
        raw_thread = row.get("thread_id")
        thread_id = raw_thread if isinstance(raw_thread, str) and _THREAD_ID.fullmatch(raw_thread) else None
        state = row.get("is_resolved")
        resolved = state if type(state) is bool else None
        if thread_id is not None and resolved is not None and thread_states.setdefault(thread_id, resolved) != resolved:
            conflicting_threads.add(thread_id)

        raw_id = row.get("full_database_id")
        comment_id = _comment_id(raw_id)
        if comment_id is None:
            reasons.add("missing" if raw_id is None else "malformed")
            continue

        reviewed_head = _head(row.get("original_commit_oid"))
        binding = _Binding(thread_id, reviewed_head, resolved)
        if thread_id is None or reviewed_head is None or resolved is None:
            reasons.add("malformed")
        if bindings.setdefault(comment_id, binding) != binding:
            conflicted.add(comment_id)

    if conflicted or conflicting_threads:
        reasons.add("conflicting")
    return bindings, conflicted, conflicting_threads


def _observation_coverage(
    observations: Mapping[str, object] | None, repository: str, pr_number: int
) -> tuple[str | None, _Coverage]:
    if observations is None:
        return None, "missing"
    if not isinstance(observations, Mapping) or observations.get("endpoint") != THREAD_ENDPOINT:
        return None, "malformed"

    observed_repo = _repository(observations.get("repository"))
    observed_pr = _object_id(observations.get("pr_number"))
    if observed_repo is None or observed_pr is None:
        return THREAD_ENDPOINT, "malformed"
    if (observed_repo, observed_pr) != (repository, pr_number):
        return THREAD_ENDPOINT, "conflicting"
    coverage = observations.get("coverage")
    if isinstance(coverage, str) and coverage in ("complete", "partial", "truncated", "missing", "access-denied"):
        return THREAD_ENDPOINT, cast(_Coverage, coverage)
    return THREAD_ENDPOINT, "malformed"


def project_review_threads(review: Mapping[str, object], observations: Mapping[str, object] | None) -> ThreadProjection:
    """Join a normalized collector result to one independently scoped reviewThreads read.

    Only the documented BigInt comment ID and original commit can bind a thread.
    The projection carries disposition separately from collector records.
    """
    if not isinstance(review, Mapping):
        return ThreadProjection(None, None, None, ("malformed",), ())

    repository = _repository(review.get("repository"))
    pr_number = _object_id(review.get("pr_number"))
    current_head = _head(review.get("current_head"))
    if review.get("provider") != "github" or repository is None or pr_number is None or current_head is None:
        return ThreadProjection(repository, pr_number, None, ("malformed",), ())

    reasons: set[Reason] = set()
    endpoint, coverage = _observation_coverage(observations, repository, pr_number)
    if coverage != "complete":
        reasons.add(coverage)

    # The collector retains the first record and reports conflicts for the
    # whole inline source, without the ID needed to exclude just one comment.
    collector_reasons = review.get("incomplete_reasons", ())
    inline_reason: Reason | None = None
    if not isinstance(collector_reasons, (list, tuple)):
        inline_reason = "malformed"
    elif len(collector_reasons) > MAX_RECORDS:
        inline_reason = "truncated"
    elif any(not isinstance(reason, str) or not _COLLECTOR_REASON.fullmatch(reason) for reason in collector_reasons):
        inline_reason = "malformed"
    elif "inline-comments:conflicting-object" in collector_reasons:
        inline_reason = "conflicting"
    if inline_reason is not None:
        reasons.add(inline_reason)

    bindings: dict[int, _Binding] = {}
    conflicted: set[int] = set()
    conflicting_threads: set[str] = set()
    if observations is not None and coverage in ("complete", "partial", "truncated"):
        bindings, conflicted, conflicting_threads = _binding_index(observations.get("bindings"), reasons)

    comments: list[tuple[int, str | None, Literal["verified-app", "unverified"]]] = []
    comment_heads: dict[int, str | None] = {}
    for comment in _bounded_rows(review.get("comments"), reasons):
        if not isinstance(comment, Mapping):
            reasons.add("malformed")
            continue
        if comment.get("source") != "inline-comments":
            continue
        provider_id = _object_id(comment.get("provider_id"))
        if provider_id is None:
            reasons.add("malformed")
            continue
        head = _head(comment.get("reviewed_head"))
        if _head(comment.get("current_head")) != current_head or comment_heads.setdefault(provider_id, head) != head:
            conflicted.add(provider_id)
            reasons.add("conflicting")
        if head is None:
            reasons.add("missing")
        identity: Literal["verified-app", "unverified"] = (
            "verified-app" if comment.get("provider_identity") == "verified-app" else "unverified"
        )
        comments.append((provider_id, head, identity))

    records: list[InlineThreadDisposition] = []
    # An unmatched inline comment conveys no disposition even after a complete read.
    if coverage in ("missing", "access-denied", "malformed", "conflicting"):
        unknown_reason: Reason = coverage
    else:
        unknown_reason = next((candidate for candidate in _UNMATCHED_REASONS if candidate in reasons), "missing")
    for provider_id, reviewed_head, identity in comments:
        binding = bindings.get(provider_id)
        reason: Reason | None
        if inline_reason is not None:
            reason = inline_reason
        elif provider_id in conflicted or (binding is not None and binding.thread_id in conflicting_threads):
            reason = "conflicting"
        elif binding is None:
            reason = unknown_reason
        elif binding.thread_id is None or binding.reviewed_head is None or binding.resolved is None:
            reason = "malformed"
        elif reviewed_head is None:
            reason = "missing"
        elif binding.reviewed_head != reviewed_head:
            reason = "conflicting"
            reasons.add(reason)
        else:
            reason = None
        records.append(
            InlineThreadDisposition(
                provider_id=str(provider_id),
                reviewed_head=reviewed_head,
                current_head=current_head,
                head_coverage="unknown"
                if reviewed_head is None
                else "current"
                if reviewed_head == current_head
                else "stale",
                provider_identity=identity,
                thread_id=binding.thread_id if reason is None and binding is not None else None,
                provider_resolved=binding.resolved if reason is None and binding is not None else None,
                reason=reason,
            )
        )
    return ThreadProjection(repository, pr_number, endpoint, tuple(sorted(reasons)), tuple(records))
