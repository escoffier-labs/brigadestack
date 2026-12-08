"""Offline run, job and artifact evidence for a caller-confirmed Claude Action workflow.

Confirmation belongs to workflow discovery. Names, execution success and PR
associations cannot confirm an action, a completed review or current PR coverage.
Normalization is pure. History uses a caller-owned SQLite connection.
"""

from __future__ import annotations

import json
import re
import sqlite3
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Generic, Literal, TypeVar, cast
from urllib.parse import urlsplit

RunStatus = Literal["queued", "in_progress", "completed", "requested", "waiting", "pending", "unknown"]
RunConclusion = Literal[
    "success", "failure", "cancelled", "skipped", "timed_out", "neutral", "action_required", "stale", "unknown"
]
HeadRelation = Literal["current-head", "stale-head", "unknown"]
RunnerKind = Literal["github-hosted", "self-hosted", "unknown"]
AssociationState = Literal["complete", "partial", "unknown"]

MAX_PULL_REQUESTS = 20
MAX_PROVIDER_ID = (1 << 63) - 1
MAX_HISTORY_ROWS = 100
MAX_METADATA_ROWS = 100
_STATUSES = {"queued", "in_progress", "completed", "requested", "waiting", "pending"}
_CONCLUSIONS = {"success", "failure", "cancelled", "skipped", "timed_out", "neutral", "action_required", "stale"}
_REPOSITORY = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9_.-]{1,100}")
_SHA = re.compile(r"[0-9a-fA-F]{40}")
_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)")


class ActionEvidenceError(ValueError):
    """Required identity or caller provenance is invalid. Never echoes payloads."""


def _text(value: object, limit: int) -> str | None:
    if not isinstance(value, str) or not value or len(value) > limit:
        return None
    if any(unicodedata.category(char).startswith("C") for char in value):
        return None
    return value


def _repository(value: object) -> str | None:
    text = _text(value, 140)
    if text is None or _REPOSITORY.fullmatch(text) is None:
        return None
    repo = text.split("/")[1]
    if repo in {".", ".."} or repo.lower().endswith(".git"):
        return None
    return text.lower()


def _provider_id(value: object) -> int | None:
    if type(value) is not int or not 1 <= value <= MAX_PROVIDER_ID:
        return None
    return value


def _sha(value: object) -> str | None:
    text = _text(value, 40)
    return text.lower() if text is not None and _SHA.fullmatch(text) else None


def _head_relation(head: str | None, current: str | None) -> HeadRelation:
    if head is None or current is None:
        return "unknown"
    return "current-head" if head == current else "stale-head"


def _timestamp(value: object) -> str | None:
    text = _text(value, 64)
    if text is None or _TIMESTAMP.fullmatch(text) is None:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    except (ValueError, OverflowError):
        return None


@dataclass(frozen=True)
class ConfirmedWorkflow:
    """Trusted caller attests this exact definition revision applies to the run.

    Constructing this record validates identity syntax, not action discovery.
    Revision is the full definition commit SHA, never a branch or action ref.
    """

    repository: str
    workflow_id: int
    revision: str

    def __post_init__(self) -> None:
        repo = _repository(self.repository)
        revision = _sha(self.revision)
        if repo is None or _provider_id(self.workflow_id) is None or revision is None:
            raise ActionEvidenceError("confirmation requires repository, numeric workflow ID and definition commit SHA")
        object.__setattr__(self, "repository", repo)
        object.__setattr__(self, "revision", revision)


@dataclass(frozen=True)
class PullRequestAssociation:
    """Provider association only. Head and base may differ from the run SHA."""

    number: int
    head_sha: str | None
    base_sha: str | None
    url: str


@dataclass(frozen=True)
class ActionRunEvidence:
    """One attempt snapshot, separate from review records and local capacity."""

    workflow: ConfirmedWorkflow
    run_id: int
    run_attempt: int
    event: str | None
    branch: str | None
    head_sha: str | None
    head_relation: HeadRelation
    status: RunStatus
    conclusion: RunConclusion
    observed_at: str
    created_at: str | None
    started_at: str | None
    updated_at: str | None
    html_url: str | None
    api_url: str | None
    pull_requests: tuple[PullRequestAssociation, ...]
    pull_requests_state: AssociationState
    pull_requests_truncated: bool
    runner_kind: RunnerKind
    provider: Literal["github-actions"] = "github-actions"
    local_node_id: None = None
    review_state: Literal["unknown"] = "unknown"
    findings_state: Literal["unknown"] = "unknown"
    merge_readiness: Literal["unknown"] = "unknown"
    repository_id: int | None = None

    @property
    def identity(self) -> tuple[str, int, int]:
        """Canonical repository plus provider run ID and attempt, not observation time."""
        return self.workflow.repository, self.run_id, self.run_attempt


def _run_url(value: object, repository: str, run_id: int, attempt: int, *, api: bool) -> str | None:
    text = _text(value, 2048)
    if text is None:
        return None
    try:
        parsed = urlsplit(text)
    except ValueError:
        return None
    host = "api.github.com" if api else "github.com"
    prefix = "/repos" if api else ""
    path = f"{prefix}/{repository}/actions/runs/{run_id}"
    if (
        parsed.scheme != "https"
        or parsed.netloc != host
        or parsed.query
        or parsed.fragment
        or "?" in text
        or "#" in text
        or parsed.path.lower() not in {path, f"{path}/attempts/{attempt}"}
    ):
        return None
    return f"https://{host}{parsed.path.lower()}"


def _base_repository_matches(value: object, repository: str, repository_id: int | None) -> bool:
    if not isinstance(value, Mapping):
        return False
    supplied_id = _provider_id(value.get("id"))
    if "id" in value and (supplied_id is None or (repository_id is not None and supplied_id != repository_id)):
        return False
    if "full_name" in value and _repository(value["full_name"]) != repository:
        return False
    url = _text(value.get("url"), 180)
    if "url" in value and (url is None or url.lower() != f"https://api.github.com/repos/{repository}"):
        return False
    name = _text(value.get("name"), 100)
    if "name" in value and (name is None or name.lower() != repository.split("/", 1)[1]):
        return False
    return "full_name" in value or "url" in value or (supplied_id is not None and supplied_id == repository_id)


def _associations(
    value: object, repository: str, repository_id: int | None
) -> tuple[tuple[PullRequestAssociation, ...], AssociationState, bool]:
    if not isinstance(value, list):
        return (), "unknown", False
    truncated = len(value) > MAX_PULL_REQUESTS
    partial = truncated
    rows: list[PullRequestAssociation] = []
    seen: set[int] = set()
    for raw in value[:MAX_PULL_REQUESTS]:
        if not isinstance(raw, Mapping):
            partial = True
            continue
        number = _provider_id(raw.get("number"))
        if number is None or number in seen:
            partial = True
            continue
        seen.add(number)
        head, base = raw.get("head"), raw.get("base")
        if (
            isinstance(base, Mapping)
            and "repo" in base
            and not _base_repository_matches(base["repo"], repository, repository_id)
        ):
            partial = True
            continue
        rows.append(
            PullRequestAssociation(
                number=number,
                head_sha=_sha(head.get("sha")) if isinstance(head, Mapping) else None,
                base_sha=_sha(base.get("sha")) if isinstance(base, Mapping) else None,
                url=f"https://github.com/{repository}/pull/{number}",
            )
        )
    return tuple(rows), "partial" if partial else "complete", truncated


def _lifecycle(raw: Mapping[str, object]) -> tuple[RunStatus, RunConclusion]:
    status_text = _text(raw.get("status"), 32)
    status = cast(RunStatus, status_text if status_text in _STATUSES else "unknown")
    conclusion_text = _text(raw.get("conclusion"), 32)
    conclusion = cast(
        RunConclusion, conclusion_text if status == "completed" and conclusion_text in _CONCLUSIONS else "unknown"
    )
    return status, conclusion


def normalize_run(
    run: Mapping[str, object],
    *,
    workflow: ConfirmedWorkflow,
    observed_at: str,
    current_head_sha: str | None = None,
    runner_kind: RunnerKind = "unknown",
) -> ActionRunEvidence:
    """Normalize one bounded REST run fixture without inferring configuration.

    ``workflow`` must be confirmed for this run by a trusted discovery caller.
    ``current_head_sha`` is the caller's current comparison head. A matching SHA
    does not attest review coverage, including merge and pull_request_target runs.
    ``runner_kind`` requires explicit caller confirmation, never a name heuristic.
    Missing required identity rejects the record. Optional malformed metadata is
    omitted or unknown. No raw titles, actor data, logs or transcripts survive.
    """
    if not isinstance(workflow, ConfirmedWorkflow) or not isinstance(run, Mapping):
        raise ActionEvidenceError("run requires a confirmed workflow and an object")
    run_id = _provider_id(run.get("id"))
    attempt = _provider_id(run.get("run_attempt"))
    if run_id is None or attempt is None:
        raise ActionEvidenceError("run ID and attempt must be bounded positive integers")
    repository = run.get("repository")
    if (
        not isinstance(repository, Mapping)
        or _repository(repository.get("full_name")) != workflow.repository
        or _provider_id(run.get("workflow_id")) != workflow.workflow_id
    ):
        raise ActionEvidenceError("run repository and workflow ID must match confirmation")
    observed = _timestamp(observed_at)
    if observed is None:
        raise ActionEvidenceError("observation time must be a timezone-aware timestamp")
    if runner_kind not in ("github-hosted", "self-hosted", "unknown"):
        raise ActionEvidenceError("runner hosting must be explicit or unknown")

    status, conclusion = _lifecycle(run)
    head = _sha(run.get("head_sha"))
    repository_id = _provider_id(repository.get("id"))
    prs, prs_state, prs_truncated = _associations(run.get("pull_requests"), workflow.repository, repository_id)
    event = _text(run.get("event"), 64)
    if event is not None and re.fullmatch(r"[a-z][a-z0-9_]*", event) is None:
        event = None
    return ActionRunEvidence(
        workflow=workflow,
        run_id=run_id,
        run_attempt=attempt,
        event=event,
        branch=_text(run.get("head_branch"), 255),
        head_sha=head,
        head_relation=_head_relation(head, _sha(current_head_sha)),
        status=status,
        conclusion=conclusion,
        observed_at=observed,
        created_at=_timestamp(run.get("created_at")),
        started_at=_timestamp(run.get("run_started_at")),
        updated_at=_timestamp(run.get("updated_at")),
        html_url=_run_url(run.get("html_url"), workflow.repository, run_id, attempt, api=False),
        api_url=_run_url(run.get("url"), workflow.repository, run_id, attempt, api=True),
        pull_requests=prs,
        pull_requests_state=prs_state,
        pull_requests_truncated=prs_truncated,
        runner_kind=runner_kind,
        repository_id=repository_id,
    )


MetadataState = Literal["complete", "partial", "inaccessible", "expired", "unknown"]
ArtifactAvailability = Literal["available", "expired", "unknown"]


@dataclass(frozen=True)
class ActionJobEvidence:
    """Execution metadata from a specific run attempt."""

    repository: str
    run_id: int
    run_attempt: int
    job_id: int
    head_sha: str | None
    name: str | None
    status: RunStatus
    conclusion: RunConclusion
    started_at: str | None
    completed_at: str | None
    api_url: str | None
    html_url: str | None


@dataclass(frozen=True)
class ActionArtifactEvidence:
    """Run-scoped metadata. The GitHub listing supplies no attempt identity."""

    repository: str
    run_id: int
    artifact_id: int
    head_sha: str | None
    name: str | None
    size_in_bytes: int | None
    availability: ArtifactAvailability
    created_at: str | None
    expires_at: str | None
    updated_at: str | None
    digest: str | None
    api_url: str | None


MetadataRow = TypeVar("MetadataRow", ActionJobEvidence, ActionArtifactEvidence)


@dataclass(frozen=True)
class ActionMetadataPage(Generic[MetadataRow]):
    """Bounded rows and the completeness or availability of the listing."""

    rows: tuple[MetadataRow, ...]
    state: MetadataState
    truncated: bool = False


def _canonical_metadata_url(value: object) -> str | None:
    text = _text(value, 2048)
    # Keep the origin exact while comparing GitHub paths case-insensitively.
    if text is not None and text.isascii() and text.startswith(("https://api.github.com/", "https://github.com/")):
        return text.lower()
    return None


def _metadata_link(value: object, *expected: str) -> str | None:
    url = _canonical_metadata_url(value)
    return url if url in expected else None


def _metadata_integer(value: object) -> int | None:
    return value if type(value) is int and 0 <= value <= MAX_PROVIDER_ID else None


def _project_page(
    response: object,
    *,
    scope_matches: bool,
    http_status: int | None,
    complete: bool,
    key: Literal["jobs", "artifacts"],
    project: Callable[[Mapping[str, object], int], MetadataRow | None],
) -> ActionMetadataPage[MetadataRow]:
    if not scope_matches:
        return ActionMetadataPage((), "unknown")
    if http_status in (401, 403, 404):
        return ActionMetadataPage((), "inaccessible")
    if http_status == 410 and key == "artifacts":
        return ActionMetadataPage((), "expired")
    if http_status != 200 or not isinstance(response, Mapping):
        return ActionMetadataPage((), "unknown")
    values = response.get(key)
    if not isinstance(values, list):
        return ActionMetadataPage((), "unknown")

    truncated = len(values) > MAX_METADATA_ROWS
    partial = truncated or complete is not True or _metadata_integer(response.get("total_count")) != len(values)
    rows: list[MetadataRow] = []
    seen: set[int] = set()
    for raw in values[:MAX_METADATA_ROWS]:
        row_id = _provider_id(raw.get("id")) if isinstance(raw, Mapping) else None
        if row_id is None or row_id in seen:
            partial = True
            continue
        row = project(raw, row_id)
        if row is None:
            partial = True
            continue
        seen.add(row_id)
        rows.append(row)
    return ActionMetadataPage(tuple(rows), "partial" if partial else "complete", truncated)


def _object_api_link(value: object, kind: Literal["jobs", "artifacts"], repository: str, row_id: int) -> str | None:
    return _metadata_link(value, f"https://api.github.com/repos/{repository}/actions/{kind}/{row_id}")


def _conflicting_object_link(value: object, kind: Literal["jobs", "artifacts"], link: str | None) -> bool:
    route = rf"https://api\.github\.com/repos/{_REPOSITORY.pattern}/actions/{kind}/[0-9]+"
    return _conflicting_metadata_link(value, link, route)


def _conflicting_metadata_link(value: object, accepted: str | None, route: str) -> bool:
    url = _canonical_metadata_url(value)
    return accepted is None and url is not None and re.fullmatch(route, url) is not None


def _project_job(run: ActionRunEvidence, raw: Mapping[str, object], job_id: int) -> ActionJobEvidence | None:
    repository, run_id, attempt = run.identity
    head = _sha(raw.get("head_sha"))
    api_url = _object_api_link(raw.get("url"), "jobs", repository, job_id)
    html_url = _metadata_link(
        raw.get("html_url"),
        f"https://github.com/{repository}/runs/{run_id}/jobs/{job_id}",
        f"https://github.com/{repository}/actions/runs/{run_id}/job/{job_id}",
        f"https://github.com/{repository}/actions/runs/{run_id}/attempts/{attempt}/job/{job_id}",
    )
    html_route = (
        rf"https://github\.com/{_REPOSITORY.pattern}/"
        r"(?:runs/[0-9]+/jobs|actions/runs/[0-9]+(?:/attempts/[0-9]+)?/job)/[0-9]+"
    )
    if (
        _provider_id(raw.get("run_id")) != run_id
        or ("run_attempt" in raw and _provider_id(raw["run_attempt"]) != attempt)
        or (raw.get("run_url") is not None and _run_url(raw["run_url"], repository, run_id, attempt, api=True) is None)
        or (head is not None and run.head_sha is not None and head != run.head_sha)
        or _conflicting_object_link(raw.get("url"), "jobs", api_url)
        or _conflicting_metadata_link(raw.get("html_url"), html_url, html_route)
    ):
        return None
    status, conclusion = _lifecycle(raw)
    return ActionJobEvidence(
        repository=repository,
        run_id=run_id,
        run_attempt=attempt,
        job_id=job_id,
        head_sha=head if head == run.head_sha else None,
        name=_text(raw.get("name"), 255),
        status=status,
        conclusion=conclusion,
        started_at=_timestamp(raw.get("started_at")),
        completed_at=_timestamp(raw.get("completed_at")),
        api_url=api_url,
        html_url=html_url,
    )


def normalize_jobs(
    run: ActionRunEvidence,
    response: object,
    *,
    endpoint: str | None,
    http_status: int | None,
    complete: bool = False,
) -> ActionMetadataPage[ActionJobEvidence]:
    """Project a caller-observed attempt jobs response from its unqueried endpoint.

    Set complete only if the response covers the full unfiltered listing.
    """
    repository, run_id, attempt = run.identity
    expected = f"https://api.github.com/repos/{repository}/actions/runs/{run_id}/attempts/{attempt}/jobs"
    return _project_page(
        response,
        scope_matches=_metadata_link(endpoint, expected) is not None,
        http_status=http_status,
        complete=complete,
        key="jobs",
        project=lambda raw, job_id: _project_job(run, raw, job_id),
    )


def _project_artifact(
    run: ActionRunEvidence, raw: Mapping[str, object], artifact_id: int
) -> ActionArtifactEvidence | None:
    repository, run_id, _ = run.identity
    provenance = raw.get("workflow_run")
    head = None
    if provenance is not None:
        if not isinstance(provenance, Mapping) or _provider_id(provenance.get("id")) != run_id:
            return None
        repository_id = _provider_id(provenance.get("repository_id"))
        if "repository_id" in provenance and (
            repository_id is None or (run.repository_id is not None and repository_id != run.repository_id)
        ):
            return None
        head = _sha(provenance.get("head_sha"))
        if head is not None and run.head_sha is not None and head != run.head_sha:
            return None

    api_url = _object_api_link(raw.get("url"), "artifacts", repository, artifact_id)
    if _conflicting_object_link(raw.get("url"), "artifacts", api_url):
        return None
    digest = _text(raw.get("digest"), 71)
    expired = raw.get("expired")
    return ActionArtifactEvidence(
        repository=repository,
        run_id=run_id,
        artifact_id=artifact_id,
        head_sha=head if head == run.head_sha else None,
        name=_text(raw.get("name"), 255),
        size_in_bytes=_metadata_integer(raw.get("size_in_bytes")),
        availability="expired" if expired is True else "available" if expired is False else "unknown",
        created_at=_timestamp(raw.get("created_at")),
        expires_at=_timestamp(raw.get("expires_at")),
        updated_at=_timestamp(raw.get("updated_at")),
        digest=digest.lower() if digest is not None and re.fullmatch(r"sha256:[0-9a-fA-F]{64}", digest) else None,
        api_url=api_url,
    )


def normalize_artifacts(
    run: ActionRunEvidence,
    response: object,
    *,
    endpoint: str | None,
    http_status: int | None,
    complete: bool = False,
) -> ActionMetadataPage[ActionArtifactEvidence]:
    """Project a caller-observed run artifacts response from its unqueried endpoint.

    Set complete only if the response covers the full unfiltered listing.
    """
    repository, run_id, _ = run.identity
    expected = f"https://api.github.com/repos/{repository}/actions/runs/{run_id}/artifacts"
    return _project_page(
        response,
        scope_matches=_metadata_link(endpoint, expected) is not None,
        http_status=http_status,
        complete=complete,
        key="artifacts",
        project=lambda raw, artifact_id: _project_artifact(run, raw, artifact_id),
    )


@dataclass(frozen=True)
class ActionRunHistory:
    """Latest attempt snapshots in the repository and for the requested PR head."""

    recent: tuple[ActionRunEvidence, ...]
    current: tuple[ActionRunEvidence, ...]


def ensure_run_history_schema(conn: sqlite3.Connection) -> None:
    """Initialize history in the caller's database without managing transactions."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS claude_action_runs (
            repository TEXT NOT NULL,
            run_id INTEGER NOT NULL,
            run_attempt INTEGER NOT NULL,
            observed_order TEXT NOT NULL,
            payload TEXT NOT NULL,
            PRIMARY KEY (repository, run_id, run_attempt)
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS claude_action_runs_recent "
        "ON claude_action_runs(repository, observed_order DESC, run_id DESC, run_attempt DESC)"
    )


def store_run_observation(
    conn: sqlite3.Connection,
    run: Mapping[str, object],
    *,
    workflow: ConfirmedWorkflow,
    observed_at: str,
    runner_kind: RunnerKind = "unknown",
) -> None:
    """Normalize and store one observation without committing or closing the connection.

    Only a strictly newer observation with consistent attempt provenance can
    replace a snapshot. A known run SHA cannot be overwritten or erased.
    """
    evidence = normalize_run(run, workflow=workflow, observed_at=observed_at, runner_kind=runner_kind)
    payload = asdict(evidence)
    for field in ("head_relation", "review_state", "findings_state", "merge_readiness"):
        del payload[field]
    # Strip Z so a whole second sorts before the same second with a fraction.
    conn.execute(
        """
        INSERT INTO claude_action_runs (repository, run_id, run_attempt, observed_order, payload)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(repository, run_id, run_attempt) DO UPDATE SET
            observed_order = excluded.observed_order, payload = excluded.payload
        WHERE excluded.observed_order > claude_action_runs.observed_order
          AND json_extract(excluded.payload, '$.workflow.workflow_id')
              = json_extract(claude_action_runs.payload, '$.workflow.workflow_id')
          AND json_extract(excluded.payload, '$.workflow.revision')
              = json_extract(claude_action_runs.payload, '$.workflow.revision')
          AND (json_extract(claude_action_runs.payload, '$.repository_id') IS NULL
               OR json_extract(excluded.payload, '$.repository_id')
                  = json_extract(claude_action_runs.payload, '$.repository_id'))
          AND (json_extract(claude_action_runs.payload, '$.head_sha') IS NULL
               OR json_extract(excluded.payload, '$.head_sha')
                  = json_extract(claude_action_runs.payload, '$.head_sha'))
        """,
        (*evidence.identity, evidence.observed_at.removesuffix("Z"), json.dumps(payload, separators=(",", ":"))),
    )


def _load_snapshot(payload: str, current_head: str | None) -> ActionRunEvidence:
    data = json.loads(payload)
    data["workflow"] = ConfirmedWorkflow(**data["workflow"])
    data["pull_requests"] = tuple(PullRequestAssociation(**association) for association in data["pull_requests"])
    return ActionRunEvidence(**data, head_relation=_head_relation(data["head_sha"], current_head))


def load_run_history(
    conn: sqlite3.Connection,
    *,
    repository: str,
    pull_request: int | None,
    current_head_sha: str | None,
    limit: int = 50,
) -> ActionRunHistory:
    """Read independently bounded recent and current snapshots in one SQLite read.

    Current requires the trusted PR number and head, a matching run SHA, and a
    complete provider association for that PR with the same head SHA.
    """
    repo = _repository(repository)
    pr = _provider_id(pull_request)
    head = _sha(current_head_sha)
    if repo is None or (pull_request is not None and pr is None) or (current_head_sha is not None and head is None):
        raise ActionEvidenceError("history requires a valid repository and explicit PR and head context")
    if type(limit) is not int or not 1 <= limit <= MAX_HISTORY_ROWS:
        raise ActionEvidenceError("history limit must be a bounded positive integer")

    recent: list[ActionRunEvidence] = []
    current: list[ActionRunEvidence] = []
    for is_current, payload in conn.execute(
        """
        WITH recent AS (
            SELECT payload, observed_order, run_id, run_attempt FROM claude_action_runs
            WHERE repository = :repo
            ORDER BY observed_order DESC, run_id DESC, run_attempt DESC LIMIT :limit
        ), current AS (
            SELECT payload, observed_order, run_id, run_attempt FROM claude_action_runs
            WHERE repository = :repo AND json_extract(payload, '$.head_sha') = :head
              AND json_extract(payload, '$.pull_requests_state') = 'complete'
              AND EXISTS (
                  SELECT 1 FROM json_each(payload, '$.pull_requests') AS pr
                  WHERE json_extract(pr.value, '$.number') = :pr
                    AND json_extract(pr.value, '$.head_sha') = :head
              )
            ORDER BY observed_order DESC, run_id DESC, run_attempt DESC LIMIT :limit
        ), combined AS (
            SELECT 0 AS is_current, payload, observed_order, run_id, run_attempt FROM recent
            UNION ALL
            SELECT 1, payload, observed_order, run_id, run_attempt FROM current
        )
        SELECT is_current, payload FROM combined
        ORDER BY is_current, observed_order DESC, run_id DESC, run_attempt DESC
        """,
        {"repo": repo, "head": head, "pr": pr, "limit": limit},
    ):
        (current if is_current else recent).append(_load_snapshot(payload, head))
    return ActionRunHistory(recent=tuple(recent), current=tuple(current))
