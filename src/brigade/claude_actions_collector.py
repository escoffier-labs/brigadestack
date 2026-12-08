"""Bounded job and artifact metadata reads for a caller-confirmed Actions run.

A caller may also supply the parsed workflow document for the run's confirmed
definition revision. Its declaration evidence is classified offline and returned
with the run metadata; the collector never fetches or resolves definitions.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from typing import Literal, TypedDict

from brigade.claude_actions_evidence import (
    MAX_METADATA_ROWS,
    ActionArtifactEvidence,
    ActionEvidenceError,
    ActionJobEvidence,
    ActionMetadataPage,
    ActionRunEvidence,
    _metadata_integer,
    _provider_id,
    normalize_artifacts,
    normalize_jobs,
)
from brigade.claude_actions_workflow_discovery import WorkflowDefinition, WorkflowDiscovery, classify_workflow
from brigade.claude_review_import import Limits, decode_evidence_json
from brigade.github_reader import GitHubReader

_API_ORIGIN = "https://api.github.com"
_LINK = re.compile(r'\s*<([^<>\s]+)>;\s*rel="(next|prev|first|last)"\s*')


@dataclass(frozen=True)
class ActionMetadataSource:
    """Terminal read evidence with no raw response, headers or diagnostics."""

    endpoint: str
    http_status: int | None = None
    reader_state: str | None = None
    retry_at: float | None = None
    stop_reason: str | None = None


@dataclass(frozen=True)
class ActionMetadataCollection:
    """Run metadata plus optional declaration evidence for the same definition revision.

    ``workflow`` is ``None`` when the caller supplied no definition. Declaration
    evidence never confirms that a job ran the action, and job names never
    establish a declaration.
    """

    jobs: ActionMetadataPage[ActionJobEvidence]
    artifacts: ActionMetadataPage[ActionArtifactEvidence]
    jobs_source: ActionMetadataSource
    artifacts_source: ActionMetadataSource
    workflow: WorkflowDiscovery | None = None


class _Projection(TypedDict):
    response: object
    endpoint: str
    http_status: int | None
    complete: bool


@dataclass
class _Listing:
    source: ActionMetadataSource
    rows: list[object] = field(default_factory=list)
    total: int | None = None
    readable: bool = False
    truncated: bool = False

    def projection(self, key: str) -> _Projection:
        # A later failure cannot erase already collected rows. Its status is
        # retained separately from the 200 that supplied those rows.
        status = 429 if self.source.reader_state == "rate-limited" else self.source.http_status
        return {
            "response": {key: self.rows, "total_count": self.total} if self.readable else None,
            "endpoint": self.source.endpoint,
            "http_status": 200 if self.readable else status,
            "complete": self.source.stop_reason is None,
        }

    def stop(self, reason: str) -> _Listing:
        self.source = replace(self.source, stop_reason=reason)
        return self


def _has_next(header: str | None, endpoints: set[str], page: int, per_page: int) -> bool:
    if header is None:
        return False
    relations = set()
    for link in re.split(r",\s*(?=<)", header):
        match = _LINK.fullmatch(link)
        if match is None or match[2] in relations:
            raise ValueError("invalid pagination link")
        target, relation = match.groups()
        relations.add(relation)
        if relation == "next":
            path, _, query = target.partition("?")
            if path not in endpoints or sorted(query.split("&")) != [
                f"page={page + 1}",
                f"per_page={per_page}",
            ]:
                raise ValueError("next link does not continue the listing")
    return "next" in relations


class _Collector:
    def __init__(self, reader: GitHubReader, limits: Limits, repository_id: int | None):
        self.reader = reader
        self.limits = limits
        self.repository_id = repository_id
        self.requests = 0
        self.objects = 0
        self.bytes_read = 0

    def read(self, suffix: str, key: Literal["jobs", "artifacts"]) -> _Listing:
        path = f"/repos/{self.reader.repository}{suffix}"
        endpoint = f"{_API_ORIGIN}/repos/{self.reader.repository.lower()}{suffix}"
        endpoints = {endpoint, _API_ORIGIN + path}
        if self.repository_id is not None:
            # GitHub can emit an ID-based Link. The next GET still uses the
            # configured named repository and the original endpoint suffix.
            endpoints.add(f"{_API_ORIGIN}/repositories/{self.repository_id}{suffix}")
        listing = _Listing(ActionMetadataSource(endpoint))
        per_page = self.limits.per_page
        for page in range(1, self.limits.max_pages + 1):
            cap = self.limits.max_bytes - self.bytes_read
            if self.requests >= self.limits.max_requests:
                return listing.stop("request-budget")
            if self.objects >= self.limits.max_objects:
                return listing.stop("object-budget")
            if cap <= 0:
                return listing.stop("byte-budget")
            self.requests += 1
            try:
                # A cached 304 body does not carry the original pagination headers.
                response = self.reader.get(
                    path, params={"page": page, "per_page": per_page}, max_bytes=cap, revalidate_etag=False
                )
            except Exception:
                # Reader diagnostics may contain URLs or credentials.
                return listing.stop("transport-unavailable")
            listing.source = ActionMetadataSource(endpoint, response.upstream_status, response.state, response.retry_at)
            self.bytes_read += cap if response.truncated else min(len(response.body), cap)
            if response.state != "ok":
                return listing.stop(response.state)
            if response.status != 200 or response.upstream_status != 200:
                return listing.stop("http-unavailable")
            if response.truncated or len(response.body) > cap:
                return listing.stop("truncated-response")
            try:
                payload = decode_evidence_json(response.body)
            except (ValueError, RecursionError):
                return listing.stop("malformed-payload")
            if not isinstance(payload, dict) or not isinstance(items := payload.get(key), list):
                return listing.stop("malformed-payload")

            listing.readable = True
            row_room = MAX_METADATA_ROWS - len(listing.rows)
            object_room = self.limits.max_objects - self.objects
            listing.rows.extend(items[: min(row_room, object_room)])
            self.objects += min(len(items), object_room)
            total = _metadata_integer(payload.get("total_count"))
            listing.truncated = len(items) > row_room
            if total is None or (listing.total is not None and total != listing.total):
                return listing.stop("inconsistent-total")
            listing.total = total

            try:
                more = _has_next(response.headers.get("link"), endpoints, page, per_page)
            except ValueError:
                return listing.stop("invalid-pagination")
            if listing.truncated or (len(listing.rows) == MAX_METADATA_ROWS and (more or total > len(listing.rows))):
                listing.truncated = True
                return listing.stop("row-budget")
            if len(items) > object_room:
                return listing.stop("object-budget")
            if len(items) > per_page or (more and len(items) != per_page):
                return listing.stop("inconsistent-page")
            if more != (len(listing.rows) < total) or len(listing.rows) > total:
                return listing.stop("inconsistent-total")
            if not more:
                return listing
        return listing.stop("page-budget")


def _workflow_discovery(
    run: ActionRunEvidence, definition: WorkflowDefinition | None, document: object
) -> WorkflowDiscovery | None:
    if definition is None:
        if document is not None:
            raise ActionEvidenceError("a workflow document requires its definition provenance")
        return None
    if not isinstance(definition, WorkflowDefinition) or (definition.repository, definition.revision) != (
        run.workflow.repository,
        run.workflow.revision,
    ):
        raise ActionEvidenceError("workflow definition must match the run's confirmed repository and revision")
    return classify_workflow(document, definition=definition)


def collect_action_metadata(
    reader: GitHubReader,
    run: ActionRunEvidence,
    *,
    limits: Limits | None = None,
    workflow_definition: WorkflowDefinition | None = None,
    workflow_document: object = None,
) -> ActionMetadataCollection:
    """Read jobs for this exact attempt, then artifacts for the run.

    ``workflow_document`` is the already parsed definition that the caller read
    at ``workflow_definition``. It must name the run's confirmed repository and
    definition revision. It is classified before any request, so a denied,
    missing or rate-limited metadata read leaves the declaration evidence intact.
    """
    repository, run_id, attempt = run.identity
    if repository != reader.repository.lower() or _provider_id(run_id) is None or _provider_id(attempt) is None:
        raise ActionEvidenceError("Actions collection requires valid run identity in the reader repository")
    if reader.visibility == "public" and reader.allow_public_fallback:
        raise ActionEvidenceError("public Actions collection requires a reader with fallback disabled")
    workflow = _workflow_discovery(run, workflow_definition, workflow_document)

    collector = _Collector(reader, limits or Limits(), _provider_id(run.repository_id))
    root = f"/actions/runs/{run_id}"
    jobs = collector.read(f"{root}/attempts/{attempt}/jobs", "jobs")
    artifacts = collector.read(f"{root}/artifacts", "artifacts")
    return ActionMetadataCollection(
        jobs=replace(normalize_jobs(run, **jobs.projection("jobs")), truncated=jobs.truncated),
        artifacts=replace(normalize_artifacts(run, **artifacts.projection("artifacts")), truncated=artifacts.truncated),
        jobs_source=jobs.source,
        artifacts_source=artifacts.source,
        workflow=workflow,
    )
