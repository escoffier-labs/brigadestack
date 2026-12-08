"""Offline collection through the real reader and a temporary quota ledger."""

import json
from dataclasses import replace

import pytest

from brigade import claude_actions_collector as collector
from brigade import claude_actions_workflow_discovery as discovery
from brigade.claude_actions_evidence import ActionEvidenceError
from brigade.claude_review_import import Limits
from brigade.github_read_ledger import BudgetLedger
from brigade.github_reader import CommandResult, GitHubReader
from tests.test_claude_actions_evidence import REPO, REVISION, normalize, workflow
from tests.test_github_reader import FakeRunner, gh, relay

RUN = f"/repos/{REPO}/actions/runs/101"
JOBS = f"{RUN}/attempts/2/jobs"
ARTIFACTS = f"{RUN}/artifacts"
ORIGIN = "https://api.github.com"
READER_REPOSITORY = REPO.upper()


def client(tmp_path, *responses, repository=READER_REPOSITORY, visibility="private", **options):
    runner = FakeRunner(*responses)
    reader = GitHubReader(
        repository, visibility=visibility, runner=runner, ledger=BudgetLedger(tmp_path / "reads.sqlite"), **options
    )
    return reader, runner


def listing(kind, total, *rows, link=None):
    headers = {} if link is None else {"link": link}
    return gh(body=json.dumps({"total_count": total, kind: rows}).encode(), **headers)


def job(job_id, **fields):
    return {"id": job_id, "run_id": 101, "status": "completed", "conclusion": "success", **fields}


def next_link(path=JOBS, page=2, per_page=1):
    return f'<{ORIGIN}{path}?page={page}&per_page={per_page}>; rel="next"'


def paths(runner):
    return [call[0][7].replace(READER_REPOSITORY, REPO) for call in runner.calls]


def test_collects_exact_paths_and_preserves_unknown_review(tmp_path):
    reader, runner = client(
        tmp_path,
        listing("jobs", 2, job(1), link=next_link()),
        listing("jobs", 2, job(2), link=f'<{ORIGIN}{JOBS}?page=1&per_page=1>; rel="prev"'),
        listing("artifacts", 1, {"id": 5, "expired": True}),
    )
    run = normalize()
    result = collector.collect_action_metadata(reader, run, limits=Limits(per_page=1))
    assert paths(runner) == [
        f"{JOBS}?page=1&per_page=1",
        f"{JOBS}?page=2&per_page=1",
        f"{ARTIFACTS}?page=1&per_page=1",
    ]
    assert result.jobs_source.endpoint == ORIGIN + JOBS
    assert result.artifacts_source.endpoint == ORIGIN + ARTIFACTS
    assert result.jobs.state == result.artifacts.state == "complete"
    assert all(row.conclusion == "success" for row in result.jobs.rows)
    assert [row.job_id for row in result.jobs.rows] == [1, 2]
    assert [row.availability for row in result.artifacts.rows] == ["expired"]
    assert run.review_state == run.findings_state == run.merge_readiness == "unknown"


@pytest.mark.parametrize("repository_id, state", [(17, "complete"), (18, "partial"), (None, "partial")])
def test_numeric_pagination_requires_the_runs_repository_id(tmp_path, repository_id, state):
    link = next_link(path="/repositories/17/actions/runs/101/attempts/2/jobs")
    responses = [listing("jobs", 2, job(1), link=link)]
    if state == "complete":
        responses.append(listing("jobs", 2, job(2)))
    responses.append(listing("artifacts", 0))
    reader, runner = client(tmp_path, *responses)
    run = replace(normalize(), repository_id=repository_id)
    result = collector.collect_action_metadata(reader, run, limits=Limits(per_page=1))
    assert result.jobs.state == state
    assert paths(runner)[1:-1] == ([f"{JOBS}?page=2&per_page=1"] if state == "complete" else [])
    assert result.artifacts.state == "complete"


@pytest.mark.parametrize("invalid", ["repository", "attempt", "fallback"])
def test_rejects_invalid_scope_before_any_request(tmp_path, invalid):
    run = normalize()
    if invalid == "repository":
        run = replace(run, workflow=workflow(repository="other-owner/example-repo"))
    if invalid == "attempt":
        run = replace(run, run_attempt=True)
    options = {"visibility": "public", "allow_public_fallback": True} if invalid == "fallback" else {}
    reader, runner = client(tmp_path, **options)
    with pytest.raises(ActionEvidenceError):
        collector.collect_action_metadata(reader, run)
    assert runner.calls == []


@pytest.mark.parametrize(
    "link",
    [
        next_link(path=ARTIFACTS),
        next_link(path=JOBS.replace("example-owner", "other-owner")),
        next_link(page=1),
        next_link(page=3),
        next_link(per_page=2),
        next_link() + ", " + next_link(),
        next_link().replace(ORIGIN, "https://invalid"),
        next_link().replace("&per_page=", "&filter=all&per_page="),
    ],
)
def test_rejects_out_of_scope_or_cyclic_next_links(tmp_path, link):
    reader, runner = client(tmp_path, listing("jobs", 1, job(1), link=link), listing("artifacts", 0))
    result = collector.collect_action_metadata(reader, normalize(), limits=Limits(per_page=1))
    assert result.jobs.state == "partial"
    assert [row.job_id for row in result.jobs.rows] == [1]
    assert result.jobs_source.stop_reason == "invalid-pagination"
    assert paths(runner) == [f"{JOBS}?page=1&per_page=1", f"{ARTIFACTS}?page=1&per_page=1"]


def test_native_reader_combines_link_fields_before_deciding_coverage(tmp_path):
    prev = f'<{ORIGIN}{JOBS}?page=1&per_page=1>; rel="prev"'
    body = json.dumps({"jobs": [job(1)], "total_count": 2})
    raw = f"HTTP/2.0 200 status\r\nLink: {next_link()}\r\nlink: {prev}\r\n\r\n{body}".encode()
    reader, runner = client(tmp_path, CommandResult(0, raw), listing("jobs", 2, job(2)), listing("artifacts", 0))
    result = collector.collect_action_metadata(reader, normalize(), limits=Limits(per_page=1))
    assert result.jobs.state == "complete"
    assert [row.job_id for row in result.jobs.rows] == [1, 2]
    assert paths(runner) == [
        f"{JOBS}?page=1&per_page=1",
        f"{JOBS}?page=2&per_page=1",
        f"{ARTIFACTS}?page=1&per_page=1",
    ]


@pytest.mark.parametrize("route", ["native", "relay"])
def test_oversized_link_is_not_treated_as_end_of_listing(tmp_path, route):
    link = next_link().replace("page=2", "page=" + "2" * 8192, 1)
    if route == "native":
        reader, runner = client(tmp_path, listing("jobs", 1, job(1), link=link), listing("artifacts", 0))
    else:
        jobs = relay(body={"jobs": [job(1)], "total_count": 1}, link=link)
        artifacts = relay(body={"artifacts": [], "total_count": 0})
        reader, runner = client(tmp_path, jobs, artifacts, visibility="public")
    result = collector.collect_action_metadata(reader, normalize(), limits=Limits(per_page=1))
    assert result.jobs.state == "partial"
    assert result.jobs_source.stop_reason == "invalid-pagination"
    assert [row.job_id for row in result.jobs.rows] == [1]
    assert result.artifacts.state == "complete"
    assert not runner.responses


@pytest.mark.parametrize(
    "limits, reason",
    [
        (Limits(max_requests=1, per_page=1), "request-budget"),
        (Limits(max_pages=1, per_page=1), "page-budget"),
        (Limits(max_objects=1, per_page=1), "object-budget"),
    ],
)
def test_collection_limits(tmp_path, limits, reason):
    reader, runner = client(tmp_path, listing("jobs", 2, job(1), link=next_link()), listing("artifacts", 0))
    result = collector.collect_action_metadata(reader, normalize(), limits=limits)
    assert result.jobs.state == "partial"
    assert result.jobs_source.stop_reason == reason
    assert [row.job_id for row in result.jobs.rows] == [1]
    assert len(runner.calls) == (2 if reason == "page-budget" else 1)
    assert result.artifacts.state == ("complete" if reason == "page-budget" else "unknown")


def test_caps_input_rows_and_filters_contradictory_rows(tmp_path):
    reader, runner = client(
        tmp_path,
        listing("jobs", 101, job(1, run_attempt=3), *(job(i) for i in range(2, 101)), link=next_link(per_page=100)),
        listing("artifacts", 0),
    )
    result = collector.collect_action_metadata(reader, normalize())
    assert result.jobs.state == "partial"
    assert result.jobs.truncated
    assert [row.job_id for row in result.jobs.rows] == list(range(2, 101))
    assert paths(runner) == [f"{JOBS}?page=1&per_page=100", f"{ARTIFACTS}?page=1&per_page=100"]


def test_preserves_denied_and_expired_outcomes(tmp_path):
    reader, _ = client(tmp_path, gh(403), gh(410))
    result = collector.collect_action_metadata(reader, normalize())
    assert result.jobs.state == "inaccessible"
    assert result.jobs_source.http_status == 403
    assert result.jobs_source.reader_state == "access-denied"
    assert result.artifacts.state == "expired"
    assert result.artifacts_source.http_status == 410


def test_first_page_rate_limit_is_not_an_access_denial(tmp_path):
    reader, _ = client(tmp_path, gh(403, x_ratelimit_remaining="0"), listing("artifacts", 0))
    result = collector.collect_action_metadata(reader, normalize())
    assert result.jobs.state == "unknown"
    assert result.jobs_source.http_status == 403
    assert result.jobs_source.reader_state == result.jobs_source.stop_reason == "rate-limited"


def test_retains_verified_rows_after_denial_on_later_page(tmp_path):
    reader, _ = client(tmp_path, listing("jobs", 2, job(1), link=next_link()), gh(404), listing("artifacts", 0))
    result = collector.collect_action_metadata(reader, normalize(), limits=Limits(per_page=1))
    assert result.jobs.state == "partial"
    assert [row.job_id for row in result.jobs.rows] == [1]
    assert result.jobs_source.http_status == 404
    assert result.jobs_source.reader_state == "unavailable"


def test_public_reads_preserve_relay_route_and_quota(tmp_path):
    reader, runner = client(tmp_path, relay(403), visibility="public", hourly_caps={"octopool": 1})
    result = collector.collect_action_metadata(reader, normalize())
    assert [call[0][0] for call in runner.calls] == ["octopool", "octopool"]
    assert all(call[1]["OCTOPOOL_NO_FALLBACK"] == "1" for call in runner.calls)
    assert result.jobs.state == "inaccessible"
    assert result.jobs_source.http_status == 403
    assert result.jobs_source.reader_state == "inconclusive"
    assert result.artifacts.state == "unknown"
    assert result.artifacts_source.reader_state == "budget-exhausted"
    assert result.artifacts_source.http_status is None
    assert reader.observation()["github_reads"]["requests"] == 1


@pytest.mark.parametrize(
    "second, reason",
    [
        (listing("jobs", 3, job(2)), "inconsistent-total"),
        (listing("jobs", 2, job(1)), None),
        (gh(body=b'{"jobs": [], "total_count": 0, "total_count": 2}'), "malformed-payload"),
        (gh(304), "inconclusive"),
    ],
)
def test_unverified_pages_never_complete_the_listing(tmp_path, second, reason):
    reader, _ = client(tmp_path, listing("jobs", 2, job(1), link=next_link()), second, listing("artifacts", 0))
    result = collector.collect_action_metadata(reader, normalize(), limits=Limits(per_page=1))
    assert result.jobs.state == "partial"
    assert result.jobs_source.stop_reason == reason
    assert result.jobs.rows[0].job_id == 1


def test_body_budget_never_projects_a_truncated_response(tmp_path):
    reader, runner = client(tmp_path, listing("jobs", 1, job(1)))
    result = collector.collect_action_metadata(reader, normalize(), limits=Limits(max_bytes=20))
    assert result.jobs.state == result.artifacts.state == "unknown"
    assert result.jobs.rows == ()
    assert result.jobs_source.stop_reason == "truncated-response"
    assert result.artifacts_source.stop_reason == "byte-budget"
    assert len(runner.calls) == 1


def test_truncated_relay_envelope_exhausts_shared_byte_budget(tmp_path):
    reader, runner = client(
        tmp_path,
        CommandResult(0, b"", truncated=True),
        relay(body={"artifacts": [], "total_count": 0}),
        visibility="public",
    )
    result = collector.collect_action_metadata(reader, normalize(), limits=Limits(max_bytes=100))
    assert result.jobs.state == result.artifacts.state == "unknown"
    assert result.jobs_source.reader_state == result.jobs_source.stop_reason == "inconclusive"
    assert result.artifacts_source.stop_reason == "byte-budget"
    assert sum(call[0][:2] == ["octopool", "request"] for call in runner.calls) == 1


# Workflow-definition evidence travels with the run metadata (#1602).

ACTION = "anthropics/claude-code-action"
PINNED = "c" * 40


def definition(path=".github/workflows/renamed-review.yml", **overrides):
    fields = {
        "repository": REPO,
        "path": path,
        "revision": REVISION,
        "observed_at": "2026-10-06T10:00:00Z",
        "source_status": "complete",
    }
    return discovery.WorkflowDefinition(**{**fields, **overrides})


def document(*steps, job_name="triage"):
    return {"on": {"pull_request": None}, "jobs": {job_name: {"runs-on": "ubuntu-latest", "steps": list(steps)}}}


def empty_reads():
    return listing("jobs", 0), listing("artifacts", 0)


def collect(tmp_path, document, *responses, path=".github/workflows/renamed-review.yml"):
    reader, runner = client(tmp_path, *(responses or empty_reads()))
    result = collector.collect_action_metadata(
        reader, normalize(), workflow_definition=definition(path), workflow_document=document
    )
    return result, runner


def test_renamed_workflow_and_step_are_found_by_action_reference(tmp_path):
    steps = ({"name": "Review this", "uses": f"{ACTION}@v1"},)
    result, runner = collect(tmp_path, document(*steps), listing("jobs", 1, job(1)), listing("artifacts", 0))
    found = result.workflow
    assert found.definition.path == ".github/workflows/renamed-review.yml"
    assert (found.definition.repository, found.definition.revision) == (REPO, REVISION)
    assert (found.scan_status, found.direct, found.triggers) == ("complete", "declared", ("pull_request",))
    assert [(item.job_index, item.step_index, item.ref_kind) for item in found.declarations] == [(1, 1, "symbolic")]
    assert [row.job_id for row in result.jobs.rows] == [1]
    assert paths(runner) == [f"{JOBS}?page=1&per_page=100", f"{ARTIFACTS}?page=1&per_page=100"]


def test_pinned_reference_reports_declared_auth_without_the_secret(tmp_path):
    step = {"uses": f"{ACTION}@{PINNED}", "with": {"anthropic_api_key": "${{ secrets.ANTHROPIC_API_KEY }}"}}
    result, _ = collect(tmp_path, document(step))
    [declaration] = result.workflow.declarations
    assert (declaration.ref_kind, declaration.auth_mode) == ("pinned-sha", "api-key")
    assert "secrets." not in repr(result) and "ANTHROPIC_API_KEY" not in repr(result)


def test_reusable_workflow_stays_unresolved(tmp_path):
    called = {"on": "pull_request", "jobs": {"review": {"uses": "example-owner/shared/.github/workflows/r.yml@v2"}}}
    result, runner = collect(tmp_path, called)
    assert result.workflow.scan_status == "partial"
    assert result.workflow.direct == "unknown"
    assert result.workflow.unresolved == ("reusable-workflow",)
    assert result.workflow.declarations == ()
    # The called definition is never fetched; only the two metadata listings are read.
    assert paths(runner) == [f"{JOBS}?page=1&per_page=100", f"{ARTIFACTS}?page=1&per_page=100"]


def test_claude_named_ci_job_is_not_the_claude_action(tmp_path):
    steps = ({"name": "Claude Code Review", "run": f"echo {ACTION}@v1"}, {"uses": "actions/checkout@v4"})
    named = job(1, name="Claude Code Review")
    result, _ = collect(
        tmp_path,
        document(*steps, job_name="claude-code-review"),
        listing("jobs", 1, named),
        listing("artifacts", 0),
        path=".github/workflows/claude.yml",
    )
    assert result.workflow.direct == "unknown"
    assert result.workflow.declarations == ()
    assert result.workflow.unresolved == ("remote-action",)
    assert [row.job_id for row in result.jobs.rows] == [1]


def test_claude_named_run_only_job_is_absent_in_complete_scope(tmp_path):
    steps = ({"name": "Claude review", "run": "npm test -- --grep claude"},)
    result, _ = collect(tmp_path, document(*steps, job_name="claude"), path=".github/workflows/claude-review.yml")
    assert (result.workflow.scan_status, result.workflow.direct) == ("complete", "absent-in-complete-scope")
    assert result.workflow.declarations == ()


@pytest.mark.parametrize(
    "status, state, reader_state",
    [(403, "inaccessible", "access-denied"), (404, "inaccessible", "unavailable"), (429, "unknown", "rate-limited")],
)
def test_reader_failures_keep_declaration_evidence(tmp_path, status, state, reader_state):
    doc = document({"uses": f"{ACTION}@{PINNED}"})
    result, runner = collect(tmp_path, doc, gh(status), gh(status))
    assert result.workflow == discovery.classify_workflow(doc, definition=definition())
    assert result.workflow.direct == "declared"
    assert result.jobs.rows == result.artifacts.rows == ()
    assert result.jobs.state == state
    assert result.jobs_source.http_status == status
    assert result.jobs_source.reader_state == reader_state
    assert len(runner.calls) == 2


@pytest.mark.parametrize(
    "changes",
    [{"revision": "d" * 40}, {"repository": "other-owner/example-repo"}],
)
def test_definition_must_match_the_confirmed_run_before_any_request(tmp_path, changes):
    reader, runner = client(tmp_path)
    with pytest.raises(ActionEvidenceError):
        collector.collect_action_metadata(
            reader, normalize(), workflow_definition=definition(**changes), workflow_document=document()
        )
    with pytest.raises(ActionEvidenceError):
        collector.collect_action_metadata(reader, normalize(), workflow_document=document())
    assert runner.calls == []


def test_without_a_definition_the_collection_carries_no_workflow_evidence(tmp_path):
    reader, _ = client(tmp_path, *empty_reads())
    assert collector.collect_action_metadata(reader, normalize()).workflow is None


def test_collection_with_workflow_only_reads_and_never_writes_or_reads_secrets(tmp_path, monkeypatch):
    import builtins
    import os
    import subprocess

    def forbidden(*args, **kwargs):
        pytest.fail("collection attempted a credential, file or process read")

    monkeypatch.setattr(builtins, "open", forbidden)
    monkeypatch.setattr(os, "getenv", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    step = {"uses": f"{ACTION}@v1", "with": {"claude_code_oauth_token": "${{ secrets.CLAUDE_CODE_OAUTH_TOKEN }}"}}
    result, runner = collect(tmp_path, document(step), listing("jobs", 1, job(1)), listing("artifacts", 0))
    assert result.workflow.declarations[0].auth_mode == "oauth-token"
    for argv, env, _, _ in runner.calls:
        assert argv[argv.index("--method") + 1] == "GET"
        assert not {"-f", "-F", "--field", "--raw-field", "--input"} & set(argv)
        assert "CLAUDE_CODE_OAUTH_TOKEN" not in env
    assert all(
        not any(word in path for word in ("dispatches", "rerun", "cancel", "comments", "secrets"))
        for path in paths(runner)
    )
