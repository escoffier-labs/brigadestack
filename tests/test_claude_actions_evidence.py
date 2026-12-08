"""Offline contracts for explicitly confirmed Claude Action run evidence."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from dataclasses import asdict
from typing import Any

import pytest

from brigade import claude_actions_evidence as actions


REPO = "example-owner/example-repo"
HEAD = "a" * 40
REVISION = "b" * 40
OBSERVED = "2026-10-06T10:00:00Z"


def workflow(**overrides: Any) -> actions.ConfirmedWorkflow:
    return actions.ConfirmedWorkflow(**{"repository": REPO, "workflow_id": 23, "revision": REVISION, **overrides})


def run(**overrides: Any) -> dict[str, Any]:
    return {
        "id": 101,
        "run_attempt": 2,
        "workflow_id": 23,
        "repository": {"full_name": REPO},
        "event": "pull_request",
        "head_branch": "feature/example",
        "head_sha": HEAD,
        "status": "completed",
        "conclusion": "success",
        "html_url": f"https://github.com/{REPO}/actions/runs/101/attempts/2",
        "url": f"https://api.github.com/repos/{REPO}/actions/runs/101",
        "created_at": "2026-10-06T09:00:00Z",
        "run_started_at": "2026-10-06T09:01:00Z",
        "updated_at": "2026-10-06T09:03:00Z",
        "pull_requests": [{"number": 7, "head": {"sha": HEAD}, "base": {"sha": REVISION}}],
        **overrides,
    }


def normalize(**overrides: Any) -> actions.ActionRunEvidence:
    return actions.normalize_run(run(**overrides), workflow=workflow(), observed_at=OBSERVED, current_head_sha=HEAD)


def test_confirmed_run_preserves_attempt_provenance_without_review_claims():
    evidence = actions.normalize_run(
        run(), workflow=workflow(), observed_at=OBSERVED, current_head_sha=HEAD, runner_kind="github-hosted"
    )
    assert evidence.identity == (REPO, 101, 2)
    assert evidence.workflow == workflow()
    assert evidence.event == "pull_request"
    assert evidence.branch == "feature/example"
    assert evidence.head_sha == HEAD
    assert evidence.head_relation == "current-head"
    assert (evidence.status, evidence.conclusion) == ("completed", "success")
    assert evidence.provider == "github-actions"
    assert evidence.runner_kind == "github-hosted"
    assert evidence.observed_at == OBSERVED
    assert evidence.created_at == "2026-10-06T09:00:00Z"
    assert evidence.started_at == "2026-10-06T09:01:00Z"
    assert evidence.updated_at == "2026-10-06T09:03:00Z"
    assert evidence.html_url == f"https://github.com/{REPO}/actions/runs/101/attempts/2"
    assert evidence.api_url == f"https://api.github.com/repos/{REPO}/actions/runs/101"
    assert evidence.pull_requests[0].number == 7
    assert evidence.pull_requests[0].head_sha == HEAD
    assert evidence.pull_requests[0].base_sha == REVISION
    assert evidence.pull_requests[0].url == f"https://github.com/{REPO}/pull/7"
    assert evidence.review_state == "unknown"
    assert evidence.findings_state == "unknown"
    assert evidence.merge_readiness == "unknown"
    assert evidence.local_node_id is None


@pytest.mark.parametrize(
    ("status", "conclusion", "expected_status", "expected_conclusion"),
    [
        ("queued", None, "queued", "unknown"),
        ("in_progress", None, "in_progress", "unknown"),
        ("requested", None, "requested", "unknown"),
        ("waiting", None, "waiting", "unknown"),
        ("pending", None, "pending", "unknown"),
        ("completed", "failure", "completed", "failure"),
        ("completed", "cancelled", "completed", "cancelled"),
        ("completed", "skipped", "completed", "skipped"),
        ("completed", "timed_out", "completed", "timed_out"),
        ("completed", "neutral", "completed", "neutral"),
        ("completed", "action_required", "completed", "action_required"),
        ("completed", "stale", "completed", "stale"),
        ("completed", None, "completed", "unknown"),
        ("completed", "made-up", "completed", "unknown"),
        ("cancelled", "success", "unknown", "unknown"),
        (None, "success", "unknown", "unknown"),
        ("queued", "success", "queued", "unknown"),
        ("in_progress", "failure", "in_progress", "unknown"),
        ({}, [], "unknown", "unknown"),
    ],
)
def test_lifecycle_and_outcome_never_infer_each_other(status, conclusion, expected_status, expected_conclusion):
    evidence = normalize(status=status, conclusion=conclusion)
    assert (evidence.status, evidence.conclusion) == (expected_status, expected_conclusion)
    assert evidence.review_state == evidence.findings_state == evidence.merge_readiness == "unknown"


def test_refresh_identity_is_stable_and_reruns_and_repositories_are_distinct():
    first = normalize(run_attempt=1)
    assert normalize(run_attempt=1) == first
    assert normalize().identity != first.identity
    other_repo = "example-owner/another-example"
    other = actions.normalize_run(
        run(repository={"full_name": other_repo}), workflow=workflow(repository=other_repo), observed_at=OBSERVED
    )
    assert other.identity != first.identity


def test_stale_run_never_becomes_current_from_pr_association_or_success():
    old = normalize(head_sha="c" * 40)
    assert old.head_relation == "stale-head"
    assert old.pull_requests[0].head_sha == HEAD
    assert old.conclusion == "success"
    assert old.review_state == "unknown"
    assert actions.normalize_run(run(), workflow=workflow(), observed_at=OBSERVED).head_relation == "unknown"
    assert normalize(head_sha=None).head_relation == "unknown"
    assert (
        actions.normalize_run(
            run(), workflow=workflow(), observed_at=OBSERVED, current_head_sha="invalid"
        ).head_relation
        == "unknown"
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"workflow_id": 24, "name": "Claude Code Review"},
        {"workflow_id": None, "name": "Claude Code Review"},
        {"workflow_id": True},
        {"repository": {"full_name": "other-owner/example-repo"}},
        {"repository": {}},
        {"id": None},
        {"id": True},
        {"id": 0},
        {"id": "101"},
        {"run_attempt": None},
        {"run_attempt": False},
        {"run_attempt": -1},
        {"run_attempt": 1 << 64},
    ],
)
def test_wrong_or_missing_identity_is_rejected_without_name_inference(changes):
    with pytest.raises(actions.ActionEvidenceError):
        normalize(**changes)


@pytest.mark.parametrize(
    "changes",
    [
        {"repository": "../example-repo"},
        {"repository": "owner/repo/extra"},
        {"repository": "owner/repo?token=secret"},
        {"workflow_id": False},
        {"revision": "main"},
        {"revision": None},
    ],
)
def test_confirmation_requires_bounded_exact_workflow_identity(changes):
    with pytest.raises(actions.ActionEvidenceError):
        workflow(**changes)


def test_canonical_repository_and_sha_casing_do_not_split_identity():
    evidence = actions.normalize_run(
        run(repository={"full_name": REPO.upper()}, head_sha=HEAD.upper()),
        workflow=workflow(repository=REPO.upper(), revision=REVISION.upper()),
        observed_at=OBSERVED,
        current_head_sha=HEAD,
    )
    assert evidence.identity == (REPO, 101, 2)
    assert evidence.workflow.revision == REVISION
    assert evidence.head_sha == HEAD
    assert evidence.head_relation == "current-head"


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/example-owner/example-repo/actions/runs/101",
        "https://github.com.evil.example/example-owner/example-repo/actions/runs/101",
        "https://user:secret@github.com/example-owner/example-repo/actions/runs/101",  # content-guard: allow email
        "https://github.com:443/example-owner/example-repo/actions/runs/101",
        f"https://github.com/{REPO}/actions/runs/102",
        f"https://github.com/{REPO}/actions/runs/101/attempts/1",
        f"https://github.com/{REPO}/actions/runs/101?token=secret",
        f"https://github.com/{REPO}/actions/runs/101#secret",
        f"https://github.com/{REPO}/actions/runs/101/logs",
        f"https://github.com/{REPO}/actions/runs/%31%30%31",
        f"https://github.com/{REPO}/actions/runs/101\n",
        101,
    ],
)
def test_untrusted_run_links_are_dropped(url):
    assert normalize(html_url=url).html_url is None
    assert normalize(url=url).api_url is None


def test_valid_links_match_exact_repository_run_attempt_and_read_only_route():
    assert normalize(html_url=f"https://github.com/{REPO}/actions/runs/101").html_url is not None
    api = f"https://api.github.com/repos/{REPO}/actions/runs/101/attempts/2"
    assert normalize(url=api).api_url == api
    assert normalize(url=f"https://api.github.com/repos/{REPO}/actions/runs/101/rerun").api_url is None
    assert normalize(html_url="https://github.com/another-owner/example-repo/actions/runs/101").html_url is None


def test_provider_times_validate_and_normalize_utc_without_fabricating_completion():
    evidence = normalize(
        created_at="2026-10-06T11:00:00+02:00", updated_at="not-a-time", run_started_at="2026-10-06T09:01:00"
    )
    assert evidence.created_at == "2026-10-06T09:00:00Z"
    assert evidence.updated_at is None
    assert evidence.started_at is None
    assert normalize(status=None, updated_at=OBSERVED).status == "unknown"
    for bad in (None, "", "2026-10-06", "invalid", "2026-10-06T09:00:00", "x" * 100):
        with pytest.raises(actions.ActionEvidenceError):
            actions.normalize_run(run(), workflow=workflow(), observed_at=bad)


def test_pr_associations_are_bounded_deduplicated_and_distinguish_missing_from_empty():
    rows = [{"number": n, "head": {"sha": HEAD}} for n in range(1, 40)]
    evidence = normalize(pull_requests=rows)
    assert len(evidence.pull_requests) == 20
    assert evidence.pull_requests_truncated is True
    assert evidence.pull_requests_state == "partial"
    assert normalize(pull_requests=[]).pull_requests_state == "complete"
    assert normalize(pull_requests=None).pull_requests_state == "unknown"
    assert normalize(pull_requests="not a list").pull_requests_state == "unknown"
    partial = normalize(pull_requests=[{}, {"number": True}, rows[0], rows[0]])
    assert [p.number for p in partial.pull_requests] == [1]
    assert partial.pull_requests_state == "partial"


@pytest.mark.parametrize("offset", ["+00:60", "-00:99", "+12:75", "+99:00"])
def test_invalid_offset_is_unknown_for_provider_and_rejected_for_caller(offset):
    invalid = "2026-10-06T10:00:00" + offset
    evidence = normalize(created_at=invalid, updated_at=invalid, run_started_at=invalid)
    assert evidence.created_at is None
    assert evidence.updated_at is None
    assert evidence.started_at is None
    with pytest.raises(actions.ActionEvidenceError):
        actions.normalize_run(run(), workflow=workflow(), observed_at=invalid)


def test_arbitrary_payloads_and_unbounded_fields_are_not_echoed_or_included_in_errors():
    payload = run(
        name="Claude " + "x" * 5000,
        display_title="secret transcript",
        actor={"login": "private-user"},
        head_commit={"message": "private prompt"},
        logs_url="secret log location",
        event="x" * 100,
        head_branch="x" * 300,
        head_sha="x" * 500,
    )
    evidence = actions.normalize_run(payload, workflow=workflow(), observed_at=OBSERVED)
    assert evidence.event is evidence.branch is evidence.head_sha is None
    assert evidence.runner_kind == "unknown"
    assert "secret" not in repr(asdict(evidence))
    assert "private" not in repr(asdict(evidence))
    with pytest.raises(actions.ActionEvidenceError) as exc:
        actions.normalize_run({"id": "secret"}, workflow=workflow(), observed_at=OBSERVED)
    assert "secret" not in str(exc.value)
    assert normalize(head_branch="example\nbranch").branch is None


def test_offline_normalization_never_reads_files_credentials_or_executes_work(monkeypatch):
    import builtins
    import os
    import socket
    import subprocess

    def forbidden(*args, **kwargs):
        pytest.fail("normalization attempted external IO")

    monkeypatch.setattr(builtins, "open", forbidden)
    monkeypatch.setattr(os, "getenv", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    assert normalize().identity == (REPO, 101, 2)


@pytest.fixture
def history_db(tmp_path):
    with closing(sqlite3.connect(tmp_path / "actions.sqlite3")) as conn:
        actions.ensure_run_history_schema(conn)
        yield conn


def store(conn, *, observed_at=OBSERVED, **overrides):
    actions.store_run_observation(conn, run(**overrides), workflow=workflow(), observed_at=observed_at)


def history(conn, *, head=HEAD, pr=7, limit=50):
    return actions.load_run_history(conn, repository=REPO.upper(), current_head_sha=head, pull_request=pr, limit=limit)


def test_run_history_reopens_and_replays_idempotently(tmp_path):
    path = tmp_path / "actions.sqlite3"
    with closing(sqlite3.connect(path)) as conn:
        actions.ensure_run_history_schema(conn)
        store(conn)
        conn.commit()

    with closing(sqlite3.connect(path)) as conn:
        conn.row_factory = sqlite3.Row
        actions.ensure_run_history_schema(conn)
        changed = conn.total_changes
        store(conn)
        assert conn.total_changes == changed
        result = history(conn)
        assert result.recent == result.current == (normalize(),)
        assert result.current[0].conclusion == "success"
        assert result.current[0].review_state == result.current[0].findings_state == "unknown"
        assert result.current[0].merge_readiness == "unknown"


def test_run_history_keeps_rerun_attempts_and_updates_in_observation_order(history_db):
    store(history_db, run_attempt=1, conclusion="failure")
    store(history_db, status="in_progress")
    store(history_db, observed_at="2026-10-06T10:00:00.000001Z")
    store(history_db, observed_at=OBSERVED, status="queued")
    assert [(row.run_attempt, row.status, row.conclusion) for row in history(history_db).current] == [
        (2, "completed", "success"),
        (1, "completed", "failure"),
    ]


def test_run_history_late_old_head_cannot_replace_or_qualify_as_current(history_db):
    old_head = "c" * 40
    store(history_db)
    store(history_db, id=100, head_sha=old_head, observed_at="2026-10-06T11:00:00Z")
    store(history_db, head_sha=old_head, observed_at="2026-10-06T12:00:00Z")
    result = history(history_db)
    assert [(row.run_id, row.head_sha, row.head_relation) for row in result.recent] == [
        (100, old_head, "stale-head"),
        (101, HEAD, "current-head"),
    ]
    assert [row.run_id for row in result.current] == [101]
    assert [row.run_id for row in history(history_db, limit=1).current] == [101]
    assert history(history_db, head=old_head).current == ()


def test_run_history_keeps_known_attempt_provenance(history_db):
    store(history_db, head_sha=None, status="in_progress")
    store(history_db, observed_at="2026-10-06T11:00:00Z")
    store(history_db, head_sha=None, observed_at="2026-10-06T12:00:00Z")
    actions.store_run_observation(
        history_db,
        run(status="queued"),
        workflow=workflow(revision="c" * 40),
        observed_at="2026-10-06T13:00:00Z",
    )
    (row,) = history(history_db).current
    assert (row.observed_at, row.head_sha, row.status, row.workflow.revision) == (
        "2026-10-06T11:00:00Z",
        HEAD,
        "completed",
        REVISION,
    )


@pytest.mark.parametrize(
    "overrides",
    [
        {"head_sha": None},
        {"pull_requests": None},
        {"pull_requests": []},
        {"pull_requests": [{"number": 7}]},
        {"pull_requests": [{"number": 8, "head": {"sha": HEAD}}]},
        {"pull_requests": [{"number": 7, "head": {"sha": REVISION}}]},
        {"pull_requests": [{"number": 7, "head": {"sha": HEAD}}, {"number": 7, "head": {"sha": REVISION}}]},
    ],
)
def test_run_history_missing_or_contradictory_facts_stay_out_of_current(history_db, overrides):
    store(history_db, **overrides)
    result = history(history_db)
    assert len(result.recent) == 1
    assert result.current == ()


@pytest.mark.parametrize(
    ("base_repo", "matches"),
    [
        ({"id": 42, "url": f"https://api.github.com/repos/{REPO.upper()}"}, True),
        ({"full_name": REPO}, True),
        ({"id": 42, "url": "https://api.github.com/repos/other/example-repo"}, False),
        ({"full_name": "other/example-repo"}, False),
        ({"id": 43, "full_name": REPO}, False),
        ({"name": REPO.split("/")[1]}, False),
        (None, False),
    ],
)
def test_run_history_checks_supplied_base_repository_identity(history_db, base_repo, matches):
    store(
        history_db,
        repository={"id": 42, "full_name": REPO},
        pull_requests=[{"number": 7, "head": {"sha": HEAD}, "base": {"sha": REVISION, "repo": base_repo}}],
    )
    result = history(history_db)
    (row,) = result.recent
    if matches:
        assert result.current == (row,)
        assert row.pull_requests[0].url == f"https://github.com/{REPO}/pull/7"
    else:
        assert result.current == row.pull_requests == ()
        assert row.pull_requests_state == "partial"


def test_run_history_uses_explicit_pr_and_head_at_read_time(history_db):
    store(history_db)
    assert history(history_db, pr=8).current == ()
    assert history(history_db, pr=None).current == ()
    without_head = history(history_db, head=None)
    assert without_head.current == ()
    assert without_head.recent[0].head_relation == "unknown"
    changed_head = history(history_db, head=REVISION)
    assert changed_head.current == ()
    assert changed_head.recent[0].head_relation == "stale-head"


def test_run_history_respects_caller_transaction_and_connection(history_db):
    history_db.execute("BEGIN")
    history_db.execute("CREATE TABLE other_work (value TEXT)")
    actions.ensure_run_history_schema(history_db)
    store(history_db)
    assert len(history(history_db).recent) == 1
    history_db.rollback()
    assert history(history_db).recent == ()
    assert history_db.execute("SELECT name FROM sqlite_master WHERE name='other_work'").fetchone() is None


def test_run_history_bounds_normalized_records_and_reads(history_db):
    prs = [{"number": n, "head": {"sha": HEAD}} for n in range(1, 40)]
    for run_id in range(101, 104):
        store(history_db, id=run_id, pull_requests=prs, head_branch="x" * 300, logs_url="discarded")
    result = history(history_db, limit=2)
    assert [row.run_id for row in result.recent] == [103, 102]
    assert result.current == ()
    assert all(row.pull_requests_truncated and len(row.pull_requests) == 20 for row in result.recent)
    assert all(row.branch is None and row.html_url is None for row in result.recent)
    assert "discarded" not in "\n".join(history_db.iterdump())
    for run_id in range(104, 107):
        store(history_db, id=run_id)
    assert [row.run_id for row in history(history_db, limit=2).current] == [106, 105]
    for bad in (-1, 0, True, 101):
        with pytest.raises(actions.ActionEvidenceError):
            history(history_db, limit=bad)


RUN_API = f"https://api.github.com/repos/{REPO}/actions/runs/101"
JOB_ENDPOINT = f"{RUN_API}/attempts/2/jobs"
ARTIFACT_ENDPOINT = f"{RUN_API}/artifacts"


def job_row(**overrides):
    return {
        "id": 31,
        "run_id": 101,
        "run_url": RUN_API,
        "head_sha": HEAD,
        "url": f"https://api.github.com/repos/{REPO}/actions/jobs/31",
        "html_url": f"https://github.com/{REPO}/runs/101/jobs/31",
        "name": "build",
        "status": "completed",
        "conclusion": "success",
        "started_at": OBSERVED,
        "completed_at": OBSERVED,
        "steps": [{"name": "Private step"}],
        "runner_name": "Private runner",
        **overrides,
    }


def artifact_row(**overrides):
    return {
        "id": 41,
        "name": "build-result",
        "size_in_bytes": 0,
        "url": f"https://api.github.com/repos/{REPO}/actions/artifacts/41",
        "archive_download_url": f"https://api.github.com/repos/{REPO}/actions/artifacts/41/zip",
        "expired": False,
        "created_at": OBSERVED,
        "expires_at": "2026-10-07T10:00:00Z",
        "updated_at": OBSERVED,
        "digest": "sha256:" + "c" * 64,
        "workflow_run": {"id": 101, "repository_id": 51, "head_repository_id": 52, "head_sha": HEAD},
        **overrides,
    }


def metadata_page(kind, rows, *, endpoint=None, total=None, complete=True, http_status=200, evidence=None):
    project = actions.normalize_jobs if kind == "jobs" else actions.normalize_artifacts
    return project(
        evidence if evidence is not None else normalize(repository={"full_name": REPO, "id": 51}),
        {"total_count": len(rows) if total is None else total, kind: rows},
        endpoint=endpoint if endpoint is not None else {"jobs": JOB_ENDPOINT, "artifacts": ARTIFACT_ENDPOINT}[kind],
        http_status=http_status,
        complete=complete,
    )


def test_jobs_use_attempt_endpoint_and_allowlisted_execution_fields():
    page = metadata_page("jobs", [job_row()])
    assert (page.state, page.truncated) == ("complete", False)
    assert asdict(page.rows[0]) == {
        "repository": REPO,
        "run_id": 101,
        "run_attempt": 2,
        "job_id": 31,
        "head_sha": HEAD,
        "name": "build",
        "status": "completed",
        "conclusion": "success",
        "started_at": OBSERVED,
        "completed_at": OBSERVED,
        "api_url": f"https://api.github.com/repos/{REPO}/actions/jobs/31",
        "html_url": f"https://github.com/{REPO}/runs/101/jobs/31",
    }
    rerun = metadata_page(
        "jobs",
        [job_row(id=32, url=None, html_url=None)],
        endpoint=f"{RUN_API}/attempts/1/jobs",
        evidence=normalize(run_attempt=1),
    )
    assert rerun.rows[0].run_attempt == 1
    assert rerun.rows[0].job_id == 32


@pytest.mark.parametrize(
    "endpoint",
    ["", f"{RUN_API}/jobs", f"{RUN_API}/attempts/1/jobs", JOB_ENDPOINT.replace(REPO, "other-owner/example-repo")],
)
def test_missing_or_mismatched_job_endpoint_cannot_pin_attempt(endpoint):
    page = metadata_page("jobs", [job_row(run_attempt=2)], endpoint=endpoint)
    assert (page.state, page.rows) == ("unknown", ())


@pytest.mark.parametrize(
    "overrides",
    [
        {"run_id": 102},
        {"run_id": None},
        {"run_attempt": 1},
        {"head_sha": REVISION},
        {"run_url": RUN_API.replace(REPO, "other-owner/example-repo")},
        {"url": "https://api.github.com/repos/other-owner/example-repo/actions/jobs/31"},
        {"url": f"https://api.github.com/repos/{REPO}/Actions/jobs/32"},
        {"html_url": f"https://github.com/{REPO}/actions/runs/101/attempts/1/job/31"},
        {"html_url": f"https://github.com/{REPO}/Actions/runs/101/attempts/1/job/31"},
        {"html_url": f"https://github.com/{REPO}/runs/102/jobs/31"},
    ],
)
def test_conflicting_job_provenance_drops_row(overrides):
    page = metadata_page("jobs", [job_row(**overrides)])
    assert (page.state, page.rows) == ("partial", ())


def test_matching_mixed_case_job_links_preserve_attempt_evidence():
    html_url = f"https://github.com/{REPO}/actions/runs/101/attempts/2/job/31"
    api_url = f"https://api.github.com/repos/{REPO}/actions/jobs/31"
    page = metadata_page(
        "jobs",
        [job_row(url=api_url.replace("/actions/", "/Actions/"), html_url=html_url.replace("/actions/", "/Actions/"))],
    )
    assert page.state == "complete"
    assert (page.rows[0].api_url, page.rows[0].html_url) == (api_url, html_url)


def test_unproven_job_head_and_invalid_optional_metadata_stay_unknown():
    page = metadata_page(
        "jobs",
        [
            job_row(
                head_sha=None,
                status="in_progress",
                conclusion="success",
                name="bad\nname",
                url=f"https://api.github.com/repos/{REPO}/actions/jobs/31/logs",
                html_url=f"https://github.com/{REPO}/runs/101/jobs/31?extra=1",
            )
        ],
    )
    row = page.rows[0]
    assert row.status == "in_progress"
    assert row.conclusion == "unknown"
    assert row.head_sha is row.name is row.api_url is row.html_url is None


def test_artifact_metadata_stays_run_scoped_across_attempts():
    row = artifact_row(expired=True, run_attempt=2)
    first = metadata_page("artifacts", [row], evidence=normalize(run_attempt=1))
    second = metadata_page("artifacts", [row])
    assert first == second
    assert asdict(second.rows[0]) == {
        "repository": REPO,
        "run_id": 101,
        "artifact_id": 41,
        "head_sha": HEAD,
        "name": "build-result",
        "size_in_bytes": 0,
        "availability": "expired",
        "created_at": OBSERVED,
        "expires_at": "2026-10-07T10:00:00Z",
        "updated_at": OBSERVED,
        "digest": "sha256:" + "c" * 64,
        "api_url": f"https://api.github.com/repos/{REPO}/actions/artifacts/41",
    }


@pytest.mark.parametrize("changes", [{"id": 102}, {"repository_id": 53}, {"head_sha": REVISION}])
def test_conflicting_nested_artifact_provenance_drops_row(changes):
    row = artifact_row()
    row["workflow_run"].update(changes)
    page = metadata_page("artifacts", [row])
    assert (page.state, page.rows) == ("partial", ())


def test_artifact_missing_nested_provenance_stays_run_scoped_and_expiry_unknown():
    page = metadata_page("artifacts", [artifact_row(workflow_run=None, expired="false", size_in_bytes=True)])
    assert (page.rows[0].head_sha, page.rows[0].availability, page.rows[0].size_in_bytes) == (None, "unknown", None)


@pytest.mark.parametrize(
    ("status", "state"),
    [(401, "inaccessible"), (403, "inaccessible"), (404, "inaccessible"), (410, "expired"), (429, "unknown")],
)
def test_unavailable_artifact_response_preserves_state_without_rows(status, state):
    page = metadata_page("artifacts", [artifact_row()], http_status=status)
    assert (page.state, page.rows) == (state, ())


@pytest.mark.parametrize(("kind", "fixture"), [("jobs", job_row), ("artifacts", artifact_row)])
def test_metadata_rejects_false_completeness_and_bounds_rows(kind, fixture):
    assert metadata_page(kind, [fixture()], complete=False).state == "partial"
    assert metadata_page(kind, [fixture()], total=101).state == "partial"
    assert metadata_page(kind, [fixture(), fixture()]).state == "partial"
    assert metadata_page(kind, []).state == "complete"
    assert metadata_page(kind, None, total=1).state == "unknown"

    rows = [fixture(id=i, url=None, html_url=None) for i in range(1, 102)]
    page = metadata_page(kind, rows)
    assert (page.state, len(page.rows), page.truncated) == ("partial", 100, True)


def test_artifact_listing_requires_matching_run_endpoint():
    page = metadata_page("artifacts", [artifact_row()], endpoint=ARTIFACT_ENDPOINT.replace("/101/", "/102/"))
    assert (page.state, page.rows) == ("unknown", ())


def test_artifact_repository_provenance_survives_run_history_refresh(history_db):
    store(history_db)
    # Simulate a snapshot written before repository_id was recorded.
    history_db.execute("UPDATE claude_action_runs SET payload = json_remove(payload, '$.repository_id')")
    assert history(history_db).recent[0].repository_id is None
    store(history_db, observed_at="2026-10-06T11:00:00Z", repository={"full_name": REPO, "id": 51})
    store(history_db, observed_at="2026-10-06T12:00:00Z", repository={"full_name": REPO, "id": 53})
    store(history_db, observed_at="2026-10-06T13:00:00Z")
    evidence = history(history_db).recent[0]
    assert evidence.repository_id == 51
    assert metadata_page("artifacts", [artifact_row()], evidence=evidence).state == "complete"
    foreign = artifact_row()
    foreign["workflow_run"]["repository_id"] = 53
    assert metadata_page("artifacts", [foreign], evidence=evidence).rows == ()


def test_artifact_with_untrusted_metadata_url_omits_link():
    page = metadata_page(
        "artifacts",
        [
            artifact_row(
                url=f"https://api.github.com/repos/{REPO}/actions/artifacts/41/zip",
                expired=False,
            )
        ],
    )
    assert page.rows[0].api_url is None
    assert page.rows[0].availability == "available"


def test_artifact_with_conflicting_mixed_case_metadata_link_drops_row():
    page = metadata_page("artifacts", [artifact_row(url=f"https://api.github.com/repos/{REPO}/Actions/artifacts/42")])
    assert (page.state, page.rows) == ("partial", ())
