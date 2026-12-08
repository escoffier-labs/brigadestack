"""Fixtures for the one-pass stuck-work checker."""

import json
import runpy
import sqlite3
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check_stuck_work.py"
REPO = "escoffier-labs/brigadestack"
HEAD = "a" * 40
BEFORE = "2026-01-01T12:00:00Z"
NOW = "2026-01-01T13:00:00Z"


def check(name="workflow-guard", *, run=10, attempt=1, job=20, conclusion="SUCCESS", pr_number=1):
    guard = name == "workflow-guard"
    return {
        "id": f"check-{job}",
        "name": name,
        "status": "COMPLETED" if conclusion else "QUEUED",
        "conclusion": conclusion,
        "startedAt": BEFORE if conclusion else None,
        "completedAt": BEFORE if conclusion else None,
        "detailsUrl": f"https://github.com/{REPO}/actions/runs/{run}/job/{job}?pr={pr_number}",
        "checkSuite": {
            "status": "COMPLETED" if conclusion else "QUEUED",
            "workflowRun": {
                "url": f"https://github.com/{REPO}/actions/runs/{run}",
                "runNumber": run,
                "runAttempt": attempt,
                "event": "pull_request_target" if guard else "pull_request",
                "file": {"path": ".github/workflows/workflow-guard.yml" if guard else ".github/workflows/ci.yml"},
                "workflow": {"name": "Workflow guard" if guard else "ci"},
                "updatedAt": BEFORE,
            },
        },
    }


def pr(number=1, *, guard=None, head=HEAD, **fields):
    checks = [
        check("ci-gate", run=30, job=40, pr_number=number),
        *(guard if guard is not None else [check(pr_number=number)]),
    ]
    return {
        "id": f"pr-{number}",
        "number": number,
        "url": f"https://github.com/{REPO}/pull/{number}",
        "state": "OPEN",
        "baseRefName": "main",
        "headRefOid": head,
        "headRepository": {"nameWithOwner": REPO},
        "authorAssociation": "MEMBER",
        "isDraft": False,
        "isCrossRepository": False,
        "isInMergeQueue": False,
        "isMergeQueueEnabled": True,
        "mergeable": "MERGEABLE",
        "mergeStateStatus": "CLEAN",
        "reviewDecision": None,
        "mergeQueueEntry": None,
        "autoMergeRequest": {"enabledAt": BEFORE, "mergeMethod": "SQUASH"},
        "updatedAt": BEFORE,
        "commits": {
            "nodes": [
                {
                    "commit": {
                        "oid": head,
                        "statusCheckRollup": {
                            "state": "SUCCESS",
                            "contexts": {"pageInfo": {"hasNextPage": False}, "nodes": checks},
                        },
                    }
                }
            ]
        },
        **fields,
    }


def merge_queue(*entries, more=False):
    return {
        "configuration": {"mergeMethod": "SQUASH"},
        "entries": {"pageInfo": {"hasNextPage": more}, "nodes": list(entries)},
    }


def queue_entry(number, *, head=HEAD, base="main", **fields):
    return {
        "state": "AWAITING_CHECKS",
        "enqueuedAt": BEFORE,
        "headCommit": {"oid": head},
        "pullRequest": {"id": f"pr-{number}", "number": number, "baseRefName": base, "headRefOid": head},
        **fields,
    }


def thread(thread_id="conductor", **fields):
    return {
        "threadId": thread_id,
        "status": "completed",
        "activeRunId": None,
        "latestRunId": "run",
        "settled": False,
        "archived": False,
        "blockedOnThreadWait": False,
        "pendingRequestCount": 0,
        "pendingBackgroundTasks": [],
        "openPullRequestCount": 0,
        "pullRequests": [],
        **fields,
    }


def db_insert(path, rows):
    with sqlite3.connect(path) as conn:
        conn.executemany("INSERT OR REPLACE INTO scheduled_tasks VALUES (?,?,?,?,?,?,?,?)", rows)


@pytest.fixture
def invoke(tmp_path, monkeypatch, capsys):
    states = tmp_path / "checker.sqlite"
    t3_db = tmp_path / "t3.sqlite"
    with sqlite3.connect(t3_db) as conn:
        conn.execute(
            "CREATE TABLE scheduled_tasks (task_id TEXT PRIMARY KEY, thread_id TEXT, enabled INTEGER, "
            "schedule_json TEXT, next_run_at TEXT, run_count INTEGER, updated_at TEXT, last_run_at TEXT)"
        )

    def run(
        prs,
        *,
        threads=None,
        extra=(),
        remaining=4999,
        page=False,
        replay_pages=None,
        writes_ok=True,
        entry_change=None,
        repo_change=None,
        db=t3_db,
        at=NOW,
        thread_id="conductor",
    ):
        assert SCRIPT.is_file(), "The standalone checker must be implemented"
        threads = threads if threads is not None else {thread_id: thread(thread_id)}
        repo = {
            "nameWithOwner": REPO,
            "autoMergeAllowed": True,
            "squashMergeAllowed": True,
            "mergeQueue": merge_queue(),
            "pullRequests": {"pageInfo": {"hasNextPage": page}, "nodes": prs},
        }
        repo.update(repo_change or {})
        calls = []
        replay = iter(replay_pages or ())

        def subprocess_run(argv, **kwargs):
            calls.append(argv)
            if argv[0] == "octopool":
                assert kwargs["env"]["OCTOPOOL_NO_FALLBACK"] == "1"
                assert kwargs["env"]["OCTOPOOL_FRESH"] == "1"
                assert "graphql" in argv
                assert any(arg.startswith("query=\nquery(") for arg in argv)
                if replay_pages is None:
                    value = {"data": {"repository": repo, "rateLimit": {"remaining": remaining, "cost": 1}}}
                else:
                    value = next(replay)
                    if isinstance(value, subprocess.TimeoutExpired):
                        raise value
                    if value is None:
                        return subprocess.CompletedProcess(argv, 1, "", "replayed HTTP 502")
            elif argv[0] == "t3":
                value = {"thread": threads[argv[-1]]}
            else:
                assert argv[0] == "gh", argv
                if "graphql" in argv:
                    body = json.loads(kwargs["input"])
                    assert "enqueuePullRequest" in body["query"]
                    assert "enablePullRequestAutoMerge" not in body["query"]
                    assert "disablePullRequestAutoMerge" not in body["query"]
                    assert "mergePullRequest" not in body["query"]
                    assert body["variables"]["input"] == {
                        "pullRequestId": "pr-1",
                        "expectedHeadOid": HEAD,
                        "jump": False,
                    }
                if not writes_ok:
                    return subprocess.CompletedProcess(argv, 1, "", "mutation refused")
                value = (
                    {
                        "data": {
                            "enqueuePullRequest": {
                                "mergeQueueEntry": {
                                    "state": "QUEUED",
                                    "jump": False,
                                    "headCommit": {"oid": HEAD},
                                    "pullRequest": {"id": "pr-1", "baseRefName": "main"},
                                    **(entry_change or {}),
                                }
                            }
                        }
                    }
                    if "graphql" in argv
                    else None
                )
            return subprocess.CompletedProcess(argv, 0, json.dumps(value) if value is not None else "", "")

        monkeypatch.setattr(subprocess, "run", subprocess_run)
        main = runpy.run_path(str(SCRIPT))["main"]
        args = ["--json", "--state", str(states), "--t3-db", str(db), "--thread", thread_id, *extra]
        code = main(args, clock=lambda: datetime.fromisoformat(at).astimezone(timezone.utc))
        return code, json.loads(capsys.readouterr().out), calls

    return run, t3_db


def codes(result):
    return {item["code"] for item in result["findings"]}


def mutations(calls):
    return [argv for argv in calls if argv[0] == "gh"]


def replay_page(prs, *, more=False, cursor=None, first=False, cost=1, remaining=4999, **repo_fields):
    """Construct a mock response with injected quota values."""
    return {
        "data": {
            "repository": {
                "nameWithOwner": REPO,
                **({"mergeQueue": merge_queue()} if first else {}),
                "pullRequests": {"pageInfo": {"hasNextPage": more, "endCursor": cursor}, "nodes": prs},
                **repo_fields,
            },
            "rateLimit": {"remaining": remaining, "cost": cost, "resetAt": NOW},
        }
    }


@pytest.mark.parametrize("total", [0, 3, 20, 30, 31])
def test_report_replay_visits_each_pr_within_page_and_total_bounds(invoke, total):
    run, _ = invoke
    scoped = min(total, 30)
    starts = list(range(0, scoped, 10)) or [0]
    pages = [
        replay_page(
            [pr(number) for number in range(start + 1, min(start + 10, scoped) + 1)],
            more=start + 10 < total,
            cursor=f"cursor-{start + 10}" if scoped else None,
            first=start == 0,
            cost=2 + start // 10,
            remaining=4990 - start,
        )
        for start in starts
    ]
    code, result, calls = run([], replay_pages=pages)
    assert code == (2 if total > 30 else 0)
    assert result["coverage_complete"] is (total <= 30)
    assert ("pr_page_truncated" in codes(result)) is (total > 30)
    assert result["prs_scanned"] == scoped
    assert {item["pr"] for item in result["findings"] if item["code"] == "green_without_queue"} == set(
        range(1, scoped + 1)
    )
    assert result["rate_limit"] == {
        "cost": sum(range(2, len(pages) + 2)),
        "remaining": 4990 - starts[-1],
        "resetAt": NOW,
    }
    reads = [argv for argv in calls if argv[0] == "octopool"]
    assert len(reads) == len(pages)
    for start, argv in zip(starts, reads, strict=True):
        assert {"prLimit=10", "limit=30", f"includeQueue={str(start == 0).lower()}"} <= set(argv)
        assert [arg for arg in argv if arg.startswith("after=")] == ([f"after=cursor-{start}"] if start else [])
        assert "Cache-Control: no-cache" in argv
        query = next(arg for arg in argv if arg.startswith("query="))
        assert "orderBy: {field: CREATED_AT, direction: ASC}" in query
        assert "mergeQueue(branch: $base) @include(if: $includeQueue)" in query
    assert not mutations(calls)


@pytest.mark.parametrize(
    ("case", "reads"),
    [
        ("missing-cursor", 1),
        ("repeated-cursor", 2),
        ("duplicate-number", 2),
        ("duplicate-id", 2),
        ("wrong-repository", 2),
        ("http-error", 2),
        ("simulated-timeout", 2),
    ],
)
def test_report_replay_withholds_snapshot_on_failed_page(invoke, case, reads):
    run, _ = invoke
    first = replay_page([pr(n) for n in range(1, 11)], first=True, more=True, cursor="next")
    later = replay_page([pr(11)])
    repo = later["data"]["repository"]
    if case == "missing-cursor":
        del first["data"]["repository"]["pullRequests"]["pageInfo"]["endCursor"]
    elif case == "repeated-cursor":
        repo["pullRequests"]["pageInfo"] = {"hasNextPage": True, "endCursor": "next"}
    elif case == "duplicate-number":
        repo["pullRequests"]["nodes"] = [pr(1, id="another-pr")]
    elif case == "duplicate-id":
        repo["pullRequests"]["nodes"] = [pr(11, id="pr-1")]
    elif case == "wrong-repository":
        repo["nameWithOwner"] = "outside/other"
    elif case == "http-error":
        later = None
    else:
        # Inject a timeout as a replay outcome. No clock time or live latency is measured.
        later = subprocess.TimeoutExpired("octopool", 20)
    code, result, calls = run([], replay_pages=[first, later])
    assert code == 2
    assert not result["coverage_complete"]
    assert result["prs_scanned"] == 0
    assert "github_snapshot_unavailable" in codes(result)
    assert "green_without_queue" not in codes(result)
    assert sum(argv[0] == "octopool" for argv in calls) == reads
    assert not mutations(calls)


@pytest.mark.parametrize("more", [False, True])
def test_report_replay_marks_later_quota_floor_incomplete(invoke, more):
    run, _ = invoke
    pages = [
        replay_page([pr(n) for n in range(1, 11)], first=True, more=True, cursor="next", cost=2, remaining=300),
        replay_page([pr(n) for n in range(11, 21)], more=more, cursor="last", cost=3, remaining=299),
    ]
    code, result, calls = run([], replay_pages=pages)
    assert code == 2
    assert not result["coverage_complete"]
    assert result["prs_scanned"] == (0 if more else 20)
    assert "github_quota_low_or_unknown" in codes(result)
    assert result["rate_limit"]["cost"] == 5
    assert result["rate_limit"]["remaining"] == 299
    assert sum(argv[0] == "octopool" for argv in calls) == 2


@pytest.mark.parametrize(
    ("field", "invalid"),
    [
        ("url", "https://example.com/pull/11"),
        ("baseRefName", "other"),
        ("state", "CLOSED"),
        ("headRefOid", "abc"),
        ("id", None),
        ("id", ""),
    ],
)
def test_report_replay_withholds_snapshot_on_invalid_later_pr_identity(invoke, field, invalid):
    run, _ = invoke
    first = replay_page([pr(n) for n in range(1, 11)], first=True, more=True, cursor="next")
    row = pr(11)
    if invalid is None:
        del row[field]
    else:
        row[field] = invalid
    code, result, calls = run([], replay_pages=[first, replay_page([row])])
    assert code == 2
    assert not result["coverage_complete"]
    assert result["prs_scanned"] == 0
    assert "github_snapshot_unavailable" in codes(result)
    assert "green_without_queue" not in codes(result)
    assert sum(argv[0] == "octopool" for argv in calls) == 2
    assert not mutations(calls)


def test_report_replay_uses_first_page_queue_and_holds_on_later_pages(invoke):
    run, _ = invoke
    pages = [
        replay_page(
            [pr(n) for n in range(1, 11)], first=True, more=True, cursor="next", mergeQueue=merge_queue(queue_entry(11))
        ),
        replay_page([pr(11), pr(12)]),
    ]
    code, result, calls = run([], replay_pages=pages, extra=("--hold-pr", "12"))
    assert code == 0
    assert result["coverage_complete"]
    assert {item["code"] for item in result["findings"] if item["pr"] == 12} == {"pr_held"}
    assert all(item["pr"] != 11 for item in result["findings"])
    assert not mutations(calls)


def test_apply_enqueues_from_one_exact_head_snapshot(invoke):
    run, _ = invoke
    code, result, calls = run([pr()], extra=("--apply", "--allow-pr", f"1:{HEAD}"))
    assert code == 0
    assert result["coverage_complete"]
    assert result["prs_scanned"] == 1
    assert "queue_repair_enqueued" in codes(result)
    (read,) = [argv for argv in calls if argv[0] == "octopool"]
    assert "limit=30" in read
    query = next(arg for arg in read if arg.startswith("query="))
    assert "orderBy: {field: UPDATED_AT, direction: DESC}" in query
    assert "pullRequests(first: $limit," in query
    assert not any(arg.startswith("after=") for arg in read)
    assert len(mutations(calls)) == 1  # The runner checks the mutation's expectedHeadOid.


def test_green_and_held_reports_time_with_one_read_and_no_write(invoke):
    run, _ = invoke
    code, result, calls = run([pr(3007)], extra=("--apply", "--allow-pr", f"2:{HEAD}"))
    assert code == 0
    finding = next(item for item in result["findings"] if item["code"] == "green_without_queue")
    assert finding["pr"] == 3007
    assert finding["gates_green_since"] == BEFORE
    assert finding["green_minutes"] == 60
    assert sum(argv[0] == "octopool" for argv in calls) == 1
    assert not mutations(calls)


@pytest.mark.parametrize("pr_reports_entry", [True, False])
def test_directly_queued_green_pr_without_auto_merge(invoke, pr_reports_entry):
    run, _ = invoke
    entry = queue_entry(3203)
    pr_fields = {"isInMergeQueue": True, "mergeQueueEntry": {"state": "AWAITING_CHECKS", "enqueuedAt": BEFORE}}
    code, result, calls = run(
        [pr(3203, autoMergeRequest=None, **(pr_fields if pr_reports_entry else {}))],
        extra=("--apply", "--allow-pr", f"3203:{HEAD}"),
        repo_change={"mergeQueue": merge_queue(entry)},
    )
    assert code == 0
    assert "green_without_queue" not in codes(result)
    assert not mutations(calls)
    (read,) = [argv for argv in calls if argv[0] == "octopool"]
    assert "entries(first: $limit)" in next(arg for arg in read if arg.startswith("query="))


@pytest.mark.parametrize("guard", [None, [check(conclusion="CANCELLED")]])
def test_branch_queue_membership_blocks_both_repairs(invoke, guard):
    run, _ = invoke
    code, result, calls = run(
        [pr(guard=guard)],
        extra=("--apply", "--allow-pr", f"1:{HEAD}"),
        repo_change={"mergeQueue": merge_queue(queue_entry(1))},
    )
    assert code == 0
    assert "repair_pr_ineligible" in codes(result)
    assert "green_without_queue" not in codes(result)
    assert not mutations(calls)


def test_branch_queue_uses_associated_pull_head_in_live_entry_shapes(invoke):
    run, _ = invoke
    pulls = []
    entries = []
    allowed = ["--apply"]
    for position in range(1, 6):
        head = f"{position:040x}"
        state = "AWAITING_CHECKS" if position <= 3 else "QUEUED"
        group_commit = {"oid": f"{position + 5:040x}"} if position <= 3 else None
        pulls.append(pr(position, head=head, autoMergeRequest=None))
        entries.append(queue_entry(position, head=head, state=state, headCommit=group_commit))
        allowed.extend(("--allow-pr", f"{position}:{head}"))

    code, result, calls = run(pulls, extra=allowed, repo_change={"mergeQueue": merge_queue(*entries)})
    assert code == 0
    assert result["coverage_complete"]
    assert {finding["pr"] for finding in result["findings"] if finding["code"] == "repair_pr_ineligible"} == set(
        range(1, 6)
    )
    assert "green_without_queue" not in codes(result)
    assert not mutations(calls)


@pytest.mark.parametrize(
    "queue",
    [
        None,
        {},
        merge_queue(more=True),
        merge_queue(None),
        merge_queue(queue_entry(2)),
        merge_queue(queue_entry(1), queue_entry(1)),
        merge_queue(queue_entry(1, base="stable")),
        merge_queue(queue_entry(1, state="invalid")),
        merge_queue(queue_entry(1, enqueuedAt="invalid")),
        merge_queue(queue_entry(1, pullRequest={"id": "pr-1", "number": 1, "baseRefName": "main"})),
    ],
)
def test_uncertain_branch_queue_membership_stops_repair(invoke, queue):
    run, _ = invoke
    code, result, calls = run(
        [pr()],
        extra=("--apply", "--allow-pr", f"1:{HEAD}"),
        repo_change={"mergeQueue": queue},
    )
    assert code == 2
    assert "apply_report_only" in codes(result)
    assert "green_without_queue" not in codes(result)
    assert not mutations(calls)


@pytest.mark.parametrize("mismatch", [{"id": "other"}, {"headRefOid": "b" * 40}])
def test_conflicting_branch_queue_identity_stops_repair(invoke, mismatch):
    run, _ = invoke
    entry = queue_entry(1)
    entry["pullRequest"].update(mismatch)
    code, result, calls = run(
        [pr()],
        extra=("--apply", "--allow-pr", f"1:{HEAD}"),
        repo_change={"mergeQueue": merge_queue(entry)},
    )
    assert code == 2
    assert not result["coverage_complete"]
    assert any(
        finding["code"] == "pr_queue_unverified"
        and finding["error"] == "branch queue entry does not match the exact PR head"
        for finding in result["findings"]
    )
    assert "green_without_queue" not in codes(result)
    assert not mutations(calls)


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("different_number", [False, True])
def test_duplicate_pr_identity_cannot_emit_green_without_queue(invoke, reverse, different_number):
    run, _ = invoke
    queued = pr(
        2 if different_number else 1,
        id="pr-1",
        isInMergeQueue=True,
        mergeQueueEntry={"state": "AWAITING_CHECKS", "enqueuedAt": BEFORE},
    )
    rows = [queued, pr()] if reverse else [pr(), queued]
    code, result, calls = run(rows, extra=("--apply", "--allow-pr", f"1:{HEAD}"))
    assert code == 2
    assert "pr_snapshot_duplicate" in codes(result)
    assert "green_without_queue" not in codes(result)
    assert not mutations(calls)


def test_null_queue_with_enabled_pr_blocks_guard_rerun(invoke):
    run, _ = invoke
    code, result, calls = run(
        [pr(guard=[check(conclusion="CANCELLED")])],
        extra=("--apply", "--allow-pr", f"1:{HEAD}"),
        repo_change={"mergeQueue": None},
    )
    assert code == 2
    assert "apply_report_only" in codes(result)
    assert not mutations(calls)


@pytest.mark.parametrize(
    "fields",
    [
        {"isInMergeQueue": True},
        {"mergeQueueEntry": {"state": "AWAITING_CHECKS", "enqueuedAt": BEFORE}},
        {"isInMergeQueue": True, "mergeQueueEntry": {"state": "AWAITING_CHECKS"}},
        {"isInMergeQueue": True, "mergeQueueEntry": "AWAITING_CHECKS"},
        {"isMergeQueueEnabled": None},
        {"isMergeQueueEnabled": "true"},
        {"isMergeQueueEnabled": False},
        {"isInMergeQueue": True, "mergeQueueEntry": {"state": "LOCKED", "enqueuedAt": BEFORE}},
        {"isInMergeQueue": True, "mergeQueueEntry": {"state": "AWAITING_CHECKS", "enqueuedAt": NOW}},
    ],
)
def test_uncertain_pr_queue_membership_stops_repair_even_with_branch_entry(invoke, fields):
    run, _ = invoke
    code, result, calls = run(
        [pr(**fields)],
        extra=("--apply", "--allow-pr", f"1:{HEAD}"),
        repo_change={"mergeQueue": merge_queue(queue_entry(1))},
    )
    assert code == 2
    assert "apply_report_only" in codes(result)
    assert "green_without_queue" not in codes(result)
    assert not mutations(calls)


def test_explicit_holds_report_green_and_cancelled_prs_without_repair(invoke):
    run, _ = invoke
    cancelled = check(conclusion="CANCELLED")
    cancelled["detailsUrl"] = cancelled["detailsUrl"].replace("?pr=1", "?pr=2")
    other_head = "b" * 40
    code, result, calls = run(
        [pr(), pr(2, head=other_head, guard=[cancelled])],
        extra=(
            "--apply",
            "--allow-pr",
            f"1:{HEAD}",
            "--allow-pr",
            f"2:{other_head}",
            "--hold-pr",
            "1",
            "--hold-pr",
            "2",
        ),
    )
    assert code == 0
    assert {(item["code"], item["pr"]) for item in result["findings"]} == {("pr_held", 1), ("pr_held", 2)}
    assert not mutations(calls)
    assert sum(argv[0] == "octopool" for argv in calls) == 1


@pytest.mark.parametrize(
    ("guard", "change", "expected"),
    [
        ([check(conclusion="CANCELLED"), check(run=11, job=21, conclusion=None)], {}, None),
        ([check(conclusion="CANCELLED"), check(attempt=2, job=21, conclusion=None)], {}, None),
        ([check(conclusion="CANCELLED"), check(run=11, job=21)], {"autoMergeRequest": None}, None),
        ([check(conclusion="CANCELLED"), check(job=21, conclusion="CANCELLED")], {}, "gate_ambiguous"),
        ([check(conclusion="CANCELLED")], {"headRefOid": "b" * 40}, "head_check_mismatch"),
        ([check(conclusion="CANCELLED")], {"isDraft": True}, "workflow_guard_cancelled"),
        (
            [check(conclusion="CANCELLED")],
            {"headRepository": {"nameWithOwner": "outside/fork"}},
            "workflow_guard_cancelled",
        ),
    ],
)
def test_never_reruns_pending_ambiguous_wrong_head_or_unready(invoke, guard, change, expected):
    run, _ = invoke
    _, result, calls = run([pr(guard=guard, **change)], extra=("--apply", "--allow-pr", f"1:{HEAD}"))
    assert not mutations(calls)
    if expected:
        assert expected in codes(result)
    else:
        assert "workflow_guard_cancelled" not in codes(result)


def test_rerun_exact_job_dedupes_and_defers_enqueue(invoke):
    run, _ = invoke
    extra = ("--apply", "--allow-pr", f"1:{HEAD}", "--allow-pr", f"2:{'b' * 40}")
    data = [pr(guard=[check(conclusion="CANCELLED")]), pr(2, head="b" * 40)]
    _, result, calls = run(data, extra=extra)
    assert mutations(calls) == [
        ["gh", "api", "--hostname", "github.com", "--method", "POST", f"repos/{REPO}/actions/jobs/20/rerun"]
    ]
    assert {"guard_rerun_requested", "queue_repair_deferred"} <= codes(result)
    _, result, calls = run(data[:1], extra=extra)
    assert not mutations(calls)
    assert "guard_rerun_already_attempted" in codes(result)
    _, result, calls = run([pr(guard=[check(attempt=2, job=21, conclusion="CANCELLED")])], extra=extra)
    assert "guard_rerun_requested" in codes(result)
    assert mutations(calls)[0][-1].endswith("/21/rerun")


def test_enqueue_uses_expected_head_and_preserves_intent_on_failure(invoke):
    run, _ = invoke
    extra = ("--apply", "--allow-pr", f"1:{HEAD}")
    code, result, calls = run([pr()], extra=extra, writes_ok=False)
    assert code == 2
    assert "queue_repair_failed" in codes(result)
    (call,) = mutations(calls)
    assert call[-2:] == ["--input", "-"]


@pytest.mark.parametrize(
    "case",
    [
        "low-quota",
        "truncated",
        "no-policy",
        "draft",
        "no-intent",
        "non-squash-intent",
        "unauthorized-head",
        "same-head-wrong-repo",
        "blocked",
        "marked-queued",
        "disabled-on-pr",
    ],
)
def test_enqueue_refuses_partial_or_ineligible_snapshot(invoke, case):
    run, _ = invoke
    fields = {
        "draft": {"isDraft": True},
        "no-intent": {"autoMergeRequest": None},
        "non-squash-intent": {"autoMergeRequest": {"enabledAt": BEFORE, "mergeMethod": "MERGE"}},
        "same-head-wrong-repo": {"headRepository": {"nameWithOwner": "outside/fork"}},
        "blocked": {"mergeStateStatus": "BLOCKED"},
        "marked-queued": {"isInMergeQueue": True},
        "disabled-on-pr": {"isMergeQueueEnabled": False},
    }.get(case, {})
    authorized_head = "b" * 40 if case == "unauthorized-head" else HEAD
    _, result, calls = run(
        [pr(**fields)],
        extra=("--apply", "--allow-pr", f"1:{authorized_head}"),
        remaining=3 if case == "low-quota" else 4999,
        page=case == "truncated",
        repo_change={"mergeQueue": None} if case == "no-policy" else None,
    )
    assert not mutations(calls)
    if case in {"low-quota", "truncated"}:
        assert not result["coverage_complete"]


def test_execution_count_is_not_rearm_evidence_and_future_wake_is_tracked(invoke):
    run, t3_db = invoke
    future = "2026-01-01T14:00:00Z"
    db_insert(
        t3_db,
        [
            ("once", "conductor", 1, json.dumps({"type": "once", "runAt": future}), future, 5, BEFORE, BEFORE),
            ("recurring", "conductor", 1, json.dumps({"type": "fixed_time"}), future, 30, BEFORE, BEFORE),
        ],
    )
    _, result, _ = run([], threads={"conductor": thread(pendingRequestCount=1)})
    assert "one_shot_rearmed" not in codes(result)
    assert result["threads"][0]["wakes"] == ["future_schedule"]
    assert "conductor_without_wake" not in codes(result)


@pytest.mark.parametrize("due", [BEFORE, NOW])
def test_enabled_schedule_due_for_dispatch_is_still_a_wake(invoke, due):
    run, t3_db = invoke
    db_insert(
        t3_db,
        [("once", "conductor", 1, json.dumps({"type": "once", "runAt": due}), due, 0, BEFORE, None)],
    )
    _, result, _ = run([], threads={"conductor": thread(pendingRequestCount=1)})
    assert result["coverage_complete"]
    assert result["threads"][0]["disposition"] == "waiting_for_wake"
    assert result["threads"][0]["wakes"] == ["due_schedule"]
    assert "conductor_without_wake" not in codes(result)


@pytest.mark.parametrize("last_run", [BEFORE, None])
def test_enabled_one_shot_without_due_time(invoke, last_run):
    run, t3_db = invoke
    scheduled = "2026-01-01T11:55:00Z"
    db_insert(
        t3_db,
        [("once", "conductor", 1, json.dumps({"type": "once", "runAt": scheduled}), None, 1, BEFORE, last_run)],
    )
    _, result, _ = run([], threads={"conductor": thread(pendingRequestCount=1)})
    assert result["coverage_complete"] is (last_run is not None)
    assert result["threads"][0]["wakes"] == []
    assert ("conductor_without_wake" in codes(result)) is (last_run is not None)


def test_watch_staleness_uses_activity_not_synced_at(invoke):
    run, _ = invoke
    watch = {
        "number": 1,
        "host": "github.com",
        "repository": REPO,
        "state": "open",
        "watching": True,
        "watchStartedAt": BEFORE,
        "syncedAt": NOW,
    }
    _, result, _ = run([pr()], threads={"conductor": thread(pullRequests=[watch], openPullRequestCount=1)})
    assert "stale_pr_watch" in codes(result)
    assert result["threads"][0]["wakes"] == ["pr_watch"]
    _, changed, _ = run(
        [pr(updatedAt=NOW)], threads={"conductor": thread(pullRequests=[watch], openPullRequestCount=1)}
    )
    assert "stale_pr_watch" not in codes(changed)


@pytest.mark.parametrize(
    ("repository", "watch_start", "expected", "complete"),
    [
        ("example/Other-Repo", BEFORE, "watch_repository_out_of_scope", True),
        ("example/Other-Repo", None, "watch_activity_unavailable", False),
        ("example/Other-Repo", "invalid", "watch_activity_unavailable", False),
        ("example/Other-Repo", "2026-01-01T14:00:00Z", "watch_activity_unavailable", False),
        (REPO, BEFORE, "watch_activity_unavailable", False),
        ("", BEFORE, "watch_activity_unavailable", False),
    ],
)
def test_watch_activity_coverage_is_scoped_to_the_repository(invoke, repository, watch_start, expected, complete):
    run, _ = invoke
    watch = {
        "number": 32,
        "host": "github.com",
        "repository": repository,
        "state": "open",
        "watching": True,
    }
    if watch_start is not None:
        watch["watchStartedAt"] = watch_start
    code, result, calls = run([], threads={"conductor": thread(pullRequests=[watch], openPullRequestCount=1)})
    assert code == (0 if complete else 2)
    assert result["coverage_complete"] is complete
    assert result["threads"][0]["wakes"] == ["pr_watch"]
    (finding,) = result["findings"]
    assert finding["code"] == expected
    if complete:
        assert finding["repository"] == repository.casefold()
        assert finding["watch_started_at"] == BEFORE
    assert sum(argv[0] == "octopool" for argv in calls) == 1
    assert not mutations(calls)


def test_external_watch_notice_survives_temporary_disappearance(invoke):
    run, _ = invoke
    watch = {
        "number": 32,
        "host": "github.com",
        "repository": "example/Other-Repo",
        "state": "open",
        "watching": True,
        "watchStartedAt": BEFORE,
    }

    def notices(*links, thread_id="conductor", digest=True):
        threads = {thread_id: thread(thread_id, pullRequests=list(links), openPullRequestCount=len(links))}
        extra = ("--dedupe-external-watches",) if digest else ()
        code, result, calls = run([], threads=threads, thread_id=thread_id, extra=extra)
        assert code == 0
        assert not mutations(calls)
        assert result["threads"][0]["wakes"] == (["pr_watch"] if links else [])
        return [
            (item["thread"], item["repository"], item["pr"], item["watch_started_at"])
            for item in result["findings"]
            if item["code"] == "watch_repository_out_of_scope"
        ]

    key = ("conductor", "example/other-repo", 32, BEFORE)
    assert notices(watch, digest=False) == [key]
    assert notices(watch, watch) == [key]
    assert notices({**watch, "repository": "EXAMPLE/other-repo", "watchStartedAt": "2026-01-01T07:00:00-05:00"}) == []
    assert notices() == []
    assert notices(watch) == []
    assert notices({**watch, "watchStartedAt": NOW}) == [(*key[:3], NOW)]
    assert notices(watch, thread_id="other") == [("other", *key[1:])]
    assert notices({**watch, "repository": "example/third-repo"}) == [("conductor", "example/third-repo", 32, BEFORE)]
    assert notices({**watch, "number": 33}) == [("conductor", "example/other-repo", 33, BEFORE)]


def test_external_watch_notice_storage_failure_is_informational(invoke, tmp_path):
    run, _ = invoke
    run([])
    with sqlite3.connect(tmp_path / "checker.sqlite") as db:
        db.execute(
            "CREATE TRIGGER reject_notice BEFORE INSERT ON observations WHEN NEW.kind = 'external_watch' "
            "BEGIN SELECT RAISE(ABORT, 'fixture rejects notice'); END"
        )
    watch = {
        "number": 32,
        "host": "github.com",
        "repository": "example/other-repo",
        "state": "open",
        "watching": True,
        "watchStartedAt": BEFORE,
    }
    code, result, _ = run(
        [],
        threads={"conductor": thread(pullRequests=[watch], openPullRequestCount=1)},
        extra=("--dedupe-external-watches",),
    )
    assert code == 0
    assert result["coverage_complete"]
    assert result["threads"][0]["wakes"] == ["pr_watch"]
    assert codes(result) == {"external_watch_notice_unavailable", "watch_repository_out_of_scope"}


@pytest.mark.parametrize(
    ("fields", "child", "disposition", "wake"),
    [
        ({}, None, "finished_no_inflight", None),
        ({"pendingRequestCount": 1}, None, "ended_without_wake", None),
        ({"status": "running", "activeRunId": "live", "pendingRequestCount": 1}, None, "active", None),
        ({"pendingRequestCount": 1, "blockedOnThreadWait": True}, None, "waiting_for_wake", "thread_wait"),
        ({"settled": True, "pendingRequestCount": 1}, None, "out_of_scope", None),
        (
            {"pendingBackgroundTasks": [{"kind": "subagent", "childThreadId": "child"}]},
            "running",
            "waiting_for_wake",
            "delegate_completion",
        ),
        (
            {"pendingBackgroundTasks": [{"kind": "subagent", "childThreadId": "child"}]},
            "completed",
            "ended_without_wake",
            None,
        ),
    ],
)
def test_conductor_wake_classification(invoke, fields, child, disposition, wake):
    run, _ = invoke
    threads = {"conductor": thread(**fields)}
    if child:
        threads["child"] = thread("child", status=child)
    _, result, _ = run([], threads=threads)
    assert result["threads"][0]["disposition"] == disposition
    assert result["threads"][0]["wakes"] == ([wake] if wake else [])
    assert ("conductor_without_wake" in codes(result)) == (disposition == "ended_without_wake")


@pytest.mark.parametrize(
    "case",
    [
        "verified",
        "missing",
        "foreign_parent",
        "different_task",
        "terminal",
        "different_type",
        "imported",
        "malformed_json",
        "wrong_field_type",
        "empty_remote_id",
        "blank_environment_id",
        "blank_thread_id",
        "local_child_in_projection",
        "unsupported_schema",
    ],
)
def test_remote_delegate_wake_requires_matching_pending_app_owned_projection(invoke, case):
    run, t3_db = invoke
    if case != "unsupported_schema":
        payload = {
            "origin": "app_owned",
            "childThreadId": None,
            "remoteChild": {"environmentId": "remote-environment", "threadId": "remote-thread"},
        }
        if case == "imported":
            payload["origin"] = "imported"
        if case == "wrong_field_type":
            payload["remoteChild"]["environmentId"] = 7
        if case == "empty_remote_id":
            payload["remoteChild"]["threadId"] = ""
        if case == "blank_environment_id":
            payload["remoteChild"]["environmentId"] = "\t\n"
        if case == "blank_thread_id":
            payload["remoteChild"]["threadId"] = "\u2003"
        if case == "local_child_in_projection":
            payload["childThreadId"] = "local-child"
        with sqlite3.connect(t3_db) as conn:
            conn.execute(
                "CREATE TABLE orchestration_v2_projection_turn_items ("
                "turn_item_id TEXT PRIMARY KEY, thread_id TEXT, status TEXT, type TEXT, payload_json TEXT)"
            )
            if case != "missing":
                conn.execute(
                    "INSERT INTO orchestration_v2_projection_turn_items VALUES (?, ?, ?, ?, ?)",
                    (
                        "other-task" if case == "different_task" else "delegate-task",
                        "other-parent" if case == "foreign_parent" else "conductor",
                        "completed" if case == "terminal" else "running",
                        "command" if case == "different_type" else "subagent",
                        "{" if case == "malformed_json" else json.dumps(payload),
                    ),
                )

    before = t3_db.read_bytes()
    code, result, calls = run(
        [],
        threads={"conductor": thread(pendingBackgroundTasks=[{"kind": "subagent", "taskId": "delegate-task"}])},
    )
    observed = result["threads"][0]
    if case == "verified":
        assert code == 0
        assert result["coverage_complete"]
        assert observed["disposition"] == "waiting_for_wake"
        assert observed["wakes"] == ["remote_delegate_completion"]
    else:
        assert code == 2
        assert not result["coverage_complete"]
        assert "delegate_wake_unknown" in codes(result)
        assert observed["disposition"] == "wake_unknown"
        assert observed["wakes"] == []
    assert [argv[0] for argv in calls] == ["octopool", "t3"]
    assert t3_db.read_bytes() == before


def test_missing_schedule_snapshot_is_unknown_wake_and_report_only(invoke):
    run, t3_db = invoke
    _, result, calls = run(
        [pr()],
        db=t3_db.with_name("missing.sqlite"),
        threads={"conductor": thread(pendingRequestCount=1)},
        extra=("--apply", "--allow-pr", f"1:{HEAD}"),
    )
    assert "schedule_snapshot_unavailable" in codes(result)
    assert not result["coverage_complete"]
    assert result["threads"][0]["disposition"] == "wake_unknown"
    assert not mutations(calls)


def test_enqueue_accepts_confirmed_entry_and_dedupes(invoke):
    run, _ = invoke
    extra = ("--apply", "--allow-pr", f"1:{HEAD}")
    code, result, calls = run([pr()], extra=extra)
    assert code == 0
    assert "queue_repair_enqueued" in codes(result)
    assert len(mutations(calls)) == 1
    _, result, calls = run([pr()], extra=extra)
    assert "queue_repair_already_attempted" in codes(result)
    assert not mutations(calls)


@pytest.mark.parametrize(
    "entry_change",
    [{"headCommit": {"oid": "b" * 40}}, {"jump": True}, {"pullRequest": {"id": "other", "baseRefName": "main"}}],
)
def test_enqueue_requires_confirmation_for_ordinary_queue_and_exact_pr_head(invoke, entry_change):
    run, _ = invoke
    code, result, calls = run([pr()], extra=("--apply", "--allow-pr", f"1:{HEAD}"), entry_change=entry_change)
    assert code == 2
    assert "queue_repair_unconfirmed" in codes(result)
    assert "queue_repair_enqueued" not in codes(result)
    assert len(mutations(calls)) == 1


def test_guard_job_for_a_different_pr_is_never_rerun(invoke):
    run, _ = invoke
    other = check(conclusion="CANCELLED")
    other["detailsUrl"] = other["detailsUrl"].replace("?pr=1", "?pr=2")
    _, result, calls = run([pr(guard=[other])], extra=("--apply", "--allow-pr", f"1:{HEAD}"))
    assert {"workflow_guard_cancelled", "guard_rerun_unverified"} <= codes(result)
    assert not mutations(calls)


def test_failed_rerun_is_reserved_and_older_job_cannot_get_a_new_attempt(invoke):
    run, _ = invoke
    extra = ("--apply", "--allow-pr", f"1:{HEAD}")
    code, result, calls = run([pr(guard=[check(conclusion="CANCELLED")])], extra=extra, writes_ok=False)
    assert code == 2
    assert "guard_rerun_failed" in codes(result)
    assert len(mutations(calls)) == 1
    _, result, calls = run([pr(guard=[check(attempt=2, conclusion="CANCELLED")])], extra=extra)
    assert "guard_rerun_already_attempted" in codes(result)
    assert not mutations(calls)


def test_observes_four_run_at_changes_without_writing_t3_database(invoke):
    run, t3_db = invoke
    for hour in range(14, 19):
        run_at = f"2026-01-01T{hour}:00:00Z"
        updated = f"2026-01-01T12:{hour}:00Z"
        db_insert(
            t3_db, [("once", "conductor", 1, json.dumps({"type": "once", "runAt": run_at}), run_at, 30, updated, None)]
        )
        before = t3_db.read_bytes()
        _, result, _ = run([])
        assert t3_db.read_bytes() == before
        assert ("one_shot_rearmed" in codes(result)) == (hour == 18)
    _, result, _ = run([])
    finding = next(item for item in result["findings"] if item["code"] == "one_shot_rearmed")
    assert finding["observed_run_at_changes"] == 4
    assert finding["rearms_at_least"] == 4
    assert finding["run_count"] == 30


def test_changed_pr_fingerprint_restarts_the_watch_age(invoke):
    run, _ = invoke
    watch = {
        "number": 1,
        "host": "github.com",
        "repository": REPO,
        "state": "open",
        "watching": True,
        "watchStartedAt": BEFORE,
    }
    threads = {"conductor": thread(pullRequests=[watch], openPullRequestCount=1)}
    _, result, _ = run([pr()], threads=threads)
    assert "stale_pr_watch" in codes(result)
    changed_pr = pr(mergeStateStatus="BLOCKED")
    _, result, _ = run([changed_pr], threads=threads, at="2026-01-01T13:10:00Z")
    assert "stale_pr_watch" not in codes(result)
    _, result, _ = run([changed_pr], threads=threads, at="2026-01-01T13:41:00Z")
    finding = next(item for item in result["findings"] if item["code"] == "stale_pr_watch")
    assert finding["quiet_since"] == "2026-01-01T13:10:00Z"
    assert finding["quiet_minutes"] == 31


def test_authorizing_a_previous_head_leaves_the_green_pr_report_only(invoke):
    run, _ = invoke
    _, result, calls = run([pr(head="b" * 40)], extra=("--apply", "--allow-pr", f"1:{HEAD}"))
    assert {"green_without_queue", "authorized_head_not_observed"} <= codes(result)
    assert not mutations(calls)
