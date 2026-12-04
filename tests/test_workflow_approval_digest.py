"""Exercise the workflow approval digest with a fake GitHub CLI."""

from datetime import datetime, timedelta, timezone
import json
import os
import re
from pathlib import Path
import subprocess
import sys

import pytest

from scripts import workflow_approval_digest, workflow_guard

APPROVAL = workflow_guard.APPROVAL_LABEL
NOW = datetime.now(timezone.utc).replace(microsecond=0)
MERGED = NOW.isoformat().replace("+00:00", "Z")
HEADS = {11: "a" * 40, 12: "b" * 40, 13: "c" * 40, 14: "d" * 40}
FILES = {
    11: ".github/workflows/ci.yml",
    12: "scripts/verify-focused",
    13: "docs/readme.md",
    14: ".github/workflows/hostile|`name.yml",
}
HOSTILE_TITLE = "evil </table><h1>x</h1> [click](https://example.com) | a ` b"
PULLS = [
    {
        "number": number,
        "title": f"Example {number}",
        "merged_at": MERGED,
        "base": {"ref": "main"},
        "labels": ([{"name": APPROVAL}] if number == 11 else []),
    }
    for number in (11, 12, 13, 14)
]
PULLS[-1]["title"] = HOSTILE_TITLE

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "workflow_approval_digest.py"


def approval_status(number: int) -> dict[str, object]:
    return {
        "context": APPROVAL,
        "state": "success",
        "description": f"pull request {number} approved",
        "creator": {"login": "github-actions[bot]", "type": "Bot", "id": workflow_guard.GITHUB_ACTIONS_BOT_ID},
        "created_at": "2026-11-22T13:14:15Z",
    }


def revoked_status(number: int) -> dict[str, object]:
    return {
        "context": APPROVAL,
        "state": "failure",
        "description": f"pull request {number} approval removed",
        "creator": {"login": "github-actions[bot]", "type": "Bot", "id": workflow_guard.GITHUB_ACTIONS_BOT_ID},
        "created_at": "2026-11-22T13:14:15Z",
    }


def unescaped_pipe_count(line: str) -> int:
    return sum(char == "|" and (index == 0 or line[index - 1] != "\\") for index, char in enumerate(line))


def search_page(pulls, *, count, cursor=None, has_next=False):
    return {
        "data": {
            "search": {
                "issueCount": count,
                "pageInfo": {"hasNextPage": has_next, "endCursor": cursor},
                "nodes": [
                    {
                        "number": pull["number"],
                        "title": pull["title"],
                        "baseRefName": pull["base"]["ref"],
                        "headRefOid": head_for(pull["number"]),
                        "mergedAt": pull["merged_at"],
                        "labels": {"totalCount": len(pull["labels"]), "nodes": pull["labels"]},
                    }
                    for pull in pulls
                ],
            }
        }
    }


def head_for(number):
    return HEADS.get(number, f"{number:040x}")


def pull_on(number, base):
    return {**PULLS[0], "number": number, "title": f"Example {number}", "base": {"ref": base}}


class FrozenDateTime(datetime):
    @classmethod
    def now(cls, tz=None):
        return NOW.astimezone(tz)


def fake_gh(
    monkeypatch,
    *,
    fail_endpoint=None,
    include_release=False,
    extra_pulls=(),
    search_pages=None,
    search=None,
    window_days=7,
    window_end=NOW,
    window_start=None,
):
    monkeypatch.setattr(workflow_approval_digest, "datetime", FrozenDateTime)
    release = "release/0.32"
    release_pull = {**PULLS[0], "number": 15, "title": "Release approval", "base": {"ref": release}}
    release_head = head_for(15)
    pulls = [*PULLS, *([release_pull] if include_release else []), *extra_pulls]
    search_calls = []
    start = window_end - timedelta(days=window_days) if window_start is None else window_start
    query_prefix = "searchQuery=repo:example/project is:pr is:merged merged:"
    timestamp = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"
    expected_query = f"{query_prefix}{start:%Y-%m-%dT%H:%M:%SZ}..{window_end:%Y-%m-%dT%H:%M:%SZ}"

    def run(args, **kwargs):
        assert args[:2] == ["gh", "api"]
        assert kwargs.get("shell", False) is False
        endpoint = args[2]
        if endpoint == fail_endpoint:
            raise subprocess.CalledProcessError(1, args, stderr="API unavailable")
        if endpoint == "repos/example/project":
            payload = {"default_branch": "main"}
        elif endpoint == "graphql":
            cursor = next((arg.removeprefix("cursor=") for arg in args if arg.startswith("cursor=")), None)
            search_calls.append(cursor)
            query = next(arg for arg in args if arg.startswith("searchQuery="))
            assert re.fullmatch(rf"{re.escape(query_prefix)}{timestamp}\.\.{timestamp}", query)
            if len(search_calls) == 1 or search is None:
                assert query == expected_query
            if search is None:
                payload = search_page(pulls, count=len(pulls)) if search_pages is None else search_pages[cursor]
            else:
                payload = search(query, cursor)
            if payload is None:
                raise subprocess.CalledProcessError(1, args, stderr="API unavailable")
        elif endpoint.endswith("/files?per_page=100"):
            assert args[3:] == ["--paginate", "--slurp"]
            number = int(endpoint.split("/pulls/")[1].split("/")[0])
            payload = [[{"filename": FILES.get(number, FILES[11]), "status": "modified"}]]
        elif endpoint.endswith("/statuses?per_page=100"):
            assert args[3:] == ["--paginate", "--slurp"]
            if release_head in endpoint:
                status = approval_status(15)
                status["description"] = f"pull request 15 approved [{workflow_guard.base_scope(release)}:10]"
                payload = [[revoked_status(15), status]]
            else:
                number = next(pull["number"] for pull in pulls if head_for(pull["number"]) in endpoint)
                payload = (
                    [[approval_status(number)]]
                    if number == 11
                    else [[revoked_status(number)]]
                    if number == 14
                    else [[]]
                )
        elif "/pulls/" in endpoint:
            number = int(endpoint.rsplit("/", 1)[1])
            pull = next(pull for pull in pulls if pull["number"] == number)
            payload = {
                "changed_files": 1,
                "head": {"sha": head_for(number)},
                "base": {"ref": pull["base"]["ref"], "sha": "f" * 40},
            }
        else:
            raise AssertionError(f"Unexpected API endpoint: {endpoint}")
        return subprocess.CompletedProcess(args, 0, stdout=json.dumps(payload))

    monkeypatch.setattr(workflow_guard.subprocess, "run", run)
    return search_calls


def test_digest_includes_approved_and_missing_and_omits_unprotected(monkeypatch, capsys):
    fake_gh(monkeypatch)

    assert workflow_approval_digest.main(["--repo", "example/project"]) == 0
    output = capsys.readouterr().out
    assert "1 with a success approval status; 1 with a non-success status; 1 with no approval status." in output
    assert "Example 11" in output and "yes" in output and "2026-11-22T13:14:15Z" in output
    assert "Example 12" in output and "no" in output
    assert "Example 13" not in output
    assert "2026-11-22T13:14:15Z" in output
    rows = {
        number: next(line for line in output.splitlines() if line.startswith(f"| {number} |"))
        for number in (11, 12, 14)
    }
    assert rows[11].endswith("| yes |")
    assert rows[12].endswith("| no |")
    assert rows[14].endswith("| no |")
    assert "Label present" in output
    assert "hostile|`name" not in output
    title_cell = workflow_approval_digest.code_span(HOSTILE_TITLE)
    assert f"| 14 | {title_cell} |" in rows[14]
    assert HOSTILE_TITLE.replace("|", r"\|") in title_cell
    for fragment in ("</table>", "<h1>x</h1>", "[click]", "https://example.com"):
        assert rows[14].count(fragment) == title_cell.count(fragment) == 1
    header = next(line for line in output.splitlines() if line.startswith("| # |"))
    assert unescaped_pipe_count(rows[14]) == unescaped_pipe_count(header)


def test_digest_reports_the_release_branch_with_its_own_approval(monkeypatch, capsys):
    fake_gh(monkeypatch, include_release=True)

    assert workflow_approval_digest.main(["--repo", "example/project"]) == 0

    output = capsys.readouterr().out
    assert "2 with a success approval status" in output
    assert "| 11 | `Example 11` | `main` |" in output
    assert "| 15 | `Release approval` | `release/0.32` |" in output


def test_api_failure_exits_two_without_partial_digest(monkeypatch, capsys):
    fake_gh(
        monkeypatch,
        fail_endpoint="repos/example/project/pulls/12/files?per_page=100",
    )

    assert workflow_approval_digest.main(["--repo", "example/project"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "Could not build a complete workflow approval digest.\n"


def test_digest_lists_active_and_deleted_release_bases(monkeypatch, capsys):
    fake_gh(monkeypatch, include_release=True, extra_pulls=[pull_on(16, "release/0.34"), pull_on(17, "release/0.33")])

    assert workflow_approval_digest.main(["--repo", "example/project"]) == 0

    output = capsys.readouterr().out
    assert "| 11 | `Example 11` | `main` |" in output
    assert "| 15 | `Release approval` | `release/0.32` |" in output
    assert "| 16 | `Example 16` | `release/0.34` |" in output
    assert "| 17 | `Example 17` | `release/0.33` |" in output


def test_digest_filters_disallowed_bases_from_search(monkeypatch, capsys):
    calls = fake_gh(monkeypatch, extra_pulls=[pull_on(16, "feature/x")])

    assert workflow_approval_digest.main(["--repo", "example/project"]) == 0

    assert calls == [None], "Expected an unfiltered merged-PR search before applying the base rule."
    assert "feature/x" not in capsys.readouterr().out


def test_digest_follows_three_cursor_pages_once_each(monkeypatch, capsys):
    later_pulls = [pull_on(16, "release/0.34"), pull_on(17, "release/0.33")]
    calls = fake_gh(
        monkeypatch,
        extra_pulls=later_pulls,
        search_pages={
            None: search_page([PULLS[0]], count=3, cursor="one", has_next=True),
            "one": search_page(later_pulls[:1], count=3, cursor="two", has_next=True),
            "two": search_page(later_pulls[1:], count=3, cursor="three"),
        },
    )

    assert workflow_approval_digest.main(["--repo", "example/project"]) == 0

    output = capsys.readouterr().out
    for number in (11, 16, 17):
        assert output.count(f"| {number} |") == 1, f"Expected PR {number} exactly once across search pages."
    assert calls == [None, "one", "two"]


def assert_incomplete_digest(capsys):
    assert workflow_approval_digest.main(["--repo", "example/project"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "Could not build a complete workflow approval digest.\n"


@pytest.mark.parametrize(
    ("cursor", "pulls"),
    [("one", [PULLS[1]]), ("two", []), ("two", [PULLS[0]])],
    ids=["repeated-cursor", "no-entries", "duplicate-entry"],
)
def test_digest_rejects_a_page_without_progress(monkeypatch, capsys, cursor, pulls):
    calls = fake_gh(
        monkeypatch,
        search_pages={
            None: search_page([PULLS[0]], count=3, cursor="one", has_next=True),
            "one": search_page(pulls, count=3, cursor=cursor, has_next=True),
            "two": search_page([PULLS[1], PULLS[3]], count=3),
        },
    )

    assert_incomplete_digest(capsys)
    assert calls == [None, "one"]


def test_digest_stops_at_search_page_bound(monkeypatch, capsys):
    pages = {
        (str(index) if index else None): search_page(
            [pull_on(20 + index, "main")], count=11, cursor=str(index + 1), has_next=index < 10
        )
        for index in range(11)
    }
    calls = fake_gh(monkeypatch, search_pages=pages)

    assert_incomplete_digest(capsys)
    assert len(calls) == 10


@pytest.mark.parametrize("count", [2, 1001], ids=["count-mismatch", "search-cap"])
def test_digest_rejects_an_incomplete_search_count(monkeypatch, capsys, count):
    requests = []
    if count == 1001:
        busy_pulls = [pull_on(number, "main") for number in range(100, 100 + count)]
        fake_gh(monkeypatch, extra_pulls=busy_pulls, search=window_search(busy_pulls, requests))
    else:
        fake_gh(monkeypatch, search_pages={None: search_page([PULLS[0]], count=count)})

    assert_incomplete_digest(capsys)
    if count == 1001:
        lower, upper, _ = requests[-1]
        assert timedelta(hours=1) <= upper - lower < timedelta(hours=2)


@pytest.mark.parametrize("failed_cursor", [None, "one", "two"], ids=["first", "middle", "last"])
def test_digest_search_api_failure_exits_without_partial_output(monkeypatch, capsys, failed_cursor):
    pages = {
        None: search_page([PULLS[0]], count=3, cursor="one", has_next=True),
        "one": search_page([PULLS[1]], count=3, cursor="two", has_next=True),
        "two": search_page([PULLS[3]], count=3),
    }
    pages[failed_cursor] = None
    fake_gh(monkeypatch, search_pages=pages)

    assert_incomplete_digest(capsys)


@pytest.mark.parametrize("problem", ["graphql-errors", "invalid-timestamp", "incomplete-labels"])
def test_digest_rejects_malformed_search_data(monkeypatch, capsys, problem):
    page = search_page([PULLS[0]], count=1)
    node = page["data"]["search"]["nodes"][0]
    if problem == "graphql-errors":
        page["errors"] = [{"message": "Search failed"}]
    elif problem == "invalid-timestamp":
        node["mergedAt"] = "invalid"
    else:
        node["labels"]["totalCount"] += 1
    fake_gh(monkeypatch, search_pages={None: page})

    assert_incomplete_digest(capsys)


def window_search(pulls, requests, *, on_first_page=None):
    def search(query, cursor):
        qualifier = query.rsplit(" merged:", 1)[1]
        start_text, end_text = qualifier.split("..")
        start = datetime.fromisoformat(start_text)
        end = datetime.fromisoformat(end_text)
        matching = [pull for pull in pulls if start <= datetime.fromisoformat(pull["merged_at"]) <= end]
        offset = int(cursor) if cursor else 0
        stop = min(offset + 100, len(matching))
        requests.append((start, end, len(matching)))
        if len(requests) == 1 and on_first_page is not None:
            on_first_page()
        return search_page(matching[offset:stop], count=len(matching), cursor=str(stop), has_next=stop < len(matching))

    return search


def test_digest_closed_window_ignores_merge_during_paging(monkeypatch, capsys):
    pulls = [pull_on(number, "main") for number in range(100, 201)]
    late_pull = {**pull_on(201, "main"), "merged_at": (NOW + timedelta(seconds=1)).isoformat()}
    requests = []
    search = window_search(pulls, requests, on_first_page=lambda: pulls.append(late_pull))
    fake_gh(monkeypatch, extra_pulls=pulls, search=search)

    assert workflow_approval_digest.main(["--repo", "example/project"]) == 0, "A later merge changed the search count."
    assert requests == [(NOW - timedelta(days=7), NOW, 101)] * 2
    assert len(re.findall(r"^\| \d+ \|", capsys.readouterr().out, re.MULTILINE)) == 101


def test_digest_splits_busy_window_and_lists_each_merge_once(monkeypatch, capsys):
    start = NOW - timedelta(days=7)
    midpoint = start + (NOW - start) / 2
    pulls = []
    for number in range(100, 1600):
        days = 0 if number == 849 else -1 if number < 849 else 1
        pulls.append({**pull_on(number, "main"), "merged_at": (midpoint + timedelta(days=days)).isoformat()})
    requests = []
    fake_gh(monkeypatch, extra_pulls=pulls, search=window_search(pulls, requests))

    assert workflow_approval_digest.main(["--repo", "example/project"]) == 0, "A busy window must be split."
    rows = re.findall(r"^\| (\d+) \|", capsys.readouterr().out, re.MULTILINE)
    assert sorted(map(int, rows)) == list(range(100, 1600))
    assert requests == [(start, NOW, 1500)] + [(start, midpoint, 750)] * 8 + [(midpoint, NOW, 751)] * 8


def test_digest_rejects_an_hour_with_too_many_merges(monkeypatch, capsys):
    start = NOW - timedelta(days=1)
    pulls = [
        {**pull_on(number, "main"), "merged_at": (start + timedelta(seconds=number)).isoformat()}
        for number in range(100, 1101)
    ]
    requests = []
    fake_gh(monkeypatch, extra_pulls=pulls, search=window_search(pulls, requests), window_days=1)

    assert workflow_approval_digest.main(["--repo", "example/project", "--days", "1"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "Could not build a complete workflow approval digest.\n"
    assert timedelta(hours=1) <= requests[-1][1] - requests[-1][0] < timedelta(hours=2), (
        "The search must narrow the window to the minimum span before giving up."
    )


def test_digest_stops_at_total_search_request_bound(monkeypatch, capsys):
    monkeypatch.setattr(workflow_approval_digest, "SEARCH_REQUEST_LIMIT", 2, raising=False)
    midpoint = NOW - timedelta(days=3, hours=12)
    pulls = [
        {
            **pull_on(number, "main"),
            "merged_at": (midpoint + timedelta(days=-1 if number < 601 else 1)).isoformat(),
        }
        for number in range(100, 1101)
    ]
    requests = []
    fake_gh(monkeypatch, extra_pulls=pulls, search=window_search(pulls, requests))

    assert_incomplete_digest(capsys)
    assert len(requests) == 2, "Both the oversized root request and a child page must count toward the bound."


def test_digest_rejects_split_when_parent_and_children_disagree(monkeypatch, capsys):
    start = NOW - timedelta(days=7)
    midpoint = start + (NOW - start) / 2
    requests = []
    pages = {
        (start, NOW): search_page([], count=1001),
        (start, midpoint): search_page([], count=0),
        (midpoint, NOW): search_page([], count=0),
    }

    def search(query, cursor):
        assert cursor is None
        bounds = tuple(map(datetime.fromisoformat, query.rsplit(" merged:", 1)[1].split("..")))
        requests.append(bounds)
        return pages[bounds]

    fake_gh(monkeypatch, search=search)

    assert_incomplete_digest(capsys)
    assert requests == [(start, NOW), (start, midpoint), (midpoint, NOW)]


def test_digest_rejects_node_past_search_range_end(monkeypatch, capsys):
    too_late = {**pull_on(16, "main"), "merged_at": (NOW + timedelta(seconds=1)).isoformat()}
    fake_gh(monkeypatch, search_pages={None: search_page([PULLS[0], too_late], count=2)})

    assert_incomplete_digest(capsys)


def test_digest_uses_fixed_end_and_accepts_matching_split_counts(monkeypatch, capsys):
    end = NOW - timedelta(hours=12)
    start = end - timedelta(days=7)
    midpoint = start + (end - start) / 2
    pulls = [
        {
            **pull_on(number, "main"),
            "merged_at": (midpoint + timedelta(days=-1 if number < 601 else 1)).isoformat(),
        }
        for number in range(100, 1101)
    ]
    pulls.append(pull_on(1101, "main"))
    requests = []
    fake_gh(monkeypatch, extra_pulls=pulls, search=window_search(pulls, requests), window_end=end)

    argv = ["--repo", "example/project", "--until", end.isoformat()]
    assert workflow_approval_digest.main(argv) == 0
    assert requests == [(start, end, 1001)] + [(start, midpoint, 501)] * 6 + [(midpoint, end, 500)] * 5
    output = capsys.readouterr().out
    assert output.splitlines()[0] == (
        f"# Workflow approval digest: {start:%Y-%m-%dT%H:%M:%SZ} to {end:%Y-%m-%dT%H:%M:%SZ} UTC"
    )
    assert sorted(map(int, re.findall(r"^\| (\d+) \|", output, re.MULTILINE))) == list(range(100, 1101))


def test_digest_searches_full_explicit_since_until_window(monkeypatch, capsys):
    end = NOW - timedelta(hours=12)
    start = end - timedelta(days=10)
    at_cutoff = {**pull_on(16, "main"), "merged_at": start.isoformat()}
    after_cutoff = {**pull_on(17, "main"), "merged_at": (start + timedelta(seconds=1)).isoformat()}
    pulls = [at_cutoff, after_cutoff]
    fake_gh(
        monkeypatch,
        extra_pulls=pulls,
        search_pages={None: search_page(pulls, count=2)},
        window_start=start,
        window_end=end,
    )

    assert (
        workflow_approval_digest.main(
            ["--repo", "example/project", "--since", start.isoformat(), "--until", end.isoformat()]
        )
        == 0
    )

    output = capsys.readouterr().out
    assert (
        output.splitlines()[0]
        == f"# Workflow approval digest: {start:%Y-%m-%dT%H:%M:%SZ} to {end:%Y-%m-%dT%H:%M:%SZ} UTC"
    )
    assert "| 16 |" not in output
    assert "| 17 |" in output


def test_digest_rejects_explicit_days_with_since(monkeypatch, capsys):
    calls = fake_gh(monkeypatch)
    since = (NOW - timedelta(days=1)).isoformat()

    assert workflow_approval_digest.main(["--repo", "example/project", "--since", since, "--days", "7"]) == 2
    captured = capsys.readouterr()
    assert calls == []
    assert captured.out == ""
    assert "--since" in captured.err and "--days" in captured.err


def test_digest_heading_keeps_fractional_window_bounds(monkeypatch, capsys):
    end = NOW - timedelta(hours=1, microseconds=500000)
    start = end - timedelta(days=1, microseconds=250000)
    fake_gh(
        monkeypatch,
        search_pages={None: search_page([], count=0)},
        window_start=start,
        window_end=end,
    )

    assert (
        workflow_approval_digest.main(
            ["--repo", "example/project", "--since", start.isoformat(), "--until", end.isoformat()]
        )
        == 0
    )

    heading = capsys.readouterr().out.splitlines()[0]
    start_text = start.isoformat().replace("+00:00", "Z")
    end_text = end.isoformat().replace("+00:00", "Z")
    assert "." in start_text and "." in end_text
    assert heading == f"# Workflow approval digest: {start_text} to {end_text} UTC"


def test_digest_rejects_equal_since_and_until(monkeypatch, capsys):
    end = NOW - timedelta(hours=1)
    calls = fake_gh(monkeypatch, search_pages={None: search_page([], count=0)}, window_end=end)
    date = end.isoformat()

    assert workflow_approval_digest.main(["--repo", "example/project", "--since", date, "--until", date]) == 2
    captured = capsys.readouterr()
    assert calls == []
    assert captured.out == ""
    assert "Invalid date range" in captured.err


def test_digest_anchors_days_on_until(monkeypatch, capsys):
    end = NOW - timedelta(days=1)
    start = end - timedelta(days=2)
    pull = {**pull_on(16, "main"), "merged_at": (start + timedelta(hours=1)).isoformat()}
    fake_gh(
        monkeypatch,
        extra_pulls=[pull],
        search_pages={None: search_page([pull], count=1)},
        window_start=start,
        window_end=end,
    )

    assert workflow_approval_digest.main(["--repo", "example/project", "--days", "2", "--until", end.isoformat()]) == 0
    output = capsys.readouterr().out
    assert (
        output.splitlines()[0]
        == f"# Workflow approval digest: {start:%Y-%m-%dT%H:%M:%SZ} to {end:%Y-%m-%dT%H:%M:%SZ} UTC"
    )
    assert "| 16 |" in output


def test_digest_rejects_split_missing_a_parent_pr_with_matching_counts(monkeypatch, capsys):
    start = NOW - timedelta(days=7)
    midpoint = start + (NOW - start) / 2
    pulls = [
        {
            **pull_on(number, "main"),
            "merged_at": (midpoint + timedelta(days=-1 if number < 601 else 1)).isoformat(),
        }
        for number in range(100, 1101)
    ]
    requests = []
    pages = window_search(pulls, requests)

    def search(query, cursor):
        page = pages(query, cursor)
        if len(requests) == 1:
            node = page["data"]["search"]["nodes"][0]
            node["number"] = 1101
            node["headRefOid"] = head_for(1101)
        return page

    fake_gh(monkeypatch, extra_pulls=pulls, search=search)

    assert_incomplete_digest(capsys)
    assert requests == [(start, NOW, 1001)] + [(start, midpoint, 501)] * 6 + [(midpoint, NOW, 500)] * 5


@pytest.mark.parametrize(
    ("since", "until"),
    [
        (NOW - timedelta(hours=1), NOW - timedelta(hours=2)),
        (NOW - timedelta(days=1), NOW + timedelta(seconds=1)),
        (None, "0001-01-04T00:00:00Z"),
        (NOW - timedelta(days=1), "0001-01-01T00:00:00+01:00"),
    ],
    ids=["before-since", "future", "days-before-minimum", "overflow"],
)
def test_digest_rejects_invalid_until(monkeypatch, capsys, since, until):
    calls = fake_gh(monkeypatch)
    until_text = until if isinstance(until, str) else until.isoformat()
    lower_bound = ["--days", "7"] if since is None else ["--since", since.isoformat()]
    argv = ["--repo", "example/project", *lower_bound, "--until", until_text]

    assert workflow_approval_digest.main(argv) == 2
    captured = capsys.readouterr()
    assert not calls
    assert captured.out == ""
    assert "Invalid date range" in captured.err


@pytest.mark.parametrize(
    "window",
    [["--days", "99999999"], ["--since", "0001-01-01T00:00:00+01:00"], ["--since", "10000-01-01"]],
    ids=["days-overflow", "since-overflow", "since-invalid"],
)
def test_digest_rejects_out_of_range_window(monkeypatch, capsys, window):
    fake_gh(monkeypatch)

    assert workflow_approval_digest.main(["--repo", "example/project", *window]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Invalid date range" in captured.err


def test_days_excludes_older_merged_pull_requests(monkeypatch, capsys):
    class SubsecondDateTime(FrozenDateTime):
        @classmethod
        def now(cls, tz=None):
            return super().now(tz) + timedelta(microseconds=500_000)

    fake_gh(monkeypatch)
    monkeypatch.setattr(workflow_approval_digest, "datetime", SubsecondDateTime)
    original = PULLS[0]["merged_at"]
    # The search includes this timestamp, which precedes the exact window by half a second.
    PULLS[0]["merged_at"] = (NOW - timedelta(days=7)).isoformat().replace("+00:00", "Z")
    try:
        assert workflow_approval_digest.main(["--repo", "example/project", "--days", "7"]) == 0
        assert "Example 11" not in capsys.readouterr().out
    finally:
        PULLS[0]["merged_at"] = original


def test_cutoff_excludes_pre_guard_pull_requests_and_counts_them(monkeypatch, capsys):
    # Widen the window so it still reaches GUARD_START as the real date moves past it.
    days = (NOW - workflow_approval_digest.GUARD_START).days + 2
    fake_gh(monkeypatch, window_days=days)
    old_dates = [PULLS[number - 11]["merged_at"] for number in (11, 12)]
    PULLS[0]["merged_at"] = workflow_approval_digest.GUARD_START.isoformat().replace("+00:00", "Z")
    PULLS[1]["merged_at"] = (
        (workflow_approval_digest.GUARD_START + timedelta(seconds=1)).isoformat().replace("+00:00", "Z")
    )
    try:
        assert workflow_approval_digest.main(["--repo", "example/project", "--days", str(days)]) == 0
        output = capsys.readouterr().out
        assert "Excluded 1 merged protected pull request(s)" in output
        assert "at or before the cutoff" in output
        assert "Example 11" not in output
        assert "Example 12" in output
    finally:
        PULLS[0]["merged_at"], PULLS[1]["merged_at"] = old_dates


def test_title_with_three_backticks_uses_a_longer_fence(monkeypatch, capsys):
    fake_gh(monkeypatch)
    original = PULLS[-1]["title"]
    PULLS[-1]["title"] = "value with ``` run"
    try:
        assert workflow_approval_digest.main(["--repo", "example/project"]) == 0
        row = next(line for line in capsys.readouterr().out.splitlines() if line.startswith("| 14 |"))
        assert "| 14 | ```` value with ``` run ```` |" in row
    finally:
        PULLS[-1]["title"] = original


def test_script_path_help_works_from_another_directory(tmp_path):
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--help"],
        cwd=tmp_path,
        capture_output=True,
        check=False,
        text=True,
    )

    assert result.returncode == 0
    assert "usage:" in result.stdout
    assert "--since" in result.stdout


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="Without a shell, Windows resolves gh to an executable only, so a script shim on PATH cannot stand in for it.",
)
def test_script_path_runs_with_fake_gh_from_another_directory(tmp_path):
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake_gh_script = fake_bin / "fake_gh.py"
    earliest_end = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    fake_gh_script.write_text(
        "from datetime import datetime, timedelta, timezone\n"
        "import json\n"
        "import sys\n"
        "endpoint = sys.argv[2]\n"
        "if endpoint == 'repos/example/project':\n"
        "    print(json.dumps({'default_branch': 'main'}))\n"
        "elif endpoint == 'graphql':\n"
        "    query = next(arg for arg in sys.argv if arg.startswith('searchQuery='))\n"
        "    end = datetime.fromisoformat(query.rsplit('..', 1)[1])\n"
        f"    assert datetime.fromisoformat({earliest_end!r}) <= end <= datetime.now(timezone.utc)\n"
        "    start = end - timedelta(days=7)\n"
        "    assert query == ('searchQuery=repo:example/project is:pr is:merged merged:'\n"
        "                     f'{start:%Y-%m-%dT%H:%M:%SZ}..{end:%Y-%m-%dT%H:%M:%SZ}')\n"
        "    print(json.dumps({'data': {'search': {'issueCount': 0, 'nodes': [],\n"
        "        'pageInfo': {'hasNextPage': False, 'endCursor': None}}}}))\n"
        "else:\n"
        "    raise SystemExit(1)\n",
        encoding="utf-8",
    )
    fake_gh = fake_bin / "gh"
    fake_gh.write_text(
        f'#!/bin/sh\nexec "{sys.executable}" "{fake_gh_script}" "$@"\n',
        encoding="utf-8",
    )
    fake_gh.chmod(0o755)
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["PATH"] = str(fake_bin) + os.pathsep + env.get("PATH", "")

    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--repo", "example/project"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        check=False,
        text=True,
    )

    assert result.returncode == 0
    assert "# Workflow approval digest:" in result.stdout
    assert "0 with a success approval status" in result.stdout
