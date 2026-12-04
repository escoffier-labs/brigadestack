#!/usr/bin/env python3
"""Print an audit digest of merged pull requests with workflow approvals."""

import argparse
from collections.abc import Callable
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path
import re
import subprocess
import sys
from typing import NamedTuple
import unicodedata

# Support execution by path from outside the repository as well as package imports.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts import workflow_guard

REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
GUARD_START = datetime(2026, 11, 22, 3, 47, 17, tzinfo=timezone.utc)


SEARCH_LIMIT = 1000
SEARCH_PAGE_SIZE = 100
SEARCH_MIN_SPAN = timedelta(hours=1)
SEARCH_REQUEST_LIMIT = 128
SEARCH_QUERY = """
query($searchQuery: String!, $cursor: String, $pageSize: Int!) {
  search(type: ISSUE, query: $searchQuery, first: $pageSize, after: $cursor) {
    issueCount
    pageInfo { hasNextPage endCursor }
    nodes {
      ... on PullRequest {
        number
        title
        baseRefName
        mergedAt
        headRefOid
        labels(first: 100) { totalCount nodes { name } }
      }
    }
  }
}
"""


class MergedPull(NamedTuple):
    number: int
    title: str
    base: str
    merged_at: datetime
    head_sha: str
    labels: set[str]


def code_span(value: str) -> str:
    cleaned = []
    for char in value:
        if char in "\n\r\t":
            cleaned.append(" ")
        elif unicodedata.category(char) != "Cc":
            cleaned.append(char)
    text = "".join(cleaned)
    runs = re.findall(r"`+", text)
    delimiter = "`" * (max(map(len, runs), default=0) + 1)
    padding = " " if runs or text.startswith(" ") or text.endswith(" ") else ""
    text = text.replace("|", "\\|")
    return f"{delimiter}{padding}{text}{padding}{delimiter}"


def parse_timestamp(value: object) -> datetime:
    if not isinstance(value, str):
        raise ValueError("Invalid timestamp.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("Invalid timestamp.") from exc
    if parsed.tzinfo is None:
        raise ValueError("Invalid timestamp.")
    return parsed.astimezone(timezone.utc)


def parse_since(value: str) -> datetime:
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        return datetime.combine(date.fromisoformat(value), time.min, timezone.utc)
    return parse_timestamp(value)


def parse_merged_pull(pull: object) -> MergedPull:
    if not isinstance(pull, dict):
        raise ValueError("Invalid pull request entry.")
    number, title, base, head_sha = (pull.get(key) for key in ("number", "title", "baseRefName", "headRefOid"))
    if (
        type(number) is not int
        or number < 1
        or not isinstance(title, str)
        or not isinstance(base, str)
        or not base
        or not isinstance(head_sha, str)
        or not workflow_guard.COMMIT_SHA.fullmatch(head_sha)
    ):
        raise ValueError("Invalid pull request entry.")
    merged_at = parse_timestamp(pull.get("mergedAt"))
    labels = pull.get("labels")
    nodes = workflow_guard.object_field(labels, "nodes")
    count = workflow_guard.object_field(labels, "totalCount")
    if not isinstance(nodes, list) or type(count) is not int or len(nodes) != count:
        raise ValueError("Incomplete pull request labels.")
    names: set[str] = set()
    for label in nodes:
        name = workflow_guard.object_field(label, "name")
        if not isinstance(name, str) or not name or name in names:
            raise ValueError("Invalid pull request labels.")
        names.add(name)
    return MergedPull(number, title, base, merged_at, head_sha, names)


def format_search_time(timestamp: datetime) -> str:
    return timestamp.isoformat(timespec="seconds").replace("+00:00", "Z")


def search_range(
    repo: str, start: datetime, end: datetime, request: Callable[..., object]
) -> tuple[int, dict[int, MergedPull]]:
    start_iso = format_search_time(start)
    end_iso = format_search_time(end)
    flags = (
        "-f",
        f"query={SEARCH_QUERY}",
        "-f",
        f"searchQuery=repo:{repo} is:pr is:merged merged:{start_iso}..{end_iso}",
        "-F",
        f"pageSize={SEARCH_PAGE_SIZE}",
    )
    pulls: dict[int, MergedPull] = {}
    cursors: set[str] = set()
    cursor_flags: tuple[str, ...] = ()
    expected_count = None
    for _ in range(SEARCH_LIMIT // SEARCH_PAGE_SIZE):
        response = request(*flags, *cursor_flags)
        if not isinstance(response, dict) or "errors" in response:
            raise ValueError("Invalid pull request search response.")
        search = workflow_guard.object_field(response.get("data"), "search")
        if not isinstance(search, dict):
            raise ValueError("Invalid pull request search response.")
        count, nodes, page_info = (search.get(key) for key in ("issueCount", "nodes", "pageInfo"))
        if type(count) is not int or count < 0:
            raise ValueError("Invalid pull request search count.")
        if expected_count is None:
            expected_count = count
        if count != expected_count or not isinstance(nodes, list) or len(nodes) > SEARCH_PAGE_SIZE:
            raise ValueError("Invalid pull request search page.")
        for node in nodes:
            pull = parse_merged_pull(node)
            if not start <= pull.merged_at <= end:
                raise ValueError("Pull request merge timestamp is outside the search range.")
            if pull.number in pulls:
                raise ValueError("Duplicate pull request search entry.")
            pulls[pull.number] = pull

        has_next = workflow_guard.object_field(page_info, "hasNextPage")
        if type(has_next) is not bool:
            raise ValueError("Invalid pull request search page.")
        if count > SEARCH_LIMIT:
            return count, pulls
        if has_next is False and len(pulls) == expected_count:
            return count, pulls
        cursor = workflow_guard.object_field(page_info, "endCursor")
        if has_next is not True or len(pulls) >= expected_count or not nodes:
            raise ValueError("Incomplete pull request search.")
        if not isinstance(cursor, str) or not cursor or cursor in cursors:
            raise ValueError("Pull request search cursor did not advance.")
        cursors.add(cursor)
        cursor_flags = ("-f", f"cursor={cursor}")

    raise ValueError("Pull request search exceeded its page limit.")


def merged_pull_requests(repo: str, start: datetime, end: datetime) -> list[MergedPull]:
    remaining = SEARCH_REQUEST_LIMIT

    def request(*flags: str) -> object:
        nonlocal remaining
        if remaining <= 0:
            raise ValueError("Pull request search exceeded its request limit.")
        remaining -= 1
        return workflow_guard.gh_api("graphql", *flags)

    def collect(lower: datetime, upper: datetime) -> dict[int, MergedPull]:
        count, observed = search_range(repo, lower, upper, request)
        if count <= SEARCH_LIMIT:
            return observed

        span = upper - lower
        if span < 2 * SEARCH_MIN_SPAN:
            raise ValueError("Pull request search count exceeds the cap at the minimum span.")
        midpoint = (lower + span / 2).replace(microsecond=0)
        pulls = collect(lower, midpoint)
        for number, pull in collect(midpoint, upper).items():
            # Both halves include the midpoint, so its merges may appear twice.
            pulls.setdefault(number, pull)
        if len(pulls) != count:
            raise ValueError("Split pull request search count does not match its parent.")
        if not observed.keys() <= pulls.keys():
            raise ValueError("Split pull request search omitted a pull request from its parent.")
        return pulls

    # Partition at the API's second precision. The caller applies the exact digest window.
    return list(collect(start.replace(microsecond=0), end.replace(microsecond=0)).values())


def approval_record(repo: str, head_sha: str, number: int, base: str, *, allow_legacy: bool) -> tuple[str, str] | None:
    status = workflow_guard.matching_approval_status(
        repo, head_sha, number, scope=workflow_guard.base_scope(base), allow_legacy=allow_legacy
    )
    if status is None:
        return None
    created_at = status.get("created_at")
    written_at = parse_timestamp(created_at).isoformat().replace("+00:00", "Z")
    is_success = workflow_guard.is_success_approval(status)
    return ("yes" if is_success else "no", written_at)


def table(rows: list[tuple[int, str, str, str, str, str, str, str]]) -> str:
    lines = [
        "| # | Pull request | Base | Merged (UTC) | Protected files | Success approval | Status written (UTC) | Label present |",
        "| ---: | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for number, title, base, merged_at, files, approval, written_at, has_label in rows:
        # Code spans display pull request titles literally in the table.
        lines.append(
            f"| {number} | {code_span(title)} | {code_span(base)} | {merged_at} | {files} | {approval} | {written_at} | {has_label} |"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, metavar="OWNER/NAME")
    parser.add_argument("--days", type=int, help="Days to look back from the end (default: 7).")
    parser.add_argument("--since", metavar="ISO-DATE", help="Exclusive start of the audit window.")
    parser.add_argument("--until", metavar="ISO-DATETIME", help="End of the audit window (default: current UTC time).")
    args = parser.parse_args(argv)
    if not REPO.fullmatch(args.repo) or (args.days is not None and args.days < 1):
        print("Invalid repository or day range.", file=sys.stderr)
        return 2
    if args.since is not None and args.days is not None:
        print("--since and --days cannot be used together.", file=sys.stderr)
        return 2

    now = datetime.now(timezone.utc)
    try:
        end = now if args.until is None else parse_timestamp(args.until)
        if args.since is None:
            days = 7 if args.days is None else args.days
            start = end - timedelta(days=days)
            since = GUARD_START
        else:
            since = start = parse_since(args.since)
        if not start < end <= now:
            raise ValueError("Window end is outside the date range.")
    except (ValueError, OverflowError):
        print("Invalid date range for --days, --since or --until.", file=sys.stderr)
        return 2

    try:
        repository = workflow_guard.gh_api(f"repos/{args.repo}")
        default_branch = workflow_guard.object_field(repository, "default_branch")
        if not isinstance(default_branch, str) or not default_branch:
            raise ValueError("Invalid repository response.")
        pulls = merged_pull_requests(args.repo, start, end)
        status_rows = []
        missing_rows = []
        excluded_before_cutoff = 0
        for pull in pulls:
            number, base, merged_at = pull.number, pull.base, pull.merged_at
            if not start <= merged_at <= end or not workflow_guard.is_allowed_base(base, default_branch):
                continue
            paths, head_sha = workflow_guard.read_pull_request(args.repo, number, base)
            if head_sha != pull.head_sha:
                raise ValueError("Pull request head changed while building the digest.")
            protected = workflow_guard.protected_paths(paths)
            if not protected:
                continue
            if merged_at <= since:
                excluded_before_cutoff += 1
                continue
            approval = approval_record(args.repo, head_sha, number, base, allow_legacy=base == default_branch)
            row = (
                number,
                pull.title,
                base,
                merged_at.isoformat().replace("+00:00", "Z"),
                ", ".join(code_span(path) for path in protected),
                approval[0] if approval is not None else "no",
                approval[1] if approval is not None else "none",
                "yes" if workflow_guard.APPROVAL_LABEL in pull.labels else "no",
            )
            (status_rows if approval is not None else missing_rows).append(row)
    except (OSError, ValueError, OverflowError, KeyError, TypeError, subprocess.SubprocessError):
        print("Could not build a complete workflow approval digest.", file=sys.stderr)
        return 2

    heading_start, heading_end = (bound.isoformat().replace("+00:00", "Z") for bound in (start, end))
    print(f"# Workflow approval digest: {heading_start} to {heading_end} UTC")
    cutoff = since.isoformat().replace("+00:00", "Z")
    print(
        f"Cutoff: {cutoff}. Excluded {excluded_before_cutoff} merged protected pull request(s) in this date range because they merged at or before the cutoff."
    )
    success_count = sum(row[5] == "yes" for row in status_rows)
    print(
        f"\n{success_count} with a success approval status; {len(status_rows) - success_count} with a non-success status; "
        f"{len(missing_rows)} with no approval status."
    )
    print("\n## Protected pull requests with an approval status\n")
    print(table(status_rows))
    print("\n## Merged protected pull requests with no approval status\n")
    print(table(missing_rows))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
