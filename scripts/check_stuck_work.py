#!/usr/bin/env python3
"""Check a bounded set of Brigade PRs and T3 conductor threads once."""

import argparse
import hashlib
import json
import os
import re
import sqlite3
import subprocess
from collections import Counter
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

HOST = "github.com"
REPO = "escoffier-labs/brigadestack"
OWNER, NAME = REPO.split("/")
BASE = "main"
GUARD = "workflow-guard"
GATES = {
    GUARD: ("Workflow guard", ("pull_request_target",)),
    "ci-gate": ("ci", ("pull_request", "workflow_dispatch")),
}
THREAD_LIMIT = 20
SCHEDULE_LIMIT = 500
PR_LIMIT = 30
REPORT_PR_PAGE_SIZE = 10
STATE_LIMIT = 2048
QUOTA_FLOOR = 300
STALE_AFTER = timedelta(minutes=30)
MAX_FIX_SNAPSHOT_AGE = timedelta(minutes=2)
ACTIVE = {"preparing", "queued", "starting", "running", "waiting"}
ENDED = {"idle", "completed", "interrupted", "failed", "cancelled", "rolled_back"}
WORKFLOW_PATH = {
    GUARD: ".github/workflows/workflow-guard.yml",
    "ci-gate": ".github/workflows/ci.yml",
}
HEAD_OID = re.compile(r"[0-9a-f]{40}")
QUEUE_STATES = ("AWAITING_CHECKS", "LOCKED", "MERGEABLE", "QUEUED", "UNMERGEABLE")
ALLOWED_PR = re.compile(r"([1-9][0-9]*):([0-9a-f]{40})")
ACTIONS_PATH = re.compile(
    rf"/{re.escape(REPO)}/actions/runs/(?P<run>[1-9][0-9]*)"
    r"(?:/attempts/(?P<attempt>[1-9][0-9]*))?(?:/job/(?P<job>[1-9][0-9]*))?"
)
PR_URL = f"https://{HOST}/{REPO}/pull/"
PR_QUERY_FIELDS = """      nodes {
        id number url state baseRefName isDraft updatedAt headRefOid
        isCrossRepository isInMergeQueue isMergeQueueEnabled
        authorAssociation headRepository { nameWithOwner }
        mergeable mergeStateStatus reviewDecision
        mergeQueueEntry { state enqueuedAt }
        autoMergeRequest { enabledAt mergeMethod }
        commits(last: 1) { nodes { commit {
          oid
          statusCheckRollup {
            state
            contexts(first: 100) {
              pageInfo { hasNextPage }
              nodes {
                ... on CheckRun {
                  id name status conclusion completedAt startedAt detailsUrl
                  checkSuite {
                    status
                    matchingPullRequests(first: 2, baseRefName: $base, states: OPEN) {
                      nodes { number } pageInfo { hasNextPage }
                    }
                    workflowRun {
                      url runNumber runAttempt updatedAt event file { path } workflow { name }
                    }
                  }
                }
                ... on StatusContext { context state createdAt }
              }
            }
          }
        } } }
      }
    }
  }
}
"""
READ_QUERY = (
    """
query($owner: String!, $name: String!, $base: String!, $limit: Int!) {
  rateLimit { cost remaining resetAt }
  repository(owner: $owner, name: $name) {
    nameWithOwner autoMergeAllowed squashMergeAllowed
    mergeQueue(branch: $base) {
      configuration { mergeMethod }
      entries(first: $limit) {
        pageInfo { hasNextPage }
        nodes { state enqueuedAt pullRequest { id number baseRefName headRefOid } }
      }
    }
    pullRequests(first: $limit, states: OPEN, baseRefName: $base,
                 orderBy: {field: UPDATED_AT, direction: DESC}) {
      pageInfo { hasNextPage }
"""
    + PR_QUERY_FIELDS
)
REPORT_QUERY = (
    """
query($owner: String!, $name: String!, $base: String!, $limit: Int!,
      $prLimit: Int!, $after: String, $includeQueue: Boolean!) {
  rateLimit { cost remaining resetAt }
  repository(owner: $owner, name: $name) {
    nameWithOwner
    mergeQueue(branch: $base) @include(if: $includeQueue) {
      configuration { mergeMethod }
      entries(first: $limit) {
        pageInfo { hasNextPage }
        nodes { state enqueuedAt pullRequest { id number baseRefName headRefOid } }
      }
    }
    pullRequests(first: $prLimit, after: $after, states: OPEN, baseRefName: $base,
                 orderBy: {field: CREATED_AT, direction: ASC}) {
      pageInfo { hasNextPage endCursor }
"""
    + PR_QUERY_FIELDS
)
ENQUEUE_MUTATION = """
mutation($input: EnqueuePullRequestInput!) {
  enqueuePullRequest(input: $input) {
    mergeQueueEntry {
      state jump
      headCommit { oid }
      pullRequest { id baseRefName }
    }
  }
}
"""


class SourceError(Exception):
    """A source failed or returned an unexpected response."""


class Report:
    def __init__(self, now):
        self.now = now
        self.findings = []
        self.threads = []
        self.complete = True
        self.action_failed = False
        self.quota = {}
        self.prs_scanned = 0
        self.schedules_scanned = 0

    def add(self, code, message, **evidence):
        self.findings.append({"code": code, "message": message, **evidence})

    def gap(self, code, message, **evidence):
        self.complete = False
        self.add(code, message, **evidence)

    def output(self, as_json, apply):
        result = {
            "schema_version": 1,
            "observed_at": stamp(self.now),
            "repository": REPO,
            "base": BASE,
            "coverage_complete": self.complete,
            "apply_requested": apply,
            "rate_limit": self.quota,
            "prs_scanned": self.prs_scanned,
            "schedules_scanned": self.schedules_scanned,
            "threads": self.threads,
            "findings": self.findings,
        }
        if as_json:
            print(json.dumps(result, indent=2))
            return
        coverage = "complete within bounds" if self.complete else "incomplete"
        print(f"{REPO}/{BASE} at {result['observed_at']} | coverage {coverage}")
        print(f"{self.prs_scanned} PRs, {len(self.threads)} conductor threads, {self.schedules_scanned} schedules")
        for item in self.findings + self.threads:
            details = {
                key: value for key, value in item.items() if key not in {"code", "message"} and value is not None
            }
            label = item.get("code", "conductor_status")
            print(f"{label}  {item.get('message', '')}  {json.dumps(details, sort_keys=True)}")


def utc_now():
    return datetime.now(timezone.utc)


def stamp(value):
    return value.isoformat().replace("+00:00", "Z") if value else None


def timestamp(value):
    if isinstance(value, str):
        try:
            result = datetime.fromisoformat(value)
            if result.tzinfo is not None:
                return result.astimezone(timezone.utc)
        except (ValueError, OverflowError):
            pass
    return None


def minutes(delta):
    return max(0, int(delta.total_seconds() // 60))


def obj(value):
    return value if isinstance(value, dict) else {}


def objects(value):
    return isinstance(value, list) and all(isinstance(item, dict) for item in value)


def connection(value):
    value = obj(value)
    nodes = value.get("nodes")
    has_next = obj(value.get("pageInfo")).get("hasNextPage")
    if not objects(nodes) or type(has_next) is not bool:
        raise SourceError("missing connection nodes or pagination metadata")
    return nodes, has_next


def command(argv, *, env=None, body=None, expect_json=True, timeout=20):
    try:
        result = subprocess.run(
            argv,
            env=env,
            input=body,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        raise SourceError(f"{argv[0]} is unavailable") from None
    except subprocess.TimeoutExpired:
        raise SourceError(f"{argv[0]} timed out") from None
    except (OSError, UnicodeError):
        raise SourceError(f"{argv[0]} could not be read or started") from None
    if result.returncode:
        raise SourceError(f"{argv[0]} exited {result.returncode}")  # stderr can contain private data.
    if expect_json:
        try:
            value = json.loads(result.stdout)
        except ValueError:
            raise SourceError(f"{argv[0]} returned invalid JSON") from None
        if not isinstance(value, dict) or value.get("errors") or value.get("error"):
            raise SourceError(f"{argv[0]} reported an API error")
        return value
    return None


def github_read(query, *fields):
    payload = command(
        [
            "octopool",
            "gh",
            "api",
            "graphql",
            "--hostname",
            HOST,
            "--method",
            "POST",
            "--header",
            "Cache-Control: no-cache",
            "-f",
            f"query={query}",
            "-f",
            f"owner={OWNER}",
            "-f",
            f"name={NAME}",
            "-f",
            f"base={BASE}",
            "-F",
            f"limit={PR_LIMIT}",
            *fields,
        ],
        env={**os.environ, "OCTOPOOL_NO_FALLBACK": "1", "OCTOPOOL_FRESH": "1"},
    )
    return obj(payload.get("data"))


def github_repository(data):
    repo = obj(data.get("repository"))
    if str(repo.get("nameWithOwner", "")).casefold() != REPO:
        raise SourceError("repository identity could not be verified")
    return repo


def github_quota_ok(report):
    remaining = report.quota.get("remaining")
    if type(remaining) is int and remaining >= QUOTA_FLOOR:
        return True
    report.gap("github_quota_low_or_unknown", "GitHub quota is low or unavailable. Wait for reset.", floor=QUOTA_FLOOR)
    return False


def valid_report_pr_identity(pr):
    number, pr_id, head = pr.get("number"), pr.get("id"), pr.get("headRefOid")
    return (
        type(number) is int
        and number > 0
        and isinstance(pr_id, str)
        and bool(pr_id.strip())
        and pr.get("url") == f"{PR_URL}{number}"
        and pr.get("baseRefName") == BASE
        and pr.get("state") == "OPEN"
        and isinstance(head, str)
        and HEAD_OID.fullmatch(head) is not None
    )


def report_pr_pages(report):
    first_repo = {}
    prs = []
    cursors = set()
    after = []
    cost = 0
    page_count = PR_LIMIT // REPORT_PR_PAGE_SIZE
    for index in range(page_count):
        data = github_read(
            REPORT_QUERY,
            "-F",
            f"prLimit={REPORT_PR_PAGE_SIZE}",
            "-F",
            f"includeQueue={'true' if index == 0 else 'false'}",
            *after,
        )
        quota = obj(data.get("rateLimit"))
        page_cost = quota.get("cost")
        if type(page_cost) is not int or page_cost < 0:
            cost = None
        elif cost is not None:
            cost += page_cost
        report.quota = {**quota, "cost": cost}
        quota_ok = github_quota_ok(report)

        repo = github_repository(data)
        if index == 0:
            first_repo = repo
        pulls = obj(repo.get("pullRequests"))
        page, more = connection(pulls)
        if len(page) > REPORT_PR_PAGE_SIZE:
            raise SourceError("PR page exceeds the requested size")
        if not all(valid_report_pr_identity(pr) for pr in page):
            raise SourceError("PR page contains an invalid open PR identity")
        prs.extend(page)
        if len(unique_pr_rows(report, prs)) != len(prs):
            raise SourceError("PR pages contain duplicate identities")
        if not more:
            return first_repo, prs, False

        cursor = obj(pulls.get("pageInfo")).get("endCursor")
        if not page or not isinstance(cursor, str) or not cursor.strip() or cursor in cursors:
            raise SourceError("PR page cursor is absent or repeated, or the page is empty")
        if index + 1 < page_count and not quota_ok:
            return {}, [], False
        cursors.add(cursor)
        after = ["-f", f"after={cursor}"]
    return first_repo, prs, True


def read_github(report, *, paged=False):
    try:
        if paged:
            repo, prs, truncated = report_pr_pages(report)
        else:
            data = github_read(READ_QUERY)
            repo = github_repository(data)
            prs, truncated = connection(repo.get("pullRequests"))
            report.quota = obj(data.get("rateLimit"))
    except SourceError as exc:
        report.gap("github_snapshot_unavailable", "Check the fresh Octopool GitHub route.", error=str(exc))
        return {}, []
    report.prs_scanned = len(prs)
    if truncated:
        limit_name = "report page limit" if paged else "single-page limit"
        report.gap("pr_page_truncated", f"Open main PRs exceed the {limit_name}.", limit=PR_LIMIT)
    if not paged:
        github_quota_ok(report)
    return repo, prs


def unique_pr_rows(report, rows):
    numbers = Counter(row["number"] for row in rows if type(row.get("number")) is int)
    ids = Counter(row["id"] for row in rows if isinstance(row.get("id"), str) and row["id"])
    unique = []
    repeated = set()
    for row in rows:
        number, pr_id = row.get("number"), row.get("id")
        if (type(number) is int and numbers[number] > 1) or (isinstance(pr_id, str) and ids[pr_id] > 1):
            repeated.add(number if type(number) is int else None)
        else:
            unique.append(row)
    for number in sorted(repeated, key=lambda value: (value is None, value)):
        report.gap("pr_snapshot_duplicate", "GitHub returned duplicate PR records.", pr=number)
    return unique


def latest_gate(contexts, name):
    """Order Actions runs by workflow sequence and attempt, including queued jobs."""
    ranked = {}
    check_ids = set()
    workflow_name, events = GATES[name]
    for check in contexts:
        if check.get("name", check.get("context")) != name:
            continue
        suite = obj(check.get("checkSuite"))
        run = obj(suite.get("workflowRun"))
        order = (run.get("runNumber"), run.get("runAttempt"))
        check_id = check.get("id")
        if (
            obj(run.get("workflow")).get("name") != workflow_name
            or run.get("event") not in events
            or obj(run.get("file")).get("path") != WORKFLOW_PATH[name]
            or any(type(part) is not int or part < 1 for part in order)
            or not isinstance(check_id, str)
            or not check_id
            or check_id in check_ids
            or order in ranked
        ):
            raise SourceError("gate history has duplicate or unverified workflow runs")
        ranked[order] = check
        check_ids.add(check_id)
    return ranked[max(ranked)] if ranked else None


def completed(check, conclusion):
    return check.get("status") == "COMPLETED" and check.get("conclusion") == conclusion


def action_url(value, *, job):
    if not isinstance(value, str):
        return None
    try:
        url = urlsplit(value)
        match = ACTIONS_PATH.fullmatch(url.path)
        if url.scheme == "https" and url.netloc == HOST and match and bool(match["job"]) == job:
            return match, parse_qs(url.query, keep_blank_values=True)
    except ValueError:
        pass
    return None


def guard_target(check, number):
    """Bind the immutable job to this run and its PR event."""
    suite = obj(check.get("checkSuite"))
    run = obj(suite.get("workflowRun"))
    run_url = action_url(run.get("url"), job=False)
    job_url = action_url(check.get("detailsUrl"), job=True)
    if not run_url or not job_url or suite.get("status") != "COMPLETED":
        return None
    run_path, job_path = run_url[0], job_url[0]
    attempt = run["runAttempt"]
    if run_path["run"] != job_path["run"] or any(
        path["attempt"] not in (None, str(attempt)) for path in (run_path, job_path)
    ):
        return None
    matching_prs = job_url[1].get("pr")
    if matching_prs is not None:
        if matching_prs != [str(number)]:
            return None
    else:
        try:
            prs, truncated = connection(suite.get("matchingPullRequests"))
        except SourceError:
            return None
        if truncated or [item.get("number") for item in prs] != [number]:
            return None
    return run_path["run"], attempt, job_path["job"]


def valid_queue_entry(entry, now):
    enqueued_at = timestamp(obj(entry).get("enqueuedAt"))
    return enqueued_at is not None and enqueued_at <= now and entry.get("state") in QUEUE_STATES


def branch_queue_entries(report, repo, pulls):
    if not repo:
        return None  # The GitHub read already marked coverage incomplete.
    if "mergeQueue" in repo and repo["mergeQueue"] is None:
        return {}
    try:
        nodes, truncated = connection(obj(repo.get("mergeQueue")).get("entries"))
        if truncated or len(nodes) > PR_LIMIT:
            raise SourceError("queue entries exceed the single-page limit")
        open_numbers = {pull["number"] for pull in pulls if type(pull.get("number")) is int}
        entries = {}
        ids = set()
        for entry in nodes:
            linked_pr = obj(entry.get("pullRequest"))
            number, pr_id = linked_pr.get("number"), linked_pr.get("id")
            head = linked_pr.get("headRefOid")
            if (
                type(number) is not int
                or number < 1
                or number not in open_numbers
                or number in entries
                or not isinstance(pr_id, str)
                or not pr_id
                or pr_id in ids
                or linked_pr.get("baseRefName") != BASE
                or not isinstance(head, str)
                or not HEAD_OID.fullmatch(head)
                or not valid_queue_entry(entry, report.now)
            ):
                raise SourceError("queue entry identity or state is invalid or duplicated")
            ids.add(pr_id)
            entries[number] = entry
    except SourceError as exc:
        report.gap("queue_snapshot_incomplete", "Check the bounded main merge queue snapshot.", error=str(exc))
        return None
    return entries


def pr_queue_entry(report, pr, entries):
    direct = pr["mergeQueueEntry"]
    if direct is not None and not valid_queue_entry(direct, report.now):
        raise SourceError("invalid PR queue entry")
    if entries is None:
        return direct  # A validated positive is usable even when the branch page is unavailable.
    listed = entries.get(pr["number"])
    if listed is None:
        if direct is not None or any(entry["pullRequest"]["id"] == pr.get("id") for entry in entries.values()):
            raise SourceError("PR queue membership disagrees with the branch queue")
        return None
    linked_pr = listed["pullRequest"]
    if linked_pr["id"] != pr.get("id") or linked_pr["headRefOid"] != pr["headRefOid"]:
        raise SourceError("branch queue entry does not match the exact PR head")
    if direct is not None and (
        direct["state"] != listed["state"] or timestamp(direct["enqueuedAt"]) != timestamp(listed["enqueuedAt"])
    ):
        raise SourceError("PR queue entry state or time disagrees with the branch queue")
    # The branch can expose an exact entry while the two PR fields both report absence.
    return direct or {"state": listed["state"], "enqueuedAt": listed["enqueuedAt"]}


def pr_snapshot(report, pr, held_prs, entries, queue_enabled):
    number, head = pr.get("number"), pr.get("headRefOid")
    if (
        type(number) is not int
        or number < 1
        or pr.get("url") != f"{PR_URL}{number}"
        or pr.get("baseRefName") != BASE
        or pr.get("state") != "OPEN"
        or type(pr.get("isDraft")) is not bool
        or type(pr.get("isMergeQueueEnabled")) is not bool
        or "mergeQueueEntry" not in pr
        or pr.get("isInMergeQueue") is not (pr.get("mergeQueueEntry") is not None)
        or not isinstance(head, str)
        or not HEAD_OID.fullmatch(head)
    ):
        report.gap("pr_snapshot_unverified", "Check open PR identity and state on GitHub.", pr=number)
        return None

    try:
        if entries is not None and pr["isMergeQueueEnabled"] is not queue_enabled:
            raise SourceError("PR queue policy disagrees with the branch queue")
        queue = pr_queue_entry(report, pr, entries)
    except SourceError as exc:
        report.gap(
            "pr_queue_unverified", "Check the PR and main queue membership on GitHub.", pr=number, error=str(exc)
        )
        return None

    evidence = {"pr": number, "head": head, "url": pr["url"]}
    held = number in held_prs
    if held:
        report.add("pr_held", "A local --hold-pr excludes this PR from repair.", **evidence)

    nodes = obj(pr.get("commits")).get("nodes")
    commit = obj(nodes[0].get("commit")) if objects(nodes) and len(nodes) == 1 else {}
    if commit.get("oid") != head:
        report.gap(
            "head_check_mismatch", "GitHub did not return checks for the advertised PR head.", pr=number, head=head
        )
        return None

    raw_rollup = commit.get("statusCheckRollup")
    if "statusCheckRollup" not in commit or (raw_rollup is not None and not isinstance(raw_rollup, dict)):
        report.gap("check_page_incomplete", "GitHub omitted the current-head check rollup.", pr=number, head=head)
        return None
    rollup = obj(raw_rollup)
    try:
        contexts, truncated = connection(rollup.get("contexts")) if rollup else ([], False)
    except SourceError:
        contexts, truncated = [], True
    if truncated:
        report.gap(
            "check_page_incomplete",
            "Check contexts for the current head are missing or truncated.",
            pr=number,
            head=head,
        )
        return None

    gates = {}
    for name in GATES:
        try:
            gates[name] = latest_gate(contexts, name) or {}
        except SourceError as exc:
            report.gap(
                "gate_ambiguous",
                "Inspect the current-head gate history on GitHub.",
                pr=number,
                gate=name,
                error=str(exc),
            )
            gates[name] = {}

    if rollup.get("state") == "SUCCESS" and all(completed(check, "SUCCESS") for check in gates.values()):
        times = [timestamp(check.get("completedAt")) for check in gates.values()]
        green_since = max(times) if all(times) else None
        if not green_since or green_since > report.now:
            report.gap(
                "green_time_unavailable",
                "Required gate completion time is missing or future-dated.",
                pr=number,
                head=head,
            )
            green_since = None
    else:
        green_since = None

    auto = obj(pr.get("autoMergeRequest"))
    if not held and green_since and entries is not None and queue is None:
        report.add(
            "green_without_queue",
            "Review why this green head has no queue entry and confirm merge intent.",
            **evidence,
            gates_green_since=stamp(green_since),
            green_minutes=minutes(report.now - green_since),
            auto_merge_enabled_at=auto.get("enabledAt"),
            pr_updated_at=pr.get("updatedAt"),
            merge_state=pr.get("mergeStateStatus"),
        )

    guard = gates[GUARD]
    guard_cancelled = completed(guard, "CANCELLED")
    target = guard_target(guard, number) if guard_cancelled else None
    if not held and guard_cancelled:
        report.add(
            "workflow_guard_cancelled",
            "Inspect the latest Workflow guard check for this head.",
            **evidence,
            cancelled_at=guard.get("completedAt"),
            check_url=guard.get("detailsUrl"),
            run_id=target[0] if target else None,
            attempt=target[1] if target else None,
            job_id=target[2] if target else None,
        )

    activity = [pr.get("updatedAt"), auto.get("enabledAt"), obj(queue).get("enqueuedAt")]
    for check in contexts:
        run = obj(obj(check.get("checkSuite")).get("workflowRun"))
        activity.extend(
            (check.get("createdAt"), check.get("startedAt"), check.get("completedAt"), run.get("updatedAt"))
        )
    times = [timestamp(value) for value in activity if value is not None]
    last_activity = max(times) if times and all(times) and timestamp(pr.get("updatedAt")) else None
    fingerprint = hashlib.sha256(
        json.dumps(
            [
                head,
                pr.get("mergeStateStatus"),
                pr.get("reviewDecision"),
                obj(queue),
                auto.get("enabledAt"),
                rollup.get("state"),
                sorted(json.dumps(item, sort_keys=True) for item in contexts),
            ],
            sort_keys=True,
        ).encode()
    ).hexdigest()
    return {
        "pr": pr,
        "evidence": evidence,
        "green_since": green_since,
        "queued": queue is not None,
        "guard_cancelled": guard_cancelled,
        "guard_target": target,
        "last_activity": last_activity,
        "fingerprint": fingerprint,
    }


def open_state(path):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        pass
    else:
        os.close(fd)
    db = sqlite3.connect(path, timeout=2)
    try:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS observations (
                kind TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL,
                changed TEXT NOT NULL, seen TEXT NOT NULL, changes INTEGER NOT NULL,
                PRIMARY KEY (kind, key)
            );
            CREATE TABLE IF NOT EXISTS attempts (
                key TEXT PRIMARY KEY, job TEXT UNIQUE
            );
            """
        )
    except sqlite3.Error:
        db.close()
        raise
    return db


def observe(db, kind, key, value, seen, first_changed):
    """Record changes atomically and return the change time, count, and whether the key was new."""
    if db is None:
        return first_changed, 0, False
    with db:
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute(
            "SELECT value, changed, seen, changes FROM observations WHERE kind=? AND key=?", (kind, key)
        ).fetchone()
        changed, count = first_changed, 0
        if prior:
            old_value, changed_at, old_seen, count = prior
            changed = timestamp(changed_at)
            previous_seen = timestamp(old_seen)
            if changed is None or previous_seen is None or type(count) is not int or count < 0:
                raise sqlite3.DatabaseError("invalid checker observation")
            if previous_seen >= seen or old_value == value:
                value, seen = old_value, max(previous_seen, seen)
            else:
                changed, count = seen, count + 1
        db.execute(
            "INSERT OR REPLACE INTO observations VALUES (?, ?, ?, ?, ?, ?)",
            (kind, key, value, changed.isoformat(), seen.isoformat(), count),
        )
        db.execute(
            "DELETE FROM observations WHERE rowid IN ("
            " SELECT rowid FROM observations ORDER BY julianday(seen) DESC, rowid DESC LIMIT -1 OFFSET ?)",
            (STATE_LIMIT,),
        )
    return changed, count, prior is None


def read_schedules(path, thread_ids, report, state):
    scheduled_wakes = {}
    unknown = set()
    if not thread_ids:
        return scheduled_wakes, unknown
    try:
        with closing(sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
            placeholders = ",".join("?" for _ in thread_ids)
            rows = db.execute(
                f"""SELECT task_id, thread_id, enabled, schedule_json, next_run_at, run_count, updated_at, last_run_at
                FROM scheduled_tasks WHERE thread_id IN ({placeholders})
                ORDER BY task_id LIMIT ?""",
                (*thread_ids, SCHEDULE_LIMIT + 1),
            ).fetchall()
    except (OSError, ValueError, sqlite3.Error):
        report.gap("schedule_snapshot_unavailable", "Supply the selected threads' T3 statev2 database with --t3-db.")
        return scheduled_wakes, set(thread_ids)
    if len(rows) > SCHEDULE_LIMIT:
        report.gap("schedule_snapshot_truncated", "Reduce the selected conductor threads.", limit=SCHEDULE_LIMIT)
        unknown.update(thread_ids)

    report.schedules_scanned = min(len(rows), SCHEDULE_LIMIT)
    for task, thread, enabled, raw, next_run, runs, updated, last_run in rows[:SCHEDULE_LIMIT]:
        try:
            schedule = obj(json.loads(raw))
        except (TypeError, ValueError):
            schedule = {}
        due = timestamp(next_run)
        kind = schedule.get("type")
        run_at = timestamp(schedule.get("runAt")) if kind == "once" else None
        last_started = timestamp(last_run)
        executed_once = run_at and last_started and run_at <= last_started <= report.now
        if enabled not in (0, 1) or kind not in ("once", "interval", "fixed_time", "webhook") or (next_run and not due):
            report.gap(
                "schedule_snapshot_invalid",
                "Inspect the schedule and its next run time in T3.",
                thread=thread,
                task=task,
            )
            unknown.add(thread)
            continue
        if enabled and kind != "webhook":
            if due:
                wake = "future_schedule" if due > report.now else "due_schedule"
                scheduled_wakes.setdefault(thread, set()).add(wake)
            elif not executed_once:
                report.gap(
                    "schedule_due_unknown",
                    "Check the enabled schedule's next run time in T3.",
                    thread=thread,
                    task=task,
                )
                unknown.add(thread)
        if kind != "once":
            continue
        updated_at = timestamp(updated)
        if not run_at or not updated_at or type(runs) is not int or runs < 0:
            report.gap(
                "one_shot_snapshot_invalid",
                "Inspect the one-shot schedule's run time and counter.",
                thread=thread,
                task=task,
            )
            unknown.add(thread)
            continue
        try:
            _, observed, _ = observe(state, "schedule", task, stamp(run_at), updated_at, updated_at)
        except sqlite3.Error:
            report.gap("state_unavailable", "Could not persist schedule history.", task=task)
            observed = 0
        if observed > 3:
            report.add(
                "one_shot_rearmed",
                "Inspect repeated rearms on this one-shot schedule.",
                thread=thread,
                task=task,
                rearms_at_least=observed,
                run_count=runs,
                observed_run_at_changes=observed,
                run_at=stamp(run_at),
                next_run_at=stamp(due),
                last_run_at=last_run,
                history="lower_bound",
            )
    return scheduled_wakes, unknown


class T3Threads:
    def __init__(self, report, path):
        self.report = report
        self.path = path
        self.threads = {}

    def get(self, thread_id):
        if thread_id not in self.threads:
            if len(self.threads) >= THREAD_LIMIT * 2:
                self.report.gap(
                    "thread_snapshot_limit", "Delegate snapshots exceeded the per-pass limit.", thread=thread_id
                )
                return None
            try:
                payload = command(["t3", "thread", "show", "--messages", "0", "--json", thread_id], timeout=5)
                thread = obj(payload.get("thread"))
                if thread.get("threadId") != thread_id or thread.get("status") not in ACTIVE | ENDED:
                    raise SourceError("unverified thread identity or status")
                self.threads[thread_id] = thread
            except SourceError as exc:
                self.threads[thread_id] = None
                self.report.gap(
                    "thread_snapshot_unavailable",
                    "Check T3 access and thread identity.",
                    thread=thread_id,
                    error=str(exc),
                )
        return self.threads[thread_id]

    def has_remote_delegate(self, thread_id, task_id):
        if not isinstance(task_id, str) or not task_id.strip():
            return False
        try:
            with closing(sqlite3.connect(self.path.absolute().as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
                rows = db.execute(
                    """SELECT json_extract(item, '$.origin') = 'app_owned'
                           AND json_type(item, '$.childThreadId') = 'null'
                           AND json_type(item, '$.remoteChild') = 'object'
                           AND json_type(item, '$.remoteChild.environmentId') = 'text'
                           AND json_type(item, '$.remoteChild.threadId') = 'text',
                           json_extract(item, '$.remoteChild.environmentId'),
                           json_extract(item, '$.remoteChild.threadId')
                    FROM (
                        SELECT CASE WHEN typeof(payload_json) = 'text' AND json_valid(payload_json)
                                    THEN payload_json END AS item
                        FROM orchestration_v2_projection_turn_items
                        WHERE thread_id = ? AND turn_item_id = ? AND type = 'subagent' AND status = 'running'
                        LIMIT 2
                    )""",
                    (thread_id, task_id),
                ).fetchall()
        except (OSError, ValueError, sqlite3.Error):
            return False
        if len(rows) != 1 or rows[0][0] != 1:
            return False
        _, environment_id, child_id = rows[0]
        return bool(environment_id.strip() and child_id.strip())


def watch_status(report, stored, linked_pr, snapshot, thread):
    watch_at = timestamp(linked_pr.get("watchStartedAt"))
    activity = snapshot["last_activity"] if snapshot else None
    if not watch_at or not activity or max(watch_at, activity) > report.now:
        report.gap(
            "watch_activity_unavailable",
            "Check the watch start and current-head GitHub activity for this PR.",
            thread=thread,
            pr=linked_pr.get("number"),
            repository=linked_pr.get("repository"),
        )
        return
    observed = max(watch_at, activity)
    try:
        changed, _, _ = observe(
            stored,
            "watch",
            f"{thread}:{linked_pr['number']}:{stamp(watch_at)}",
            snapshot["fingerprint"],
            report.now,
            observed,
        )
    except sqlite3.Error:
        report.gap("state_unavailable", "Could not persist the watch fingerprint.", thread=thread)
        return
    quiet_since = max(changed, observed)
    if report.now - quiet_since > STALE_AFTER:
        report.add(
            "stale_pr_watch",
            "Check whether the PR watch still has work to wake the conductor for.",
            **snapshot["evidence"],
            thread=thread,
            watch_started_at=stamp(watch_at),
            last_github_activity_at=stamp(activity),
            quiet_since=stamp(quiet_since),
            quiet_minutes=minutes(report.now - quiet_since),
        )


def external_watch_notice(report, state, thread, repository, number, watch_at, *, dedupe):
    started = stamp(watch_at)
    if dedupe and state is not None:
        key = json.dumps([thread, repository, number, started])
        try:
            _, _, first_seen = observe(state, "external_watch", key, "", report.now, report.now)
        except sqlite3.Error:
            report.add(
                "external_watch_notice_unavailable", "Could not persist the external watch notice.", thread=thread
            )
        else:
            if not first_seen:
                return
    report.add(
        "watch_repository_out_of_scope",
        "This watch can wake the conductor. Its PR activity is outside the checker repository.",
        thread=thread,
        pr=number,
        repository=repository,
        watch_started_at=started,
    )


def inspect_thread(report, t3, thread, schedules, prs, state, *, dedupe_external_watches):
    thread_id = thread["threadId"]
    scheduled_wakes, unknown_schedules = schedules
    wakes = set(scheduled_wakes.get(thread_id, ()))
    unknown = thread_id in unknown_schedules
    pr_links, pending = thread.get("pullRequests"), thread.get("pendingBackgroundTasks")
    requests, waiting = thread.get("pendingRequestCount"), thread.get("blockedOnThreadWait")
    if (
        not objects(pr_links)
        or not objects(pending)
        or type(requests) is not int
        or requests < 0
        or type(waiting) is not bool
        or type(thread.get("archived")) is not bool
        or type(thread.get("settled")) is not bool
        or "activeRunId" not in thread
    ):
        report.gap(
            "thread_snapshot_incomplete",
            "T3 did not return all fields needed to classify this conductor.",
            thread=thread_id,
        )
        report.threads.append({"thread": thread_id, "disposition": "wake_unknown", "wakes": []})
        return

    if waiting:
        wakes.add("thread_wait")
    open_count = 0
    pr_unknown = False
    for link in pr_links:
        status = link.get("state")
        if status == "open":
            open_count += 1
            if link.get("watching") is True:
                wakes.add("pr_watch")
                repository = link.get("repository")
                number = link.get("number")
                watch_at = timestamp(link.get("watchStartedAt"))
                valid_github_watch = (
                    link.get("host") == HOST
                    and isinstance(repository, str)
                    and re.fullmatch(r"[a-zA-Z0-9-]+/[a-zA-Z0-9_.-]+", repository)
                    and type(number) is int
                    and number > 0
                )
                if valid_github_watch and repository.casefold() != REPO and watch_at and watch_at <= report.now:
                    external_watch_notice(
                        report,
                        state,
                        thread_id,
                        repository.casefold(),
                        number,
                        watch_at,
                        dedupe=dedupe_external_watches,
                    )
                else:
                    snapshot = prs.get(number) if valid_github_watch else None
                    watch_status(report, state, link, snapshot, thread_id)
            elif link.get("watching") is not False:
                pr_unknown = True
        elif status not in ("closed", "merged"):
            pr_unknown = True

    if pr_unknown:
        unknown = True
        report.gap("thread_pr_state_unknown", "Check linked pull request and watch state in T3.", thread=thread_id)
    stated_count = thread.get("openPullRequestCount")
    if type(stated_count) is int and open_count != stated_count:
        unknown = True
        report.gap(
            "thread_pr_state_unknown", "T3's open PR count exceeds or disagrees with its links.", thread=thread_id
        )

    for task in pending:
        if task.get("kind") != "subagent":
            continue
        child_id = task.get("childThreadId")
        if child_id is None and t3.has_remote_delegate(thread_id, task.get("taskId")):
            wakes.add("remote_delegate_completion")
            continue
        child = (
            t3.get(child_id)
            if isinstance(child_id, str) and child_id and not child_id.startswith("-") and child_id != thread_id
            else None
        )
        if child is None or type(child.get("archived")) is not bool or type(child.get("settled")) is not bool:
            unknown = True
            report.gap(
                "delegate_wake_unknown",
                "Check whether the pending delegate can still wake this conductor.",
                thread=thread_id,
            )
        elif (
            not child.get("archived")
            and not child.get("settled")
            and (child["status"] in ACTIVE or child.get("activeRunId") or child.get("blockedOnThreadWait") is True)
        ):
            wakes.add("delegate_completion")

    inflight = bool(open_count or requests or pending)
    if thread["archived"] or thread["settled"]:
        disposition = "out_of_scope"
    elif thread["status"] in ACTIVE or thread["activeRunId"]:
        disposition = "active"
    elif wakes:
        disposition = "waiting_for_wake"
    elif unknown:
        disposition = "wake_unknown"
    elif not inflight:
        disposition = "finished_no_inflight"
    else:
        disposition = "ended_without_wake"
        report.add(
            "conductor_without_wake",
            "Inspect an ended conductor with in-flight work and no observed wake.",
            thread=thread_id,
            status=thread["status"],
            latest_run=thread.get("latestRunId"),
            open_prs=open_count,
            pending_requests=requests,
            pending_tasks=len(pending),
        )
    report.threads.append(
        {"thread": thread_id, "disposition": disposition, "wakes": sorted(wakes), "inflight": inflight}
    )


def reserve_attempt(db, key, job=None):
    """Claim before sending. A failed or interrupted request is intentionally not retried."""
    with db:
        db.execute("BEGIN IMMEDIATE")
        if db.execute("SELECT 1 FROM attempts WHERE key=? OR job=?", (key, job)).fetchone():
            return False
        if db.execute("SELECT COUNT(*) FROM attempts").fetchone()[0] >= STATE_LIMIT:
            raise SourceError("repair ledger has reached its retention limit")
        db.execute("INSERT INTO attempts (key, job) VALUES (?, ?)", (key, job))
    return True


def request_rerun(report, state, snapshot):
    evidence = snapshot["evidence"]
    target = snapshot["guard_target"]
    if not target:
        report.add("guard_rerun_unverified", "Confirm the exact run, attempt, and PR job on GitHub.", **evidence)
        return False
    run_id, attempt, job = target
    key = f"guard:{REPO}:{evidence['head']}:{run_id}:{attempt}"
    try:
        if not reserve_attempt(state, key, f"{REPO}:{job}"):
            report.add(
                "guard_rerun_already_attempted", "Inspect the prior rerun before intervening.", **evidence, job_id=job
            )
            return False
    except (SourceError, sqlite3.Error) as exc:
        report.gap("repair_ledger_unavailable", "Cannot durably reserve a guard rerun.", error=str(exc))
        return False
    try:
        command(
            ["gh", "api", "--hostname", HOST, "--method", "POST", f"repos/{REPO}/actions/jobs/{job}/rerun"],
            expect_json=False,
        )
    except SourceError as exc:
        report.action_failed = True
        report.add(
            "guard_rerun_failed", "Verify the job state before a manual retry.", **evidence, job_id=job, error=str(exc)
        )
    else:
        report.add(
            "guard_rerun_requested",
            "GitHub accepted the rerun request for the exact guard job.",
            **evidence,
            job_id=job,
        )
    return True


def request_enqueue(report, state, snapshot):
    pr = snapshot["pr"]
    evidence = snapshot["evidence"]
    auto = pr["autoMergeRequest"]
    key = f"queue:{REPO}:{pr['number']}:{evidence['head']}:{auto['enabledAt']}"
    try:
        if not reserve_attempt(state, key):
            report.add("queue_repair_already_attempted", "Inspect the prior queue repair on GitHub.", **evidence)
            return
    except (SourceError, sqlite3.Error) as exc:
        report.gap("repair_ledger_unavailable", "Cannot durably reserve a queue repair.", error=str(exc))
        return
    inputs = {
        "pullRequestId": pr["id"],
        "expectedHeadOid": evidence["head"],
        "jump": False,
    }
    try:
        value = command(
            ["gh", "api", "graphql", "--hostname", HOST, "--method", "POST", "--input", "-"],
            body=json.dumps({"query": ENQUEUE_MUTATION, "variables": {"input": inputs}}),
        )
        entry = obj(obj(obj(value.get("data")).get("enqueuePullRequest")).get("mergeQueueEntry"))
    except SourceError as exc:
        report.action_failed = True
        report.add(
            "queue_repair_failed",
            "GitHub rejected or did not confirm enqueue. Check the PR on GitHub.",
            **evidence,
            error=str(exc),
        )
        return

    response_pr = obj(entry.get("pullRequest"))
    if (
        response_pr.get("id") != pr["id"]
        or response_pr.get("baseRefName") != BASE
        or obj(entry.get("headCommit")).get("oid") != evidence["head"]
        or entry.get("jump") is not False
        or not entry.get("state")
    ):
        report.action_failed = True
        report.add(
            "queue_repair_unconfirmed", "GitHub did not confirm the ordinary queue entry for this head.", **evidence
        )
    else:
        report.add("queue_repair_enqueued", "GitHub confirmed the ordinary queue entry for this head.", **evidence)


def apply_repairs(report, state, repo, prs, allowed, clock):
    if not report.complete:
        report.add("apply_report_only", "Resolve coverage or quota gaps before applying repairs.")
        return
    runnable = []
    for number, head in allowed.items():
        snapshot = prs.get(number)
        if not snapshot or snapshot["evidence"]["head"] != head:
            report.add(
                "authorized_head_not_observed", "Check the authorized PR and exact head SHA.", pr=number, head=head
            )
            continue
        pr = snapshot["pr"]
        if (
            pr["isDraft"]
            or snapshot["queued"]
            or pr.get("isCrossRepository") is not False
            or str(obj(pr.get("headRepository")).get("nameWithOwner", "")).casefold() != REPO
            or pr.get("authorAssociation") not in {"MEMBER", "OWNER", "COLLABORATOR"}
            or sum(item["evidence"]["head"] == head for item in prs.values()) != 1
        ):
            report.add(
                "repair_pr_ineligible",
                "Inspect draft, queue, ownership, and shared-head state.",
                **snapshot["evidence"],
            )
            continue
        runnable.append(snapshot)

    def fresh():
        if timedelta() <= clock() - report.now <= MAX_FIX_SNAPSHOT_AGE:
            return True
        report.gap("repair_snapshot_expired", "Take a fresh single-pass snapshot before applying another repair.")
        return False

    guard_requested = False
    for snapshot in runnable:
        if snapshot["guard_cancelled"]:
            if not report.complete or not fresh():
                return
            guard_requested |= request_rerun(report, state, snapshot)

    for snapshot in runnable:
        if not snapshot["green_since"]:
            continue
        evidence = snapshot["evidence"]
        if guard_requested:
            report.add(
                "queue_repair_deferred",
                "A guard rerun was requested in this pass. Recheck on a later pass.",
                **evidence,
            )
            continue
        if not report.complete or not fresh():
            return
        pr, green = snapshot["pr"], snapshot["green_since"]
        auto = obj(pr.get("autoMergeRequest"))
        enabled = timestamp(auto.get("enabledAt"))
        updated = timestamp(pr.get("updatedAt"))
        queue_method = obj(obj(repo.get("mergeQueue")).get("configuration")).get("mergeMethod")
        if (
            pr.get("isMergeQueueEnabled") is not True
            or repo.get("autoMergeAllowed") is not True
            or repo.get("squashMergeAllowed") is not True
            or queue_method != "SQUASH"
            or auto.get("mergeMethod") != "SQUASH"
            or not enabled
            or not updated
            or report.now - max(green, enabled, updated) <= STALE_AFTER
            or not pr.get("id")
            or pr.get("mergeable") != "MERGEABLE"
            or pr.get("mergeStateStatus") != "CLEAN"
            or "reviewDecision" not in pr
            or pr["reviewDecision"] not in (None, "APPROVED")
        ):
            report.add(
                "queue_repair_ineligible",
                "Check the existing intent, age, merge eligibility, and main squash queue.",
                **evidence,
            )
            continue
        request_enqueue(report, state, snapshot)


@contextmanager
def checker_state(path, t3_db, report):
    db = None
    try:
        if path.resolve() == t3_db.resolve() or (path.exists() and t3_db.exists() and path.samefile(t3_db)):
            raise SourceError("checker state path must differ from the T3 database")
        db = open_state(path)
    except (SourceError, OSError, sqlite3.Error, ValueError) as exc:
        report.gap("state_unavailable", "Use a writable, separate checker state file.", error=type(exc).__name__)
    try:
        yield db
    finally:
        if db is not None:
            db.close()


def main(argv=None, *, clock=utc_now):
    state_dir = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state")
    t3_dir = Path(os.environ.get("T3CODE_HOME") or Path.home() / ".t3")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--thread", action="append", default=[], help="Explicit conductor thread ID, repeatable.")
    parser.add_argument(
        "--t3-db", type=Path, default=t3_dir / "userdata" / "statev2.sqlite", help="Read-only T3 database."
    )
    parser.add_argument(
        "--state",
        type=Path,
        default=state_dir / "brigade" / "stuck-work.sqlite",
        help="Local observation and repair ledger.",
    )
    parser.add_argument("--json", action="store_true", help="Emit a versioned JSON report.")
    parser.add_argument(
        "--dedupe-external-watches", action="store_true", help="Remember external watch notices for a notification run."
    )
    parser.add_argument(
        "--apply", action="store_true", help="Attempt eligible repairs for explicitly allowed PR heads."
    )
    parser.add_argument(
        "--allow-pr",
        action="append",
        default=[],
        metavar="NUMBER:FULL_HEAD",
        help="Exact Brigade PR and head, repeatable with --apply.",
    )
    parser.add_argument(
        "--hold-pr",
        action="append",
        default=[],
        metavar="NUMBER",
        help="Report a Brigade PR as held and exclude it from repair, repeatable.",
    )
    args = parser.parse_args(argv)
    thread_ids = list(dict.fromkeys(args.thread))
    if len(thread_ids) > THREAD_LIMIT or any(
        not item or len(item) > 200 or item.startswith("-") for item in thread_ids
    ):
        parser.error(f"supply up to {THREAD_LIMIT} valid conductor thread IDs")
    if args.apply != bool(args.allow_pr):
        parser.error("--apply and at least one --allow-pr NUMBER:FULL_HEAD must be used together")
    allowed = {}
    for item in args.allow_pr:
        match = ALLOWED_PR.fullmatch(item)
        if not match or len(match[1]) > 10 or int(match[1]) in allowed:
            parser.error("--allow-pr requires a unique positive PR number and full lowercase head SHA")
        allowed[int(match[1])] = match[2]
    if len(allowed) > PR_LIMIT:
        parser.error(f"supply up to {PR_LIMIT} authorized PRs")

    if any(not re.fullmatch(r"[1-9][0-9]{0,9}", item) for item in args.hold_pr):
        parser.error("--hold-pr requires a positive PR number")
    held_prs = {int(item) for item in args.hold_pr}

    report = Report(clock())
    repo, nodes = read_github(report, paged=not args.apply)
    entries = branch_queue_entries(report, repo, nodes)
    queue_enabled = repo.get("mergeQueue") is not None
    prs = {}
    for item in unique_pr_rows(report, nodes):
        snapshot = pr_snapshot(report, item, held_prs, entries, queue_enabled)
        if snapshot:
            prs[item["number"]] = snapshot

    with checker_state(args.state, args.t3_db, report) as state:
        if not thread_ids:
            report.gap(
                "conductor_threads_unselected", "Select conductor threads with --thread to check T3 watches and wakes."
            )
        schedules = read_schedules(args.t3_db, thread_ids, report, state)
        t3 = T3Threads(report, args.t3_db)
        selected = [t3.get(thread_id) for thread_id in thread_ids]
        for thread in selected:
            if thread:
                inspect_thread(
                    report, t3, thread, schedules, prs, state, dedupe_external_watches=args.dedupe_external_watches
                )
        if args.apply:
            repairable = {number: head for number, head in allowed.items() if number not in held_prs}
            apply_repairs(report, state, repo, prs, repairable, clock)

    report.output(args.json, args.apply)
    return 0 if report.complete and not report.action_failed else 2


if __name__ == "__main__":
    raise SystemExit(main())
