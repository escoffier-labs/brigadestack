"""Collect one Worklore candidate observation on a trusted operator node."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

from .claude_actions_evidence import _provider_id, _repository, _sha, _text
from .github_reader import GitHubReader

MAX_CHECKS = 12
MAX_PREDECESSORS = 12
MAX_LOOKUPS = 64
MAX_AGE_SECONDS = 300
WORKFLOW_PATH = re.compile(r"\.github/workflows/[A-Za-z0-9_.-]{1,100}\.ya?ml")
BRANCH = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./-]{0,254}")
# These rules do not define required PR checks. A required-workflow rule
# needs different evidence. Unfamiliar rules make the lookup incomplete.
_NON_CHECK_RULES = {
    "creation",
    "update",
    "deletion",
    "required_linear_history",
    "required_signatures",
    "pull_request",
    "non_fast_forward",
    "required_deployments",
    "code_scanning",
    "commit_message_pattern",
    "commit_author_email_pattern",
    "committer_email_pattern",
    "branch_name_pattern",
    "tag_name_pattern",
    "file_path_restriction",
    "max_file_path_length",
    "file_extension_restriction",
    "max_file_size",
    "merge_queue",
}
WAIT_REASONS = frozenset(
    {
        "candidate-unavailable",
        "candidate-changed",
        "predecessor-unavailable",
        "required-scope-unknown",
        "check-unproven",
        "lookup-unavailable",
        "lookup-incomplete",
    }
)


@dataclass(frozen=True)
class ExpectedCheck:
    """Operator policy pinned independently of the candidate and check-run names."""

    app_id: int
    workflow_id: int
    path: str
    blob: str

    def __post_init__(self) -> None:
        if (
            _provider_id(self.app_id) is None
            or _provider_id(self.workflow_id) is None
            or not isinstance(self.path, str)
            or not WORKFLOW_PATH.fullmatch(self.path)
            or _sha(self.blob) is None
            or self.blob != self.blob.lower()
        ):
            raise ValueError("invalid expected GitHub check provenance")


class _Unknown(ValueError):
    """Bounded reason safe to return to the Hub."""


def _obj(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _provider_repo(value: Any) -> str | None:
    return _repository(_obj(value).get("full_name"))


class _Lookup:
    def __init__(self, reader: GitHubReader) -> None:
        self.reader = reader
        self.remaining = MAX_LOOKUPS
        self.deadline = time.monotonic() + MAX_AGE_SECONDS

    def get(self, suffix: str, *, complete_page: bool = False, **params: str | int) -> tuple[Any, Mapping[str, str]]:
        if self.remaining <= 0 or time.monotonic() >= self.deadline:
            raise _Unknown("lookup-incomplete")
        self.remaining -= 1
        try:
            response = self.reader.get(
                f"/repos/{self.reader.repository}{suffix}",
                params=params,
                max_bytes=2 * 1024 * 1024,
                max_age=0,
                merge_gating_reason="revision-bound Worklore checks",
                revalidate_etag=not complete_page,
            )
            validated = response.state == "ok" or (
                not complete_page
                and response.state == "not-modified"
                and response.route == "gh"
                and response.upstream_status == 304
            )
            if not validated or response.status != 200 or response.truncated:
                raise _Unknown("lookup-unavailable")
            return json.loads(response.body), response.headers
        except _Unknown:
            raise
        except (ValueError, OSError):
            raise _Unknown("lookup-unavailable") from None

    def rows(self, suffix: str, key: str | None = None, **params: str | int) -> list[dict[str, Any]]:
        # One page per collection. At the bound, completion must be explicit.
        # A cached body cannot prove completeness without its original Link header.
        raw, headers = self.get(suffix, complete_page=True, per_page=100, page=1, **params)
        rows = _obj(raw).get(key) if key else raw
        if (
            not isinstance(rows, list)
            or len(rows) >= 100
            or any(not isinstance(row, dict) for row in rows)
            or headers.get("link") is not None
        ):
            raise _Unknown("lookup-incomplete")
        if key and (type(_obj(raw).get("total_count")) is not int or raw["total_count"] != len(rows)):
            raise _Unknown("lookup-incomplete")
        return rows

    def pull(self, number: int, *, merged: bool) -> tuple[str, str, str]:
        repo = self.reader.repository
        raw, _ = self.get(f"/pulls/{number}")
        pr = _obj(raw)
        base = _obj(pr.get("base"))
        head = _sha(_obj(pr.get("head")).get("sha"))
        branch, base_sha = _text(base.get("ref"), 255), _sha(base.get("sha"))
        url = _text(pr.get("html_url"), 255)
        if (
            _provider_id(pr.get("number")) != number
            or url is None
            or url.lower() != f"https://github.com/{repo}/pull/{number}"
            or pr.get("state") != ("closed" if merged else "open")
            or pr.get("merged") is not merged
            or head is None
            or base_sha is None
            or branch is None
            or not BRANCH.fullmatch(branch)
            or _provider_repo(base.get("repo")) != repo
        ):
            raise _Unknown("predecessor-unavailable" if merged else "candidate-unavailable")
        if merged:
            integration = _sha(pr.get("merge_commit_sha"))
            if integration is None:
                raise _Unknown("predecessor-unavailable")
            return branch, integration, base_sha
        return branch, head, base_sha


def _requirements(lookup: _Lookup, branch: str) -> list[tuple[str, int | None]]:
    ref = quote(branch, safe="")
    branch_data, _ = lookup.get(f"/branches/{ref}")
    protected = _obj(branch_data).get("protected")
    if _obj(branch_data).get("name") != branch or type(protected) is not bool:
        raise _Unknown("required-scope-unknown")
    rules = lookup.rows(f"/rules/branches/{ref}")
    if not protected and not rules:
        return []
    raw, _ = lookup.get(f"/branches/{ref}/protection/required_status_checks")
    classic = _obj(raw)
    checks, contexts = classic.get("checks"), classic.get("contexts")
    if not isinstance(checks, list) or not isinstance(contexts, list):
        raise _Unknown("required-scope-unknown")
    required: dict[str, set[int | None]] = {}

    def status_checks(rows: list[Any], app_field: str) -> None:
        if len(rows) > MAX_CHECKS:
            raise _Unknown("required-scope-unknown")
        for row in rows:
            context, app = _text(_obj(row).get("context"), 255), _obj(row).get(app_field)
            if context is None or (app not in (None, -1) and _provider_id(app) is None):
                raise _Unknown("required-scope-unknown")
            required.setdefault(context, set()).add(_provider_id(app))

    status_checks(checks, "app_id")
    if len(contexts) > MAX_CHECKS:
        raise _Unknown("required-scope-unknown")
    for context in contexts:
        if not isinstance(context, str) or _text(context, 255) is None:
            raise _Unknown("required-scope-unknown")
        required.setdefault(context, {None})
    for rule in rules:
        kind = rule.get("type")
        if kind == "required_status_checks":
            rows = _obj(rule.get("parameters")).get("required_status_checks")
            if not isinstance(rows, list):
                raise _Unknown("required-scope-unknown")
            status_checks(rows, "integration_id")
        elif not isinstance(kind, str) or kind not in _NON_CHECK_RULES:
            raise _Unknown("required-scope-unknown")
    if len(required) > MAX_CHECKS or any(len(apps - {None}) > 1 for apps in required.values()):
        raise _Unknown("required-scope-unknown")
    return [(context, next(iter(apps - {None}), None)) for context, apps in sorted(required.items())]


def _integrations(lookup: _Lookup, refs: list[dict[str, Any]], branch: str, head: str) -> list[dict[str, Any]]:
    resolved = []
    for ref in refs:
        if ref["repository"] != lookup.reader.repository:
            raise _Unknown("predecessor-unavailable")
        target, integration, _ = lookup.pull(ref["pr_number"], merged=True)
        if target != branch:
            raise _Unknown("predecessor-unavailable")
        if integration != head:
            raw, _ = lookup.get(f"/compare/{integration}...{head}", per_page=1)
            if (
                _obj(raw).get("status") != "ahead"
                or _sha(_obj(_obj(raw).get("merge_base_commit")).get("sha")) != integration
            ):
                raise _Unknown("predecessor-unavailable")
        resolved.append({**ref, "merge_sha": integration})
    return resolved


def _proof(
    lookup: _Lookup,
    check: dict[str, Any],
    expected: ExpectedCheck,
    number: int,
    branch: str,
    head: str,
    base: str,
) -> dict[str, Any]:
    repo = lookup.reader.repository
    context = check["name"]
    check_id = _provider_id(check.get("id"))
    tested = _sha(check.get("head_sha"))
    app = _obj(check.get("app"))
    suite = _provider_id(_obj(check.get("check_suite")).get("id"))
    details = _text(check.get("details_url"), 255) or ""
    ids = re.fullmatch(
        rf"https://github\.com/{re.escape(repo)}/actions/runs/([1-9][0-9]{{0,18}})/job/([1-9][0-9]{{0,18}})", details
    )
    if (
        check_id is None
        or suite is None
        or tested is None
        or check.get("status") != "completed"
        or check.get("conclusion") != "success"
        or _provider_id(app.get("id")) != expected.app_id
        or app.get("slug") != "github-actions"
        or ids is None
    ):
        raise _Unknown("check-unproven")
    run_id, job_id = (int(value) for value in ids.groups())
    raw, _ = lookup.get(f"/actions/runs/{run_id}")
    run = _obj(raw)
    attempt = _provider_id(run.get("run_attempt"))
    pulls = run.get("pull_requests")
    if (
        _provider_id(run.get("id")) != run_id
        or _provider_id(run.get("check_suite_id")) != suite
        or _provider_id(run.get("workflow_id")) != expected.workflow_id
        or _provider_repo(run.get("repository")) != repo
        or run.get("status") != "completed"
        or run.get("path") not in (expected.path, f"{expected.path}@refs/pull/{number}/merge")
        or run.get("event") != "pull_request"
        or _sha(run.get("head_sha")) != tested
        or attempt is None
        or not isinstance(pulls, list)
        or len(pulls) != 1
        or _provider_id(_obj(pulls[0]).get("number")) != number
        or _sha(_obj(_obj(pulls[0]).get("head")).get("sha")) != head
        or _obj(_obj(pulls[0]).get("base")).get("ref") != branch
        or _sha(_obj(_obj(pulls[0]).get("base")).get("sha")) != base
    ):
        raise _Unknown("check-unproven")
    jobs = lookup.rows(f"/actions/runs/{run_id}/attempts/{attempt}/jobs", "jobs")
    matches = [job for job in jobs if _provider_id(job.get("id")) == job_id]
    if len(matches) != 1:
        raise _Unknown("check-unproven")
    job = matches[0]
    if (
        _provider_id(job.get("run_id")) != run_id
        or _sha(job.get("head_sha")) != tested
        or job.get("name") != context
        or job.get("status") != "completed"
        or job.get("conclusion") != "success"
        or job.get("check_run_url") != f"https://api.github.com/repos/{repo}/check-runs/{check_id}"
    ):
        raise _Unknown("check-unproven")
    tested_commit, _ = lookup.get(f"/git/commits/{tested}")
    tested_tree = _sha(_obj(_obj(tested_commit).get("tree")).get("sha"))
    raw_parents = _obj(tested_commit).get("parents")
    parents = [_sha(_obj(row).get("sha")) for row in raw_parents] if isinstance(raw_parents, list) else []
    if (
        _sha(_obj(tested_commit).get("sha")) != tested
        or tested_tree is None
        or (
            tested != head
            and (run.get("path") != f"{expected.path}@refs/pull/{number}/merge" or parents != [base, head])
        )
    ):
        raise _Unknown("check-unproven")
    for sha in dict.fromkeys((head, base)):
        definition, _ = lookup.get(f"/contents/{expected.path}", ref=sha)
        if _obj(definition).get("type") != "file" or _sha(_obj(definition).get("sha")) != expected.blob:
            raise _Unknown("check-unproven")
    return {
        "context": context,
        "app_id": expected.app_id,
        "workflow_id": expected.workflow_id,
        "check_run_id": check_id,
        "run_id": run_id,
        "run_attempt": attempt,
        "job_id": job_id,
        "workflow_path": expected.path,
        "workflow_blob": expected.blob,
        "actions_commit_sha": tested,
        "actions_tree_sha": tested_tree,
    }


def _checks(
    lookup: _Lookup,
    expected: Mapping[str, ExpectedCheck],
    number: int,
    identity: tuple[str, str, str],
    requirements: list[tuple[str, int | None]],
) -> list[dict[str, Any]]:
    branch, head, base = identity
    if not requirements or {context for context, _ in requirements} != set(expected):
        raise _Unknown("required-scope-unknown")
    checks = lookup.rows(f"/commits/{head}/check-runs", "check_runs", filter="latest")
    statuses = lookup.rows(f"/commits/{head}/statuses")
    if any(_text(check.get("name"), 255) is None for check in checks) or any(
        _text(status.get("context"), 255) is None for status in statuses
    ):
        raise _Unknown("lookup-incomplete")
    proofs = []
    for context, app in requirements:
        policy = expected[context]
        matches = [row for row in checks if row.get("name") == context]
        if (
            app not in (None, policy.app_id)
            or len(matches) != 1
            or any(status.get("context") == context for status in statuses)
        ):
            raise _Unknown("check-unproven")
        proofs.append(_proof(lookup, matches[0], policy, number, branch, head, base))
    return proofs


def observe(
    reader: GitHubReader,
    binding: Mapping[str, Any],
    expected: Mapping[str, ExpectedCheck],
) -> dict[str, Any]:
    """Build a POST payload from a Hub binding and fresh GitHub reads.

    The caller runs this on the trusted operator node and submits through its
    existing authenticated connection. A waiting result supersedes older
    evidence under the same compare-and-swap contract as a successful read.
    """
    if len(expected) > MAX_CHECKS or any(
        _text(name, 255) is None or not isinstance(policy, ExpectedCheck) for name, policy in expected.items()
    ):
        raise ValueError("invalid expected GitHub checks")
    result: dict[str, Any] = {
        "binding": binding["token"],
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "subject": None,
        "checks": [],
        "waiting_reason": None,
    }
    pr = binding["link"]
    if pr is None or reader.repository != pr["repository"]:
        result["waiting_reason"] = "candidate-unavailable"
        return result
    lookup = _Lookup(reader)
    number = pr["pr_number"]
    try:
        identity = lookup.pull(number, merged=False)
        branch, head, base = identity
        raw, _ = lookup.get(f"/git/commits/{head}")
        tree = _sha(_obj(_obj(raw).get("tree")).get("sha"))
        if _sha(_obj(raw).get("sha")) != head or tree is None:
            raise _Unknown("candidate-unavailable")
        subject = {
            **pr,
            "target_branch": branch,
            "target_base_sha": base,
            "head_sha": head,
            "pr_head_tree_sha": tree,
            "predecessors": None,
        }
        result["subject"] = subject
        refs = binding["predecessors"]
        if refs is None:
            raise _Unknown("predecessor-unavailable")
        subject["predecessors"] = _integrations(lookup, refs, branch, head)
        requirements = _requirements(lookup, branch)
        proofs = _checks(lookup, expected, number, identity, requirements)
        if _requirements(lookup, branch) != requirements:
            raise _Unknown("required-scope-unknown")
        if lookup.pull(number, merged=False) != identity:
            result["subject"] = None
            raise _Unknown("candidate-changed")
        result["checks"] = proofs
    except _Unknown as error:
        result["waiting_reason"] = str(error)
    return result


def current_comparison(reader: GitHubReader, evidence: Mapping[str, Any]) -> dict[str, Any]:
    """Freshly re-read only mutable candidate identities for a point-of-use comparison.

    Successful checks remain immutable recorded evidence. This second pass
    deliberately does not claim that a PR-head tree was the Actions checkout
    tree; it only binds the current named PR candidate to that evidence.
    """
    result: dict[str, Any] = {
        "evidence_binding": evidence.get("evidence_binding"),
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "subject": None,
    }
    if result["evidence_binding"] is None:
        return result
    binding = _obj(evidence.get("binding"))
    pr = binding.get("link")
    refs = binding.get("predecessors")
    if not isinstance(pr, dict) or not isinstance(refs, list) or reader.repository != pr.get("repository"):
        return result
    lookup = _Lookup(reader)
    try:
        number = pr["pr_number"]
        identity = lookup.pull(number, merged=False)
        branch, head, base = identity
        raw, _ = lookup.get(f"/git/commits/{head}")
        tree = _sha(_obj(_obj(raw).get("tree")).get("sha"))
        if _sha(_obj(raw).get("sha")) != head or tree is None:
            raise _Unknown("candidate-unavailable")
        predecessors = _integrations(lookup, refs, branch, head)
        # Detect a push or retarget during revalidation. GitHub can still
        # change after this read; the returned verdict is intentionally local
        # to this comparison, not a durable readiness transition.
        if lookup.pull(number, merged=False) != identity:
            raise _Unknown("candidate-changed")
        result["subject"] = {
            **pr,
            "target_branch": branch,
            "target_base_sha": base,
            "head_sha": head,
            "pr_head_tree_sha": tree,
            "predecessors": predecessors,
        }
    except (KeyError, _Unknown):
        pass
    return result
