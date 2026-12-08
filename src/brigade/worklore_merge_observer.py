"""Collect bounded GitHub evidence for an actual merged Worklore pull request."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

from .claude_actions_evidence import _provider_id, _sha, _text, _timestamp
from .github_reader import GitHubReader
from .worklore_check_observer import BRANCH, _Lookup, _Unknown, _obj, _provider_repo

WAIT_REASONS = frozenset(
    {
        "merge-unavailable",
        "closed-unmerged",
        "required-check-subject-unavailable",
        "target-branch-mismatch",
        "checked-head-mismatch",
        "merge-identity-overlap",
        "merge-parents-mismatch",
        "merge-tree-mismatch",
        "merge-timestamp-unavailable",
        "head-tree-unproven",
        "merge-object-unavailable",
        "checked-base-unproven",
        "target-reachability-unproven",
        "predecessor-integration-unproven",
        "candidate-changed",
    }
)


@dataclass(frozen=True)
class _LandedPull:
    branch: str
    base_sha: str
    head_ref: str
    head_repo: str | None
    head_sha: str
    merge_sha: str
    merged_at: str


def _pull(lookup: _Lookup, number: int, reason: str = "merge-unavailable") -> _LandedPull:
    repo = lookup.reader.repository
    pr = _read(lookup, f"/pulls/{number}", reason)
    base, head = _obj(pr.get("base")), _obj(pr.get("head"))
    branch = _text(base.get("ref"), 255)
    url = _text(pr.get("html_url"), 255)
    if (
        _provider_id(pr.get("number")) != number
        or url is None
        or url.lower() != f"https://github.com/{repo}/pull/{number}"
        or _provider_repo(base.get("repo")) != repo
        or branch is None
        or not BRANCH.fullmatch(branch)
        or pr.get("state") != "closed"
    ):
        raise _Unknown(reason)
    if pr.get("merged") is not True:
        raise _Unknown("closed-unmerged" if pr.get("merged") is False and reason == "merge-unavailable" else reason)
    base_sha, head_sha, merge_sha = _sha(base.get("sha")), _sha(head.get("sha")), _sha(pr.get("merge_commit_sha"))
    head_ref = _text(head.get("ref"), 255)
    raw_head_repo = head.get("repo", {})
    head_repo = _provider_repo(raw_head_repo)
    if raw_head_repo is not None and head_repo is None:
        raise _Unknown(reason)
    merged_at = _timestamp(pr.get("merged_at"))
    if merged_at is None:
        raise _Unknown("merge-timestamp-unavailable" if reason == "merge-unavailable" else reason)
    if base_sha is None or head_sha is None or merge_sha is None or head_ref is None:
        raise _Unknown(reason)
    return _LandedPull(branch, base_sha, head_ref, head_repo, head_sha, merge_sha, merged_at)


def _read(lookup: _Lookup, suffix: str, reason: str, **params: str | int) -> dict[str, Any]:
    try:
        raw, _ = lookup.get(suffix, complete_page=False, **params)
    except _Unknown:
        raise _Unknown(reason) from None
    return _obj(raw)


def _ancestor(lookup: _Lookup, older: str, newer: str, reason: str) -> None:
    if older == newer:
        return
    raw = _read(lookup, f"/compare/{older}...{newer}", reason, per_page=1)
    if raw.get("status") != "ahead" or _sha(_obj(raw.get("merge_base_commit")).get("sha")) != older:
        raise _Unknown(reason)


def _target_tip(lookup: _Lookup, branch: str) -> str:
    reason = "target-reachability-unproven"
    raw = _read(lookup, f"/git/ref/heads/{quote(branch, safe='')}", reason)
    commit = _obj(raw.get("object"))
    tip = _sha(commit.get("sha"))
    if raw.get("ref") != f"refs/heads/{branch}" or commit.get("type") != "commit" or tip is None:
        raise _Unknown(reason)
    return tip


def observe(reader: GitHubReader, binding: Mapping[str, Any]) -> dict[str, Any]:
    """Bind a landed squash or two-parent merge to the recorded check subject."""
    result: dict[str, Any] = {
        "binding": binding.get("token"),
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "merge": None,
        "waiting_reason": None,
    }
    pr_ref = _obj(binding.get("link"))
    subject = _obj(binding.get("check_subject"))
    number = _provider_id(pr_ref.get("pr_number"))
    if (
        number is None
        or _provider_id(subject.get("pr_number")) != number
        or reader.repository != pr_ref.get("repository")
        or reader.repository != subject.get("repository")
    ):
        result["waiting_reason"] = "required-check-subject-unavailable"
        return result
    lookup = _Lookup(reader)
    try:
        pr = _pull(lookup, number)
        base = _sha(subject.get("target_base_sha"))
        actions = binding.get("actions_commit_shas")
        if base is None or not isinstance(actions, list) or not actions:
            raise _Unknown("required-check-subject-unavailable")
        if pr.branch != subject.get("target_branch"):
            raise _Unknown("target-branch-mismatch")
        if pr.head_sha != subject.get("head_sha"):
            raise _Unknown("checked-head-mismatch")
        if pr.merge_sha in [base, pr.head_sha, *actions]:
            raise _Unknown("merge-identity-overlap")
        head = _read(lookup, f"/git/commits/{pr.head_sha}", "head-tree-unproven")
        tree = _sha(_obj(head.get("tree")).get("sha"))
        if _sha(head.get("sha")) != pr.head_sha or tree is None or tree != subject.get("pr_head_tree_sha"):
            raise _Unknown("head-tree-unproven")

        commit = _read(lookup, f"/git/commits/{pr.merge_sha}", "merge-object-unavailable")
        raw_parents = commit.get("parents")
        parents = [_sha(_obj(row).get("sha")) for row in raw_parents] if isinstance(raw_parents, list) else []
        merge_tree = _sha(_obj(commit.get("tree")).get("sha"))
        if _sha(commit.get("sha")) != pr.merge_sha or merge_tree is None or not parents or None in parents:
            raise _Unknown("merge-object-unavailable")
        if parents not in ([base], [base, pr.head_sha]):
            raise _Unknown("merge-parents-mismatch")
        if merge_tree != tree:
            raise _Unknown("merge-tree-mismatch")
        _ancestor(lookup, base, pr.head_sha, "checked-base-unproven")

        refs, predecessors = binding.get("predecessors"), subject.get("predecessors")
        reason = "predecessor-integration-unproven"
        if not isinstance(refs, list) or not isinstance(predecessors, list):
            raise _Unknown(reason)
        integrations = []
        predecessor_pulls = []
        for ref in refs:
            if ref["repository"] != reader.repository:
                raise _Unknown(reason)
            predecessor_number = ref["pr_number"]
            predecessor = _pull(lookup, predecessor_number, reason)
            if predecessor.branch != pr.branch or predecessor.merge_sha == pr.merge_sha:
                raise _Unknown(reason)
            # A squash preserves ancestry through its single parent. A
            # two-parent merge also preserves ancestry through the PR head.
            _ancestor(lookup, predecessor.merge_sha, base if len(parents) == 1 else pr.head_sha, reason)
            integrations.append({**ref, "merge_sha": predecessor.merge_sha})
            predecessor_pulls.append((predecessor_number, predecessor))
        if integrations != predecessors:
            raise _Unknown(reason)

        tip = _target_tip(lookup, pr.branch)
        _ancestor(lookup, pr.merge_sha, tip, "target-reachability-unproven")

        # Reread mutable identities after resolving Git objects and ancestry.
        for predecessor_number, predecessor in predecessor_pulls:
            if _pull(lookup, predecessor_number, reason) != predecessor:
                raise _Unknown(reason)
        if _target_tip(lookup, pr.branch) != tip:
            raise _Unknown("target-reachability-unproven")
        if _pull(lookup, number, "candidate-changed") != pr:
            raise _Unknown("candidate-changed")
        result["merge"] = {
            **subject,
            "merge_sha": pr.merge_sha,
            "merge_tree_sha": merge_tree,
            "merged_at": pr.merged_at,
            "target_tip_sha": tip,
            "parents": parents,
        }
    except (KeyError, TypeError, _Unknown) as error:
        result["waiting_reason"] = str(error) if isinstance(error, _Unknown) else "merge-unavailable"
    return result
