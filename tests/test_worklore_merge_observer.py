"""Actual GitHub merge reconciliation uses immutable commit evidence."""

from copy import deepcopy

import pytest

from brigade.worklore_merge_observer import observe
from tests.test_worklore_check_observer import BASE, HEAD, REPO, TREE, SimulatedGitHub, land, pull

MERGE = "f" * 40


def binding():
    return {
        "token": "2" * 64,
        "link": {"repository": REPO, "pr_number": 10},
        "check_subject": {
            "repository": REPO,
            "pr_number": 10,
            "target_branch": "main",
            "target_base_sha": BASE,
            "head_sha": HEAD,
            "pr_head_tree_sha": TREE,
            "predecessors": [],
        },
        "predecessors": [],
        "actions_commit_shas": ["3" * 40],
    }


def merged_fixture(github):
    land(github, merge_sha=MERGE, two_parents=True)


def test_observes_actual_merge_commit_not_queue_or_actions_sha(tmp_path):
    github = SimulatedGitHub(tmp_path / "budget.sqlite")
    merged_fixture(github)

    result = observe(github.reader, binding())

    assert result["waiting_reason"] is None
    assert result["merge"]["merge_sha"] == MERGE
    assert result["merge"]["parents"] == [BASE, HEAD]


@pytest.mark.parametrize("number", [10, 9])
def test_stable_deleted_source_fork_preserves_landed_proof(tmp_path, number):
    github = SimulatedGitHub(tmp_path / "budget.sqlite")
    land(github, merge_sha=MERGE)
    ref = {"work_id": "predecessor", "repository": REPO, "pr_number": 9}
    value = binding()
    value["predecessors"] = [ref]
    value["check_subject"]["predecessors"] = [{**ref, "merge_sha": BASE}]
    github.responses["/pulls/9"] = {**pull(9, merged=True), "merge_commit_sha": BASE}
    github.responses[f"/pulls/{number}"]["head"]["repo"] = None

    result = observe(github.reader, value)

    assert result["waiting_reason"] is None
    assert result["merge"]["merge_sha"] == MERGE


@pytest.mark.parametrize("repository", [{}, "example/widget", {"full_name": "broken"}])
def test_rejects_malformed_non_null_source_repository(tmp_path, repository):
    github = SimulatedGitHub(tmp_path / "budget.sqlite")
    land(github, merge_sha=MERGE)
    github.responses["/pulls/10"]["head"]["repo"] = repository

    assert observe(github.reader, binding())["waiting_reason"] == "merge-unavailable"


def test_closed_unmerged_and_wrong_merge_identity_wait(tmp_path):
    github = SimulatedGitHub(tmp_path / "budget.sqlite")
    github.responses["/pulls/10"] = {**pull(10, merged=True), "merged": False, "merge_commit_sha": None}
    assert observe(github.reader, binding())["waiting_reason"] == "closed-unmerged"

    github = SimulatedGitHub(tmp_path / "second.sqlite")
    merged_fixture(github)
    github.responses[f"/git/commits/{MERGE}"]["parents"] = [{"sha": "4" * 40}, {"sha": HEAD}]
    assert observe(github.reader, binding())["waiting_reason"] == "merge-parents-mismatch"


def test_actions_associated_sha_is_not_accepted_as_actual_merge(tmp_path):
    github = SimulatedGitHub(tmp_path / "budget.sqlite")
    merged_fixture(github)
    value = binding()
    value["actions_commit_shas"] = [MERGE]

    assert observe(github.reader, value)["waiting_reason"] == "merge-identity-overlap"


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("number",), 11),
        (("html_url",), "https://github.com/example/other/pull/10"),
        (("state",), "open"),
        (("merged",), False),
        (("merged_at",), "2026-01-02T00:00:00Z"),
        (("merge_commit_sha",), "2" * 40),
        (("head", "sha"), "2" * 40),
        (("base", "ref"), "release"),
        (("base", "sha"), "2" * 40),
        (("base", "repo", "full_name"), "example/other"),
        (("head", "ref"), "other-candidate"),
        (("head", "repo"), None),
        (("head", "repo", "full_name"), "example/other"),
    ],
)
def test_final_read_requires_stable_canonical_identity(tmp_path, path, value):
    github = SimulatedGitHub(tmp_path / "budget.sqlite")
    merged_fixture(github)
    original = github.responses["/pulls/10"]
    changed = deepcopy(original)
    slot = changed
    for key in path[:-1]:
        slot = slot[key]
    slot[path[-1]] = value
    revisions = iter([original, changed])
    github.responses["/pulls/10"] = lambda: next(revisions)

    assert observe(github.reader, binding())["waiting_reason"] == "candidate-changed"


@pytest.mark.parametrize(
    ("problem", "reason"),
    [
        ("wrong-object", "merge-object-unavailable"),
        ("unreachable", "target-reachability-unproven"),
        ("wrong-target", "target-reachability-unproven"),
        ("queue-only", "merge-unavailable"),
        ("moved-base", "merge-parents-mismatch"),
        ("tree", "merge-tree-mismatch"),
        ("missing-timestamp", "merge-timestamp-unavailable"),
        ("base-ancestry", "checked-base-unproven"),
    ],
)
def test_waits_without_exact_landed_proof(tmp_path, problem, reason):
    github = SimulatedGitHub(tmp_path / "budget.sqlite")
    merged_fixture(github)
    if problem == "wrong-object":
        github.responses[f"/git/commits/{MERGE}"]["sha"] = BASE
    elif problem == "unreachable":
        github.responses["/git/ref/heads/main"]["object"]["sha"] = BASE
        github.responses[f"/compare/{MERGE}...{BASE}"] = {"status": "behind", "merge_base_commit": {"sha": BASE}}
    elif problem == "wrong-target":
        github.responses["/git/ref/heads/main"]["ref"] = "refs/heads/release"
    elif problem == "queue-only":
        github.responses["/pulls/10"] = {**pull(10), "merge_commit_sha": MERGE}
    elif problem == "moved-base":
        land(github, merge_sha=MERGE)
        github.responses[f"/git/commits/{MERGE}"]["parents"] = [{"sha": "3" * 40}]
    elif problem == "tree":
        github.responses[f"/git/commits/{MERGE}"]["tree"]["sha"] = "4" * 40
    elif problem == "missing-timestamp":
        github.responses["/pulls/10"]["merged_at"] = None
    else:
        github.responses[f"/compare/{BASE}...{HEAD}"] = {"status": "diverged"}

    result = observe(github.reader, binding())

    assert result["merge"] is None
    assert result["waiting_reason"] == reason


def test_reaches_landed_sha_from_advanced_target(tmp_path):
    github = SimulatedGitHub(tmp_path / "budget.sqlite")
    land(github, merge_sha=MERGE)
    tip = "4" * 40
    github.responses["/git/ref/heads/main"]["object"]["sha"] = tip
    github.responses[f"/compare/{MERGE}...{tip}"] = {
        "status": "ahead",
        "merge_base_commit": {"sha": MERGE},
    }

    result = observe(github.reader, binding())

    assert result["waiting_reason"] is None
    assert result["merge"]["merge_sha"] == MERGE
    assert result["merge"]["target_tip_sha"] == tip


def test_rechecks_predecessor_integration_after_reading_target(tmp_path):
    github = SimulatedGitHub(tmp_path / "budget.sqlite")
    land(github, merge_sha=MERGE)
    value = binding()
    ref = {"work_id": "predecessor", "repository": REPO, "pr_number": 9}
    value["predecessors"] = [ref]
    value["check_subject"]["predecessors"] = [{**ref, "merge_sha": BASE}]
    predecessor = {**pull(9, merged=True), "merge_commit_sha": BASE}
    replies = iter([predecessor, {**predecessor, "merge_commit_sha": "4" * 40}])
    github.responses["/pulls/9"] = lambda: next(replies)

    assert observe(github.reader, value)["waiting_reason"] == "predecessor-integration-unproven"
