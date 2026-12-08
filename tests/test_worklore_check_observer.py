"""Revision-bound check evidence through a disposable Hub and simulated GitHub."""

import json
from contextlib import closing
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlsplit

import pytest

from brigade import fleet_hub, worklore_edges, worklore_store as store
from brigade.github_read_ledger import BudgetLedger
from brigade.github_reader import CommandResult, GitHubReader
from brigade.worklore_check_observer import ExpectedCheck, current_comparison, observe
from brigade.worklore_merge_observer import observe as observe_merge
from tests.test_fleet_cloud import ADMIN_TOKEN, _hub, _request

REPO = "example/widget"
HEAD = "a" * 40
TREE = "b" * 40
BASE = "c" * 40
BLOB = "d" * 40
INTEGRATION = "e" * 40
WORKFLOW = ".github/workflows/ci.yml"
POLICY = {"ci-gate": ExpectedCheck(app_id=100, workflow_id=12, path=WORKFLOW, blob=BLOB)}


def pull(number, *, head=HEAD, base=BASE, merged=False):
    return {
        "html_url": f"https://github.com/{REPO}/pull/{number}",
        "number": number,
        "state": "closed" if merged else "open",
        "merged": merged,
        "merged_at": "2026-01-01T00:00:00Z" if merged else None,
        "merge_commit_sha": INTEGRATION if merged else None,
        "head": {"sha": head, "ref": f"candidate-{number}", "repo": {"full_name": REPO}},
        "base": {"ref": "main", "sha": base, "repo": {"full_name": REPO}},
    }


def fixture_responses(number, head, tree, base):
    return {
        f"/pulls/{number}": pull(number, head=head, base=base),
        f"/git/commits/{head}": {"sha": head, "tree": {"sha": tree}},
        "/branches/main": {"name": "main", "protected": True},
        "/rules/branches/main": [],
        "/branches/main/protection/required_status_checks": {
            "checks": [{"context": "ci-gate", "app_id": 100}],
            "contexts": ["ci-gate"],
        },
        f"/commits/{head}/check-runs": {
            "total_count": 1,
            "check_runs": [
                {
                    "id": 15,
                    "name": "ci-gate",
                    "head_sha": head,
                    "status": "completed",
                    "conclusion": "success",
                    "app": {"id": 100, "slug": "github-actions"},
                    "check_suite": {"id": 16},
                    "details_url": f"https://github.com/{REPO}/actions/runs/13/job/14",
                }
            ],
        },
        f"/commits/{head}/statuses": [],
        "/actions/runs/13": {
            "id": 13,
            "run_attempt": 2,
            "workflow_id": 12,
            "check_suite_id": 16,
            "path": WORKFLOW,
            "head_sha": head,
            "repository": {"full_name": REPO},
            "event": "pull_request",
            "status": "completed",
            "pull_requests": [{"number": number, "head": {"sha": head}, "base": {"ref": "main", "sha": base}}],
        },
        "/actions/runs/13/attempts/2/jobs": {
            "total_count": 1,
            "jobs": [
                {
                    "id": 14,
                    "run_id": 13,
                    "head_sha": head,
                    "status": "completed",
                    "conclusion": "success",
                    "name": "ci-gate",
                    "check_run_url": f"https://api.github.com/repos/{REPO}/check-runs/15",
                }
            ],
        },
        f"/contents/{WORKFLOW}": {"type": "file", "sha": BLOB},
        "/pulls/9": pull(9, merged=True),
        f"/compare/{INTEGRATION}...{head}": {
            "status": "ahead",
            "merge_base_commit": {"sha": INTEGRATION},
        },
    }


class SimulatedGitHub:
    def __init__(self, path, *, number=10, head=HEAD, tree=TREE, base=BASE):
        self.responses = fixture_responses(number, head, tree, base)
        self.calls = []
        self.reader = GitHubReader(REPO, visibility="unknown", runner=self, ledger=BudgetLedger(path))

    def __call__(self, argv, *, env, max_bytes, timeout):
        assert env["OCTOPOOL_FRESH"] == "1"
        parsed = urlsplit(argv[argv.index("--include") + 1])
        path = parsed.path.removeprefix(f"/repos/{REPO}")
        query = parse_qs(parsed.query)
        self.calls.append((path, query))
        response = self.responses[path]
        if callable(response):
            response = response()
        status, body, headers = (
            response
            if isinstance(response, tuple) and len(response) == 3
            else ((*response, {}) if isinstance(response, tuple) else (200, response, {}))
        )
        header_text = "".join(f"{key}: {value}\r\n" for key, value in headers.items())
        wire = f"HTTP/2.0 {status} Fixture\r\n{header_text}\r\n"
        return CommandResult(0, wire.encode() + json.dumps(body).encode())


def add_pr(conn, item, number):
    store.add_link(
        conn,
        item["work_id"],
        {"link_type": "url", "external_key": f"https://github.com/{REPO}/pull/{number}"},
        actor_id="admin",
    )


@pytest.fixture
def setup(tmp_path, monkeypatch):
    monkeypatch.setenv("BRIGADE_WORKLORE_ENABLED", "1")
    with _hub(tmp_path) as hub:
        with closing(fleet_hub.open_db(hub[2])) as conn:
            node, token = fleet_hub.add_node(conn, "holder", "fixture")
            operator, operator_token = fleet_hub.add_node(conn, "observer", "fixture")
            monkeypatch.setenv("BRIGADE_WORKLORE_OPERATOR_NODES", operator["node_id"])
            item = store.create_item(conn, {"title": "Candidate", "kind": "repo"}, actor_id="admin")
            add_pr(conn, item, 10)
        path, holder = own(hub, item, node["node_id"], token)
        yield hub, path + "/required-checks", SimulatedGitHub(tmp_path / "budget.db"), token, operator_token, holder


def own(hub, item, node_id, token):
    path = f"/work/items/{item['work_id']}"
    holder = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    offer = {
        "action": "offer",
        "target_node": node_id,
        "authorization_ref": "test-authority",
        "exclusions": [],
        "attempt_budget": {"cap": 3, "source_ref": "test-budget"},
    }
    assert (
        _request(
            hub,
            "POST",
            path + "/ownership",
            token=ADMIN_TOKEN,
            body=offer,
            extra_headers={"If-Match": "0", "Idempotency-Key": "offer"},
        )[0]
        == 200
    )
    assert (
        _request(
            hub,
            "POST",
            path + "/ownership",
            token=token,
            body={"action": "accept", "generation": 0},
            extra_headers={"If-Match": "1", "Idempotency-Key": "accept", "X-Worklore-Holder": holder},
        )[0]
        == 200
    )
    return path, holder


def read(hub, path, token=ADMIN_TOKEN):
    status, result = _request(hub, "GET", path, token=token)
    assert status == 200, result
    return result


def submit(hub, path, payload, *, token=ADMIN_TOKEN, key="observe", holder=None):
    headers = {"Idempotency-Key": key}
    if holder:
        headers["X-Worklore-Holder"] = holder
    return _request(hub, "POST", path, token=token, body=payload, extra_headers=headers)


def collect(hub, path, github):
    return observe(github.reader, read(hub, path)["binding"], POLICY)


def compare_now(hub, path, github, *, token=ADMIN_TOKEN):
    evidence = read(hub, path)
    payload = current_comparison(github.reader, evidence)
    status, result = _request(hub, "POST", path + "/compare", token=token, body=payload)
    assert status == 200, result
    return result


def test_matching_evidence_requires_operator_and_replay_writes_one_event(setup):
    hub, path, github, holder_token, operator_token, holder = setup
    payload = collect(hub, path, github)
    assert read(hub, path)["state"] == "waiting"
    assert compare_now(hub, path, github)["state"] == "waiting"
    assert submit(hub, path, payload, token=holder_token, holder=holder)[0] == 403
    status, view = submit(hub, path, payload, token=operator_token)
    assert status == 200, view
    assert view["state"] == "waiting"
    assert view["waiting_reason"] == "current-comparison-required"
    assert compare_now(hub, path, github, token=operator_token)["state"] == "green"
    assert view["subject"] == {
        "repository": REPO,
        "pr_number": 10,
        "target_branch": "main",
        "target_base_sha": BASE,
        "head_sha": HEAD,
        "pr_head_tree_sha": TREE,
        "predecessors": [],
    }
    assert view["checks"][0]["context"] == "ci-gate"
    assert submit(hub, path, payload, token=operator_token) == (200, view)
    history = read(hub, path.removesuffix("/required-checks") + "/events")["events"]
    assert sum(event["event_type"] == "required-checks-observed" for event in history) == 1


def test_pr_head_tree_is_distinct_from_trustworthy_actions_merge_tree(setup):
    hub, path, github, *_ = setup
    merge_sha, merge_tree = "1" * 40, "2" * 40
    check = github.responses[f"/commits/{HEAD}/check-runs"]["check_runs"][0]
    check["head_sha"] = merge_sha
    run = github.responses["/actions/runs/13"]
    run["head_sha"] = merge_sha
    run["path"] = f"{WORKFLOW}@refs/pull/10/merge"
    github.responses["/actions/runs/13/attempts/2/jobs"]["jobs"][0]["head_sha"] = merge_sha
    github.responses[f"/git/commits/{merge_sha}"] = {
        "sha": merge_sha,
        "tree": {"sha": merge_tree},
        "parents": [{"sha": BASE}, {"sha": HEAD}],
    }

    _, recorded = submit(hub, path, collect(hub, path, github))
    assert recorded["subject"]["pr_head_tree_sha"] == TREE
    assert recorded["checks"][0]["actions_commit_sha"] == merge_sha
    assert recorded["checks"][0]["actions_tree_sha"] == merge_tree
    assert compare_now(hub, path, github)["state"] == "green"


def land(github, number=10, *, merge_sha=INTEGRATION, tree=TREE, head=HEAD, base=BASE, two_parents=False):
    github.responses[f"/pulls/{number}"] = {
        **pull(number, merged=True, head=head, base=base),
        "merge_commit_sha": merge_sha,
    }
    github.responses[f"/git/commits/{merge_sha}"] = {
        "sha": merge_sha,
        "tree": {"sha": tree},
        "parents": [{"sha": sha} for sha in ([base, head] if two_parents else [base])],
    }
    github.responses[f"/compare/{base}...{head}"] = {
        "status": "ahead",
        "merge_base_commit": {"sha": base},
    }
    github.responses["/git/ref/heads/main"] = {"ref": "refs/heads/main", "object": {"sha": merge_sha, "type": "commit"}}


def add_acceptance(hub, item_path):
    current = read(hub, item_path)["item"]
    assert (
        _request(
            hub,
            "PATCH",
            item_path,
            token=ADMIN_TOKEN,
            body={"acceptance": ["merged through the bound pull request"]},
            extra_headers={"If-Match": str(current["version"])},
        )[0]
        == 200
    )


def assert_one_completion(hub, item_path):
    events = read(hub, item_path + "/events")["events"]
    assert sum(event["event_type"] == "completion-recorded" for event in events) == 1
    assert sum(event["event_type"] == "github-merge-observed" for event in events) == 1


def test_actual_merge_completion_is_atomic_and_idempotent(setup):
    hub, checks_path, github, _, operator_token, _ = setup
    item_path = checks_path.removesuffix("/required-checks")
    add_acceptance(hub, item_path)
    assert submit(hub, checks_path, collect(hub, checks_path, github), token=operator_token)[0] == 200
    land(github, two_parents=True)
    merge_path = item_path + "/merge-completion"
    payload = observe_merge(github.reader, read(hub, merge_path)["binding"])

    status, completed = submit(hub, merge_path, payload, token=operator_token, key="merged-delivery")
    assert status == 200, completed
    assert completed["item"]["status"] == "completed"
    assert submit(hub, merge_path, payload, token=operator_token, key="merged-delivery") == (status, completed)
    assert_one_completion(hub, item_path)


@pytest.mark.parametrize("expired", ["required checks", "merge observation"])
def test_evidence_expires_between_collection_and_transaction(setup, monkeypatch, expired):
    hub, checks_path, github, _, operator_token, _ = setup
    item_path = checks_path.removesuffix("/required-checks")
    add_acceptance(hub, item_path)
    check = collect(hub, checks_path, github)
    now = datetime.fromisoformat(check["observed_at"])
    monkeypatch.setattr(store, "_utc_now", lambda: now.isoformat())
    assert submit(hub, checks_path, check, token=operator_token)[0] == 200
    land(github, two_parents=True)
    merge_path = item_path + "/merge-completion"
    payload = observe_merge(github.reader, read(hub, merge_path)["binding"])
    assert payload["waiting_reason"] is None
    observed_offset = 2 if expired == "required checks" else -2
    payload["observed_at"] = (now + timedelta(seconds=observed_offset)).isoformat()
    now += timedelta(seconds=301 if expired == "required checks" else 299)
    expected = "required-checks-not-current" if expired == "required checks" else "merge-observation-required"
    assert read(hub, merge_path)["waiting_reason"] == expected

    status, refusal = submit(hub, merge_path, payload, token=operator_token)
    assert status == 409, refusal
    assert refusal["code"] == "version-conflict"
    assert read(hub, item_path)["item"]["status"] != "completed"
    assert all(event["event_type"] != "completion-recorded" for event in read(hub, item_path + "/events")["events"])


@pytest.mark.parametrize("dependent_lands_early", [False, True])
def test_ordered_squash_merges_through_hub(setup, tmp_path, dependent_lands_early):
    hub, first_checks, first_github, _, operator_token, _ = setup
    first_path = first_checks.removesuffix("/required-checks")
    first_id = first_path.rsplit("/", 1)[1]
    with closing(fleet_hub.open_db(hub[2])) as conn:
        holder_node, holder_token = fleet_hub.add_node(conn, "dependent-holder", "fixture")
        second = store.create_item(conn, {"title": "Dependent", "kind": "repo"}, actor_id="admin")
        add_pr(conn, second, 11)
    second_path, _ = own(hub, second, holder_node["node_id"], holder_token)
    with closing(fleet_hub.open_db(hub[2])) as conn:
        worklore_edges.add_edge(conn, {"source": first_id, "target": second["work_id"], "type": "blocks"})
    second_checks = second_path + "/required-checks"
    second_merge = second_path + "/merge-completion"
    add_acceptance(hub, first_path)
    add_acceptance(hub, second_path)
    assert submit(hub, first_checks, collect(hub, first_checks, first_github), token=operator_token)[0] == 200

    land(first_github)
    second_head, second_tree, second_sha = "4" * 40, "5" * 40, "6" * 40
    second_github = SimulatedGitHub(
        tmp_path / "dependent.db", number=11, head=second_head, tree=second_tree, base=INTEGRATION
    )
    second_github.responses["/pulls/10"] = first_github.responses["/pulls/10"]
    second_github.responses[f"/compare/{INTEGRATION}...{second_head}"] = {
        "status": "ahead",
        "merge_base_commit": {"sha": INTEGRATION},
    }

    second_observation = collect(hub, second_checks, second_github)
    assert second_observation["subject"]["predecessors"][0]["merge_sha"] == INTEGRATION
    assert submit(hub, second_checks, second_observation, token=operator_token)[0] == 200
    first_merge = first_path + "/merge-completion"
    first_payload = observe_merge(first_github.reader, read(hub, first_merge)["binding"])
    assert read(hub, second_path)["item"]["status"] != "completed"
    if dependent_lands_early:
        land(second_github, 11, merge_sha=second_sha, tree=second_tree, head=second_head, base=INTEGRATION)
        blocked_payload = observe_merge(second_github.reader, read(hub, second_merge)["binding"])
        assert blocked_payload["waiting_reason"] is None
        blocked_status, refusal = submit(hub, second_merge, blocked_payload, token=operator_token)
        assert blocked_status == 409, refusal
        assert refusal["code"] == "open-blockers"
        assert read(hub, second_path)["item"]["status"] != "completed"
    else:
        assert observe_merge(second_github.reader, read(hub, second_merge)["binding"])["waiting_reason"] is not None

    status, completed = submit(hub, first_merge, first_payload, token=operator_token, key="first-merge")
    assert status == 200, completed
    assert completed["item"]["status"] == "completed"
    assert submit(hub, first_merge, first_payload, token=operator_token, key="first-merge") == (status, completed)
    assert_one_completion(hub, first_path)

    assert read(hub, second_merge)["waiting_reason"] == "required-checks-not-current"
    if dependent_lands_early:
        blocked_status, refusal = submit(hub, second_merge, blocked_payload, token=operator_token)
        assert blocked_status == 409, refusal
        assert refusal["code"] == "version-conflict"
        assert read(hub, second_path)["item"]["status"] != "completed"
        return
    new_check = collect(hub, second_checks, second_github)
    assert submit(hub, second_checks, new_check, token=operator_token, key="checked-after-predecessor")[0] == 200
    land(second_github, 11, merge_sha=second_sha, tree=second_tree, head=second_head, base=INTEGRATION)
    second_payload = observe_merge(second_github.reader, read(hub, second_merge)["binding"])
    status, completed = submit(hub, second_merge, second_payload, token=operator_token, key="second-merge")
    assert status == 200, completed
    assert completed["item"]["status"] == "completed"
    assert submit(hub, second_merge, second_payload, token=operator_token, key="second-merge") == (status, completed)
    assert submit(hub, second_merge, second_payload, token=operator_token, key="duplicate-delivery")[0] == 409
    assert_one_completion(hub, second_path)


@pytest.mark.parametrize(
    "problem",
    [
        "missing",
        "app",
        "workflow",
        "blob",
        "attempt",
        "check-head",
        "pending",
        "failure",
        "rules",
        "unavailable",
        "stale",
        "incomplete",
        "pagination",
        "invalid-repeated-link",
        "status-collision",
        "tree",
        "head-changed-during-read",
    ],
)
def test_uncertain_evidence_waits(setup, problem):
    hub, path, github, *_ = setup
    raw = github.responses
    checks = raw[f"/commits/{HEAD}/check-runs"]
    check = checks["check_runs"][0]
    if problem == "missing":
        checks.update(total_count=0, check_runs=[])
    elif problem == "app":
        check["app"]["id"] = 999
    elif problem == "workflow":
        raw["/actions/runs/13"]["workflow_id"] = 42
    elif problem == "blob":
        raw[f"/contents/{WORKFLOW}"]["sha"] = "f" * 40
    elif problem == "attempt":
        raw["/actions/runs/13/attempts/2/jobs"]["jobs"][0]["check_run_url"] += "0"
    elif problem == "check-head":
        check["head_sha"] = "f" * 40
    elif problem == "pending":
        check.update(status="in_progress", conclusion=None)
    elif problem == "failure":
        check["conclusion"] = "failure"
    elif problem == "rules":
        raw["/rules/branches/main"] = [{"type": "unrecognized"}]
    elif problem == "unavailable":
        raw["/branches/main/protection/required_status_checks"] = (403, {})
    elif problem == "stale":
        raw["/pulls/10"] = (304, {})
    elif problem == "incomplete":
        checks["total_count"] = 2
    elif problem == "pagination":
        raw[f"/commits/{HEAD}/check-runs"] = (200, checks, {"Link": "<https://example.com/next>; rel=next"})
    elif problem == "invalid-repeated-link":
        next_url = f"https://api.github.com/repos/{REPO}/commits/{HEAD}/check-runs?page=2"
        raw[f"/commits/{HEAD}/check-runs"] = (200, checks, {"Link": "a" * 8193, "link": f'<{next_url}>; rel="next"'})
    elif problem == "status-collision":
        raw[f"/commits/{HEAD}/statuses"] = [{"state": "success", "context": "ci-gate"}]
    elif problem == "tree":
        raw[f"/git/commits/{HEAD}"]["tree"] = {}
    else:
        pulls = iter([pull(10), pull(10, head="f" * 40)])
        raw["/pulls/10"] = lambda: next(pulls)
    status, view = submit(hub, path, collect(hub, path, github))
    assert status == 200, view
    assert view["state"] == "waiting"
    assert view["checks"] == []


def test_changed_head_or_predecessor_leaves_old_green_as_history(setup):
    hub, path, github, *_ = setup
    work_id = path.split("/")[-2]
    with closing(fleet_hub.open_db(hub[2])) as conn:
        predecessor = store.create_item(conn, {"title": "Predecessor", "kind": "repo"}, actor_id="admin")
        add_pr(conn, predecessor, 9)
        edge, _ = worklore_edges.add_edge(
            conn,
            {
                "source": predecessor["work_id"],
                "target": work_id,
                "type": "blocks",
            },
        )
    original = collect(hub, path, github)
    status, view = submit(hub, path, original)
    assert status == 200, view
    assert view["state"] == "waiting"
    assert compare_now(hub, path, github)["state"] == "green"
    assert view["subject"]["predecessors"][0]["merge_sha"] == INTEGRATION

    with closing(fleet_hub.open_db(hub[2])) as conn:
        worklore_edges.remove_edge(conn, edge["id"])
        worklore_edges.add_edge(
            conn,
            {
                "source": predecessor["work_id"],
                "target": work_id,
                "type": "blocks",
            },
        )
    assert read(hub, path)["state"] == "waiting"
    assert submit(hub, path, original)[1]["state"] == "waiting"

    github.responses["/pulls/9"]["merged"] = False
    assert submit(hub, path, collect(hub, path, github), key="predecessor-wait")[1]["state"] == "waiting"
    github.responses["/pulls/9"]["merged"] = True
    assert submit(hub, path, collect(hub, path, github), key="new-green")[1]["state"] == "waiting"
    assert compare_now(hub, path, github)["state"] == "green"

    new_head = "f" * 40
    github.responses["/pulls/10"] = pull(10, head=new_head)
    github.responses[f"/git/commits/{new_head}"] = {"sha": new_head, "tree": {"sha": TREE}}
    github.responses[f"/compare/{INTEGRATION}...{new_head}"] = (404, {})
    assert submit(hub, path, collect(hub, path, github), key="new-head")[1]["state"] == "waiting"
    assert submit(hub, path, original)[1]["state"] == "waiting"
    history = read(hub, path.removesuffix("/required-checks") + "/events")["events"]
    assert sum(event["event_type"] == "required-checks-observed" for event in history) == 4


@pytest.mark.parametrize("change", ["push", "retarget", "base-advance"])
def test_candidate_change_after_delivery_fails_point_of_use_without_worklore_write(setup, change):
    hub, path, github, *_ = setup
    submit(hub, path, collect(hub, path, github))
    before = read(hub, path.removesuffix("/required-checks"))["item"]["version"]
    if change == "push":
        new_head = "f" * 40
        github.responses["/pulls/10"] = pull(10, head=new_head)
        github.responses[f"/git/commits/{new_head}"] = {"sha": new_head, "tree": {"sha": "3" * 40}}
    else:
        changed = pull(10)
        if change == "retarget":
            changed["base"]["ref"] = "release"
        else:
            changed["base"]["sha"] = "f" * 40
        github.responses["/pulls/10"] = changed
    assert compare_now(hub, path, github)["state"] == "waiting"
    assert read(hub, path.removesuffix("/required-checks"))["item"]["version"] == before


def test_worklore_race_after_revalidation_fails_hub_comparison(setup):
    hub, path, github, *_ = setup
    submit(hub, path, collect(hub, path, github))
    comparison = current_comparison(github.reader, read(hub, path))
    item_path = path.removesuffix("/required-checks")
    version = read(hub, item_path)["item"]["version"]
    assert (
        _request(
            hub,
            "PATCH",
            item_path,
            token=ADMIN_TOKEN,
            body={"title": "Changed inside the race fixture"},
            extra_headers={"If-Match": str(version)},
        )[0]
        == 200
    )
    status, verdict = _request(hub, "POST", path + "/compare", token=ADMIN_TOKEN, body=comparison)
    assert status == 200
    assert verdict["state"] == "waiting"


@pytest.mark.parametrize("change", ["item", "holder", "observation"])
def test_compare_and_swap_rejects_stale_worklore_state(setup, change):
    hub, path, github, token, _, holder = setup
    payload = collect(hub, path, github)
    item_path = path.removesuffix("/required-checks")
    if change == "item":
        version = read(hub, item_path)["item"]["version"]
        assert (
            _request(
                hub,
                "PATCH",
                item_path,
                token=ADMIN_TOKEN,
                body={"title": "Renamed"},
                extra_headers={"If-Match": str(version)},
            )[0]
            == 200
        )
    elif change == "holder":
        assert (
            _request(
                hub,
                "POST",
                item_path + "/ownership",
                token=token,
                body={"action": "release", "generation": 1},
                extra_headers={"If-Match": "2", "Idempotency-Key": "release", "X-Worklore-Holder": holder},
            )[0]
            == 200
        )
    else:
        assert submit(hub, path, payload, key="first")[0] == 200
    status, response = submit(hub, path, payload)
    assert status == 409 and response["code"] == "version-conflict"


def test_old_observation_cannot_be_recorded_as_green(setup):
    hub, path, github, *_ = setup
    payload = collect(hub, path, github)
    payload["observed_at"] = datetime(2000, 1, 1, tzinfo=timezone.utc).isoformat()
    status, response = submit(hub, path, payload)
    assert status == 409 and response["code"] == "version-conflict"
    assert read(hub, path)["state"] == "waiting"


def test_observation_waits_for_replaced_integration_in_candidate_ancestry(setup):
    hub, path, github, *_ = setup
    with closing(fleet_hub.open_db(hub[2])) as conn:
        predecessor = store.create_item(conn, {"title": "Predecessor", "kind": "repo"}, actor_id="admin")
        add_pr(conn, predecessor, 9)
        worklore_edges.add_edge(
            conn,
            {
                "source": predecessor["work_id"],
                "target": path.split("/")[-2],
                "type": "blocks",
            },
        )
    assert submit(hub, path, collect(hub, path, github))[1]["state"] == "waiting"
    assert compare_now(hub, path, github)["state"] == "green"
    replacement = "f" * 40
    github.responses["/pulls/9"]["merge_commit_sha"] = replacement
    github.responses[f"/compare/{replacement}...{HEAD}"] = {
        "status": "ahead",
        "merge_base_commit": {"sha": replacement},
    }
    assert compare_now(hub, path, github)["state"] == "waiting"
    github.responses[f"/compare/{replacement}...{HEAD}"] = {
        "status": "diverged",
        "merge_base_commit": {"sha": INTEGRATION},
    }
    status, view = submit(hub, path, collect(hub, path, github), key="replacement")
    assert status == 200, view
    assert view["waiting_reason"] == "predecessor-unavailable"
    assert read(hub, path)["checks"] == []


def test_existing_client_runs_observer_as_configured_operator(setup, monkeypatch):
    from brigade import worklore_client

    hub, path, github, _, operator_token, _ = setup
    work_id = path.split("/")[-2]
    monkeypatch.setattr(
        worklore_client,
        "load_fleet_settings",
        lambda: {
            "hub_url": f"http://{hub[0]}:{hub[1]}",
            "node_token": operator_token,
        },
    )
    binding = worklore_client.get_required_checks(work_id)["binding"]
    payload = observe(github.reader, binding, POLICY)
    view = worklore_client.record_required_checks(work_id, payload, idempotency_key="operator-client")
    assert view["state"] == "waiting"
    comparison = current_comparison(github.reader, view)
    assert worklore_client.compare_required_checks(work_id, comparison)["state"] == "green"


def test_fresh_native_etag_revalidation_can_confirm_unchanged_candidate(setup):
    hub, path, github, *_ = setup
    replies = iter([(200, pull(10), {"ETag": '"candidate"'}), *((304, {}) for _ in range(3))])
    github.responses["/pulls/10"] = lambda: next(replies)
    assert submit(hub, path, collect(hub, path, github))[1]["state"] == "waiting"
    assert compare_now(hub, path, github)["state"] == "green"
