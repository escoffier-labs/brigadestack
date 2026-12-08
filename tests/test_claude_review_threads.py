import json
from copy import deepcopy
from dataclasses import asdict

import pytest

from brigade.claude_review_import import GetResponse, collect_managed_review
from brigade.claude_review_threads import (
    MAX_RECORDS,
    THREAD_ENDPOINT,
    project_review_threads,
)

HEAD = "a" * 40
OLD = "b" * 40
COMMENT = 2**63 - 1


def _comment(provider_id=COMMENT, head=HEAD):
    return {
        "source": "inline-comments",
        "provider_id": provider_id,
        "provider_identity": "unverified",
        "reviewed_head": head,
        "current_head": HEAD,
        "thread_disposition": "not-collected",
    }


def _review(*comments):
    return {
        "provider": "github",
        "repository": "sample/widget",
        "pr_number": 7,
        "current_head": HEAD,
        "comments": list(comments),
        "reviews": [{"state": "COMMENTED", "provider_identity": "unverified"}],
        "finding_totals": None,
    }


def _binding(**changes):
    return {
        "thread_id": "PRRT_example",
        "full_database_id": str(COMMENT),
        "original_commit_oid": HEAD,
        "is_resolved": True,
        "body": "ignored",
        "diffHunk": "ignored",
        "url": "ignored",
        **changes,
    }


def _observations(*rows, **changes):
    return {
        "endpoint": THREAD_ENDPOINT,
        "repository": "Sample/Widget",
        "pr_number": 7,
        "coverage": "complete",
        "bindings": list(rows),
        **changes,
    }


def test_projects_lossless_resolution_without_upgrading_review_evidence():
    review = _review(_comment())
    observations = _observations(_binding())
    before = deepcopy((review, observations))
    result = project_review_threads(review, observations)
    (row,) = result.records
    assert result.endpoint == THREAD_ENDPOINT
    assert result.repository == "sample/widget"
    assert result.pr_number == 7
    assert result.complete and result.reasons == ()
    assert row.provider_id == str(COMMENT)
    assert row.thread_id == "PRRT_example"
    assert row.reviewed_head == row.current_head == HEAD
    assert row.head_coverage == "current"
    assert row.provider_resolved is True
    assert row.reason is None
    assert row.provider_identity == "unverified"
    assert "ignored" not in repr(result)
    assert (review, observations) == before
    assert not hasattr(row, "approval")
    assert not hasattr(result, "finding_totals")


def test_full_width_comment_ids_remain_distinct_in_json():
    result = project_review_threads(
        _review(_comment(), _comment(COMMENT - 1)),
        _observations(_binding(), _binding(full_database_id=str(COMMENT - 1))),
    )
    records = json.loads(json.dumps(asdict(result)))["records"]
    assert [row["provider_id"] for row in records] == [str(COMMENT), str(COMMENT - 1)]
    assert all(row["provider_resolved"] for row in records)


def test_resolved_historical_thread_is_stale():
    result = project_review_threads(_review(_comment(head=OLD)), _observations(_binding(original_commit_oid=OLD)))
    (row,) = result.records
    assert row.reviewed_head == OLD
    assert row.current_head == HEAD
    assert row.head_coverage == "stale"
    assert row.provider_resolved is True


@pytest.mark.parametrize("subject", [{"repository": "sample/other"}, {"pr_number": 8}])
def test_same_comment_id_on_another_subject_does_not_join(subject):
    result = project_review_threads(_review(_comment()), _observations(_binding(), **subject))
    assert result.reasons == ("conflicting",)
    assert result.records[0].provider_resolved is None


def test_same_comment_id_on_another_head_does_not_join():
    result = project_review_threads(_review(_comment()), _observations(_binding(original_commit_oid=OLD)))
    assert result.reasons == ("conflicting",)
    assert result.records[0].reason == "conflicting"
    assert result.records[0].provider_resolved is None


@pytest.mark.parametrize("coverage", ["partial", "truncated"])
def test_incomplete_observations_keep_valid_matches(coverage):
    result = project_review_threads(_review(_comment(), _comment(8)), _observations(_binding(), coverage=coverage))
    found, unmatched = result.records
    assert found.provider_resolved is True
    assert unmatched.provider_resolved is None
    assert unmatched.reason == coverage
    assert not result.complete and result.reasons == (coverage,)


@pytest.mark.parametrize(
    ("observations", "reason"),
    [
        (None, "missing"),
        (_observations(_binding(), coverage="access-denied"), "access-denied"),
        (_observations(_binding(), endpoint="unrecognized"), "malformed"),
        (_observations(_binding(), coverage=True), "malformed"),
    ],
)
def test_unavailable_or_unproven_endpoint_leaves_disposition_unknown(observations, reason):
    result = project_review_threads(_review(_comment()), observations)
    assert result.reasons == (reason,)
    assert result.records[0].reason == reason
    assert result.records[0].provider_resolved is None
    assert result.records[0].thread_id is None


@pytest.mark.parametrize(
    "changes",
    [
        {"thread_id": "PRRT_different"},
        {"is_resolved": False},
        {"original_commit_oid": OLD},
    ],
)
def test_conflicting_duplicate_bindings_invalidate_the_comment(changes):
    for rows in [(_binding(), _binding(**changes)), (_binding(**changes), _binding())]:
        result = project_review_threads(_review(_comment()), _observations(*rows))
        assert result.reasons == ("conflicting",)
        assert result.records[0].provider_resolved is None


def test_same_thread_can_have_multiple_comments_but_requires_one_resolution():
    review = _review(_comment(), _comment(8, OLD))
    reply = _binding(full_database_id="8", original_commit_oid=OLD)
    records = project_review_threads(review, _observations(_binding(), reply)).records
    assert [row.provider_resolved for row in records] == [True, True]
    result = project_review_threads(review, _observations(_binding(), reply | {"is_resolved": False}))
    assert result.reasons == ("conflicting",)
    assert [row.provider_resolved for row in result.records] == [None, None]


def test_missing_comment_id_does_not_hide_conflicting_thread_state():
    matching = _binding()
    conflicting = _binding(full_database_id=None, is_resolved=False)
    for rows in ((matching, conflicting), (conflicting, matching)):
        result = project_review_threads(_review(_comment()), _observations(*rows))
        assert result.reasons == ("conflicting", "missing")
        assert result.records[0].reason == "conflicting"
        assert result.records[0].provider_resolved is None


def test_identical_binding_is_idempotent_and_unresolved_is_observed():
    binding = _binding(is_resolved=False)
    result = project_review_threads(_review(_comment()), _observations(binding, binding))
    assert result.complete
    assert result.records[0].provider_resolved is False


@pytest.mark.parametrize("state", ["true", 1, None, []])
def test_malformed_resolution_is_unknown_even_with_another_valid_row(state):
    result = project_review_threads(
        _review(_comment(), _comment(8)), _observations(_binding(is_resolved=state), _binding(full_database_id="8"))
    )
    assert result.reasons == ("malformed",)
    assert result.records[0].reason == "malformed"
    assert result.records[0].provider_resolved is None


@pytest.mark.parametrize("bad_id", [COMMENT, float(COMMENT), True, str(2**63), "+8", "08", "８", None, "8" * 10000])
def test_unavailable_or_invalid_full_width_id_cannot_join(bad_id):
    result = project_review_threads(
        _review(_comment(8)),
        _observations(_binding(full_database_id=bad_id, databaseId=8, id="8", login="example[bot]")),
    )
    assert result.reasons == (("missing",) if bad_id is None else ("malformed",))
    assert result.records[0].provider_resolved is None


def test_duplicate_inline_records_with_conflicting_heads_do_not_join():
    result = project_review_threads(_review(_comment(), _comment(head=OLD)), _observations(_binding()))
    assert result.reasons == ("conflicting",)
    assert all(row.provider_resolved is None for row in result.records)


@pytest.mark.parametrize(
    ("collector_reasons", "reason"),
    [
        ([None], "malformed"),
        (("",), "malformed"),
        (["inline-comments:conflicting-object\n"], "malformed"),
        (["invalid"], "malformed"),
        (["inline-comments:identity-unverified"] * (MAX_RECORDS + 1), "truncated"),
    ],
)
def test_invalid_collector_reasons_withhold_inline_disposition(collector_reasons, reason):
    review = _review(_comment()) | {"incomplete_reasons": collector_reasons}
    result = project_review_threads(review, _observations(_binding()))
    assert result.reasons == (reason,)
    assert result.records[0].reason == reason
    assert result.records[0].provider_resolved is None


def test_valid_collector_reasons_without_inline_conflict_preserve_binding():
    review = _review(_comment()) | {
        "incomplete_reasons": ["annotations:10:access-denied", "inline-comments:identity-unverified"]
    }
    result = project_review_threads(review, _observations(_binding()))
    assert result.complete
    assert result.records[0].provider_resolved is True


def test_bounds_apply_to_observations_and_emitted_rows():
    review = _review(_comment(), *(_comment(i) for i in range(1, MAX_RECORDS + 1)))
    observations = _observations(_binding(), *([_binding()] * MAX_RECORDS))
    result = project_review_threads(review, observations)
    assert result.reasons == ("truncated",)
    assert len(result.records) == MAX_RECORDS
    assert result.records[0].provider_resolved is True
    assert result.records[-1].reason == "truncated"


def test_complete_read_without_a_binding_leaves_comment_unknown():
    result = project_review_threads(_review(_comment()), _observations())
    assert result.complete
    assert result.records[0].reason == "missing"
    assert result.records[0].provider_resolved is None


@pytest.mark.parametrize("duplicate_head", [None, HEAD])
def test_accepts_collector_output_with_the_original_inline_head(duplicate_head):
    class FixtureGet:
        def get(self, path, *, params, max_bytes):
            if path.endswith("/check-runs"):
                body = {"total_count": 0, "check_runs": []}
            elif path == "/repos/sample/widget/pulls/7/comments":
                body = [{"id": COMMENT, "commit_id": HEAD, "original_commit_id": OLD}]
                if duplicate_head is not None:
                    body.append({"id": COMMENT, "commit_id": HEAD, "original_commit_id": duplicate_head})
            elif path == "/repos/sample/widget/pulls/7/reviews":
                body = [{"id": 3, "commit_id": HEAD, "state": "COMMENTED"}]
            else:
                assert path == "/repos/sample/widget/issues/7/comments"
                body = []
            return GetResponse(200, json.dumps(body).encode())

    review = collect_managed_review(
        FixtureGet(),
        owner="sample",
        repo="widget",
        pr_number=7,
        current_head=HEAD,
        expected_app_id=5,
        expected_app_slug="sample-review",
        observed_at="2026-01-03T00:00:00Z",
    )
    result = project_review_threads(review, _observations(_binding(original_commit_oid=OLD)))
    (row,) = result.records
    assert row.reviewed_head == OLD and row.head_coverage == "stale"
    if duplicate_head is None:
        assert result.complete
        assert row.provider_resolved is True
    else:
        assert "inline-comments:conflicting-object" in review["incomplete_reasons"]
        assert result.reasons == ("conflicting",)
        assert row.reason == "conflicting"
        assert row.provider_resolved is None
    assert row.provider_identity == "unverified"
    assert review["comments"][0]["thread_disposition"] == "not-collected"
    assert review["reviews"][0]["state"] == "COMMENTED"
    assert review["finding_totals"] is None
