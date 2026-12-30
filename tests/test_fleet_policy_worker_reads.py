"""``memory.local_worker_reads`` (#2615): the hub's ``policy_doc.rs`` runs the same case file."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from brigade import fleet_policy
from brigade.fleet_policy import FleetPolicyError, parse_document

CASES = json.loads(
    (Path(__file__).parents[1] / "engines/hub/tests/worker_grants_policy.json").read_text(encoding="utf-8")
)["cases"]


def _parse(value: object) -> object:
    document = {"schema": fleet_policy.POLICY_SCHEMA, "memory": {"local_worker_reads": value}}
    return parse_document(document)["memory"]["local_worker_reads"]


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_shared_cases(case: dict) -> None:
    if case["error"] is None:
        parsed = _parse(case["value"])
        assert parsed == case["canonical"]
        assert _parse(parsed) == parsed
    else:
        with pytest.raises(FleetPolicyError) as caught:
            _parse(case["value"])
        assert case["error"] in str(caught.value)


def test_bounds() -> None:
    nodes = {f"n{i}": {"repositories": []} for i in range(fleet_policy.MAX_RECORDS + 1)}
    with pytest.raises(FleetPolicyError):
        _parse(nodes)
    nodes.popitem()
    _parse(nodes)
    repositories = [f"r{i}" for i in range(fleet_policy.MAX_LIST_ITEMS + 1)]
    with pytest.raises(FleetPolicyError):
        _parse({"n": {"repositories": repositories}})
    _parse({"n": {"repositories": repositories[1:]}})
    longest = "a" * fleet_policy.MAX_WORKER_REPOSITORY
    _parse({"n": {"repositories": [longest]}})
    with pytest.raises(FleetPolicyError):
        _parse({"n": {"repositories": [longest + "a"]}})


def test_an_absent_section_stays_out_of_the_canonical_document() -> None:
    parsed = parse_document({"schema": fleet_policy.POLICY_SCHEMA, "memory": {}})
    assert "local_worker_reads" not in parsed["memory"]
