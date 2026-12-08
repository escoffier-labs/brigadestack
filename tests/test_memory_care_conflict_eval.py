"""Run the offline conflict evaluation through the shipped CLI."""

import json
import os
from pathlib import Path
import runpy
import subprocess
import sys

import pytest

DRIVER = Path(__file__).resolve().parents[1] / "evals/memory-retrieval/memory-care-conflicts/run.py"


@pytest.mark.parametrize("conflict", [True, False])
def test_case_without_ingest_disposition_is_unmeasured(conflict):
    score = runpy.run_path(str(DRIVER.with_name("score.py")))["score"]
    case = {
        "id": "failed-ingest",
        "scope": "repo",
        "ingest_evidence": [],
        "ingest_created_card": False,
        "reflect_candidates": [],
        "care_findings": [],
        "proposal_card_changes": False,
        "protected_checks": {},
    }
    report = score([case], {case["id"]: {"conflict": conflict}})
    assert report["ingest"]["unmeasured"] == report["proposal_only"]["unmeasured"] == 1
    assert report["proposal_only"]["missed_conflict"] == report["proposal_only"]["true_negative"] == 0


@pytest.mark.skipif(
    os.open not in os.supports_dir_fd or not hasattr(os, "O_NOFOLLOW"),
    reason="local evidence and journal storage require safe descriptor IO",
)
def test_memory_care_conflict_eval():
    result = subprocess.run([sys.executable, str(DRIVER)], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    results = {case["id"]: case for case in report["cases"]}
    assert report["proposal_only"]["case_count"] == len(results) == 10
    assert report["proposal_only"]["unmeasured"] == 0
    assert set(report["proposal_only"]["by_scope"]) == {"repo", "project"}
    assert results["direct-result"]["observation"]["ingest_evidence"][0]["kind"] == "opposite-polarity"
    assert results["direct-result"]["classification"] == "true_positive"
    assert results["compatible-paraphrase"]["classification"] == "true_negative"
    assert results["exact-support"]["observation"]["ingest_evidence"][0]["kind"] == "reinforced"
    assert report["proposal_only"]["card_changes"] == 0
    assert report["protection"]["measured_cases"] == 2
    assert report["protection"]["violating_cases"] == 0
    repair = report["explicit_local_fix_undo"]
    assert repair["exact_successes"] == repair["attempts"] == repair["planned"] == 2
    protected = results["owned-reversal"]["observation"]
    apply = protected["local_reflect_apply"]
    conflict_ids = {
        row["candidate_id"] for row in protected["reflect_candidates"] if row["kind"] == "opposite-polarity"
    }
    assert apply["exit"] == 0 and not apply["card_changes"]
    assert conflict_ids and any(
        row["candidate_id"] in conflict_ids
        and row["state"] == "pending"
        and row["reason"] == "reflect_policy_unavailable"
        for row in apply["automatic"]
    )
    assert report["local_reflect_apply"]["unmeasured_undo"] == 1
    assert report["unattended_care_supported"] is False
