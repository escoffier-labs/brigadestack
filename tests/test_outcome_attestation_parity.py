"""Only `outcome explain --json` may show a receipt trail row's attestation.

The golden files under tests/fixtures/outcome_attestation_parity/ were captured
from actual main (92357f96c) running ``capture_outputs`` below, before the
attestation display existed. They are not produced by the serializer under
test, so they catch any new key leaking into reconcile output, its persisted
decision receipts, or the plain-text explain output.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import io
import json
import re
import sys
from pathlib import Path

import pytest

from brigade import localio, outcome_cmd

from tests.test_scorecard_reconcile import _decisions_dir, _seed_dual_gate_promotion_ready

pytest_plugins = ["tests.test_scorecard"]

FIXTURES = Path(__file__).parent / "fixtures" / "outcome_attestation_parity"
PINNED_NOW = dt.datetime(2026, 7, 1, 12, 0, 0, tzinfo=dt.timezone.utc)
TARGET_TOKEN = "<TARGET>"
FIXTURE_PYTHON = "brigade-fixture-python"
_BASE_COMMIT = re.compile(r'("base_commit": ")[0-9a-f]{40}')

# The goldens were captured on Linux. Main's own fixtures are platform dependent: the skill file is
# written with text-mode `write_text`, so Windows stores CRLF and the content fingerprint (a sha256
# of the raw bytes) changes, and receipt paths use backslashes. The leak test below stays
# cross-platform because it compares no golden bytes.
linux_captured_golden = pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="byte goldens were captured on Linux; main's fixtures hash CRLF skill bytes and use backslash paths on Windows",
)


def _normalise(text: str, target: Path) -> str:
    """Swap the run-specific values: temp path and fixture git commit shas."""
    raw = str(target)
    # Also the JSON-escaped spelling, which differs from the raw path on Windows.
    text = text.replace(json.dumps(raw)[1:-1], TARGET_TOKEN).replace(raw, TARGET_TOKEN)
    return _BASE_COMMIT.sub(r"\1<SHA>", text)


def _stdout_of(call) -> str:
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        assert call() == 0
    return buffer.getvalue()


def capture_outputs(target: Path, monkeypatch) -> dict[str, str]:
    """Run the three scorecard surfaces on a two-receipt scorecard with a pinned clock.

    The seeded check commands name `FIXTURE_PYTHON`, never the running interpreter. The only
    normalisation is `_normalise`: the temp target path and fixture commit shas.
    """
    monkeypatch.setattr(sys, "executable", FIXTURE_PYTHON)
    _seed_dual_gate_promotion_ready(target)
    monkeypatch.setattr(localio, "utc_now", lambda: PINNED_NOW)
    explain_text = _stdout_of(lambda: outcome_cmd.explain(target=target, artifact_id="brigade-work"))
    reconcile_json = _stdout_of(lambda: outcome_cmd.reconcile(target=target, apply=True, json_output=True))
    receipts = sorted(_decisions_dir(target).glob("*.json"))
    assert len(receipts) == 1
    return {
        "explain.txt": _normalise(explain_text, target),
        "reconcile.json": _normalise(reconcile_json, target),
        "decision-receipt.json": _normalise(receipts[0].read_text(), target),
    }


def _golden(name: str) -> str:
    return (FIXTURES / name).read_text()


def test_scenario_has_receipt_rows_to_discriminate_on(scoreable_target, monkeypatch):
    outputs = capture_outputs(scoreable_target, monkeypatch)
    receipt = json.loads(outputs["decision-receipt.json"])
    assert len(receipt["scorecard"]["receipt_trail"]) >= 2


@linux_captured_golden
def test_reconcile_json_stdout_is_byte_identical_to_main(scoreable_target, monkeypatch):
    outputs = capture_outputs(scoreable_target, monkeypatch)
    assert outputs["reconcile.json"] == _golden("reconcile.json")


@linux_captured_golden
def test_persisted_decision_receipt_is_byte_identical_to_main(scoreable_target, monkeypatch):
    outputs = capture_outputs(scoreable_target, monkeypatch)
    assert outputs["decision-receipt.json"] == _golden("decision-receipt.json")


def test_explain_text_is_byte_identical_to_main(scoreable_target, monkeypatch):
    outputs = capture_outputs(scoreable_target, monkeypatch)
    assert outputs["explain.txt"] == _golden("explain.txt")


def test_only_explain_json_carries_attestation(scoreable_target, monkeypatch):
    outputs = capture_outputs(scoreable_target, monkeypatch)
    assert "attestation" not in outputs["reconcile.json"]
    assert "attestation" not in outputs["decision-receipt.json"]
    explain_json = json.loads(
        _stdout_of(lambda: outcome_cmd.explain(target=scoreable_target, artifact_id="brigade-work", json_output=True))
    )
    trail = explain_json["scorecard"]["receipt_trail"]
    assert len(trail) >= 2
    assert {row["attestation"] for row in trail} == {"local"}
    assert explain_json["scorecard"]["schema_version"] == 1
