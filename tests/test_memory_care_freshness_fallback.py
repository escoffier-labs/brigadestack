"""Freshness repair and reporting for reviewed and created-only cards."""

import json
import os
from datetime import date, datetime, timezone

import pytest

from brigade import memory_care_fixes as fixes
from brigade import memory_care_journal as journal
from brigade import memory_care_plan as planner
from brigade import memory_cmd as care


TODAY = date(2026, 6, 15)


def write_card(target, name, dates):
    path = target / f"memory/cards/{name}.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(f"---\ntopic: {name}\n{dates}---\nExample fact.\n".encode())
    return path


@pytest.mark.parametrize(
    "dates,settings,expected,source",
    [
        ("last_verified: 2026-01-01\n", "stale_after_days = 60\n", "2026-03-02", "last_reviewed+stale_after_days"),
        ("created: 2026-01-01\n", "", "2026-01-31", "created+created_only_fresh_days"),
        ("created: 2026-01-01\n", "created_only_fresh_days = 45\n", "2026-02-15", "created+created_only_fresh_days"),
    ],
)
@pytest.mark.parametrize("enabled", [False, True])
def test_freshness_plan_and_apply(tmp_path, monkeypatch, dates, settings, expected, source, enabled):
    monkeypatch.setattr(care, "_today", lambda: TODAY)
    path = write_card(tmp_path, "example", dates)
    stamp = datetime(2026, 6, 15, tzinfo=timezone.utc).timestamp()
    os.utime(path, (stamp, stamp))
    config_file = care.config_path(tmp_path)
    config_file.parent.mkdir()
    config_file.write_text(f"{settings}[tend]\nenabled = {str(enabled).lower()}\n", encoding="utf-8")
    config = care._config_or_default(tmp_path)
    scan = care._scan_payload(tmp_path, config)
    missing = {issue["issue_type"]: issue for issue in scan["issues"]}
    assert ("missing-reviewed" in missing) == dates.startswith("created:")
    assert missing["missing-freshness"]["safe_autofix_plan"]["blockers"] == []
    plan = planner.plan_payload(tmp_path, config, scan)
    item = next(item for item in plan["items"] if item["issue_type"] == "missing-freshness")
    assert item["candidate_fields"] == {"fresh_until": expected}
    assert item["derivation"] == source
    assert not item["blockers"]
    if enabled:
        applied = fixes.apply_fixes(tmp_path, config, today=TODAY, plan=plan)
        assert applied["applied"] == 1
        assert f"fresh_until: {expected}" in path.read_text(encoding="utf-8")
        assert f"missing-freshness:{source}" in journal.load(tmp_path, applied["decision_ids"][0]).reason


@pytest.mark.parametrize("dates", ["", "created: invalid\n", "last_verified: invalid\ncreated: 2026-01-01\n"])
def test_unusable_freshness_date_is_refused(tmp_path, dates):
    write_card(tmp_path, "example", dates)
    config = care._config_or_default(tmp_path)
    scan = care._scan_payload(tmp_path, config)
    plan = planner.plan_payload(tmp_path, config, scan)
    item = next(item for item in plan["items"] if item["issue_type"] == "missing-freshness")
    assert item["blockers"] == ["requires-operator-freshness-date"]


def test_scan_groups_past_due_created_only_dates(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(care, "_today", lambda: TODAY)
    write_card(tmp_path, "created-a", "created: 2026-01-01\n")
    write_card(tmp_path, "created-b", "created: 2026-01-02\n")
    write_card(tmp_path, "reviewed", "last_verified: 2026-01-01\n")
    write_card(tmp_path, "recorded", "fresh_until: 2026-05-01\n")
    write_card(tmp_path, "due-today", "created: 2026-05-16\n")
    write_card(tmp_path, "future", "created: 2026-06-01\n")

    assert care.scan(target=tmp_path) == 0
    report = capsys.readouterr().out
    assert report.count("Past-due freshness derived from created (2)") == 1
    assert "memory/cards/created-a.md (2026-01-31)" in report
    assert "memory/cards/created-b.md (2026-02-01)" in report
    assert "memory/cards/reviewed.md (2026-04-01)" in report
    assert "memory/cards/recorded.md (2026-05-01)" in report
    assert "memory/cards/due-today.md" not in report
    assert "memory/cards/future.md" not in report

    assert care.scan(target=tmp_path, json_output=True) == 0
    groups = json.loads(capsys.readouterr().out)["past_due_freshness"]
    assert [entry["file"] for entry in groups["created_only"]] == [
        "memory/cards/created-a.md",
        "memory/cards/created-b.md",
    ]


@pytest.mark.parametrize("value", ["0", "-1", "true", '"30"'])
def test_created_only_window_requires_positive_integer(tmp_path, value):
    config_file = care.config_path(tmp_path)
    config_file.parent.mkdir()
    config_file.write_text(f"created_only_fresh_days = {value}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="created_only_fresh_days must be an integer >= 1"):
        care.load_config(tmp_path)


def test_backfill_uses_created_only_window(tmp_path, monkeypatch, capsys):
    write_card(tmp_path, "example", "created: 2020-01-01\n")
    monkeypatch.setattr(care, "_git_last_commit_date", lambda *args: date(2026, 1, 1))
    assert care.backfill(target=tmp_path, json_output=True) == 0
    item = json.loads(capsys.readouterr().out)["candidates"][0]
    assert item["last_reviewed"] == "2026-01-01"
    assert item["fresh_until"] == "2026-04-01"
    assert item["derivation"] == "last_reviewed+stale_after_days"


def test_scan_derives_created_only_freshness_without_writing_review(tmp_path, monkeypatch):
    monkeypatch.setattr(care, "_today", lambda: TODAY)
    path = write_card(tmp_path, "example", "created: 2020-01-01\n")
    before = path.read_bytes()
    scan = care._scan_payload(tmp_path, care.MemoryCareConfig(created_only_fresh_days=45))
    row = scan["cards"][0]
    assert row["last_reviewed"] is None
    assert row["derived_fresh_until"] == "2020-02-15"
    assert row["freshness_derivation"] == "created+created_only_fresh_days"
    assert path.read_bytes() == before


def test_apply_derives_freshness_from_the_review_it_writes(tmp_path, monkeypatch):
    monkeypatch.setattr(care, "_today", lambda: TODAY)
    path = write_card(tmp_path, "example", "created: 2020-01-01\n")
    stamp = datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp()
    os.utime(path, (stamp, stamp))
    config = care._config_or_default(tmp_path)
    plan = planner.plan_payload(tmp_path, config, care._scan_payload(tmp_path, config))
    planned = {item["issue_type"]: item for item in plan["items"]}
    assert planned["missing-reviewed"]["candidate_fields"] == {"last_reviewed": "2026-01-01"}
    assert planned["missing-freshness"]["candidate_fields"] == {"fresh_until": "2026-04-01"}
    result = fixes.apply_fixes(tmp_path, config, today=TODAY, plan=plan)
    assert result["applied"] == 1
    meta = fixes.plain_frontmatter(path.read_text(encoding="utf-8"))
    assert meta["last_reviewed"] == "2026-01-01"
    assert meta["fresh_until"] == "2026-04-01"
    assert (
        "missing-freshness:last_reviewed+stale_after_days" in journal.load(tmp_path, result["decision_ids"][0]).reason
    )


@pytest.mark.parametrize("enabled", [False, True])
def test_scan_skips_junk_review_date_but_repair_refuses(tmp_path, monkeypatch, enabled):
    monkeypatch.setattr(care, "_today", lambda: TODAY)
    path = write_card(tmp_path, "example", "last_reviewed: junk\nlast_verified: 2026-01-01\n")
    before = path.read_bytes()
    config_file = care.config_path(tmp_path)
    config_file.parent.mkdir()
    config_file.write_text(f"[tend]\nenabled = {str(enabled).lower()}\n", encoding="utf-8")
    config = care._config_or_default(tmp_path)

    scan = care._scan_payload(tmp_path, config)
    assert scan["cards"][0]["last_reviewed"] == "2026-01-01"
    assert scan["cards"][0]["derived_fresh_until"] == "2026-04-01"
    plan = planner.plan_payload(tmp_path, config, scan)
    item = next(item for item in plan["items"] if item["issue_type"] == "missing-freshness")
    assert item["blockers"] == ["requires-operator-freshness-date"]
    with pytest.raises(fixes.FixRefused, match="^requires-operator-freshness-date$"):
        fixes.prepare(tmp_path, config, item, TODAY)
    assert path.read_bytes() == before


def test_empty_review_date_allows_created_fallback(tmp_path, monkeypatch):
    monkeypatch.setattr(care, "_today", lambda: TODAY)
    path = write_card(tmp_path, "example", "last_reviewed:\ncreated: 2020-01-01\n")
    config = care._config_or_default(tmp_path)
    scan = care._scan_payload(tmp_path, config)
    assert scan["cards"][0]["derived_fresh_until"] == "2020-01-31"
    plan = planner.plan_payload(tmp_path, config, scan)
    item = next(item for item in plan["items"] if item["issue_type"] == "missing-freshness")
    assert item["candidate_fields"] == {"fresh_until": "2020-01-31"}
    assert item["derivation"] == "created+created_only_fresh_days"
    assert fixes.apply_fixes(tmp_path, config, today=TODAY, plan=plan)["applied"] == 1
    assert path.read_text(encoding="utf-8").count("last_reviewed:") == 1


@pytest.mark.parametrize(
    "fallback,expected",
    [
        (date(2026, 1, 1), ("2026-04-01", "last_reviewed+stale_after_days")),
        (None, (None, "created+created_only_fresh_days")),
    ],
)
def test_created_freshness_overflow_uses_available_review_fallback(fallback, expected):
    from brigade.memory_care_dates import derive_freshness

    assert derive_freshness({"created": "9999-12-31"}, care.MemoryCareConfig(), fallback_reviewed=fallback) == expected


def test_freshness_until_is_expired_and_preserved_by_backfill(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(care, "_today", lambda: TODAY)
    path = write_card(tmp_path, "example", "freshness_until: 2020-02-01\n")
    scan = care._scan_payload(tmp_path, care._config_or_default(tmp_path))
    assert scan["cards"][0]["fresh_until"] == "2020-02-01"
    assert "expired" in {issue["issue_type"] for issue in scan["issues"]}
    assert care.backfill(target=tmp_path, apply=True, json_output=True) == 0
    item = json.loads(capsys.readouterr().out)["candidates"][0]
    assert "fresh_until" not in item["fields"]
    assert "fresh_until" not in fixes.plain_frontmatter(path.read_text(encoding="utf-8"))


def test_dual_review_keys_use_last_reviewed_for_scan_plan_and_repair(tmp_path, monkeypatch):
    monkeypatch.setattr(care, "_today", lambda: TODAY)
    path = write_card(tmp_path, "example", "last_reviewed: 2026-01-01\nlast_verified: 2026-02-01\n")
    config = care._config_or_default(tmp_path)
    scan = care._scan_payload(tmp_path, config)
    assert scan["cards"][0]["last_reviewed"] == "2026-01-01"
    assert scan["cards"][0]["derived_fresh_until"] == "2026-04-01"
    plan = planner.plan_payload(tmp_path, config, scan)
    item = next(item for item in plan["items"] if item["issue_type"] == "missing-freshness")
    assert item["candidate_fields"] == {"fresh_until": "2026-04-01"}
    assert not item["blockers"]
    assert fixes.apply_fixes(tmp_path, config, today=TODAY, plan=plan)["applied"] == 1
    meta = fixes.plain_frontmatter(path.read_text(encoding="utf-8"))
    assert meta["last_reviewed"] == "2026-01-01"
    assert meta["last_verified"] == "2026-02-01"
    assert meta["fresh_until"] == "2026-04-01"
