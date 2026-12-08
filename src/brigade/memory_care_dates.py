"""Date metadata shared by memory-care scans, plans, and repairs."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import date, timedelta
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .memory_cmd import MemoryCareConfig

LEGACY_REVIEW_DATE_KEYS = ("last_reviewed", "last_reviewed_at", "reviewed_at")
REVIEW_DATE_KEYS = (*LEGACY_REVIEW_DATE_KEYS, "last_verified")
FRESHNESS_KEYS = ("fresh_until", "expires_at", "expires", "freshness_until")
FRESHNESS_DERIVATION = "last_reviewed+stale_after_days"
CREATED_ONLY_DERIVATION = "created+created_only_fresh_days"


def _parse_date(value: object) -> date | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if "T" in text:
        text = text.split("T", 1)[0]
    try:
        return date.fromisoformat(text)
    except ValueError:
        return None


def _frontmatter_value(meta: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        value = meta.get(key)
        if value not in (None, ""):
            return value
    return None


def derived_fresh_until(reviewed: date, stale_after_days: int) -> str | None:
    """Derive the freshness date, or None when it falls outside ``date``'s range.

    A card may carry a near-limit ``last_reviewed`` such as ``9999-12-31``, and
    ``stale_after_days`` is operator-configured. Either can push the sum past
    ``date.max`` or below ``date.min``, so the caller treats a non-representable
    derivation as a blocker instead of letting the arithmetic escape.
    """
    try:
        return (reviewed + timedelta(days=stale_after_days)).isoformat()
    except (OverflowError, ValueError):
        return None


def first_review_date(meta: Mapping[str, Any]) -> date | None:
    return next(
        (reviewed for key in REVIEW_DATE_KEYS if (reviewed := _parse_date(meta.get(key))) is not None),
        None,
    )


def has_malformed_review_date(meta: Mapping[str, Any]) -> bool:
    for key in REVIEW_DATE_KEYS:
        value = meta.get(key)
        if value is None or (isinstance(value, str) and not value.strip()):
            continue
        if _parse_date(value) is None:
            return True
    return False


def derive_freshness(
    meta: Mapping[str, Any],
    config: MemoryCareConfig,
    *,
    fallback_reviewed: date | None = None,
    strict: bool = False,
) -> tuple[str | None, str | None]:
    if strict and has_malformed_review_date(meta):
        return None, None
    reviewed = first_review_date(meta)
    if reviewed is not None:
        return derived_fresh_until(reviewed, config.stale_after_days), FRESHNESS_DERIVATION
    created = _parse_date(meta.get("created"))
    if created is not None:
        fresh = derived_fresh_until(created, config.created_only_fresh_days)
        if fresh is not None or fallback_reviewed is None:
            return fresh, CREATED_ONLY_DERIVATION
    if fallback_reviewed is not None:
        return derived_fresh_until(fallback_reviewed, config.stale_after_days), FRESHNESS_DERIVATION
    return None, None


def freshness_blocker(fresh: str | None, source: str | None) -> str | None:
    if fresh is not None:
        return None
    return "requires-operator-freshness-date" if source is None else "freshness-date-not-representable"


def past_due_freshness(rows: list[dict[str, Any]], today: date) -> dict[str, list[dict[str, str]]]:
    groups: dict[str, list[dict[str, str]]] = {"recorded_or_reviewed": [], "created_only": []}
    scan_date = today.isoformat()
    for row in rows:
        due = row["fresh_until"] or row.get("derived_fresh_until")
        if due is None or due >= scan_date:
            continue
        source = row.get("freshness_derivation")
        group = "created_only" if source == CREATED_ONLY_DERIVATION else "recorded_or_reviewed"
        groups[group].append({"file": row["file"], "fresh_until": due, "source": source or "recorded"})
    return groups


def print_scan_summary(payload: dict[str, Any]) -> None:
    print(f"memory care scan: {payload['target']}")
    print(f"scan_path: {payload['scan_path']}")
    print(f"queue_path: {payload['queue_path']}")
    print(f"cards: {payload['card_count']}")
    print(f"issues: {payload['issue_count']}")
    for issue_type, count in payload["counts"].items():
        print(f"{issue_type}: {count}")
    if payload["issues"]:
        top = payload["issues"][0]
        print(f"top_issue: {top['issue_type']} {top['card_file']} {top['safe_summary']}")
    for group, heading in (
        ("recorded_or_reviewed", "Past-due freshness"),
        ("created_only", "Past-due freshness derived from created"),
    ):
        entries = payload["past_due_freshness"][group]
        if entries:
            print(f"{heading} ({len(entries)})")
            for entry in entries:
                print(f"- {entry['file']} ({entry['fresh_until']})")
