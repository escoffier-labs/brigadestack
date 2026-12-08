"""CPU, RAM, disk and diagnostics cards for one Fleet Hub machine.

The cards read only the telemetry snapshot a node already publishes to the Hub
(``fleet_machine_telemetry``): ``load``, ``memory_pressure``, ``swap_pressure``,
``observed_at``, ``ttl_seconds`` and ``status``. Nothing here runs a command on a
host, adds a permission, or changes what a node reports.

Meaning of each reading (all are node-reported fractions in 0 to 1):

* CPU ``load``: CPU busy share over about one second on Linux, or one-minute
  load average divided by CPU count (capped at 1) when sampling is unavailable.
  The Hub does not store which of the two it received, so the card is named
  "Reported CPU load", which covers both bases, and its note states the fallback.
  The publisher also reports 0 when the load average itself is unavailable, so a
  stored 0 is indistinguishable from a genuinely idle machine. Every place that shows
  it keeps the 0, labels it ``ZERO_CPU_LABEL``, and draws no meter.
* RAM ``memory_pressure``: ``1 - MemAvailable / MemTotal``, the share of RAM not
  available to allocate. It is not process memory use, and a missing reading
  shows as "No reading", never as a percentage.
* Swap ``swap_pressure``: share of swap in use. It is shown whether or not the RAM
  reading is present, because the node reports the two independently.
* Disk: no node reports disk space to the Hub, so the card is always unavailable.

``AdminExtras.machine_resources`` is None when a page never loaded readings (the panel is
omitted), and a loaded mapping lacks a node when that node has no snapshot (unknown).

"Fresh" on the diagnostics card means only that the snapshot's age is under its own
TTL. It does not verify the collector or any single reading.

Time reference: a snapshot's age is the Hub's clock at read time minus the
node-reported ``observed_at``. A snapshot is fresh while its age is under its own
``ttl_seconds``. Stale and unknown snapshots withhold their numbers instead of
showing them, so a missing or old reading can never read as zero or healthy.
Placement may apply a stricter policy TTL than the report's own, so a fresh card
is not proof that placement still trusts the machine.
"""

from __future__ import annotations

import html
import json
import math
import sqlite3
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime

from .fleet_event_freshness import CLOCK_SKEW_SECONDS, parse_observation_time

FRESH = "fresh"
STALE = "stale"
UNKNOWN = "unknown"
MAX_NODES = 200
MAX_TTL_SECONDS = 86400
# Mirrors the telemetry status enum the Hub accepts; anything else is not echoed.
KNOWN_STATUSES = ("available", "busy", "draining", "unavailable", "unknown")
_ABSENT = "not reported"
_INVALID = "invalid value ignored"


@dataclass(frozen=True)
class MachineResources:
    """One machine's classified snapshot. Numbers are None unless the snapshot is fresh."""

    state: str
    reason: str = ""
    age_seconds: float | None = None
    ttl_seconds: int | None = None
    status: str = UNKNOWN
    cpu: float | None = None
    memory: float | None = None
    swap: float | None = None
    # Per-metric problem for a fresh snapshot: "not reported" or "invalid value ignored".
    gaps: Mapping[str, str] | None = None


_MISSING = MachineResources(UNKNOWN, "no telemetry snapshot")
_NOT_CURRENT = ("offline", "stale")


def reconcile(reading: MachineResources | None, *, status: str, has_machine: bool) -> MachineResources:
    """Align a snapshot with the Capacity page's own verdict on the same machine.

    The page withholds CPU and placement load for a machine whose status is stale or offline, and
    shows none for a machine with no telemetry record. The panel follows, so the two never disagree:
    a snapshot still inside its report TTL is withheld when the page calls the machine stale, because
    placement may apply a stricter policy TTL than the report's own.
    """
    current = reading or _MISSING
    if not has_machine:
        return MachineResources(UNKNOWN, "capacity has no telemetry record for this machine", status=current.status)
    if status in _NOT_CURRENT and current.state == FRESH:
        return MachineResources(
            STALE,
            f"capacity status is {status}",
            age_seconds=current.age_seconds,
            ttl_seconds=current.ttl_seconds,
            status=current.status,
        )
    return current


def _fraction(value: object) -> tuple[float | None, str]:
    """A finite number in 0 to 1, else None with why. A boolean is not a number."""
    if value is None:
        return None, _ABSENT
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None, _INVALID
    number = float(value)
    if not math.isfinite(number) or not 0.0 <= number <= 1.0:
        return None, _INVALID
    return number, ""


def classify(
    observed_at: object,
    ttl_seconds: object,
    status: object,
    cpu: object,
    memory: object,
    swap: object,
    *,
    now: datetime,
) -> MachineResources:
    """Classify one stored row against ``now`` (timezone-aware)."""
    label = status if isinstance(status, str) and status in KNOWN_STATUSES else UNKNOWN
    if not isinstance(observed_at, str):
        return MachineResources(UNKNOWN, "unreadable timestamp", status=label)
    try:
        observed = parse_observation_time(observed_at)
    except ValueError:
        return MachineResources(UNKNOWN, "unreadable timestamp", status=label)
    if observed.tzinfo is None:
        return MachineResources(UNKNOWN, "unreadable timestamp", status=label)
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not 1 <= ttl_seconds <= MAX_TTL_SECONDS:
        return MachineResources(UNKNOWN, "invalid TTL", status=label)
    try:
        age = (now - observed).total_seconds()
    except OverflowError:
        return MachineResources(UNKNOWN, "unreadable timestamp", status=label)
    if age < -CLOCK_SKEW_SECONDS:
        return MachineResources(UNKNOWN, "timestamp ahead of the Hub clock", status=label, ttl_seconds=ttl_seconds)
    age = max(0.0, age)
    if age >= ttl_seconds:
        return MachineResources(
            STALE, "snapshot older than its TTL", age_seconds=age, ttl_seconds=ttl_seconds, status=label
        )
    gaps: dict[str, str] = {}
    readings: dict[str, float | None] = {}
    for key, raw in (("cpu", cpu), ("memory", memory), ("swap", swap)):
        readings[key], gap = _fraction(raw)
        if gap:
            gaps[key] = gap
    return MachineResources(
        FRESH,
        age_seconds=age,
        ttl_seconds=ttl_seconds,
        status=label,
        cpu=readings["cpu"],
        memory=readings["memory"],
        swap=readings["swap"],
        gaps=gaps,
    )


def load_resources(conn: sqlite3.Connection, node_ids: Iterable[str], *, now: datetime) -> dict[str, MachineResources]:
    """Classify the stored snapshot of each requested node with one bounded, read-only query.

    Only the IDs passed in are read, at most ``MAX_NODES`` of them in sorted order. A node with no row
    is absent from the result (callers treat that as unknown). A Hub whose telemetry table or columns
    predate these fields reads as all-unknown instead of failing; any other database error propagates.
    """
    ids = sorted({node for node in node_ids if isinstance(node, str) and node})[:MAX_NODES]
    if not ids:
        return {}
    try:
        rows = conn.execute(
            "SELECT t.node_id, t.observed_at, t.ttl_seconds, t.status, t.load, t.memory_pressure, t.swap_pressure "
            "FROM json_each(?) AS ids CROSS JOIN fleet_machine_telemetry AS t ON t.node_id=ids.value",
            (json.dumps(ids),),
        ).fetchall()
    except sqlite3.OperationalError as exc:
        if str(exc).startswith(("no such table", "no such column")):
            return {}
        raise
    return {
        str(node): classify(observed, ttl, status, cpu, memory, swap, now=now)
        for node, observed, ttl, status, cpu, memory, swap in rows
    }


def summarize(resources: Mapping[str, MachineResources], node_ids: Iterable[str]) -> dict[str, int]:
    """Counts over exactly the nodes shown. A node with no reading counts as unknown."""
    counts = {FRESH: 0, STALE: 0, UNKNOWN: 0}
    for node in set(node_ids):
        counts[resources.get(node, _MISSING).state] += 1
    return counts


def render_summary(counts: Mapping[str, int]) -> str:
    total = sum(counts.values())
    noun = "machine" if total == 1 else "machines"
    return (
        '<p class="resource-summary">Resource telemetry: '
        f"{counts[FRESH]} fresh · {counts[STALE]} stale · {counts[UNKNOWN]} unknown of {total} {noun} shown</p>"
    )


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def _age(seconds: float | None) -> str:
    if seconds is None:
        return "unknown"
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m"
    if seconds < 86400:
        return f"{seconds // 3600}h"
    return f"{seconds // 86400}d"


def _percent(value: float) -> str:
    return f"{round(value * 100)}%"


def _card(metric: str, title: str, headline: str, note: str, *, bar: float | None = None, tone: str = "") -> str:
    meter = (
        f'<progress value="{round(bar * 100)}" max="100" aria-label="{_esc(title)} {_esc(headline)}"></progress>'
        if bar is not None
        else ""
    )
    mark = f' data-tone="{tone}"' if tone else ""
    return (
        f'<div class="resource-card" data-metric="{metric}"{mark}>'
        f"<h4>{_esc(title)}</h4><b>{_esc(headline)}</b>{meter}<small>{_esc(note)}</small></div>"
    )


def _withheld(resources: MachineResources) -> str:
    if resources.state == STALE:
        return f"Withheld: last report {_age(resources.age_seconds)} ago"
    return f"No current reading: {resources.reason}"


# Exact wording for a stored CPU 0 everywhere the Capacity page shows it: the list, the detail row and the card.
ZERO_CPU_LABEL = "0% · may be idle or unavailable"
ZERO_CPU_NOTE = (
    "A reported 0 may be an idle machine or a fallback when the node could not measure load; the Hub cannot tell which."
)


def _cap(text: str) -> str:
    return text[:1].upper() + text[1:]


def _cpu_card(reading: MachineResources, fresh: bool) -> str:
    title = "Reported CPU load"
    if fresh and reading.cpu is not None:
        note = "Node-reported, 0 to 100%. A busy share, or load average per CPU when sampling is unavailable."
        if reading.cpu == 0.0:
            # The publisher also reports 0 when load is unavailable, so 0 is not a confirmed measurement:
            # keep the value, say so, and draw no meter.
            return _card("cpu", title, ZERO_CPU_LABEL, f"{ZERO_CPU_NOTE} {note}", tone="unknown")
        return _card("cpu", title, _percent(reading.cpu), note, bar=reading.cpu)
    why = (reading.gaps or {}).get("cpu", "") if fresh else _withheld(reading)
    return _card("cpu", title, "No reading", why, tone="unknown")


def _memory_card(reading: MachineResources, fresh: bool) -> str:
    title = "RAM unavailable to allocate"
    gaps = reading.gaps or {}
    swap = (
        f"Swap in use {_percent(reading.swap)}."
        if fresh and reading.swap is not None
        else f"Swap: {gaps['swap']}."
        if fresh and "swap" in gaps
        else "Swap: no current reading."
    )
    if fresh and reading.memory is not None:
        note = (
            "Share of RAM not available to allocate (1 - MemAvailable/MemTotal), not process use. "
            f"A missing reading shows as No reading. {swap}"
        )
        return _card("memory", title, f"{_percent(reading.memory)} unavailable", note, bar=reading.memory)
    # Swap is reported separately from RAM, so a fresh swap figure stays visible beside an absent RAM one.
    why = f"RAM: {gaps.get('memory', 'not reported')}. {swap}" if fresh else _withheld(reading)
    return _card("memory", title, "No reading", why, tone="unknown")


def render_panel(resources: MachineResources | None) -> str:
    """The four cards for one machine. ``None`` (no row) renders as unknown, never as zero."""
    reading = resources or _MISSING
    fresh = reading.state == FRESH
    cards = [
        _cpu_card(reading, fresh),
        _memory_card(reading, fresh),
        _card("disk", "Disk", "Unavailable", "No node reports disk space to the Hub.", tone="unknown"),
    ]
    if reading.state == UNKNOWN:
        headline, note = "Unknown", _cap(reading.reason)
    else:
        headline = "Fresh" if fresh else "Stale"
        note = f"Observed {_age(reading.age_seconds)} ago, TTL {reading.ttl_seconds}s. Node status: {reading.status}."
        note += " Fresh means the snapshot age is under its TTL." if fresh else f" {_cap(reading.reason)}."
    cards.append(_card("diagnostics", "Diagnostics", headline, note, tone="" if fresh else "unknown"))
    return (
        f'<section class="resource-panel" aria-label="Resource telemetry" data-state="{reading.state}">'
        '<h3>Resources</h3><div class="resource-grid">' + "".join(cards) + "</div>"
        '<p class="resource-source" data-search-exclude>Source: node telemetry snapshot. Age is Hub clock minus the node-reported '
        "observation time.</p></section>"
    )


PANEL_CSS = """
.resource-summary { margin:0 0 var(--space-3,12px); font-size:12px; color:var(--muted); }
.resource-panel { margin:var(--space-3,12px) 0; }
.resource-panel h3 { margin:0 0 var(--space-2,8px); }
.resource-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(min(11rem,100%),1fr)); gap:var(--space-3,12px); }
.resource-card { min-width:0; padding:var(--space-3,12px); border:1px solid var(--line); border-radius:var(--radius-card,8px); background:var(--surface); }
.resource-card h4 { margin:0; font-size:11px; font-weight:600; text-transform:uppercase; color:var(--muted); }
.resource-card b { display:block; margin:4px 0; font-size:20px; color:var(--ink); }
.resource-card[data-tone="unknown"] b { font-size:14px; color:var(--muted); }
.resource-card progress { display:block; width:100%; height:4px; margin:2px 0 6px; border:0; accent-color:var(--working); }
.resource-card progress::-webkit-progress-bar { background:var(--bar-track); }
.resource-card progress::-webkit-progress-value { background:var(--working); }
.resource-card small, .resource-source { display:block; font-size:11px; color:var(--muted); overflow-wrap:anywhere; }
.resource-source { margin:var(--space-2,8px) 0 0; }
"""
