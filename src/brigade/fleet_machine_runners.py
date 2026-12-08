"""GitHub Actions samples attached to authenticated machine telemetry."""

from __future__ import annotations

import json
import re
import sqlite3
import unicodedata
from dataclasses import dataclass
from datetime import datetime
from html import escape
from typing import Any

from . import fleet_ci_board

# Routing TTL is configurable and ages the envelope's observed_at. Runner
# display ages each sampled_at independently, even on a fresh envelope.
RUNNER_STALE_AFTER_SECONDS = 5 * 60
RUNNER_FUTURE_SKEW_SECONDS = 5
MAX_RUNNERS = 8
_MAX_PROVIDER_ID = (1 << 63) - 1
_KEY_PREFIX = "fleet-github-runners:"
_UTC_SAMPLE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ /-]{0,127}")
_RUN_URL = re.compile(r"https://github\.com/([^/]+/[^/]+)/actions/runs/([1-9][0-9]{0,18})")

_TOOLTIPS = {
    "Online, idle": "The runner reports a connection and no active job.",
    "Online, busy": "The runner reports an active job and no disconnection.",
    "Offline": "The service is inactive or failed, or the runner reports a disconnected state.",
    "Stale": "The runner sample is more than five minutes old.",
    "Unknown": "The runner state or sample time could not be determined.",
    "No runner reported": "No runner samples were reported for this machine.",
}


@dataclass(frozen=True)
class RunnerDisplay:
    """The board only receives these visibility-filtered values."""

    state: str
    name: str | None = None
    job: dict[str, Any] | None = None


def _text(value: object, limit: int) -> str | None:
    if not isinstance(value, str) or not value or len(value) > limit:
        return None
    if any(unicodedata.category(char).startswith("C") for char in value):
        return None
    return value


def _provider_id(value: object) -> int | None:
    if type(value) is not int or not 1 <= value <= _MAX_PROVIDER_ID:
        return None
    return value


def _job(raw: object) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    try:
        repo = fleet_ci_board.repo_name(raw.get("repository"))
    except ValueError:
        return None
    workflow = _text(raw.get("workflow"), 128)
    name = _text(raw.get("name"), 128)
    run_id = _provider_id(raw.get("run_id"))
    url = _text(raw.get("run_url"), 220)
    match = _RUN_URL.fullmatch(url) if url and url.isascii() else None
    if not (workflow and name and run_id and match and match[1].lower() == repo and match[2] == str(run_id)):
        return None
    return {"repository": repo, "workflow": workflow, "name": name, "run_id": run_id, "run_url": url}


def _utc_sample(value: object) -> str | None:
    if not isinstance(value, str) or not _UTC_SAMPLE.fullmatch(value):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).isoformat().replace("+00:00", "Z")
    except ValueError:
        return None


def _normalize(raw: object) -> list[dict[str, Any]]:
    """Ignore an oversized list or invalid rows. Invalid jobs leave valid state intact."""
    if not isinstance(raw, list) or len(raw) > MAX_RUNNERS:
        return []
    readings: dict[str, dict[str, Any]] = {}
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        name = _text(entry.get("name"), 128)
        service = entry.get("service_state")
        agent = entry.get("agent_id")
        connected = entry.get("connected")
        busy = entry.get("busy")
        sample = _utc_sample(entry.get("sampled_at"))
        if (
            not name
            or not _NAME.fullmatch(name)
            or service not in ("active", "inactive", "failed", "unknown")
            or (agent is not None and _provider_id(agent) is None)
            or (connected is not None and type(connected) is not bool)
            or (busy is not None and type(busy) is not bool)
            or sample is None
        ):
            continue
        reading = {
            "name": name,
            "agent_id": agent,
            "service_state": service,
            "connected": connected,
            "busy": busy,
            "sampled_at": sample,
        }
        if entry.get("job") is not None:
            reading["job"] = _job(entry["job"])
        previous = readings.get(name)
        if previous is None or datetime.fromisoformat(sample) > datetime.fromisoformat(previous["sampled_at"]):
            readings[name] = reading
    return list(readings.values())


def _stored_samples(conn: sqlite3.Connection, node_ids: set[str]) -> dict[str, list[dict[str, Any]]]:
    # Correlate with the accepted machine observation, including across rollback
    # to a Hub that can update the telemetry row without updating its metadata.
    rows = conn.execute(
        "SELECT telemetry.node_id, CASE WHEN json_valid(meta.value) THEN "
        "CASE WHEN json_extract(meta.value, '$[0]') = telemetry.observed_id "
        "THEN json_extract(meta.value, '$[1]') END END "
        "FROM json_each(?) AS ids "
        "CROSS JOIN fleet_machine_telemetry AS telemetry ON telemetry.node_id=ids.value "
        "CROSS JOIN hub_meta AS meta ON meta.key=? || telemetry.node_id",
        (json.dumps(sorted(node_ids)), _KEY_PREFIX),
    )
    return {node_id: json.loads(value) for node_id, value in rows if value is not None}


def _sample_time(reading: dict[str, Any]) -> datetime | None:
    sample = _utc_sample(reading.get("sampled_at"))
    return datetime.fromisoformat(sample) if sample else None


def store_samples(
    conn: sqlite3.Connection, node_id: str, observed_id: str, raw: object, *, now: datetime, same_instant: bool
) -> None:
    """Update the attachment before replacing its telemetry row, in the same transaction."""
    samples = _normalize(raw)
    key = _KEY_PREFIX + node_id
    if not samples:
        if not same_instant or raw == []:
            conn.execute("DELETE FROM hub_meta WHERE key=?", (key,))
        return
    previous = {entry["name"]: entry for entry in _stored_samples(conn, {node_id}).get(node_id, [])}
    for index, sample in enumerate(samples):
        stamp = datetime.fromisoformat(sample["sampled_at"])
        if (stamp - now).total_seconds() > RUNNER_FUTURE_SKEW_SECONDS:
            # Keep the unknown state even after the hub clock catches up.
            sample["sampled_at"] = None
        else:
            stored = previous.get(sample["name"])
            old_stamp = _sample_time(stored) if stored is not None else None
            if stored is not None and old_stamp is not None and stamp <= old_stamp:
                samples[index] = sample = stored
        job = sample.get("job")
        if job is None or not fleet_ci_board.repository_is_public(conn, job["repository"]):
            sample.pop("job", None)
    conn.execute(
        "INSERT INTO hub_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, json.dumps([observed_id, samples])),
    )


def _state(reading: dict[str, Any], now: datetime) -> str:
    stamp = _sample_time(reading)
    if stamp is None:
        return "Unknown"
    age = (now - stamp).total_seconds()
    if age < -RUNNER_FUTURE_SKEW_SECONDS:
        return "Unknown"
    if age > RUNNER_STALE_AFTER_SECONDS:
        return "Stale"
    if reading.get("service_state") in ("inactive", "failed") or reading.get("connected") is False:
        return "Offline"
    if reading.get("busy") is True:
        return "Online, busy"
    if reading.get("connected") is True and reading.get("busy") is False:
        return "Online, idle"
    return "Unknown"


def machine_runners(
    conn: sqlite3.Connection, node_ids: set[str], *, now: datetime, operator: bool
) -> dict[str, list[RunnerDisplay]]:
    """Read runner state for board nodes in the board's existing read snapshot."""
    if not node_ids:
        return {}
    result: dict[str, list[RunnerDisplay]] = {}
    confirmed: dict[str, bool] = {}
    for node_id, readings in _stored_samples(conn, node_ids).items():
        display = []
        for ordinal, reading in enumerate(sorted(readings, key=lambda entry: entry["name"]), 1):
            state = _state(reading, now)
            job = reading.get("job") if state == "Online, busy" else None
            if job is not None:
                repo = job["repository"]
                if repo not in confirmed:
                    confirmed[repo] = fleet_ci_board.repository_is_public(conn, repo)
                if not confirmed[repo]:
                    job = None
            name = reading["name"]
            if not operator or "/" in name:
                name = f"Runner {ordinal}"
            display.append(RunnerDisplay(state, name, job))
        result[node_id] = display
    return result


def render_runners(runners: list[RunnerDisplay]) -> str:
    items = []
    for runner in runners or [RunnerDisplay("No runner reported")]:
        state = runner.state
        name = f"{escape(runner.name)} · " if runner.name else ""
        job_html = ""
        if runner.job:
            job = runner.job
            job_html = (
                f' · <a href="{escape(job["run_url"])}">{escape(job["repository"])}'
                f" #{job['run_id']}</a> · {escape(job['workflow'])} · {escape(job['name'])}"
            )
        items.append(f'<li>{name}<span title="{_TOOLTIPS[state]}">{state}</span>{job_html}</li>')
    return (
        '<section class="fleet-holds" aria-label="GitHub Actions runners">'
        f"<strong>GitHub Actions runners</strong><ul>{''.join(items)}</ul></section>"
    )
