"""Opt-in enabled-Worklore wire cases for a disposable Python Hub.

The cases deliberately use only HTTP and the shared contract matchers.  That
keeps them reusable by a future Hub implementation while the CLI admission
gate limits this preparatory fixture to a fresh in-repo process.
"""

from __future__ import annotations

from pathlib import Path

import hub_contract as hc
from hub_contract import Eq, NonEmpty

COVERED_ROUTES = (
    "GET /work/queue/ready",
    "POST /work/edges",
    "POST /work/items",
    "POST /work/items/{work_id}/completions",
    "POST /work/items/{work_id}/transitions",
)

ITEM = {"work_id": NonEmpty(), "status": NonEmpty(), "version": int}
QUEUE_ITEM = {"work_id": NonEmpty(), "status": NonEmpty()}


def _item_id(payload: dict) -> str:
    item = payload.get("item")
    return item.get("work_id", "contract-missing-work-id") if isinstance(item, dict) else "contract-missing-work-id"


def drive(hub: hc.Hub) -> dict:
    """Exercise stored prerequisites, readiness, taking, completion, and cycles."""
    d = hc.Drive(hub)
    token = hub.admin_token

    prerequisite = d.call(
        "worklore create prerequisite",
        "POST",
        "/work/items",
        status=201,
        token=token,
        body={"title": "Contract prerequisite", "kind": "other", "acceptance": ["Fixture complete"]},
        shape={"item": {**ITEM, "status": Eq("captured"), "version": Eq(1)}},
    )
    dependent = d.call(
        "worklore create dependent",
        "POST",
        "/work/items",
        status=201,
        token=token,
        body={"title": "Contract dependent", "kind": "other", "acceptance": ["Fixture complete"]},
        shape={"item": {**ITEM, "status": Eq("captured"), "version": Eq(1)}},
    )
    prerequisite_id, dependent_id = _item_id(prerequisite), _item_id(dependent)
    for label, work_id in (("prerequisite", prerequisite_id), ("dependent", dependent_id)):
        d.call(
            f"worklore ready {label}",
            "POST",
            f"/work/items/{work_id}/transitions",
            status=200,
            token=token,
            headers={"If-Match": "1"},
            body={"to_status": "ready"},
            shape={"item": {**ITEM, "work_id": Eq(work_id), "status": Eq("ready"), "version": Eq(2)}},
        )
    d.call(
        "worklore store prerequisite",
        "POST",
        "/work/edges",
        status=201,
        token=token,
        body={"source": prerequisite_id, "target": dependent_id, "type": "blocks"},
        shape={
            "created": Eq(True),
            "edge": {"id": NonEmpty(), "source": Eq(prerequisite_id), "target": Eq(dependent_id), "type": Eq("blocks")},
        },
    )
    blocked = d.call(
        "worklore dependent excluded while blocked",
        "GET",
        "/work/queue/ready",
        status=200,
        token=token,
        shape={"items": [QUEUE_ITEM], "ready_count": Eq(1), "truncated": Eq(False)},
    )
    items = blocked.get("items") if isinstance(blocked.get("items"), list) else []
    d.invariant(
        "worklore dependent excluded while blocked",
        [item.get("work_id") for item in items if isinstance(item, dict)] == [prerequisite_id],
        "only the prerequisite is ready before it completes",
        items,
    )
    d.call(
        "worklore open prerequisite blocks take",
        "POST",
        f"/work/items/{dependent_id}/transitions",
        status=409,
        token=token,
        headers={"If-Match": "2"},
        body={"to_status": "claimed"},
        shape={"code": Eq("open-blockers"), "error": NonEmpty()},
    )
    d.call(
        "worklore cycle refused",
        "POST",
        "/work/edges",
        status=409,
        token=token,
        body={"source": dependent_id, "target": prerequisite_id, "type": "blocks"},
        shape={"code": Eq("dependency-cycle"), "error": NonEmpty()},
    )
    d.call(
        "worklore complete prerequisite",
        "POST",
        f"/work/items/{prerequisite_id}/completions",
        status=200,
        token=token,
        headers={"If-Match": "2"},
        body={},
        shape={"item": {**ITEM, "work_id": Eq(prerequisite_id), "status": Eq("completed")}},
    )
    ready = d.call(
        "worklore dependent becomes ready",
        "GET",
        "/work/queue/ready",
        status=200,
        token=token,
        shape={"items": [QUEUE_ITEM], "ready_count": Eq(1), "truncated": Eq(False)},
    )
    items = ready.get("items") if isinstance(ready.get("items"), list) else []
    d.invariant(
        "worklore dependent becomes ready",
        [item.get("work_id") for item in items if isinstance(item, dict)] == [dependent_id],
        "the completed prerequisite leaves only the dependent ready",
        items,
    )
    observed_routes = {
        route
        if not route.startswith("POST /work/items/")
        else (
            "POST /work/items/{work_id}/completions"
            if route.endswith("/completions")
            else "POST /work/items/{work_id}/transitions"
        )
        for route in d.routes
    }
    return {
        "cases": d.cases,
        "mismatches": d.mismatches,
        "exchanges": d.exchanges,
        "covered_routes": sorted(observed_routes),
    }


def run(*, brigade: list[str], state_dir: Path, startup_timeout: float) -> dict:
    """Launch the enabled fixture with an isolated database and always stop it."""
    state_dir.mkdir(mode=0o700)
    hub = hc.launch_hub(
        hc.DEFAULT_HUB_CMD,
        brigade=brigade,
        state_dir=state_dir,
        startup_timeout=startup_timeout,
        env_overrides={"BRIGADE_WORKLORE_ENABLED": "1"},
    )
    try:
        result = drive(hub)
        if result["covered_routes"] != sorted(COVERED_ROUTES):
            result["mismatches"].append(
                {
                    "case": "worklore coverage",
                    "check": "invariant",
                    "expected": list(COVERED_ROUTES),
                    "observed": result["covered_routes"],
                }
            )
        return {"hub": hub, "result": result}
    finally:
        hc.stop_hub(hub)
