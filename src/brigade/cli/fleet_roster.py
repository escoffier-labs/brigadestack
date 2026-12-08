"""Explicit master-roster validation, preview and distribution."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def _expected_revision(text: str) -> int:
    """Parse ``--expect-revision`` locally so a negative value never reaches the Hub."""
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("must be an integer") from None
    if value < 0:
        raise argparse.ArgumentTypeError("must be zero or a positive integer")
    return value


def register(fleet_sub: argparse._SubParsersAction) -> None:
    parser = fleet_sub.add_parser("roster", help="Validate, preview, publish or fetch the fleet master roster.")
    commands = parser.add_subparsers(dest="fleet_roster_command", metavar="<roster-command>")
    commands.required = True
    validate = commands.add_parser("validate", help="Validate a master-roster JSON document locally.")
    validate.add_argument("--file", type=Path, required=True, help="Path to the master-roster JSON file.")
    validate.add_argument("--json", action="store_true", help="Emit JSON instead of a summary line.")
    validate.set_defaults(func=dispatch_validate)
    preview = commands.add_parser("preview", help="Preview which missing local seats a master roster could fill.")
    preview.add_argument("--file", type=Path, required=True, help="Path to the master-roster JSON file.")
    preview.add_argument("--target", "-t", type=Path, default=Path("."), help="Workspace for local roster resolution.")
    preview.add_argument("--json", action="store_true", help="Emit the preview as JSON.")
    preview.set_defaults(func=dispatch_preview)
    publish = commands.add_parser("publish", help="Publish a master roster to the configured Hub as admin.")
    publish.add_argument("--file", type=Path, required=True, help="Path to the master-roster JSON file.")
    publish.add_argument(
        "--expect-revision", type=_expected_revision, required=True, help="Current Hub revision (0 before publication)."
    )
    publish.add_argument("--json", action="store_true", help="Emit publication metadata as JSON.")
    publish.set_defaults(func=dispatch_publish)
    fetch = commands.add_parser("fetch", help="Fetch the master roster with the current node enrollment.")
    fetch.add_argument("--json", action="store_true", help="Emit the roster and its source as JSON.")
    fetch.set_defaults(func=dispatch_fetch)


def _read_master(path: Path) -> dict[str, Any] | None:
    from .. import fleet_master_roster

    try:
        with path.open("rb") as roster_file:
            raw = roster_file.read(fleet_master_roster.MAX_DOCUMENT_BYTES + 1)
        return fleet_master_roster.parse(raw)
    except OSError as exc:
        print(f"error: cannot read roster file: {exc.strerror or 'I/O error'}", file=sys.stderr)
    except fleet_master_roster.MasterRosterError as exc:
        print(f"error: {exc}", file=sys.stderr)
    return None


def dispatch_validate(args: argparse.Namespace) -> int:
    document = _read_master(args.file)
    if document is None:
        return 1
    output = {
        "schema": document["schema"],
        "revision": document["revision"],
        "sha256": document["sha256"],
        "seats": len(document["seats"]),
    }
    if args.json:
        print(json.dumps(output, sort_keys=True))
    else:
        print(f"valid master roster revision {output['revision']}: {output['seats']} seats ({output['sha256']})")
    return 0


def dispatch_preview(args: argparse.Namespace) -> int:
    from .. import agents, roster

    document = _read_master(args.file)
    if document is None:
        return 1
    try:
        resolution = roster.resolve_roster(args.target)
        local = roster.load_roster(resolution.path, resolution=resolution)
    except (OSError, OverflowError, RuntimeError, ValueError):
        print("error: cannot load the effective local roster", file=sys.stderr)
        return 1

    # The master contract also accepts bare executable names for these adapters.
    executable_aliases = {agents.command_for(ref): ref for ref in ("antigravity", "continue", "cursor")}
    fills = []
    for seat in document["seats"]:
        name = seat["name"]
        if not seat["enabled"] or name in local.agents:
            continue
        cli_ref = executable_aliases.get(seat["cli"], seat["cli"])
        available = agents.is_known(cli_ref) and roster.is_cli_allowed(cli_ref, local) and agents.detect(cli_ref)
        fills.append({"name": name, "needs_local_setup": not available})

    if args.json:
        print(json.dumps({"fills": fills}, sort_keys=True))
    elif fills:
        for fill in fills:
            status = "needs local execution setup" if fill["needs_local_setup"] else "can fill"
            print(f"{fill['name']}: {status}")
    else:
        print("No missing seats to fill.")
    return 0


def dispatch_publish(args: argparse.Namespace) -> int:
    from .. import fleet_client, fleet_master_roster_client

    document = _read_master(args.file)
    if document is None:
        return 1
    try:
        settings = fleet_client.load_fleet_settings(strict=True, include_node=False)
        result = fleet_master_roster_client.publish(
            settings["hub_url"], settings["admin_token"], document, args.expect_revision
        )
    except fleet_client.FleetClientError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        print(f"master roster revision {result['revision']} published ({result['sha256']})")
    return 0


def dispatch_fetch(args: argparse.Namespace) -> int:
    from dataclasses import asdict

    from .. import fleet_client, fleet_master_roster_client as client

    try:
        settings = fleet_client.load_fleet_settings(strict=True, include_admin=False)
        result = client.fetch(
            settings["hub_url"],
            fleet_client.resolve_node_id(),
            settings["node_token"],
        )
    except fleet_client.FleetClientError:
        result = client.FetchResult("local", "enrollment-unavailable")

    if args.json:
        print(json.dumps(asdict(result), sort_keys=True))
    elif result.roster is not None:
        print(f"master roster revision {result.roster['revision']} from {result.source} ({result.roster['sha256']})")
    else:
        print(f"master roster unavailable ({result.reason})", file=sys.stderr)
    return 0 if result.roster is not None else 1
