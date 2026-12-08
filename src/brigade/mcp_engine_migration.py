"""Explicit MCP catalog migration and preservation of earlier engine projections."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

from . import component_manifest, mcp_native_auth
from .component_bins import _is_executable, canonical_command, resolve as resolve_component
from .mcp_adapters import ADAPTERS, CanonicalServer


# Explicit migration renames catalog keys and removes pristine, owned projections
# under the old keys. Ordinary sync keeps the catalog key and prints a hint.
LEGACY_SERVER_KEYS = {
    legacy: canonical
    for legacy, canonical in component_manifest.COMPONENT_FAMILIES.items()
    if not canonical.endswith("-mcp")
}


def legacy_server_renames(servers: dict[str, CanonicalServer]) -> dict[str, str]:
    return {old: new for old, new in LEGACY_SERVER_KEYS.items() if old in servers and new not in servers}


def legacy_key_collisions(servers: dict[str, CanonicalServer]) -> dict[str, str]:
    """Legacy keys whose canonical key is also a catalog entry, so neither can be renamed."""
    return {old: new for old, new in LEGACY_SERVER_KEYS.items() if old in servers and new in servers}


def legacy_leftovers(servers: dict[str, CanonicalServer]) -> dict[str, str]:
    """Legacy keys whose canonical key is already in the catalog.

    A provider entry Brigade still owns under one of these keys is what a rename left
    behind in a harness the rename did not cover. Cleanup is derived from the catalog
    and ownership state, so each harness can be renamed in its own run.
    """
    return {old: new for old, new in LEGACY_SERVER_KEYS.items() if new in servers and old not in servers}


def renamed_engine_command(command: str | None, new_key: str) -> str | None:
    """Migrate a matching bare engine command as part of the catalog rename."""
    canonical = component_manifest.COMPONENT_FAMILIES.get(command) if command is not None else None
    return canonical if canonical in (new_key, f"{new_key}-mcp") else command


def projection_command(
    harness: str, server: CanonicalServer, live: dict[str, Any], record: dict[str, Any] | None
) -> str | None:
    """Keep the canonical executable already in an owned legacy catalog projection."""
    canonical_key = LEGACY_SERVER_KEYS.get(server.name, server.name)
    migrated = renamed_engine_command(server.command, canonical_key)
    if (
        migrated is not None
        and migrated != server.command
        and not server.is_remote
        and record is not None
        and mcp_native_auth.entry_fingerprint(harness, live) == record.get("projected_fingerprint")
    ):
        # Earlier versions could project an absolute override without updating
        # the catalog. Keep the exact owned executable if it still works.
        previous, _ = ADAPTERS[harness].from_provider(server.name, live)
        command = previous.command
        if command:
            path = Path(command)
            if (
                path.name.removesuffix(".exe") == migrated
                or (path.is_absolute() and _is_executable(path))
                or command == resolve_component(migrated)
            ):
                return command
    return canonical_command(server.command)


def renamed_servers(servers: dict[str, CanonicalServer], renames: dict[str, str]) -> dict[str, CanonicalServer]:
    renamed = {}
    for old, server in servers.items():
        new = renames.get(old)
        if new is None:
            renamed[old] = server
        else:
            renamed[new] = replace(server, name=new, command=renamed_engine_command(server.command, new))
    return renamed


def renamed_catalog_bytes(path: Path, renames: dict[str, str]) -> bytes:
    doc = json.loads(path.read_text())
    servers = doc["servers"]
    for old, new in renames.items():
        entry = servers.pop(old)
        command = entry.get("command")
        if isinstance(command, str):
            entry["command"] = renamed_engine_command(command, new)
        servers[new] = entry
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
