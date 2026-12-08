"""Tests for brigade stations discover."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from brigade import cli, stations_cmd


def test_discover_finds_station_json(tmp_path):
    side = tmp_path / "usage-tracker"
    side.mkdir()
    (side / "station.json").write_text(
        json.dumps(
            {
                "schema": "brigade.station.v1",
                "name": "usage-tracker",
                "station": "tokens",
                "summary": "usage export",
                "tools": [
                    {
                        "name": "usage-tracker",
                        "command": "usage-tracker",
                        "summary": "export usage",
                        "install": ["pipx", "install", "git+https://example.invalid/usage-tracker"],
                        "surfaces": [{"kind": "verify-exit", "command": ["usage-tracker", "--help"]}],
                    }
                ],
            }
        )
    )

    payload = stations_cmd.discover_payload(roots=[tmp_path], max_depth=2)

    assert payload["count"] == 1
    row = payload["manifests"][0]
    assert row["name"] == "usage-tracker"
    assert row["station"] == "tokens"
    assert "brigade add" in row["add_command"]


def test_discover_reports_invalid_manifest(tmp_path):
    bad = tmp_path / "broken"
    bad.mkdir()
    (bad / "station.json").write_text(json.dumps({"schema": "nope"}))

    payload = stations_cmd.discover_payload(roots=[tmp_path], max_depth=2)

    assert payload["count"] == 0
    assert any("schema" in err["error"] for err in payload["errors"])


@pytest.mark.parametrize("output_flags", [[], ["--json"]], ids=["text", "json"])
def test_discover_cli_rejects_negative_depth(tmp_path, capsys, output_flags):
    args = ["components", "discover", "--root", str(tmp_path), "--max-depth", "-1", *output_flags]
    assert cli.main(args) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "error: --max-depth must be a non-negative integer\n"


def _write_lifecycle_manifest(root, name, lifecycle, *, tools=None):
    side = root / name
    side.mkdir()
    if tools is None:
        tools = []
    (side / "station.json").write_text(
        json.dumps(
            {
                "schema": "brigade.station.v1",
                "name": name,
                "station": "guard",
                "summary": f"{lifecycle} contract",
                "lifecycle": lifecycle,
                "owner": "maintained-package",
                "tools": tools,
            }
        )
    )


@pytest.mark.parametrize(
    ("depth", "expected"),
    [(0, {"root"}), (1, {"root", "child"}), (2, {"root", "child", "grandchild"})],
)
def test_discover_cli_respects_non_negative_depths(tmp_path, capsys, depth, expected):
    parent = tmp_path
    for name in ("root", "child", "grandchild", "deeper"):
        _write_lifecycle_manifest(parent, name, "embedded")
        parent /= name

    args = ["components", "discover", "--root", str(tmp_path / "root"), "--max-depth", str(depth), "--json"]
    assert cli.main(args) == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert captured.err == ""
    assert payload["max_depth"] == depth
    assert {manifest["name"] for manifest in payload["manifests"]} == expected


def test_discover_preserves_legacy_keys_and_adds_contract_fields(tmp_path):
    _write_lifecycle_manifest(
        tmp_path,
        "active-sidecar",
        "active",
        tools=[
            {
                "name": "active-sidecar",
                "command": "active-sidecar",
                "summary": "active tool",
                "install": ["pipx", "install", "active-sidecar"],
                "surfaces": [
                    {
                        "kind": "brief-markdown",
                        "command": ["active-sidecar", "show", "<query>"],
                        "probe": ["active-sidecar", "show", "--help"],
                        "probe_contains": ["--limit"],
                    }
                ],
            }
        ],
    )

    payload = stations_cmd.discover_payload(roots=[tmp_path], max_depth=2)

    assert set(["roots", "max_depth", "count", "manifests", "errors", "docs"]) <= set(payload)
    assert payload["active_count"] == 1
    assert payload["non_active_count"] == 0
    assert payload["lifecycle_counts"] == {
        "active": 1,
        "embedded": 0,
        "deprecated": 0,
        "historical": 0,
    }
    row = payload["manifests"][0]
    assert set(["path", "name", "station", "summary", "tools", "add_command"]) <= set(row)
    assert row["lifecycle"] == "active"
    assert row["owner"] == "maintained-package"
    assert row["tools"][0]["kind"] == "executable"
    assert row["tools"][0]["surfaces"][0]["probe"] == ["active-sidecar", "show", "--help"]
    assert row["tools"][0]["surfaces"][0]["probe_contains"] == ["--limit"]
    assert row["tools"][0]["surfaces"][0]["placeholders"] == ["query"]


def test_discover_counts_each_lifecycle_separately(tmp_path):
    executable = [{"name": "active", "command": "active"}]
    _write_lifecycle_manifest(tmp_path, "active", "active", tools=executable)
    _write_lifecycle_manifest(tmp_path, "embedded", "embedded")
    _write_lifecycle_manifest(tmp_path, "deprecated", "deprecated")
    _write_lifecycle_manifest(tmp_path, "historical", "historical")

    payload = stations_cmd.discover_payload(roots=[tmp_path], max_depth=2)

    assert payload["count"] == 4
    assert payload["active_count"] == 1
    assert payload["non_active_count"] == 3
    assert payload["lifecycle_counts"] == {
        "active": 1,
        "embedded": 1,
        "deprecated": 1,
        "historical": 1,
    }


@pytest.mark.parametrize("command", ["components", "stations"])
def test_catalog_discover_cli_preserves_legacy_contract(command, tmp_path, capsys):
    _write_lifecycle_manifest(tmp_path, "embedded-example", "embedded")
    assert cli.main([command, "discover", "--root", str(tmp_path), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 1
    assert payload["manifests"][0]["station"] == "guard"
    assert payload["manifests"][0]["lifecycle"] == "embedded"
    assert payload["docs"]["list"] == "brigade stations list"
    assert cli.main([command, "discover", "--root", str(tmp_path)]) == 0
    assert "brigade components discover:" in capsys.readouterr().out


def test_discover_cli_reports_valid_component_beside_broken_manifest(tmp_path, capsys):
    _write_lifecycle_manifest(tmp_path, "valid-component", "embedded")
    bad_dir = tmp_path / "broken"
    bad_dir.mkdir()
    bad_manifest = bad_dir / "station.json"
    bad_manifest.write_text(json.dumps({"schema": "unknown.schema.v0"}))

    assert cli.main(["components", "discover", "--root", str(tmp_path), "--json"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    payload = json.loads(captured.out)
    assert payload["count"] == 1
    assert [manifest["name"] for manifest in payload["manifests"]] == ["valid-component"]
    assert len(payload["errors"]) == 1
    assert "schema" in payload["errors"][0]["error"]
    assert Path(payload["errors"][0]["path"]).resolve() == bad_manifest.resolve()
