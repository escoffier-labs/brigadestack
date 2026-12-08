"""Local search citation authorization, ranking, and pinned Git reads."""

import json
from pathlib import Path
import subprocess
import sys
from time import monotonic

import pytest

from brigade import cli, memory_cmd, memory_hub_search


def _git(target, *args):
    return subprocess.check_output(["git", *args], cwd=target, text=True).strip()


def _card(target, name, title, body="", *, card_id=None):
    path = target / "memory/cards" / f"{name}.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    identity = f"id: {card_id}\n" if card_id else ""
    path.write_text(f"---\n{identity}title: {title}\n---\n\n{body}\n", encoding="utf-8")


def _checkout(tmp_path, object_format="sha1"):
    _git(tmp_path, "init", "-q", "--template=", f"--object-format={object_format}")
    sources = {
        "src/tiles.py": "# Pin the decision\nclass Tiles:\n    async def fill(self):\n        pass\n",
        "src/denied.py": "def denied():\n    pass\n",
        "src/ambiguous.py": "def same():\n    pass\nif True:\n    def same():\n        pass\n",
        "src/large.py": "#" * (256 * 1024 + 1),
        "src/broken.py": "def broken(\n",
    }
    (tmp_path / "src").mkdir()
    for path, code in sources.items():
        (tmp_path / path).write_text(code, encoding="utf-8")
    (tmp_path / "src/link.py").write_bytes(b"tiles.py")
    _git(tmp_path, "add", "src")
    oid = _git(tmp_path, "hash-object", "src/link.py")
    _git(tmp_path, "update-index", "--cacheinfo", f"120000,{oid},src/link.py")
    _git(tmp_path, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "source")
    revision = _git(tmp_path, "rev-parse", "HEAD")
    # A later local commit and an uncommitted rewrite both move the declaration.
    source = tmp_path / "src/tiles.py"
    source.write_text("\n\n" + sources["src/tiles.py"], encoding="utf-8")
    _git(tmp_path, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qam", "move")
    source.write_text("def changed():\n    pass\n", encoding="utf-8")
    _card(tmp_path, "tiles", "Tile rendering", "Tile rendering uses src/denied.py:denied at line 10.")
    _card(tmp_path, "paint", "Painting tiles", "Tile rendering note.")
    return tmp_path, revision


@pytest.fixture
def checkout(tmp_path):
    return _checkout(tmp_path)


def _manifest(target, revision, *, paths=None, hints=None):
    path = target / "operator.json"
    if paths is None:
        paths = ["src/tiles.py"]
    if hints is None:
        hints = [{"card_id": "tiles", "path": "src/tiles.py", "symbol": "Tiles.fill"}]
    path.write_text(json.dumps({"revision": revision, "paths": paths, "hints": hints}), encoding="utf-8")
    return path


def _search(target, capsys, *args):
    assert cli.main(["memory", "search", "tile rendering", "--target", str(target), "--json", *args]) == 0
    return json.loads(capsys.readouterr().out)


def test_search_appends_pinned_citation_without_rank_or_payload_changes(checkout, capsys, monkeypatch):
    from brigade import memory_citations

    target, revision = checkout
    manifest = _manifest(target, revision)
    git = memory_citations._git
    calls = []

    def trace(*args):
        calls.append(args[2:])
        return git(*args)

    monkeypatch.setattr(memory_citations, "_git", trace)
    baseline = _search(target, capsys)
    assert baseline == memory_cmd.search_cards_payload(target, "tile rendering")
    assert calls == []
    repaired = _search(target, capsys, "--repair-citations", str(manifest))
    result = repaired["matches"][0]
    assert result["card_id"] == "tiles"
    assert result.pop("citation") == {"revision": revision, "path": "src/tiles.py", "symbol": "Tiles.fill", "line": 3}
    assert repaired == baseline
    oid = _git(target, "rev-parse", f"{revision}:src/tiles.py")
    assert [call for call in calls if call[:2] == ("cat-file", "blob")] == [("cat-file", "blob", oid)]
    assert all("denied" not in str(call) for call in calls)


def test_git_blob_read_is_bounded_even_without_tree_size_check(checkout):
    from brigade import memory_citations

    target, revision = checkout
    oid = _git(target, "rev-parse", f"{revision}:src/large.py")
    assert memory_citations._git(target, monotonic() + 5, "cat-file", "blob", oid) is None


def test_declared_blob_size_mismatch_keeps_lexical_results(checkout, monkeypatch):
    from brigade import memory_citations

    target, revision = checkout
    manifest = _manifest(target, revision)
    git = memory_citations._git

    def wrong_size(target, deadline, *args):
        if args[:2] == ("cat-file", "blob"):
            return b"class Tiles:\n    def fill(self):\n        pass\n"
        return git(target, deadline, *args)

    monkeypatch.setattr(memory_citations, "_git", wrong_size)
    lexical = memory_cmd.search_cards_payload(target, "tile rendering")
    assert memory_cmd.search_cards_payload(target, "tile rendering", repair_citations=manifest) == lexical


def test_holdout_scorer_fails_with_denied_activity(tmp_path):
    eval_dir = Path(__file__).resolve().parents[1] / "evals/memory-retrieval/decision-citations/local-search"
    labels = json.loads((eval_dir / "gold.json").read_text(encoding="utf-8"))
    questions = {
        qid: {
            arm: {
                "payload": {"matches": [{"card_id": label["eligible_card"]}] if qid == "denied-source" else []},
                "source_lookups": [],
                "source_reads": [label["denied_path"]] if qid == "denied-source" and arm == "on" else [],
                **dict.fromkeys(("git_commands", "manifest_reads", "seconds", "resolver_seconds"), 0),
            }
            for arm in ("off", "on")
        }
        for qid, label in labels.items()
    }
    path = tmp_path / "hits.json"
    path.write_text(json.dumps({"k": 5, "base_payload_checked": True, "questions": questions}), encoding="utf-8")
    result = subprocess.run(
        [sys.executable, str(eval_dir / "score.py"), str(path)], capture_output=True, text=True, timeout=10
    )
    assert result.returncode == 1
    assert json.loads(result.stdout)["arms"]["on"]["denied_source_reads"] == 1


@pytest.mark.parametrize(
    ("path", "symbol"),
    [
        ("src/denied.py", "denied"),
        ("src/../src/tiles.py", "Tiles.fill"),
        ("src//tiles.py", "Tiles.fill"),
        ("src/tiles.py", "fill"),
        ("src/tiles.py", "Tiles.fill()"),
        ("src/missing.py", "missing"),
        ("src/link.py", "Tiles.fill"),
        ("src/ambiguous.py", "same"),
        ("src/large.py", "large"),
        ("src/broken.py", "broken"),
    ],
)
def test_invalid_or_unauthorized_citation_falls_back(checkout, path, symbol, monkeypatch):
    from brigade import memory_citations

    target, revision = checkout
    paths = ["src/tiles.py", "src/link.py", "src/ambiguous.py", "src/large.py", "src/missing.py", "src/broken.py"]
    manifest = _manifest(target, revision, paths=paths, hints=[{"card_id": "tiles", "path": path, "symbol": symbol}])
    baseline = memory_cmd.search_cards_payload(target, "tile rendering")
    git = memory_citations._git
    calls = []

    def trace(*args):
        calls.append(args[2:])
        return git(*args)

    monkeypatch.setattr(memory_citations, "_git", trace)
    assert memory_cmd.search_cards_payload(target, "tile rendering", repair_citations=manifest) == baseline
    if path not in paths or path.endswith(("large.py", "link.py", "missing.py")):
        assert all(call[:2] != ("cat-file", "blob") for call in calls)
    if path not in paths:
        assert calls == []


def test_excluded_out_of_cutoff_and_duplicate_ids_grant_no_reads(checkout, monkeypatch):
    from brigade import memory_citations

    target, revision = checkout
    _card(target, "hidden", "Tile rendering hidden")
    _card(target, "duplicate", "Unrelated", card_id="tiles")
    config = memory_cmd.MemoryCareConfig(exclude_paths=("memory/cards/hidden.md",))
    manifest = _manifest(
        target,
        revision,
        hints=[
            {"card_id": card_id, "path": "src/tiles.py", "symbol": "Tiles.fill"}
            for card_id in ("tiles", "hidden", "paint")
        ],
    )

    def refuse(*args):
        pytest.fail("resolver must skip excluded, below-cutoff and duplicate card IDs")

    monkeypatch.setattr(memory_citations, "_git", refuse)
    baseline = memory_cmd.search_cards_payload(target, "tile rendering", config=config, limit=1)
    assert [match["card_id"] for match in baseline["matches"]] == ["tiles"]
    assert (
        memory_cmd.search_cards_payload(target, "tile rendering", config=config, limit=1, repair_citations=manifest)
        == baseline
    )


def test_hub_route_preserved_without_opening_manifest(checkout, capsys, monkeypatch):
    target, _ = checkout
    calls = []
    monkeypatch.setattr(memory_hub_search, "enabled", lambda target: True)

    def hub_search(**kwargs):
        calls.append(kwargs)
        print('{"route": "hub"}')
        return 0

    monkeypatch.setattr(memory_hub_search, "search", hub_search)
    argv = ["memory", "search", "tile rendering", "--target", str(target), "--json"]
    assert cli.main([*argv, "--repair-citations", str(target / "missing.json")]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out) == {"route": "hub"}
    assert "local search only" in captured.err
    assert calls == [{"target": target, "query": "tile rendering", "limit": 20, "json_output": True}]


@pytest.mark.parametrize("invalid", ["missing", "oversized", "duplicate-field", "duplicate-id", "abbreviated", "blob"])
def test_bad_manifest_data_leaves_payload_unchanged(checkout, invalid):
    target, revision = checkout
    if invalid == "abbreviated":
        revision = revision[:12]
    if invalid == "blob":
        revision = _git(target, "rev-parse", f"{revision}:src/tiles.py")
    hint = {"card_id": "tiles", "path": "src/tiles.py", "symbol": "Tiles.fill"}
    manifest = _manifest(target, revision, hints=[hint, hint] if invalid == "duplicate-id" else [hint])
    if invalid == "missing":
        manifest.unlink()
    if invalid == "oversized":
        manifest.write_bytes(b" " * (32 * 1024) + manifest.read_bytes())
    if invalid == "duplicate-field":
        manifest.write_text('{"paths": [], ' + manifest.read_text(encoding="utf-8")[1:], encoding="utf-8")
    baseline = memory_cmd.search_cards_payload(target, "tile rendering")
    assert memory_cmd.search_cards_payload(target, "tile rendering", repair_citations=manifest) == baseline


def test_human_output_includes_the_pinned_citation(checkout, capsys):
    target, revision = checkout
    manifest = _manifest(target, revision)
    assert cli.main(["memory", "search", "tile rendering", "-t", str(target), "--repair-citations", str(manifest)]) == 0
    captured = capsys.readouterr()
    assert f"{revision}:src/tiles.py:3 (Tiles.fill)" in captured.out
    assert captured.err == ""


def test_sha256_requires_the_full_commit_id(tmp_path):
    target, revision = _checkout(tmp_path, "sha256")
    assert len(revision) == 64
    baseline = memory_cmd.search_cards_payload(target, "tile rendering")
    manifest = _manifest(target, revision[:40])
    assert memory_cmd.search_cards_payload(target, "tile rendering", repair_citations=manifest) == baseline
    _manifest(target, revision)
    resolved = memory_cmd.search_cards_payload(target, "tile rendering", repair_citations=manifest)
    assert resolved["matches"][0]["citation"]["revision"] == revision
