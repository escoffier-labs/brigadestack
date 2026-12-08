"""A recall with no match never loads the prompt-load scanner; a recall with one still does (#3262)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

import brigade

SRC = str(Path(brigade.__file__).resolve().parent.parent)
CHILD = """
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from brigade import memory_hooks
root = Path(sys.argv[2])
payload = memory_hooks._recall_cards_payload_impl(
    target=root, cwd=root, query=sys.argv[3], query_source="prompt", audience=sys.argv[4]
)
print(json.dumps({"loaded": "brigade.memory_content_scan" in sys.modules, "n": payload["match_count"], "status": payload["status"]}))
"""


@pytest.mark.parametrize("audience", ["local", "connector"])
@pytest.mark.parametrize(("query", "matches", "loaded"), [("zzzunmatched", 0, False), ("comet", 1, True)])
def test_scanner_loads_only_when_a_match_needs_scanning(
    tmp_path: Path, audience: str, query: str, matches: int, loaded: bool
) -> None:
    cards = tmp_path / "memory" / "cards"
    cards.mkdir(parents=True)
    (cards / "comet.md").write_text(
        "---\ntitle: Comet token rotation\ntags: [comet]\n---\nrotate monthly\n", encoding="utf-8"
    )
    done = subprocess.run(
        [sys.executable, "-I", "-c", CHILD, SRC, str(tmp_path), query, audience],
        capture_output=True,
        text=True,
        check=True,
    )
    assert done.stdout.strip() == f'{{"loaded": {str(loaded).lower()}, "n": {matches}, "status": "ok"}}'
