"""Integrity checks for the synthetic identifier retrieval fixture."""

from __future__ import annotations

import re

from brigade.memory_retrieval_eval import DEFAULT_FIXTURE_ROOT
from brigade.memory_retrieval_eval.corpus import load_cards, load_queries, validate_gold

IDENTIFIERS_ROOT = DEFAULT_FIXTURE_ROOT / "identifiers"


def test_identifier_fixture_counts_and_gold():
    cards = load_cards(IDENTIFIERS_ROOT)
    _, queries = load_queries(IDENTIFIERS_ROOT / "queries.json")

    assert 40 <= len(cards) <= 50
    assert 34 <= len(queries) <= 44
    assert validate_gold(cards, queries) == []


def test_identifier_fixture_uses_synthetic_content():
    card_paths = sorted((IDENTIFIERS_ROOT / "memory" / "cards").glob("*.md"))
    for path in card_paths:
        assert path.stem.startswith("quillmote-"), path
        assert "quillmote" in path.read_text(encoding="utf-8").casefold(), path

    for path in [*card_paths, IDENTIFIERS_ROOT / "queries.json", IDENTIFIERS_ROOT / "README.md"]:
        text = path.read_text(encoding="utf-8")
        assert "/home/" not in text, path
        assert re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text) is None, path
        assert re.search(r"(?<![\w:])[\da-f]{0,4}(?::[\da-f]{0,4}){2,}(?![\w:])", text, re.IGNORECASE) is None, path
