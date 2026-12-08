"""Coverage for the opt-in BM25 identifier tokenizer."""

import pytest

from brigade import memory_bm25


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("retry_budget", ["retry_budget", "retry", "budget"]),
        ("maxBackoff", ["maxbackoff", "max", "backoff"]),
        ("HTTPServer", ["httpserver", "http", "server"]),
        ("__init__", ["__init__", "init"]),
        ("already lower", ["already", "lower"]),
        ("maxBackoff2s", ["maxbackoff2s", "max", "backoff2s"]),
        ("éclairÉtage", ["éclairétage", "éclair", "étage"]),
        ("APIs", ["apis"]),
        ("IDs", ["ids"]),
        ("listPRs", ["listprs", "list", "prs"]),
        ("HTTPServers", ["httpservers", "http", "servers"]),
        ("", []),
        ("+- / :", []),
    ],
)
def test_identifier_tokenization(text, expected):
    assert memory_bm25.tokenize_identifiers(text) == expected


@pytest.mark.parametrize(
    "text",
    ["retry_budget, HTTPServer maxBackoff", "déjà_vu __init__ déjà", "İstanbul HTTPServer", "AΣ'B", "", ":-)"],
)
def test_identifier_tokens_preserve_baseline_order(text):
    tokens = iter(memory_bm25.tokenize_identifiers(text))
    for original in memory_bm25.tokenize(text):
        assert original in tokens


@pytest.mark.parametrize("vocabulary", [None, {"retry_budget", "budget", "maxbackoff"}])
def test_explicit_baseline_tokenizer_matches_default(vocabulary):
    texts = ["retry_budget retry", "maxBackoff", "budget retry", ""]
    default = memory_bm25.Bm25Index.build(texts, vocabulary)
    explicit = memory_bm25.Bm25Index.build(texts, vocabulary, tokenizer=memory_bm25.tokenize)
    assert default == explicit
    for query in ("retry_budget budget", "maxBackoff", "absent", ":"):
        assert default.scores(query) == explicit.scores(query, tokenizer=memory_bm25.tokenize)
