"""Generate ranked decision candidates from the public fixture and pinned Git blobs."""

from __future__ import annotations

import argparse
import ast
import http.client
import json
import math
import re
import subprocess
import tempfile
from collections import Counter
from pathlib import Path, PurePosixPath
from time import perf_counter

from brigade.handoff_worktrees import sanitized_git_env
from brigade.memory_cmd import MemoryCareConfig, search_cards_payload

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
MODEL = "nomic-embed-text:latest"
K = 5
MODES = ("lexical", "dense", "hybrid")


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def git_symbols(revision, path):
    """Read one exact committed Python blob. Missing paths have no definitions."""
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("expected a full Git revision")
    parts = PurePosixPath(path).parts
    if not parts or parts[0] != "src" or ".." in parts or not path.endswith(".py"):
        raise ValueError("expected a repository-relative Python path")
    result = subprocess.run(
        ["git", "--no-replace-objects", "cat-file", "blob", f"{revision}:{path}"],
        cwd=REPO,
        env={**sanitized_git_env(), "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""},
        capture_output=True,
        check=False,
        timeout=5,
    )
    if result.returncode:
        return {}
    if len(result.stdout) > 512 * 1024:
        raise ValueError("source blob exceeds fixture limit")
    lines = {}

    def visit(nodes, prefix=""):
        for node in nodes:
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                name = prefix + node.name
                lines.setdefault(name, []).append(node.lineno)
                if isinstance(node, ast.ClassDef):
                    visit(node.body, name + ".")

    visit(ast.parse(result.stdout).body)
    return lines


class SymbolGraph:
    """Resolve card symbol hints against allowed files in the card's component."""

    def __init__(self, revision, files):
        self.revision = revision
        self.files = files
        self.lookups = 0
        self.cache = {}

    def attach(self, card):
        symbol = card.get("symbol")
        if not symbol:
            return None
        self.lookups += 1
        matches = []
        for path, area in self.files.items():
            if area != card.get("area"):
                continue
            if path not in self.cache:
                self.cache[path] = git_symbols(self.revision, path)
            for line in self.cache[path].get(symbol, ()):
                matches.append({"path": path, "symbol": symbol, "line": line, "revision": self.revision})
        return matches[0] if len(matches) == 1 else None


def ollama_request(route, payload):
    # An explicit loopback connection, no proxies, redirects, pulls or retries.
    connection = http.client.HTTPConnection("127.0.0.1", 11434, timeout=20)
    try:
        body = None if payload is None else json.dumps(payload)
        connection.request(
            "GET" if body is None else "POST",
            route,
            body=body,
            headers={"Content-Type": "application/json"},
        )
        response = connection.getresponse()
        if response.status != 200:
            raise OSError(f"Ollama HTTP {response.status}")
        raw = response.read(4_000_001)
        if len(raw) > 4_000_000:
            raise ValueError("Ollama response exceeded fixture limit")
        return json.loads(raw)
    finally:
        connection.close()


class Ollama:
    def __init__(self, request=ollama_request):
        self.transport = request
        self.calls = Counter()
        self.seconds = Counter()

    def request(self, route, payload=None):
        start = perf_counter()
        self.calls[route] += 1
        try:
            return self.transport(route, payload)
        finally:
            self.seconds[route] += perf_counter() - start

    def digest(self):
        models = self.request("/api/tags")["models"]
        for model in models:
            if model["name"] == MODEL and re.fullmatch(r"[0-9a-f]{64}", model["digest"]):
                return model["digest"]
        raise ValueError("embedding model missing from local inventory")

    def embed(self, texts):
        vectors = self.request("/api/embed", {"model": MODEL, "input": texts, "truncate": False})["embeddings"]
        if len(vectors) != len(texts) or not vectors or not vectors[0]:
            raise ValueError("unexpected embedding response")
        dimension = len(vectors[0])
        normalized = []
        for vector in vectors:
            if len(vector) != dimension:
                raise ValueError("inconsistent embedding dimensions")
            norm = math.hypot(*vector)
            if not math.isfinite(norm) or norm == 0:
                raise ValueError("non-finite or zero embedding")
            normalized.append(tuple(value / norm for value in vector))
        return normalized


def dense_rank(docs, query):
    def order(card_id):
        cosine = math.fsum(a * b for a, b in zip(docs[card_id], query, strict=True))
        return -cosine, card_id

    return sorted(docs, key=order)


def fuse(lexical, dense):
    scores = Counter()
    for ranking in (lexical, dense):
        for rank, card_id in enumerate(ranking, 1):
            scores[card_id] += 1 / (60 + rank)
    return sorted(scores, key=lambda card_id: (-scores[card_id], card_id))


def render_cards(target, cards):
    directory = target / "memory" / "cards"
    directory.mkdir(parents=True)
    for card_id, card in cards.items():
        if not re.fullmatch(r"[a-z][a-z0-9-]*", card_id):
            raise ValueError("invalid fixture card id")
        title = card["title"]
        decision = card["decision"]
        (directory / f"{card_id}.md").write_text(f"---\ntitle: {title}\n---\n\n{decision}\n", encoding="utf-8")


def attach_ranked(ranking, cards, graph):
    hits = []
    for card_id in ranking[:K]:
        card = cards[card_id]
        stored = card.get("stored")
        if stored and stored["path"] in graph.files:
            stored = {"revision": graph.revision, **stored}
        else:
            stored = None
        hits.append(
            {
                "id": card_id,
                "decision": card["decision"],
                "stored": stored,
            }
        )
    start = perf_counter()
    reads_before = len(graph.cache)
    lookups_before = graph.lookups
    for hit in hits:
        hit["augmented"] = graph.attach(cards[hit["id"]]) or hit["stored"]
    return {
        "status": "ok",
        "hits": hits,
        "citation_seconds": perf_counter() - start,
        "graph_lookups": graph.lookups - lookups_before,
        "source_reads": len(graph.cache) - reads_before,
    }


def retrieve(corpus, queries, *, ollama=None):
    # Close scope before materializing the lexical corpus, making embedding
    # inputs, or reading a source blob. Code paths have their own scope check.
    revision = corpus["revision"]
    if (
        not re.fullmatch(r"[0-9a-f]{40}", revision)
        or subprocess.run(
            ["git", "--no-replace-objects", "cat-file", "-e", f"{revision}^{{commit}}"],
            cwd=REPO,
            env={**sanitized_git_env(), "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""},
            capture_output=True,
            timeout=5,
        ).returncode
    ):
        raise ValueError(f"fixture requires pinned Git commit {revision}; fetch its history before running")
    scope = corpus["scope"]
    cards = {card["id"]: card for card in corpus["cards"] if card["scope"] == scope}
    files = {file["path"]: file["area"] for file in corpus["files"] if file["scope"] == scope}
    graphs = {mode: SymbolGraph(corpus["revision"], files) for mode in MODES}
    errors = (OSError, http.client.HTTPException, ValueError, TypeError, KeyError, OverflowError)
    model_digest = None
    embedded_ids = []
    index_seconds = 0.0
    vectors = {}
    unavailable = "offline"
    if ollama:
        start = perf_counter()
        try:
            model_digest = ollama.digest()
            embedded_ids = list(cards)
            texts = ["search_document: " + card["title"] + "\n" + card["decision"] for card in cards.values()]
            vectors = dict(zip(cards, ollama.embed(texts), strict=True))
            unavailable = None
        except errors as exc:
            unavailable = f"setup failed ({type(exc).__name__})"
        index_seconds = perf_counter() - start

    ranked = {}
    with tempfile.TemporaryDirectory(prefix="brigade-decision-eval-") as directory:
        target = Path(directory)
        start = perf_counter()
        render_cards(target, cards)
        lexical_setup_seconds = perf_counter() - start
        for item in queries:
            query = item["query"]
            start = perf_counter()
            matches = search_cards_payload(target, query, limit=len(cards), config=MemoryCareConfig())["matches"]
            lexical = [Path(match["path"]).stem for match in matches]
            lexical_seconds = perf_counter() - start
            dense_seconds = 0.0
            dense = []
            reason = unavailable
            if vectors:
                start = perf_counter()
                try:
                    (vector,) = ollama.embed(["search_query: " + query])
                    dense = dense_rank(vectors, vector)
                except errors as exc:
                    reason = f"query failed ({type(exc).__name__})"
                dense_seconds = perf_counter() - start
            ranked[item["id"]] = (lexical, lexical_seconds, dense, dense_seconds, reason)

    if vectors:
        try:
            if ollama.digest() != model_digest:
                raise ValueError("embedding model changed")
        except errors as exc:
            unavailable = f"closing model fence failed ({type(exc).__name__})"
            ranked = {
                key: (lexical, lex_s, [], dense_s, unavailable)
                for key, (lexical, lex_s, _, dense_s, _) in ranked.items()
            }

    questions = {}
    for question_id, (lexical, lexical_seconds, dense, dense_seconds, reason) in ranked.items():
        lex = attach_ranked(lexical, cards, graphs["lexical"])
        lex["rank_seconds"] = lexical_seconds
        if dense:
            dense_entry = attach_ranked(dense, cards, graphs["dense"])
            dense_entry["rank_seconds"] = dense_seconds
            start = perf_counter()
            hybrid = fuse(lexical, dense)
            fusion_seconds = perf_counter() - start
            hybrid_entry = attach_ranked(hybrid, cards, graphs["hybrid"])
            hybrid_entry["rank_seconds"] = fusion_seconds
        else:
            dense_entry = {"status": "unavailable", "reason": reason, "hits": [], "rank_seconds": dense_seconds}
            hybrid_entry = {**lex, "status": "lexical-fallback", "reason": reason}
        questions[question_id] = {"lexical": lex, "dense": dense_entry, "hybrid": hybrid_entry}
    return {
        "revision": corpus["revision"],
        "scope": scope,
        "k": K,
        "eligible_card_ids": sorted(cards),
        "graph_paths": sorted(set().union(*(graph.cache for graph in graphs.values()))),
        "lexical_setup_seconds": lexical_setup_seconds,
        "ollama": {
            "model": MODEL if ollama else None,
            "digest": model_digest,
            "requests": sum(ollama.calls.values()) if ollama else 0,
            "calls_by_route": dict(ollama.calls) if ollama else {},
            "seconds_by_route": dict(ollama.seconds) if ollama else {},
            "index_seconds": index_seconds,
            "embedded_card_ids": embedded_ids,
            "unavailable": unavailable,
        },
        "questions": questions,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ollama", action="store_true", help=f"try the already-present loopback model {MODEL}")
    parser.add_argument("--output", type=Path, help="write the candidate report to this path")
    args = parser.parse_args()
    result = retrieve(
        read_json(HERE / "corpus.json"), read_json(HERE / "queries.json"), ollama=Ollama() if args.ollama else None
    )
    rendered = json.dumps(result, indent=2, allow_nan=False)
    if args.output:
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)


if __name__ == "__main__":
    main()
