"""Grade emitted candidates against the frozen decision and evidence labels."""

from __future__ import annotations

import argparse
import json
from functools import lru_cache
from pathlib import Path

if __package__:
    from .run import HERE, K, MODES, git_symbols, read_json
else:
    from run import HERE, K, MODES, git_symbols, read_json


def check_pointer(pointer, target, revision, symbols):
    if pointer is None:
        return "missing"
    if pointer["revision"] != revision:
        return "wrong-revision"
    path, symbol, line = (pointer[field] for field in ("path", "symbol", "line"))
    if symbols(revision, path).get(symbol) != [line]:
        return "unresolvable"
    if (path, symbol) != (target["path"], target["symbol"]):
        return "wrong-symbol"
    return "correct"


def grade(report, gold, corpus):
    revision = gold["revision"]
    if report["revision"] != revision:
        raise ValueError("candidate report and gold revision differ")
    if corpus["revision"] != revision or report["k"] != K or report["scope"] != corpus["scope"]:
        raise ValueError("candidate settings differ from fixture")
    eligible = {c["id"]: c["decision"] for c in corpus["cards"] if c["scope"] == corpus["scope"]}
    paths = {f["path"] for f in corpus["files"] if f["scope"] == corpus["scope"]}
    if set(report["eligible_card_ids"]) != eligible.keys():
        raise ValueError("reported eligible cards differ from fixture")
    if set(report["graph_paths"]) - paths or set(report["ollama"]["embedded_card_ids"]) - eligible.keys():
        raise ValueError("reported source or embedding inputs outside scope")
    symbols = lru_cache(maxsize=64)(git_symbols)
    questions = {}
    for question_id, items in report["questions"].items():
        target = gold["questions"][question_id]
        questions[question_id] = {}
        if target and target["path"] not in paths:
            raise ValueError("gold path is outside scope")
        if target and len(symbols(revision, target["path"]).get(target["symbol"], ())) != 1:
            raise ValueError(f"gold source does not resolve for {question_id}")
        for mode, entry in items.items():
            hits = entry["hits"]
            if any(hit["id"] not in eligible for hit in hits):
                raise ValueError("ranked result was outside the eligible corpus")
            for hit in hits:
                if hit["decision"] != eligible[hit["id"]]:
                    raise ValueError("decision differs from fixture card")
                for field in ("stored", "augmented"):
                    if hit[field] is not None and hit[field]["path"] not in paths:
                        raise ValueError("citation path outside scope")
            hits = hits[:K]
            decisions = []
            if target:
                decisions = [
                    (rank, hit)
                    for rank, hit in enumerate(hits, 1)
                    if all(term in " ".join(hit["decision"].lower().split()) for term in target["requires"])
                ]
            outcome = {
                "mode_status": entry["status"],
                "top_card": hits[0]["id"] if hits else None,
                "decision_rank": decisions[0][0] if decisions else None,
            }
            for field in ("stored", "augmented"):
                matches = [(rank, check_pointer(hit[field], target, revision, symbols)) for rank, hit in decisions]
                status = matches[0][1] if matches else "decision-miss" if target else "denied-only"
                outcome[field] = {
                    "status": status,
                    "rank": next((rank for rank, reason in matches if reason == "correct"), None),
                }
            questions[question_id][mode] = outcome

    totals = {}
    for mode in MODES:
        compared = [
            items[mode]
            for key, items in questions.items()
            if gold["questions"][key] and items[mode]["mode_status"] == "ok"
        ]
        totals[mode] = {"scored": len(compared)}
        for field in ("decision", "stored", "augmented"):
            ranks = [row["decision_rank"] if field == "decision" else row[field]["rank"] for row in compared]
            totals[mode][field] = {
                "at_1": ranks.count(1),
                "at_k": sum(rank is not None for rank in ranks),
            }
    return {"revision": revision, "k": report["k"], "totals": totals, "questions": questions}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidates", type=Path)
    args = parser.parse_args()
    report = read_json(args.candidates)
    gold = read_json(HERE / "gold.json")
    if report["questions"].keys() != gold["questions"].keys():
        raise ValueError("candidate report must cover the full frozen question set")
    print(json.dumps(grade(report, gold, read_json(HERE / "corpus.json")), indent=2))


if __name__ == "__main__":
    main()
