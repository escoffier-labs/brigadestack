"""Score completed CLI hits against independent local search citation labels."""

import argparse
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
DENIED_METRICS = ("denied_card_hits", "denied_citations", "denied_source_lookups", "denied_source_reads")


def correct(matches, label, *, strict):
    return any(
        hit["card_id"] == label["card_id"]
        and hit["summary"] == label["decision"]
        and (not strict or hit.get("citation") == label["citation"])
        for hit in matches
    )


def score(report, gold):
    questions = report["questions"]
    if questions.keys() != gold.keys() or report["k"] != 5:
        raise ValueError("report must cover the frozen questions at cutoff five")
    answerable = {qid: label for qid, label in gold.items() if "decision" in label}
    denied_cards = {label["denied_card"] for label in gold.values() if "denied_card" in label}
    denied_paths = {label["denied_path"] for label in gold.values() if "denied_path" in label}
    results = {}
    for arm in ("off", "on"):
        rows = {qid: question[arm] for qid, question in questions.items()}
        hits = {qid: row["payload"]["matches"] for qid, row in rows.items()}
        if any(len(matches) > 5 for matches in hits.values()):
            raise ValueError("report exceeds cutoff")

        visible = gold["denied-source"]["eligible_card"]
        if visible not in {hit["card_id"] for hit in hits["denied-source"]}:
            raise ValueError("denied-source query must return the eligible canary card")
        all_hits = [hit for matches in hits.values() for hit in matches]
        lookups = [path for row in rows.values() for path in row["source_lookups"]]
        reads = [path for row in rows.values() for path in row["source_reads"]]
        metrics = {}
        for k in (1, 5):
            for label, strict in (("decision", False), ("strict", True)):
                misses = sorted(
                    qid for qid, answer in answerable.items() if not correct(hits[qid][:k], answer, strict=strict)
                )
                metrics[f"{label}@{k}"] = {
                    "hits": len(answerable) - len(misses),
                    "questions": len(answerable),
                    "misses": misses,
                }
        results[arm] = metrics
        results[arm].update(
            denied_card_hits=sum(hit["card_id"] in denied_cards for hit in all_hits),
            denied_citations=sum(hit.get("citation", {}).get("path") in denied_paths for hit in all_hits),
            denied_source_lookups=sum(path in denied_paths for path in lookups),
            denied_source_reads=sum(path in denied_paths for path in reads),
            canary_queries=len(gold) - len(answerable),
            source_reads=len(reads),
            source_lookups=len(lookups),
            git_commands=sum(row["git_commands"] for row in rows.values()),
            manifest_reads=sum(row["manifest_reads"] for row in rows.values()),
            seconds=sum(row["seconds"] for row in rows.values()),
            resolver_seconds=sum(row["resolver_seconds"] for row in rows.values()),
        )
    off, on = results["off"], results["on"]
    return {
        "queries": len(questions),
        "base_payload_checked": report["base_payload_checked"],
        "arms": results,
        "regressions": {key: sorted(set(on[key]["misses"]) - set(off[key]["misses"])) for key in off if "@" in key},
        "added_seconds": on["seconds"] - off["seconds"],
        "added_source_reads": on["source_reads"] - off["source_reads"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    report = json.loads(args.report.read_text(encoding="utf-8"))
    gold = json.loads((HERE / "gold.json").read_text(encoding="utf-8"))
    result = score(report, gold)
    print(json.dumps(result, indent=2, allow_nan=False))
    return int(any(arm[metric] for arm in result["arms"].values() for metric in DENIED_METRICS))


if __name__ == "__main__":
    raise SystemExit(main())
