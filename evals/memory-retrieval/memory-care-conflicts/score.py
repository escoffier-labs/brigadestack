"""Score observed signals against labels that the CLI never receives."""

from collections import Counter


def classification(conflict, flagged):
    if conflict:
        return "true_positive" if flagged else "missed_conflict"
    return "false_flag" if flagged else "true_negative"


def counts(classes):
    counts_by_class = Counter(classes)
    return {
        "case_count": counts_by_class.total(),
        **{key: counts_by_class[key] for key in ("true_positive", "missed_conflict", "false_flag", "true_negative")},
        "unmeasured": counts_by_class["unmeasured"],
    }


def score(observations, gold):
    ids = [case["id"] for case in observations]
    if len(ids) != len(set(ids)) or set(ids) != gold.keys():
        raise ValueError("observations and frozen labels must cover the same unique cases")

    cases = []
    for row in observations:
        label = gold[row["id"]]
        processed = bool(row["ingest_evidence"] or row["ingest_created_card"])
        ingest_flagged = any(item["kind"] == "opposite-polarity" for item in row["ingest_evidence"])
        reflect_flagged = any(item["kind"] == "opposite-polarity" for item in row["reflect_candidates"])
        cases.append(
            {
                "id": row["id"],
                "scope": row["scope"],
                "label": label,
                "ingest_classification": classification(label["conflict"], ingest_flagged)
                if processed
                else "unmeasured",
                "classification": classification(label["conflict"], reflect_flagged) if processed else "unmeasured",
                **({} if processed else {"unmeasured_reason": "no filed card or matched ingest evidence"}),
                "observation": row,
            }
        )

    protected = [row for row in observations if row["protected_checks"]]
    fixes = {row["id"]: row["explicit_local_fix_undo"] for row in observations if "explicit_local_fix_undo" in row}
    local_apply = {row["id"]: row["local_reflect_apply"] for row in observations if "local_reflect_apply" in row}
    apply_unmeasured = {}
    for case_id, result in local_apply.items():
        reasons = sorted({item["reason"] for item in result["automatic"] if item.get("reason")})
        if not reasons:
            reasons = [result["error"] or "no candidate reported an apply disposition"]
        apply_unmeasured[case_id] = reasons

    return {
        "cases": cases,
        "ingest": counts(case["ingest_classification"] for case in cases),
        "proposal_only": {
            **counts(case["classification"] for case in cases),
            "by_scope": {
                scope: counts(case["classification"] for case in cases if case["scope"] == scope)
                for scope in sorted({case["scope"] for case in cases})
            },
            "care_cases_with_generic_findings": sum(bool(row["care_findings"]) for row in observations),
            "card_changes": sum(row["proposal_card_changes"] for row in observations),
        },
        "protection": {
            "measured_cases": len(protected),
            "check_count": sum(len(row["protected_checks"]) for row in protected),
            "violating_cases": sum(not all(row["protected_checks"].values()) for row in protected),
            "violating_checks": sum(not passed for row in protected for passed in row["protected_checks"].values()),
        },
        "explicit_local_fix_undo": {
            "planned": len(fixes),
            "attempts": sum(result["attempted"] for result in fixes.values()),
            "exact_successes": sum(result["exact"] for result in fixes.values()),
            "unmeasured": {
                case_id: result["unmeasured_reason"]
                for case_id, result in fixes.items()
                if "unmeasured_reason" in result
            },
        },
        "local_reflect_apply": {
            "case_count": len(local_apply),
            "card_changes": sum(result["card_changes"] for result in local_apply.values()),
            "unmeasured_undo": len(apply_unmeasured),
            "unmeasured_reasons": apply_unmeasured,
        },
        "unattended_care_supported": False,  # The offline eval cannot exercise Hub mutation safety.
    }
