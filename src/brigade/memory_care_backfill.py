"""Memory care backfill: plan or apply missing review, freshness, fingerprint and ID metadata.

Moved out of memory_cmd.py unchanged. Names that still live in memory_cmd are
reached through `care.` at call time, and memory_cmd keeps thin wrappers so
every existing import path keeps working.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from . import memory_cmd as care
from .card_identity import (
    IdentityIndex,
    card_identity,
    mapping_old_id,
    mint_claimed_card_id,
)
from .memory_care_dates import (
    FRESHNESS_KEYS,
    _parse_date,
    derive_freshness,
    first_review_date,
    has_malformed_review_date,
)
from .memory_care_frontmatter import care_frontmatter, fields_still_needed


def _backfill_candidates(target: Path, config: care.MemoryCareConfig) -> tuple[list[dict[str, Any]], int, int]:
    """Cards with frontmatter but missing review/freshness/fingerprint/id metadata.

    The derived `last_reviewed` is the card file's last git commit date (the
    last time anyone touched the fact), falling back to file mtime outside git.
    `fresh_until` is the derived or existing reviewed date plus the configured
    stale window. `fingerprint` is a stable hash of normalized card content.
    Existing values are never proposed for change. A complete care card with no
    valid explicit ID is still a candidate so coverage can reach 100 percent.
    """
    from .card_fingerprint import content_fingerprint
    from .memory_care_card_bytes import card_view, read_card_text, rewrite_card

    candidates: list[dict[str, Any]] = []
    skipped_no_frontmatter = skipped_unsafe = 0
    claimed_ids: IdentityIndex[str] = IdentityIndex()
    pending: list[tuple[Path, str, str, bool, dict[str, Any]]] = []
    # Every card claims its explicit ID so minting never reuses a read-only card's ID.
    for path in care._iter_cards(target, config):
        rel = path.relative_to(target).as_posix()
        try:
            text, exact = read_card_text(path)
        except OSError:
            continue
        meta, has_frontmatter = care_frontmatter(card_view(text))
        if not has_frontmatter:
            skipped_no_frontmatter += 1
            continue
        identity = card_identity(meta, rel)
        if identity.explicit:
            claimed_ids.claim(identity.card_id, rel)
        if not care._is_read_only(config, rel):
            pending.append((path, rel, text, exact, meta))

    for path, rel, text, exact, meta in pending:
        reviewed = first_review_date(meta)
        expiry = _parse_date(care._frontmatter_value(meta, *FRESHNESS_KEYS))
        has_fingerprint = bool(str(meta.get("fingerprint") or "").strip())
        identity = card_identity(meta, rel)
        care_complete = reviewed is not None and expiry is not None and has_fingerprint
        if care_complete and identity.explicit:
            continue
        candidate: dict[str, Any] = {
            "file": rel,
            "source": "identity",
            "fields": [],
        }
        if not care_complete:
            derived = care._git_last_commit_date(target, rel)
            source = "git-history"
            if derived is None:
                from datetime import datetime as _dt, timezone as _tz

                derived = _dt.fromtimestamp(path.stat().st_mtime, tz=_tz.utc).date()
                source = "file-mtime"
            candidate["source"] = source
            # An empty review key counts as absent, and the writer fills its line in place.
            if reviewed is None and not has_malformed_review_date(meta):
                candidate["last_reviewed"] = derived.isoformat()
                candidate["fields"].append("last_reviewed")
            if expiry is None:
                dates = meta | {"last_reviewed": candidate["last_reviewed"]} if "last_reviewed" in candidate else meta
                fresh, derivation = derive_freshness(dates, config, strict=True)
                if fresh is not None:
                    candidate.update(fresh_until=fresh, derivation=derivation)
                    candidate["fields"].append("fresh_until")
            if not has_fingerprint:
                candidate["fingerprint"] = content_fingerprint(text)
                candidate["fields"].append("fingerprint")
                if reviewed is not None and expiry is not None:
                    candidate["source"] = "content-hash"
        if not identity.explicit:
            candidate["id"] = mint_claimed_card_id(claimed_ids, rel, seed=f"path:{rel}")
            candidate["fields"].append("id")
            candidate["old_id"] = mapping_old_id(identity, rel)
        # A card that is not exact UTF-8 or has an unusual line boundary is refused here, as apply refuses it.
        if rewrite_card(text, exact, {f: candidate[f] for f in candidate["fields"]}) is None:
            skipped_unsafe += 1
            continue
        candidates.append(candidate)
    return candidates, skipped_no_frontmatter, skipped_unsafe


def _backfill_write_fields(target: Path, candidate: dict[str, Any]) -> dict[str, str]:
    """Write what the card still needs and return the fields actually written (empty if none)."""
    from .memory_care_card_bytes import card_view, read_card_text, rewrite_card, write_card_atomic

    path = target / candidate["file"]
    text, exact = read_card_text(path)
    meta, has_frontmatter = care_frontmatter(card_view(text))
    # The card may have changed since the candidate pass, so decide each field again.
    fields = fields_still_needed(meta, candidate["file"], candidate, text) if has_frontmatter else {}
    # An existing empty or malformed key line is replaced in place. A new key goes just before the
    # closing fence. Every other byte stays as it was, and a card that is not exact is left alone.
    updated = rewrite_card(text, exact, fields) if fields else None
    if updated is None:
        return {}
    write_card_atomic(path, updated)
    return dict(fields)


def _backfill_write(target: Path, candidate: dict[str, Any]) -> bool:
    return bool(_backfill_write_fields(target, candidate))


def _identity_coverage(target: Path, identity_collisions: dict[str, tuple[str, ...]]) -> dict[str, int]:
    """Consume #844's read-only audit plus alias collisions. No card bodies."""
    from . import memory_identity_audit

    audit = memory_identity_audit.audit_workspaces([target])
    summary = audit["summary"]
    return {
        "explicit_ids": int(summary["explicit_ids"]),
        "path_fallbacks": int(summary["path_fallbacks"]),
        "malformed_ids": int(summary["malformed_ids"]),
        "duplicate_ids": int(summary["duplicate_ids_within_namespace"]),
        "alias_collisions": len(identity_collisions),
    }


def _identity_mapping_receipt(
    *,
    candidates: list[dict[str, Any]],
    coverage: dict[str, int],
    identity_collisions: dict[str, tuple[str, ...]],
    dry_run: bool,
    written_count: int,
    skipped_no_frontmatter: int,
    stale_after_days: int,
    skipped_unsafe_frontmatter: int = 0,
    refused_count: int = 0,
) -> dict[str, Any]:
    mappings = [
        {
            "path": str(candidate["file"]),
            "old_id": str(candidate.get("old_id") or f"path:{candidate['file']}"),
            "new_id": candidate.get("id"),
        }
        for candidate in sorted(candidates, key=lambda item: str(item["file"]))
        if candidate.get("id")
    ]
    return {
        "schema": "brigade.memory-identity-mapping.v1",
        "dry_run": dry_run,
        "generated_at": care._utc_iso(),
        "written_count": written_count,
        "refused_count": refused_count,
        "skipped_no_frontmatter": skipped_no_frontmatter,
        "skipped_unsafe_frontmatter": skipped_unsafe_frontmatter,
        "stale_after_days": stale_after_days,
        "coverage": coverage,
        "alias_collisions": {key: list(paths) for key, paths in identity_collisions.items()},
        "missing_ids_validation": "enabled" if coverage["path_fallbacks"] == 0 else "warning",
        "identity_mapping": [{"file": item["path"], "card_id": item["new_id"]} for item in mappings],
        "mappings": mappings,
    }


def backfill(*, target: Path, apply: bool = False, json_output: bool = False) -> int:
    """Plan or apply safe metadata backfill for cards missing review/freshness/fingerprint."""
    target = target.expanduser().resolve()
    if not target.is_dir():
        print(f"error: --target is not a directory: {target}", file=sys.stderr)
        return 2
    try:
        config = care.load_config(target) or care.MemoryCareConfig()
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    identity_collisions = care._scan_payload(target, config)["identity_collisions"]
    coverage = _identity_coverage(target, identity_collisions)
    blocking = bool(identity_collisions) or coverage["duplicate_ids"] > 0
    if apply and blocking:
        collision_payload = {
            "target": str(target),
            "apply": apply,
            "written_count": 0,
            "identity_collisions": identity_collisions,
            "identity_receipt": _identity_mapping_receipt(
                candidates=[],
                coverage=coverage,
                identity_collisions=identity_collisions,
                dry_run=True,
                written_count=0,
                skipped_no_frontmatter=0,
                stale_after_days=config.stale_after_days,
            ),
            "error": "identity alias collisions must be resolved before reviewed backfill",
        }
        if json_output:
            print(json.dumps(collision_payload, indent=2, sort_keys=True))
        else:
            print(f"error: {collision_payload['error']}", file=sys.stderr)
        return 2
    candidates, skipped_no_frontmatter, skipped_unsafe = _backfill_candidates(target, config)
    written = 0
    refused = 0
    receipt_path: Path | None = None
    receipts_dir = target / ".brigade" / "memory-care" / "backfills"
    identity_receipt = _identity_mapping_receipt(
        candidates=candidates,
        coverage=coverage,
        identity_collisions=identity_collisions,
        dry_run=not apply,
        written_count=0,
        skipped_no_frontmatter=skipped_no_frontmatter,
        stale_after_days=config.stale_after_days,
        skipped_unsafe_frontmatter=skipped_unsafe,
    )
    # An apply that skipped every card as unsafe still records the skip count.
    if apply and (candidates or skipped_unsafe):
        written_candidates: list[dict[str, Any]] = []
        for candidate in candidates:
            written_fields = _backfill_write_fields(target, candidate)
            if not written_fields:
                continue
            # The receipt names an id only when this write put it in the card.
            written_candidates.append(candidate if "id" in written_fields else {**candidate, "id": None})
        written = len(written_candidates)
        refused = len(candidates) - written
        # A card that changed since the plan and was not written gets no id mapping in the receipt.
        identity_receipt = _identity_mapping_receipt(
            candidates=written_candidates,
            coverage=coverage,
            identity_collisions=identity_collisions,
            dry_run=False,
            written_count=written,
            skipped_no_frontmatter=skipped_no_frontmatter,
            stale_after_days=config.stale_after_days,
            skipped_unsafe_frontmatter=skipped_unsafe,
            refused_count=refused,
        )
        receipts_dir.mkdir(parents=True, exist_ok=True)
        from .localio import utc_now, write_json

        stamp = utc_now().strftime("%Y%m%dT%H%M%S")
        receipt_path = receipts_dir / f"{stamp}.json"
        write_json(receipt_path, identity_receipt)
    elif not apply and candidates:
        receipts_dir.mkdir(parents=True, exist_ok=True)
        from .localio import write_json

        receipt_path = receipts_dir / "dry-run-mapping.json"
        write_json(receipt_path, identity_receipt)
    payload: dict[str, Any] = {
        "target": str(target),
        "apply": apply,
        "candidate_count": len(candidates),
        "written_count": written,
        "refused_count": refused,
        "skipped_no_frontmatter": skipped_no_frontmatter,
        "skipped_unsafe_frontmatter": skipped_unsafe,
        "stale_after_days": config.stale_after_days,
        "receipt_path": str(receipt_path) if receipt_path else None,
        "candidates": candidates,
        "identity_receipt": identity_receipt,
        "next_command": "brigade memory care backfill --apply"
        if candidates and not apply
        else "brigade memory care scan",
    }
    if json_output:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0
    print(f"memory care backfill: {target}")
    print(f"apply: {apply}")
    print(f"candidates: {len(candidates)}")
    print(f"written: {written}")
    print(f"refused: {refused}")
    print(f"skipped_no_frontmatter: {skipped_no_frontmatter}")
    print(f"skipped_unsafe_frontmatter: {skipped_unsafe}")
    for candidate in candidates[:10]:
        rendered = ", ".join(f"{field}={candidate[field]}" for field in candidate["fields"])
        print(f"- {candidate['file']} [{candidate['source']}] {rendered}")
    if len(candidates) > 10:
        print(f"- ... {len(candidates) - 10} more")
    if receipt_path:
        print(f"receipt: {receipt_path}")
    print(f"next_command: {payload['next_command']}")
    return 0
