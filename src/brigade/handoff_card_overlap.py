"""Card matches from handoff lint and ingest."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timezone
import json
from pathlib import Path
import re
import sys
from typing import TYPE_CHECKING
from urllib.parse import quote_from_bytes
from uuid import uuid4

from . import memory_bm25
from . import memory_proposal_io as io
from .card_fingerprint import (
    CardMatch,
    IndexedCard,
    _parse_frontmatter_lines,
    find_card_match,
    index_cards,
    strip_frontmatter,
)
from .handoff_ingest_rules import CARDS_RELATIVE, read_card_bytes, safe_card_name
from .inbox_lock import held_file_lock
from .memory_care_dates import (
    FRESHNESS_KEYS,
    REVIEW_DATE_KEYS,
    _parse_date,
    derive_freshness,
    first_review_date,
    has_malformed_review_date,
)
from .untrusted import scan_untrusted

if TYPE_CHECKING:
    from .ingest import Action, Outcome

SUPERSEDES_VERBS = ("supersedes", "replaces", "corrects", "superseded", "replaced", "corrected")
OVERLAP_RANK = 1
MIN_TITLE_COVERAGE = 0.60
MIN_DISTINCTIVE_TERMS = 3
CARD_MATCH_RUNS = Path(".brigade/handoffs/card-match-runs")

_STOPWORDS = frozenset(
    "a an and are as at be been but by for from had has have in into is it its of on or that the "
    "their this to was were which will with".split()
)
_CARD_REFERENCE = re.compile(
    rf"\b(?:{'|'.join(SUPERSEDES_VERBS)})[ \t]+"
    r"(?:[^.!?\r\n]{1,120}?\b(?:in|of|from)[ \t]+)?(?:the[ \t]+)?(?:card[ \t]+)?"
    r"`?([a-z0-9][a-z0-9._-]*\.md)`?(?![\w/\\-]|\.[\w.])",
    re.IGNORECASE,
)
_UNSUPPORTED_LINE_ENDING = re.compile(r"\r(?!\n)|[\v\f\x1c-\x1e\x85\u2028\u2029]")
_NOTE_PREFIX = "# Freshness flagged by handoff "
_NOTE = re.compile(rf"^{re.escape(_NOTE_PREFIX)}[^\r\n]*\r?\n?", re.MULTILINE)


def superseded_cards(body: str) -> tuple[str, ...]:
    return tuple(dict.fromkeys(match.group(1) for match in _CARD_REFERENCE.finditer(body)))


def existing_superseded_cards(body: str, workspace: Path | None) -> tuple[str, ...]:
    """Superseded names that are regular card files in the workspace. Without a workspace, every name counts."""
    names = superseded_cards(body)
    if workspace is None:
        return names
    # read_card_bytes rejects unsafe names, symlinks and anything that is not a regular file.
    return tuple(name for name in names if read_card_bytes(workspace, name) is not None)


def update_target(sections: dict[str, str]) -> str | None:
    name = sections.get("target card", "").strip()
    return (
        name
        if sections.get("recommended memory action", "").strip().lower() == "update-card" and safe_card_name(name)
        else None
    )


class _ConfigUnreadableError(ValueError):
    """The memory-care config could not be read while deriving a card expiry."""


class NearDuplicateConfigError(ValueError):
    """The reflect near-duplicate policy could not be read."""


def create_card_match(content: str, owner: Path, cards: list[IndexedCard]) -> CardMatch | None:
    from . import ingest_near_duplicate

    # Preserve exact reinforcement and the older word-overlap review safeguard.
    indexed = [card for card in cards if ingest_near_duplicate.scope(card.text) == ingest_near_duplicate.scope(content)]
    try:
        match = ingest_near_duplicate.find_match(content, indexed, owner)
    except (OSError, ValueError) as exc:
        raise NearDuplicateConfigError("cannot read reflect duplicate settings") from exc
    legacy_match = find_card_match(content, indexed)
    return legacy_match if legacy_match is not None and (match is None or legacy_match.kind == "exact") else match


def overlap_card(title: str, facts: str, cards: list[IndexedCard]) -> IndexedCard | None:
    title_terms = set(memory_bm25.tokenize(title)) - _STOPWORDS
    if not title_terms:
        return None
    subjects = []
    texts = []
    for card in cards:
        meta, _ = _parse_frontmatter_lines(card.text)
        if meta.get("superseded_by") or meta.get("status") == "superseded":
            continue
        subjects.append(card)
        texts.append(memory_bm25.ranking_text(_NOTE.sub("", card.text)))
    ranked = memory_bm25.rank(texts, f"{title}\n{facts}")
    if len(ranked) < OVERLAP_RANK:
        return None
    index, _ = ranked[OVERLAP_RANK - 1]
    shared = set(memory_bm25.tokenize(texts[index]))
    title_coverage = len(title_terms & shared) / len(title_terms)
    query_terms = (title_terms | set(memory_bm25.tokenize(facts))) - _STOPWORDS
    distinctive = {term for term in query_terms & shared if len(term) >= 3 and any(char.isalpha() for char in term)}
    if title_coverage >= MIN_TITLE_COVERAGE and len(distinctive) >= MIN_DISTINCTIVE_TERMS:
        return subjects[index]
    return None


def _expiry_patch(text: str, handoff: str, today: date, owner: Path) -> tuple[str, str | None]:
    name = quote_from_bytes(handoff.encode("utf-8", "surrogateescape"), safe="")
    note = _NOTE_PREFIX + name
    meta, has_frontmatter = _parse_frontmatter_lines(text)
    if not has_frontmatter:
        if text == "---" or text.startswith(("---\n", "---\r\n")):
            return "skipped-malformed-date", None
        return "expired", f"---\nfresh_until: {today.isoformat()}\n{note}\n---\n\n{text}"

    lines = text.splitlines(keepends=True)
    closing = next(i for i, line in enumerate(lines[1:], 1) if line.strip() == "---")
    if any(_UNSUPPORTED_LINE_ENDING.search(line) for line in lines[: closing + 1]):
        return "skipped-card-line-ending", None
    if any(line.rstrip("\r\n") == note for line in lines[1:closing]):
        return "already-recorded", None
    if has_malformed_review_date(meta) or (meta.keys() & set(REVIEW_DATE_KEYS) and first_review_date(meta) is None):
        return "skipped-malformed-date", None

    # Multiple existing keys leave the effective date ambiguous. Write one
    # existing key in place or add fresh_until when the card has no expiry.
    fields = [(i, line.partition(":")[0].strip()) for i, line in enumerate(lines[:closing]) if ":" in line]
    freshness_fields = [(i, key) for i, key in fields if key in FRESHNESS_KEYS]
    if len(freshness_fields) > 1:
        return "skipped-malformed-date", None
    ending = "\r\n" if lines[0].endswith("\r\n") else "\n"
    additions = [note + ending]
    if freshness_fields:
        index, key = freshness_fields[0]
        freshness = _parse_date(meta[key])
        if freshness is None:
            return "skipped-malformed-date", None
        if freshness <= today:
            return "already-expired", None
        raw = lines[index]
        line_ending = raw[len(raw.rstrip("\r\n")) :]
        lines[index] = f"{raw.partition(':')[0]}: {today.isoformat()}{line_ending}"
    else:
        if "created" in meta or meta.keys() & set(REVIEW_DATE_KEYS):
            from .memory_cmd import _config_or_default

            try:
                config = _config_or_default(owner)
            except (OSError, ValueError) as exc:
                raise _ConfigUnreadableError(str(exc)) from exc
            derived, _ = derive_freshness(meta, config)
            effective = _parse_date(derived)
            if effective is not None and effective <= today:
                return "already-expired", None
        additions.insert(0, f"fresh_until: {today.isoformat()}{ending}")
    lines[closing:closing] = additions
    return "expired", "".join(lines)


def _expire(owner: Path, matched: IndexedCard, handoff: str, today: date) -> str:
    from .ingest import _held_card_publication

    lock = owner / ".brigade/memory/proposals/proposal.lock"
    try:
        with io.directory(lock.parent, create=True), held_file_lock(lock, deadline_seconds=1):
            with _held_card_publication(matched.path, owner, limit=io.MAX_CARD_BYTES) as (data, publish):
                if data is None:
                    return "skipped-card-changed"
                live = data.decode("utf-8")
                if strip_frontmatter(live).strip("\r\n") != strip_frontmatter(matched.text).strip("\r\n"):
                    return "skipped-card-changed"
                result, patched = _expiry_patch(live, handoff, today, owner)
                if patched is not None:
                    publish(patched.encode("utf-8"), True)
                return result
    except _ConfigUnreadableError:
        return "skipped-config-unreadable"
    except (OSError, TimeoutError, ValueError):
        return "skipped-card-write"


@dataclass
class IngestCardMatches:
    owner: Path
    dry_run: bool
    updates: set[str] = field(default_factory=set)
    matches: list[dict[str, str]] = field(default_factory=list)
    overlaps: list[tuple[IndexedCard, str, bool]] = field(default_factory=list)
    today: date = field(default_factory=date.today)

    def observe_update(self, sections: dict[str, str]) -> None:
        if name := update_target(sections):
            self.updates.add((CARDS_RELATIVE / name).as_posix())

    def observe_match(
        self,
        path: Path,
        snapshot: bytes,
        sections: dict[str, str],
        outcome: Outcome,
        action: Action,
        *,
        authorized: bool,
    ) -> None:
        if action.failed or action.kind == "skipped":
            return
        text = snapshot.decode("utf-8")
        for name in existing_superseded_cards(text, self.owner):
            self._record(path.name, self.owner / CARDS_RELATIVE / name, "supersedes", "recorded")

        recommendation = sections.get("recommended memory action", "").strip().lower()
        if recommendation == "create-card":
            match = outcome.match
            if match is None and outcome.code == "action-not-auto-handled":
                content = sections.get("suggested card content", "")
                try:
                    match = create_card_match(content, self.owner, index_cards(self.owner / CARDS_RELATIVE))
                except (OSError, ValueError):
                    return
            if match is not None and match.kind == "near" and action.kind == "inboxed":
                self._record(path.name, match.path, "near-duplicate", "routed-for-review")
        elif recommendation == "no-card":
            title, facts = sections.get("title", ""), sections.get("durable facts", "")
            if not title:
                return
            try:
                matched = overlap_card(title, facts, index_cards(self.owner / CARDS_RELATIVE))
                eligible = matched is not None and authorized and not scan_untrusted(text).flagged
            except (OSError, ValueError):
                print("warning: could not check handoff card overlap", file=sys.stderr)
                self.matches.append({"handoff": path.name, "kind": "overlap", "outcome": "overlap-check-failed"})
                return
            if matched is not None:
                self.overlaps.append((matched, path.name, eligible))

    def _record(self, handoff: str, card: Path, kind: str, outcome: str) -> None:
        self.matches.append(
            {"handoff": handoff, "card": card.relative_to(self.owner).as_posix(), "kind": kind, "outcome": outcome}
        )

    def finish(self, actions: list[str]) -> None:
        from .ingest import _held_card_publication

        for matched, handoff, authorized in self.overlaps:
            if matched.path.relative_to(self.owner).as_posix() in self.updates:
                outcome = "skipped-update-card"
            elif not authorized:
                outcome = "skipped-origin"
            elif self.dry_run:
                outcome = "would-check-freshness"
            else:
                outcome = _expire(self.owner, matched, handoff, self.today)
            self._record(handoff, matched.path, "overlap", outcome)
        if not self.matches:
            return
        for row in self.matches:
            actions.append("card-match " + json.dumps(row, sort_keys=True))
        if self.dry_run:
            return
        now = datetime.now(timezone.utc)
        run_id = f"{now.strftime('%Y%m%dT%H%M%S%fZ')}-{uuid4().hex[:8]}"
        receipt = {"run_id": run_id, "completed_at": now.isoformat(), "card_matches": self.matches}
        destination = self.owner / CARD_MATCH_RUNS / f"{run_id}.json"
        try:
            with _held_card_publication(destination, self.owner) as (_, publish):
                publish(io.json_bytes(receipt), False)
        except (OSError, ValueError):
            print("warning: could not save the ingest card-match receipt", file=sys.stderr)


def match_meta(outcome: Outcome, target: Path) -> str:
    """Bounded metadata about a matched existing card (from the card index)."""
    from . import handoff_worktrees, ingest_near_duplicate

    match = outcome.match
    if match is None:
        return ""
    try:
        rel = match.path.relative_to(target).as_posix()
    except ValueError:
        rel = match.path.name
    meta = f"  match={handoff_worktrees.safe_text(rel)}"
    try:
        matched_id = ingest_near_duplicate.card_id(match.path, target)
        meta += f" card-id={handoff_worktrees.safe_text(matched_id)}"
    except (OSError, ValueError):
        pass
    similarity = getattr(match, "similarity", None)
    if isinstance(similarity, (int, float)):
        meta += f" similarity={similarity:.2f}"
    if getattr(match, "opposite_polarity", False):
        meta += " polarity=opposite"
    return meta
