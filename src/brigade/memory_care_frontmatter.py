"""Frontmatter line rules that memory-care scans, backfill, and repair share.

Reads and writes of card frontmatter must agree on what a value is and on which
line a key lives on. Two parsers once disagreed on inline comments, and the
writers appended a second line for a key that was present but empty or
malformed. This module holds the comment rule and the one line writer.
"""

from __future__ import annotations

import re
from typing import Any

from .memory_care_dates import (
    FRESHNESS_KEYS,
    LEGACY_REVIEW_DATE_KEYS,
    REVIEW_DATE_KEYS,
    _frontmatter_value,
    _parse_date,
    first_review_date,
    has_malformed_review_date,
)

# A write for one of these fields may land on any key that reads as the same field.
FIELD_KEYS: dict[str, tuple[str, ...]] = {"last_reviewed": REVIEW_DATE_KEYS, "fresh_until": FRESHNESS_KEYS}
# The date keys memory care reads for itself. Only these get the inline-comment rule, so the
# fields that search and recall read (title, tags, id, summary) parse exactly as they always did.
COMMENT_DATE_KEYS = (*REVIEW_DATE_KEYS, *FRESHNESS_KEYS, "created")
# These are filled only while empty. A non-empty value is someone's own, so it is never replaced.
# For fresh_until a non-empty value that reaches the writer is one that is not a date, such as "never".
FILL_ONLY_EMPTY = ("id", "fingerprint", "fresh_until")
# Two keys from one group in a card are one field written twice.
_ALIAS_GROUPS = (frozenset(LEGACY_REVIEW_DATE_KEYS), frozenset(FRESHNESS_KEYS))


_COMMENT_CANDIDATE = re.compile(r"(?:^|\s)#")


def is_comment_start(value: str, index: int) -> bool:
    """A ``#`` starts an inline comment at the start of a value or after whitespace."""
    return index == 0 or value[index - 1].isspace()


def strip_inline_comment(value: str) -> str:
    """The value without its trailing inline comment, leaving quoted text alone.

    A quote opens only where a scalar starts: at the start of the value or after
    ``[``, ``,`` or ``{``. Elsewhere, as in a possessive, it is an ordinary character.
    """
    # Splitting runs at C speed. Only a value with a possible comment start pays for the scan,
    # so an oversized value without one costs what plain text costs.
    if not _COMMENT_CANDIDATE.search(value):
        return value
    quote = ""
    index = 0
    while index < len(value):
        char = value[index]
        if quote:
            if char == "\\" and quote == '"':
                index += 2
                continue
            if char == quote:
                if quote == "'" and value[index : index + 2] == "''":
                    index += 2
                    continue
                quote = ""
        elif char == "#" and is_comment_start(value, index):
            return value[:index].rstrip()
        elif char in "\"'" and (index == 0 or value[:index].rstrip()[-1:] in "[,{"):
            quote = char
        index += 1
    return value


def date_value(key: str, value: str) -> str:
    """``value`` without its inline comment when ``key`` is a date key memory care reads."""
    return strip_inline_comment(value) if key in COMMENT_DATE_KEYS else value


def care_frontmatter(text: str) -> tuple[dict[str, Any], bool]:
    """Card frontmatter as memory care reads it: the default parse, with the comment rule on date keys.

    The default parser feeds search, recall and the hub's lexical scorer, so it stays as it is.
    Scan, plan and backfill call this instead. It strips the comment from each date key's line,
    then hands the text to the default parser, so every other field parses exactly as before.
    """
    from .memory_cmd import _parse_frontmatter

    if text.startswith("---\n"):
        lines = text.splitlines()
        for index in range(1, len(lines)):
            if lines[index].strip() == "---":
                break
            key, colon, value = lines[index].partition(":")
            if colon:
                lines[index] = f"{key}:{date_value(key.strip(), value.strip())}"
        text = "\n".join(lines)
    return _parse_frontmatter(text)


def closing_index(lines: list[str]) -> int | None:
    """Index of the line that closes the leading frontmatter block, or None when no line does.

    The scan parser also splits on a bare carriage return, so a fence that follows one is
    a fence there and not here.
    """
    return next((i for i, line in enumerate(lines[1:], start=1) if line.strip() == "---"), None)


def _key(line: str) -> str:
    return line.split(":", 1)[0].strip() if ":" in line else ""


def has_duplicate_keys(body: list[str]) -> bool:
    """True when a key, or two aliases of one field, appears on more than one line."""
    seen: set[str] = set()
    for line in body:
        key = _key(line).lower()
        if not key or line[:1].isspace() or key.startswith("#"):
            continue
        if key in seen or any(key in group and seen & group for group in _ALIAS_GROUPS):
            return True
        seen.add(key)
    return False


def write_fields(lines: list[str], closing: int | None, fields: dict[str, str], *, eol: str = "") -> list[str] | None:
    """Lines with ``fields`` written, or None when the write would be ambiguous.

    A field whose key already has a line gets that line replaced in place, so an
    empty or malformed value never leaves a duplicate. Filling a comment-only
    freshness line moves its comment above the date. A field with no line is
    inserted before the closing fence, followed by ``eol`` when the card's lines end in a CR
    that ``split("\\n")`` left on them. Every other line stays as it was. None
    means the card has no closing fence line, already holds duplicate keys, the line to replace is nested,
    continued onto later lines or spelled in another case, or an ``id`` or
    ``fingerprint`` or ``fresh_until`` line already holds a value.
    """
    if closing is None or has_duplicate_keys(lines[1:closing]):
        return None
    out = list(lines)
    freshness_note: tuple[int, str] | None = None
    appended: list[str] = []
    for field, value in fields.items():
        keys = FIELD_KEYS.get(field, (field,))
        lowered = {key.lower() for key in keys}
        hits = [i for i in range(1, closing) if _key(lines[i]).lower() in lowered]
        if not hits:
            appended.append(f"{field}: {value}{eol}")
            continue
        if any(lines[i][:1].isspace() or _key(lines[i]) not in keys for i in hits):
            return None
        index = min(hits, key=lambda i: keys.index(_key(lines[i])))
        if field in FILL_ONLY_EMPTY and strip_inline_comment(lines[index].split(":", 1)[1].strip()).strip("'\""):
            return None
        following = lines[index + 1] if index + 1 < closing else ""
        if following[:1] in (" ", "\t") or following.startswith("- "):
            return None
        key, _, raw = lines[index].partition(":")
        suffix = "\r" if raw.endswith("\r") else ""
        if field == "fresh_until" and "#" in raw:
            # Only empty (possibly quoted) values reach here. Keep the note on
            # its own line so readers of plain ISO dates can parse the value.
            freshness_note = (index, raw[raw.index("#") :])
        out[index] = f"{key}: {value}{suffix}"
    out[closing:closing] = appended
    if freshness_note is not None:
        out.insert(*freshness_note)
    return out


def fields_still_needed(meta: dict[str, Any], rel: str, candidate: dict[str, Any], text: str) -> dict[str, str]:
    """The candidate's fields that the card as it is now still needs.

    A backfill candidate is decided in one pass and written in a later one, so a
    card can change in between. A field that became valid is left alone, and a
    freshness date that would now sit before the review date is dropped.
    """
    from .card_fingerprint import content_fingerprint
    from .card_identity import card_identity

    values = {field: candidate[field] for field in candidate["fields"]}
    if "last_reviewed" in values and (first_review_date(meta) is not None or has_malformed_review_date(meta)):
        del values["last_reviewed"]
    if "fresh_until" in values:
        reviewed = first_review_date(
            meta | ({"last_reviewed": values["last_reviewed"]} if "last_reviewed" in values else {})
        )
        fresh = _parse_date(values["fresh_until"])
        if _parse_date(_frontmatter_value(meta, *FRESHNESS_KEYS)) is not None or (
            reviewed is not None and (fresh is None or fresh < reviewed)
        ):
            del values["fresh_until"]
    if "fingerprint" in values:
        if str(meta.get("fingerprint") or "").strip():
            del values["fingerprint"]
        else:
            values["fingerprint"] = content_fingerprint(text)
    if "id" in values and card_identity(meta, rel).explicit:
        del values["id"]
    return values
