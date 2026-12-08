"""Enabled memory-care repair replaces an empty or malformed key line in place (#3283).

Synthetic cards under ``tmp_path`` only. No real card or workspace is read.
"""

import os
from datetime import date

import pytest

from brigade import memory_care_fixes as fixes
from brigade import memory_care_journal as journal
from brigade import memory_care_tend as tend
from brigade import memory_cmd as care

TODAY = date(2026, 11, 13)
# The card's mtime is 2026-11-01, so repair derives that review date and 90 days of freshness.
MTIME = 1793491200
REVIEWED = "2026-11-01"
FRESH = "2027-01-30"
HEAD = "topic: A\nconfidence: high\nevidence: [README.md]\n"


def write_card(tmp_path, extra, *, newline="\n", final_newline=True):
    path = tmp_path / "memory/cards/a.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    text = f"---\n{HEAD}{extra}---\nUseful fact." + ("\n" if final_newline else "")
    path.write_bytes(text.replace("\n", newline).encode("utf-8"))
    os.utime(path, (MTIME, MTIME))
    (tmp_path / "README.md").write_text("Evidence.\n", encoding="utf-8")
    (tmp_path / "MEMORY.md").write_text("- [A](memory/cards/a.md)\n", encoding="utf-8")
    return path


def repair(tmp_path):
    return fixes.apply_fixes(tmp_path, care._config_or_default(tmp_path), today=TODAY)


def expected_bytes(extra, *, newline="\n", final_newline=True):
    text = f"---\n{HEAD}{extra}---\nUseful fact." + ("\n" if final_newline else "")
    return text.replace("\n", newline).encode("utf-8")


# Card lines, the same lines once repair has converged, and the passes that takes. With no created
# date the first pass writes only the review date, and the next pass derives freshness from it.
IN_PLACE = [
    pytest.param(
        "last_reviewed:\ncreated: 2026-01-01\n",
        f"last_reviewed: {REVIEWED}\ncreated: 2026-01-01\nfresh_until: {FRESH}\n",
        1,
        id="empty-review-key-with-created",
    ),
    pytest.param("last_reviewed:\n", f"last_reviewed: {REVIEWED}\nfresh_until: {FRESH}\n", 2, id="empty-review-key"),
    pytest.param(
        "last_reviewed:\nfresh_until:\n",
        f"last_reviewed: {REVIEWED}\nfresh_until: {FRESH}\n",
        2,
        id="empty-review-and-freshness-keys",
    ),
    pytest.param(
        "last_reviewed_at:\n",
        f"last_reviewed_at: {REVIEWED}\nfresh_until: {FRESH}\n",
        2,
        id="empty-review-alias",
    ),
    pytest.param("last_verified:\n", f"last_verified: {REVIEWED}\nfresh_until: {FRESH}\n", 2, id="empty-verified-key"),
    pytest.param(
        f"last_reviewed: {REVIEWED}\nfresh_until:\n",
        f"last_reviewed: {REVIEWED}\nfresh_until: {FRESH}\n",
        1,
        id="empty-freshness-key",
    ),
]


@pytest.mark.parametrize("extra,after,passes", IN_PLACE)
def test_repair_replaces_an_empty_key_in_place(tmp_path, extra, after, passes):
    path = write_card(tmp_path, extra)
    for _ in range(passes):
        assert repair(tmp_path)["applied"] == 1
    assert path.read_bytes() == expected_bytes(after)
    assert repair(tmp_path)["applied"] == 0
    meta, _ = care._parse_frontmatter(path.read_text(encoding="utf-8"))
    assert date.fromisoformat(care._frontmatter_value(meta, *care.FRESHNESS_KEYS)) >= care.first_review_date(meta)


def test_repair_keeps_the_comment_on_a_comment_only_freshness_key(tmp_path):
    path = write_card(tmp_path, f"last_reviewed: {REVIEWED}\nfresh_until:   # todo  \n", newline="\r\n")
    before = path.read_bytes()
    assert repair(tmp_path)["applied"] == 1
    assert path.read_bytes() == before.replace(b"fresh_until:   # todo  ", b"# todo  \r\nfresh_until: 2027-01-30", 1)
    assert repair(tmp_path)["applied"] == 0


@pytest.mark.parametrize("newline", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize("final_newline", [True, False], ids=["trailing-newline", "no-trailing-newline"])
def test_undo_of_an_in_place_replacement_restores_the_original_bytes(tmp_path, newline, final_newline):
    extra = "last_reviewed:\ncreated: 2026-01-01\nfresh_until:\n"
    path = write_card(tmp_path, extra, newline=newline, final_newline=final_newline)
    before = path.read_bytes()
    assert before == expected_bytes(extra, newline=newline, final_newline=final_newline)
    result = repair(tmp_path)
    assert result["applied"] == 1
    after = f"last_reviewed: {REVIEWED}\ncreated: 2026-01-01\nfresh_until: {FRESH}\n"
    assert path.read_bytes() == expected_bytes(after, newline=newline, final_newline=final_newline)
    decision = next(d for d in journal.entries(tmp_path) if d.kind == "fix")
    # The journal keeps the card as it was, not as the repair left it.
    assert journal.before_bytes(tmp_path, decision, "memory/cards/a.md") == before
    tend.undo(tmp_path, decision.decision_id)
    assert path.read_bytes() == before
    assert not os.path.exists(path.with_name("a.md.tmp"))


@pytest.mark.parametrize(
    "extra",
    [
        "fresh_until:\nfresh_until: junk\n",
        f"last_reviewed: {REVIEWED}\nfresh_until:\nfresh_until:\n",
        f"last_reviewed: {REVIEWED}\nfresh_until:\nexpires_at: junk\n",
        "last_reviewed:\nreviewed_at:\n",
        "tags: [a]\ntags: [b]\nlast_reviewed:\n",
    ],
)
def test_a_card_with_duplicate_keys_stays_refused_and_byte_identical(tmp_path, extra):
    path = write_card(tmp_path, extra)
    before = path.read_bytes()
    result = repair(tmp_path)
    assert result["applied"] == 0
    assert path.read_bytes() == before
    assert not [d for d in journal.entries(tmp_path) if d.kind == "fix"]
    for kind in ("missing-reviewed", "missing-freshness"):
        item = {"card_file": "memory/cards/a.md", "issue_type": kind}
        with pytest.raises(fixes.FixRefused, match="^frontmatter-refused$"):
            fixes.prepare(tmp_path, care._config_or_default(tmp_path), item, TODAY)


@pytest.mark.parametrize("newline", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize("final_newline", [True, False], ids=["trailing-newline", "no-trailing-newline"])
def test_a_card_with_well_formed_keys_is_byte_identical_after_repair(tmp_path, newline, final_newline):
    path = write_card(
        tmp_path,
        f"last_reviewed: {REVIEWED}\nfresh_until: 2027-01-01 # kept\n",
        newline=newline,
        final_newline=final_newline,
    )
    before = path.read_bytes()
    result = repair(tmp_path)
    assert result["applied"] == 0
    assert path.read_bytes() == before
    assert not journal.entries(tmp_path)


@pytest.mark.parametrize("key", ["FRESH_UNTIL", "Fresh_Until"])
def test_a_key_spelled_in_another_case_is_never_given_a_second_line(tmp_path, key):
    path = write_card(tmp_path, f"last_reviewed: {REVIEWED}\n{key}:\n")
    before = path.read_bytes()
    result = repair(tmp_path)
    assert result["applied"] == 0
    assert path.read_bytes() == before
    item = {"card_file": "memory/cards/a.md", "issue_type": "missing-freshness"}
    with pytest.raises(fixes.FixRefused, match="^already-present$"):
        fixes.prepare(tmp_path, care._config_or_default(tmp_path), item, TODAY)


def test_a_valid_date_with_an_inline_comment_is_not_repaired(tmp_path):
    path = write_card(tmp_path, f"last_reviewed: {REVIEWED} # ok\nfresh_until: 2027-01-01 # ok\n")
    before = path.read_bytes()
    assert repair(tmp_path)["applied"] == 0
    assert path.read_bytes() == before


@pytest.mark.parametrize(
    "extra",
    [
        f"last_reviewed: {REVIEWED}\nfresh_until: junk\n",
        f"last_reviewed: {REVIEWED}\nfresh_until: soon\n",
        f"last_reviewed: {REVIEWED}\nexpires: never\n",
        f"last_reviewed: {REVIEWED}\nexpires_at: junk\n",
        f"last_reviewed: {REVIEWED}\nfreshness_until: '2026-13-45'\n",
    ],
)
def test_a_non_empty_freshness_value_that_is_not_a_date_is_refused_and_left_byte_identical(tmp_path, extra):
    path = write_card(tmp_path, extra)
    before = path.read_bytes()
    result = repair(tmp_path)
    assert result["applied"] == 0
    assert result["skipped"] >= 1
    # The plan already blocks the item, so apply reports the generic reason. The specific one is below.
    assert result["reasons"] == {"blocked": result["skipped"]}
    assert path.read_bytes() == before
    assert not [d for d in journal.entries(tmp_path) if d.kind == "fix"]
    item = {"card_file": "memory/cards/a.md", "issue_type": "missing-freshness"}
    with pytest.raises(fixes.FixRefused, match="^requires-operator-freshness-date$"):
        fixes.prepare(tmp_path, care._config_or_default(tmp_path), item, TODAY)


def test_a_non_date_freshness_line_stays_while_a_missing_review_date_on_the_same_card_is_written(tmp_path):
    # Repair works per issue, so only the freshness item is refused. Backfill is different: it skips the whole card.
    path = write_card(tmp_path, "fresh_until: junk\n")
    assert repair(tmp_path)["applied"] == 1
    assert path.read_bytes() == expected_bytes(f"fresh_until: junk\nlast_reviewed: {REVIEWED}\n")
    again = repair(tmp_path)
    assert again["applied"] == 0 and path.read_bytes() == expected_bytes(
        f"fresh_until: junk\nlast_reviewed: {REVIEWED}\n"
    )
