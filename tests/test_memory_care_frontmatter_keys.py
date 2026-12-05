"""Memory care reads and writes card frontmatter with one rule (#3283).

Synthetic cards under ``tmp_path`` only. No real card or workspace is read.
"""

import json
import re
import sys
from datetime import date

import pytest

from tests.memory_read_fixtures import automatic_archive_test_mode as automatic_archive_test_mode
from tests.memory_read_fixtures import coverage
from tests.memory_read_fixtures import signed_memory_authority as signed_memory_authority
from tests.memory_read_fixtures import windows_scheduler as windows_scheduler

from brigade import memory_care_fixes as fixes
from brigade import memory_care_retire as retire
from brigade import memory_care_tend as tend
from brigade import memory_cmd
from brigade.memory_care_frontmatter import care_frontmatter

CARD_ID = "card-11111111-1111-4111-8111-111111111111"
EXISTING_KEYS = {"topic": "case", "confidence": "high", "evidence": "[README.md]"}


def write_card(tmp_path, extra="", *, name="case", newline="\n", final_newline=True, with_id=True, topic="case"):
    path = tmp_path / "memory" / "cards" / f"{name}.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    keys = {**EXISTING_KEYS, "topic": topic, **({"id": CARD_ID} if with_id else {})}
    head = "".join(f"{k}: {v}\n" for k, v in keys.items()) + extra
    text = f"---\n{head}---\nUseful fact." + ("\n" if final_newline else "")
    path.write_bytes(text.replace("\n", newline).encode("utf-8"))
    return path


def backfill(tmp_path, capsys, *, apply=True):
    assert memory_cmd.backfill(target=tmp_path, apply=apply, json_output=True) == 0
    return json.loads(capsys.readouterr().out)


def frontmatter(path):
    text = path.read_text(encoding="utf-8")
    return text.split("\n---\n", 1)[0].splitlines()[1:]


def assert_written_cleanly(path):
    """No key twice, and no freshness date earlier than the review date."""
    keys = [line.split(":", 1)[0] for line in frontmatter(path) if ":" in line]
    assert len(keys) == len(set(keys)), keys
    meta, _ = care_frontmatter(path.read_text(encoding="utf-8"))
    reviewed = memory_cmd.first_review_date(meta)
    fresh = memory_cmd._parse_date(memory_cmd._frontmatter_value(meta, *memory_cmd.FRESHNESS_KEYS))
    assert reviewed is not None and fresh is not None and fresh >= reviewed


@pytest.mark.parametrize(
    "extra,replaced",
    [
        ("last_reviewed:\ncreated: 2026-01-01\n", "last_reviewed"),
        ("last_reviewed:\n", "last_reviewed"),
        ("last_reviewed:\nfresh_until:\n", "last_reviewed"),
        ("last_reviewed_at:\ncreated: 2026-01-01\n", "last_reviewed_at"),
        ("last_verified:\n", "last_verified"),
        ("last_reviewed: 2026-11-01\nfresh_until:\n", "fresh_until"),
        ("created: 2026-01-01\nexpires_at:\n", "expires_at"),
        ("last_reviewed: 2026-11-01\nfresh_until: 2026-11-01 # note\n", None),
    ],
)
def test_backfill_replaces_an_empty_key_in_place(tmp_path, capsys, extra, replaced):
    path = write_card(tmp_path, extra)
    before = frontmatter(path)
    payload = backfill(tmp_path, capsys)
    assert payload["written_count"] == 1
    if replaced is None:
        # A valid date with an inline comment is not rewritten.
        assert extra.splitlines()[-1] in frontmatter(path)
        return
    after = frontmatter(path)
    # The replaced key keeps its position, so no line moved or doubled.
    position = next(i for i, line in enumerate(before) if line.split(":", 1)[0] == replaced)
    assert after[position].startswith(f"{replaced}: ")
    assert after[position].split(": ", 1)[1].strip()
    assert [line.split(":", 1)[0] for line in after].count(replaced) == 1
    assert after[:position] == before[:position]
    assert_written_cleanly(path)


def test_empty_review_key_with_created_gets_a_review_date_and_a_live_freshness_date(tmp_path, capsys):
    path = write_card(tmp_path, "last_reviewed:\ncreated: 2026-01-01\n")
    payload = backfill(tmp_path, capsys, apply=False)
    item = payload["candidates"][0]
    # Freshness comes from the new review date, not from the old created date.
    assert item["last_reviewed"] >= "2026-01-02"
    assert item["fresh_until"] > item["last_reviewed"]
    assert "last_reviewed" in item["fields"] and "fresh_until" in item["fields"]
    backfill(tmp_path, capsys)
    assert_written_cleanly(path)


def test_inline_comment_on_a_valid_date_derives_freshness_from_it(tmp_path, capsys):
    path = write_card(tmp_path, "last_reviewed: 2026-01-01 # ok\n")
    payload = backfill(tmp_path, capsys)
    item = payload["candidates"][0]
    assert "last_reviewed" not in item["fields"]
    assert item["fresh_until"] == "2026-04-01"
    assert "last_reviewed: 2026-01-01 # ok" in frontmatter(path)
    assert_written_cleanly(path)


def test_empty_id_and_fingerprint_are_replaced_not_repeated(tmp_path, capsys):
    path = write_card(tmp_path, "last_reviewed: 2026-11-01\nfresh_until: 2027-01-01\nfingerprint:\n", with_id=False)
    path.write_bytes(path.read_bytes().replace(b"topic: case\n", b"topic: case\nid:\n"))
    backfill(tmp_path, capsys)
    keys = [line.split(":", 1)[0] for line in frontmatter(path) if ":" in line]
    assert keys.count("id") == 1 and keys.count("fingerprint") == 1
    meta, _ = memory_cmd._parse_frontmatter(path.read_text(encoding="utf-8"))
    assert meta["id"].startswith("card-") and len(meta["fingerprint"]) == 64


@pytest.mark.parametrize(
    "extra",
    [
        "fresh_until:\nfresh_until: junk\n",
        "last_reviewed:\nlast_reviewed:\n",
        "last_reviewed:\nreviewed_at:\n",
        "created: 2026-01-01\nexpires_at: junk\nfresh_until:\n",
        "tags: [a]\ntags: [b]\n",
    ],
)
def test_a_card_with_duplicate_keys_is_refused_and_left_byte_identical(tmp_path, capsys, extra):
    path = write_card(tmp_path, extra)
    before = path.read_bytes()
    payload = backfill(tmp_path, capsys)
    assert payload["written_count"] == 0
    assert payload["skipped_unsafe_frontmatter"] == 1
    assert path.read_bytes() == before
    # The plan and the apply agree.
    assert payload["candidate_count"] == 0


@pytest.mark.parametrize("final_newline", [True, False], ids=["trailing-newline", "no-trailing-newline"])
def test_an_lf_card_with_well_formed_keys_is_byte_identical_after_backfill(tmp_path, capsys, final_newline):
    path = write_card(
        tmp_path,
        "last_reviewed: 2026-11-01\nfresh_until: 2027-01-01\nfingerprint: already-set\n",
        final_newline=final_newline,
    )
    before = path.read_bytes()
    payload = backfill(tmp_path, capsys)
    assert payload["candidate_count"] == 0 and payload["written_count"] == 0
    assert payload["skipped_no_frontmatter"] == 0
    assert path.read_bytes() == before


@pytest.mark.skipif(sys.platform == "win32", reason="card reads translate CRLF to LF on Windows")
@pytest.mark.parametrize("final_newline", [True, False], ids=["trailing-newline", "no-trailing-newline"])
def test_a_crlf_card_is_skipped_by_the_scan_and_so_never_rewritten(tmp_path, capsys, final_newline):
    # The scan parser needs a "---\n" first line, so a CRLF card is counted as having no
    # frontmatter. This checks that skip, not the writer. The writer's line endings are
    # covered by the mixed-ending and newline tests below.
    path = write_card(
        tmp_path,
        "last_reviewed:\nfresh_until: junk\n",
        newline="\r\n",
        final_newline=final_newline,
    )
    before = path.read_bytes()
    payload = backfill(tmp_path, capsys)
    assert payload["skipped_no_frontmatter"] == 1
    assert payload["candidate_count"] == 0 and payload["written_count"] == 0
    assert path.read_bytes() == before


@pytest.mark.skipif(sys.platform == "win32", reason="backfill writes the platform newline on Windows")
@pytest.mark.parametrize("final_newline", [True, False], ids=["trailing-newline", "no-trailing-newline"])
def test_backfill_replacement_changes_only_the_replaced_line(tmp_path, capsys, final_newline):
    path = write_card(
        tmp_path,
        "last_reviewed: 2026-11-01\nfresh_until:\nfingerprint: already-set\n",
        final_newline=final_newline,
    )
    before = path.read_bytes()
    backfill(tmp_path, capsys)
    after = path.read_bytes()
    assert before.replace(b"fresh_until:\n", b"") == after.replace(
        next(line for line in after.split(b"\n") if line.startswith(b"fresh_until: ")) + b"\n", b""
    )
    assert after.endswith(b"Useful fact.\n" if final_newline else b"Useful fact.")


@pytest.mark.parametrize(
    "extra",
    ["notes: |\n  fresh_until:\n  keep this\n", "fresh_until:\n  - a\n", "Fresh_Until: 2026-01-01\n"],
)
def test_nested_continued_or_recased_keys_are_refused_without_a_write(tmp_path, capsys, extra):
    path = write_card(tmp_path, "last_reviewed: 2026-11-01\n" + extra)
    before = path.read_bytes()
    payload = backfill(tmp_path, capsys)
    assert payload["skipped_unsafe_frontmatter"] == 1
    assert path.read_bytes() == before


VALUES = [
    ("2026-01-01 # ok", "2026-01-01"),
    ("'2026-01-01' # ok", "2026-01-01"),
    ('"2026-01-01"  # ok', "2026-01-01"),
    ("# only a comment", ""),
    ("", ""),
    ("https://example.invalid/page#frag", "https://example.invalid/page#frag"),
    ("a#b", "a#b"),
    ('"keep # inside"', "keep # inside"),
]


@pytest.mark.parametrize("raw,expected", VALUES)
def test_care_parse_strips_an_inline_comment(raw, expected):
    meta, ok = care_frontmatter(f"---\nlast_reviewed: {raw}\n---\nBody.\n")
    assert ok and meta["last_reviewed"] == expected


@pytest.mark.parametrize("raw,expected", VALUES)
def test_fix_parser_strips_an_inline_comment(raw, expected):
    assert fixes.plain_frontmatter(f"---\nlast_reviewed: {raw}\n---\nBody.\n")["last_reviewed"] == expected


@pytest.mark.parametrize("raw", [value for value, _ in VALUES])
def test_both_parsers_read_the_same_value(raw):
    text = f"---\nlast_reviewed: {raw}\n---\nBody.\n"
    scanned, _ = care_frontmatter(text)
    assert scanned["last_reviewed"] == fixes.plain_frontmatter(text)["last_reviewed"]


@pytest.mark.parametrize(
    "line,key,expected",
    [
        ("title: ['a', # c ]", "title", "['a', # c ]"),
        ("tags: ['a' # b ']", "tags", "['a' # b ']"),
        ("title: Plain # not stripped", "title", "Plain # not stripped"),
        (f"id: {CARD_ID} # pinned", "id", f"{CARD_ID} # pinned"),
        ("summary: one # two", "summary", "one # two"),
    ],
)
@pytest.mark.parametrize("parse", [memory_cmd._parse_frontmatter, care_frontmatter], ids=["default", "care"])
def test_the_comment_rule_does_not_change_what_search_and_recall_read(parse, line, key, expected):
    # Search, recall and the hub's lexical scorer read these fields through the same parser,
    # and the hub is pinned to it. Only the date keys that memory care reads get the rule.
    meta, _ = parse(f"---\n{line}\n---\nBody.\n")
    assert meta[key] == expected


@pytest.mark.parametrize("key", ["last_reviewed", "last_reviewed_at", "reviewed_at", "last_verified"])
@pytest.mark.parametrize("raw", ["2026-01-01 # ok", "2026-01-01\t# ok", "'2026-01-01' # ok"])
def test_every_review_freshness_and_created_key_takes_the_comment_rule(key, raw):
    meta, _ = care_frontmatter(f"---\n{key}: {raw}\n---\nBody.\n")
    assert memory_cmd._parse_date(meta[key]) == date(2026, 1, 1)
    for other in ("fresh_until", "expires_at", "expires", "freshness_until", "created"):
        meta, _ = care_frontmatter(f"---\n{other}: {raw}\n---\nBody.\n")
        assert memory_cmd._parse_date(meta[other]) == date(2026, 1, 1)


@pytest.mark.parametrize(
    "raw,kept",
    [
        ('"2026-01-01 # not a comment"', "2026-01-01 # not a comment"),
        ("'2026-02-01#x'", "2026-02-01#x"),
        ("'2026-02-01 #x'", "2026-02-01 #x"),
        ("2026-02-01#x", "2026-02-01#x"),
        ("[1]#x", "[1]#x"),
    ],
)
def test_a_hash_inside_quotes_or_glued_to_a_value_is_never_cut(raw, kept):
    for key in ("last_reviewed", "fresh_until", "created"):
        text = f"---\n{key}: {raw}\n---\nBody.\n"
        scanned, _ = care_frontmatter(text)
        assert scanned[key] == kept
        assert fixes.plain_frontmatter(text)[key] == kept
        # The value is judged the way it was before: it is not a date, and it is not shortened to one.
        assert memory_cmd._parse_date(scanned[key]) is None


def test_a_quoted_comment_lookalike_stays_a_malformed_review_date():
    from brigade.memory_care_dates import has_malformed_review_date

    meta, _ = care_frontmatter('---\nlast_reviewed: "2026-01-01 # not a comment"\n---\nBody.\n')
    assert has_malformed_review_date(meta)


def test_strip_inline_comment_follows_quotes_for_the_odd_shapes():
    from brigade.memory_care_frontmatter import strip_inline_comment

    assert strip_inline_comment("[1]#x") == "[1]#x"
    assert strip_inline_comment("['a #b', c] # d") == "['a #b', c]"
    assert strip_inline_comment('"a # b" # c') == '"a # b"'
    assert strip_inline_comment("'it''s # q' # c") == "'it''s # q'"
    # Outside any quote the rule applies, so this one is a real comment.
    assert strip_inline_comment("['a' # b ']") == "['a'"


def test_comment_strip_returns_a_value_without_a_comment_start_untouched():
    from brigade.memory_care_frontmatter import strip_inline_comment

    long_value = "[" + ", ".join(["'x'"] * 50_000) + "]"
    assert strip_inline_comment(long_value) is long_value
    assert strip_inline_comment(long_value + " # note") == long_value
    assert strip_inline_comment("a # note") == "a"


def candidate_pass(tmp_path):
    config = memory_cmd._config_or_default(tmp_path)
    candidates, _, _ = memory_cmd._backfill_candidates(tmp_path, config)
    assert len(candidates) == 1
    return candidates[0]


def lines_of(path):
    return path.read_text(encoding="utf-8").split("\n")


def test_a_field_that_became_valid_after_the_candidate_pass_is_not_overwritten(tmp_path):
    path = write_card(tmp_path, "last_reviewed:\nfresh_until:\n")
    candidate = candidate_pass(tmp_path)
    assert {"last_reviewed", "fresh_until", "fingerprint"} <= set(candidate["fields"])
    # Someone fills both dates between the two steps.
    path.write_bytes(
        path.read_bytes()
        .replace(b"last_reviewed:\n", b"last_reviewed: 2026-11-20\n")
        .replace(b"fresh_until:\n", b"fresh_until: 2027-02-18\n")
    )
    assert memory_cmd._backfill_write(tmp_path, candidate) is True
    after = lines_of(path)
    assert "last_reviewed: 2026-11-20" in after and "fresh_until: 2027-02-18" in after
    assert [line.split(":", 1)[0] for line in after if ":" in line].count("fresh_until") == 1
    # Only the field that is still absent is written.
    assert any(line.startswith("fingerprint: ") for line in after)


def test_a_card_with_nothing_left_to_write_is_left_byte_identical(tmp_path):
    path = write_card(tmp_path, "last_reviewed:\nfresh_until:\n", with_id=False)
    candidate = candidate_pass(tmp_path)
    assert {"last_reviewed", "fresh_until", "fingerprint", "id"} <= set(candidate["fields"])
    path.write_bytes(
        path.read_bytes()
        .replace(b"last_reviewed:\n", b"last_reviewed: 2026-11-20\n")
        .replace(
            b"fresh_until:\n", b"fresh_until: 2027-02-18\nfingerprint: set-by-hand\nid: " + CARD_ID.encode() + b"\n"
        )
    )
    before = path.read_bytes()
    assert memory_cmd._backfill_write(tmp_path, candidate) is False
    assert path.read_bytes() == before


def test_a_key_that_appeared_after_the_candidate_pass_is_not_appended_again(tmp_path):
    path = write_card(tmp_path, "last_reviewed: 2026-11-01\nfingerprint: already-set\n")
    candidate = candidate_pass(tmp_path)
    assert candidate["fields"] == ["fresh_until"]
    path.write_bytes(path.read_bytes().replace(b"---\nUseful", b"fresh_until: 2027-03-03\n---\nUseful"))
    before = path.read_bytes()
    assert memory_cmd._backfill_write(tmp_path, candidate) is False
    assert path.read_bytes() == before


def test_a_review_date_set_after_the_candidate_pass_never_gets_an_earlier_freshness_date(tmp_path):
    path = write_card(tmp_path, "last_reviewed:\nfingerprint: already-set\n")
    candidate = candidate_pass(tmp_path)
    assert {"last_reviewed", "fresh_until"} <= set(candidate["fields"])
    path.write_bytes(path.read_bytes().replace(b"last_reviewed:\n", b"last_reviewed: 2099-01-01\n"))
    before = path.read_bytes()
    assert memory_cmd._backfill_write(tmp_path, candidate) is False
    assert path.read_bytes() == before


@pytest.mark.parametrize(
    "id_line",
    ["id: legacy-name", "id: &anchor legacy-name", "id: *alias", "id: 'legacy-name'", "id: legacy-name # note"],
)
def test_a_non_empty_non_canonical_id_is_never_replaced(tmp_path, capsys, id_line):
    path = write_card(tmp_path, "last_reviewed: 2026-11-01\nfresh_until: 2027-01-01\nfingerprint: already-set\n")
    path.write_bytes(path.read_bytes().replace(f"id: {CARD_ID}".encode(), id_line.encode()))
    before = path.read_bytes()
    payload = backfill(tmp_path, capsys)
    assert payload["written_count"] == 0 and payload["candidate_count"] == 0
    assert payload["skipped_unsafe_frontmatter"] == 1
    assert path.read_bytes() == before
    assert [line.split(":", 1)[0] for line in lines_of(path)].count("id") == 1


def test_a_non_empty_id_stops_the_whole_card_not_only_the_id(tmp_path, capsys):
    path = write_card(tmp_path, "last_reviewed:\nfresh_until:\n")
    path.write_bytes(path.read_bytes().replace(f"id: {CARD_ID}".encode(), b"id: legacy-name"))
    before = path.read_bytes()
    payload = backfill(tmp_path, capsys)
    assert payload["skipped_unsafe_frontmatter"] == 1 and payload["written_count"] == 0
    assert path.read_bytes() == before


def test_the_writer_fills_an_id_or_fingerprint_line_only_while_it_is_empty():
    from brigade.memory_care_frontmatter import write_fields

    lines = ["---", "id:", "fingerprint: abc", "---", "Body."]
    assert write_fields(lines, 3, {"id": "card-new"}) == ["---", "id: card-new", "fingerprint: abc", "---", "Body."]
    assert write_fields(lines, 3, {"fingerprint": "new"}) is None
    assert write_fields(["---", 'id: ""', "---"], 2, {"id": "card-new"}) == ["---", "id: card-new", "---"]


def test_the_durable_receipt_records_the_unsafe_skip_count(tmp_path, capsys):
    write_card(tmp_path, "tags: [a]\ntags: [b]\n", name="unsafe", topic="unsafe")
    write_card(tmp_path, "", name="plain", with_id=False, topic="plain")
    dry = backfill(tmp_path, capsys, apply=False)
    assert dry["skipped_unsafe_frontmatter"] == 1
    assert dry["identity_receipt"]["skipped_unsafe_frontmatter"] == 1
    receipts = tmp_path / ".brigade" / "memory-care" / "backfills"
    assert json.loads((receipts / "dry-run-mapping.json").read_text())["skipped_unsafe_frontmatter"] == 1
    applied = backfill(tmp_path, capsys)
    assert applied["written_count"] == 1
    stamped = [p for p in receipts.glob("*.json") if p.name != "dry-run-mapping.json"]
    assert len(stamped) == 1
    assert json.loads(stamped[0].read_text())["skipped_unsafe_frontmatter"] == 1


def test_an_apply_that_skips_every_card_as_unsafe_still_writes_a_receipt(tmp_path, capsys):
    path = write_card(tmp_path, "tags: [a]\ntags: [b]\n", name="unsafe", topic="unsafe")
    before = path.read_bytes()
    payload = backfill(tmp_path, capsys)
    assert payload["candidate_count"] == 0 and payload["skipped_unsafe_frontmatter"] == 1
    receipts = tmp_path / ".brigade" / "memory-care" / "backfills"
    stamped = [p for p in receipts.glob("*.json") if p.name != "dry-run-mapping.json"]
    assert len(stamped) == 1
    assert payload["receipt_path"] == str(stamped[0])
    receipt = json.loads(stamped[0].read_text())
    assert receipt["skipped_unsafe_frontmatter"] == 1
    assert receipt["written_count"] == 0 and receipt["refused_count"] == 0
    assert receipt["dry_run"] is False
    assert receipt["identity_mapping"] == []
    assert path.read_bytes() == before


def test_a_dry_run_that_skips_every_card_as_unsafe_writes_no_receipt(tmp_path, capsys):
    write_card(tmp_path, "tags: [a]\ntags: [b]\n", name="unsafe", topic="unsafe")
    payload = backfill(tmp_path, capsys, apply=False)
    assert payload["candidate_count"] == 0 and payload["skipped_unsafe_frontmatter"] == 1
    assert payload["receipt_path"] is None
    assert not (tmp_path / ".brigade" / "memory-care" / "backfills").exists()


def test_the_printed_backfill_output_names_the_unsafe_skip_count(tmp_path, capsys):
    write_card(tmp_path, "tags: [a]\ntags: [b]\n", name="unsafe")
    assert memory_cmd.backfill(target=tmp_path) == 0
    assert "skipped_unsafe_frontmatter: 1" in capsys.readouterr().out


@pytest.mark.skipif(sys.platform == "win32", reason="card reads translate CRLF to LF on Windows")
def test_a_card_with_mixed_line_endings_changes_only_the_replaced_line(tmp_path, capsys):
    path = tmp_path / "memory" / "cards" / "mixed.md"
    path.parent.mkdir(parents=True)
    before = (
        f"---\ntopic: case\r\nid: {CARD_ID}\r\nlast_reviewed: 2026-11-01\r\n"
        "fresh_until:\r\nfingerprint: already-set\r\n---\r\nUseful fact.\r\n"
    ).encode()
    path.write_bytes(before)
    payload = backfill(tmp_path, capsys)
    assert payload["written_count"] == 1
    after = path.read_bytes()
    assert after.startswith(b"---\ntopic: case\r\n")
    assert b"\r\r" not in after
    assert after.endswith(b"fingerprint: already-set\r\n---\r\nUseful fact.\r\n")
    assert before.replace(b"fresh_until:\r\n", b"") == re.sub(rb"fresh_until: [0-9-]+\r\n", b"", after)


@pytest.mark.skipif(sys.platform != "win32", reason="card reads translate CRLF to LF only on Windows")
def test_a_crlf_card_with_an_empty_freshness_key_comes_back_crlf_with_only_that_line_changed(tmp_path, capsys):
    # On Windows the scan reads a CRLF card as frontmatter, so backfill reaches it. CRLF in, CRLF out.
    # This pins nothing about an LF card.
    path = write_card(tmp_path, "last_reviewed: 2026-11-01\nfresh_until:\nfingerprint: already-set\n", newline="\r\n")
    before = path.read_bytes()
    payload = backfill(tmp_path, capsys)
    assert payload["written_count"] == 1 and payload["skipped_no_frontmatter"] == 0
    assert path.read_bytes() == before.replace(b"fresh_until:\r\n", b"fresh_until: 2027-01-30\r\n")


def test_the_default_parse_leaves_a_date_comment_unparsed_as_on_main():
    # The default parser feeds retirement, search and the hub's lexical scorer, so it never
    # takes the comment rule. Only the care wrapper does.
    text = "---\nexpires_at: 2026-01-01 # n\nlast_reviewed: 2026-01-01 # ok\n---\nBody.\n"
    default, _ = memory_cmd._parse_frontmatter(text)
    assert default["expires_at"] == "2026-01-01 # n"
    assert default["last_reviewed"] == "2026-01-01 # ok"
    assert memory_cmd._parse_date(default["expires_at"]) is None
    care, _ = care_frontmatter(text)
    assert care["expires_at"] == "2026-01-01" and care["last_reviewed"] == "2026-01-01"


def test_a_date_with_an_inline_comment_is_not_a_retire_candidate(tmp_path):
    # Retirement reads expiry through the default parse, which does not strip a comment, so a
    # commented date is not a date here. Memory care's own comment rule must not widen retirement.
    path = tmp_path / "memory/cards/old.md"
    path.parent.mkdir(parents=True)
    path.write_text("---\ncard_id: old\nexpires_at: 2026-01-01 # n\n---\nEnded\n")
    coverage(tmp_path, date(2026, 1, 1), date(2026, 11, 12))
    cfg, tc = memory_cmd.MemoryCareConfig(), tend.TendConfig()
    assert retire.plan(tmp_path, cfg, tc, today=date(2026, 11, 12))["candidates"] == []
    path.write_text("---\ncard_id: old\nexpires_at: 2026-01-01\n---\nEnded\n")
    assert len(retire.plan(tmp_path, cfg, tc, today=date(2026, 11, 12))["candidates"]) == 1


@pytest.mark.parametrize(
    "extra",
    [
        "last_reviewed: 2026-11-01\nfresh_until: junk\n",
        "last_reviewed: 2026-11-01\nfresh_until: soon\n",
        "created: 2026-01-01\nfresh_until: junk\n",
        "created: 2026-01-01\nexpires: never\n",
        "created: 2026-01-01\nexpires_at: junk\n",
        "created: 2026-01-01\nfreshness_until: '2026-13-45'\n",
    ],
)
def test_a_non_empty_freshness_value_that_is_not_a_date_is_refused_and_left_byte_identical(tmp_path, capsys, extra):
    path = write_card(tmp_path, extra)
    before = path.read_bytes()
    payload = backfill(tmp_path, capsys)
    # Not rewritten in place, and no second freshness line is appended either.
    assert payload["written_count"] == 0
    assert payload["skipped_unsafe_frontmatter"] == 1
    assert path.read_bytes() == before
    # The dry run reports the same card as unsafe, so the plan matches what apply does.
    assert backfill(tmp_path, capsys, apply=False)["skipped_unsafe_frontmatter"] == 1


def test_a_closing_fence_after_a_lone_carriage_return_is_skipped_not_a_crash(tmp_path, capsys):
    # The scan parser splits on a bare CR, so it sees this fence. The writer splits on LF only and
    # finds none, so the card is unsafe to write. A dry run and an apply both leave it alone.
    path = tmp_path / "memory" / "cards" / "case.md"
    path.parent.mkdir(parents=True)
    path.write_bytes(b"---\ntopic: case\nconfidence: high\nevidence: [README.md]\r---\nUseful fact.\n")
    before = path.read_bytes()
    for apply in (False, True):
        payload = backfill(tmp_path, capsys, apply=apply)
        assert payload["written_count"] == 0
        assert payload["skipped_unsafe_frontmatter"] == 1
        assert path.read_bytes() == before


def test_scan_reads_a_commented_review_and_freshness_date_as_present(tmp_path):
    # Pins the scan call site: the default parse reads these dates as malformed, so it would
    # report both dates missing.
    path = write_card(tmp_path, "last_reviewed: 2026-01-01 # ok\nfresh_until: 2027-01-01 # ok\n")
    payload = memory_cmd._scan_payload(tmp_path, memory_cmd._config_or_default(tmp_path))
    rel = path.relative_to(tmp_path).as_posix()
    kinds = {issue["issue_type"] for issue in payload["issues"] if issue["file"] == rel}
    assert "missing-reviewed" not in kinds and "missing-freshness" not in kinds
    row = next(row for row in payload["cards"] if row["file"] == rel)
    assert row["last_reviewed"] == "2026-01-01" and row["fresh_until"] == "2027-01-01"


def test_backfill_write_reads_a_commented_date_that_appeared_after_the_candidate_pass(tmp_path):
    # Pins the _backfill_write call site. The candidate pass saw empty keys, then the dates arrived
    # with comments. Read the way scan reads them they are valid, so both lines stay as they are
    # and only the fingerprint is written. The default parse would see a malformed freshness
    # value, drop the whole write as unsafe and leave the fingerprint out.
    path = write_card(tmp_path, "last_reviewed:\nfresh_until:\n")
    candidate = candidate_pass(tmp_path)
    assert {"last_reviewed", "fresh_until", "fingerprint"} <= set(candidate["fields"])
    path.write_bytes(
        path.read_bytes()
        .replace(b"last_reviewed:\n", b"last_reviewed: 2026-01-01 # ok\n")
        .replace(b"fresh_until:\n", b"fresh_until: 2026-06-01 # ok\n")
    )
    before = lines_of(path)
    assert memory_cmd._backfill_write(tmp_path, candidate) is True
    after = lines_of(path)
    assert "last_reviewed: 2026-01-01 # ok" in after and "fresh_until: 2026-06-01 # ok" in after
    keys = [line.split(":", 1)[0] for line in after]
    assert keys.count("last_reviewed") == 1 and keys.count("fresh_until") == 1
    assert [line for line in after if not line.startswith("fingerprint:")] == before
    assert len(next(line for line in after if line.startswith("fingerprint:")).split(": ")[1]) == 64


def test_plan_reads_a_commented_review_date_as_valid(tmp_path):
    # Pins the plan call site. With automatic repair on, plan_item defers to the repair parser, so
    # this runs planning-only. The default parse reads the date as malformed, which would block the
    # missing-reviewed item for the operator and give the missing-freshness item no derived date.
    (tmp_path / ".brigade").mkdir()
    (tmp_path / ".brigade" / "memory-care.toml").write_text("[tend]\nenabled = false\n", encoding="utf-8")
    path = write_card(tmp_path, "last_reviewed: 2026-01-01 # ok\n")
    config = memory_cmd._config_or_default(tmp_path)
    rel = path.relative_to(tmp_path).as_posix()
    from brigade.memory_care_plan import plan_item

    def item(kind):
        return plan_item({"file": rel, "issue_type": kind}, target=tmp_path, scan_date="2026-11-13", config=config)

    assert item("missing-reviewed")["blockers"] == ["requires-current-evidence-review"]
    freshness = item("missing-freshness")
    assert freshness["candidate_fields"] == {"fresh_until": "2026-04-01"}
    assert freshness["blockers"] == []
