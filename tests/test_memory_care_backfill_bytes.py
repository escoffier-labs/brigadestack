"""Memory care backfill keeps a card's bytes exact (#3306).

Backfill reads a card as bytes, refuses one that is not valid UTF-8, and writes the card back
with its own line endings. Synthetic cards under ``tmp_path`` only. No real card is read.
"""

import json
import os
import re
import sys

import pytest

from brigade import memory_cmd

ON_WINDOWS = sys.platform == "win32"
# The card's mtime is 2026-11-01, so backfill derives that review date and 90 days of freshness.
MTIME = 1793491200
HEAD = b"topic: case\nconfidence: high\nevidence: [README.md]\nid: card-11111111-1111-4111-8111-111111111111\n"
ADDED = re.compile(rb"^(last_reviewed|fresh_until|fingerprint): [^\r\n]*(\r?\n)", re.MULTILINE)
BOUNDARIES = ["\u2028", "\u2029", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85"]
BOUNDARY_IDS = [f"u{ord(char):04x}" for char in BOUNDARIES]


def write_card(tmp_path, data, *, name="case"):
    path = tmp_path / "memory" / "cards" / f"{name}.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.utime(path, (MTIME, MTIME))
    return path


def backfill(tmp_path, capsys, *, apply):
    assert memory_cmd.backfill(target=tmp_path, apply=apply, json_output=True) == 0
    return json.loads(capsys.readouterr().out)


def without_added_lines(data):
    return ADDED.sub(b"", data)


def assert_refused_in_both_modes(tmp_path, capsys, path):
    """Dry run and apply report the same refusal, count it once, and leave the bytes alone."""
    before = path.read_bytes()
    for apply in (False, True):
        payload = backfill(tmp_path, capsys, apply=apply)
        assert payload["skipped_unsafe_frontmatter"] == 1
        assert payload["candidate_count"] == 0 and payload["written_count"] == 0
        assert path.read_bytes() == before


# An LF card in gives LF bytes out. On Windows the old writer translated each LF to CRLF.
def test_an_lf_card_comes_back_lf_with_only_added_lines(tmp_path, capsys):
    before = b"---\n" + HEAD + b"---\nUseful fact.\n"
    path = write_card(tmp_path, before)
    for apply in (False, True):
        payload = backfill(tmp_path, capsys, apply=apply)
        assert payload["candidate_count"] == 1
    after = path.read_bytes()
    assert payload["written_count"] == 1
    assert b"\r" not in after
    assert without_added_lines(after) == before
    assert len(ADDED.findall(after)) == 3


def test_backfill_keeps_the_comment_on_a_comment_only_freshness_key(tmp_path, capsys):
    before = b"---\n" + HEAD + b"last_reviewed: 2026-11-01\nfresh_until: # todo  \nfingerprint: abc\n---\nUseful fact."
    path = write_card(tmp_path, before)
    assert backfill(tmp_path, capsys, apply=True)["written_count"] == 1
    assert path.read_bytes() == before.replace(b"fresh_until: # todo  ", b"# todo  \nfresh_until: 2027-01-30", 1)


@pytest.mark.parametrize("empty", [b"", b'"" ', b"'' "])
def test_inventory_reads_a_backfilled_expiry_with_a_note(tmp_path, capsys, empty):
    from brigade import cli

    before = b"---\n" + HEAD + b"last_reviewed: 2000-01-01\nexpires:" + empty + b"# note\nfingerprint: abc\n---\nFact."
    path = write_card(tmp_path, before)
    assert backfill(tmp_path, capsys, apply=True)["written_count"] == 1
    assert cli.main(["memory", "inventory", "--target", str(tmp_path), "--json"]) == 0
    items = json.loads(capsys.readouterr().out)["items"]
    item = next(item for item in items if item["canonical_path"] == "memory/cards/case.md")
    assert item["freshness"] == "stale"
    assert b"# note\nexpires: 2000-03-31\n" in path.read_bytes()


# A card that is not valid UTF-8 is refused. It is never rewritten with replacement characters.
def test_a_card_that_is_not_valid_utf8_is_refused_and_left_alone(tmp_path, capsys):
    path = write_card(tmp_path, b"---\n" + HEAD + b"---\nUseful \xff fact.\n")
    assert_refused_in_both_modes(tmp_path, capsys, path)
    assert b"\xef\xbf\xbd" not in path.read_bytes()


def test_a_card_that_is_not_valid_utf8_but_needs_nothing_is_not_counted(tmp_path, capsys):
    # Nothing would be written, so there is nothing to refuse. The card is simply not a candidate.
    complete = b"---\n" + HEAD + b"last_reviewed: 2026-11-01\nfresh_until: 2027-01-30\nfingerprint: abc\n"
    path = write_card(tmp_path, complete + b"---\nUseful \xff fact.\n")
    before = path.read_bytes()
    payload = backfill(tmp_path, capsys, apply=True)
    assert payload["candidate_count"] == 0 and payload["skipped_unsafe_frontmatter"] == 0
    assert path.read_bytes() == before


# A closing fence after a bare CR, with a later "---" line in the body, once took the body line
# for the fence and wrote the new keys into the body.
def test_a_closing_fence_after_a_bare_cr_with_a_later_rule_line_is_skipped(tmp_path, capsys):
    path = write_card(
        tmp_path,
        b"---\n" + HEAD + b"created: 2026-01-01\r---\nBody.\n---\nmore\n",
    )
    assert_refused_in_both_modes(tmp_path, capsys, path)


def test_a_bare_cr_inside_the_frontmatter_is_skipped(tmp_path, capsys):
    path = write_card(tmp_path, b"---\n" + HEAD + b"summary: one\rtwo\n---\nBody.\n")
    assert_refused_in_both_modes(tmp_path, capsys, path)


def test_a_bare_cr_on_the_closing_fence_at_the_end_of_the_file_is_skipped(tmp_path, capsys):
    path = write_card(tmp_path, b"---\n" + HEAD + b"---\r")
    assert_refused_in_both_modes(tmp_path, capsys, path)


@pytest.mark.parametrize("char", BOUNDARIES, ids=BOUNDARY_IDS)
def test_an_unusual_line_boundary_before_the_closing_fence_is_skipped(tmp_path, capsys, char):
    path = write_card(tmp_path, b"---\n" + HEAD + f"summary: one{char}two\n---\nBody.\n".encode())
    assert_refused_in_both_modes(tmp_path, capsys, path)


@pytest.mark.parametrize("char", ["\r", *BOUNDARIES], ids=["cr", *BOUNDARY_IDS])
def test_an_unusual_line_boundary_after_the_closing_fence_changes_nothing_about_the_body(tmp_path, capsys, char):
    # The body is never touched, so a boundary there is only text. The card is still backfilled.
    body = f"---\nBody{char}more\n".encode()
    before = b"---\n" + HEAD + body
    path = write_card(tmp_path, before)
    assert backfill(tmp_path, capsys, apply=False)["candidate_count"] == 1
    payload = backfill(tmp_path, capsys, apply=True)
    assert payload["written_count"] == 1 and payload["skipped_unsafe_frontmatter"] == 0
    after = path.read_bytes()
    assert after.endswith(body)
    assert without_added_lines(after) == before


# A CRLF card on Windows. On the other platforms the scan needs a "---\n" first line, so a card whose
# first fence is CRLF is counted as having no frontmatter and never reaches the writer.
@pytest.mark.skipif(not ON_WINDOWS, reason="only Windows reads a CRLF card as frontmatter")
def test_a_crlf_card_comes_back_crlf_with_only_added_lines(tmp_path, capsys):
    before = (b"---\n" + HEAD + b"---\nUseful fact.\n").replace(b"\n", b"\r\n")
    path = write_card(tmp_path, before)
    for apply in (False, True):
        payload = backfill(tmp_path, capsys, apply=apply)
        assert payload["candidate_count"] == 1
    after = path.read_bytes()
    assert payload["written_count"] == 1
    assert b"\r\r" not in after
    assert after.count(b"\n") == after.count(b"\r\n")
    assert without_added_lines(after) == before
    assert len(ADDED.findall(after)) == 3


@pytest.mark.skipif(ON_WINDOWS, reason="a CRLF card is a frontmatter card on Windows, covered above")
def test_a_crlf_card_is_still_skipped_as_having_no_frontmatter(tmp_path, capsys):
    before = (b"---\n" + HEAD + b"---\nUseful fact.\n").replace(b"\n", b"\r\n")
    path = write_card(tmp_path, before)
    for apply in (False, True):
        payload = backfill(tmp_path, capsys, apply=apply)
        assert payload["skipped_no_frontmatter"] == 1 and payload["candidate_count"] == 0
        assert path.read_bytes() == before


# A card whose first fence is LF and whose other lines are CRLF is a mixed card. Backfill keeps every
# byte outside the lines it changes, and an added line takes the ending of the line it follows.
def test_a_mixed_card_keeps_its_bytes_and_added_lines_follow_the_line_above(tmp_path, capsys):
    before = b"---\n" + HEAD.replace(b"\n", b"\r\n") + b"---\r\nUseful fact.\r\n"
    path = write_card(tmp_path, before)
    for apply in (False, True):
        payload = backfill(tmp_path, capsys, apply=apply)
        assert payload["candidate_count"] == 1 and payload["skipped_unsafe_frontmatter"] == 0
    after = path.read_bytes()
    assert payload["written_count"] == 1
    assert b"\r\r" not in after
    assert without_added_lines(after) == before
    assert all(ending == b"\r\n" for _, ending in ADDED.findall(after)) and len(ADDED.findall(after)) == 3


def test_an_added_line_takes_the_ending_of_the_line_above_it(tmp_path, capsys):
    keys = HEAD.replace(b"\n", b"\r\n")[:-2] + b"\n"
    before = b"---\n" + keys + b"---\r\nUseful fact.\r\n"
    path = write_card(tmp_path, before)
    for apply in (False, True):
        payload = backfill(tmp_path, capsys, apply=apply)
        assert payload["candidate_count"] == 1
    after = path.read_bytes()
    assert payload["written_count"] == 1
    assert without_added_lines(after) == before
    assert all(ending == b"\n" for _, ending in ADDED.findall(after)) and len(ADDED.findall(after)) == 3


@pytest.mark.skipif(ON_WINDOWS, reason="symlinks and FIFOs need POSIX")
def test_the_byte_reader_and_writer_refuse_a_symlink_and_a_fifo(tmp_path):
    from brigade.memory_care_card_bytes import read_card_bytes, write_card_atomic

    real = tmp_path / "real.md"
    real.write_bytes(b"---\n---\n")
    link = tmp_path / "link.md"
    link.symlink_to(real)
    fifo = tmp_path / "fifo.md"
    os.mkfifo(fifo)
    for path in (link, fifo):
        with pytest.raises(OSError):
            read_card_bytes(path)
    with pytest.raises(OSError, match="symlink"):
        write_card_atomic(link, "changed")
    assert real.read_bytes() == b"---\n---\n"
    assert not list(tmp_path.glob(".link.md.*"))


@pytest.mark.skipif(ON_WINDOWS, reason="POSIX file modes")
def test_apply_keeps_the_file_mode(tmp_path, capsys):
    path = write_card(tmp_path, b"---\n" + HEAD + b"---\nUseful fact.\n")
    path.chmod(0o640)
    assert backfill(tmp_path, capsys, apply=True)["written_count"] == 1
    assert path.stat().st_mode & 0o777 == 0o640
