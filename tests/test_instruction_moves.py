"""Opt-in instruction moves through the production command dispatch."""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
import os

import pytest

from brigade import ingest, memory_care_journal as journal
from brigade.cli import main
from brigade.instruction_inventory import INSPECTION_CEILING
from brigade.instruction_trim import CAP_REASON, MAX_MOVED_CARDS_PER_FILE
from tests._home import set_home
from tests._instruction_fixtures import field_workspace, refuse_subprocess

FIXED = b"# Preferences\r\n\r\n## Keep\r\n<!-- brigade:keep -->\r\nStable instructions.\r\n\r\n"
SECTION = b"## First section\r\n\r\n" + b"Example instructions for local operation.\r\n" * 38 + b"\r\n"
APPEND = b"## Later append\n\n" + b"Other instructions for a different operation.\n" * 39
CONFIG = '[instructions.files."USER.md"]\nlimit_bytes = 1500\n'


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    from brigade import instruction_moves

    target, home, _ = field_workspace(tmp_path)
    set_home(monkeypatch, home)
    refuse_subprocess(monkeypatch)
    document = target / "USER.md"
    document.write_bytes(FIXED + SECTION)
    config = target / ".brigade/memory-care.toml"
    config.parent.mkdir()
    config.write_text(CONFIG)
    now = [datetime.now(timezone.utc)]
    monkeypatch.setattr(instruction_moves, "_now", lambda: now[0])
    return target, document, config, now


def command(target, capsys, *args, exit_code=0):
    assert main(["memory", "care", *args, "--target", str(target), "--json"]) == exit_code
    output = capsys.readouterr()
    return json.loads(output.out) if exit_code == 0 else output.err


def tend(target, capsys, *args):
    return command(target, capsys, "tend", "--stage", "instructions", *args)


def row(payload):
    return next(item for item in payload["stages"]["instructions"]["files"] if item["path"] == "USER.md")


def age(document, now, hours=2):
    stamp = (now[0] - timedelta(hours=hours)).timestamp()
    os.utime(document, (stamp, stamp))


def snapshot(folder):
    return {path.relative_to(folder): path.read_bytes() for path in folder.rglob("*") if path.is_file()}


def test_explicit_move_cap_and_exact_undo_free_a_slot(workspace, capsys):
    target, document, _, now = workspace
    cards = target / "memory/cards/instructions"
    cards.mkdir(parents=True)
    for index in range(MAX_MOVED_CARDS_PER_FILE - 1):
        (cards / f"user-md--seed-{index}.md").write_text(
            "---\ntags: [moved-instructions, moved]\nsource_file: USER.md\narchive: never\n---\nSynthetic.\n"
        )
    policy = (target / "AGENTS.md").read_bytes()
    age(document, now)
    preview = row(tend(target, capsys, "--dry-run"))
    assert preview["action"] == "would-move"
    assert not (target / journal.JOURNAL_REL).exists()
    assert not (target / ".brigade/memory-care/care.lock").exists()
    assert document.read_bytes() == FIXED + SECTION

    moved = row(tend(target, capsys))
    assert moved["action"] == "moved"
    assert moved["moved_cards"] == MAX_MOVED_CARDS_PER_FILE
    move_id = moved["decision_id"]
    assert document.read_bytes().startswith(FIXED)
    assert SECTION not in document.read_bytes()
    with document.open("ab") as handle:
        handle.write(APPEND)
    now[0] += timedelta(days=1)
    age(document, now)
    live = document.read_bytes()
    saved_cards = snapshot(cards)
    saved_journal = snapshot(target / journal.JOURNAL_REL)

    capped = row(tend(target, capsys))
    assert capped["reason"] == capped["move_reason"] == CAP_REASON
    assert document.read_bytes() == live
    assert snapshot(cards) == saved_cards
    assert snapshot(target / journal.JOURNAL_REL) == saved_journal

    undo = command(target, capsys, "undo", move_id)
    assert undo["undoes"] == move_id
    assert command(target, capsys, "undo", move_id)["decision_id"] == undo["decision_id"]
    assert document.read_bytes() == FIXED + SECTION + APPEND
    assert len(snapshot(cards)) == MAX_MOVED_CARDS_PER_FILE - 1

    now[0] += timedelta(days=1)
    age(document, now)
    assert row(tend(target, capsys))["action"] == "moved"
    assert SECTION in document.read_bytes()
    assert APPEND not in document.read_bytes()
    assert len(snapshot(cards)) == MAX_MOVED_CARDS_PER_FILE
    assert (target / "AGENTS.md").read_bytes() == policy


def test_care_lock_precedes_document_lock_in_move_undo_and_recovery(workspace, monkeypatch, capsys):
    from brigade import inbox_lock

    target, document, _, now = workspace
    age(document, now)
    acquired = []
    held = []
    original = inbox_lock.held_file_lock

    @contextmanager
    def track(path, **kwargs):
        with original(path, **kwargs):
            held.append(path.name)
            acquired.append(tuple(held))
            try:
                yield
            finally:
                held.pop()

    monkeypatch.setattr(inbox_lock, "held_file_lock", track)
    decision = row(tend(target, capsys))["decision_id"]
    assert ("care.lock", "document.lock") in acquired
    assert ("document.lock",) not in acquired

    finish = journal.finish_prepared
    with monkeypatch.context() as patch:

        def interrupt(target, decision_id):
            raise journal.JournalConflict("interrupted after restore preparation")

        patch.setattr(journal, "finish_prepared", interrupt)
        assert "interrupted after restore preparation" in command(target, capsys, "undo", decision, exit_code=1)
    assert document.read_bytes() == FIXED + SECTION
    undo_id = next(path.name for path in (target / journal.JOURNAL_REL).iterdir() if "-undo-" in path.name)
    assert journal._payload(target, undo_id)["phase"] == "prepared"

    acquired.clear()
    assert command(target, capsys, "recover", undo_id)["recovery"][0]["phase"] == "undone"
    assert ("care.lock", "document.lock") in acquired
    assert journal.finish_prepared is finish
    assert journal.load(target, decision).undone_by == undo_id
    assert not snapshot(target / "memory/cards/instructions")


def test_interrupted_move_with_drift_requires_named_recovery(workspace, monkeypatch, capsys):
    target, document, _, now = workspace
    age(document, now)
    with monkeypatch.context() as patch:

        def interrupt(target, decision_id):
            raise RuntimeError("interrupted after move preparation")

        patch.setattr(journal, "finish_prepared", interrupt)
        with pytest.raises(RuntimeError, match="interrupted after move preparation"):
            tend(target, capsys)
    decision = next((target / journal.JOURNAL_REL).iterdir()).name
    cards = target / "memory/cards/instructions"
    assert snapshot(cards)
    document.write_bytes(FIXED + SECTION + APPEND)
    assert tend(target, capsys)["recovery"][0]["phase"] == "operator_required"
    assert document.read_bytes() == FIXED + SECTION + APPEND
    assert command(target, capsys, "recover", decision)["recovery"][0]["phase"] == "abandoned"
    assert document.read_bytes() == FIXED + SECTION + APPEND
    assert not snapshot(cards)


@pytest.mark.parametrize("reference", ["none", "prose", "fenced", "live"])
def test_swept_abandoned_move_does_not_block_later_staging(workspace, monkeypatch, capsys, reference):
    from brigade.memory_inbox_sweep import sweep
    from brigade.instruction_trim import pointer_line

    target, document, _, now = workspace
    age(document, now)
    with monkeypatch.context() as patch:

        def interrupt(target, decision_id):
            raise RuntimeError("interrupted after move preparation")

        patch.setattr(journal, "finish_prepared", interrupt)
        with pytest.raises(RuntimeError, match="interrupted after move preparation"):
            tend(target, capsys)
    record = next((target / journal.JOURNAL_REL).iterdir())
    card = next((target / "memory/cards/instructions").glob("*.md"))
    edited = card.read_bytes() + b"Edited card.\n"
    card.write_bytes(edited)
    assert command(target, capsys, "recover", record.name)["recovery"][0]["phase"] == "abandoned"
    assert document.read_bytes() == FIXED + SECTION
    assert sweep(target)["decisions"] == [record.name]
    assert not (record / "before/0.bin").exists()
    pointer = pointer_line(card.relative_to(target).as_posix(), today=now[0].date(), decision_id=record.name)
    suffix = {
        "none": b"",
        "prose": f"Reviewed decision {record.name}.\n".encode(),
        "fenced": b"## Example\n<!-- brigade:keep -->\n\n```\n" + pointer + b"```\n",
        "live": pointer,
    }[reference]
    before = document.read_bytes() + suffix
    document.write_bytes(before)
    age(document, now)
    result = row(tend(target, capsys))
    if reference == "live":
        assert result["action"] == "deferred"
        assert result["reason"] == "record-invalid"
        assert document.read_bytes() == before
    else:
        assert result["action"] == "moved"
        if reference == "fenced":
            assert suffix in document.read_bytes()
    assert card.read_bytes() == edited


def test_colliding_configured_path_preserves_live_cap_and_undo(workspace, capsys):
    target, _, config, now = workspace
    rel = "notes/extra.md"
    document = target / rel
    document.parent.mkdir(exist_ok=True)
    document.write_bytes(FIXED + SECTION)
    config.write_text(f'[instructions.files."{rel}"]\nclass = "append"\nlimit_bytes = 1500\n')
    cards = target / "memory/cards/instructions"
    cards.mkdir(parents=True)
    for index in range(MAX_MOVED_CARDS_PER_FILE - 1):
        (cards / f"notes-extra-md--seed-{index}.md").write_text(
            f"---\ntags: [moved-instructions, moved]\nsource_file: {rel}\narchive: never\n---\nSynthetic.\n"
        )

    def extra_row():
        return next(item for item in tend(target, capsys)["stages"]["instructions"]["files"] if item["path"] == rel)

    age(document, now)
    decision = extra_row()["decision_id"]
    assert len(snapshot(cards)) == MAX_MOVED_CARDS_PER_FILE
    other = target / "notes-extra.md"
    other.write_bytes(b"# Separate document\n")
    config.write_text(config.read_text() + '\n[instructions.files."notes-extra.md"]\nclass = "report"\n')
    document.write_bytes(document.read_bytes() + APPEND)
    now[0] += timedelta(days=1)
    age(document, now)
    before = document.read_bytes()
    capped = extra_row()
    assert capped["reason"] == capped["move_reason"] == CAP_REASON
    assert capped["moved_cards"] == MAX_MOVED_CARDS_PER_FILE
    assert document.read_bytes() == before
    command(target, capsys, "undo", decision)
    assert document.read_bytes() == FIXED + SECTION + APPEND
    assert len(snapshot(cards)) == MAX_MOVED_CARDS_PER_FILE - 1
    now[0] += timedelta(days=1)
    age(document, now)
    moved = extra_row()
    assert moved["action"] == "moved"
    assert moved["moved_cards"] == MAX_MOVED_CARDS_PER_FILE
    assert len(snapshot(cards)) == MAX_MOVED_CARDS_PER_FILE
    assert other.read_bytes() == b"# Separate document\n"


def test_successive_undos_do_not_write_above_the_document_ceiling(workspace, capsys):
    target, document, _, now = workspace
    age(document, now)
    first_id = row(tend(target, capsys))["decision_id"]
    before_second = document.read_bytes() + APPEND
    document.write_bytes(before_second)
    now[0] += timedelta(days=1)
    age(document, now)
    second_id = row(tend(target, capsys))["decision_id"]
    after_second = document.read_bytes()
    filler = b"x" * (INSPECTION_CEILING - len(before_second) - 1) + b"\n"
    document.write_bytes(after_second + filler)
    command(target, capsys, "undo", second_id)
    live = document.read_bytes()
    assert live == before_second + filler
    assert len(live) == INSPECTION_CEILING
    cards = target / "memory/cards/instructions"
    saved_cards = snapshot(cards)
    saved_journal = snapshot(target / journal.JOURNAL_REL)
    assert "file-too-large" in command(target, capsys, "undo", first_id, exit_code=1)
    assert document.read_bytes() == live
    assert snapshot(cards) == saved_cards
    assert snapshot(target / journal.JOURNAL_REL) == saved_journal
    document.write_bytes(before_second)
    command(target, capsys, "undo", first_id)
    assert document.read_bytes() == FIXED + SECTION + APPEND


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlinks")
def test_linked_card_parent_blocks_stage_and_linked_card_blocks_undo(workspace, tmp_path, capsys):
    target, document, _, now = workspace
    age(document, now)
    outside = tmp_path / "outside"
    outside.mkdir()
    (target / "memory").symlink_to(outside, target_is_directory=True)
    assert row(tend(target, capsys))["reason"] == "card-folder-unsafe"
    assert not snapshot(outside)
    assert document.read_bytes() == FIXED + SECTION
    (target / "memory").unlink()

    decision = row(tend(target, capsys))["decision_id"]
    card = next((target / "memory/cards/instructions").glob("*.md"))
    saved = outside / card.name
    card.rename(saved)
    card.symlink_to(saved)
    before = document.read_bytes()
    assert "card-unsafe" in command(target, capsys, "undo", decision, exit_code=1)
    assert document.read_bytes() == before
    assert card.is_symlink()
    assert saved.read_bytes().endswith(SECTION)


def test_undo_refuses_card_body_drift_without_touching_the_file(workspace, capsys):
    target, document, _, now = workspace
    age(document, now)
    decision = row(tend(target, capsys))["decision_id"]
    card = next((target / "memory/cards/instructions").glob("*.md"))
    card.write_bytes(card.read_bytes() + b"Edited card body.\n")
    before = document.read_bytes()
    assert "card-changed" in command(target, capsys, "undo", decision, exit_code=1)
    assert document.read_bytes() == before
    assert card.read_bytes().endswith(b"Edited card body.\n")


def test_default_observe_report_and_read_only_leave_contents_untouched(workspace, monkeypatch, capsys):
    from brigade import memory_care_tend

    target, document, config, now = workspace
    age(document, now)
    # The full stage list is evaluated with its unrelated workers stubbed.
    for mod, name in (
        (memory_care_tend.memory_care_hub, "retry_pending"),
        (memory_care_tend.memory_care_retire, "apply"),
        (memory_care_tend.memory_lifecycle, "run"),
    ):
        monkeypatch.setattr(mod, name, lambda *args, **kw: {})
    from brigade import memory_care_fixes, memory_inbox_drain

    monkeypatch.setattr(memory_care_fixes, "apply_fixes", lambda *args, **kw: {})
    monkeypatch.setattr(memory_inbox_drain, "drain", lambda *args, **kw: {})
    assert row(command(target, capsys, "tend"))["reason"] == "report-only"

    config.write_text('[instructions]\nmode = "observe"\n' + CONFIG)
    assert row(tend(target, capsys))["action"] == "observed"
    config.write_text(CONFIG + 'class = "report"\n')
    assert row(tend(target, capsys))["reason"] == "report-only"
    config.write_text('read_only_paths = ["USER.md"]\n' + CONFIG)
    assert row(tend(target, capsys))["reason"] == "read-only"
    assert document.read_bytes() == FIXED + SECTION
    assert not (target / journal.JOURNAL_REL).exists()


def test_existing_document_lock_defers_explicit_moves(workspace, monkeypatch, capsys):
    from brigade.inbox_lock import InboxLockTimeout

    target, document, _, now = workspace
    age(document, now)

    @contextmanager
    def busy(target):
        raise InboxLockTimeout("document busy")
        yield

    monkeypatch.setattr(ingest, "_document_lock", busy)
    assert row(tend(target, capsys))["reason"] == "document-lock-busy"
    assert document.read_bytes() == FIXED + SECTION


def test_move_interrupted_inside_finish_recovers_exact_bytes(workspace, monkeypatch, capsys):
    target, document, _, now = workspace
    age(document, now)
    kernel = journal.kernel
    execute = kernel.execute

    with monkeypatch.context() as patch:

        def interrupted(plan, *, target, inject=None):
            if plan.operation_id.endswith("-finish") and "-instructions-" in plan.operation_id:
                inject = kernel.FailureInjector(crash_after=1)
            return execute(plan, target=target, inject=inject)

        patch.setattr(kernel, "execute", interrupted)
        assert row(tend(target, capsys))["reason"] == "changed-during-commit"
    decision_id = next((target / journal.JOURNAL_REL).iterdir()).name
    assert kernel.unfinished_operations(target)
    assert command(target, capsys, "recover", decision_id)["recovery"][0]["phase"] == "committed"
    assert not kernel.unfinished_operations(target)
    command(target, capsys, "undo", decision_id)
    assert document.read_bytes() == FIXED + SECTION


def test_card_deleted_after_move_is_reconciled_from_before_image(workspace, capsys):
    target, document, _, now = workspace
    age(document, now)
    decision = row(tend(target, capsys))["decision_id"]
    card = next((target / "memory/cards/instructions").glob("*.md"))
    card.unlink()
    with document.open("ab") as handle:
        handle.write(APPEND)
    age(document, now)
    reconciled = row(tend(target, capsys))
    assert reconciled["action"] == "reconciled"
    assert reconciled["bytes_after"] == len(FIXED + SECTION + APPEND)
    assert document.read_bytes() == FIXED + SECTION + APPEND
    assert decision in journal._payload(target, reconciled["decision_id"])["instructions"]["completed"]


def test_overflow_pointer_only_move_and_undo_keep_no_final_newline(workspace, capsys):
    from brigade.memory_inbox_append import commit_card_append
    from tests._instruction_fixtures import CARD_HEAD

    target, document, _, now = workspace
    original = b"# Preferences\n\nA short instruction without a final newline."
    document.write_bytes(original)
    age(document, now)
    rel = "memory/cards/instructions/user-md--overflow-preference.md"
    overflow = CARD_HEAD.encode() + b"## Extra\n\nExample preference.\n"
    with ingest._document_lock(target):
        append = commit_card_append(target, rel, overflow, header_bytes=len(CARD_HEAD), reason="fixture")

    moved = row(tend(target, capsys))
    assert moved["action"] == "moved"
    assert moved["moved"]["cards"] == 0
    assert rel.encode() in document.read_bytes()
    command(target, capsys, "undo", moved["decision_id"])
    assert document.read_bytes() == original
    assert (target / rel).read_bytes() == overflow
    assert journal.load(target, append.decision_id).undone_by is None
    now[0] += timedelta(days=1)
    age(document, now)
    assert row(tend(target, capsys))["action"] == "none"
    assert document.read_bytes() == original


def test_explicit_stage_respects_a_shrinking_pin_baseline(workspace, capsys):
    target, document, config, now = workspace
    age(document, now)
    config.write_text(CONFIG + 'pin_headings = ["## First section"]\n')
    assert row(tend(target, capsys))["reason"] == "nothing-movable"
    config.write_text(CONFIG)
    assert row(tend(target, capsys))["reason"] == "pins-changed"
    assert document.read_bytes() == FIXED + SECTION
    assert not (target / journal.JOURNAL_REL).exists()
    assert row(tend(target, capsys))["action"] == "moved"


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlinks")
def test_linked_document_outside_target_and_protected_alias_are_reported(workspace, tmp_path, capsys):
    target, document, config, now = workspace
    outside = tmp_path / "external.md"
    document.rename(outside)
    document.symlink_to(outside)
    assert any(
        item.get("reason") == "outside-target" for item in tend(target, capsys)["stages"]["instructions"]["files"]
    )
    assert outside.read_bytes() == FIXED + SECTION
    assert not (target / journal.JOURNAL_REL).exists()

    document.unlink()
    real = target / "custom.md"
    outside.rename(real)
    document.symlink_to(real)
    config.write_text('read_only_paths = ["USER.md"]\n' + CONFIG)
    age(real, now)
    result = tend(target, capsys)["stages"]["instructions"]
    assert next(item for item in result["files"] if item["path"] == "custom.md")["reason"] == "read-only"
    assert real.read_bytes() == FIXED + SECTION


def test_undo_drift_between_phases_requires_recovery_then_removes_only_cards(workspace, monkeypatch, capsys):
    target, document, _, now = workspace
    age(document, now)
    move_id = row(tend(target, capsys))["decision_id"]
    finish = journal.finish_prepared

    with monkeypatch.context() as patch:

        def edit_then_finish(target, decision_id):
            with document.open("ab") as handle:
                handle.write(APPEND)
            return finish(target, decision_id)

        patch.setattr(journal, "finish_prepared", edit_then_finish)
        assert "changed-during-restore" in command(target, capsys, "undo", move_id, exit_code=1)

    abandoned_id = next(path.name for path in (target / journal.JOURNAL_REL).iterdir() if "-undo-" in path.name)
    assert journal._payload(target, abandoned_id)["phase"] == "abandoned"
    assert snapshot(target / "memory/cards/instructions")
    assert document.read_bytes() == FIXED + SECTION + APPEND

    undo = command(target, capsys, "undo", move_id)
    assert "USER.md" not in undo["paths"]
    assert document.read_bytes() == FIXED + SECTION + APPEND
    assert not snapshot(target / "memory/cards/instructions")
