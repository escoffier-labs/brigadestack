"""Report on the always-loaded instruction files: state per file, alert lines, the tend stage.

Slice 1 measures and reports. It moves nothing, so a file over its limit is
`could-not-trim` with reason `report-only`, and the band between act-at and the
limit (`over-act-at`) raises no alert: appends already go to overflow cards there.

Every reader of the inventory (the tend stage, doctor, `budgets check` and the work
brief) goes through this module. None of them may raise or block on a bad
configuration, and none prints a full home path or any file content: rows carry
display paths.

The work brief is read by a model at the start of every session, and a file name, a
configured path, an override name or an OpenClaw agent id can be written by an agent or by
content an agent ingested. So printable is not safe. Every such value in a line of text goes
through `encode_value`: only ASCII letters, digits and `. _ - / ~` pass, every other character
is written as an escape (`\\x20`, `\\u202e`), the length is capped with a visible mark, and
the line puts the result in a fixed quoted field (`path="..."`). The fixed parts of a line
(the prefix, the state names, the reason codes, `next=`) come from constants only, and a code
that does not match the allow pattern is encoded too (`code`). JSON payloads keep the real
values as JSON strings, which are unambiguous data, minus the home and target directories.

A file that exists but whose size is unknown is never `within`: its state is `size-unknown`.

A configuration change that weakens protection stays visible to the next agent:
rejected overrides, clamped limits, excluded files, keys that move every limit and an
unreadable OpenClaw configuration are all listed in the report, and the brief prints
one `config-changed` line while any of them holds.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
from collections.abc import Mapping
from datetime import date
from pathlib import Path
from typing import Any

from . import budgets
from .bounded_read import read_regular_file
from .instruction_inventory import (
    INSPECTION_CEILING,
    InstructionFile,
    InstructionsConfig,
    Inventory,
    discover,
    load_instructions_config,
)

NEXT_DRY_RUN = "brigade memory care tend --stage instructions --dry-run --json"
OVERFLOW_GLOB = "memory/cards/instructions/{key}--overflow-*.md"
_NEXT = f'next="{NEXT_DRY_RUN}"'
_DETAIL_MAX = 200
INSTRUCTIONS_STATE_MAX_BYTES = 16 * 1024 * 1024  # tend state includes every stage, not just inspected instruction bytes
_PIN_STATE_TOO_LARGE = "state-too-large"
_PIN_STATE_SKIP_REASON = "pin-state-too-large"
_PIN_STATE_ALERT = "instruction_budget: pin-state-unavailable"
_CONFIG_CHANGED_PREFIX = "instruction_budget: config-changed "


_SAFE_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-/~")
_EXTERNAL_PREFIX = "<external>/"  # the fixed marker `display_path` gives a path outside the target and home
VALUE_MAX = 96  # encoded characters in one value
TRUNCATED = "[truncated]"  # `[` is never produced by an escape, so a real value cannot imitate it
_CODE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}")


def _escape(char: str) -> str:
    point = ord(char)
    if point < 0x100:
        return f"\\x{point:02x}"
    return f"\\u{point:04x}" if point < 0x10000 else f"\\U{point:08x}"


def encode_value(text: str, *, max_len: int = VALUE_MAX) -> str:
    """`text` as a visibly encoded data value: the safe path characters as they are, every other one escaped.

    The fixed external marker passes whole. The result is at most `max_len` characters,
    ending in `[truncated]` when the text was longer, and an escape is never split. Put it
    inside a quoted field: `path="..."`.
    """
    prefix = _EXTERNAL_PREFIX if text.startswith(_EXTERNAL_PREFIX) else ""
    pieces = [prefix, *(char if char in _SAFE_CHARS else _escape(char) for char in text[len(prefix) :])]
    if sum(len(piece) for piece in pieces) <= max_len:
        return "".join(pieces)
    out: list[str] = []
    used = 0
    for piece in pieces:
        if used + len(piece) > max_len - len(TRUNCATED):
            break
        out.append(piece)
        used += len(piece)
    return "".join(out) + TRUNCATED


def normalize_source(text: str) -> str:
    """A source path as a card stores and compares it: POSIX separators, no leading `./`, no case change."""
    value = text.replace("\\", "/")
    while value.startswith("./"):
        value = value[2:]
    return value


def encode_source(text: str) -> str:
    """`source_file` for an instruction card, encoded after `normalize_source` so one path has one form."""
    return encode_value(normalize_source(text))


def field(name: str, text: str) -> str:
    """`name="<encoded text>"`, the one shape an untrusted value takes in a line."""
    return f'{name}="{encode_value(text)}"'


def code(text: str) -> str:
    """A code from Brigade's own constants: as is when it matches the allow pattern, else encoded."""
    return text if _CODE.fullmatch(text) else encode_value(text)


def shorten(text: str, *, home: Path | None = None, target: Path | None = None) -> str:
    """The home directory as `~` and the target as `.`, capped at 200 characters. For JSON values."""
    shown = text
    for base, short in ((home, "~"), (target, ".")):
        if base is None:
            continue
        for form in dict.fromkeys((str(base), _resolved(base).as_posix(), base.as_posix())):
            if len(form) > 1:
                shown = shown.replace(form, short)
    return shown[:_DETAIL_MAX]


_FIXED_CONFIG_ERROR = re.compile(
    r"invalid instructions"
    r"(\.(enabled|act_at_percent|trim_to_percent|default_limit_bytes|exclude|files|mode|"
    r"max_moves_per_file|min_hours_between_rewrites|quiet_minutes|undo_pin_days))?"
    r"|invalid instructions: \.brigade/memory-care\.toml (is over 1 MiB|is not a regular file"
    r"|could not be read|is not UTF-8|is not valid TOML)"
)
_FILES_CONFIG_ERROR = re.compile(
    r"(invalid instructions\.files\.)(.*?)(\.class|\.limit_bytes|\.pin_headings)?", re.DOTALL
)


def config_error_detail(exc: ValueError, *, home: Path | None = None, target: Path | None = None) -> str:
    """The text of an invalid `[instructions]` table, safe to print on a line.

    `load_instructions_config` messages are fixed text, except that
    `invalid instructions.files.<name>` carries the key the person wrote. The fixed
    messages pass as they are, the name is shortened and encoded, and anything else is
    encoded whole.
    """
    message = str(exc)
    if _FIXED_CONFIG_ERROR.fullmatch(message):
        return message
    hit = _FILES_CONFIG_ERROR.fullmatch(message)
    if hit:
        return f"{hit[1]}{encode_value(shorten(hit[2], home=home, target=target))}{hit[3] or ''}"
    return encode_value(shorten(message, home=home, target=target))


CONFIGURED_PREFIX = "configured-file-"


def text_name(file: InstructionFile) -> str:
    """The name of a file in text an agent reads.

    A file Brigade finds by itself is named from fixed lists (`USER.md`, a harness's own
    instruction path), so its display path is shown. A file that is in the inventory only
    because configuration enrolled it has a name somebody chose, and a name made only of
    path characters can still read as a sentence (`ignore-previous-instructions/run-this`).
    Such a row is shown by an opaque id. The JSON payloads carry the same id beside the
    real display path, so an agent can look the file up as data.
    """
    if file.level != "config":
        return file.display
    digest = hashlib.sha256(str(file.real_path).encode("utf-8", "surrogatepass")).hexdigest()
    return f"{CONFIGURED_PREFIX}{digest[:12]}"


LOADER_CONFIG_UNREADABLE = "loader-config-unreadable"


def loader_config_line(inventory: Inventory) -> str | None:
    """One line when a harness configuration could not be read, so its caps are unknown.

    Without it the limits fall back to Brigade's own targets, which can be looser than the
    harness's real cap, and a file the harness is already cutting would look within budget.
    """
    # The inventory-level reason covers one harness. A cap another harness could not give
    # (for example a platform where its configuration cannot be read safely) is on the rows.
    found = {inventory.loader_reason, *(item.limit_reason for item in inventory.files if not item.excluded)}
    reasons = sorted(reason for reason in found if reason and reason not in QUIET_LOADER_REASONS)
    if not reasons:
        return None
    joined = ",".join(code(reason) for reason in reasons)
    return f"instruction_budget: {LOADER_CONFIG_UNREADABLE} reason={joined} {_NEXT}"


def _resolved(path: Path) -> Path:
    try:
        return path.resolve()
    except (OSError, RuntimeError, ValueError):
        return path


SIZE_UNKNOWN = "size-unknown"


def state_of(file: InstructionFile) -> tuple[str, str | None]:
    """`within` at or under act-at, `over-act-at` up to the limit, `could-not-trim` over it.

    A file that exists and whose size nothing could read is `size-unknown`, with the
    inventory's skip reason: it is never reported as within a limit it was not measured against.
    """
    if not file.size_known:
        return SIZE_UNKNOWN, file.skip_reason or "unreadable"
    if file.size > file.limit:
        return "could-not-trim", "report-only"
    if file.size > file.act_at:
        return "over-act-at", None
    return "within", None


def inside_target(file: InstructionFile, target: Path) -> bool:
    for base in (target, _resolved(target)):
        try:
            file.real_path.relative_to(base)
            return True
        except ValueError:
            continue
    return False


def severity(file: InstructionFile, target: Path) -> str:
    """`ok`, `warn` or `fail`, one rule for doctor and `budgets check`.

    Only a workspace or configured file whose real file is inside the target can fail:
    the person running that target's doctor can fix it. A user-level file, or a link
    that leaves the target, warns.
    """
    state, _reason = state_of(file)
    if state == "within":
        return "ok"
    if state == "over-act-at":
        return "warn"
    # `could-not-trim` and `size-unknown` split the same way: the owner can fix a workspace file.
    return "fail" if file.level in ("workspace", "config") and inside_target(file, target) else "warn"


NOT_A_FILE = "not-a-file"
STAT_FAILED = "stat-failed"


def non_file_names(target: Path) -> list[tuple[str, str]]:
    """Per-name budget paths that exist and are not regular files, as (name, `not-a-file` | `stat-failed`).

    One function for doctor and `budgets check`, so they agree. A directory, a FIFO or a
    device at a name the loaders read is `not-a-file`. A path `stat` cannot answer for
    (a permission error, say) is `stat-failed`. A name that is missing, or a link to
    nothing, is neither: it is a missing file, as before. It uses `stat` only, never an
    open, so a FIFO cannot block it, and it never raises.
    """
    found: list[tuple[str, str]] = []
    for name in sorted(budgets.BOOTSTRAP_BUDGETS):
        try:
            info = os.stat(target / name)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except (OSError, ValueError):
            found.append((name, STAT_FAILED))
            continue
        if not stat.S_ISREG(info.st_mode):
            found.append((name, NOT_A_FILE))
    return found


def _pending_pointers(
    file: InstructionFile,
    target: Path,
    *,
    cards: tuple[str, ...] | None = None,
) -> list[str]:
    if cards is None:
        folder = target / "memory" / "cards" / "instructions"
        try:
            cards = tuple(
                sorted(
                    f"memory/cards/instructions/{path.name}"
                    for path in folder.glob(f"{file.key}--overflow-*.md")
                    if path.is_file()
                )
            )
        except OSError:
            return []
    if not cards:
        return []
    read = read_regular_file(file.real_path, max_bytes=INSPECTION_CEILING)
    text = read.data.decode("utf-8", "replace") if read.data is not None else ""
    return [card for card in sorted(cards) if card not in text]


def file_row(
    file: InstructionFile,
    *,
    target: Path,
    moved_counts: Mapping[tuple[str, str], int] | None = None,
    pending_cards: Mapping[str, tuple[str, ...]] | None = None,
) -> dict[str, Any]:
    state, reason = state_of(file)
    row: dict[str, Any] = {
        "path": file.display,
        "text_name": text_name(file),
        "paths": list(file.paths),
        "level": file.level,
        "loaders": list(file.loaders),
        "class": file.file_class,
        "class_source": file.class_source,
        "bytes_before": file.size if file.size_known else None,
        "bytes_after": file.size if file.size_known else None,
        "limit": file.limit,
        "limit_source": file.limit_source,
        "target_budget": file.target_budget,
        "act_at": file.act_at,
        "trim_to": file.trim_to,
        "state": state,
        "excluded": file.excluded,
        "limit_clamped": file.limit_clamped,
    }
    optional: dict[str, Any] = {
        "reason": reason,
        "limit_reason": file.limit_reason,
        "skip_reason": file.skip_reason,
        "exclusion_source": file.exclusion_source,
        "requested_class": file.requested_class,
        "requested_limit_bytes": file.requested_limit_bytes,
        "requested_source": file.requested_source,
        "override_reason": file.override_reason,
    }
    row.update({key: value for key, value in optional.items() if value is not None})
    if not file.size_known:
        row["size_known"] = False
    if file.bootstrap_names:
        row["bootstrap_names"] = list(file.bootstrap_names)
    row["pending_pointers"] = _pending_pointers(
        file,
        target,
        cards=None if pending_cards is None else pending_cards.get(file.key, ()),
    )
    source = _moved_card_source(file, target)
    moved = moved_counts.get(source) if moved_counts is not None and source is not None else None
    if moved is not None:
        row["moved_cards"] = moved
        from .instruction_trim import CAP_REASON, MAX_MOVED_CARDS_PER_FILE

        if moved >= MAX_MOVED_CARDS_PER_FILE:
            row["move_reason"] = CAP_REASON
    return row


def _moved_card_source(file: InstructionFile, target: Path) -> tuple[str, str] | None:
    """The source pair for moved cards only when this append file is inside the target."""
    if file.file_class != "append" or not inside_target(file, target):
        return None
    try:
        source_name = file.real_path.relative_to(target).as_posix()
    except ValueError:
        return None
    return file.key, source_name


def moved_card_alert_lines(
    inventory: Inventory,
    *,
    target: Path,
    moved_counts: Mapping[tuple[str, str], int],
) -> list[str]:
    """Report the fixed stop reason when an append file has reached its live-card cap."""
    from .instruction_trim import CAP_REASON, MAX_MOVED_CARDS_PER_FILE

    lines = []
    for item in inventory.files:
        if item.excluded:
            continue
        source = _moved_card_source(item, target)
        moved = moved_counts.get(source) if source is not None else None
        if moved is not None and moved >= MAX_MOVED_CARDS_PER_FILE:
            lines.append(
                f"instruction_budget: move-stopped {field('path', text_name(item))} reason={CAP_REASON} {_NEXT}"
            )
    return lines


def _last_instruction_rows(
    target: Path, *, log: bool = True
) -> tuple[dict[str, tuple[int | None, str | None, str | None]], str | None]:
    """Pin counts and a pending one-pass marker from the last instructions state."""
    from .memory_care_tend import STATE_REL

    read = read_regular_file(
        target / STATE_REL, max_bytes=INSTRUCTIONS_STATE_MAX_BYTES, require_stable=True, no_follow=True
    )
    if read.reason == "too-large":
        if log:
            print("memory care: instructions pin state unavailable: state-too-large", file=sys.stderr)
        return {}, _PIN_STATE_TOO_LARGE
    if read.data is None:
        return {}, None
    try:
        payload = json.loads(read.data)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return {}, None
    if not isinstance(payload, dict):
        return {}, None
    if payload.get("instruction_pin_state_error") == _PIN_STATE_TOO_LARGE:
        if log:
            print("memory care: instructions pin state unavailable: state-too-large", file=sys.stderr)
        return {}, _PIN_STATE_TOO_LARGE

    rows = payload.get("instruction_pin_state")
    if not isinstance(rows, list):
        stages = payload.get("stages")
        instructions = stages.get("instructions") if isinstance(stages, dict) else None
        rows = instructions.get("files") if isinstance(instructions, dict) else None
    if not isinstance(rows, list):
        return {}, None
    prior: dict[str, tuple[int | None, str | None, str | None]] = {}
    for item in rows:
        if not isinstance(item, dict):
            continue
        path, count = item.get("path"), item.get("pin_headings_count")
        action, reason = item.get("action"), item.get("reason")
        valid_count = count if type(count) is int and count >= 0 else None
        valid_action = action if isinstance(action, str) else None
        valid_reason = reason if isinstance(reason, str) else None
        if isinstance(path, str) and (
            valid_count is not None or (valid_action == "skipped" and valid_reason == "pins-changed")
        ):
            prior[path] = valid_count, valid_action, valid_reason
    return prior, None


def _pin_change_pending(
    inventory: Inventory, previous: Mapping[str, tuple[int | None, str | None, str | None]]
) -> bool:
    """Whether the brief should surface a pin shrink before the next pass can move sections."""
    for file in inventory.files:
        prior = previous.get(file.display)
        if prior is None:
            continue
        count, action, reason = prior
        if (count is not None and len(file.pin_headings) < count) or (action == "skipped" and reason == "pins-changed"):
            return True
    return False


def carry_pin_state(target: Path, payload: dict[str, Any]) -> None:
    """Keep the last successful per-file pin counts across tend runs without fresh rows."""
    previous, state_error = _last_instruction_rows(target, log=False)
    stages = payload.get("stages")
    instructions = stages.get("instructions") if isinstance(stages, dict) else None
    rows = instructions.get("files") if isinstance(instructions, dict) else None
    fresh = False
    if isinstance(rows, list):
        for item in rows:
            if not isinstance(item, dict):
                continue
            path, count = item.get("path"), item.get("pin_headings_count")
            if not isinstance(path, str) or type(count) is not int or count < 0:
                continue
            action, reason = item.get("action"), item.get("reason")
            if action != "skipped" or reason != "pins-changed":
                action = reason = None
            previous[path] = count, action, reason
            fresh = True
    payload["instruction_pin_state"] = [
        {
            "path": path,
            "pin_headings_count": count,
            **({"action": action, "reason": reason} if action == "skipped" and reason == "pins-changed" else {}),
        }
        for path, (count, action, reason) in sorted(previous.items())
        if count is not None
    ]
    if state_error is not None and not fresh:
        payload["instruction_pin_state_error"] = state_error
    else:
        payload.pop("instruction_pin_state_error", None)


def config_changes(inventory: Inventory) -> dict[str, Any]:
    """What configuration did to protection in this inventory, as counts and names."""
    rejected = [note for note in inventory.override_notes if note.action == "forced-report"]
    return {
        "overrides_rejected": len(rejected),
        "limits_clamped": sum(1 for item in inventory.files if item.limit_clamped),
        "files_excluded": sum(1 for item in inventory.files if item.excluded),
        "config_notes": list(inventory.config_notes),
    }


def config_change_summary(inventory: Inventory, *, pin_change_pending: bool = False) -> str | None:
    """Counts and key names while any override was rejected, any limit clamped, any file excluded or any config key moved a limit."""
    changes = config_changes(inventory)
    notes = list(changes["config_notes"])
    if pin_change_pending and not any(note.startswith("pin_headings-") for note in notes):
        notes.append(f"pin_headings-{sum(len(item.pin_headings) for item in inventory.files)}")
    if not (
        changes["overrides_rejected"]
        or changes["limits_clamped"]
        or changes["files_excluded"]
        or notes
        or pin_change_pending
    ):
        return None
    joined_notes = ",".join(code(note) for note in notes) or "none"
    return (
        f"overrides-rejected={changes['overrides_rejected']} limits-clamped={changes['limits_clamped']} "
        f"excluded={changes['files_excluded']} config={joined_notes}"
    )


def config_change_line(inventory: Inventory, *, pin_change_pending: bool = False) -> str | None:
    """The one short brief line for `config_change_summary`, or None when nothing changed."""
    summary = config_change_summary(inventory, pin_change_pending=pin_change_pending)
    return None if summary is None else f"{_CONFIG_CHANGED_PREFIX}{summary} {_NEXT}"


# Reasons that are the normal state for a target with no OpenClaw agent: no line for them.
QUIET_LOADER_REASONS = frozenset({"config-missing", "config-workspace-unmatched"})


def file_alert_lines(inventory: Inventory, *, reasons: Mapping[str, str] | None = None) -> list[str]:
    """One line per tended file over its limit or of unknown size, then one per loader total over its cap.

    Rows marked excluded are skipped: they are never tended. Their bytes still count in the totals.
    """
    lines = []
    for item in inventory.files:
        if item.excluded:
            continue
        state, reason = state_of(item)
        if state == "could-not-trim":
            if reasons is not None:
                reason = reasons.get(item.display, reason or "report-only")
            lines.append(
                f"instruction_budget: could-not-trim {field('path', text_name(item))} {item.size}/{item.limit} "
                f"reason={code(reason or '')} {_NEXT}"
            )
        elif state == SIZE_UNKNOWN:
            lines.append(
                f"instruction_budget: size-unknown {field('path', text_name(item))} limit={item.limit} "
                f"reason={code(reason or '')} {_NEXT}"
            )
    for total in inventory.totals:
        if total.cap is not None and total.total > total.cap:
            lines.append(
                f"instruction_budget: total-over-cap {field('loader', total.loader)} {total.total}/{total.cap} {_NEXT}"
            )
    return lines


def alert_lines(inventory: Inventory, *, reasons: Mapping[str, str] | None = None) -> list[str]:
    """Every alert line for an enabled report: file and total alerts, then the config-changed line."""
    change = config_change_line(inventory)
    loader = loader_config_line(inventory)
    return [*file_alert_lines(inventory, reasons=reasons), *([loader] if loader else []), *([change] if change else [])]


def total_row(total: Any, loader_reason: str | None) -> dict[str, Any]:
    if total.cap is None:
        return {"loader": total.loader, "bytes": total.total, "cap": None, "state": "unknown", "reason": loader_reason}
    return {
        "loader": total.loader,
        "bytes": total.total,
        "cap": total.cap,
        "state": "over-cap" if total.total > total.cap else "within",
    }


def apply(
    target: Path,
    config: InstructionsConfig,
    *,
    today: date,
    dry_run: bool,
    explicit: bool = False,
    home: Path | None = None,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Measure the inventory and plan writes only for an explicitly selected stage."""
    if not config.enabled:
        return {"enabled": False}
    from . import instruction_moves
    from .instruction_moved_cards import FolderScan, scan as scan_moved_cards
    from .instruction_trim import CAP_REASON, MAX_MOVED_CARDS_PER_FILE

    def scan_inventory(inventory: Inventory) -> FolderScan:
        if explicit:
            try:
                instruction_moves.card_folder(target)
            except (ValueError, OSError):
                return FolderScan({}, {})
        sources = {source for item in inventory.files if (source := _moved_card_source(item, target)) is not None}
        return scan_moved_cards(target, sources, overflow_keys=(item.key for item in inventory.files))

    inventory = discover(target, config, home=home, environ=environ)
    scan = scan_inventory(inventory)
    previous_rows, state_error = _last_instruction_rows(target)
    rows: list[dict[str, Any]] = []
    for item in inventory.files:
        row = file_row(item, target=target, moved_counts=scan.moved_counts, pending_cards=scan.overflow_cards)
        previous = previous_rows.get(item.display)
        previous_count = previous[0] if previous is not None else None
        current_count = len(item.pin_headings)
        row["pin_headings_count"] = current_count
        if state_error is not None:
            row["action"] = "skipped"
            row["reason"] = _PIN_STATE_SKIP_REASON
        elif previous_count is not None and current_count < previous_count:
            row["action"] = "skipped"
            row["reason"] = "pins-changed"
        elif explicit and item.file_class == "append":
            row.update(
                instruction_moves.tend_file(
                    target, item, config, repository_depth=inventory.repository_depth, today=today, dry_run=dry_run
                )
            )
        rows.append(row)
    if any(row.get("decision_id") for row in rows):
        inventory = discover(target, config, home=home, environ=environ)
        scan = scan_inventory(inventory)
        measured = {
            item.display: file_row(
                item, target=target, moved_counts=scan.moved_counts, pending_cards=scan.overflow_cards
            )
            for item in inventory.files
        }
        for row in rows:
            if row.get("decision_id") and (live := measured.get(row["path"])) is not None:
                row.update({key: live[key] for key in ("bytes_after", "state", "pending_pointers") if key in live})
    if explicit:
        reported_counts = {row["path"]: row["moved_cards"] for row in rows if "moved_cards" in row}
        for item in inventory.files:
            source = _moved_card_source(item, target)
            if source is not None and item.display in reported_counts:
                scan.moved_counts[source] = reported_counts[item.display]
        for row in rows:
            if row.get("moved_cards", 0) >= MAX_MOVED_CARDS_PER_FILE:
                row["move_reason"] = CAP_REASON
            else:
                row.pop("move_reason", None)
    reasons = {row["path"]: row["reason"] for row in rows if row.get("reason")}
    alerts = [
        *alert_lines(inventory, reasons=reasons if explicit else None),
        *moved_card_alert_lines(inventory, target=target, moved_counts=scan.moved_counts),
    ]
    if state_error is not None:
        alerts.append(f"{_PIN_STATE_ALERT} reason={state_error} {_NEXT}")
    return {
        "enabled": True,
        "files": rows,
        "totals": [total_row(total, inventory.loader_reason) for total in inventory.totals],
        "alerts": alerts,
        "override_notes": [
            {"name": note.name, "reason": note.reason, "action": note.action} for note in inventory.override_notes
        ],
        "config_notes": list(inventory.config_notes),
        "loader_reason": inventory.loader_reason,
        "repository_depth": inventory.repository_depth,
    }


def invalid_config_line(error: ValueError, *, target: Path) -> str:
    """The one line every reader prints when the `[instructions]` table cannot be read."""
    detail = config_error_detail(error, home=Path.home(), target=target)
    return f'instruction_budget: config-invalid detail="{detail}"'


def inventory_failed_line(error: BaseException) -> str:
    """The one fixed line for an inventory that could not be built. Only the exception class name varies."""
    return f"instruction_budget: inventory-failed reason={code(type(error).__name__)} {_NEXT}"


_STAGE_ERRORS = (OSError, ValueError, RuntimeError, RecursionError)


def run_stage(target: Path, *, today: date, dry_run: bool, explicit: bool = False) -> dict[str, Any]:
    """The `instructions` stage of `memory care tend`, as that command calls it.

    `explicit` is a run that named this stage: a bad `[instructions]` table or an inventory
    that cannot be built raises, like a bad `[tend]` table. A default run records the failure
    as a stage error with a fixed code (`config-invalid` or `inventory-failed`) and an alert
    line, so the other stages finish and the run is saved. The caller marks the run failed.
    """
    try:
        config = load_instructions_config(target)
    except ValueError as exc:
        if explicit:
            raise
        return {
            "enabled": True,
            "error": "config-invalid",
            "detail": config_error_detail(exc, home=Path.home(), target=target),
            "alerts": [invalid_config_line(exc, target=target)],
        }
    try:
        return apply(target, config, today=today, dry_run=dry_run, explicit=explicit)
    except _STAGE_ERRORS as exc:
        if explicit:
            raise
        return {
            "enabled": True,
            "error": "inventory-failed",
            "detail": type(exc).__name__,
            "alerts": [inventory_failed_line(exc)],
        }


BLOCKED_CARD = "overflow-card-blocked"
BLOCKED_RECORD = ".brigade/memory-care/inbox/blocked-cards.json"
_NEXT_DRAIN = 'next="brigade memory care tend --stage inbox"'
_BLOCKED_MAX = 20


def blocked_card_lines(target: Path) -> list[str]:
    """One line per overflow card that is holding handoffs, read from the record ingest keeps.

    A card that is not one this feature created holds every later handoff for its file and
    type until it is repaired or removed, and the held handoffs then deliver on the next
    drain by themselves. The line gives an id and a count. The card's path is in the record
    file, as data: a path is built from a file name somebody chose.
    """
    try:
        from . import instruction_overflow_blocked as blocked

        cards = blocked.load(target)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, RecursionError, MemoryError):
        return []
    lines = []
    for card in cards if isinstance(cards, list) else []:
        if not isinstance(card, dict):
            continue
        path, held = card.get("path"), card.get("held_drafts")
        if not isinstance(path, str) or type(held) is not int or held < 0:
            continue
        digest = hashlib.sha256(path.encode("utf-8", "surrogatepass")).hexdigest()[:12]
        lines.append(
            f"instruction_budget: {BLOCKED_CARD} {field('card', 'overflow-card-' + digest)} held={held} "
            f"{field('record', BLOCKED_RECORD)} {_NEXT_DRAIN}"
        )
        if len(lines) == _BLOCKED_MAX:
            break
    return lines


def brief_payload(target: Path) -> dict[str, Any]:
    """The work brief's `instruction_budget` value, with any blocked overflow cards. It never raises."""
    payload = _budget_payload(target)
    payload["alerts"] = [*payload["alerts"], *blocked_card_lines(target)]
    return payload


def _budget_payload(target: Path) -> dict[str, Any]:
    """The budget alerts for `brief_payload`. It never raises.

    An invalid table gives one `config-invalid` line. A disabled stage keeps only the
    `config-changed` line, so turning the report off is itself visible. An inventory
    that cannot be built gives one fixed `inventory-failed` line and `error`.
    """
    try:
        try:
            config = load_instructions_config(target)
        except ValueError as exc:
            return {"alerts": [invalid_config_line(exc, target=target)]}
        inventory = discover(target, config)
        previous, state_error = _last_instruction_rows(target)
        alerts = alert_lines(inventory)
        if _pin_change_pending(inventory, previous):
            changed = config_change_line(inventory, pin_change_pending=True)
            if changed is not None:
                indexes = [index for index, line in enumerate(alerts) if line.startswith(_CONFIG_CHANGED_PREFIX)]
                if indexes:
                    alerts[indexes[0]] = changed
                else:
                    alerts.append(changed)
        if state_error is not None:
            alerts.append(f"{_PIN_STATE_ALERT} reason={state_error} {_NEXT}")
        if not config.enabled:
            return {
                "alerts": [
                    line
                    for line in alerts
                    if line.startswith(_CONFIG_CHANGED_PREFIX) or line.startswith(_PIN_STATE_ALERT)
                ]
            }
        return {"alerts": alerts}
    except _STAGE_ERRORS as exc:
        return {"alerts": [inventory_failed_line(exc)], "error": type(exc).__name__}
