"""Byte-exact card reads and writes for memory-care backfill (#3306).

The shared card reader decodes with replacement characters and, on Windows, opens the file in
text mode, which turns CRLF into LF. The shared writer translates LF to CRLF on Windows. Backfill
must leave every byte it does not change as it found it, so it has its own read and write path:
bytes in, strict UTF-8, and bytes out. The shared pair in ``card_fingerprint`` is unchanged.
"""

from __future__ import annotations

import errno
import os
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

from .card_fingerprint import (
    _HAS_FCHMOD,
    _lstat_mode,
    _read_fd_to_bytes,
    _reject_symlink_or_non_regular,
    _verify_fd_identity,
)
from .memory_care_frontmatter import closing_index, write_fields

# What ``str.splitlines`` breaks on besides LF. A CR is allowed only as the first half of CRLF.
_UNSAFE_BOUNDARIES = frozenset("\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029")


def read_card_bytes(path: Path) -> bytes:
    """A card's raw bytes. Refuses a symlink or a file that is not regular, as the shared reader does."""
    has_nofollow = hasattr(os, "O_NOFOLLOW")
    if not has_nofollow:
        _reject_symlink_or_non_regular(path, st_mode=os.lstat(path).st_mode)
    # O_BINARY keeps Windows from translating CRLF. O_NONBLOCK keeps a path swapped for a FIFO
    # from blocking the open before the regular-file check. It is cleared once the type is known.
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if has_nofollow:
        flags |= os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if getattr(exc, "errno", None) in {errno.ELOOP, errno.EMLINK}:
            raise OSError(f"refusing symlinked path: {path}") from exc
        raise
    try:
        if not has_nofollow:
            _verify_fd_identity(path, fd)
        _reject_symlink_or_non_regular(path, st_mode=os.fstat(fd).st_mode)
        if has_nofollow and hasattr(os, "O_NONBLOCK"):
            os.set_blocking(fd, True)
        return _read_fd_to_bytes(fd)
    finally:
        os.close(fd)


def read_card_text(path: Path) -> tuple[str, bool]:
    """A card's text and whether it is exact.

    The flag is False when the bytes are not valid UTF-8. The text then holds replacement
    characters so the card can still be read for its identity, and it must never be written back.
    """
    data = read_card_bytes(path)
    try:
        return data.decode("utf-8"), True
    except UnicodeDecodeError:
        return data.decode("utf-8", errors="replace"), False


def card_view(text: str) -> str:
    """The text the scan parser sees. Scan still reads through the shared reader, so on Windows it sees LF.

    Backfill decides whether a card has frontmatter from this view, so it agrees with scan on every
    platform. The bytes it writes always come from the exact text.
    """
    return text.replace("\r\n", "\n") if sys.platform == "win32" else text


def _has_unsafe_boundary(lines: list[str], closing: int) -> bool:
    """True when a line boundary other than LF or CRLF sits at or before the closing fence."""
    last = len(lines) - 1
    for index in range(closing + 1):
        line = lines[index]
        # A CR ending a line that LF follows is half of CRLF. At the end of the file it is bare.
        if index < last and line.endswith("\r"):
            line = line[:-1]
        if not _UNSAFE_BOUNDARIES.isdisjoint(line):
            return True
    return False


def rewrite_card(text: str, exact: bool, fields: dict[str, Any]) -> str | None:
    """The card with ``fields`` written, or None when the card must be left as it is.

    Left alone: a card that is not exact UTF-8, one whose frontmatter holds a line boundary
    other than LF or CRLF, and every case ``write_fields`` refuses. Each line keeps its own ending,
    and a new line takes the ending of the line it follows.
    """
    if not exact:
        return None
    lines = text.split("\n")
    closing = closing_index(lines)
    if closing is None or _has_unsafe_boundary(lines, closing):
        return None
    updated = write_fields(lines, closing, fields, eol="\r" if lines[closing - 1].endswith("\r") else "")
    return None if updated is None else "\n".join(updated)


def write_card_atomic(path: Path, text: str) -> None:
    """Atomically replace ``path`` with ``text`` as UTF-8, with no newline translation.

    Raises ``OSError`` when the destination is or becomes a symlink or a non-regular file.
    """
    mode = _lstat_mode(path)
    if mode is not None:
        _reject_symlink_or_non_regular(path, st_mode=mode)
    preserve_mode = stat.S_IMODE(mode) if mode is not None else None
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(text.encode("utf-8"))
            handle.flush()
            os.fsync(handle.fileno())
            if preserve_mode is not None and _HAS_FCHMOD:
                os.fchmod(handle.fileno(), preserve_mode)
        mode_after = _lstat_mode(path)
        if mode_after is not None:
            _reject_symlink_or_non_regular(path, st_mode=mode_after)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
