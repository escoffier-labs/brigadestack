"""Offline regression test for the docs index's local Markdown links (issue #3422).

``docs/README.md`` is an index of plans and design notes. Two entries kept
advertising plan files that commit ``68a4a5d30`` retired, so readers followed
dead links. This test parses the index's inline Markdown links and asserts
that every local destination resolves to a real file, resolving paths from the
index directory (including ``../`` links). External URLs, mailto links, and
in-page anchors are out of scope by design: this is an offline check of local
destinations only.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INDEX = ROOT / "docs" / "README.md"

# Inline Markdown links: [label](destination). Labels may contain nested
# brackets (e.g. `brigade mcp`), so capture only the final `](...)` pair.
_LINK_RE = re.compile(r"\]\(([^)]+)\)")

_EXTERNAL_PREFIXES = ("http://", "https://", "mailto:", "#")


def _local_destinations() -> list[str]:
    text = INDEX.read_text(encoding="utf-8")
    return [match.group(1).strip() for match in _LINK_RE.finditer(text)]


def test_docs_index_local_links_resolve() -> None:
    missing: list[str] = []
    for dest in _local_destinations():
        if dest.startswith(_EXTERNAL_PREFIXES):
            continue  # external URLs and in-page anchors are out of scope
        target = dest.split("#", 1)[0]  # drop an optional anchor suffix
        resolved = (INDEX.parent / target).resolve()
        if not resolved.is_file():
            missing.append(f"{dest} -> {resolved}")
    assert not missing, (
        "docs/README.md links to missing files (remove the stale entries or "
        "restore the destination):\n" + "\n".join(f"- {m}" for m in missing)
    )
