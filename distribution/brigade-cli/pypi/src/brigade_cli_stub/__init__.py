"""Final migration stub for the retired brigade-cli PyPI distribution."""

from __future__ import annotations

import sys

MIGRATION_MESSAGE = (
    "brigade-cli has been renamed to brigadestack; this final release is a migration stub.\n"
    "To migrate your installation, run:\n"
    "\n"
    "  pipx uninstall brigade-cli\n"
    "  pipx install brigadestack\n"
)


def main() -> int:
    """Print the migration instructions to stderr and exit non-zero (status 1)."""
    print(MIGRATION_MESSAGE, file=sys.stderr, end="")
    return 1
