"""Print the approved usage-report consent copy as a local preview."""

import sys


_BANNER = b"Local preview only. Sends nothing and accepts no answer.\n\n"

# Approved text from issue #1861, comment 6810161482.
_PROMPT = (
    b"""Share weekly usage reports with the Brigade maintainer?

This helps us see which versions, platforms, and commands people use, so we
know what to fix and what to keep supporting.

If you answer yes, Brigade sends one report a week to check.brigade.tools:
  - a random install ID created now, not derived from your name, email,
    or machine
  - Brigade version, Python version, operating system, CPU architecture,
    install method, and whether this machine is enrolled in a Brigade fleet
  - how many times each Brigade command ran and failed, and which agent
    harnesses ran them. These are counts only, never arguments, paths,
    repository names, or file contents

Reports are pseudonymous, not anonymous: the install ID links your weeks
together. The server sees your IP address while receiving a report but does
not store it with the report. Raw reports are deleted after 90 days and only
combined totals are kept.

Nothing is sent unless you answer yes. Answering no changes nothing else,
and Brigade won't ask again.

  See what would be sent:   brigade telemetry show
  Stop and delete your ID:  brigade telemetry off
  Delete server records:    brigade telemetry reset
  Details:                  docs/telemetry.md
"""
    b"  Controller:               Solomon Neas, me@solomonneas.dev\n"  # content-guard: allow pii/email
    b"""
Share weekly usage reports? [y/N]
"""
)


if __name__ == "__main__":
    sys.stdout.buffer.write(_BANNER + _PROMPT)
