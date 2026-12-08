"""Prompt-free detection and failure classification for the legacy Codex CLI."""

from __future__ import annotations

import re
from pathlib import Path

from . import proc

UNAVAILABLE = "codex-cloud-unavailable"
UNAVAILABLE_DETAIL = "Codex Cloud lane unavailable"
HELP_TIMEOUT = 3.0
_AUTH_FAILURE = re.compile(
    r"(?:\bnot (?:logged|signed) in\b|\bsign[- ]?in\b|\bauthentication\b|\bunauthorized\b|\b401\b)",
    re.IGNORECASE,
)
_RETIRED_COMMAND = re.compile(r"(?im)^(?:error: *)?unrecognized subcommand 'cloud'[ \t]*\r?$")
_HELP_COMMAND = re.compile(r"^  ([a-z][a-z0-9-]*)(?: {2,}.*)?$")


def auth_failure(output: str) -> bool:
    return _AUTH_FAILURE.search(output) is not None


def failed_output(result: proc.Result) -> bool:
    return bool(
        result.code
        or result.timed_out
        or result.output_limit_exceeded
        or result.decode_failed
        or result.incomplete_process_group
        or result.launch_failed
    )


def failure_reason(result: proc.Result) -> str:
    if result.timed_out or result.code == 124:
        return "provider-timeout"
    output = result.stderr + "\n" + result.stdout
    if result.code != 0 and _RETIRED_COMMAND.search(output):
        return UNAVAILABLE
    if result.code != 0 and not result.launch_failed and auth_failure(output):
        return "auth-failure"
    if result.code == 127:
        return UNAVAILABLE if result.launch_failed else "provider-missing"
    if result.code == 126:
        return "provider-unavailable"
    return "provider-error"


def failure_detail(reason: str) -> str:
    return UNAVAILABLE_DETAIL if reason == UNAVAILABLE else f"Codex Cloud lane check failed ({reason})"


def _cwd_available(cwd: Path | None) -> bool:
    try:
        return cwd is None or cwd.is_dir()
    except OSError:
        return False


def probe(
    *,
    executable: str | None = "codex",
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: float = HELP_TIMEOUT,
    process_registry: proc.ProcessRegistry | None = None,
) -> str | None:
    """Return a safe failure reason, or None when root help advertises cloud."""
    if executable is None:
        return UNAVAILABLE
    if timeout <= 0:
        return "provider-timeout"
    if not _cwd_available(cwd):
        return "provider-config"
    # Root help cannot interpret a missing subcommand as an interactive prompt.
    try:
        result = proc.run(
            [executable, "--help"],
            cwd=cwd,
            env=env,
            timeout=min(timeout, HELP_TIMEOUT),
            process_registry=process_registry,
        )
    except FileNotFoundError:
        return "provider-config" if not _cwd_available(cwd) else UNAVAILABLE
    except TimeoutError:
        return "provider-timeout"
    except OSError:
        return "provider-error"
    if result.code == 127 and result.launch_failed and not _cwd_available(cwd):
        return "provider-config"
    if failed_output(result):
        return failure_reason(result)
    # Require recognizable Codex root help before calling the lane retired.
    _, header, body = ("\n" + result.stdout.replace("\r\n", "\n")).partition("\nCommands:\n")
    if not header:
        return "provider-error"
    commands: set[str] = set()
    for line in body.splitlines():
        if line and not line[0].isspace():
            break
        if entry := _HELP_COMMAND.fullmatch(line):
            commands.add(entry[1])
    if not {"exec", "login"}.issubset(commands):
        return "provider-error"
    return None if "cloud" in commands else UNAVAILABLE
