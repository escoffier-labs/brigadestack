"""Which skills and cards are actually helping vs hurting the loop?"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

from brigade import ci_attestation, instruction_staleness, outcome_ledger, outcome_ratchet_report
from brigade.center_cmd.dashboard import data
from brigade.center_cmd.dashboard import render as html
from brigade.outcome_ledger_actions import parse_time
from brigade.outcome_ledger_git import GitError, Repo, is_sha

NAME = "outcomes"
TITLE = "Outcomes"
ORDER = 4

_EMPTY_MESSAGE = (
    "The outcome ranking is empty. The outcome loop is not being fed: "
    "run verification through a registered verifier and capture outcomes."
)
_RATCHET_EMPTY_MESSAGE = (
    "No outcome ratchet report yet. The weekly ratchet writes one with "
    "`brigade outcome reconcile --target . --report --proposals`."
)
_RATCHET_STALE_DAYS = 7
_LEDGER_MAX_BYTES = 1024 * 1024
_LEDGER_HISTORY_MAX_SNAPSHOTS = 64
_HISTORY_ACTIONS = {"install": "Promotion", "rollback": "Rollback", "hold": "Hold"}
_LEDGER_ACTIONS = _HISTORY_ACTIONS.keys() | {"bump"}


def fetch(target: Path) -> dict:
    payload = data.run_json(target, ["outcome", "rank"])
    payload["ratchet"] = data.run_json(target, ["outcome", "ratchet"])
    repo = Repo(target)
    try:
        commit = _ledger_head(repo)
    except GitError:
        payload["ledger_error"] = True
        return payload
    if commit is None:
        return payload

    payload["ledger_repo_slug"] = ci_attestation.repo_slug(target)
    try:
        raw = _read_committed_ledger(repo, commit)
        if raw is not None:
            payload["ledger"] = outcome_ledger.parse_ledger(raw, allow_empty=True)
    except (GitError, outcome_ledger.LedgerError):
        payload["ledger_error"] = True
    try:
        shallow = repo._run("rev-parse", "--is-shallow-repository").stdout.strip() == b"true"
        payload["ledger_history_shallow"] = shallow
        rows, incomplete, limited = _read_ledger_history(repo, commit, shallow=shallow)
        payload["ledger_history"] = rows
        payload["ledger_history_incomplete"] = incomplete
        payload["ledger_history_limited"] = limited
    except GitError:
        payload["ledger_history_incomplete"] = True
    return payload


def _ledger_head(repo: Repo) -> str | None:
    head = repo._run("rev-parse", "--verify", "--quiet", "HEAD^{commit}", check=False)
    if head.returncode == 1:
        return None
    if head.returncode != 0:
        raise GitError("cannot resolve HEAD")
    return head.stdout.decode("ascii").strip()


def _read_committed_ledger(repo: Repo, commit: str) -> bytes | None:
    path = outcome_ledger.LEDGER_PATH
    entry = repo._run("ls-tree", "--full-tree", commit, "--", path).stdout
    if not entry:
        return None
    if not entry.startswith((b"100644 blob ", b"100755 blob ")):
        raise GitError("ledger is not a regular file")

    size = repo._run("cat-file", "-s", f"{commit}:{path}").stdout
    try:
        blob_bytes = int(size)
    except ValueError as exc:
        raise GitError("invalid ledger blob size") from exc
    if blob_bytes > _LEDGER_MAX_BYTES:
        raise GitError("ledger exceeds the byte cap")
    return repo.show(commit, path, strict=True)


def _valid_fingerprint(value: object) -> bool:
    return value is None or (isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None)


def _decision_identity(subject: dict) -> tuple:
    decision = subject["decision"]
    restore = subject["restore"]
    fingerprint = subject.get("current", {}).get("fingerprint")
    if (
        not isinstance(decision["action"], str)
        or decision["action"] not in _LEDGER_ACTIONS
        or (decision["code"] is not None and not isinstance(decision["code"], str))
        or not isinstance(decision["reason"], str)
        or parse_time(decision["decided_at"]) is None
        or subject["status"] not in outcome_ledger.STATUSES
        or not isinstance(subject["band"], str)
        or not _valid_fingerprint(fingerprint)
        or (
            restore is not None
            and not (
                is_sha(restore["from_commit"])
                and is_sha(restore["to_commit"])
                and _valid_fingerprint(restore.get("from_fingerprint"))
                and _valid_fingerprint(restore.get("to_fingerprint"))
            )
        )
    ):
        raise ValueError("invalid historical decision")
    # Coverage advances the decision timestamp, current commit and restore source commit.
    # Compare the decision and the skill content it applies to across adjacent snapshots.
    return (
        decision["action"],
        decision["code"],
        decision["reason"],
        subject["status"],
        fingerprint,
        None
        if restore is None
        else (
            restore.get("from_fingerprint") or restore["from_commit"],
            restore["to_commit"],
            restore.get("to_fingerprint"),
        ),
    )


def _is_shallow_boundary(repo: Repo, commit: str) -> bool:
    parents = repo._run("rev-list", "--parents", "-n", "1", commit).stdout.split()
    if len(parents) != 1:
        return False
    # Git hides shallow parents during traversal, but the commit headers still name them.
    headers = repo._run("cat-file", "commit", commit).stdout.partition(b"\n\n")[0]
    return any(line.startswith(b"parent ") for line in headers.splitlines())


def _read_ledger_history(repo: Repo, head: str, *, shallow: bool) -> tuple[list[tuple[str, str, dict]], bool, bool]:
    # Compare merges to parent one so a ledger landed by a merge is seen at that
    # merge, even when its tree matches the proposal branch's tree.
    commits = (
        repo._run(
            "log",
            "--first-parent",
            "--diff-merges=first-parent",
            "--no-patch",
            f"--max-count={_LEDGER_HISTORY_MAX_SNAPSHOTS + 1}",
            "--format=%H",
            head,
            "--",
            f":(top,literal){outcome_ledger.LEDGER_PATH}",
        )
        .stdout.decode("ascii")
        .splitlines()
    )
    limited = len(commits) > _LEDGER_HISTORY_MAX_SNAPSHOTS
    # Use the boundary snapshot as context without claiming its inherited decisions.
    baseline = commits[-1] if commits and (limited or (shallow and _is_shallow_boundary(repo, commits[-1]))) else None
    previous: dict[str, tuple] = {}
    rows: list[tuple[str, str, dict]] = []
    incomplete = False
    for commit in reversed(commits):
        try:
            raw = _read_committed_ledger(repo, commit)
            subjects = {} if raw is None else outcome_ledger.parse_ledger(raw, allow_empty=True)["subjects"]
        except (GitError, outcome_ledger.LedgerError):
            incomplete = True
            continue

        decisions = {}
        for key, subject in sorted(subjects.items()):
            try:
                identity = _decision_identity(subject)
                changed = identity != previous.get(key) and identity[0] in _HISTORY_ACTIONS
                if changed:
                    _ledger_subject_details(subject, None)
            except (AttributeError, KeyError, TypeError, ValueError):
                incomplete = True
                if key in previous:
                    decisions[key] = previous[key]
                continue
            decisions[key] = identity
            if changed and commit != baseline:
                rows.append((commit, key.removeprefix("skill:"), subject))
        previous = decisions
    return rows[::-1], incomplete, limited


def render(payload: dict, nonce: str) -> str:
    del nonce
    if payload.get("error"):
        return html.error_panel(TITLE, str(payload["error"]))

    return (
        _ranking_panel(payload)
        + _ratchet_panel(payload.get("ratchet"))
        + _ledger_history_panel(payload)
        + _ledger_panel(payload)
    )


def _ledger_history_panel(payload: dict) -> str:
    body = []
    incomplete = payload.get("ledger_history_incomplete")
    slug = payload.get("ledger_repo_slug")
    for commit, skill_id, subject in payload.get("ledger_history", ()):
        try:
            action = _HISTORY_ACTIONS[subject["decision"]["action"]]
            details = _ledger_subject_details(subject, slug)
        except (KeyError, TypeError):
            incomplete = True
            continue
        body.append(
            f"<li><details><summary><strong>{action}</strong> · {html.esc(skill_id)} · "
            f'<code title="{html.esc(commit)}">{html.esc(commit[:12])}</code></summary>{details}</details></li>'
        )
    notes = []
    if payload.get("ledger_history_shallow"):
        notes.append("<p>History is limited to this shallow checkout.</p>")
    if payload.get("ledger_history_limited"):
        notes.append(f"<p>History is limited to the latest {_LEDGER_HISTORY_MAX_SNAPSHOTS} ledger snapshots.</p>")
    if incomplete:
        notes.append("<p>Some ledger snapshots could not be read.</p>")
    if not (body or notes):
        return ""
    return html.panel("CI decision history", "".join(notes) + ("<ul>" + "".join(body) + "</ul>" if body else ""))


def _ledger_panel(payload: dict) -> str:
    title = "CI outcome ledger"
    unreadable = "CI outcome ledger is unreadable"
    if payload.get("ledger_error"):
        return html.error_panel(title, unreadable)
    ledger = payload.get("ledger")
    try:
        if ledger is None:
            return html.panel(title, "<p>No CI outcome ledger in this repository</p>")
        covers = ledger["covers"]
        body = [
            f"<p>Cutoff {html.esc(covers['cutoff_at'])} · Main "
            f'<code title="{html.esc(covers["main_sha"])}">{html.esc(covers["main_sha"][:12])}</code></p>'
        ]
        subjects = ledger["subjects"]
        if not subjects:
            body.append("<p>No skill decisions in the CI outcome ledger</p>")
        for key, subject in sorted(subjects.items()):
            body.append(f"<h3>{html.esc(key.removeprefix('skill:'))}</h3>")
            body.append(_ledger_subject_details(subject, payload.get("ledger_repo_slug")))
    except (KeyError, TypeError):
        return html.error_panel(title, unreadable)
    return html.panel(title, "".join(body))


def _ledger_subject_details(subject: dict, slug: str | None) -> str:
    decision = subject["decision"]
    code = decision["code"]
    code_html = f" (<code>{html.esc(code)}</code>)" if code is not None else ""
    parts = [
        f"<p>Status {html.esc(subject['status'])} · Band {html.esc(subject['band'])}</p>",
        f"<p>Decision <strong>{html.esc(decision['action'])}</strong>{code_html}"
        f" · {html.esc(decision['decided_at'])}</p>",
        f"<p>{html.esc(decision['reason'])}</p>",
    ]
    restore = subject["restore"]
    if restore is not None:
        parts.append(
            f"<p>Restore from <code>{html.esc(restore['from_commit'][:12])}</code> "
            f"to <code>{html.esc(restore['to_commit'][:12])}</code></p>"
        )
    trials = subject["trials"]
    if not isinstance(trials, list):
        raise TypeError("trials must be a list")
    if not trials:
        parts.append("<p>No attested trials recorded</p>")
    else:
        parts.append("<h4>Trials</h4><ul>")
        parts.extend(_ledger_trial(trial, slug) for trial in trials)
        parts.append("</ul>")
    return "".join(parts)


def _ledger_trial(trial: dict, slug: str | None) -> str:
    detail = f"<code>{html.esc(trial['sha'][:12])}</code> · {html.esc(trial['outcome'])}"
    if trial["reason"] is not None:
        detail += f" · {html.esc(trial['reason'])}"
    jobs = trial["jobs"]
    if not isinstance(jobs, list):
        raise TypeError("jobs must be a list")
    if jobs:
        detail += "<ul>" + "".join(_ledger_job(job, slug) for job in jobs) + "</ul>"
    return f"<li>{detail}</li>"


def _ledger_job(job: dict, slug: str | None) -> str:
    run_id, job_id = job["run_id"], job["job_id"]
    if type(run_id) is not int or type(job_id) is not int:
        raise TypeError("run and job IDs must be integers")
    label = html.esc(f"Run {run_id}, job {job_id}")
    if slug:
        href = html.esc(f"https://github.com/{slug}/actions/runs/{run_id}/job/{job_id}")
        label = f'<a href="{href}">{label}</a>'
    return f"<li>{label} · {html.esc(job['conclusion'])} · {html.esc(job['completed_at'])}</li>"


def _ranking_panel(payload: dict) -> str:
    ranking = payload.get("ranking")
    if not isinstance(ranking, list):
        ranking = []
    entries = [entry for entry in ranking if isinstance(entry, dict)]
    if not entries:
        return html.panel(html.esc(TITLE), f"<p>{html.esc(_EMPTY_MESSAGE)}</p>")

    headers = [
        "Artifact",
        "Score",
        "Helped",
        "Hurt",
        "Local trials",
        "Attested trials",
        "Capability score",
        "Capability helped",
        "Capability hurt",
        "Stale records",
        "Legacy records",
    ]
    rows = []
    for entry in entries:
        rows.append(
            [
                html.esc(entry.get("artifact_id", "-")),
                html.esc(_fmt(entry.get("score"))),
                html.esc(_fmt(entry.get("helped"))),
                html.esc(_fmt(entry.get("hurt"))),
                html.esc(_fmt(entry.get("local_trials", 0))),
                html.esc(_fmt(entry.get("attested_trials", 0))),
                html.esc(_fmt(entry.get("capability_score"))),
                html.esc(_fmt(entry.get("capability_helped"))),
                html.esc(_fmt(entry.get("capability_hurt"))),
                html.esc(_fmt(entry.get("stale_records"))),
                html.esc(_fmt(entry.get("legacy_records"))),
            ]
        )
    escaped_headers = [html.esc(header) for header in headers]
    strip = _summary_strip(entries)
    return html.panel(html.esc(TITLE), f"<p>{strip}</p>" + html.table(escaped_headers, rows))


def _proposal_label(summary: dict) -> str:
    """Summarize the inbox proposals the last ratchet run filed (counts persisted in the report)."""
    counts = outcome_ratchet_report.proposal_counts(summary)
    if counts is None:
        return "not requested"
    return ", ".join(f"{key} {counts[key]}" for key in ("filed", "existing", "flagged", "skipped"))


def _ratchet_panel(raw: object) -> str:
    """Render the advisory weekly ratchet report, including how old it is."""
    title = html.esc("Outcome ratchet report")
    ratchet = raw if isinstance(raw, dict) else {}
    if ratchet.get("error"):
        return html.error_panel("Outcome ratchet report", str(ratchet["error"]))
    checks = _drift_html(ratchet.get("skill_drift")) + _instruction_staleness_html(ratchet.get("instruction_staleness"))
    if not outcome_ratchet_report.has_ratchet(ratchet):
        # No reconcile summary yet, but the scheduled drift check may have stored its result.
        return html.panel(title, f"<p>{html.esc(_RATCHET_EMPTY_MESSAGE)}</p>" + checks)

    summary_raw = ratchet.get("summary")
    summary = summary_raw if isinstance(summary_raw, dict) else {}
    generated_at = str(ratchet.get("generated_at") or "-")
    stamp = f"generated_at {generated_at} ({_age_label(ratchet.get('generated_at'))})"
    mode = outcome_ratchet_report.mode_label(ratchet.get("apply"))
    local, attested = outcome_ratchet_report.reported_trial_counts(summary)
    strip = (
        f"{stamp}; mode={mode}; decisions {summary.get('decisions', '-')}, "
        f"regression holds {summary.get('regression_holds', '-')}, "
        f"regression rollbacks {summary.get('regression_rollbacks', '-')}, "
        f"pending physical actions {summary.get('pending_physical_actions') or 0}"
        + (f" (stale {summary['stale_physical_actions']})" if summary.get("stale_physical_actions") else "")
        + f"; inbox proposals {_proposal_label(summary)}; "
        f"ineligibility_rate {_fmt(ratchet.get('ineligibility_rate'))}"
        f", trials local {local} attested {attested} (from report file)"
    )
    leading = ratchet.get("leading_ineligibility_reason")
    if leading:
        strip += f", leading reason {leading}"
    if ratchet.get("truncated"):
        strip += f"; {ratchet.get('regressions_omitted', 0)} regression row(s) omitted by the size cap"

    regressions = ratchet.get("regressions")
    if not isinstance(regressions, list):
        regressions = []
    rows = [row for row in regressions if isinstance(row, dict)]
    if not rows:
        return html.panel(
            title,
            f"<p>{html.esc(strip)}</p><p>{html.esc('No regression holds or rollbacks in the last run.')}</p>" + checks,
        )

    headers = [
        "Artifact",
        "Prior state",
        "Reason code",
        "Reason",
        "Helped",
        "Hurt",
        "Reported local trials",
        "Reported attested trials",
    ]
    body = []
    for row in rows:
        row_local, row_attested = outcome_ratchet_report.reported_trial_counts(row)
        body.append(
            [
                html.esc(row.get("artifact_id", "-")),
                html.esc(row.get("prior_state", "-")),
                html.esc(row.get("reason_code", "-")),
                html.esc(row.get("reason", "-")),
                html.esc(_fmt(row.get("helped"))),
                html.esc(_fmt(row.get("hurt"))),
                html.esc(row_local),
                html.esc(row_attested),
            ]
        )
    escaped_headers = [html.esc(header) for header in headers]
    return html.panel(title, f"<p>{html.esc(strip)}</p>" + html.table(escaped_headers, body) + checks)


def _instruction_staleness_html(raw: object) -> str:
    result = instruction_staleness.report_payload(raw)
    if result is None:
        return "<p>Instruction staleness: no scheduled scan recorded yet.</p>"
    stamp = result["generated_at"]
    summary = f"Instruction staleness: {instruction_staleness.summary(result)} ({_age_label(stamp)})"
    strip = f"<p>{html.esc(summary)}</p>"
    rows = result["findings"]
    omitted = result["total"] - len(rows)
    if omitted:
        strip += f"<p>{omitted} finding(s) omitted from this report.</p>"
    if not rows:
        return strip
    headers = ["Path", "Finding", "Detail", "Cleanup proposal"]
    body = []
    for row in rows:
        proposal = " ".join(str(row[key]) for key in ("proposal_status", "proposal_id") if row.get(key))
        body.append([html.esc(value) for value in (row["path"], row["kind"], row["detail"], proposal)])
    return strip + html.table(headers, body)


def _drift_html(raw: object) -> str:
    """Render the read-only installed-skill drift result: counts, then each flagged and refreshable copy."""
    drift = outcome_ratchet_report.drift_payload(raw)
    if drift is None:
        return f"<p>{html.esc('Skill drift: no scheduled check recorded yet.')}</p>"
    counts = drift["counts"]
    generated_at = str(drift.get("generated_at") or "-")
    strip = (
        f"Skill drift: generated_at {generated_at} ({_age_label(drift.get('generated_at'))}); "
        f"current {counts['current']}, refreshable {counts['refreshable']}, flagged {counts['flagged']}"
    )
    # Only a normalized workspace-relative path is ever shown, even if the payload were built elsewhere.
    flagged = [row for row in drift["flagged"] if outcome_ratchet_report.is_workspace_relative_path(row["path"])]
    refreshable = [
        row for row in drift["refreshable"] if outcome_ratchet_report.is_workspace_relative_path(row["path"])
    ]
    parts = [f"<p>{html.esc(strip)}</p>"]
    if flagged:
        body = [
            [html.esc(row["skill_id"]), html.esc(row["harness"]), html.esc(row["path"]), html.esc(row["reason"])]
            for row in flagged
        ]
        note = f"{drift['flagged_omitted']} flagged row(s) not listed" if drift["flagged_omitted"] else ""
        headers = [html.esc(header) for header in ("Skill", "Harness", "Path", "Reason")]
        parts.append((f"<p>{html.esc(note)}</p>" if note else "") + html.table(headers, body))
    if refreshable:
        body = [
            [html.esc(row["skill_id"]), html.esc(row["harness"]), html.esc(row["path"]), html.esc(row["command"])]
            for row in refreshable
        ]
        note = f"{drift['refreshable_omitted']} refreshable row(s) not listed" if drift["refreshable_omitted"] else ""
        headers = [html.esc(header) for header in ("Skill", "Harness", "Path", "Refresh with")]
        parts.append((f"<p>{html.esc(note)}</p>" if note else "") + html.table(headers, body))
    return "".join(parts)


def _age_label(generated_at: object) -> str:
    """Describe report age so a stale weekly run reads as stale, never current."""
    if not isinstance(generated_at, str):
        return "age unknown"
    try:
        stamp = datetime.fromisoformat(generated_at)
    except ValueError:
        return "age unknown"
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    hours = (datetime.now(timezone.utc) - stamp).total_seconds() / 3600
    if hours < 0:
        return "age unknown"
    days = int(hours // 24)
    if days >= _RATCHET_STALE_DAYS:
        return f"stale, {days}d old"
    return f"{days}d ago" if days else f"{int(hours)}h ago"


def _summary_strip(entries: list[dict]) -> str:
    def net(entry: dict) -> int:
        try:
            return int(entry.get("helped", 0)) - int(entry.get("hurt", 0))
        except (TypeError, ValueError):
            return 0

    best = max(entries, key=net)
    worst = min(entries, key=net)
    best_id = html.esc(best.get("artifact_id", "-"))
    worst_id = html.esc(worst.get("artifact_id", "-"))
    if best is worst:
        return f"Top entry: {best_id} (net {net(best):+d})."
    return (
        f"{best_id} is the biggest net help (net {net(best):+d}); "
        f"{worst_id} is the biggest net drag (net {net(worst):+d})."
    )


def _fmt(value: object) -> object:
    """Format a cell value; floats get 3 decimals, missing keys a dash."""
    if value is None:
        return "-"
    if isinstance(value, float):
        return f"{value:.3f}"
    return value
