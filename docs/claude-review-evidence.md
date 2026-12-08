# Managed Claude review evidence

`brigade.claude_review_evidence` normalizes one already-retrieved GitHub
check run into a frozen, sanitized observation. It performs no network calls,
provider actions, credential access or persistence. This is the first bounded
slice of issue #1601. It is not wired into the CLI, Worklore or FleetHub yet.

## Provider contract

The official [Code Review check output documentation](https://code.claude.com/docs/en/code-review#check-run-output)
describes the `Claude Code Review` check, neutral completion even with findings,
and a final HTML comment containing severity JSON:

```html
<!-- bughunter-severity: {"normal": 2, "nit": 1, "pre_existing": 0} -->
```

`normal` counts Important findings. Annotations can retain findings when an
inline comment is rejected. Neutral completion alone does not establish zero
findings or approval.

Source retrieved on 2026-10-06. This is a retrieval date. The page did not
supply a publication date for this contract.

## Pure API

```python
from brigade.claude_review_evidence import normalize_check_run, parse_severity_marker

severity = parse_severity_marker(check_run["output"]["text"])
evidence = normalize_check_run(
    check_run,
    expected_app_id=trusted_app["id"],
    expected_app_slug=trusted_app["slug"],
    current_head=pr_head_sha,
    observed_at=observation_time,
)
```

The caller must establish the expected app identity independently of this
check run. There is no hardcoded official app ID. Both the positive integer app
ID and exact slug must match, and the name must be exactly `Claude Code Review`.
Missing or invalid identity, a mismatched app, GitHub Actions, or an invalid
check ID returns `None`. An ordinary installation test containing Claude in its
name cannot become managed review evidence. The Actions slug is rejected even
if supplied as the expected identity.

The caller supplies a full 40-digit hexadecimal PR head and a timezone-aware
ISO timestamp. Invalid caller head or observation time raises `ValueError`.
Malformed JSON-compatible provider fields are rejected, omitted or retained as
unknown without raising. The function does not mutate the input.

The observation retains provider/source, app ID/slug, immutable check ID,
reviewed and current head, observation time, provider start/completion times,
validated source URL, lifecycle, conclusion, coverage and severity evidence.
It omits raw output, summaries, titles and arbitrary provider fields. Timestamps
are normalized to UTC. Invalid provider timestamps and SHAs become `None`.

| Dimension | Values and interpretation |
| --- | --- |
| Lifecycle | `queued`, `in_progress`, `completed`, or `unknown`, from status only |
| Conclusion | Recognized GitHub execution conclusion or `None`, never approval |
| Parser disposition | `known` with counts, or `unknown` with a bounded reason and `None` counts |
| Coverage | `current` for an exact head match, `stale` for another valid head, `unknown` for an invalid/missing reviewed head |

`current_findings_known` requires completed execution, current coverage and
valid counts. `current_zero_findings` also requires all three counts to
be zero. Parsed counts may remain available for pending or stale observations,
so callers must use the current predicates before claiming current coverage.
Neutral does not change lifecycle, and a `COMMENTED` review state is not a
check conclusion. The observation contains no approval decision.

`identity_key` is `github:check-run:<app-id>:<check-id>`. Repeated reads of the
same provider object retain this key, while reruns with different check IDs
remain distinct. A delayed old-head completion stays stale even if it finishes
later than a current-head run. Callers own history and supersession. This module
does not create an evidence store or choose a winning review round.

## Parser and URL limits

The parser accepts exactly one marker on the final non-empty line. It rejects
duplicate or conflicting markers, duplicate JSON keys, malformed JSON,
non-JSON constants, missing or additional keys, and any value other than a
non-negative integer. Boolean, string, float and null counts remain unknown.
The only supported keys are `normal`, `nit`, and `pre_existing`.

Output is limited to 65,536 UTF-8 bytes, the final marker line to 512 bytes,
and each count to 2,147,483,647. Oversized or future schemas remain unknown
instead of being truncated into valid evidence. Invalid UTF-8 surrogate content
also remains unknown. IDs are positive integers at most `2**63 - 1`.

Source links accept only HTTPS `github.com` paths of the form
`/<owner>/<repo>/runs/<check-id>` or `/<owner>/<repo>/check-runs/<check-id>`,
with simple bounded repository segments and the same immutable check ID.
Credentials, explicit ports, controls, encoded path segments, query parameters,
fragments and other hosts or paths are omitted. Links are limited to 2,048
characters and are never fetched. A rejected details URL falls back to a
validated `html_url`. A valid link survives unknown severity output. This
conservative URL allowlist may omit other legitimate provider links.

## Observed thread disposition

`brigade.claude_review_threads.project_review_threads` takes a normalized
`collect_managed_review` result and one already parsed observation batch.
The caller supplies the batch subject independently from the collector result.
Use only bindings proven to belong to that batch's repository, pull request
and endpoint.

```python
from brigade.claude_review_threads import THREAD_ENDPOINT, project_review_threads

projection = project_review_threads(
    collected_review,
    {
        "endpoint": THREAD_ENDPOINT,
        "repository": thread_repository,
        "pr_number": thread_pr_number,
        "coverage": "partial",
        "bindings": [
            {
                "thread_id": thread_node_id,
                "full_database_id": comment_full_database_id,
                "original_commit_oid": comment_original_commit_oid,
                "is_resolved": thread_is_resolved,
            },
        ],
    },
)
```

Each binding describes one comment in a thread. Use the
[GitHub pull request schema](https://docs.github.com/en/graphql/reference/pulls#pullrequestreviewcomment)
fields `PullRequestReviewThread.id`, `isResolved`, and the comment's
`fullDatabaseId` and `originalCommit.oid`. The
[GitHub BigInt scalar](https://docs.github.com/en/graphql/reference/other#bigint)
is encoded as a string. The projector accepts canonical positive decimal
strings through `2**63 - 1` and compares the exact integer to the collector's
inline REST comment ID. It emits `provider_id` as a decimal string so JSON
readers can distinguish adjacent 64-bit IDs. A missing full-width ID leaves
that association unknown. Repository names compare case-insensitively. The PR number and
original comment commit must agree, and the commit must be a full SHA.

Coverage takes `complete`, `partial`, `truncated`, `missing`, `access-denied`,
or `malformed`. Pass `None` for an absent batch. Mark coverage `complete`
only after the caller has accounted for all thread and thread-comment pages.
The projector inspects at most 1,000 entries from each input list in order and
emits at most 1,000 inline dispositions. Incomplete reads and local truncation
preserve valid associations in the inspected prefix. An unmatched comment
has unknown disposition even after a complete read. Repeated equivalent
bindings are idempotent. Conflicting bindings for a comment or conflicting
resolution states for the same thread leave affected associations unknown.
The projector also checks thread state on rows with missing comment IDs.
A collector-wide inline conflict leaves all dispositions unknown because the
collector reports the affected source without identifying the conflicting ID.
The projection exposes a closed set of reasons for incomplete or invalid
coverage. Its completeness refers to thread projection only.

`provider_resolved` is the observed GitHub boolean, or `None` for an unknown
disposition. A resolved thread attached to an older commit keeps its original
`reviewed_head` and has `head_coverage="stale"`. The projection carries through
the comment's existing author verification status. Callers continue to use
their existing review and finding evidence for authorship, finding matches,
finding counts, approval and merge policy. The output contains no raw
bodies, diff text or links. The API performs no collection or provider actions.

## Remaining issue coverage

Issue #1601 remains open. The bounded collector and SQLite history module now
import annotations, reviews and comments, and retain check-round supersession.
Later integration must establish supported app identity for reviews and inline
comments, correlate duplicate finding representations without adding their
counts, retain resolved-thread history, and expose evidence through existing
Worklore, Hub JSON and FleetHub readouts. No shared schema, registry,
daemon, CLI, branch protection or review-trigger behavior changes in this slice.

## Regression evidence

`tests/test_claude_review_evidence.py` uses synthetic offline fixtures for
neutral findings, valid zero counts, spoofed app identity, ordinary Actions
tests, malformed/future/oversized markers, rerun IDs, delayed stale completion,
unsafe URLs and sanitized malformed metadata. The owning boundary needs no
provider subprocesses or credentials. Run the focused project gate through
Brigade with `./scripts/verify-focused tests/test_claude_review_evidence.py` and
capture against `brigade-work`.
