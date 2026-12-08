# Claude Action run, job and artifact evidence

`brigade.claude_actions_evidence` normalizes one offline GitHub Actions run
fixture, stores attempt snapshots in a caller-owned SQLite database, and projects
job and artifact metadata from caller-supplied GitHub responses.

## Caller contract

`ConfirmedWorkflow(repository, workflow_id, revision)` carries a canonical
`owner/repo`, numeric workflow ID and full definition commit SHA. A future
workflow-discovery caller must confirm the actual Claude Action definition and
establish that this revision applies to the particular run being normalized.
Constructing this record validates syntax only. The normalizer cannot establish
that a workflow invokes `anthropics/claude-code-action` from a name, job label,
action ref or branch name.

`normalize_run(fixture, workflow=confirmation, observed_at=timestamp,
current_head_sha=head, runner_kind=hosting)` returns immutable typed evidence.
The provider fixture must supply matching `repository.full_name` and
`workflow_id`, plus positive integer `id` and `run_attempt`. Required identity
errors reject the record without echoing provider values. Unknown fields are
ignored, including titles, actors, commit messages, logs and transcripts.

The stable identity is `(canonical_repository, run_id, run_attempt)`. Refreshing
the same attempt preserves this identity, while reruns have distinct attempts.

## Evidence semantics and limits

| Field | Meaning and bound |
| --- | --- |
| Workflow identity | Repository syntax bounded to 140 characters, positive ID below 2^63, 40 hexadecimal definition revision |
| Repository ID | Optional positive provider ID for checking nested artifact provenance |
| Run identity | Positive run ID and attempt below 2^63, never defaulted to attempt 1 |
| Event and branch | Event up to 64 characters and branch up to 255, malformed or control-bearing text omitted |
| Head SHA | 40 hexadecimal characters, normalized to lowercase |
| Status | `queued`, `in_progress`, `completed`, `requested`, `waiting`, `pending`, or `unknown` |
| Conclusion | Explicit supported conclusion only with `completed` status, otherwise `unknown` |
| Provider times | Valid timezone-aware `created_at`, `run_started_at`, `updated_at`, normalized to UTC, otherwise absent |
| Observation time | Required caller timestamp, validated separately from provider times |
| URLs | Optional exact HTTPS GitHub run or attempt links for this repository and object, maximum 2048 characters |
| PR associations | First 20 input rows only, bounded positive numbers, optional head/base SHAs, canonical PR links |

Conclusion preserves `success`, `failure`, `cancelled`, `skipped`, `timed_out`,
`neutral`, `action_required` and `stale`. Missing or invalid status cannot become
completed from a conclusion or timestamp. A queued or running record carrying
a terminal conclusion retains an unknown conclusion.

`head_relation` compares the run SHA with the caller-supplied current comparison
SHA. It returns `current-head`, `stale-head` or `unknown`. PR associations never
promote a mismatched run SHA. A matching run SHA alone does not establish PR
review coverage. Merge commits and `pull_request_target` require caller-level
scope interpretation. `review_state`, `findings_state` and `merge_readiness`
remain `unknown`, including after successful execution.

PR association state describes only the supplied list: `complete` means its
rows were processed within the budget, `partial` marks invalid or duplicate
rows or truncation, and `unknown` means the list was missing or malformed.
When an association supplies a base repository, its identity must match the
confirmed workflow repository before Brigade includes the association.
An empty list is no proof about repository-wide PR association. The importer
must separately record endpoint scope, pagination and any exclusion settings.

The execution provider is `github-actions`. Optional caller-confirmed
`runner_kind` preserves `github-hosted` or `self-hosted` provenance and defaults
to `unknown`. The module never infers hosting from workflow or runner names and
never assigns an enrolled local node: `local_node_id` stays absent.

Run link fields accept only run and attempt read links. Other origins, credentials,
ports, query strings, fragments, encoded paths, mismatched IDs and mutation
routes are omitted. Canonical PR links are constructed from validated repository
and PR identities. Nothing follows these links.

## Cross-refresh run history

Call `ensure_run_history_schema(conn)` once when setting up the caller's SQLite
database. `store_run_observation(conn, fixture, workflow=confirmation,
observed_at=timestamp, runner_kind=hosting)` applies the same normalizer before
persisting the allowlisted snapshot. The caller owns the connection, database
location, transactions and retention.

Each attempt keeps its latest accepted snapshot by caller observation time.
Identical replays and observations at equal or earlier times leave the stored
snapshot intact. A newer record with a different workflow ID or definition
revision for the same attempt also leaves it intact. Once a run SHA is known,
a newer record must carry that same SHA to update the snapshot. The same rule
applies once the provider repository ID is known. Older snapshots can be read
with an unknown repository ID. Run history keeps one snapshot per attempt across
heads.

`load_run_history(conn, repository=repo, pull_request=number,
current_head_sha=head, limit=50)` returns `recent` repository snapshots and
`current` snapshots for the trusted PR and head. Each list is bounded
independently to the requested limit (1 to 100), ordered by descending
observation time, run ID and attempt. Current eligibility requires the run
SHA to match the trusted head and a complete provider association list with
the requested PR and matching association head. Pass `None` for unavailable PR
or head context to obtain recent history with an empty current result.
`head_relation` still describes the run SHA comparison only. Review evidence
belongs to a separate store, and coverage and approval remain unknown.

## Job and artifact metadata

Pass a normalized or loaded `ActionRunEvidence` to `normalize_jobs` or
`normalize_artifacts`, along with the decoded response, its HTTP status and
the caller-confirmed `endpoint`. The endpoint is the GitHub REST URL observed
by the caller without pagination or filter parameters. Preserve this provenance
when collecting the response. A URL copied from a row cannot establish the
scope of a listing.

- Jobs require `/repos/{owner}/{repo}/actions/runs/{run_id}/attempts/{attempt}/jobs`.
  The job's run ID must match. Any supplied attempt or run link must agree with
  the scope. A row retains its head SHA when the provider SHA matches the
  trusted run SHA. Job fields include ID, name, status, conclusion, start and
  completion times, and validated job read links. A job's successful conclusion
  records execution only.
- Artifacts require `/repos/{owner}/{repo}/actions/runs/{run_id}/artifacts`.
  The artifact identity is repository, run ID and artifact ID. GitHub's list
  response supplies no attempt identity. When `workflow_run` is present, its
  run ID must match. A supplied repository ID is checked against the trusted
  one when known. The fork's head repository ID is distinct from the workflow
  repository ID. A row retains its head SHA when the nested SHA matches the
  trusted run SHA. Fields include name, byte size, provider expiry status,
  timestamps, a well-formed SHA-256 digest when supplied, and the metadata API
  link. Expiry is reported as `expired`, `available` or `unknown` from the
  explicit provider boolean. Times alone cannot establish availability.

Each response retains at most its first 100 input rows. The result is
`complete` only if the caller confirms full, unfiltered coverage with
`complete=True`, the provider count matches the list length, and all rows
pass identity checks. Missing or contradictory identity, duplicate IDs, more
provider rows, unconfirmed pagination, and local truncation yield `partial`
for a readable list. `truncated` specifically signals the local 100-row
limit. A verified empty list can be complete. Unknown endpoint scope, missing
HTTP status or unreadable responses yield `unknown`. A scoped 401, 403 or 404
yields `inaccessible`. A scoped 410 artifact response yields `expired`.
These outcomes carry no rows.

Names are bounded to 255 characters and control-bearing values are omitted.
Links use exact HTTPS GitHub metadata routes with matching object IDs. Query
strings, fragments and download URLs are omitted. The projection never follows
a link, contacts GitHub, or persists the metadata. Steps, runner labels,
download links, logs, transcripts and arbitrary provider fields are excluded.

### Collecting through the node-local reader

`brigade.claude_actions_collector.collect_action_metadata(reader, run, limits=...)`
accepts a caller-confirmed run and a `GitHubReader` bound to its repository.
Public readers must have fallback disabled. The collector requests attempt jobs
first, then run artifacts, using the reader's existing route and quota ledger.
The listings share request, object and byte budgets. Each has its own page budget
and 100-input-row cap.

A next link must name the same listing, preserve the page size and advance by
one page. GitHub's numeric repository route is accepted when the run supplies
that repository ID. The caller-configured repository path is used for every
request. Each result includes the projected page and its source with the
unqueried endpoint, last upstream HTTP status, reader state and any collection
stop reason. If a later read fails, earlier verified rows remain partial and
the source retains the terminal outcome. Successful execution leaves review,
findings and merge readiness unknown.

A caller that already read and parsed the run's workflow file can pass
`workflow_definition=` and `workflow_document=`. The definition must name the
run's confirmed repository and definition revision, or the call is rejected
before any request. The collector classifies the document with
[`classify_workflow`](claude-actions-workflow-discovery.md) before reading jobs
and returns the report as the collection's `workflow` field, so a denied,
missing or rate-limited listing leaves the declaration evidence intact. The
collector does not fetch the definition, resolve reusable workflows or remote
actions, or read secret values, and a job name never counts as a declaration.
Without a definition the field is `None`.

## Remaining #1602 acceptance

- Workflow definition fetching and resolution, job and artifact persistence and readouts,
  and CLI and FleetHub integration remain open. Actions records,
  managed review, Claude cloud adoption and cloud capacity/admission have
  separate contracts.
- General YAML normalization beyond caller-supplied mappings and provider auth
  readiness require supported evidence. Artifact downloads, logs and transcripts
  remain excluded.

No setup step, app installation, workflow/secret write, paid review, dispatch,
rerun or trigger comment is implemented.

## Sources and verification

Sources retrieved on 2026-10-06. This is a retrieval date, not a publication
date.

[Claude Code GitHub Actions](https://code.claude.com/docs/en/github-actions)
documents the action and setup context. The
[GitHub workflow-runs REST reference](https://docs.github.com/en/rest/actions/workflow-runs)
provides the run/attempt metadata contract. The
[attempt job listing](https://docs.github.com/en/rest/actions/workflow-jobs#list-jobs-for-a-workflow-run-attempt)
and [run artifact listing](https://docs.github.com/en/rest/actions/artifacts#list-workflow-run-artifacts)
provide the response shapes for the offline metadata projection. These two
references were retrieved on 2026-12-02.
[GitHub REST pagination](https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api)
documents Link header formats. Workflow discovery remains a future responsibility.

Regression tests live in `tests/test_claude_actions_evidence.py`. The focused
development gate is `./scripts/verify-focused tests/test_claude_actions_evidence.py`,
run through Brigade with `--capture brigade-work`. The full gate is required
before publication and merge.
