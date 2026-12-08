# Stuck-work checker

Run the checker from a BrigadeStack checkout with Python 3.11 or later and the
conductor's T3 CLI. Choose the conductor threads by ID. The default mode reads
GitHub and T3 and updates a local SQLite file for observations.

```sh
python3 scripts/check_stuck_work.py --thread "$CONDUCTOR_THREAD_ID" --json
```

Omit `--json` for a terminal report. Repeat `--thread` for up to 20 conductors.
Use `--t3-db` when the CLI's environment stores `userdata/statev2.sqlite` outside
`${T3CODE_HOME:-$HOME/.t3}`. The checker opens the T3 database read-only.
Keep the same `--state` file across passes. The default is
`${XDG_STATE_HOME:-$HOME/.local/state}/brigade/stuck-work.sqlite`.
Exit `0` means the bounded pass completed, with or without findings. Exit `2`
covers incomplete data, a failed or unconfirmed repair, and invalid arguments.

| Finding code | Evidence |
| --- | --- |
| `pr_held` | The operator listed this open PR with `--hold-pr`. The checker excludes it from both repairs. |
| `green_without_queue` | Both required jobs passed on the current head, the rollup is green, and the PR and main queue views report no membership. The reported age starts at the later gate completion. GitHub does not give the time the PR first lacked a queue entry. |
| `workflow_guard_cancelled` | The latest identifiable Workflow guard job on the exact head is canceled. A later pending job supersedes an earlier cancellation. |
| `one_shot_rearmed` | More than three changes to a one-shot task's `runAt` were observed. The count is a lower bound and misses edits between passes and before the first pass. Execution count is reported separately. |
| `stale_pr_watch` | More than 30 minutes have elapsed since the newest of the watch start, visible PR and check activity, and the last observed change to the PR fingerprint. A T3 sync timestamp does not measure work. |
| `watch_repository_out_of_scope` | T3 watches a GitHub PR in another repository. The watch counts as a wake. Its activity is outside the single-repository GitHub snapshot. |
| `conductor_without_wake` | A selected, ended conductor has an open linked PR, pending request, or pending task and no observed wake. T3 watches, enabled schedules pending dispatch, local and verified remote delegates, and explicit thread waits count as wakes. |

A one-shot schedule can still be marked enabled after it runs. When T3 has
no next run time and records an execution at or after the current scheduled
time, the completed schedule provides no future wake.

A pending subagent with no local child can provide a `remote_delegate_completion`
wake. The checker uses the pending task ID from the T3 CLI to look up a running,
app-owned subagent projection for that same parent in the selected read-only
T3 database. The projection must contain both remote IDs and a null local child
ID. If the projection cannot be verified, coverage is incomplete. The checker
only reads local state for this lookup.

A report-only run reads up to three fresh Octopool GraphQL pages of 10 open PRs
against `escoffier-labs/brigadestack:main`, in creation order. Both modes cover
at most 30 open PRs and 100 check contexts per current head. The report reads
up to 30 main merge queue entries with its first page. Apply uses one fresh
snapshot for the open PRs, their exact heads, and the main merge queue.
Both modes use `OCTOPOOL_NO_FALLBACK=1` and `OCTOPOOL_FRESH=1`.

If a required PR page fails or cannot be validated, the report withholds the
whole GitHub snapshot. Coverage is incomplete if PRs remain after the third
page or a returned page has fewer than 300 remaining GraphQL points. The
checker stops fetching PR pages when quota falls below the floor or is
unavailable. The JSON report sums the costs returned by the pages and shows
remaining quota from the latest response.

Mocked replays use injected quota values and simulated timeouts to check coverage
and error handling. Live per-page latency and quota cost require separate
measurement.

The checker reads up to 500 schedule rows and at most 40 T3 thread snapshots,
including delegates. Watch activity
coverage follows the GitHub query scope. Other GitHub repositories are listed
for information when the watch has a valid start time. Notification runners can
set `--dedupe-external-watches` to emit one notice per thread, repository, PR
number, and UTC watch start while that observation remains in the local ledger,
including across temporary gaps. Ordinary diagnostic runs leave those notice
records alone. A missing
or invalid watch start, missing activity snapshot for a watch in this repository, ambiguous
check history, missing source, truncated page, or fewer than 300 remaining GraphQL
points makes coverage incomplete and disables repairs. The report describes
what these sources can establish at their respective observation times.

## Opt-in repair

Supply the full current SHA for each PR authorized for a repair. Repeat
`--hold-pr NUMBER` to maintain local holds across both report-only and repair
passes. A hold overrides `--allow-pr` for that PR at any head. For open PRs in
the GitHub snapshot, the checker emits `pr_held` in place of the green-without-queue
and canceled-guard findings.

```sh
python3 scripts/check_stuck_work.py --thread "$CONDUCTOR_THREAD_ID" \
  --apply --allow-pr "123:$AUTHORIZED_PR_HEAD" --hold-pr 456
```

Repairs require an open, non-draft, unqueued PR from the same repository and an
in-house author. The checker compares the PR ID, number, and head with the PR
associated with a main queue entry. The entry's merge-group commit can differ
from the PR head or be absent. This also covers directly queued PRs without
auto-merge intent, even when the PR-level queue fields both report absence.
Missing, malformed, truncated, or mismatched queue data blocks repairs.
A guard repair submits the exact canceled GitHub Actions job after verifying
its run, attempt, and PR association. A submitted guard rerun
defers auto-merge for the rest of that pass. GitHub can reject a rerun if the
job changed after the snapshot.
[GitHub job rerun behavior](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/re-run-workflows-and-jobs)

Queue repair requires existing squash auto-merge intent, a configured squash
merge queue on `main`, a clean merge state, and more than 30 minutes since the
gates passed, auto-merge was enabled, and the PR was updated. The checker
submits `enqueuePullRequest` with `expectedHeadOid` and `jump: false`. GitHub's
merge queue handles the merge and its required gates. The script only confirms
success when GitHub returns the ordinary queue entry for the exact PR head.
GitHub verifies the head at mutation time. The queue policy and existing
auto-merge intent come from the fresh read snapshot.
[GitHub enqueue input](https://docs.github.com/en/graphql/reference/pulls#enqueuepullrequestinput)

A local transaction records each repair attempt before the request, including
requests that later time out. Keep the ledger to prevent repeats. The oldest
observation records expire at 2,048 entries. At 2,048 repair attempts the ledger
refuses new mutations and retains dedupe history.
