# Work Verification And Closeout

Brigade can write local verification receipts and work closeout records for completed work sessions. This gives the operator one reviewable answer for task acceptance, test command results, scanner sweep state, code review closeout state, handoff draft state, and session evidence.

## Commands

```bash
brigade work verify plan
brigade work verify run --command "python -m pytest -q tests/test_example.py"
brigade work verify runs
brigade work verify ci
brigade work verify show <run-id>
brigade work closeout latest
brigade work closeout <session-id>
```

`verify plan` checks an explicit command or verifier manifest without running it.
When the code map is installed and indexed, the plan ranks affected tests and
can suggest a focused command. Pass `--file` to choose the paths, or omit it
to use staged and unstaged changes plus nonignored untracked files. With no
command, manifest, or ranked suggestion, the plan
asks for a focused test selector or a manifest.

`verify run` executes an explicit `--command`, `--argv-json`, or `--manifest`.
Commands run with `shell=False` and support leading environment assignments
such as `PYTHONPATH=src`. Brigade rejects high-risk shell-like commands and
stores stdout, stderr, and the receipt under the following directory.

```text
.brigade/work/verify-runs/
```

`verify runs` and `verify show` inspect those receipts.

For ad hoc commands, Brigade can reuse a passing receipt for the same command
and exact tree even if other checks ran in between. Reuse looks back through
the local directory names and reads at most 64 receipt payloads. If a receipt
is unreadable or its command list cannot be fully identified, reuse stops within
its start second and all earlier seconds. Brigade runs the command if legacy
names or a tie at the cutoff prevent it from identifying a match within the
budget. An identifiable newest receipt can continue a reuse chain.
When looking further back, Brigade uses an executed run as the source. A newer
failure or intake refusal for the same command and tree blocks an older pass.

If the tree changes while Brigade prepares a reused receipt, verification runs
the commands again. The rerun proceeds even if cleanup of the unused receipt
directory fails.

`work closeout` writes a closeout record under:

```text
.brigade/work/closeouts/
```

The closeout reports local checks for the work session and the CI result for
the current commit and tree. The Markdown summary and JSON record include the
number of command records in the local receipt. Closeout also includes the
work session, task acceptance criteria when present, scanner sweep and review
state, handoff draft state, and blockers.
The session's `session.json` stores a compact closeout reference. See
[CI evidence for HEAD](verify-ci.md).

## Abridged receipt example (`schema_version` 2)

New verify receipts use integer `schema_version: 2`. `commands` is an array of command objects. Each object carries `exit_code` (integer or `null` when interrupted or timed out without a child status). The sample below is abridged to show the shape. A valid on-disk receipt also includes the required target, timestamps, run path, baseline commit, tree fingerprint, and patch digest fields listed in the schema reference.

```json
{
  "schema_version": 2,
  "run_id": "20260813-133700-work-verify-example",
  "status": "completed",
  "duration_seconds": 15.18,
  "commands": [
    {
      "command": "pytest -q tests/test_example.py",
      "argv": ["pytest", "-q", "tests/test_example.py"],
      "status": "completed",
      "exit_code": 0
    }
  ],
  "code_graph_delta": { "changed_symbol_count": 0 },
  "git": { "branch": "main", "dirty_files": 0 }
}
```

Full field list: [receipt schemas](receipt-schemas.md).

## Receipt boundaries

- A receipt is written when you run `brigade work verify run` (and by other mutating flows that document their own receipt paths).
- Not every Brigade command writes a receipt. Read-only status surfaces and some care commands update local artifacts without a verify-style receipt.
- Ad hoc shell tests outside `work verify run` leave no Brigade verify receipt.
- Declared verification contracts and budgets attach when the verify manifest or runbook carries them. Hard wall-clock and worker-dispatch ceilings apply only when those budgets are declared. See [receipt schemas](receipt-schemas.md) and the run-control notes in [technical guide](technical-guide.md).

## Ready State

A closeout is ready when:

- the work session is ended
- the newest applicable verification for the work session and current tree
  completed without a recorded change outside `.brigade/` during the run
- that receipt meets the [current verification policy](verify-gate.md)
- the consumed task has acceptance criteria when task evidence is present
- the latest scanner sweep has not failed and has no unresolved review issue
- code review has no unclosed review run and no unresolved imported finding
- handoff draft health has no open issue

Blocked closeouts are still written, so the operator has a local record of what remains.

Run local checks before ending the work session so the receipt carries that
session's ID. A receipt with the work session ID can count across different
terminals or harness sessions. A receipt with only a harness fingerprint can
count if the fingerprint matches and the run took place within the work
session. Receipts without either binding are unattributed.

Closeout skips busy and canceled runs and looks for the newest remaining
receipt for the current tree. A failed, rejected, or timed-out run for that
tree blocks closeout and names the run.

When the trusted Git base declares a required check, the newest applicable
receipt must carry an eligible verdict for the current policy. A newer
ineligible receipt blocks closeout even when an older receipt passed. Closeout
reports the reason and shows the command to rerun when it reads a valid
declaration. If the repository has no declaration, a completed receipt can
count regardless of its stamp. An unreadable declaration blocks closeout
with the file and error. If policy lookup times out, run closeout again.

When tree fingerprints differ, verification and closeout compare the paths
in the Git trees. Changes confined to `.brigade/` count as the same tree,
including the session records written by `work end`. Closeout blocks if it
cannot read the current fingerprint or compare the Git trees. When a tree
comparison is unavailable, the blocker notes that only Brigade state may have
changed. If a receipt for the session is available, closeout includes its
summary for diagnosis.

### Non-Git targets and repositories with no commit

Closeout needs a Git tree fingerprint to tie a receipt to the current tree. In a
directory that is not a Git repository, or in a repository before its first
commit, `brigade work verify run` still records a completed receipt, but
`brigade work closeout` blocks with `could not read the current tree
fingerprint`. The command exits 1 and the blocked record is still written under
`.brigade/work/closeouts/` and referenced from `session.json`, so a recorded
closeout does not mean the work is ready. There is no fallback to the receipt
status alone. Make an initial commit to get a ready closeout. A repository with
a commit and no other blocker reports ready and exits 0.

## Boundary

Local verification commands run only on an explicit `brigade work verify run` invocation. Closeout reads local records. `brigade work verify ci` contacts GitHub to refresh the saved CI result.
