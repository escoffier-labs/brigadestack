# Independent re-run claim

A pull request description can carry one claim about a verify run that the author did. This page shows how to write it and what the reader returns. The reader is an internal helper in `scripts/ci_rerun_claim.py`. It has no command line, writes no report and changes no check.

Leaving the claim out is normal.

## Writing a claim

Add one fenced block whose label is exactly `brigade-rerun-claim`. The fence starts at the left margin. The body is one JSON object.

````text
```brigade-rerun-claim
{
  "head": "<40 or 64 hex characters, the pull request head>",
  "receipt_sha256": "<64 hex characters>",
  "tree_fingerprint": "<40 or 64 hex characters>",
  "snapshot_tree": "<40 or 64 hex characters, or null>",
  "argv": ["python3", "-m", "pytest", "tests/test_example.py", "-q"],
  "required_files": ["tests/test_example.py"],
  "inherited_test_env": {"pythonpath_set": false},
  "exit_code": 0,
  "test_outcomes": {
    "passed": 3, "failed": 0, "errors": 0, "skipped": 0,
    "xfailed": 0, "xpassed": 0, "deselected": 0, "no_tests_ran": false
  },
  "reused_from": "<run id, optional>"
}
```
````

Every key except `reused_from` is required, and no other key is allowed. Each key appears once.

- `head` must equal the head commit the caller supplies.
- `argv` and `required_files` are forward-slash paths relative to the repository root. Absolute paths, `~`, backslashes, drive letters and `..` are refused.
- `inherited_test_env` takes `pythonpath_set` (true or false) and may add `py_set` (true only), `PYTEST_ADDOPTS` and `PYTEST_PLUGINS`. `pythonpath_set` is a presence flag only. The claim accepts printable ASCII for option and plugin values. A receipt containing tabs or Unicode in either value cannot be represented faithfully.
- `test_outcomes` takes the seven counts and `no_tests_ran`, in the same shape a verify receipt records.

## How the reader handles the claim

For a well-formed claim, the reader captures the exact bytes between the fence lines, including line endings, and binds them to the head commit. For an invalid claim, it records the reason and the affected key when known.

## Limits

- The claim carries no run id, stability flag, command status, inline environment names or argv file hashes. The comparison in `src/brigade/work_cmd/rerun_compare.py` needs those, so a valid claim cannot be compared on its own.
- A claim cannot show `PY` as clear. An omitted `py_set` stays ambiguous to the comparison.
- An unknown value never counts as agreement.

## What a Match means

A Match means the Independent re-run workflow ran the claimed check once on the exact head and tree, inside a sandbox with no network, no credentials and a read-only checkout, and the run itself showed the same selected files, the same exit code and the same seven test counts as the claim, with the tree unchanged before and after. Only exit 0 and an ordinary failure exit 1 are compared. It says nothing about files the check did not select. The workflow only writes a job summary: it adds no check, comment or required gate, and an unsupported command, an environment it cannot apply, an interrupted or empty run or an incomplete run is never a Match.

The re-run executes the pull request's own code in the same process that records the result. A Match shows that the tree reproduces its claim under the observer. It is not evidence against a tree written to deceive the observer.

A Mismatch can occur when the observer's environment differs from the environment of the original run.
