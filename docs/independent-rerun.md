# Independent rerun claim

A pull request description can carry one claim about a verify run that the author did. This page shows how to write it and what the reader returns. The reader is an internal helper in `scripts/ci_rerun_claim.py`. It has no command line, writes no report and changes no check.

Leaving the claim out is normal. A description with no claim reads as absent.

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
- `inherited_test_env` takes `pythonpath_set` (true or false) and may add `py_set` (true only), `PYTEST_ADDOPTS` and `PYTEST_PLUGINS`. `pythonpath_set` is a presence flag only.
- `test_outcomes` takes the seven counts and `no_tests_ran`, in the same shape a verify receipt records.

## What the reader returns

| Status | Meaning |
| --- | --- |
| absent | No description, or no approved fence. |
| valid | One claim that fits the contract, with the exact body bytes and a digest of those bytes and the head. |
| rejected | A closed reason code and, where it applies, the claim key it concerns. The description text is never repeated. |

## Limits

- The claim carries no run id, stability flag, command status, inline environment names or argv file hashes. The comparison in `src/brigade/work_cmd/rerun_compare.py` needs those, so a valid claim cannot be compared on its own.
- A claim cannot show `PY` as clear. An omitted `py_set` stays ambiguous to the comparison.
- An unknown value never counts as agreement.
