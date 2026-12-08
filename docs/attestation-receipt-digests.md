# Attestation receipt digests

Test Result attestation export derives the receipt subject from a plain JSON
snapshot. The receipt digest is the SHA-256 of the compact, sorted-key JSON
serialization with only the top-level `digests` member omitted. A stored
`path` remains receipt content. Moving a receipt without rewriting it keeps
the same digest. Rewriting `path` changes the digest.

When `digests.receipt_sha256` is present, export accepts it only when
`digests.algorithm` is `sha256`, the value is lowercase 64-character hex, and
it equals the digest rederived from that snapshot. Invalid stored evidence is
refused. A receipt with no stored digest remains exportable and gets the
rederived writer digest in the Test Result statement. This keeps legacy
digestless exports compatible. Approval evidence still requires a stored
digest and is not changed by this slice.

The export command strictly parses receipts for exact IDs, prefixes, and
`latest`. Exact IDs and a single unambiguous prefix match resolve; a prefix
that matches more than one receipt run ID raises an ambiguity error. It reads
no more than 4,096 entries from the verify-runs directory, no more than 32 MiB
of receipt data in a scan, and no more than 8 MiB per receipt. The scan budget
counts bytes actually read from each receipt file, not the stat size. The
selected receipt directory is output-placement metadata, not a synthetic `path`
field in the receipt JSON. A malformed direct receipt is refused without falling
back to a different prefix match.

Statement construction always re-derives the plain receipt snapshot and its
digest from the mapping it is given at call time, even when the caller passes
a `ReceiptSnapshot`. It does not rely on a cached digest for signed evidence, so
mutating the receipt mapping between snapshot creation and statement
construction is detected instead of silently emitted as a stale subject digest.

The loader uses a target-relative pathname and a no-follow final receipt-file
read. It does not retain no-follow descriptors for every ancestor directory,
so it does not close concurrent ancestor replacement races.

## Approval collectors

Both approval v1 and v2 require a stored receipt digest on every matching verify
receipt. They validate the digest before applying any tree fingerprint filter,
so a mismatched or missing digest is reported as a receipt error rather than
silently skipped as a non-matching tree. After validation, both collectors use
the same `ReceiptSnapshot` for identity checks and pass the snapshot receipt to
Test Result re-derivation, so `receipt.json` is read exactly once and
re-derivation cannot disagree with the collector's digest.

### Worked example: an earlier allow, then a deny

A run holds two signed decisions from the same synthetic approver,
`test-approver`: an allow, and then a later deny. The target's agent-change
policy lists `human-approval` under `required_references`. The commands
and output below illustrate verification in a target that already contains
this run, its signed decisions, its lifecycle journal and its trusted keys.
To reproduce the example from a development checkout, run the integration
test that creates the temporary target, exports the statement and verifies it:

```bash
python -m pytest -q tests/test_agent_change_approval_integration.py::test_group_d_historical_signed_allow_is_unevaluated_and_cannot_count
```

Inside the prepared target, the two CLI commands are:

```bash
brigade receipts export agent-change --target . --run-id run-001 --force
brigade receipts verify-agent-change .brigade/runs/run-001 --target . --json
```

Verification exits 1. This is an excerpt of the output; other fields and
references are left out, locators are shortened to the file name, and the
order of references can differ:

```json
{
  "references": [
    {
      "kind": "human-approval",
      "locator": "02020202020202020202020202020202.json",
      "cryptographic": "valid",
      "trust": "trusted",
      "approval_state": "historical",
      "policy_outcome": "unevaluated"
    },
    {
      "kind": "human-approval",
      "locator": "03030303030303030303030303030303.json",
      "cryptographic": "valid",
      "trust": "trusted",
      "approval_state": "current",
      "policy_outcome": "fail"
    }
  ],
  "required_set": [
    {
      "kind": "human-approval",
      "status": "missing",
      "count": 0
    }
  ],
  "status": "POLICY-FAIL"
}
```

Read the two approvals in three steps.

1. **The signature.** `cryptographic: valid` and `trust: trusted` on both
   entries mean each signature verified against a key the target trusts. This
   holds for the old allow as much as for the new deny.
2. **What stays unevaluated.** A reference that validates and points at the
   latest approval event in the run's lifecycle journal is `current`. An earlier
   reference that validates, like the allow here, is `historical`. Verification
   never evaluates whether it passes current policy, so it reads `unevaluated`.
   Being historical does not protect it: it can still be `fail`, for example for
   a disallowed profile. A reference that does not validate, such as one signed
   by an untrusted key, is marked `unavailable` instead.
3. **Why the allow does not count.** A `human-approval` reference counts toward
   the required set only if it is `current` and its policy outcome does not fail
   or stay unevaluated. The allow is not current, and the current deny fails, so
   `count` is 0.

A valid, trusted signature is an assertion by a key and principal. It does not
establish which person controlled the key, that the signer was authorized at
the time of the decision, or that the key was held independently of whoever
made the change. The signed `approver.kind: human` field is written by the
signing tool and is not proof of a person.

### Worked example: one person, two identities

Approval separation of duties compares recorded principal names and key
fingerprints. It has no record of which person holds a key. In this example one
person controls the requester identity, `test-signer`, and signs an allow with a
second identity. The requester's key also signed the test result and is the
workspace attestation key. The cases use v2 approvals and synthetic identities:

```bash
python -m pytest -q tests/test_agent_change_approval_integration.py -k one_person
```

| Approving identity | Verification status | Separation checks that fail |
| --- | --- | --- |
| New key, same name `test-signer` | `POLICY-FAIL` | `approver-not-requester` |
| New key, new name `second-name` | `COMPLETE-OK` | none |
| Requester's key, new name `second-name` | `POLICY-FAIL` | `approver-not-requester`, `approver-not-producer`, `approver-key-not-workspace-key` |

In all three cases the signature is `valid` and `trusted`.

- **A new key does not give the same name a new identity.**
  `approver-not-requester` fails because the principal name still matches the
  requester.
- **A new key under a new name passes.** `COMPLETE-OK` here does not meet a
  policy that requires two independent people, because one person controls both
  identities. Brigade cannot detect this from the evidence.
- **A new name for the same key does not pass.** All three key comparisons
  fail.

If your policy requires independent people, keep your own record of which
person controls each principal and key, over which dates, and check approvals
against it outside Brigade. Where that record cannot say who held a key, treat
the person as unknown, not as a different person.

The first two cases leave the old key trusted. `brigade receipts attestation-keygen --force`
removes the replaced public key from `allowed_signers`, which affects how
earlier signatures verify. These cases do not cover that.
