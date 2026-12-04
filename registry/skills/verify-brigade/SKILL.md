---
name: verify-brigade
description: "Prove a Brigade change works by driving the real `brigade` CLI against a throwaway temp target, then capture receipts as evidence. Use when you changed anything under src/brigade/ and need proof beyond pytest - init/doctor wiring, work-verify receipts, Grok Bot connector packs, feed manifests, handoff lint, guard scan/redact parity, the Fleet Hub HTTP wire contract. Also use before claiming a CLI behavior in a PR body, handoff, or job report."
---

# Verify Brigade

Choose the user-facing command affected by the change from the [feature map](features/README.md). Check a paused feature's reason before using it as evidence. The helper's `--help` lists supported commands and flags.

Run from the source checkout with the dev environment installed. Use a temporary target created by the helper.

```bash
C=registry/skills/verify-brigade/control-brigade.py
$C doctor
TARGET=$($C new-target | python3 -c 'import json,sys; print(json.load(sys.stdin)["target"])')
$C doctor-target --target "$TARGET"
```

Drive the matching feature. For example, these check guard parity and the Fleet Hub wire contract on disposable data.

```bash
$C guard-parity --target "$TARGET"
$C hub-contract
```

For a CLI or map change, run `$C audit` and inspect its failures and uncovered commands. The [maintenance guide](features/MAINTENANCE.md) describes how to record gaps. Check both command output and the resulting files. Identify any surface exercised only through a stand-in.

Save the evidence before cleaning up the target, including after a failed drive.

```bash
$C evidence --target "$TARGET" --label cli-check
$C cleanup --target "$TARGET"
```

Cite the returned evidence directory under `.brigade/verification-evidence`, the observed exit status, and any work-verification receipt ID. Check the receipt's scoreability before attributing an outcome.
