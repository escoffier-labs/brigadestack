# Claude Action workflow declarations

Pass an already-parsed GitHub Actions workflow to
`brigade.claude_actions_workflow_discovery.classify_workflow(document, definition=definition)`.
The caller supplies a `WorkflowDefinition` with the trusted `owner/repo`,
`.github/workflows/<name>.yml` or `.yaml` path, full definition commit SHA,
time zone-aware observation timestamp and source status. Use the commit
that supplied the document, including for definitions off the default
branch. The classifier uses that identity as supplied and normalizes
the repository, SHA and timestamp.

| Field | Meaning |
| --- | --- |
| Source status | The caller supplies `complete`, `partial`, `missing`, `denied`, `malformed`, or `unsupported`. The last four skip inspection and retain the caller's distinction. |
| Scan status | `complete` means the supplied document passed the bounded structural scan. `partial` covers partial input, truncation, or unresolved references. Invalid inspected workflow structure gives `malformed`, which takes precedence over `partial`. `unknown` covers documents skipped due to source status. |
| Direct state | `declared` records a match in an inspected step. `absent-in-complete-scope` applies only to this workflow path and revision after a complete scan. Otherwise the state is `unknown`. |
| Direct declarations | One-based job and step positions and a ref kind, either `pinned-sha` for a 40-digit hexadecimal ref or `symbolic` for a supported literal ref. |
| Indirect references | Local actions, remote actions that could be composites, and reusable workflows stay unresolved. The report keeps their fixed categories even when it also finds a direct declaration. |
| Triggers | Recognized workflow event names from `on` and the names of declared `trigger_phrase`, `assignee_trigger`, and `label_trigger` inputs on a direct match. Unrecognized event names collapse to `unknown`. |

Only step-level `uses` values with the exact `anthropics/claude-code-action`
repository and a literal ref qualify as direct declarations. Job-level
`uses` can reference a reusable workflow. The caller must pass a literal
`on` key even if its YAML parser would otherwise treat the key as a Boolean.
Branch filters, event types, cron expressions, job conditions and matrix
expansion are outside the structural scan. See
[GitHub Actions workflow syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax).

For each direct declaration, the classifier projects recognized `with` inputs
to `api-key`, `oauth-token`, `anthropic-federation`, `bedrock`, `vertex`,
`foundry`, or `unknown`. The first two require a nonblank declaration of
`anthropic_api_key` or `claude_code_oauth_token`, respectively. Federation
requires both `anthropic_federation_rule_id` and `anthropic_organization_id`.
Provider switches require a literal Boolean or lowercase string `true`.
Competing modes, dynamic provider switches and incomplete or unsupported
inputs yield `unknown`. The classifier also records the workflow or
job-level `id-token` permission as `write`, `none`, or `unknown`, with a
job permission declaration taking precedence. These checks use the
[Claude Code Action v1 input manifest](https://github.com/anthropics/claude-code-action/blob/v1/action.yml)
as the input vocabulary. The caller owns any verification that a particular
action ref implements those inputs.

The scan visits up to 64 jobs and 512 steps in supplied order. It returns up
to 32 direct declarations and reads up to 32 workflow event entries.
Inspected mappings other than the jobs and trigger collections have a
128-key cap. References have a 512-character cap, refs have a
255-character syntax limit, and inspected action input strings have a
4,096-character cap. Reaching a cap that skips data sets `truncated`.
Matches seen within the budget remain usable as declarations. Results omit
ref text, job names, step names, credentials, expressions, arbitrary
permission keys, commands and raw workflow content.

A declaration leaves credential validity, workflow enablement, runtime
execution and applicability to a specific run unknown. The caller must
establish the definition revision used by a particular run before
constructing the run normalizer's
[`ConfirmedWorkflow`](claude-actions-evidence.md#caller-contract).
