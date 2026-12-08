# Closeout Receipts

Closeout commands mark reviewed local state without mutating the underlying external system.

Commands added to the daily loop:

```bash
brigade work backup closeout
brigade security closeout
brigade handoff closeout
brigade memory care closeout
brigade work acceptance
brigade release candidate compare <candidate-id>
brigade release candidate closeout <candidate-id>
```

Backup closeouts record current backup-health issue fingerprints and safe summaries under `.brigade/backups/closeouts/`.

Security closeouts record reviewed or accepted-risk state for the latest local security report under `.brigade/security/closeouts/`.

Handoff closeouts record draft id, lint state, ingestion state, target card or document, source import reference, and safe fingerprints under `.brigade/handoffs/closeouts/`.

Memory-care closeouts record refresh queue fingerprints under `.brigade/memory-care/closeouts/`. `brigade memory care closeout --dry-run` previews the queue grouped by issue kind and writes nothing.

Release candidate closeouts write `CLOSEOUT.json` inside the candidate bundle and use one of these states:

- `draft`
- `reviewed`
- `superseded`
- `archived`

Closeout commands do not run tools, promote imports, ingest handoffs, edit memory, publish releases, create tags, push commits, or mutate remotes.

## Map work closeouts and lifecycle journals to OTLP logs

`brigade work closeout` writes `.brigade/work/closeouts/<closeout-id>/closeout.json`.
`brigade receipts export journal` validates the full source journal and emits canonical
UTF-8 JSONL to a file or stdout. An optional `--since` filter preserves the selected
rows' original order, sequence numbers, and digests. Brigade ships no OTLP exporter
for these records. For JSONL export options and custody limits, see [Journal export](journal-export.md).

The tables below describe an operator-side conversion. Create one log record per
work closeout JSON object or exported lifecycle row. The `brigade.*` names are
proposed custom event names and attribute keys. Field names such as `Timestamp`
and `Body` refer to the logical [OpenTelemetry Logs Data Model](https://opentelemetry.io/docs/specs/otel/logs/data-model/).

### Work closeout JSON

This mapping covers the [work closeout receipt schema](receipt-schemas.md#brigadework_closeout-schema_version-1).
The other closeout commands above write their own formats. Use `brigade.work_closeout`
as `EventName`.

| Brigade field | JSON type | Log record destination |
| --- | --- | --- |
| `created_at` | ISO 8601 string with UTC offset | `Timestamp` for creation of the closeout. |
| `schema_version`, `closeout_id` | Integer, string | `brigade.closeout.schema_version`, `brigade.closeout.id` attributes. |
| `status`, `ready` | String (`ready` or `blocked`), boolean | `brigade.closeout.status`, `brigade.closeout.ready` attributes. |
| `session` | Object | `session.id` can go in the `brigade.work.session.id` string attribute. Review the other session fields before including any in `Body`. |
| `task`, `verification` | Object or null | Selected entries in the structured `Body`. For example, allowlist `task.id` or the verification reference's `run_id`, `status`, and `command_count` when present. Omit absent objects. |
| `ci_verification`, `scanner_sweep`, `code_review`, `handoff_drafts` | Objects | Selected evidence in `Body`, such as `ci_verification.state`. Include only the entries approved for the destination. |
| `acceptance_criteria`, `blockers` | Array, array of strings | Include approved entries in `Body`. Both can carry free text. |
| `target`, `session_path` | Strings | Omit local paths. Also omit `session.path`, `verification.path`, and `path` added by `brigade work closeout --json` after the file is written. |

### Lifecycle journal JSONL

The `brigade.run_event.v1` schema name stays the same across integer schema versions.
The producer writes version 2 for most events and version 3 for the task workspace
events listed in the [receipt schema reference](receipt-schemas.md). Valid legacy
version 1 rows can also be exported.

| Brigade field | JSON type | Log record destination |
| --- | --- | --- |
| `recorded_at` | UTC string with six fractional digits and a `Z` suffix | `Timestamp` for when Brigade recorded the lifecycle fact. |
| `event_type` | String | `EventName`, using `brigade.` followed by the original value, such as `brigade.run.planning.started`. |
| `schema`, `schema_version` | String, integer | `brigade.journal.schema`, `brigade.journal.schema_version` attributes. |
| `run_id`, `event_id`, `sequence` | Strings for the IDs, integer for `sequence` | `brigade.journal.run_id`, `brigade.journal.event_id`, `brigade.journal.sequence` attributes. Use the run ID and sequence to order a run's rows, since `recorded_at` can move backward. |
| `request_digest`, `event_digest`, `previous_digest` | 64-character lowercase hex strings, with null for `previous_digest` at sequence 1 | Optional `brigade.journal.request_digest`, `brigade.journal.event_digest`, `brigade.journal.previous_digest` string attributes. Omit the null previous digest. |
| `idempotency_key` | String | Keep local by default. If approved for export, use a `brigade.journal.idempotency_key` string attribute. |
| `payload` | Object whose fields vary by event type | Map approved payload entries to a structured `Body`. The JSONL exporter preserves the payload without redaction. |

### Fields without a direct mapping

- Convert the source time to integer nanoseconds since the Unix epoch when it
  parses and fits the unsigned 64-bit range. Leave `Timestamp` unset when the
  source time is unavailable or invalid. Set `ObservedTimestamp` from the
  collector's clock when it observes the record. Session start and end times
  describe the session and cannot substitute for either log timestamp.
- Leave `SeverityText` and `SeverityNumber` unset in this mapping. Closeout status,
  readiness, CI state, and lifecycle event type describe outcomes or transitions.
  Neither source defines a log level.
- Leave `TraceId`, `SpanId`, and `TraceFlags` unset unless the operator has actual
  trace context for the event from separate instrumentation. Closeout, work
  session, verification run, journal run, and event IDs are Brigade identifiers.
  Digests and idempotency keys do not carry trace context either.
- Set `Resource` or `InstrumentationScope` only from known source or instrumentation
  metadata. Local paths, session metadata, and payload fields have no built-in
  destination there. Keep paths and unapproved notes or evidence out of the record.
- Keep the original files for integrity checks. Digest attributes carry the
  source values for reference. The converted records cannot verify the original
  chain, and a filtered JSONL export needs the original journal context to
  verify chain links. This mapping provides no signature or batch manifest.
