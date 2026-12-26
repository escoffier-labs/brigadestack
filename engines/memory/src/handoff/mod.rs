//! Handoff core: draft, lint, list, show, archive, closeout, migrate,
//! reconcile, receipt plan/record, sources init, signed origin sidecars,
//! and top-level ingest (`ingest.py`, `handoff_origin.py`, `handoff_cmd/`,
//! `handoff_content.py`, `handoff_publish.py`, `handoff_ingest_rules.py`).
//!
//! Drafts are Markdown files in a writer inbox such as
//! `.codex/memory-handoffs/<YYYYMMDD-HHMMSS>-<slug>.md`. Tooling state lives
//! under `.brigade/handoffs/`.
pub mod diagnostics;
pub mod draft;
pub mod ingest;
pub mod lifecycle;
pub mod lint;
pub mod origin;
pub mod queue;
pub mod readability;
pub mod rules;
pub mod sections;

pub use diagnostics::{
    HandoffHealth, HandoffIssue, InboxHealth, IngestorConfig, IngestorHealth, SourceConfig,
    collect_issues, doctor_checks, format_doctor_text, format_issues_text, inspect, issues_payload,
};
pub use draft::{DraftPayload, DraftRequest, build_draft, render_handoff_draft, slugify};
pub use ingest::{
    INSPECTION_CEILING, INVALID_SOURCE_CONFIG, IngestRequest, IngestRunResult, IngestStats,
    NO_HANDOFF_INBOX, run as run_ingest,
};
pub use lifecycle::{
    ArchiveReport, ArchiveRequest, CloseoutReport, CloseoutRequest, MigrateReport, ReceiptReport,
    ReceiptRequest, ReconcileReport, SourcesInitReport, archive_drafts, closeout_drafts,
    migrate_handoffs, receipt_plan, receipt_record, reconcile_ingestor,
    refresh_archive_ingest_outcomes, sources_init,
};
pub use lint::{
    LintContext, LintReport, LintReportRow, LintResult, lint_file, lint_handoffs, lint_paths,
    lint_text,
};
pub use origin::{
    Origin, ReadHandoffError, ReviewDraft, SCHEMA as ORIGIN_SCHEMA, SESSION_KINDS, VerifiedOrigin,
    VerifiedReviewDraft, VerifiedStamp, claim_review_stamp, draft_origin, own_inbox_paths,
    owns_review_claim, publish_unverified_stamp, read_handoff, remove_stamp,
    selection_writer_inbox_rels, stamp_handoff, stamp_path, stamp_review_draft, unstamped_origin,
    verify_handoff, verify_review_draft, workspace_key,
};
pub use queue::{
    DraftQueue, HandoffDraft, IngestReceipt, IngestRunDetail, IngestRunsReport, draft_queue,
    drafts, find_draft, ingest_receipts, list_drafts, list_ingest_runs, pending_handoff_paths,
    show_draft, show_ingest_run,
};
pub use readability::{ReadabilityFinding, scan_standalone_readability};
pub use rules::CardIdIndex;

use std::path::{Path, PathBuf};

pub const CARD_ACTIONS: [&str; 2] = ["create-card", "update-card"];
pub const NO_CARD_ACTION: &str = "no-card";
pub const HANDOFF_ACTIONS: [&str; 3] = ["create-card", "update-card", NO_CARD_ACTION];
pub const IGNORED_HANDOFF_NAME: &str = "TEMPLATE.md";
pub const HANDOFF_DRAFT_STALE_HOURS: f64 = 72.0;
pub const DEFAULT_DRAFT_INBOX: &str = ".codex/memory-handoffs";
pub const DEFAULT_DRAFT_DOCUMENT: &str = ".learnings/LEARNINGS.md";
pub const SOURCES_REL: &str = ".brigade/handoff-sources.json";
pub const STATE_REL: &str = ".brigade/handoffs";

/// Writer harness id and its repo-relative handoff inbox (`selection.WRITER_INBOXES`).
pub const WRITER_INBOXES: [(&str, &str); 19] = [
    ("claude", ".claude/memory-handoffs"),
    ("codex", ".codex/memory-handoffs"),
    ("opencode", ".opencode/memory-handoffs"),
    ("antigravity", ".antigravity/memory-handoffs"),
    ("pi", ".pi/memory-handoffs"),
    ("cursor", ".cursor/memory-handoffs"),
    ("aider", ".aider/memory-handoffs"),
    ("goose", ".goose/memory-handoffs"),
    ("continue", ".continue/memory-handoffs"),
    ("copilot", ".copilot/memory-handoffs"),
    ("qwen", ".qwen/memory-handoffs"),
    ("kimi", ".kimi/memory-handoffs"),
    ("adal", ".adal/memory-handoffs"),
    ("openhands", ".openhands/memory-handoffs"),
    ("grok", ".grok/memory-handoffs"),
    ("amp", ".amp/memory-handoffs"),
    ("crush", ".crush/memory-handoffs"),
    ("hermes", ".hermes/memory-handoffs"),
    ("devin", ".devin/memory-handoffs"),
];

/// `.brigade/handoffs` under `target`.
pub fn state_root(target: &Path) -> PathBuf {
    target.join(".brigade").join("handoffs")
}
/// `.brigade/handoffs/archive.jsonl`.
pub fn archive_records_path(target: &Path) -> PathBuf {
    state_root(target).join("archive.jsonl")
}
/// `.brigade/handoffs/ingest-runs`.
pub fn ingest_runs_root(target: &Path) -> PathBuf {
    state_root(target).join("ingest-runs")
}

/// `handoff_worktrees.is_handoff_filename`: any `.md` file except `TEMPLATE.md`.
pub fn is_handoff_filename(name: &str) -> bool {
    // `Path(name).suffix == ".md"`: a bare `.md` has no suffix.
    name != IGNORED_HANDOFF_NAME
        && name
            .strip_suffix(".md")
            .is_some_and(|stem| !stem.is_empty() && stem.chars().any(|c| c != '.'))
}
