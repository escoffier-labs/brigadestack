//! `brigade memory` CLI wiring over `brigade-memory`.
//!
//! Implemented subcommands: `search` (local BM25 + search-log in `[hub] mode =
//! "off"`, hub-mode fused search + replica fallback in `[hub] mode = "read" |
//! "sync"` over `brigade-fleet-client`, `--include-archived` local-only search,
//! and `--repair-citations` pinned source citations), `recall` (bounded
//! session-start recall), `status`, `lint`, `topology`, `inventory`, `review`,
//! `care` (`init`, `scan`, `status`, `doctor`, `backfill`, `plan-fixes`,
//! `closeout`, `tend`), `compact`, `init-git`, `anchor`, `project-vault`, `vault-index`,
//! `vault-search`, `vault-show`, `vault-doctor`, `vault-propose`, and `reflect`
//! (`run`, `status`, `candidates`, `show`, `propose`, `preflight`, `auto-apply`,
//! plus explicit exit-3 `rollback` and `--hub`).
//! Remaining unported subcommands return `NotPorted` (exit 3).

use std::ffi::OsString;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use brigade_fleet_client::FleetError;
use brigade_fleet_client::home::{
    Env as FleetEnv, FleetSettings, Secret, SettingsRequest, constant_time_eq, load_fleet_settings,
    open_nonblocking_nofollow, resolve_token_path,
};
use brigade_fleet_client::messages::read_message_token_file;
use brigade_fleet_client::transport::{
    HubRequest, Transport as FleetTransport, require_encrypted_or_loopback,
};
use brigade_memory::Error as MemoryError;
use brigade_memory::reflect::{
    self, DEFAULT_LIMIT as REFLECT_DEFAULT_LIMIT, RunOptions as ReflectRunOptions,
};
use brigade_memory::card_reads;
use brigade_memory::care::{
    anchor as care_anchor, archive as care_archive, backfill as care_backfill,
    closeout as care_closeout, compact as care_compact, import_issues as care_import_issues,
    init as care_init, init_git as care_init_git, plan_fixes as care_plan_fixes,
    rollback_preview as care_rollback_preview, scan as care_scan, status as care_status,
    tend as care_tend,
};
use brigade_memory::doctor::{DoctorOptions, collect_status, lint as doctor_lint, resolve_paths};
use brigade_memory::fsio as memory_fsio;
use brigade_memory::hub_search::{
    self, ENV_HUB_TOKEN_FILE, ENV_HUB_URL, HubSearchError, HubSettings, HubTransport, SOURCE_ENV,
    SOURCE_FLEET, SOURCE_TABLE, TransportError,
};
use brigade_memory::operations::{
    INVENTORY_DEFAULT_LIMIT, InventoryOptions, format_inventory_text, format_topology_text,
    inventory_payload, topology_payload,
};
use brigade_memory::proposals as memory_proposals;
use brigade_memory::recall::recall;
use brigade_memory::review::{format_review_text, review_payload};
use brigade_memory::search::{DEFAULT_LIMIT, search_with_options};
use brigade_memory::search_log;
use brigade_memory::vault::{
    project as vault_project, propose as vault_propose, read as vault_read, redact as vault_redact,
};
use clap::{Args, Subcommand};

use crate::CommandOutcome;
use crate::commands::handoff_guard::{Policy, ScanOptions, scan_text};
use crate::commands::{expand_user, json_pretty, not_ported_subcommand};

#[derive(Debug, Args)]
pub struct MemoryArgs {
    #[command(subcommand)]
    pub command: MemoryCommand,
}

#[derive(Debug, Subcommand)]
pub enum MemoryCommand {
    /// Keyword-search local memory cards using BM25 and record to the search log.
    Search(MemorySearchArgs),
    /// Bounded session-start recall using task or checkout context (title, tags, path only).
    Recall(MemoryRecallArgs),
    /// Show memory card count, MEMORY.md size, pending handoffs, and dead links.
    Status(MemoryStatusArgs),
    /// Scan memory cards for dead [[wiki-links]] and suggest fixes.
    Lint(MemoryLintArgs),
    /// Show read-only memory write-path topology and health flags.
    Topology(MemoryTopologyArgs),
    /// Show read-only paginated inventory of canonical memory artifacts.
    Inventory(MemoryInventoryArgs),
    /// List unreviewed cards ranked by observed interactive opens (read-only, offline).
    Review(MemoryReviewArgs),
    /// Preview, review and apply bounded memory edits.
    Proposal(MemoryProposalArgs),
    /// Manage local memory-care scanning, plans, backfill, closeout, and tend.
    Care(MemoryCareArgs),
    /// Flatten or tighten oversized MEMORY.md entries into topic cards (dry-run by default).
    Compact(MemoryCompactArgs),
    /// Initialize the memory dir as a git repo with one initial commit.
    #[command(name = "init-git")]
    InitGit(MemoryInitGitArgs),
    /// Mint deterministic ^c-xxxxxx claim anchors on local memory cards (dry-run by default).
    Anchor(MemoryAnchorArgs),
    /// Project canonical memory one-way into an Obsidian vault (Brigade Memory/).
    #[command(name = "project-vault")]
    ProjectVault(MemoryProjectVaultArgs),
    /// Build the derived read-only index of allowlisted operator-vault roots.
    #[command(name = "vault-index")]
    VaultIndex(MemoryVaultIndexArgs),
    /// Search allowlisted operator-vault roots (read-only, untrusted hits).
    #[command(name = "vault-search")]
    VaultSearch(MemoryVaultSearchArgs),
    /// Show one operator-vault note by stable id, alias, or vault-relative path.
    #[command(name = "vault-show")]
    VaultShow(MemoryVaultShowArgs),
    /// Check operator-vault read-path config, roots, and derived index.
    #[command(name = "vault-doctor")]
    VaultDoctor(MemoryVaultDoctorArgs),
    /// Write an additive proposal note into an allowlisted operator-vault inbox.
    #[command(name = "vault-propose")]
    VaultPropose(MemoryVaultProposeArgs),
    /// Derive cited memory candidates without editing cards.
    Reflect(MemoryReflectArgs),
    /// Unported `memory` subcommands (explicit exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct MemoryCareArgs {
    #[command(subcommand)]
    pub command: MemoryCareCommand,
}

#[derive(Debug, Subcommand)]
pub enum MemoryCareCommand {
    /// Initialize .brigade/memory-care.toml for local card decay scanning.
    Init(MemoryCareInitArgs),
    /// Scan local memory cards for decay and metadata issues.
    Scan(MemoryCareScanArgs),
    /// Show memory-care status summary and health checks.
    Status(MemoryCareTargetJsonArgs),
    /// Run memory-care health checks.
    Doctor(MemoryCareTargetJsonArgs),
    /// Backfill missing card IDs, fingerprints, review dates, and freshness dates.
    Backfill(MemoryCareBackfillArgs),
    /// Plan or apply fail-closed metadata fixes from the latest scan.
    #[command(name = "plan-fixes")]
    PlanFixes(MemoryCarePlanFixesArgs),
    /// Record a reviewed or deferred closeout receipt for the current refresh queue.
    Closeout(MemoryCareCloseoutArgs),
    /// Run memory-care tend stages (dry-run or apply).
    Tend(MemoryCareTendArgs),
    /// Undo a journaled memory-care decision.
    Undo(MemoryCareDecisionArgs),
    /// Archive cards listed in a JSONL manifest.
    Archive(MemoryCareArchiveArgs),
    /// Recover prepared memory-care decisions.
    Recover(MemoryCareDecisionArgs),
    /// Inspect local writes attributable to a causal receipt.
    #[command(name = "rollback-preview")]
    RollbackPreview(MemoryCareRollbackPreviewArgs),
    /// Import memory-care refresh queue cards into the local work inbox.
    #[command(name = "import-issues")]
    ImportIssues(MemoryCareImportIssuesArgs),
    /// Clear .brigade-read-recorder-disabled after fixing permissions or disk pressure.
    #[command(name = "clear-read-recorder")]
    ClearReadRecorder(MemoryCareClearReadRecorderArgs),
    /// Unported `memory care` subcommands (explicit exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct MemoryProposalArgs {
    #[command(subcommand)]
    pub command: MemoryProposalCommand,
}

#[derive(Debug, Subcommand)]
pub enum MemoryProposalCommand {
    /// Create an exact reviewed memory proposal.
    Create(MemoryProposalCreateArgs),
    /// Show an exact reviewed memory proposal.
    Show(MemoryProposalShowArgs),
    /// Review an exact reviewed memory proposal.
    Review(MemoryProposalDecisionArgs),
    /// Reject an exact reviewed memory proposal.
    Reject(MemoryProposalDecisionArgs),
    /// Apply an exact reviewed memory proposal.
    Apply(MemoryProposalApplyArgs),
}

#[derive(Debug, Args)]
pub struct MemoryProposalCreateArgs {
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    #[arg(long)]
    pub json: bool,
    /// Relative handoff path for replace-preference.
    #[arg(long)]
    pub handoff: Option<String>,
    /// Saved contradictory finding for a v1 pair proposal.
    #[arg(long)]
    pub issue: Option<String>,
    /// Surviving card for a v1 pair proposal.
    #[arg(long)]
    pub survivor: Option<String>,
    /// Proposal relation (`merge`, `supersede`, `consolidate`, `replace-preference`).
    #[arg(long, value_parser = ["merge", "supersede", "consolidate", "replace-preference"])]
    pub relation: String,
    /// Canonical v2 source card. Repeat up to eight times.
    #[arg(long = "source")]
    pub sources: Vec<String>,
    /// JSON list of typed v2 delta operations.
    #[arg(long = "ops-file")]
    pub ops_file: Option<PathBuf>,
    /// Propose stable anchors on claim paragraphs and bullets.
    #[arg(long = "anchor-blocks")]
    pub anchor_blocks: bool,
    /// Operator reason for the proposal.
    #[arg(long)]
    pub reason: String,
}

#[derive(Debug, Args)]
pub struct MemoryProposalShowArgs {
    pub proposal_id: String,
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryProposalDecisionArgs {
    pub proposal_id: String,
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    #[arg(long)]
    pub json: bool,
    #[arg(long)]
    pub digest: String,
    #[arg(long)]
    pub reason: String,
}

#[derive(Debug, Args)]
pub struct MemoryProposalApplyArgs {
    pub proposal_id: String,
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    #[arg(long)]
    pub json: bool,
    #[arg(long)]
    pub digest: String,
}

#[derive(Debug, Args)]
pub struct MemoryCareDecisionArgs {
    pub decision_id: String,
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryCareArchiveArgs {
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    #[arg(long)]
    pub json: bool,
    #[arg(long = "from-file")]
    pub from_file: PathBuf,
    #[arg(long)]
    pub limit: Option<i64>,
}

#[derive(Debug, Args)]
pub struct MemoryCareRollbackPreviewArgs {
    #[arg(value_name = "KIND:ID")]
    pub subject: String,
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryCareImportIssuesArgs {
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    #[arg(long = "dry-run")]
    pub dry_run: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryCareClearReadRecorderArgs {
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Acknowledge that permissions or disk pressure are fixed before clearing the sentinel.
    #[arg(long)]
    pub confirm: bool,
}

#[derive(Debug, Args)]
pub struct MemoryCareInitArgs {
    /// Repo or workspace to initialize.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Overwrite an existing .brigade/memory-care.toml.
    #[arg(long)]
    pub force: bool,
    /// Also publish shipped memory-care runbook templates.
    #[arg(long)]
    pub with_runbooks: bool,
    /// Do not update .gitignore.
    #[arg(long)]
    pub no_gitignore: bool,
}

#[derive(Debug, Args)]
pub struct MemoryCareScanArgs {
    /// Repo or workspace to scan.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Deprecated no-op flag retained for CLI compatibility.
    #[arg(long)]
    pub no_tend: bool,
}

#[derive(Debug, Args)]
pub struct MemoryCareTargetJsonArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryCareBackfillArgs {
    /// Repo or workspace to backfill.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Write backfilled metadata to cards (default: dry-run).
    #[arg(long)]
    pub apply: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryCarePlanFixesArgs {
    /// Repo or workspace to inspect or fix.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Apply planned metadata fixes atomically (default: dry-run plan).
    #[arg(long)]
    pub apply: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryCareCloseoutArgs {
    /// Repo or workspace to close out.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Operator reason (required when --defer is set).
    #[arg(long, default_value = "")]
    pub reason: String,
    /// Defer unresolved queue candidates with a required --reason.
    #[arg(long)]
    pub defer: bool,
    /// Preview closeout without writing receipts.
    #[arg(long)]
    pub dry_run: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryCareTendArgs {
    /// Repo or workspace to tend.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Stage(s) to run (hub, fixes, lifecycle, retire, inbox, instructions). May be repeated.
    #[arg(long)]
    pub stage: Vec<String>,
    /// Preview tend stages without mutating files.
    #[arg(long)]
    pub dry_run: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryCompactArgs {
    /// Repo or workspace whose memory/ directory to compact.
    #[arg(short = 't', long)]
    pub target: Option<PathBuf>,
    /// Memory directory override (or MEMORY_DOCTOR_MEMORY_DIR).
    #[arg(long)]
    pub memory_dir: Option<String>,
    /// Handoffs directory override (or MEMORY_DOCTOR_HANDOFFS_DIR).
    #[arg(long)]
    pub handoffs_dir: Option<String>,
    /// MEMORY.md line threshold (default 180).
    #[arg(long)]
    pub max_lines: Option<i64>,
    /// MEMORY.md byte threshold (default 24000).
    #[arg(long)]
    pub max_bytes: Option<i64>,
    /// Write changes (default: dry-run).
    #[arg(long)]
    pub apply: bool,
    /// Commit after --apply when the memory dir is a git repo.
    #[arg(long)]
    pub commit: bool,
    /// Never commit even if MEMORY_DOCTOR_COMMIT=1.
    #[arg(long)]
    pub no_commit: bool,
    /// Commit author "Name <email>".
    #[arg(long)]
    pub commit_author: Option<String>,
}

#[derive(Debug, Args)]
pub struct MemoryInitGitArgs {
    /// Repo or workspace (uses memory/ + handoff inboxes).
    #[arg(short = 't', long)]
    pub target: Option<PathBuf>,
    /// Memory dir (cards + MEMORY.md).
    #[arg(long)]
    pub memory_dir: Option<String>,
    /// Handoffs dir.
    #[arg(long)]
    pub handoffs_dir: Option<String>,
    /// MEMORY.md line threshold.
    #[arg(long)]
    pub max_lines: Option<i64>,
    /// MEMORY.md byte threshold.
    #[arg(long)]
    pub max_bytes: Option<i64>,
}

#[derive(Debug, Args)]
pub struct MemoryAnchorArgs {
    /// Repo or workspace to scan for claim anchors.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Write anchors to cards (default: dry-run).
    #[arg(long)]
    pub apply: bool,
    /// Filter card relative paths by glob pattern. May be repeated.
    #[arg(long)]
    pub path: Vec<String>,
    /// Maximum number of files to change in one run.
    #[arg(long)]
    pub limit: Option<i64>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryStatusArgs {
    /// Repo or workspace whose memory/ directory to inspect.
    #[arg(short = 't', long)]
    pub target: Option<PathBuf>,
    /// Memory directory override (or MEMORY_DOCTOR_MEMORY_DIR).
    #[arg(long)]
    pub memory_dir: Option<String>,
    /// Handoffs directory override (or MEMORY_DOCTOR_HANDOFFS_DIR).
    #[arg(long)]
    pub handoffs_dir: Option<String>,
    /// MEMORY.md line threshold (default 180).
    #[arg(long)]
    pub max_lines: Option<i64>,
    /// MEMORY.md byte threshold (default 24000).
    #[arg(long)]
    pub max_bytes: Option<i64>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryLintArgs {
    /// Repo or workspace whose memory/ directory to inspect.
    #[arg(short = 't', long)]
    pub target: Option<PathBuf>,
    /// Memory directory override (or MEMORY_DOCTOR_MEMORY_DIR).
    #[arg(long)]
    pub memory_dir: Option<String>,
    /// Handoffs directory override (or MEMORY_DOCTOR_HANDOFFS_DIR).
    #[arg(long)]
    pub handoffs_dir: Option<String>,
    /// MEMORY.md line threshold (default 180).
    #[arg(long)]
    pub max_lines: Option<i64>,
    /// MEMORY.md byte threshold (default 24000).
    #[arg(long)]
    pub max_bytes: Option<i64>,
}

#[derive(Debug, Args)]
pub struct MemoryTopologyArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryInventoryArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Pagination offset (0-based).
    #[arg(long, default_value_t = 0)]
    pub offset: i64,
    /// Page size (1..500).
    #[arg(long, default_value_t = INVENTORY_DEFAULT_LIMIT as i64)]
    pub limit: i64,
    /// Filter by store type (card, rule, tools, user, learning). May be repeated.
    #[arg(long)]
    pub store_type: Vec<String>,
    /// Filter by category. May be repeated.
    #[arg(long)]
    pub category: Vec<String>,
    /// Filter by tag (item must include all specified tags). May be repeated.
    #[arg(long)]
    pub tag: Vec<String>,
    /// Filter by freshness (fresh, stale, missing, unassessable, not_applicable). May be repeated.
    #[arg(long)]
    pub freshness: Vec<String>,
    /// Filter by review state (reviewed, missing). May be repeated.
    #[arg(long)]
    pub review_state: Vec<String>,
    /// Filter by evidence state (present, missing, unresolved). May be repeated.
    #[arg(long)]
    pub evidence_state: Vec<String>,
    /// Filter by source harness. May be repeated.
    #[arg(long)]
    pub source_harness: Vec<String>,
    /// Filter by owning workflow. May be repeated.
    #[arg(long)]
    pub owning_workflow: Vec<String>,
}

#[derive(Debug, Args)]
pub struct MemoryReviewArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemorySearchArgs {
    /// Search terms (matched against title, tags, summary, and body).
    pub query: String,
    /// Repo or workspace to search.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Maximum matches to show.
    #[arg(long, default_value_t = DEFAULT_LIMIT)]
    pub limit: usize,
    /// Search retained local archives too.
    #[arg(long)]
    pub include_archived: bool,
    /// Attach pinned Python source citations from a JSON manifest.
    #[arg(long, value_name = "MANIFEST")]
    pub repair_citations: Option<PathBuf>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryRecallArgs {
    /// Memory hub or local read-only mirror to search.
    #[arg(short = 't', long)]
    pub target: PathBuf,
    /// Session working directory (stable repository identity, then basename fallback).
    #[arg(long)]
    pub cwd: PathBuf,
    /// Maximum matches to show (capped at 5).
    #[arg(long, default_value_t = 5)]
    pub limit: usize,
    /// Explicit task search terms (normalized and bounded to 256 characters).
    #[arg(long)]
    pub query: Option<String>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryProjectVaultArgs {
    /// Repo or workspace whose canonical memory to project.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Existing Obsidian vault directory to project into.
    #[arg(long)]
    pub vault: PathBuf,
    /// Maximum related wikilinks to emit per note.
    #[arg(long, default_value_t = vault_project::DEFAULT_MAX_RELATED as i64)]
    pub max_related: i64,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryVaultIndexArgs {
    /// Repo or workspace with .brigade/vault.toml.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryVaultSearchArgs {
    /// Search terms (matched against title, tags, path, and body).
    pub query: String,
    /// Repo or workspace with .brigade/vault.toml.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Restrict search to one configured root scope.
    #[arg(long)]
    pub scope: Option<String>,
    /// Maximum hits to return (1-100).
    #[arg(long, default_value_t = vault_read::DEFAULT_LIMIT as i64)]
    pub limit: i64,
    /// Include notes marked archived or under archive/.
    #[arg(long)]
    pub include_archived: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryVaultShowArgs {
    /// Stable note id, alias, or vault-relative path.
    #[arg(value_name = "NOTE_ID")]
    pub note_id: String,
    /// Repo or workspace with .brigade/vault.toml.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryVaultDoctorArgs {
    /// Repo or workspace with .brigade/vault.toml.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryVaultProposeArgs {
    /// Repo or workspace with .brigade/vault.toml.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Note title (used for frontmatter title and inbox filename).
    #[arg(long)]
    pub title: String,
    /// Configured inbox root name (not a filesystem path). Unknown scopes error.
    #[arg(long)]
    pub scope: String,
    /// Report the destination and rendered bytes without writing the vault.
    #[arg(long)]
    pub dry_run: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryReflectArgs {
    #[command(subcommand)]
    pub command: MemoryReflectCommand,
}

#[derive(Debug, Subcommand)]
pub enum MemoryReflectCommand {
    /// Run deterministic memory reflection candidates.
    Run(MemoryReflectRunArgs),
    /// Status deterministic memory reflection candidates.
    Status(MemoryReflectTargetJsonArgs),
    /// Candidates deterministic memory reflection candidates.
    Candidates(MemoryReflectTargetJsonArgs),
    /// Show deterministic memory reflection candidates.
    Show(MemoryReflectShowArgs),
    /// Propose deterministic memory reflection candidates.
    Propose(MemoryReflectProposeArgs),
    /// Preflight deterministic memory reflection candidates.
    Preflight(MemoryReflectPreflightArgs),
    /// Rollback deterministic memory reflection candidates.
    Rollback(MemoryReflectRollbackArgs),
    /// Toggle automatic Tier 0 application policy.
    #[command(name = "auto-apply")]
    AutoApply(MemoryReflectAutoApplyArgs),
}

#[derive(Debug, Args)]
pub struct MemoryReflectTargetJsonArgs {
    /// Target workspace directory.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryReflectRunArgs {
    /// Target workspace directory.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Require hub memory, never fall back to local cards.
    #[arg(long)]
    pub hub: bool,
    /// Skip a hub run paused after three failures.
    #[arg(long)]
    pub scheduled: bool,
    /// Exact card frontmatter scope (missing scope means repo).
    #[arg(long)]
    pub scope: Option<String>,
    /// Candidate limit from 1 to 100.
    #[arg(long, default_value_t = REFLECT_DEFAULT_LIMIT)]
    pub limit: usize,
    /// Attempt policy-gated Tier 0 application.
    #[arg(long)]
    pub apply: bool,
    /// Print metadata diffs and duplicate summaries.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct MemoryReflectShowArgs {
    /// Candidate ID (`candidate-<24hex>`).
    pub candidate_id: String,
    /// Target workspace directory.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryReflectProposeArgs {
    /// Candidate ID (`candidate-<24hex>`).
    pub candidate_id: String,
    /// Human reason for the proposal.
    #[arg(long)]
    pub reason: String,
    /// Target workspace directory.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryReflectPreflightArgs {
    /// Candidate ID (`candidate-<24hex>`).
    pub candidate_id: String,
    /// Target-relative diagnostic policy JSON.
    #[arg(long)]
    pub policy: Option<String>,
    /// Target workspace directory.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryReflectRollbackArgs {
    /// Applied hub proposal to compensate.
    pub proposal_id: String,
    /// Target workspace directory.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryReflectAutoApplyArgs {
    /// Auto-apply mode (`on` or `off`).
    pub mode: String,
    /// Target workspace directory.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

pub fn dispatch(args: &MemoryArgs) -> CommandOutcome {
    match &args.command {
        MemoryCommand::Search(a) => run_search(a),
        MemoryCommand::Recall(a) => run_recall(a),
        MemoryCommand::Status(a) => run_status(a),
        MemoryCommand::Lint(a) => run_lint(a),
        MemoryCommand::Topology(a) => run_topology(a),
        MemoryCommand::Inventory(a) => run_inventory(a),
        MemoryCommand::Review(a) => run_review(a),
        MemoryCommand::Proposal(a) => run_proposal(a),
        MemoryCommand::Care(a) => run_care(a),
        MemoryCommand::Compact(a) => run_compact(a),
        MemoryCommand::InitGit(a) => run_init_git(a),
        MemoryCommand::Anchor(a) => run_anchor(a),
        MemoryCommand::ProjectVault(a) => run_project_vault(a),
        MemoryCommand::VaultIndex(a) => run_vault_index(a),
        MemoryCommand::VaultSearch(a) => run_vault_search(a),
        MemoryCommand::VaultShow(a) => run_vault_show(a),
        MemoryCommand::VaultDoctor(a) => run_vault_doctor(a),
        MemoryCommand::VaultPropose(a) => run_vault_propose(a),
        MemoryCommand::Reflect(a) => run_reflect(a),
        MemoryCommand::Unported(rest) => not_ported_subcommand("memory", rest),
    }
}

fn emit_doctor_error(err: &MemoryError) -> CommandOutcome {
    let code = match err {
        MemoryError::Invalid(_) | MemoryError::DraftRefused(_) => 2,
        MemoryError::NotFound(_) | MemoryError::Io(_) => 1,
    };
    CommandOutcome::err(code, format!("brigade memory: {err}"))
}

fn run_status(args: &MemoryStatusArgs) -> CommandOutcome {
    let target = args.target.as_deref().map(expand_user);
    let cfg = match resolve_paths(&DoctorOptions {
        memory_dir: args.memory_dir.as_deref(),
        handoffs_dir: args.handoffs_dir.as_deref(),
        max_lines: args.max_lines,
        max_bytes: args.max_bytes,
        target: target.as_deref(),
        require_handoffs: false,
    }) {
        Ok(c) => c,
        Err(err) => return emit_doctor_error(&err),
    };
    let status = match collect_status(&cfg) {
        Ok(s) => s,
        Err(err) => return emit_doctor_error(&err),
    };
    if args.json {
        CommandOutcome::ok(status.to_json_text())
    } else {
        CommandOutcome::ok(status.to_text())
    }
}

fn run_lint(args: &MemoryLintArgs) -> CommandOutcome {
    let target = args.target.as_deref().map(expand_user);
    let cfg = match resolve_paths(&DoctorOptions {
        memory_dir: args.memory_dir.as_deref(),
        handoffs_dir: args.handoffs_dir.as_deref(),
        max_lines: args.max_lines,
        max_bytes: args.max_bytes,
        target: target.as_deref(),
        require_handoffs: false,
    }) {
        Ok(c) => c,
        Err(err) => return emit_doctor_error(&err),
    };
    let report = match doctor_lint(&cfg) {
        Ok(r) => r,
        Err(err) => return emit_doctor_error(&err),
    };
    CommandOutcome {
        exit_code: if report.is_clean() { 0 } else { 1 },
        stdout: Some(report.to_text()),
        stderr: None,
    }
}

fn run_topology(args: &MemoryTopologyArgs) -> CommandOutcome {
    let target = expand_user(&args.target);
    let payload = match topology_payload(&target) {
        Ok(p) => p,
        Err(err) => return emit_memory_error(&err),
    };
    if args.json {
        CommandOutcome::ok(json_pretty(&payload))
    } else {
        CommandOutcome::ok(format_topology_text(&payload))
    }
}

fn run_inventory(args: &MemoryInventoryArgs) -> CommandOutcome {
    let target = expand_user(&args.target);
    let opts = InventoryOptions {
        offset: args.offset,
        limit: args.limit,
        store_type: args.store_type.clone(),
        category: args.category.clone(),
        tag: args.tag.clone(),
        freshness: args.freshness.clone(),
        review_state: args.review_state.clone(),
        evidence_state: args.evidence_state.clone(),
        source_harness: args.source_harness.clone(),
        owning_workflow: args.owning_workflow.clone(),
    };
    let payload = match inventory_payload(&target, &opts) {
        Ok(p) => p,
        Err(err) => return emit_memory_error(&err),
    };
    if args.json {
        CommandOutcome::ok(json_pretty(&payload))
    } else {
        CommandOutcome::ok(format_inventory_text(&payload))
    }
}

fn run_review(args: &MemoryReviewArgs) -> CommandOutcome {
    let target = expand_user(&args.target);
    let payload = match review_payload(&target) {
        Ok(p) => p,
        Err(err) => return emit_memory_error(&err),
    };
    if args.json {
        let json = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into());
        CommandOutcome::ok(json)
    } else {
        CommandOutcome::ok(format_review_text(&payload))
    }
}

fn emit_memory_error(err: &MemoryError) -> CommandOutcome {
    let code = match err {
        MemoryError::Invalid(_) | MemoryError::DraftRefused(_) => 2,
        MemoryError::NotFound(_) | MemoryError::Io(_) => 1,
    };
    CommandOutcome::err(code, format!("error: {err}"))
}

struct FleetHubTransport {
    rt: tokio::runtime::Runtime,
    transport: FleetTransport,
}

impl FleetHubTransport {
    fn new() -> std::result::Result<Self, String> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("could not build HTTP runtime: {e}"))?;
        Ok(Self {
            rt,
            transport: FleetTransport::new(),
        })
    }
}

impl HubTransport for FleetHubTransport {
    fn post_json(
        &self,
        url: &str,
        token: &str,
        body: &serde_json::Value,
        timeout: Duration,
    ) -> std::result::Result<(u16, Option<serde_json::Value>), TransportError> {
        if let Err(err) = require_encrypted_or_loopback(url) {
            return Err(TransportError::Config(err.to_string()));
        }
        let secret = Secret::new(token);
        let req = HubRequest::post(url.to_string(), &secret, timeout)
            .json(body)
            .map_err(|e| TransportError::Config(e.to_string()))?;
        match self.rt.block_on(self.transport.send(req)) {
            Ok(resp) => Ok((resp.status, resp.json())),
            Err(FleetError::Timeout { .. }) => Err(TransportError::Timeout),
            Err(FleetError::ResponseTooLarge { .. }) => Err(TransportError::ResponseBudget),
            Err(FleetError::InsecureHub) | Err(FleetError::Config(_)) => {
                Err(TransportError::Config("hub url or config invalid".into()))
            }
            Err(_) => Err(TransportError::Unreachable),
        }
    }
}

fn validate_override_url(raw: &str, label: &str) -> std::result::Result<String, String> {
    let url = raw.trim().trim_end_matches('/').to_string();
    if url.is_empty() {
        return Err(format!("{label} must be a non-empty URL"));
    }
    if let Err(err) = require_encrypted_or_loopback(&url) {
        return Err(format!("{label}: {err}"));
    }
    let rest = url
        .split_once("://")
        .map(|(_, r)| r)
        .ok_or_else(|| format!("{label} must be a valid URL"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err(format!("{label} must not embed credentials"));
    }
    if authority.is_empty() {
        return Err(format!("{label} must include a host"));
    }
    Ok(url)
}

fn read_fleet_toml_bounded(config_path: &Path) -> std::result::Result<Option<String>, String> {
    const MAX_FLEET_TOML_BYTES: u64 = 1024 * 1024;
    let resolved = match std::fs::canonicalize(config_path) {
        Ok(p) => p,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("could not read fleet config: {err}")),
    };
    let file = match open_nonblocking_nofollow(&resolved) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("could not read fleet config: {err}")),
    };
    let meta = file
        .metadata()
        .map_err(|err| format!("could not stat fleet config: {err}"))?;
    if !meta.is_file() {
        return Err("fleet config must be a regular file".into());
    }
    let mut buf = Vec::new();
    file.take(MAX_FLEET_TOML_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|err| format!("could not read fleet config: {err}"))?;
    if buf.len() as u64 > MAX_FLEET_TOML_BYTES {
        return Err("fleet config exceeds maximum size".into());
    }
    let text =
        String::from_utf8(buf).map_err(|err| format!("fleet config is not valid UTF-8: {err}"))?;
    Ok(Some(text))
}

fn same_file(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b)) {
            return ma.dev() == mb.dev() && ma.ino() == mb.ino();
        }
    }
    let ra = std::fs::canonicalize(a).unwrap_or_else(|_| a.to_path_buf());
    let rb = std::fs::canonicalize(b).unwrap_or_else(|_| b.to_path_buf());
    ra == rb
}

fn fleet_token_paths(
    env: &FleetEnv,
    config_path: &Path,
) -> std::result::Result<Vec<PathBuf>, String> {
    let Some(text) = read_fleet_toml_bounded(config_path)? else {
        return Ok(Vec::new());
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let table = toml::from_str::<toml::Table>(text)
        .map_err(|err| format!("invalid fleet config: {err}"))?;
    let Some(toml::Value::Table(fleet)) = table.get("fleet") else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for key in ["node_token_file", "token_file"] {
        if let Some(toml::Value::String(raw)) = fleet.get(key) {
            if let Some(path) = resolve_token_path(env, raw, config_path) {
                out.push(path);
            }
        }
    }
    Ok(out)
}

fn refuse_fleet_credential(
    token: &str,
    token_path: &Path,
    label: &str,
    env: &FleetEnv,
    config_path: Option<&Path>,
    fleet_node: Option<&FleetSettings>,
    fleet_admin: Option<&FleetSettings>,
) -> std::result::Result<(), String> {
    if let Some(cfg) = config_path {
        for fleet_path in fleet_token_paths(env, cfg)? {
            if same_file(token_path, &fleet_path) {
                return Err(format!(
                    "{label} must not reuse the fleet node_token_file; mint a dedicated memory-hub credential"
                ));
            }
        }
    }
    let candidates = [
        fleet_node.map(|f| &f.node_token),
        fleet_admin.map(|f| &f.admin_token),
    ];
    for candidate in candidates.into_iter().flatten() {
        let exposed = candidate.expose();
        if !exposed.is_empty() && constant_time_eq(exposed.as_bytes(), token.as_bytes()) {
            return Err(format!(
                "{label} must not reuse the fleet credential; mint a dedicated memory-hub credential"
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn load_dedicated_token(
    raw_path: &str,
    label: &str,
    expand_tilde: bool,
    env: &FleetEnv,
    config_path: Option<&Path>,
    fleet_node: Option<&FleetSettings>,
    fleet_admin: Option<&FleetSettings>,
) -> std::result::Result<String, String> {
    let trimmed = Path::new(raw_path.trim());
    let resolved = if expand_tilde {
        expand_user(trimmed)
    } else {
        trimmed.to_path_buf()
    };
    if !resolved.is_absolute() {
        return Err(format!("{label} must be an absolute path"));
    }
    let token = read_message_token_file(&resolved)
        .map_err(|e| format!("{label}: {e}"))?
        .expose()
        .to_string();
    refuse_fleet_credential(
        &token,
        &resolved,
        label,
        env,
        config_path,
        fleet_node,
        fleet_admin,
    )?;
    Ok(token)
}

fn read_memory_hub_table(
    config_path: &Path,
) -> std::result::Result<Option<(String, String)>, String> {
    let Some(text) = read_fleet_toml_bounded(config_path)? else {
        return Ok(None);
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let table: toml::Table =
        toml::from_str(text).map_err(|e| format!("invalid fleet.toml: {e}"))?;
    let Some(section) = table.get("memory_hub") else {
        return Ok(None);
    };
    let toml::Value::Table(hub) = section else {
        return Err("[memory_hub] must be a table".into());
    };
    let mut unknown: Vec<&str> = hub
        .keys()
        .map(String::as_str)
        .filter(|k| !matches!(*k, "hub_url" | "node_token_file"))
        .collect();
    unknown.sort_unstable();
    if !unknown.is_empty() {
        return Err(format!("unknown [memory_hub] keys: {}", unknown.join(", ")));
    }
    let url = match hub.get("hub_url") {
        None => None,
        Some(toml::Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(_) => return Err("[memory_hub].hub_url must be a non-empty string".into()),
    };
    let token_file = match hub.get("node_token_file") {
        None => None,
        Some(toml::Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(_) => {
            return Err("[memory_hub].node_token_file must be a non-empty string".into());
        }
    };
    match (url, token_file) {
        (None, None) => Ok(None),
        (Some(u), Some(t)) => Ok(Some((u, t))),
        _ => Err("[memory_hub] must set both hub_url and node_token_file together".into()),
    }
}

fn resolve_hub_settings(target: &Path) -> std::result::Result<HubSettings, String> {
    let mut settings = hub_search::load_workspace_hub_settings(target).map_err(|e| match e {
        HubSearchError::Config(msg) | HubSearchError::Store(msg) => msg,
    })?;

    let env = FleetEnv::from_process();
    let config_path = env.fleet_config_path(false).ok().flatten();
    let fleet_node = load_fleet_settings(
        &env,
        SettingsRequest {
            strict: false,
            include_node: true,
            include_admin: false,
            optional_admin: true,
        },
    );
    let fleet_admin = load_fleet_settings(
        &env,
        SettingsRequest {
            strict: false,
            include_node: false,
            include_admin: true,
            optional_admin: false,
        },
    )
    .ok();

    let env_url = std::env::var(ENV_HUB_URL)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let env_token_file = std::env::var(ENV_HUB_TOKEN_FILE)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if env_url.is_some() || env_token_file.is_some() {
        let (Some(raw_url), Some(raw_token_file)) = (env_url, env_token_file) else {
            return Err(format!(
                "{ENV_HUB_URL} and {ENV_HUB_TOKEN_FILE} must be set together"
            ));
        };
        let hub_url = validate_override_url(&raw_url, ENV_HUB_URL)?;
        let fleet_node_ref = fleet_node
            .as_ref()
            .map_err(|e| format!("could not load fleet node credential for reuse check: {e}"))?;
        let token = load_dedicated_token(
            &raw_token_file,
            ENV_HUB_TOKEN_FILE,
            false,
            &env,
            config_path.as_deref(),
            Some(fleet_node_ref),
            fleet_admin.as_ref(),
        )?;
        settings.hub_url = hub_url;
        settings.token = token;
        settings.source = SOURCE_ENV.into();
        return Ok(settings);
    }

    if let Some(cfg_path) = config_path.as_deref() {
        if let Some((raw_url, raw_token_file)) = read_memory_hub_table(cfg_path)? {
            let hub_url = validate_override_url(&raw_url, "[memory_hub].hub_url")?;
            let fleet_node_ref = fleet_node.as_ref().map_err(|e| {
                format!("could not load fleet node credential for reuse check: {e}")
            })?;
            let token = load_dedicated_token(
                &raw_token_file,
                "[memory_hub].node_token_file",
                true,
                &env,
                Some(cfg_path),
                Some(fleet_node_ref),
                fleet_admin.as_ref(),
            )?;
            settings.hub_url = hub_url;
            settings.token = token;
            settings.source = SOURCE_TABLE.into();
            return Ok(settings);
        }
    }

    let f = fleet_node.map_err(|e| e.to_string())?;
    settings.hub_url = f.hub_url.trim().trim_end_matches('/').to_string();
    settings.token = f.node_token.expose().to_string();
    settings.source = SOURCE_FLEET.into();
    Ok(settings)
}

fn run_hub_search(
    target: &Path,
    args: &MemorySearchArgs,
    repair_warning: Option<String>,
) -> CommandOutcome {
    let settings = match resolve_hub_settings(target) {
        Ok(s) => s,
        Err(msg) => {
            return CommandOutcome::err(2, format!("error: invalid memory-care config: {msg}"));
        }
    };
    let transport = match FleetHubTransport::new() {
        Ok(t) => t,
        Err(msg) => return CommandOutcome::err(1, format!("error: {msg}")),
    };
    let payload = match hub_search::search_payload(
        target,
        &args.query,
        args.limit,
        "explicit",
        &settings,
        &transport,
    ) {
        Ok(p) => p,
        Err(HubSearchError::Config(msg)) => {
            return CommandOutcome::err(2, format!("error: invalid memory-care config: {msg}"));
        }
        Err(HubSearchError::Store(msg)) => {
            return CommandOutcome::err(
                2,
                format!("error: hub memory state under .brigade/memory/hub is unusable: {msg}"),
            );
        }
    };
    let resolved_target = memory_fsio::resolve(target);
    let logged = payload.logged_matches();
    search_log::record_recall(&resolved_target, &args.query, "explicit", &logged, None);
    let stdout = if args.json {
        payload.to_json_text()
    } else {
        payload.to_text()
    };
    CommandOutcome {
        exit_code: 0,
        stdout: Some(stdout),
        stderr: repair_warning,
    }
}

fn run_search(args: &MemorySearchArgs) -> CommandOutcome {
    let target = expand_user(&args.target);
    if !args.include_archived && hub_search::enabled(&target) {
        let repair_warning = args
            .repair_citations
            .as_ref()
            .map(|_| "memory search: --repair-citations applies to local search only".to_string());
        return run_hub_search(&target, args, repair_warning);
    }
    let repair_path = args.repair_citations.as_deref().map(expand_user);
    let payload = match search_with_options(
        &target,
        &args.query,
        args.limit,
        args.include_archived,
        repair_path.as_deref(),
    ) {
        Ok(p) => p,
        Err(err) => return emit_memory_error(&err),
    };
    let stdout = if args.json {
        payload.to_json_text()
    } else {
        payload.to_text()
    };
    let stderr = if args.include_archived {
        Some("memory search: --include-archived uses local-only search".to_string())
    } else {
        None
    };
    CommandOutcome {
        exit_code: 0,
        stdout: Some(stdout),
        stderr,
    }
}

fn run_recall(args: &MemoryRecallArgs) -> CommandOutcome {
    let target = expand_user(&args.target);
    let cwd = expand_user(&args.cwd);
    let payload = recall(&target, &cwd, args.limit, args.query.as_deref());
    if args.json {
        return CommandOutcome::ok(payload.to_json_text());
    }
    let text = payload.to_text();
    if text.is_empty() {
        CommandOutcome::ok_empty()
    } else {
        CommandOutcome::ok(text)
    }
}

fn outcome_from_parts(exit_code: i32, stdout: String, stderr: String) -> CommandOutcome {
    let stdout = if stdout.is_empty() {
        None
    } else {
        Some(stdout.trim_end_matches('\n').to_string())
    };
    let stderr = if stderr.is_empty() {
        None
    } else {
        Some(stderr.trim_end_matches('\n').to_string())
    };
    CommandOutcome {
        exit_code: u8::try_from(exit_code).unwrap_or(1),
        stdout,
        stderr,
    }
}

fn run_care(args: &MemoryCareArgs) -> CommandOutcome {
    match &args.command {
        MemoryCareCommand::Init(a) => {
            let target = expand_user(&a.target);
            let res = care_init::init(&target, a.force, !a.no_gitignore, a.with_runbooks);
            outcome_from_parts(res.exit_code, res.stdout, res.stderr)
        }
        MemoryCareCommand::Scan(a) => {
            let _ = a.no_tend;
            let target = expand_user(&a.target);
            let res = care_scan::scan(&target, a.json);
            outcome_from_parts(res.exit_code, res.stdout, res.stderr)
        }
        MemoryCareCommand::Status(a) => {
            let target = expand_user(&a.target);
            let res = care_status::status(&target, a.json);
            outcome_from_parts(res.exit_code, res.stdout, res.stderr)
        }
        MemoryCareCommand::Doctor(a) => {
            let target = expand_user(&a.target);
            let res = care_status::doctor(&target, a.json);
            outcome_from_parts(res.exit_code, res.stdout, res.stderr)
        }
        MemoryCareCommand::Backfill(a) => {
            let target = expand_user(&a.target);
            let res = care_backfill::backfill(&target, a.apply, a.json);
            outcome_from_parts(res.exit_code, res.stdout, res.stderr)
        }
        MemoryCareCommand::PlanFixes(a) => {
            let target = expand_user(&a.target);
            let res = care_plan_fixes::plan_fixes(&target, a.json, a.apply);
            outcome_from_parts(res.exit_code, res.stdout, res.stderr)
        }
        MemoryCareCommand::Closeout(a) => {
            let target = expand_user(&a.target);
            let res = care_closeout::closeout(&target, &a.reason, a.defer, a.dry_run, a.json);
            outcome_from_parts(res.exit_code, res.stdout, res.stderr)
        }
        MemoryCareCommand::Tend(a) => {
            let target = expand_user(&a.target);
            let res = care_tend::tend(&target, &a.stage, a.dry_run, a.json);
            outcome_from_parts(res.exit_code, res.stdout, res.stderr)
        }
        MemoryCareCommand::Undo(a) => {
            let target = expand_user(&a.target);
            let res = care_archive::undo_command(&target, &a.decision_id, a.json);
            outcome_from_parts(res.exit_code, res.stdout, res.stderr)
        }
        MemoryCareCommand::Archive(a) => {
            let target = expand_user(&a.target);
            let from_file = expand_user(&a.from_file);
            let res = care_archive::archive_command(&target, &from_file, a.limit, a.json);
            outcome_from_parts(res.exit_code, res.stdout, res.stderr)
        }
        MemoryCareCommand::Recover(a) => {
            let target = expand_user(&a.target);
            let res = care_archive::recover_command(&target, Some(&a.decision_id), a.json);
            outcome_from_parts(res.exit_code, res.stdout, res.stderr)
        }
        MemoryCareCommand::RollbackPreview(a) => {
            let target = expand_user(&a.target);
            let res = care_rollback_preview::rollback_preview_command(&target, &a.subject, a.json);
            outcome_from_parts(res.exit_code, res.stdout, res.stderr)
        }
        MemoryCareCommand::ImportIssues(a) => {
            let target = expand_user(&a.target);
            let res = care_import_issues::import_issues(&target, a.dry_run, a.json);
            outcome_from_parts(res.exit_code, res.stdout, res.stderr)
        }
        MemoryCareCommand::ClearReadRecorder(a) => run_clear_read_recorder(a),
        MemoryCareCommand::Unported(rest) => not_ported_subcommand("memory care", rest),
    }
}

fn run_clear_read_recorder(args: &MemoryCareClearReadRecorderArgs) -> CommandOutcome {
    let target = memory_fsio::resolve(&expand_user(&args.target));
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }
    if !args.confirm {
        return CommandOutcome::err(
            2,
            format!(
                "error: pass --confirm to clear {}",
                card_reads::DISABLED_REL
            ),
        );
    }
    let res = card_reads::clear_disabled(&target);
    if !res.cleared {
        let reason = res
            .reason
            .unwrap_or_else(|| "cannot clear disabled sentinel".to_string());
        return CommandOutcome::err(1, format!("error: {reason}"));
    }
    if !res.recorded {
        return CommandOutcome::err(2, "error: the cleared record could not be written");
    }
    let lines = [
        format!(
            "cleared: {}",
            target.join(card_reads::DISABLED_REL).display()
        ),
        format!(
            "receipt: {}",
            target.join(card_reads::CLEARED_REL).display()
        ),
    ];
    CommandOutcome::ok(lines.join("\n"))
}

fn run_proposal(args: &MemoryProposalArgs) -> CommandOutcome {
    match &args.command {
        MemoryProposalCommand::Create(a) => {
            let opts = memory_proposals::CreateOptions {
                target: expand_user(&a.target),
                relation: a.relation.clone(),
                reason: a.reason.clone(),
                issue_id: a.issue.clone(),
                survivor: a.survivor.clone(),
                source_paths: a.sources.clone(),
                ops_file: a.ops_file.as_deref().map(expand_user),
                anchor_blocks: a.anchor_blocks,
                handoff_path: a.handoff.clone(),
                json_output: a.json,
            };
            let res = memory_proposals::create_command(&opts);
            outcome_from_parts(res.exit_code, res.stdout, res.stderr)
        }
        MemoryProposalCommand::Show(a) => {
            let target = expand_user(&a.target);
            let res = memory_proposals::show_command(&target, &a.proposal_id, a.json);
            outcome_from_parts(res.exit_code, res.stdout, res.stderr)
        }
        MemoryProposalCommand::Review(a) => {
            let target = expand_user(&a.target);
            let res = memory_proposals::review_command(
                &target,
                &a.proposal_id,
                &a.digest,
                &a.reason,
                a.json,
            );
            outcome_from_parts(res.exit_code, res.stdout, res.stderr)
        }
        MemoryProposalCommand::Reject(a) => {
            let target = expand_user(&a.target);
            let res = memory_proposals::reject_command(
                &target,
                &a.proposal_id,
                &a.digest,
                &a.reason,
                a.json,
            );
            outcome_from_parts(res.exit_code, res.stdout, res.stderr)
        }
        MemoryProposalCommand::Apply(a) => {
            let target = expand_user(&a.target);
            let res = memory_proposals::apply_command(&target, &a.proposal_id, &a.digest, a.json);
            outcome_from_parts(res.exit_code, res.stdout, res.stderr)
        }
    }
}

fn run_compact(args: &MemoryCompactArgs) -> CommandOutcome {
    let target = args.target.as_deref().map(expand_user);
    let cfg = match resolve_paths(&DoctorOptions {
        memory_dir: args.memory_dir.as_deref(),
        handoffs_dir: args.handoffs_dir.as_deref(),
        max_lines: args.max_lines,
        max_bytes: args.max_bytes,
        target: target.as_deref(),
        require_handoffs: false,
    }) {
        Ok(c) => c,
        Err(err) => return emit_doctor_error(&err),
    };
    let env_commit = std::env::var("MEMORY_DOCTOR_COMMIT")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_lowercase().as_str(), "1" | "true" | "yes"));
    let commit = !args.no_commit && (args.commit || env_commit);
    let res = care_compact::run(
        &cfg,
        args.apply,
        commit,
        args.commit_author.as_deref(),
        care_compact::DEFAULT_MAX_HOOK_CHARS,
    );
    outcome_from_parts(res.exit_code, res.stdout, res.stderr)
}

fn run_init_git(args: &MemoryInitGitArgs) -> CommandOutcome {
    let target = args.target.as_deref().map(expand_user);
    let cfg = match resolve_paths(&DoctorOptions {
        memory_dir: args.memory_dir.as_deref(),
        handoffs_dir: args.handoffs_dir.as_deref(),
        max_lines: args.max_lines,
        max_bytes: args.max_bytes,
        target: target.as_deref(),
        require_handoffs: false,
    }) {
        Ok(c) => c,
        Err(err) => return emit_doctor_error(&err),
    };
    let res = care_init_git::run(&cfg);
    outcome_from_parts(res.exit_code, res.stdout, res.stderr)
}

fn run_anchor(args: &MemoryAnchorArgs) -> CommandOutcome {
    let target = expand_user(&args.target);
    let res = care_anchor::run(&target, args.apply, &args.path, args.limit, args.json);
    outcome_from_parts(res.exit_code, res.stdout, res.stderr)
}

fn guard_redact_text(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let options = ScanOptions {
        scan_frontmatter: true,
        scan_code_blocks: true,
        honor_allow_comments: true,
    };
    let Ok(result) = scan_text(text, &Policy::default(), &options) else {
        return vault_redact::default_redact(text);
    };
    let mut spans: Vec<_> = result
        .findings
        .iter()
        .filter(|f| matches!(f.action, "redact" | "block") && f.start < f.end)
        .collect();
    if spans.is_empty() {
        return text.to_string();
    }
    spans.sort_by_key(|f| (f.start, std::cmp::Reverse(f.end)));
    // `ScanFinding.start` / `end` are Unicode scalar (char) offsets, not byte indices.
    let char_to_byte: Vec<usize> = text
        .char_indices()
        .map(|(byte_idx, _)| byte_idx)
        .chain(std::iter::once(text.len()))
        .collect();
    let char_len = char_to_byte.len() - 1;
    let mut out = String::with_capacity(text.len());
    let mut cursor_char = 0usize;
    for finding in spans {
        if finding.start < cursor_char || finding.end > char_len {
            continue;
        }
        let byte_cursor = char_to_byte[cursor_char];
        let byte_start = char_to_byte[finding.start];
        out.push_str(&text[byte_cursor..byte_start]);
        out.push_str(&finding.replacement);
        cursor_char = finding.end;
    }
    out.push_str(&text[char_to_byte[cursor_char]..]);
    out
}

fn run_project_vault(args: &MemoryProjectVaultArgs) -> CommandOutcome {
    let target = expand_user(&args.target);
    let vault = expand_user(&args.vault);
    let payload =
        match vault_project::project_payload(&target, &vault, args.max_related, &guard_redact_text)
        {
            Ok(p) => p,
            Err(err) => {
                return CommandOutcome::err(2, format!("brigade memory project-vault: {err}"));
            }
        };
    let terminal = payload
        .get("receipt")
        .and_then(|r| r.get("terminal_state"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let exit_code = if matches!(terminal, "committed" | "unchanged") {
        0
    } else {
        1
    };
    let stdout = if args.json {
        json_pretty(&payload)
    } else {
        vault_project::format_project_text(&payload)
    };
    CommandOutcome {
        exit_code,
        stdout: Some(stdout),
        stderr: None,
    }
}

fn run_vault_index(args: &MemoryVaultIndexArgs) -> CommandOutcome {
    let target = expand_user(&args.target);
    let payload = match vault_read::build_index(&target) {
        Ok(p) => p,
        Err(err) => {
            return CommandOutcome::err(2, format!("brigade memory vault-index: {err}"));
        }
    };
    if args.json {
        CommandOutcome::ok(json_pretty(&payload))
    } else {
        CommandOutcome::ok(vault_read::format_index_text(&payload))
    }
}

fn run_vault_search(args: &MemoryVaultSearchArgs) -> CommandOutcome {
    let target = expand_user(&args.target);
    let payload = match vault_read::search_payload(
        &target,
        &args.query,
        args.scope.as_deref(),
        args.limit,
        args.include_archived,
        &guard_redact_text,
    ) {
        Ok(p) => p,
        Err(err) => {
            return CommandOutcome::err(2, format!("brigade memory vault-search: {err}"));
        }
    };
    if args.json {
        CommandOutcome::ok(json_pretty(&payload))
    } else {
        CommandOutcome::ok(vault_read::format_search_text(&payload))
    }
}

fn run_vault_show(args: &MemoryVaultShowArgs) -> CommandOutcome {
    let target = expand_user(&args.target);
    let payload = match vault_read::show_payload(&target, &args.note_id, &guard_redact_text) {
        Ok(p) => p,
        Err(err) => {
            return CommandOutcome::err(2, format!("brigade memory vault-show: {err}"));
        }
    };
    if args.json {
        CommandOutcome::ok(json_pretty(&payload))
    } else {
        CommandOutcome::ok(vault_read::format_show_text(&payload))
    }
}

fn run_vault_doctor(args: &MemoryVaultDoctorArgs) -> CommandOutcome {
    let target = expand_user(&args.target);
    let payload = vault_read::doctor_payload(&target);
    let valid = payload
        .get("valid")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let stdout = if args.json {
        json_pretty(&payload)
    } else {
        vault_read::format_doctor_text(&payload)
    };
    CommandOutcome {
        exit_code: if valid { 0 } else { 1 },
        stdout: Some(stdout),
        stderr: None,
    }
}

fn run_vault_propose(args: &MemoryVaultProposeArgs) -> CommandOutcome {
    let mut body = String::new();
    if let Err(err) = std::io::stdin().read_to_string(&mut body) {
        return CommandOutcome::err(
            2,
            format!("brigade memory vault-propose: unreadable stdin: {err}"),
        );
    }

    let target = expand_user(&args.target);
    let payload = match vault_propose::propose_payload(
        &target,
        &args.title,
        &args.scope,
        &body,
        args.dry_run,
        &guard_redact_text,
    ) {
        Ok(p) => p,
        Err(err) => {
            return CommandOutcome::err(2, format!("brigade memory vault-propose: {err}"));
        }
    };
    if args.json {
        CommandOutcome::ok(json_pretty(&payload))
    } else {
        CommandOutcome::ok(vault_propose::format_propose_text(&payload))
    }
}

fn reflect_outcome(res: reflect::ReflectCommandResult) -> CommandOutcome {
    CommandOutcome {
        exit_code: u8::try_from(res.exit_code).unwrap_or(1),
        stdout: if res.stdout.is_empty() {
            None
        } else {
            Some(res.stdout)
        },
        stderr: if res.stderr.is_empty() {
            None
        } else {
            Some(res.stderr)
        },
    }
}

fn run_reflect(args: &MemoryReflectArgs) -> CommandOutcome {
    match &args.command {
        MemoryReflectCommand::Run(a) => {
            let opts = ReflectRunOptions {
                target: expand_user(&a.target),
                scope: a.scope.clone(),
                limit: a.limit,
                apply: a.apply,
                dry_run: a.dry_run,
                hub: a.hub,
                scheduled: a.scheduled,
                json_output: a.json,
            };
            reflect_outcome(reflect::run_command(&opts))
        }
        MemoryReflectCommand::Status(a) => {
            reflect_outcome(reflect::status_command(&expand_user(&a.target), a.json))
        }
        MemoryReflectCommand::Candidates(a) => {
            reflect_outcome(reflect::candidates_command(&expand_user(&a.target), a.json))
        }
        MemoryReflectCommand::Show(a) => reflect_outcome(reflect::show_command(
            &expand_user(&a.target),
            &a.candidate_id,
            a.json,
        )),
        MemoryReflectCommand::Propose(a) => reflect_outcome(reflect::propose_command(
            &expand_user(&a.target),
            &a.candidate_id,
            &a.reason,
            a.json,
        )),
        MemoryReflectCommand::Preflight(a) => reflect_outcome(reflect::preflight_command(
            &expand_user(&a.target),
            &a.candidate_id,
            a.policy.as_deref(),
            a.json,
        )),
        MemoryReflectCommand::Rollback(a) => reflect_outcome(reflect::rollback_command(
            &expand_user(&a.target),
            &a.proposal_id,
            a.json,
        )),
        MemoryReflectCommand::AutoApply(a) => reflect_outcome(reflect::auto_apply_command(
            &expand_user(&a.target),
            &a.mode,
            a.json,
        )),
    }
}
