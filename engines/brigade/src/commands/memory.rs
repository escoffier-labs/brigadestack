//! `brigade memory` CLI wiring over `brigade-memory`.
//!
//! Implemented subcommands: `search` (local BM25 + search-log in `[hub] mode =
//! "off"`, plus `--include-archived` local-only search), `recall` (bounded
//! session-start recall), `status`, `lint`, `topology`, `inventory`, and
//! `review` (all read-only diagnostics). Unported flags (`--repair-citations`),
//! hub-mode search, and mutating/care/vault/proposal/hub subcommands return
//! `NotPorted` (exit 3).

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use brigade_memory::Error as MemoryError;
use brigade_memory::doctor::{DoctorOptions, collect_status, lint as doctor_lint, resolve_paths};
use brigade_memory::operations::{
    INVENTORY_DEFAULT_LIMIT, InventoryOptions, format_inventory_text, format_topology_text,
    inventory_payload, topology_payload,
};
use brigade_memory::recall::recall;
use brigade_memory::review::{format_review_text, review_payload};
use brigade_memory::search::{DEFAULT_LIMIT, search_with_archived};
use clap::{Args, Subcommand};

use crate::CommandOutcome;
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
    /// Unported `memory` subcommands (explicit exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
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
    /// Attach pinned Python source citations from a JSON manifest (not ported yet).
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

pub fn dispatch(args: &MemoryArgs) -> CommandOutcome {
    match &args.command {
        MemoryCommand::Search(a) => run_search(a),
        MemoryCommand::Recall(a) => run_recall(a),
        MemoryCommand::Status(a) => run_status(a),
        MemoryCommand::Lint(a) => run_lint(a),
        MemoryCommand::Topology(a) => run_topology(a),
        MemoryCommand::Inventory(a) => run_inventory(a),
        MemoryCommand::Review(a) => run_review(a),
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

/// `memory_hub_search.enabled`: whether `memory search` must use the hub path.
/// In Python a readable `[hub]` table whose mode is not `off` (including an
/// invalid mode) routes there; a missing or unparseable config stays local.
fn memory_hub_mode_active(target: &Path) -> bool {
    let config = target.join(".brigade/memory-care.toml");
    let Ok(text) = std::fs::read_to_string(config) else {
        return false;
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let Ok(table) = toml::from_str::<toml::Table>(text) else {
        return false;
    };
    match table.get("hub") {
        None => false,
        Some(toml::Value::Table(hub)) => match hub.get("mode") {
            None => false,
            Some(toml::Value::String(mode)) if mode == "off" => false,
            Some(_) => true,
        },
        Some(_) => true,
    }
}

fn run_search(args: &MemorySearchArgs) -> CommandOutcome {
    if args.repair_citations.is_some() {
        return CommandOutcome::not_ported("memory search --repair-citations");
    }
    let target = expand_user(&args.target);
    if !args.include_archived && memory_hub_mode_active(&target) {
        // Python fuses hub/replica matches and keeps the query off disk here;
        // local BM25 would drop matches and write the query to search-log.jsonl.
        return CommandOutcome::not_ported("memory search (hub mode)");
    }
    let payload =
        match search_with_archived(&target, &args.query, args.limit, args.include_archived) {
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
