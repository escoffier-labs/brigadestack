//! `brigade-verify` CLI (Phase 1A-1E, Phase 2A hermetic substrate, Phase 2C
//! TIA canary guardrails, shadow mode).
//!
//! Subcommands:
//! - `plan`: print the incremental plan (dynamic + static + ownership union,
//!   plus a deterministic canary sample of unselected known nodeids).
//! - `shadow`: compare the plan against a legacy selection using ground
//!   truth failures from a full/nightly run; reports escape rates and
//!   counts canary-caught failures as TIA escapes separately.
//! - `edges`: ingest per-nodeid JSONL events and print the dynamic edges
//!   they support (the format `plan --dynamic` consumes).
//! - `summarize`: print final per-nodeid outcomes (the ground-truth
//!   failure and known-nodeid lists nightly shadow reporting consumes).
//! - `evaluate`: run the shared shadow verdict core over JSONL evidence
//!   against a plan; optionally store the verdict plus edges as a receipt.
//! - `receipt`: put/get/list receipts in the SQLite index.
//! - `serve`: run the read-only shadow daemon holding a stat-cached
//!   snapshot and answering plan/evaluate/status/receipt queries over
//!   loopback TCP or stdio (newline-delimited JSON).
//! - `call`: send one request to a running daemon and print its reply.
//! - `snapshot`: materialize a hermetic read-only snapshot (tree plus
//!   base-pinned control directory) and print its manifest (Phase 2A,
//!   shadow/opt-in; executes nothing).
//! - `scrubbed-env`: print the allowlist environment a hermetic runner
//!   would use, with its deterministic fingerprint (Phase 2A).
//! - `cas`: inspect and write the local per-nodeid CAS (Phase 3A).
//! - `changed-lines`: report changed-line coverage from a
//!   `git diff --unified=0` and RFC 3.3 `covered` ranges (Phase 3B,
//!   shadow signal only; never a gate).
//! - `gate`: the first real Rust execution/gate core: build or accept a
//!   plan, execute explicit argv commands with the scrubbed environment
//!   and timeouts, ingest per-nodeid JSONL, evaluate fail-closed through
//!   the shared verdict core, and optionally store a `gate_<verdict>`
//!   receipt. The Python gate still decides until the RFC cutover gates
//!   pass; `gate` does not serve CAS hits or write CAS entries.
//!
//! The shadow commands (`plan`, `shadow`, `evaluate`, `serve`, ...) do
//! not run tests and are not obeyed: legacy selectors keep deciding until
//! the Phase 1/2 exit gates pass. `gate run` executes only the explicit
//! commands supplied to it.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};

use brigade_verify_engine::evaluate::VerdictKind;
use brigade_verify_engine::planner::{
    CanaryConfig, CodeGraphAffected, Edge, OwnershipRule, PlanInput, SelectionSource,
    parse_code_graph_affected,
};
use brigade_verify_engine::protocol::Batch;
use brigade_verify_engine::receipt_index::{Receipt, ReceiptIndex};
use brigade_verify_engine::{compare_with_canary, evaluate, parse_batch, plan_with_canary};

#[derive(Debug, Parser)]
#[command(
    name = "brigade-verify",
    version,
    about = "Brigade verify engine (Phase 1A-1E shadow planner, evaluator, and daemon)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Compute the incremental plan and print it as JSON.
    Plan(PlanArgs),
    /// Shadow-compare the plan with a legacy selection against ground truth.
    Shadow(ShadowArgs),
    /// Ingest per-nodeid JSONL events and print their dynamic edges as JSON.
    Edges(EventsArgs),
    /// Ingest per-nodeid JSONL events and print final outcomes as JSON:
    /// terminal/passed/failed/error/skipped/conflicted nodeids after the
    /// same retry fold `evaluate` uses. Nightly shadow reporting derives
    /// its known-nodeid and ground-truth failure lists from this, so the
    /// fold lives in one place.
    Summarize(EventsArgs),
    /// Evaluate JSONL evidence against the plan (shadow verdict core;
    /// shadow only, not a gate - the Python gate still decides).
    /// Exit codes: 0 pass, 4 fail, 5 indeterminate.
    Evaluate(EvaluateArgs),
    /// Work with the SQLite receipt index.
    Receipt(ReceiptArgs),
    /// Run the shadow daemon: stat-cached snapshot plus read-only
    /// plan/evaluate/status/receipt queries over loopback TCP or stdio.
    /// Exit codes: 0 on clean shutdown (shutdown op, idle timeout, or
    /// stdio EOF), 1 on a bind or scan failure.
    Serve(ServeArgs),
    /// Send one JSON request to a running daemon and print its reply.
    Call(CallArgs),
    /// Materialize a hermetic snapshot (Phase 2A, shadow mode): subject
    /// tree read-only under <out>/tree, base-pinned policy and check
    /// definitions read-only under <out>/control, manifest JSON printed
    /// and written to <out>/manifest.json. Executes nothing.
    /// Without --commit the working tree is snapshotted (dirty trees
    /// included, recorded as tree_kind snapshot); with --commit the
    /// committed tree is used. Custody is downgraded and recorded when
    /// no merge base resolves (fallback: fetched default tip, HEAD,
    /// worktree).
    Snapshot(SnapshotArgs),
    /// Print the scrubbed allowlist environment (Phase 2A): fixed keys
    /// only, caller variables such as PYTEST_ADDOPTS and PYTHONPATH
    /// never included, with a deterministic fingerprint for receipts.
    ScrubbedEnv(ScrubbedEnvArgs),
    /// Manage Verifier Principal custody (Phase 2B): enroll/revoke/publish
    /// are principal-side admin actions only. Keys live under the custody
    /// dir (default ~/.brigade-verifier), never in the worktree.
    Principal(PrincipalArgs),
    /// Sign a receipt with the Verifier Principal Ed25519 key (Phase 2B).
    /// With --store the signed envelope is stored as the receipt payload.
    SignReceipt(SignReceiptArgs),
    /// Verify a signed receipt envelope (Phase 2B): refuses unsigned,
    /// tampered, revoked-signer, and cross-store-mismatch receipts;
    /// superseded-generation receipts verify but are flagged stale.
    VerifyReceipt(VerifyReceiptArgs),
    /// Inspect and write the local per-nodeid content-addressed cache
    /// (Phase 3A, shadow/opt-in only; never serves a hit to a gate).
    Cas(CasArgs),
    /// Report changed-line coverage (Phase 3B, RFC 3.6; shadow signal
    /// only, never a gate): added/modified lines from a
    /// `git diff --unified=0 <base> <head>` intersected with the union of
    /// RFC 3.3 `covered` ranges, with per-file uncovered line numbers and
    /// optional per-path waivers. Exit codes: 0 pass, 6 below_threshold,
    /// 7 no gated changed lines (no_changed_lines or all_waived), 1 on
    /// invalid input.
    ChangedLines(ChangedLinesArgs),
    /// Track intermittent flakes and report the quarantine SLO (Phase 3,
    /// RFC 3.3 / 3.6; shadow/opt-in only, never enforces gate behavior).
    Quarantine(QuarantineArgs),
    /// Manage structural held-out check injection (Phase 3, RFC 3.6 item 4;
    /// opt-in, shadow only, never a gate): seal held-out sets under Verifier
    /// Principal custody, inject them into review-only snapshots, and record
    /// or verify signed closeout facts with withheld per-case details.
    HeldOut(HeldOutArgs),
    /// Build/accept a gate plan, execute explicit commands with a scrubbed
    /// environment and timeouts, evaluate fail-closed through the shared
    /// verdict core, and optionally store a `gate_<verdict>` receipt.
    /// Exit codes: 0 pass, 4 fail, 5 indeterminate, 1 input/receipt error.
    Gate(GateArgs),
    /// Blood (v0.0.19 pre-alpha) test discovery, TIA planning, RFC 3.3 JSONL
    /// conversion, and fail-closed test runner.
    /// `blood run` exit codes: 0 pass, 4 fail, 5 indeterminate, 1 input error.
    Blood(BloodArgs),
}

#[derive(Debug, Args)]
struct HeldOutArgs {
    /// Principal-owned held-out store directory (must be absolute, outside
    /// the worktree, and never under `.brigade/`). Default:
    /// `<home>/.brigade-verifier/held-out`.
    #[arg(long)]
    store_dir: Option<PathBuf>,
    #[arg(long, default_value = ".")]
    worktree: PathBuf,
    #[command(subcommand)]
    action: HeldOutAction,
}

#[derive(Debug, Subcommand)]
enum HeldOutAction {
    /// Seal/import a held-out check directory into the principal store.
    Seal {
        #[arg(long)]
        source_dir: PathBuf,
        #[arg(long)]
        set_id: String,
        #[arg(long)]
        version: String,
        #[arg(long)]
        owner: String,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        created_at_unix: Option<i64>,
    },
    /// Inject a sealed held-out set into an existing Phase 2A hermetic
    /// snapshot, producing a separate read-only review snapshot.
    Inject {
        #[arg(long)]
        snapshot_dir: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        set_id: String,
        #[arg(long)]
        version: String,
        /// Print the full principal-side review manifest (including injected
        /// file paths) instead of the redacted summary.
        #[arg(long)]
        principal_view: bool,
    },
    /// Record and sign a held-out run result as a third closeout fact using
    /// Phase 2B Verifier Principal custody; per-case details are withheld
    /// in the principal store only.
    Record {
        #[arg(long, default_value = ".brigade/verify/receipts.db")]
        db: PathBuf,
        #[arg(long)]
        custody_dir: Option<PathBuf>,
        #[arg(long)]
        principal_id: String,
        #[arg(long)]
        input_file: PathBuf,
        /// Store the signed closeout envelope in the receipt index.
        #[arg(long)]
        store: bool,
        /// Also write the signed closeout envelope JSON to a file.
        #[arg(long)]
        out_file: Option<PathBuf>,
    },
    /// Verify a signed held-out closeout fact from the receipt index or a
    /// signed envelope file; prints the redacted author view by default.
    Verify {
        #[arg(long, default_value = ".brigade/verify/receipts.db")]
        db: PathBuf,
        #[arg(long)]
        custody_dir: Option<PathBuf>,
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        signed_file: Option<PathBuf>,
        /// Principal-side audit: also load and verify withheld per-case
        /// details from `--store-dir`.
        #[arg(long)]
        with_principal_detail: bool,
    },
    /// Inspect the held-out store and verify sealed set integrity without
    /// exposing file contents or paths.
    Status {
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        verify_sets: bool,
    },
}

#[derive(Debug, Args)]
struct QuarantineArgs {
    /// Dedicated local quarantine SQLite store path (created only by
    /// mutating actions).
    #[arg(long, default_value = ".brigade/verify/quarantine.db")]
    db: PathBuf,
    #[command(subcommand)]
    action: QuarantineAction,
}

#[derive(Debug, Args)]
struct QuarantinePolicyFlags {
    /// Optional policy JSON (schema brigade.verify-quarantine-policy.v1).
    #[arg(long)]
    policy: Option<PathBuf>,
    /// Intermittent observations required to quarantine a nodeid (default 1).
    #[arg(long)]
    intermittent_threshold: Option<u64>,
    /// Consecutive clean passes required to auto-release (default 50).
    #[arg(long)]
    clean_streak: Option<u64>,
    /// Maximum quarantined suite share in basis points, 0..=10000 (default 200 = 2%).
    #[arg(long)]
    max_quarantined_bps: Option<u32>,
    /// Days before a quarantined nodeid is flagged stale for fix-or-delete (default 30).
    #[arg(long)]
    stale_after_days: Option<u64>,
}

#[derive(Debug, Subcommand)]
enum QuarantineAction {
    /// Ingest one or more RFC 3.3 / legacy JSONL event streams into the
    /// quarantine store (idempotent by run-id or content digest).
    Update {
        /// Per-nodeid JSONL event file. Repeatable; files merge into one run.
        #[arg(long, required = true)]
        events: Vec<PathBuf>,
        /// Optional logical run identifier for deduplication; derived from
        /// stream content SHA-256 when omitted.
        #[arg(long)]
        run_id: Option<String>,
        /// Observation timestamp (Unix seconds); defaults to current UTC time.
        #[arg(long)]
        observed_at_unix: Option<i64>,
        #[command(flatten)]
        policy: QuarantinePolicyFlags,
    },
    /// Report quarantine SLO totals, quarantined percentage, and stale list
    /// (read-only; does not create the store if absent).
    Status {
        /// Evaluation timestamp (Unix seconds); defaults to current UTC time.
        #[arg(long)]
        as_of_unix: Option<i64>,
        #[command(flatten)]
        policy: QuarantinePolicyFlags,
    },
    /// Explicitly release a quarantined nodeid (for example after a fix).
    Release {
        #[arg(long)]
        nodeid: String,
        #[arg(long)]
        reason: String,
        #[arg(long, default_value = "operator")]
        actor: String,
        #[arg(long)]
        at_unix: Option<i64>,
        #[command(flatten)]
        policy: QuarantinePolicyFlags,
    },
    /// List tracked nodeids in deterministic sorted order (read-only; does
    /// not create the store if absent).
    List {
        /// Optional state filter: observed, quarantined, or released.
        #[arg(long)]
        state: Option<String>,
        /// Show only stale quarantined nodeids (> stale-after-days).
        #[arg(long)]
        stale_only: bool,
        /// Include append-only transition history for each nodeid.
        #[arg(long)]
        include_history: bool,
        #[arg(long)]
        as_of_unix: Option<i64>,
        #[command(flatten)]
        policy: QuarantinePolicyFlags,
    },
}

#[derive(Debug, Args)]
struct ChangedLinesArgs {
    /// Unified diff text from `git diff --unified=0 <base> <head>` with
    /// default a/ b/ prefixes. `-` reads stdin.
    #[arg(long)]
    diff: PathBuf,
    /// Per-nodeid JSONL event file whose `covered` ranges count.
    /// Repeatable; ranges union across files, shards, and retries.
    #[arg(long)]
    events: Vec<PathBuf>,
    /// Waiver/threshold policy JSON
    /// (schema brigade.verify-changed-lines-policy.v1).
    #[arg(long)]
    policy: Option<PathBuf>,
    /// Threshold override in basis points (0-10000). Precedence: this
    /// flag, then the policy, then the default 8000 (80%).
    #[arg(long)]
    threshold_bps: Option<u32>,
    /// Base revision label recorded in the report (not resolved here).
    #[arg(long)]
    base: Option<String>,
    /// Head revision label recorded in the report (not resolved here).
    #[arg(long)]
    head: Option<String>,
}

#[derive(Debug, Args)]
struct CasArgs {
    /// Dedicated local CAS SQLite store path (created only by `put`).
    #[arg(long, default_value = ".brigade/verify/cas.db")]
    db: PathBuf,
    #[command(subcommand)]
    action: CasAction,
}

#[derive(Debug, Subcommand)]
enum CasAction {
    /// Store one per-nodeid result from a JSON CasPutRequest file
    /// (key_input, result, hermetic manifest, optional custody stamp).
    /// Non-hermetic requests are refused and write nothing. With
    /// --custody-db the custody stamp is required and validated against
    /// that Phase 2B receipt index (read-only).
    Put {
        #[arg(long)]
        request_file: PathBuf,
        #[arg(long)]
        custody_db: Option<PathBuf>,
    },
    /// Fetch one entry by key hex as JSON (null if absent).
    Get {
        #[arg(long)]
        key_hex: String,
    },
    /// Compute the key for a CasKeyInput JSON file and fetch the entry.
    Lookup {
        #[arg(long)]
        input_file: PathBuf,
    },
    /// Print aggregate CAS store statistics as JSON.
    Stats,
    /// Export local CAS entries as a signed portable bundle (JSON) using a
    /// Phase 2B Verifier Principal key.
    ExportBundle {
        #[arg(long, default_value = ".brigade/verify/receipts.db")]
        custody_db: PathBuf,
        #[arg(long)]
        custody_dir: Option<PathBuf>,
        #[arg(long, default_value = ".")]
        worktree: PathBuf,
        #[arg(long)]
        principal_id: String,
        #[arg(long)]
        out_file: Option<PathBuf>,
        /// Optional list of key hexes to export (exports all entries when omitted).
        #[arg(long = "key-hex")]
        key_hexes: Vec<String>,
    },
    /// Verify and import a signed portable CAS bundle into the local CAS store.
    /// Fails closed before writing any entry if any signature, generation,
    /// hermetic proof, or integrity check fails.
    ImportBundle {
        #[arg(long)]
        bundle_file: PathBuf,
        #[arg(long, default_value = ".brigade/verify/receipts.db")]
        custody_db: PathBuf,
        #[arg(long)]
        custody_dir: Option<PathBuf>,
        #[arg(long, default_value = ".")]
        worktree: PathBuf,
    },
    /// Verify a signed portable CAS bundle without modifying the local store.
    VerifyBundle {
        #[arg(long)]
        bundle_file: PathBuf,
        #[arg(long, default_value = ".brigade/verify/receipts.db")]
        custody_db: PathBuf,
        #[arg(long)]
        custody_dir: Option<PathBuf>,
        #[arg(long, default_value = ".")]
        worktree: PathBuf,
    },
    /// Run the offline/nightly cache escape audit against fresh full-run ground
    /// truth (RFC 3.3 JSONL or a caller-provided rerun report JSON).
    /// Fails closed with non-zero exit when escapes are detected or evidence
    /// is incomplete.
    AuditEscapes {
        /// Path to JSON array of CasHitRecord objects.
        #[arg(long)]
        hits_file: PathBuf,
        /// Path to RFC 3.3 JSONL runner events from a fresh full run.
        #[arg(long)]
        rerun_jsonl: Option<PathBuf>,
        /// Path to a caller-provided RerunReport JSON file.
        #[arg(long)]
        rerun_report: Option<PathBuf>,
        /// When set, purge escaped entries and closure siblings and mark
        /// escaped nodeids volatile in --db.
        #[arg(long)]
        apply_purge: bool,
        /// Optional file path to write the deterministic JSON audit report.
        #[arg(long)]
        out_file: Option<PathBuf>,
    },
    /// List volatile nodeids currently excluded from CAS reads/writes.
    VolatileList,
    /// Clear the volatile flag for a nodeid after root-cause remediation.
    VolatileClear {
        #[arg(long)]
        nodeid: String,
    },
}

#[derive(Debug, Args)]
struct PrincipalArgs {
    #[arg(long, default_value = ".brigade/verify/receipts.db")]
    db: PathBuf,
    /// Custody directory holding keys and the ledger. Must be absolute
    /// and outside the worktree. Default: ~/.brigade-verifier.
    #[arg(long)]
    custody_dir: Option<PathBuf>,
    #[arg(long, default_value = ".")]
    worktree: PathBuf,
    #[command(subcommand)]
    action: PrincipalAction,
}

#[derive(Debug, Subcommand)]
enum PrincipalAction {
    /// Enroll a new Verifier Principal (generates its Ed25519 key under
    /// custody) and publish the active set at the next generation.
    Enroll {
        #[arg(long)]
        principal_id: String,
        #[arg(long)]
        actor: String,
        #[arg(long = "i-am-the-verifier-principal")]
        principal_side: bool,
        #[arg(long, default_value = "")]
        policy_digest: String,
    },
    /// Revoke a principal (tombstone in both stores; never deleted).
    Revoke {
        #[arg(long)]
        principal_id: String,
        #[arg(long)]
        actor: String,
        #[arg(long = "i-am-the-verifier-principal")]
        principal_side: bool,
    },
    /// Advance the generation with a new policy digest. Refuses when
    /// --expected-generation is not the current generation.
    Publish {
        #[arg(long)]
        policy_digest: String,
        #[arg(long)]
        expected_generation: i64,
        #[arg(long)]
        actor: String,
        #[arg(long = "i-am-the-verifier-principal")]
        principal_side: bool,
    },
    /// Print principal records and the published policy.
    List,
    /// Rewrite the custody ledger from the receipt store (admin repair
    /// after restoring a store; conscious principal-side action only).
    Resync {
        #[arg(long)]
        actor: String,
        #[arg(long = "i-am-the-verifier-principal")]
        principal_side: bool,
        /// Consciously accept rolling the ledger back to an older store
        /// generation (only for a deliberate, understood restore).
        #[arg(long = "accept-rollback")]
        accept_rollback: bool,
    },
}

#[derive(Debug, Args)]
struct SignReceiptArgs {
    #[arg(long, default_value = ".brigade/verify/receipts.db")]
    db: PathBuf,
    #[arg(long)]
    custody_dir: Option<PathBuf>,
    #[arg(long, default_value = ".")]
    worktree: PathBuf,
    #[arg(long)]
    principal_id: String,
    #[arg(long)]
    id: String,
    #[arg(long)]
    head: String,
    #[arg(long, default_value = "pass")]
    status: String,
    #[arg(long)]
    payload_json: Option<String>,
    #[arg(long)]
    payload_file: Option<PathBuf>,
    #[arg(long)]
    created_at_unix: Option<i64>,
    /// Store the signed envelope as the receipt payload in the index.
    #[arg(long)]
    store: bool,
}

#[derive(Debug, Args)]
struct VerifyReceiptArgs {
    #[arg(long, default_value = ".brigade/verify/receipts.db")]
    db: PathBuf,
    #[arg(long)]
    custody_dir: Option<PathBuf>,
    #[arg(long, default_value = ".")]
    worktree: PathBuf,
    /// Receipt id whose stored payload is a signed envelope.
    #[arg(long)]
    id: Option<String>,
    /// File holding a signed envelope JSON instead of a stored receipt.
    #[arg(long)]
    signed_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct SnapshotArgs {
    /// Workspace tree to snapshot.
    #[arg(long, default_value = ".")]
    root: PathBuf,
    /// Output directory (must be absent or empty).
    #[arg(long)]
    out: PathBuf,
    /// Subject commit or tree-ish. Omit to snapshot the working tree.
    #[arg(long)]
    commit: Option<String>,
    /// Default-branch reference for the merge base, e.g.
    /// refs/remotes/origin/main. Omit for origin HEAD/main/master.
    #[arg(long)]
    default_ref: Option<String>,
    /// Repo-relative control file pinned from the base. Repeatable.
    /// Default: verify/required-check.json.
    #[arg(long = "control-file")]
    control_files: Vec<String>,
    /// Interpreter whose bytes are pinned by hash in the manifest.
    #[arg(long)]
    interpreter: Option<PathBuf>,
    /// PATH allowlist entry (directory or file). Repeatable. Omit for
    /// platform system directories.
    #[arg(long = "path-entry")]
    path_entries: Vec<PathBuf>,
    /// PYTHONHASHSEED value (default 0).
    #[arg(long)]
    pythonhashseed: Option<String>,
    /// Scratch directory used as HOME/USERPROFILE and TEMP/TMP.
    #[arg(long)]
    scratch_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct ScrubbedEnvArgs {
    /// Interpreter whose bytes are pinned by hash.
    #[arg(long)]
    interpreter: Option<PathBuf>,
    /// PATH allowlist entry. Repeatable.
    #[arg(long = "path-entry")]
    path_entries: Vec<PathBuf>,
    /// PYTHONHASHSEED value (default 0).
    #[arg(long)]
    pythonhashseed: Option<String>,
    /// Scratch directory used as HOME/USERPROFILE and TEMP/TMP.
    #[arg(long)]
    scratch_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct ServeArgs {
    /// Workspace tree to snapshot.
    #[arg(long, default_value = ".")]
    root: PathBuf,
    /// SQLite receipt index queried (read-only) by the daemon.
    #[arg(long, default_value = ".brigade/verify/receipts.db")]
    db: PathBuf,
    /// Loopback bind address for the tcp transport. Port 0 picks a free
    /// port; the bound address is printed to stderr.
    #[arg(long, default_value = "127.0.0.1:0")]
    bind: String,
    /// tcp (loopback listener) or stdio (newline JSON on stdin/stdout).
    #[arg(long, default_value = "tcp", value_parser = clap::builder::PossibleValuesParser::new(["tcp", "stdio"]))]
    transport: String,
    /// Exit after this many seconds without a request. 0 disables.
    #[arg(long, default_value_t = 300)]
    idle_timeout_secs: u64,
}

#[derive(Debug, Args)]
struct CallArgs {
    /// Daemon address, e.g. 127.0.0.1:51234 (from the serve stderr line).
    #[arg(long)]
    addr: String,
    /// One JSON request object, e.g. {"op":"status"}.
    #[arg(long)]
    request_json: Option<String>,
    /// File holding one JSON request object.
    #[arg(long)]
    request_file: Option<PathBuf>,
}

/// Inputs shared by `plan`, `shadow`, and `evaluate`.
#[derive(Debug, Clone, Args)]
struct PlanArgs {
    /// Changed files, comma-separated. Repeatable.
    #[arg(long, value_delimiter = ',')]
    changed: Vec<String>,
    /// File with one changed path per line.
    #[arg(long)]
    changed_file: Option<PathBuf>,
    /// Dynamic coverage edges JSON: array or {"edges":[...]} of
    /// {"nodeid": "...", "touched": [...]} (or "files": [...]).
    #[arg(long)]
    dynamic: Option<PathBuf>,
    /// Static edges JSON, same shape as `--dynamic`.
    #[arg(long)]
    static_edges: Option<PathBuf>,
    /// Code-graph `affected` JSON output; reads affected_tests[].file_path.
    #[arg(long)]
    static_affected: Option<PathBuf>,
    /// File with one known nodeid per line (collection output).
    #[arg(long)]
    known: Option<PathBuf>,
    /// Ownership rules JSON: [{"prefix": "...", "nodeids": [...],
    /// "nodeid_prefixes": [...]}].
    #[arg(long)]
    ownership: Option<PathBuf>,
    /// Deterministic canary sampling rate in basis points (100 = 1% of
    /// unselected known nodeids; 0 disables canary sampling; max 10000).
    /// Defaults to 100.
    #[arg(long)]
    canary_bps: Option<u16>,
    /// Explicit canary seed. Omit to derive it deterministically from the
    /// normalized sorted changed files (--changed/--changed-file).
    #[arg(long)]
    canary_seed: Option<String>,
}

#[derive(Debug, Args)]
struct ShadowArgs {
    #[command(flatten)]
    plan: PlanArgs,
    /// Legacy selector output: one nodeid per line.
    #[arg(long)]
    legacy: PathBuf,
    /// Ground truth: nodeids that failed in a full/nightly run, one per line.
    #[arg(long)]
    ground_truth: PathBuf,
}

/// JSONL event files shared by `edges`, `summarize`, and `evaluate`.
#[derive(Debug, Clone, Args)]
struct EventsArgs {
    /// Per-nodeid JSONL event file. Repeatable; files are merged in order.
    /// Both the RFC event shape and the legacy CI telemetry shape parse.
    #[arg(long, required = true)]
    events: Vec<PathBuf>,
}

#[derive(Debug, Args)]
struct EvaluateArgs {
    #[command(flatten)]
    plan: PlanArgs,
    #[command(flatten)]
    events: EventsArgs,
    /// Receipt index path, used only when --id and --head are given.
    #[arg(long, default_value = ".brigade/verify/receipts.db")]
    db: PathBuf,
    /// Store the verdict plus dynamic edges as a receipt with this id.
    #[arg(long)]
    id: Option<String>,
    /// Head commit recorded on the stored receipt (required with --id).
    #[arg(long)]
    head: Option<String>,
}

#[derive(Debug, Args)]
struct BloodArgs {
    #[command(subcommand)]
    action: BloodAction,
}

#[derive(Debug, Subcommand)]
enum BloodAction {
    /// Discover Blood test files and canonical nodeids under --root.
    Discover {
        #[arg(long, default_value = ".")]
        root: PathBuf,
    },
    /// Compute a language-isolated Blood TIA plan from changed files and
    /// optional code-graph `affected` JSON.
    Plan {
        #[arg(long, default_value = ".")]
        root: PathBuf,
        #[command(flatten)]
        plan: PlanArgs,
    },
    /// Execute Blood tests with explicit argv, scrubbed env, disposable
    /// `--db`, timeout, and fail-closed RFC 3.3 evaluation.
    Run {
        #[arg(long, default_value = ".")]
        root: PathBuf,
        /// Path or program name of the `blood` binary.
        #[arg(long, default_value = "blood")]
        blood_bin: PathBuf,
        /// Blood test execution engine: auto, vm, or native.
        #[arg(long, default_value = "auto", value_parser = clap::builder::PossibleValuesParser::new(["auto", "vm", "native"]))]
        engine: String,
        /// Repo-relative `.blood` target file path. Repeatable.
        #[arg(long = "target")]
        targets: Vec<String>,
        /// Selected Blood nodeid (`<file>::<name>` or `<file>`). Repeatable.
        #[arg(long = "nodeid")]
        nodeids: Vec<String>,
        /// Optional Blood plan JSON file (output of `blood plan` or `plan`).
        #[arg(long)]
        plan: Option<PathBuf>,
        /// Optional path to write emitted RFC 3.3 JSONL events.
        #[arg(long)]
        events_out: Option<PathBuf>,
        /// Timeout in seconds (must be positive).
        #[arg(long, default_value_t = brigade_verify_engine::DEFAULT_COMMAND_TIMEOUT_SECS)]
        timeout_s: u64,
        /// Optional explicit Clang binary path forwarded as BLOOD_CC.
        #[arg(long)]
        blood_cc: Option<PathBuf>,
        /// Receipt index path, used only when --id and --head are given.
        #[arg(long, default_value = ".brigade/verify/receipts.db")]
        db: PathBuf,
        /// Store the run report as a `blood_<verdict>` receipt with this id.
        #[arg(long)]
        id: Option<String>,
        /// Head commit recorded on the stored receipt (required with --id).
        #[arg(long)]
        head: Option<String>,
    },
    /// Parse recorded `blood test --json` output into RFC 3.3 JSONL events.
    Parse {
        /// Path to recorded `blood test --json` stdout JSON file.
        #[arg(long)]
        input: PathBuf,
        /// Optional repository root for resolving Blood test names to files.
        #[arg(long)]
        root: Option<PathBuf>,
        /// Optional single target file fallback for unmapped choices.
        #[arg(long)]
        target_file: Option<String>,
        /// Optional path to write emitted RFC 3.3 JSONL (prints to stdout when omitted).
        #[arg(long)]
        events_out: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
struct GateArgs {
    #[command(subcommand)]
    action: GateAction,
}

#[derive(Debug, Subcommand)]
enum GateAction {
    /// Build and print a gate plan document (schema, plan, commands) that
    /// `gate run --plan` accepts.
    Plan(GatePlanCliArgs),
    /// Execute commands, evaluate evidence fail-closed, print the gate
    /// report, and optionally store a gate receipt. Exit codes: 0 pass,
    /// 4 fail, 5 indeterminate, 1 invalid input/receipt error.
    Run(Box<GateRunArgs>),
    /// Work-verify cutover commands: Rust-authoritative required-test
    /// planning and run orchestration for `brigade work verify`.
    Work(WorkGateArgs),
}

#[derive(Debug, Args)]
struct WorkGateArgs {
    #[command(subcommand)]
    action: WorkGateAction,
}

#[derive(Debug, Subcommand)]
enum WorkGateAction {
    /// Plan the required local tests (port of the Python required planner):
    /// base-pinned config/planner, head snapshot, validated selection, and
    /// the `.brigade/work/verify-required/` record. Exit codes: 0 planned,
    /// 1 error, 3 unconfigured.
    Required(WorkRequiredArgs),
    /// Decide reuse, execute the commands, and stamp required-check gating
    /// for one `brigade work verify run`. Reads a JSON request
    /// (`brigade.verify_work_run.v1` request shape) and prints the decision
    /// report. Exit code is the receipt rc (0 clean, 75 busy, 124 timeout,
    /// otherwise the first failing exit code).
    Run(WorkRunArgs),
    /// Stamp required-check gating for one receipt JSON and print the stamp.
    Stamp(WorkStampArgs),
    /// Decide whether an older passing receipt may be reused and print the
    /// decision (`ReuseRequest` JSON in, `ReuseDecision` JSON out).
    Reuse(WorkReuseArgs),
    /// Re-check one already-selected receipt against the current policy and
    /// tree, printing its reusable gating stamp or null.
    PolicyMatch(WorkPolicyMatchArgs),
    /// Resolve the effective required-check policy for Stop/closeout callers.
    Policy(WorkPolicyArgs),
    /// Evaluate a saved receipt against the current closeout policy.
    Closeout(WorkCloseoutArgs),
    /// Evaluate Stop-gate receipt qualification and guidance (`StopEvalRequest` JSON in).
    StopEval(WorkJsonRequestArgs),
    /// Evaluate push-gate / `push-check` verdicts from saved receipts (`PushCheckRequest` JSON in).
    PushCheck(WorkJsonRequestArgs),
    /// Inventory local verification receipts for `push-gate prune`.
    PushInventory(WorkPushInventoryArgs),
}

#[derive(Debug, Args)]
struct WorkPolicyArgs {
    /// Repository root.
    #[arg(long, default_value = ".")]
    root: PathBuf,
    /// Optional deadline budget in milliseconds.
    #[arg(long)]
    timeout_ms: Option<u64>,
    /// Caller-supplied target spelling for notice text.
    #[arg(long)]
    display_target: Option<String>,
}

#[derive(Debug, Args)]
struct WorkCloseoutArgs {
    /// Repository root.
    #[arg(long, default_value = ".")]
    root: PathBuf,
    /// Optional pre-computed current tree fingerprint.
    #[arg(long)]
    tree: Option<String>,
    /// Optional deadline budget in milliseconds.
    #[arg(long)]
    timeout_ms: Option<u64>,
    /// Receipt JSON file; `-` reads stdin.
    #[arg(long, default_value = "-")]
    receipt: PathBuf,
}

#[derive(Debug, Args)]
struct WorkJsonRequestArgs {
    /// JSON request file; `-` reads stdin.
    #[arg(long, default_value = "-")]
    request: PathBuf,
}

#[derive(Debug, Args)]
struct WorkPushInventoryArgs {
    /// Repository root.
    #[arg(long, default_value = ".")]
    root: PathBuf,
}

#[derive(Debug, Args)]
struct WorkPolicyMatchArgs {
    /// Repository root.
    #[arg(long, default_value = ".")]
    root: PathBuf,
    /// Current tree fingerprint (computed by the engine when absent).
    #[arg(long)]
    tree: Option<String>,
    /// Receipt JSON file; `-` reads stdin.
    #[arg(long, default_value = "-")]
    receipt: PathBuf,
}

#[derive(Debug, Args)]
struct WorkStampArgs {
    /// Repository root.
    #[arg(long, default_value = ".")]
    root: PathBuf,
    /// Receipt JSON file; `-` reads stdin.
    #[arg(long, default_value = "-")]
    receipt: PathBuf,
}

#[derive(Debug, Args)]
struct WorkReuseArgs {
    /// JSON request file; `-` reads stdin.
    #[arg(long, default_value = "-")]
    request: PathBuf,
}

#[derive(Debug, Args)]
struct WorkRequiredArgs {
    /// Repository root.
    #[arg(long, default_value = ".")]
    root: PathBuf,
    /// Plan against the live working tree instead of HEAD.
    #[arg(long)]
    worktree: bool,
}

#[derive(Debug, Args)]
struct WorkRunArgs {
    /// JSON request file; `-` reads stdin.
    #[arg(long, value_name = "PATH")]
    request: PathBuf,
}

#[derive(Debug, Args)]
struct GatePlanCliArgs {
    #[command(flatten)]
    plan: PlanArgs,
    /// Repository root used for command cwd and optional Python import
    /// edge derivation.
    #[arg(long, default_value = ".")]
    root: PathBuf,
    /// Derive static edges from Python import statements in the test files
    /// named by known nodeids (simple line-based helper, not a code graph).
    #[arg(long)]
    derive_static_imports: bool,
    /// Command JSON: an argv array or a command spec object with `id`,
    /// `argv`, `nodeids`, `timeout_s`, and repo-relative `cwd`. Repeatable.
    #[arg(long = "command-json")]
    command_json: Vec<String>,
}

#[derive(Debug, Args)]
struct GateRunArgs {
    #[command(flatten)]
    plan: PlanArgs,
    /// Gate plan JSON file: a `gate plan` document, an existing
    /// `brigade-verify plan` output, or planner-input JSON. Mutually
    /// exclusive with planner flags.
    #[arg(long = "plan", value_name = "PATH")]
    plan_file: Option<PathBuf>,
    /// Command JSON: an argv array or a command spec object with `id`,
    /// `argv`, `nodeids`, `timeout_s`, and repo-relative `cwd`. Repeatable;
    /// appended to commands from --plan when both are given.
    #[arg(long = "command-json")]
    command_json: Vec<String>,
    /// Repository root commands run in (and cwd containment root).
    #[arg(long, default_value = ".")]
    root: PathBuf,
    /// Derive static edges from Python import statements in the test files
    /// named by known nodeids (simple line-based helper, not a code graph).
    #[arg(long)]
    derive_static_imports: bool,
    /// Default per-command timeout in seconds (commands may override with
    /// `timeout_s` in their spec).
    #[arg(long, default_value_t = 900)]
    timeout_s: u64,
    /// Receipt index path, used only when --id and --head are given.
    #[arg(long, default_value = ".brigade/verify/receipts.db")]
    db: PathBuf,
    /// Store the gate report as a receipt with this id.
    #[arg(long)]
    id: Option<String>,
    /// Head commit recorded on the stored receipt (required with --id).
    #[arg(long)]
    head: Option<String>,
    /// PATH allowlist entry for the scrubbed command environment.
    /// Repeatable; empty uses platform system dirs.
    #[arg(long = "path-entry")]
    path_entries: Vec<PathBuf>,
    /// PYTHONHASHSEED value for the scrubbed environment (default 0).
    #[arg(long)]
    pythonhashseed: Option<String>,
    /// JSON object of environment variables applied to the child instead of
    /// the scrubbed allowlist. `-` reads stdin. Used by the work-verify
    /// compatibility path until the hermetic cutover.
    #[arg(long = "env-file", value_name = "PATH")]
    env_file: Option<PathBuf>,
    /// Execute commands inside a materialized Phase 2A read-only hermetic
    /// snapshot instead of the caller worktree.
    #[arg(long)]
    hermetic: bool,
    /// Git commit/tree-ish to materialize instead of the working tree
    /// (requires --hermetic).
    #[arg(long = "snapshot-commit", value_name = "COMMIT")]
    snapshot_commit: Option<String>,
    /// Remote-tracking ref (`refs/remotes/...`) override for base resolution
    /// (requires --hermetic).
    #[arg(long = "default-ref", value_name = "REF")]
    default_ref: Option<String>,
    /// Repo-relative control file(s) pinned from the resolved base into
    /// `control/` (default `verify/required-check.json`; requires --hermetic).
    #[arg(long = "control-file", value_name = "PATH")]
    control_files: Vec<PathBuf>,
    /// Fail closed unless the snapshot achieved `base_pinned` custody
    /// (`merge_base` with control files read strictly from the resolved base;
    /// requires --hermetic).
    #[arg(long = "require-base-pinned")]
    require_base_pinned: bool,
    /// Enforce the base-pinned `verify/required-check.json` `argv_prefix`
    /// against gate commands before execution (requires --hermetic and
    /// --require-base-pinned).
    #[arg(long = "enforce-control-policy")]
    enforce_control_policy: bool,
    /// Local Phase 3A SQLite CAS store path (used with --cas-serve and/or
    /// --cas-write).
    #[arg(long = "cas-db", value_name = "PATH")]
    cas_db: Option<PathBuf>,
    /// Opt-in: serve verified passing local CAS hits for eligible hermetic
    /// gate commands (requires --hermetic and --cas-db).
    #[arg(long = "cas-serve")]
    cas_serve: bool,
    /// Opt-in: write local CAS entries for passing hermetic gate commands
    /// (requires --hermetic and --cas-db).
    #[arg(long = "cas-write")]
    cas_write: bool,
    /// Optional Phase 2B receipt index path; when set with --cas-serve, only
    /// custody-validated CAS entries are eligible to serve.
    #[arg(long = "cas-custody-db", value_name = "PATH")]
    cas_custody_db: Option<PathBuf>,
    /// Explicit plugin/runner version required when serving or writing CAS
    /// entries (defaults to the engine's CAS protocol version when serving).
    #[arg(long = "cas-plugin-version", value_name = "VERSION")]
    cas_plugin_version: Option<String>,
    /// Unified diff from `git diff --unified=0 <base> <head>` (default a/ b/
    /// prefixes) for Phase 3B changed-line coverage reporting. `-` reads stdin
    /// (cannot be combined with `--env-file -`).
    #[arg(long = "changed-lines-diff", value_name = "PATH")]
    changed_lines_diff: Option<PathBuf>,
    /// Waiver/threshold policy JSON
    /// (schema brigade.verify-changed-lines-policy.v1; requires
    /// --changed-lines-diff).
    #[arg(long = "changed-lines-policy", value_name = "PATH")]
    changed_lines_policy: Option<PathBuf>,
    /// Changed-line coverage threshold override in basis points (0-10000;
    /// requires --changed-lines-diff). Precedence: this flag, then policy,
    /// then default 8000 (80%).
    #[arg(long = "changed-lines-threshold-bps", value_name = "BPS")]
    changed_lines_threshold_bps: Option<u32>,
    /// Optional base revision label recorded in the changed-line diff
    /// provenance (requires --changed-lines-diff).
    #[arg(long = "changed-lines-base", value_name = "REF")]
    changed_lines_base: Option<String>,
    /// Optional head revision label recorded in the changed-line diff
    /// provenance (defaults to --head when set; requires --changed-lines-diff).
    #[arg(long = "changed-lines-head", value_name = "REF")]
    changed_lines_head: Option<String>,
    /// Fail the gate verdict (`fail`, exit 4) when changed-line coverage is
    /// `below_threshold` (requires --changed-lines-diff). Without this flag,
    /// changed-line coverage is attached in shadow mode without altering the
    /// gate verdict.
    #[arg(long = "enforce-changed-lines")]
    enforce_changed_lines: bool,
}

#[derive(Debug, Args)]
struct ReceiptArgs {
    /// SQLite index path (created if missing).
    #[arg(long, default_value = ".brigade/verify/receipts.db")]
    db: PathBuf,
    #[command(subcommand)]
    action: ReceiptAction,
}

#[derive(Debug, Subcommand)]
enum ReceiptAction {
    /// Store one receipt. Payload from --payload-json or --payload-file.
    Put {
        #[arg(long)]
        id: String,
        #[arg(long)]
        head: String,
        #[arg(long, default_value = "pass")]
        status: String,
        #[arg(long)]
        payload_json: Option<String>,
        #[arg(long)]
        payload_file: Option<PathBuf>,
        #[arg(long)]
        created_at_unix: Option<i64>,
    },
    /// Fetch one receipt by id as JSON (null if absent).
    Get {
        #[arg(long)]
        id: String,
    },
    /// List receipts for one head commit as a JSON array.
    List {
        #[arg(long)]
        head: String,
    },
}

fn read_lines(path: &PathBuf) -> Result<Vec<String>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect())
}

fn read_edges(path: &Option<PathBuf>) -> Result<Vec<Edge>> {
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let value: serde_json::Value =
        serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    let arr_value = match &value {
        serde_json::Value::Array(_) => value.clone(),
        serde_json::Value::Object(m) => serde_json::Value::Array(
            m.get("edges")
                .and_then(|v| v.as_array().cloned())
                .with_context(|| {
                    format!(
                        "{}: expected an array or an object with an \"edges\" array",
                        path.display()
                    )
                })?,
        ),
        _ => anyhow::bail!(
            "{}: expected an array or an object with an \"edges\" array",
            path.display()
        ),
    };
    serde_json::from_value(arr_value)
        .with_context(|| format!("decoding edges in {}", path.display()))
}

fn read_code_graph_affected(path: &Option<PathBuf>) -> Result<CodeGraphAffected> {
    let Some(path) = path else {
        return Ok(CodeGraphAffected::default());
    };
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    parse_code_graph_affected(&text, &path.display().to_string())
}

fn read_ownership(path: &Option<PathBuf>) -> Result<Vec<OwnershipRule>> {
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

fn canary_config(args: &PlanArgs) -> Result<CanaryConfig> {
    let bps = args.canary_bps.unwrap_or(CanaryConfig::default().bps);
    if bps > 10_000 {
        anyhow::bail!("--canary-bps must be between 0 and 10000 (got {bps})");
    }
    Ok(CanaryConfig {
        bps,
        seed: args.canary_seed.clone(),
    })
}

fn build_input(args: &PlanArgs) -> Result<PlanInput> {
    let mut changed = args.changed.clone();
    if let Some(f) = &args.changed_file {
        changed.extend(read_lines(f)?);
    }
    let known = match &args.known {
        Some(f) => read_lines(f)?,
        None => Vec::new(),
    };
    let affected = read_code_graph_affected(&args.static_affected)?;
    let mut static_edges = read_edges(&args.static_edges)?;
    static_edges.extend(affected.static_edges);
    Ok(PlanInput {
        changed_files: changed,
        dynamic_edges: read_edges(&args.dynamic)?,
        static_edges,
        static_affected_files: affected.affected_files,
        static_file_level_fallbacks: affected.file_level_fallbacks,
        static_affected_gaps: affected.gaps,
        known_nodeids: known,
        ownership: read_ownership(&args.ownership)?,
    })
}

fn read_events(paths: &[PathBuf]) -> Result<Batch> {
    let mut batch = Batch::default();
    for path in paths {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let parsed = parse_batch(&text, &path.display().to_string())?;
        batch.events.extend(parsed.events);
        batch.metas.extend(parsed.metas);
    }
    Ok(batch)
}

fn parse_cli_commands(items: &[String]) -> Result<Vec<brigade_verify_engine::CommandSpec>> {
    items
        .iter()
        .enumerate()
        .map(|(idx, text)| {
            brigade_verify_engine::parse_command_json(text, &format!("--command-json[{idx}]"))
        })
        .collect()
}

fn plan_args_has_inputs(args: &PlanArgs) -> bool {
    !args.changed.is_empty()
        || args.changed_file.is_some()
        || args.dynamic.is_some()
        || args.static_edges.is_some()
        || args.static_affected.is_some()
        || args.known.is_some()
        || args.ownership.is_some()
        || args.canary_seed.is_some()
        || args.canary_bps.is_some()
}

fn validate_receipt_id_head(id: &Option<String>, head: &Option<String>) -> Result<()> {
    match (id, head) {
        (None, None) => Ok(()),
        (Some(id), Some(head)) => {
            if id.trim().is_empty() {
                anyhow::bail!("--id must not be empty");
            }
            if head.trim().is_empty() {
                anyhow::bail!("--head must not be empty");
            }
            Ok(())
        }
        _ => anyhow::bail!("pass --id and --head together to store a receipt"),
    }
}

fn build_derived_plan_input(
    args: &PlanArgs,
    root: &Path,
    derive_static_imports: bool,
) -> Result<PlanInput> {
    let mut input = build_input(args)?;
    if derive_static_imports {
        let derived =
            brigade_verify_engine::derive_python_import_edges(root, &input.known_nodeids)?;
        input.static_edges.extend(derived);
    }
    Ok(input)
}

fn gate_action(action: &GateAction) -> Result<()> {
    match action {
        GateAction::Plan(args) => {
            let input =
                build_derived_plan_input(&args.plan, &args.root, args.derive_static_imports)?;
            let p = plan_with_canary(&input, &canary_config(&args.plan)?);
            let commands = parse_cli_commands(&args.command_json)?;
            let gate_plan = brigade_verify_engine::build_gate_plan(p, commands);
            gate_plan.validate()?;
            println!("{}", serde_json::to_string_pretty(&gate_plan)?);
        }
        GateAction::Run(args) => {
            if args.timeout_s == 0 {
                anyhow::bail!("--timeout-s must be a positive integer");
            }
            if args.snapshot_commit.is_some() && args.derive_static_imports {
                anyhow::bail!(
                    "--derive-static-imports cannot be combined with --snapshot-commit (pass a precomputed --plan for the target commit)"
                );
            }
            validate_receipt_id_head(&args.id, &args.head)?;
            let extra_commands = parse_cli_commands(&args.command_json)?;
            let gate_plan = if let Some(path) = &args.plan_file {
                if plan_args_has_inputs(&args.plan) {
                    anyhow::bail!("pass either --plan or planner flags, not both");
                }
                let text = std::fs::read_to_string(path)
                    .with_context(|| format!("reading {}", path.display()))?;
                let mut parsed = brigade_verify_engine::parse_gate_plan_with_options(
                    &text,
                    &path.display().to_string(),
                    Some(&args.root),
                    args.derive_static_imports,
                )?;
                parsed.commands.extend(extra_commands);
                parsed.validate()?;
                parsed
            } else {
                let input =
                    build_derived_plan_input(&args.plan, &args.root, args.derive_static_imports)?;
                let p = plan_with_canary(&input, &canary_config(&args.plan)?);
                brigade_verify_engine::build_gate_plan(p, extra_commands)
            };
            gate_plan.validate()?;
            let env_override = match &args.env_file {
                None => None,
                Some(path) => {
                    let text = read_stdin_or_file(path)?;
                    let value: serde_json::Value =
                        serde_json::from_str(&text).context("parsing --env-file JSON")?;
                    let map = value
                        .as_object()
                        .context("--env-file must be a JSON object of string values")?;
                    let mut env = std::collections::BTreeMap::new();
                    for (key, value) in map {
                        let value = value.as_str().with_context(|| {
                            format!("--env-file value for {key:?} must be a string")
                        })?;
                        env.insert(key.clone(), value.to_string());
                    }
                    Some(env)
                }
            };
            if args.changed_lines_diff.is_none()
                && (args.changed_lines_policy.is_some()
                    || args.changed_lines_threshold_bps.is_some()
                    || args.changed_lines_base.is_some()
                    || args.changed_lines_head.is_some()
                    || args.enforce_changed_lines)
            {
                anyhow::bail!(
                    "changed-line coverage options (--changed-lines-policy, --changed-lines-threshold-bps, --changed-lines-base, --changed-lines-head, --enforce-changed-lines) require --changed-lines-diff"
                );
            }
            if args.changed_lines_diff.as_deref() == Some(Path::new("-"))
                && args.env_file.as_deref() == Some(Path::new("-"))
            {
                anyhow::bail!("--changed-lines-diff - and --env-file - cannot both read stdin");
            }
            let changed_lines = match &args.changed_lines_diff {
                None => None,
                Some(path) => {
                    let (diff_path, diff_bytes) = if path.as_os_str() == "-" {
                        let mut buf = Vec::new();
                        std::io::Read::read_to_end(&mut std::io::stdin(), &mut buf)
                            .context("reading changed-lines diff from stdin")?;
                        (None, Some(buf))
                    } else {
                        (Some(path.clone()), None)
                    };
                    Some(brigade_verify_engine::GateChangedLinesConfig {
                        diff_path,
                        diff_bytes,
                        policy_path: args.changed_lines_policy.clone(),
                        threshold_bps: args.changed_lines_threshold_bps,
                        base: args.changed_lines_base.clone(),
                        head: args
                            .changed_lines_head
                            .clone()
                            .or_else(|| args.head.clone()),
                        enforce: args.enforce_changed_lines,
                    })
                }
            };
            let options = brigade_verify_engine::GateOptions {
                root: args.root.clone(),
                default_timeout_s: args.timeout_s,
                env_spec: brigade_verify_engine::EnvSpec {
                    path_entries: args.path_entries.clone(),
                    pythonhashseed: args.pythonhashseed.clone(),
                    ..Default::default()
                },
                caller_env: brigade_verify_engine::process_env(),
                env_override,
                hermetic: args.hermetic,
                snapshot_commit: args.snapshot_commit.clone(),
                default_ref: args.default_ref.clone(),
                control_files: args
                    .control_files
                    .iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect(),
                require_base_pinned: args.require_base_pinned,
                enforce_control_policy: args.enforce_control_policy,
                cas_db: args.cas_db.clone(),
                cas_serve: args.cas_serve,
                cas_write: args.cas_write,
                cas_custody_db: args.cas_custody_db.clone(),
                cas_plugin_version: args.cas_plugin_version.clone(),
                changed_lines,
            };
            let report = brigade_verify_engine::execute_gate(&gate_plan, &options)?;
            if let (Some(id), Some(head)) = (&args.id, &args.head) {
                brigade_verify_engine::store_gate_receipt(&args.db, &report, id, head, now_unix())?;
            }
            println!("{}", serde_json::to_string_pretty(&report)?);
            match report.verdict {
                VerdictKind::Pass => {}
                VerdictKind::Fail => std::process::exit(4),
                VerdictKind::Indeterminate => std::process::exit(5),
            }
        }
        GateAction::Work(args) => match &args.action {
            WorkGateAction::Required(args) => {
                let mut options = brigade_verify_engine::RequiredPlanOptions::new(&args.root);
                options.worktree = args.worktree;
                options.deadline_secs = if args.worktree {
                    Some(brigade_verify_engine::work_plan::PLANNER_TIMEOUT_SECS)
                } else {
                    None
                };
                let payload = brigade_verify_engine::plan_required(&options);
                println!("{}", serde_json::to_string_pretty(&payload)?);
                let code = payload.exit_code();
                if code != 0 {
                    std::process::exit(code);
                }
            }
            WorkGateAction::Run(args) => {
                let text = if args.request.as_os_str() == "-" {
                    let mut text = String::new();
                    std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)?;
                    text
                } else {
                    std::fs::read_to_string(&args.request)
                        .with_context(|| format!("reading {}", args.request.display()))?
                };
                let request: brigade_verify_engine::WorkRunRequest =
                    serde_json::from_str(&text).context("parsing work run request")?;
                let report = brigade_verify_engine::work_run(&request)?;
                println!("{}", serde_json::to_string_pretty(&report)?);
                if report.rc != 0 {
                    std::process::exit(report.rc);
                }
            }
            WorkGateAction::Stamp(args) => {
                let text = read_stdin_or_file(&args.receipt)?;
                let mut receipt: brigade_verify_engine::ReceiptView =
                    serde_json::from_str(&text).context("parsing receipt JSON")?;
                let stamp = brigade_verify_engine::stamp_gating(&args.root, &mut receipt);
                println!("{}", serde_json::to_string_pretty(&stamp)?);
            }
            WorkGateAction::Reuse(args) => {
                let text = read_stdin_or_file(&args.request)?;
                let request: brigade_verify_engine::ReuseRequest =
                    serde_json::from_str(&text).context("parsing reuse request JSON")?;
                let decision = brigade_verify_engine::select_reuse_receipt(&request);
                println!("{}", serde_json::to_string_pretty(&decision)?);
            }
            WorkGateAction::PolicyMatch(args) => {
                let text = read_stdin_or_file(&args.receipt)?;
                let receipt: brigade_verify_engine::ReceiptView =
                    serde_json::from_str(&text).context("parsing receipt JSON")?;
                let stamp =
                    brigade_verify_engine::reuse_gating(&args.root, &receipt, args.tree.as_deref());
                println!("{}", serde_json::to_string_pretty(&stamp)?);
            }
            WorkGateAction::Policy(args) => {
                let report = brigade_verify_engine::inspect_policy_with_display(
                    &args.root,
                    args.timeout_ms,
                    args.display_target.as_deref(),
                );
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
            WorkGateAction::Closeout(args) => {
                let text = read_stdin_or_file(&args.receipt)?;
                let receipt: brigade_verify_engine::ReceiptView =
                    serde_json::from_str(&text).context("parsing receipt JSON")?;
                let decision = brigade_verify_engine::evaluate_closeout(
                    &args.root,
                    &receipt,
                    args.tree.as_deref(),
                    args.timeout_ms,
                );
                println!("{}", serde_json::to_string_pretty(&decision)?);
            }
            WorkGateAction::StopEval(args) => {
                let text = read_stdin_or_file(&args.request)?;
                let request: brigade_verify_engine::StopEvalRequest =
                    serde_json::from_str(&text).context("parsing stop-eval request JSON")?;
                let report = brigade_verify_engine::evaluate_stop(&request);
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
            WorkGateAction::PushCheck(args) => {
                let text = read_stdin_or_file(&args.request)?;
                let request: brigade_verify_engine::PushCheckRequest =
                    serde_json::from_str(&text).context("parsing push-check request JSON")?;
                let report = brigade_verify_engine::evaluate_push_check(&request);
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
            WorkGateAction::PushInventory(args) => {
                let report = brigade_verify_engine::push_inventory(&args.root);
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
        },
    }
    Ok(())
}

fn read_stdin_or_file(path: &Path) -> Result<String> {
    if path.as_os_str() == "-" {
        let mut text = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)?;
        Ok(text)
    } else {
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn receipt_action(db: &PathBuf, action: &ReceiptAction) -> Result<()> {
    let index = ReceiptIndex::open(db)?;
    match action {
        ReceiptAction::Put {
            id,
            head,
            status,
            payload_json,
            payload_file,
            created_at_unix,
        } => {
            let payload = match (payload_json, payload_file) {
                (Some(p), None) => p.clone(),
                (None, Some(f)) => std::fs::read_to_string(f)
                    .with_context(|| format!("reading {}", f.display()))?,
                (Some(_), Some(_)) => {
                    anyhow::bail!("pass only one of --payload-json and --payload-file")
                }
                (None, None) => anyhow::bail!("pass --payload-json or --payload-file"),
            };
            let receipt = Receipt {
                id: id.clone(),
                head_sha: head.clone(),
                status: status.clone(),
                created_at_unix: created_at_unix.unwrap_or_else(now_unix),
                payload_json: payload,
            };
            index.put(&receipt)?;
            println!("{}", serde_json::to_string_pretty(&receipt)?);
        }
        ReceiptAction::Get { id } => {
            let receipt = index.get(id)?;
            println!("{}", serde_json::to_string_pretty(&receipt)?);
        }
        ReceiptAction::List { head } => {
            let rows = index.list_by_head(head)?;
            println!("{}", serde_json::to_string_pretty(&rows)?);
        }
    }
    Ok(())
}

fn changed_lines(args: &ChangedLinesArgs) -> Result<()> {
    use brigade_verify_engine::changed_lines::{
        ChangedLinesStatus, CoveredUnion, DiffProvenance, PolicyProvenance,
    };
    // Validate every input before printing anything, so an invalid
    // invocation never leaves a readable report on stdout.
    if let Some(t) = args.threshold_bps {
        brigade_verify_engine::changed_lines::validate_threshold(t).context("--threshold-bps")?;
    }
    let diff_bytes = if args.diff.as_os_str() == "-" {
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut buf).context("reading stdin")?;
        buf
    } else {
        std::fs::read(&args.diff).with_context(|| format!("reading {}", args.diff.display()))?
    };
    let diff = brigade_verify_engine::parse_unified_diff(&String::from_utf8_lossy(&diff_bytes))
        .with_context(|| format!("parsing diff {}", args.diff.display()))?;
    let mut coverage = CoveredUnion::new();
    for path in &args.events {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        coverage.add_batch(&parse_batch(&text, &path.display().to_string())?);
    }
    let policy = match &args.policy {
        Some(path) => {
            let bytes =
                std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
            let text = std::str::from_utf8(&bytes)
                .with_context(|| format!("{}: policy is not valid UTF-8", path.display()))?;
            let parsed = brigade_verify_engine::parse_policy(text, &path.display().to_string())?;
            let provenance = PolicyProvenance {
                path: path.display().to_string(),
                sha256: brigade_verify_engine::sha256_hex(&bytes),
                authority: "caller_supplied".to_string(),
                waivers: parsed.waivers.len(),
            };
            Some((parsed, provenance))
        }
        None => None,
    };
    let mut report = brigade_verify_engine::changed_line_coverage(
        &diff,
        &coverage,
        policy.as_ref().map(|(p, _)| p),
        args.threshold_bps,
    )?;
    report.diff = Some(DiffProvenance {
        sha256: brigade_verify_engine::sha256_hex(&diff_bytes),
        base: args.base.clone(),
        head: args.head.clone(),
    });
    report.policy = policy.map(|(_, prov)| prov);
    println!("{}", serde_json::to_string_pretty(&report)?);
    // Distinct from clap usage errors (2), shadow escapes (3), and
    // evaluate fail/indeterminate (4/5). Reported as data; no gate reads it.
    match report.status {
        ChangedLinesStatus::Pass => {}
        ChangedLinesStatus::BelowThreshold => std::process::exit(6),
        ChangedLinesStatus::NoChangedLines | ChangedLinesStatus::AllWaived => std::process::exit(7),
    }
    Ok(())
}

fn resolve_quarantine_policy(
    flags: &QuarantinePolicyFlags,
) -> Result<brigade_verify_engine::QuarantinePolicy> {
    let mut policy = match &flags.policy {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("reading quarantine policy {}", path.display()))?;
            brigade_verify_engine::parse_policy_json(&text)
                .with_context(|| format!("validating quarantine policy {}", path.display()))?
        }
        None => brigade_verify_engine::QuarantinePolicy::default(),
    };
    if let Some(v) = flags.intermittent_threshold {
        policy.intermittent_threshold = v;
    }
    if let Some(v) = flags.clean_streak {
        policy.clean_streak_to_release = v;
    }
    if let Some(v) = flags.max_quarantined_bps {
        policy.max_quarantined_bps = v;
    }
    if let Some(v) = flags.stale_after_days {
        policy.stale_after_days = v;
    }
    policy.validate()?;
    Ok(policy)
}

fn run_quarantine(args: &QuarantineArgs) -> Result<()> {
    use brigade_verify_engine::quarantine::{
        IngestRequest, QUARANTINE_LIST_SCHEMA, QuarantineListReport, QuarantineState,
        QuarantineStore, content_digest_for_streams, empty_status_report,
    };
    match &args.action {
        QuarantineAction::Update {
            events,
            run_id,
            observed_at_unix,
            policy,
        } => {
            // Validate policy and parse all event streams BEFORE opening the
            // store so malformed input creates no DB file.
            let resolved_policy = resolve_quarantine_policy(policy)?;
            let observed_at = observed_at_unix.unwrap_or_else(now_unix);
            let mut raw_streams: Vec<Vec<u8>> = Vec::with_capacity(events.len());
            let mut merged = Batch::default();
            for path in events {
                let bytes =
                    std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
                let text = std::str::from_utf8(&bytes).with_context(|| {
                    format!("{}: event stream is not valid UTF-8", path.display())
                })?;
                let b = parse_batch(text, &path.display().to_string())?;
                merged.events.extend(b.events);
                merged.metas.extend(b.metas);
                raw_streams.push(bytes);
            }
            let content_sha256 = content_digest_for_streams(&raw_streams);
            let store = QuarantineStore::open(&args.db)?;
            let report = store.ingest_batch(&IngestRequest {
                batch: &merged,
                content_sha256,
                run_id: run_id.clone(),
                observed_at_unix: observed_at,
                stream_count: raw_streams.len(),
                policy: &resolved_policy,
            })?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        QuarantineAction::Status { as_of_unix, policy } => {
            let resolved_policy = resolve_quarantine_policy(policy)?;
            let as_of = as_of_unix.unwrap_or_else(now_unix);
            let report = if args.db.exists() {
                let store = QuarantineStore::open_read_only(&args.db)?;
                store.status(as_of, &resolved_policy)?
            } else {
                empty_status_report(as_of, &resolved_policy)?
            };
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        QuarantineAction::Release {
            nodeid,
            reason,
            actor,
            at_unix,
            policy,
        } => {
            let resolved_policy = resolve_quarantine_policy(policy)?;
            let at = at_unix.unwrap_or_else(now_unix);
            if !args.db.exists() {
                anyhow::bail!("quarantine store {} does not exist", args.db.display());
            }
            let store = QuarantineStore::open(&args.db)?;
            let view = store.release_nodeid(nodeid, reason, actor, at, &resolved_policy)?;
            println!("{}", serde_json::to_string_pretty(&view)?);
        }
        QuarantineAction::List {
            state,
            stale_only,
            include_history,
            as_of_unix,
            policy,
        } => {
            let resolved_policy = resolve_quarantine_policy(policy)?;
            let state_filter = match state {
                Some(raw) => Some(QuarantineState::parse(raw)?),
                None => None,
            };
            let as_of = as_of_unix.unwrap_or_else(now_unix);
            let report = if args.db.exists() {
                let store = QuarantineStore::open_read_only(&args.db)?;
                store.list(
                    state_filter,
                    *stale_only,
                    as_of,
                    &resolved_policy,
                    *include_history,
                )?
            } else {
                QuarantineListReport {
                    schema: QUARANTINE_LIST_SCHEMA.into(),
                    mode: "shadow".into(),
                    as_of_unix: as_of,
                    count: 0,
                    nodeids: Vec::new(),
                }
            };
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match &cli.command {
        Command::Plan(args) => {
            let input = build_input(args)?;
            let p = plan_with_canary(&input, &canary_config(args)?);
            println!("{}", serde_json::to_string_pretty(&p)?);
        }
        Command::Shadow(args) => {
            let input = build_input(&args.plan)?;
            let p = plan_with_canary(&input, &canary_config(&args.plan)?);
            // Keep true TIA selection and canary-only selection separate:
            // a canary-caught failure is still a TIA escape.
            let mut planned: Vec<String> = Vec::new();
            let mut canary: Vec<String> = Vec::new();
            for selection in &p.selected {
                // Canary-only selections are the ones with no other source;
                // an overlapping TIA + canary entry stays true TIA coverage.
                let canary_only = !selection.sources.is_empty()
                    && selection
                        .sources
                        .iter()
                        .all(|source| *source == SelectionSource::Canary);
                if canary_only {
                    canary.push(selection.nodeid.clone());
                } else {
                    planned.push(selection.nodeid.clone());
                }
            }
            let legacy = read_lines(&args.legacy)?;
            let failed = read_lines(&args.ground_truth)?;
            let report = compare_with_canary(planned, canary, legacy, failed);
            println!("{}", serde_json::to_string_pretty(&report)?);
            // Exit 3 only on a planner escape, so a shadow job can gate on
            // it without parsing JSON. The code is deliberately distinct
            // from clap's usage-error exit (2): a broken invocation must
            // never read as a measured escape. Legacy escapes are reported
            // but do not fail the command: today legacy decides.
            let failed_set: BTreeSet<String> = report.escapes.iter().cloned().collect();
            if !failed_set.is_empty() {
                std::process::exit(3);
            }
        }
        Command::Edges(args) => {
            let batch = read_events(&args.events)?;
            println!("{}", serde_json::to_string_pretty(&batch.dynamic_edges())?);
        }
        Command::Summarize(args) => {
            let batch = read_events(&args.events)?;
            println!("{}", serde_json::to_string_pretty(&batch.summarize())?);
        }
        Command::Evaluate(args) => {
            let input = build_input(&args.plan)?;
            let p = plan_with_canary(&input, &canary_config(&args.plan)?);
            let batch = read_events(&args.events.events)?;
            let verdict = evaluate(&p, &batch);
            // Validate and store BEFORE printing anything: a failed
            // invocation must never leave a readable verdict on stdout.
            match (&args.id, &args.head) {
                (Some(id), Some(head)) => {
                    let payload = serde_json::json!({
                        "mode": "shadow",
                        "verdict": verdict,
                        "dynamic_edges": batch.dynamic_edges(),
                        "changed_files": p.changed_files,
                        "selected": p.selected.iter().map(|s| s.nodeid.as_str()).collect::<Vec<_>>(),
                        // Keep selection provenance (notably canary vs TIA)
                        // in the receipt payload for later audit.
                        "selected_sources": p
                            .selected
                            .iter()
                            .map(|s| serde_json::json!({"nodeid": s.nodeid, "sources": s.sources}))
                            .collect::<Vec<_>>(),
                    });
                    let receipt = Receipt {
                        id: id.clone(),
                        head_sha: head.clone(),
                        // Shadow receipts can never be mistaken for gate
                        // receipts in the same index.
                        status: format!("shadow_{}", verdict.verdict.label()),
                        created_at_unix: now_unix(),
                        payload_json: serde_json::to_string(&payload)?,
                    };
                    ReceiptIndex::open(&args.db)?.put(&receipt)?;
                }
                (None, None) => {}
                _ => anyhow::bail!("pass --id and --head together to store a receipt"),
            }
            println!("{}", serde_json::to_string_pretty(&verdict)?);
            // Shadow exit codes let a measurement job record the outcome
            // without parsing JSON, distinct from clap usage errors (2)
            // and shadow escapes (3). The Python gate still decides.
            match verdict.verdict {
                VerdictKind::Pass => {}
                VerdictKind::Fail => std::process::exit(4),
                VerdictKind::Indeterminate => std::process::exit(5),
            }
        }
        Command::Receipt(args) => receipt_action(&args.db, &args.action)?,
        Command::Serve(args) => {
            let transport = match args.transport.as_str() {
                "tcp" => brigade_verify_engine::Transport::Tcp,
                "stdio" => brigade_verify_engine::Transport::Stdio,
                other => anyhow::bail!("unknown transport {other:?}"),
            };
            brigade_verify_engine::serve(&brigade_verify_engine::ServeConfig {
                root: args.root.clone(),
                db: args.db.clone(),
                bind: args.bind.clone(),
                idle_timeout_secs: args.idle_timeout_secs,
                transport,
            })?;
        }
        Command::Snapshot(args) => {
            let mut opts =
                brigade_verify_engine::MaterializeOptions::new(args.root.clone(), args.out.clone());
            opts.commit = args.commit.clone();
            opts.default_ref = args.default_ref.clone();
            opts.control_files = args.control_files.clone();
            opts.env_spec = brigade_verify_engine::EnvSpec {
                interpreter: args.interpreter.clone(),
                path_entries: args.path_entries.clone(),
                pythonhashseed: args.pythonhashseed.clone(),
                scratch_dir: args.scratch_dir.clone(),
                source_date_epoch: None,
            };
            let manifest = brigade_verify_engine::materialize(&opts)?;
            println!("{}", serde_json::to_string_pretty(&manifest)?);
        }
        Command::ScrubbedEnv(args) => {
            let env = brigade_verify_engine::build_scrubbed_env(
                &brigade_verify_engine::EnvSpec {
                    interpreter: args.interpreter.clone(),
                    path_entries: args.path_entries.clone(),
                    pythonhashseed: args.pythonhashseed.clone(),
                    scratch_dir: args.scratch_dir.clone(),
                    source_date_epoch: None,
                },
                &brigade_verify_engine::process_env(),
            );
            println!("{}", serde_json::to_string_pretty(&env)?);
        }
        Command::Principal(args) => {
            use brigade_verify_engine::custody::PrincipalSideAttestation;
            let custody_dir = match &args.custody_dir {
                Some(d) => d.clone(),
                None => brigade_verify_engine::default_custody_dir()?,
            };
            let attest = |actor: &str, flag: bool| -> Result<PrincipalSideAttestation> {
                if !flag {
                    anyhow::bail!(
                        "this action must run from the Verifier Principal side: pass --i-am-the-verifier-principal"
                    );
                }
                PrincipalSideAttestation::attest(actor)
            };
            // Attestation is checked BEFORE the store is opened, so a
            // rejected agent-side call creates/upgrades nothing. `list`
            // is a read: it opens strictly read-only.
            let attestation: Option<PrincipalSideAttestation> = match &args.action {
                PrincipalAction::Enroll {
                    actor,
                    principal_side,
                    ..
                } => Some(attest(actor, *principal_side)?),
                PrincipalAction::Revoke {
                    actor,
                    principal_side,
                    ..
                } => Some(attest(actor, *principal_side)?),
                PrincipalAction::Publish {
                    actor,
                    principal_side,
                    ..
                } => Some(attest(actor, *principal_side)?),
                PrincipalAction::Resync {
                    actor,
                    principal_side,
                    ..
                } => Some(attest(actor, *principal_side)?),
                PrincipalAction::List => None,
            };
            let index = if matches!(args.action, PrincipalAction::List) {
                ReceiptIndex::open_read_only(&args.db)?
            } else {
                ReceiptIndex::open(&args.db)?
            };
            match &args.action {
                PrincipalAction::Enroll {
                    principal_id,
                    policy_digest,
                    ..
                } => {
                    let att = attestation.clone().expect("attested above");
                    let (record, policy) = brigade_verify_engine::enroll_principal(
                        &index,
                        &custody_dir,
                        Some(&args.worktree),
                        &att,
                        principal_id,
                        policy_digest,
                        now_unix(),
                        None,
                    )?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "principal": record,
                            "published_policy": policy,
                        }))?
                    );
                }
                PrincipalAction::Revoke { principal_id, .. } => {
                    let att = attestation.clone().expect("attested above");
                    let (record, policy) = brigade_verify_engine::revoke_principal(
                        &index,
                        &custody_dir,
                        Some(&args.worktree),
                        &att,
                        principal_id,
                        now_unix(),
                    )?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "principal": record,
                            "published_policy": policy,
                        }))?
                    );
                }
                PrincipalAction::Publish {
                    policy_digest,
                    expected_generation,
                    ..
                } => {
                    let att = attestation.clone().expect("attested above");
                    let policy = brigade_verify_engine::publish_policy(
                        &index,
                        &custody_dir,
                        Some(&args.worktree),
                        &att,
                        policy_digest,
                        *expected_generation,
                        now_unix(),
                    )?;
                    println!("{}", serde_json::to_string_pretty(&policy)?);
                }
                PrincipalAction::List => {
                    let ledger =
                        brigade_verify_engine::load_ledger(&custody_dir, Some(&args.worktree))?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "principals": index.list_principals()?,
                            "published_policy": index.published_policy()?,
                            "generation": index.current_generation()?,
                            "custody_ledger_generation": ledger.generation,
                        }))?
                    );
                }
                PrincipalAction::Resync {
                    accept_rollback, ..
                } => {
                    let att = attestation.clone().expect("attested above");
                    let ledger = brigade_verify_engine::resync_ledger_from_store(
                        &index,
                        &custody_dir,
                        Some(&args.worktree),
                        &att,
                        *accept_rollback,
                    )?;
                    println!("{}", serde_json::to_string_pretty(&ledger)?);
                }
            }
        }
        Command::SignReceipt(args) => {
            let custody_dir = match &args.custody_dir {
                Some(d) => d.clone(),
                None => brigade_verify_engine::default_custody_dir()?,
            };
            let payload = match (&args.payload_json, &args.payload_file) {
                (Some(p), None) => p.clone(),
                (None, Some(f)) => std::fs::read_to_string(f)
                    .with_context(|| format!("reading {}", f.display()))?,
                (Some(_), Some(_)) => {
                    anyhow::bail!("pass only one of --payload-json and --payload-file")
                }
                (None, None) => anyhow::bail!("pass --payload-json or --payload-file"),
            };
            serde_json::from_str::<serde_json::Value>(&payload)
                .with_context(|| "sign-receipt payload is not valid JSON")?;
            let receipt = Receipt {
                id: args.id.clone(),
                head_sha: args.head.clone(),
                status: args.status.clone(),
                created_at_unix: args.created_at_unix.unwrap_or_else(now_unix),
                payload_json: payload,
            };
            let index = ReceiptIndex::open(&args.db)?;
            let signed = brigade_verify_engine::sign_receipt(
                &index,
                &custody_dir,
                Some(&args.worktree),
                &args.principal_id,
                &receipt,
            )?;
            if args.store {
                let envelope = serde_json::to_string(&signed)?;
                let mut stored = receipt.clone();
                stored.payload_json = envelope;
                index.put(&stored)?;
            }
            println!("{}", serde_json::to_string_pretty(&signed)?);
        }
        Command::VerifyReceipt(args) => {
            // Prefer explicit --custody-dir; otherwise consult the default
            // custody directory when present so the cross-store restore
            // check runs by default on hosts that have custody. When no
            // custody exists, verify against the store alone and say so on
            // stderr so a Current result is not mistaken for the full
            // two-store guarantee.
            let custody_dir = match &args.custody_dir {
                Some(d) => Some(d.clone()),
                None => match brigade_verify_engine::default_custody_dir() {
                    Ok(default_dir) if default_dir.exists() => Some(default_dir),
                    _ => {
                        eprintln!(
                            "brigade-verify verify-receipt: no custody directory available; verified against the receipt store alone (no cross-store rollback check)"
                        );
                        None
                    }
                },
            };
            // Verification is a read: open strictly read-only so it can
            // never create, migrate, or mutate the store.
            let index = ReceiptIndex::open_read_only(&args.db)?;
            let signed: brigade_verify_engine::SignedReceipt = match (&args.id, &args.signed_file) {
                (Some(_), Some(_)) => {
                    anyhow::bail!("pass only one of --id and --signed-file")
                }
                (None, Some(f)) => {
                    let text = std::fs::read_to_string(f)
                        .with_context(|| format!("reading {}", f.display()))?;
                    serde_json::from_str(&text)
                        .with_context(|| format!("parsing signed envelope in {}", f.display()))?
                }
                (Some(id), None) => {
                    let receipt = index
                        .get(id)?
                        .with_context(|| format!("receipt {id} not found"))?;
                    let parsed: brigade_verify_engine::SignedReceipt =
                        serde_json::from_str(&receipt.payload_json).map_err(|e| {
                            anyhow::anyhow!(
                                "receipt {id} is unsigned (payload is not a signed envelope): {e}"
                            )
                        })?;
                    // Bind the stored row to the envelope: the row
                    // columns must equal the signed inner receipt, so a
                    // genuine envelope copied onto another row id/head/
                    // status cannot ride along as verified.
                    if parsed.receipt.id != receipt.id
                        || parsed.receipt.head_sha != receipt.head_sha
                        || parsed.receipt.status != receipt.status
                        || parsed.receipt.created_at_unix != receipt.created_at_unix
                    {
                        anyhow::bail!(
                            "receipt row {id} does not match its signed envelope (id/head/status/created_at_unix differ); refusing"
                        );
                    }
                    parsed
                }
                (None, None) => anyhow::bail!("pass --id or --signed-file"),
            };
            let status = brigade_verify_engine::verify_signed_receipt(
                &index,
                custody_dir.as_deref(),
                Some(&args.worktree),
                &signed,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "verified": true,
                    "status": status,
                    "signer_principal_id": signed.signer_principal_id,
                    "key_id": signed.key_id,
                    "generation": signed.generation,
                }))?
            );
        }
        Command::Cas(args) => match &args.action {
            CasAction::Put {
                request_file,
                custody_db,
            } => {
                let text = std::fs::read_to_string(request_file)
                    .with_context(|| format!("reading {}", request_file.display()))?;
                let request: brigade_verify_engine::CasPutRequest = serde_json::from_str(&text)
                    .with_context(|| {
                        format!("parsing CAS put request {}", request_file.display())
                    })?;
                // Validate the request (hermetic proof, closure/manifest
                // hashes, stamp if any) before opening the store, so a
                // refused put creates no store file or WAL sidecar.
                let custody_index = match custody_db {
                    Some(db) => Some(ReceiptIndex::open_read_only(db)?),
                    None => None,
                };
                if let Some(index) = &custody_index {
                    let stamp = request.custody.as_ref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "unsigned CAS write refused: custody validation requires a signing key id and generation stamp"
                        )
                    })?;
                    brigade_verify_engine::validate_custody_stamp(index, stamp)?;
                } else if request.custody.is_some() {
                    anyhow::bail!("CAS custody stamp requires validation: pass --custody-db");
                }
                brigade_verify_engine::prepare_entry(&request)?;
                let store = brigade_verify_engine::CasStore::open(&args.db)?;
                let entry = match custody_index {
                    Some(index) => store.put_with_custody(&request, &index)?,
                    None => store.put(&request)?,
                };
                println!("{}", serde_json::to_string_pretty(&entry)?);
            }
            CasAction::Get { key_hex } => {
                let entry = if args.db.exists() {
                    let store = brigade_verify_engine::CasStore::open_read_only(&args.db)?;
                    store.get(key_hex)?
                } else {
                    None
                };
                println!("{}", serde_json::to_string_pretty(&entry)?);
            }
            CasAction::Lookup { input_file } => {
                let text = std::fs::read_to_string(input_file)
                    .with_context(|| format!("reading {}", input_file.display()))?;
                let input: brigade_verify_engine::CasKeyInput = serde_json::from_str(&text)
                    .with_context(|| format!("parsing CAS key input {}", input_file.display()))?;
                let entry = if args.db.exists() {
                    let store = brigade_verify_engine::CasStore::open_read_only(&args.db)?;
                    store.lookup(&input)?
                } else {
                    None
                };
                println!("{}", serde_json::to_string_pretty(&entry)?);
            }
            CasAction::Stats => {
                let stats = if args.db.exists() {
                    let store = brigade_verify_engine::CasStore::open_read_only(&args.db)?;
                    store.stats()?
                } else {
                    brigade_verify_engine::CasStats {
                        schema_version: brigade_verify_engine::CAS_SCHEMA_VERSION,
                        entries: 0,
                        distinct_nodeids: 0,
                        distinct_env_fingerprints: 0,
                        with_custody_stamp: 0,
                        total_events_bytes: 0,
                    }
                };
                println!("{}", serde_json::to_string_pretty(&stats)?);
            }
            CasAction::ExportBundle {
                custody_db,
                custody_dir,
                worktree,
                principal_id,
                out_file,
                key_hexes,
            } => {
                let store = brigade_verify_engine::CasStore::open_read_only(&args.db)?;
                let index = ReceiptIndex::open_read_only(custody_db)?;
                let cdir = match custody_dir {
                    Some(d) => d.clone(),
                    None => brigade_verify_engine::default_custody_dir()?,
                };
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let filter = if key_hexes.is_empty() {
                    None
                } else {
                    Some(key_hexes.as_slice())
                };
                let bundle = brigade_verify_engine::export_cas_bundle(
                    &store,
                    &index,
                    &cdir,
                    Some(worktree),
                    principal_id,
                    filter,
                    now,
                )?;
                let rendered = serde_json::to_string_pretty(&bundle)?;
                if let Some(path) = out_file {
                    if let Some(parent) = path.parent() {
                        if !parent.as_os_str().is_empty() {
                            std::fs::create_dir_all(parent)?;
                        }
                    }
                    std::fs::write(path, format!("{rendered}\n"))?;
                } else {
                    println!("{rendered}");
                }
            }
            CasAction::ImportBundle {
                bundle_file,
                custody_db,
                custody_dir,
                worktree,
            } => {
                let text = std::fs::read_to_string(bundle_file)
                    .with_context(|| format!("reading {}", bundle_file.display()))?;
                let bundle: brigade_verify_engine::SignedCasBundle = serde_json::from_str(&text)
                    .with_context(|| format!("parsing CAS bundle {}", bundle_file.display()))?;
                let index = ReceiptIndex::open_read_only(custody_db)?;
                let cdir = match custody_dir {
                    Some(d) => Some(d.clone()),
                    None => brigade_verify_engine::default_custody_dir()
                        .ok()
                        .filter(|d| d.join(brigade_verify_engine::custody::LEDGER_FILE).exists()),
                };
                brigade_verify_engine::verify_signed_cas_bundle(
                    &index,
                    cdir.as_deref(),
                    Some(worktree),
                    &bundle,
                )?;
                let store = brigade_verify_engine::CasStore::open(&args.db)?;
                let report = brigade_verify_engine::import_cas_bundle(
                    &store,
                    &index,
                    cdir.as_deref(),
                    Some(worktree),
                    &bundle,
                )?;
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
            CasAction::VerifyBundle {
                bundle_file,
                custody_db,
                custody_dir,
                worktree,
            } => {
                let text = std::fs::read_to_string(bundle_file)
                    .with_context(|| format!("reading {}", bundle_file.display()))?;
                let bundle: brigade_verify_engine::SignedCasBundle = serde_json::from_str(&text)
                    .with_context(|| format!("parsing CAS bundle {}", bundle_file.display()))?;
                let index = ReceiptIndex::open_read_only(custody_db)?;
                let cdir = match custody_dir {
                    Some(d) => Some(d.clone()),
                    None => brigade_verify_engine::default_custody_dir()
                        .ok()
                        .filter(|d| d.join(brigade_verify_engine::custody::LEDGER_FILE).exists()),
                };
                brigade_verify_engine::verify_signed_cas_bundle(
                    &index,
                    cdir.as_deref(),
                    Some(worktree),
                    &bundle,
                )?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "verified": true,
                        "schema": bundle.schema,
                        "entries": bundle.entries.len(),
                        "exported_at_unix": bundle.exported_at_unix,
                    }))?
                );
            }
            CasAction::AuditEscapes {
                hits_file,
                rerun_jsonl,
                rerun_report,
                apply_purge,
                out_file,
            } => {
                let hits_text = std::fs::read_to_string(hits_file)
                    .with_context(|| format!("reading {}", hits_file.display()))?;
                let hits: Vec<brigade_verify_engine::CasHitRecord> =
                    serde_json::from_str(&hits_text)
                        .with_context(|| format!("parsing CAS hits {}", hits_file.display()))?;
                let ground_truth = match (rerun_jsonl, rerun_report) {
                    (Some(jsonl_path), None) => {
                        let text = std::fs::read_to_string(jsonl_path)
                            .with_context(|| format!("reading {}", jsonl_path.display()))?;
                        let batch = parse_batch(&text, &jsonl_path.display().to_string())
                            .with_context(|| format!("parsing JSONL {}", jsonl_path.display()))?;
                        brigade_verify_engine::rerun_outcomes_from_batch(&batch)
                    }
                    (None, Some(report_path)) => {
                        let text = std::fs::read_to_string(report_path)
                            .with_context(|| format!("reading {}", report_path.display()))?;
                        let parsed: brigade_verify_engine::RerunReport =
                            serde_json::from_str(&text).with_context(|| {
                                format!("parsing rerun report {}", report_path.display())
                            })?;
                        brigade_verify_engine::rerun_outcomes_from_report(&parsed)?
                    }
                    (Some(_), Some(_)) => {
                        anyhow::bail!("pass only one of --rerun-jsonl and --rerun-report")
                    }
                    (None, None) => {
                        anyhow::bail!("pass --rerun-jsonl or --rerun-report")
                    }
                };
                let store = if *apply_purge {
                    Some(brigade_verify_engine::CasStore::open(&args.db)?)
                } else {
                    None
                };
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let report = brigade_verify_engine::run_escape_audit(
                    &hits,
                    &ground_truth,
                    store.as_ref(),
                    now,
                )?;
                let rendered = serde_json::to_string_pretty(&report)?;
                if let Some(path) = out_file {
                    if let Some(parent) = path.parent() {
                        if !parent.as_os_str().is_empty() {
                            std::fs::create_dir_all(parent)?;
                        }
                    }
                    std::fs::write(path, format!("{rendered}\n"))?;
                } else {
                    println!("{rendered}");
                }
                if report.status != brigade_verify_engine::EscapeAuditStatus::Clean {
                    anyhow::bail!(
                        "CAS escape audit finished with status {:?} ({} escape(s), {} missing evidence)",
                        report.status,
                        report.escapes.len(),
                        report.missing_evidence.len(),
                    );
                }
            }
            CasAction::VolatileList => {
                let list = if args.db.exists() {
                    let store = brigade_verify_engine::CasStore::open_read_only(&args.db)?;
                    store.list_volatile()?
                } else {
                    Vec::new()
                };
                println!("{}", serde_json::to_string_pretty(&list)?);
            }
            CasAction::VolatileClear { nodeid } => {
                let store = brigade_verify_engine::CasStore::open(&args.db)?;
                let cleared = store.clear_volatile(nodeid)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "nodeid": nodeid,
                        "cleared": cleared,
                    }))?
                );
            }
        },
        Command::ChangedLines(args) => changed_lines(args)?,
        Command::Quarantine(args) => run_quarantine(args)?,
        Command::Gate(args) => gate_action(&args.action)?,
        Command::Blood(args) => run_blood_cli(&args.action)?,
        Command::HeldOut(args) => run_held_out(args)?,
        Command::Call(args) => {
            let request = match (&args.request_json, &args.request_file) {
                (Some(json), None) => json.clone(),
                (None, Some(file)) => std::fs::read_to_string(file)
                    .with_context(|| format!("reading {}", file.display()))?,
                (Some(_), Some(_)) => {
                    anyhow::bail!("pass only one of --request-json and --request-file")
                }
                (None, None) => anyhow::bail!("pass --request-json or --request-file"),
            };
            let response = brigade_verify_engine::call(&args.addr, &request)?;
            println!("{}", serde_json::to_string_pretty(&response)?);
        }
    }
    Ok(())
}

fn run_held_out(args: &HeldOutArgs) -> Result<()> {
    let resolve_store_dir = || -> Result<PathBuf> {
        match &args.store_dir {
            Some(d) => Ok(d.clone()),
            None => brigade_verify_engine::default_held_out_store_dir(),
        }
    };
    match &args.action {
        HeldOutAction::Seal {
            source_dir,
            set_id,
            version,
            owner,
            description,
            created_at_unix,
        } => {
            let store_dir = resolve_store_dir()?;
            let manifest =
                brigade_verify_engine::seal_held_out_set(&brigade_verify_engine::SealOptions {
                    store_dir,
                    worktree_root: Some(args.worktree.clone()),
                    source_dir: source_dir.clone(),
                    set_id: set_id.clone(),
                    version: version.clone(),
                    owner: owner.clone(),
                    description: description.clone(),
                    created_at_unix: created_at_unix.unwrap_or_else(now_unix),
                })?;
            println!("{}", serde_json::to_string_pretty(&manifest)?);
        }
        HeldOutAction::Inject {
            snapshot_dir,
            out,
            set_id,
            version,
            principal_view,
        } => {
            let store_dir = resolve_store_dir()?;
            let review = brigade_verify_engine::inject_into_snapshot(
                &brigade_verify_engine::InjectOptions {
                    store_dir,
                    worktree_root: Some(args.worktree.clone()),
                    source_snapshot_dir: snapshot_dir.clone(),
                    review_out: out.clone(),
                    set_id: set_id.clone(),
                    version: version.clone(),
                },
            )?;
            if *principal_view {
                println!("{}", serde_json::to_string_pretty(&review)?);
            } else {
                println!("{}", serde_json::to_string_pretty(&review.summary())?);
            }
        }
        HeldOutAction::Record {
            db,
            custody_dir,
            principal_id,
            input_file,
            store,
            out_file,
        } => {
            let store_dir = resolve_store_dir()?;
            let custody_dir = match custody_dir {
                Some(d) => d.clone(),
                None => brigade_verify_engine::default_custody_dir()?,
            };
            let text = std::fs::read_to_string(input_file)
                .with_context(|| format!("reading {}", input_file.display()))?;
            let input: brigade_verify_engine::HeldOutRunInput = serde_json::from_str(&text)
                .with_context(|| format!("parsing held-out input {}", input_file.display()))?;
            let prepared_out = if let Some(path) = out_file {
                if path.is_dir() {
                    anyhow::bail!("--out-file {} is a directory", path.display());
                }
                let parent = path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| std::path::Path::new("."));
                if !parent.is_dir() {
                    anyhow::bail!(
                        "--out-file parent directory {} does not exist",
                        parent.display()
                    );
                }
                let (file, created_new) = match std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(path)
                {
                    Ok(f) => (f, true),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        let f = std::fs::OpenOptions::new()
                            .write(true)
                            .open(path)
                            .with_context(|| format!("opening output {}", path.display()))?;
                        (f, false)
                    }
                    Err(e) => {
                        return Err(e)
                            .with_context(|| format!("preparing output {}", path.display()));
                    }
                };
                Some((path, file, created_new))
            } else {
                None
            };
            let index = ReceiptIndex::open(db)?;
            let recorded = match brigade_verify_engine::record_held_out_result(
                &brigade_verify_engine::RecordOptions {
                    index: &index,
                    custody_dir: &custody_dir,
                    store_dir: &store_dir,
                    worktree_root: Some(&args.worktree),
                    principal_id,
                    store_in_index: *store,
                },
                &input,
            ) {
                Ok(r) => r,
                Err(e) => {
                    if let Some((path, file, created_new)) = prepared_out {
                        drop(file);
                        if created_new {
                            let _ = std::fs::remove_file(path);
                        }
                    }
                    return Err(e);
                }
            };
            if let Some((path, mut file, _)) = prepared_out {
                use std::io::Write;
                let json = serde_json::to_string_pretty(&recorded.signed_receipt)?;
                file.set_len(0)
                    .and_then(|_| file.write_all(json.as_bytes()))
                    .and_then(|_| file.flush())
                    .with_context(|| format!("writing {}", path.display()))?;
            }
            println!("{}", serde_json::to_string_pretty(&recorded)?);
        }
        HeldOutAction::Verify {
            db,
            custody_dir,
            id,
            signed_file,
            with_principal_detail,
        } => {
            let resolved_custody = match custody_dir {
                Some(d) => Some(d.clone()),
                None => match brigade_verify_engine::default_custody_dir() {
                    Ok(default_dir) if default_dir.exists() => Some(default_dir),
                    _ => None,
                },
            };
            let index = ReceiptIndex::open_read_only(db)?;
            let signed: brigade_verify_engine::SignedReceipt = match (id, signed_file) {
                (Some(_), Some(_)) => {
                    anyhow::bail!("pass only one of --id and --signed-file")
                }
                (None, Some(f)) => {
                    let text = std::fs::read_to_string(f)
                        .with_context(|| format!("reading {}", f.display()))?;
                    serde_json::from_str(&text)
                        .with_context(|| format!("parsing signed envelope {}", f.display()))?
                }
                (Some(id), None) => {
                    brigade_verify_engine::load_signed_held_out_from_index(&index, id)?
                }
                (None, None) => anyhow::bail!("pass --id or --signed-file"),
            };
            if *with_principal_detail {
                let store_dir = resolve_store_dir()?;
                let audit = brigade_verify_engine::audit_held_out_detail(
                    &index,
                    resolved_custody.as_deref(),
                    &store_dir,
                    Some(&args.worktree),
                    &signed,
                )?;
                println!("{}", serde_json::to_string_pretty(&audit)?);
            } else {
                let view = brigade_verify_engine::verify_held_out_record(
                    &index,
                    resolved_custody.as_deref(),
                    Some(&args.worktree),
                    &signed,
                )?;
                println!("{}", serde_json::to_string_pretty(&view)?);
            }
        }
        HeldOutAction::Status { verify_sets } => {
            let store_dir = resolve_store_dir()?;
            let status = brigade_verify_engine::store_status(
                &store_dir,
                Some(&args.worktree),
                *verify_sets,
            )?;
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
    }
    Ok(())
}

fn run_blood_cli(action: &BloodAction) -> Result<()> {
    match action {
        BloodAction::Discover { root } => {
            let discovery = brigade_verify_engine::discover_blood_tests(root)?;
            println!("{}", serde_json::to_string_pretty(&discovery)?);
        }
        BloodAction::Plan { root, plan } => {
            let affected = read_code_graph_affected(&plan.static_affected)?;
            let mut plan_without_static = plan.clone();
            plan_without_static.static_affected = None;
            let mut input = build_input(&plan_without_static)?;
            input.static_edges.extend(affected.static_edges);
            let canary = canary_config(plan)?;
            let report =
                brigade_verify_engine::plan_blood(&brigade_verify_engine::BloodPlanRequest {
                    root: root.clone(),
                    changed_files: input.changed_files,
                    static_affected_files: affected.affected_files,
                    static_file_level_fallbacks: affected.file_level_fallbacks,
                    static_affected_gaps: affected.gaps,
                    has_static_affected_report: plan.static_affected.is_some(),
                    code_graph_missing_files: affected.missing_files,
                    code_graph_truncated: affected.truncated,
                    dynamic_edges: input.dynamic_edges,
                    static_edges: input.static_edges,
                    ownership: input.ownership,
                    known_nodeids: input.known_nodeids,
                    canary,
                })?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        BloodAction::Run {
            root,
            blood_bin,
            engine,
            targets,
            nodeids,
            plan,
            events_out,
            timeout_s,
            blood_cc,
            db,
            id,
            head,
        } => {
            validate_receipt_id_head(id, head)?;
            let parsed_engine = match engine.as_str() {
                "auto" => brigade_verify_engine::BloodEngine::Auto,
                "vm" => brigade_verify_engine::BloodEngine::Vm,
                "native" => brigade_verify_engine::BloodEngine::Native,
                other => anyhow::bail!("unknown --engine {other:?}"),
            };
            let mut opts = brigade_verify_engine::BloodRunOptions::new(root.clone());
            opts.blood_bin = blood_bin.clone();
            opts.engine = parsed_engine;
            opts.targets = targets.clone();
            opts.nodeids = nodeids.clone();
            opts.events_out = events_out.clone();
            opts.timeout_s = *timeout_s;
            opts.blood_cc = blood_cc.clone();

            if let Some(plan_path) = plan {
                let text = std::fs::read_to_string(plan_path)
                    .with_context(|| format!("reading {}", plan_path.display()))?;
                let val: serde_json::Value = serde_json::from_str(&text)
                    .with_context(|| format!("parsing {}", plan_path.display()))?;
                let loaded_plan: brigade_verify_engine::Plan = if val.get("plan").is_some() {
                    serde_json::from_value(val["plan"].clone())
                        .with_context(|| format!("decoding plan in {}", plan_path.display()))?
                } else {
                    serde_json::from_value(val)
                        .with_context(|| format!("decoding plan in {}", plan_path.display()))?
                };
                if opts.nodeids.is_empty() && opts.targets.is_empty() {
                    opts.nodeids = loaded_plan
                        .selected
                        .iter()
                        .map(|s| s.nodeid.clone())
                        .collect();
                }
                opts.plan = Some(loaded_plan);
            }

            let report = brigade_verify_engine::run_blood_tests(&opts)?;
            if let (Some(rid), Some(h)) = (id, head) {
                brigade_verify_engine::store_blood_receipt(db, rid, h, now_unix(), &report)?;
            }
            println!("{}", serde_json::to_string_pretty(&report)?);
            match report.verdict.verdict {
                VerdictKind::Pass => {}
                VerdictKind::Fail => std::process::exit(4),
                VerdictKind::Indeterminate => std::process::exit(5),
            }
        }
        BloodAction::Parse {
            input,
            root,
            target_file,
            events_out,
        } => {
            let result = (|| -> Result<brigade_verify_engine::BloodConversion> {
                let text = std::fs::read_to_string(input)
                    .with_context(|| format!("reading {}", input.display()))?;
                let parsed = brigade_verify_engine::parse_blood_test_json(
                    &text,
                    &input.display().to_string(),
                )?;
                let name_to_files = match root {
                    Some(r) => brigade_verify_engine::discover_blood_tests(r)?.name_to_files,
                    None => std::collections::BTreeMap::new(),
                };
                brigade_verify_engine::blood_report_to_jsonl(
                    &parsed,
                    &brigade_verify_engine::BloodEventOptions {
                        name_to_files,
                        single_target_file: target_file.clone(),
                        env_fingerprint: None,
                    },
                )
            })();
            match result {
                Ok(conversion) => {
                    if let Some(out_path) = events_out {
                        brigade_verify_engine::write_blood_events_atomic(
                            out_path,
                            &conversion.jsonl,
                        )?;
                    } else {
                        print!("{}", conversion.jsonl);
                    }
                }
                Err(err) => {
                    if let Some(out_path) = events_out {
                        let same_as_input = out_path == input
                            || match (
                                std::fs::canonicalize(out_path),
                                std::fs::canonicalize(input),
                            ) {
                                (Ok(a), Ok(b)) => a == b,
                                _ => false,
                            };
                        if !same_as_input {
                            let _ = brigade_verify_engine::clear_blood_events_out(out_path);
                        }
                    }
                    return Err(err);
                }
            }
        }
    }
    Ok(())
}
