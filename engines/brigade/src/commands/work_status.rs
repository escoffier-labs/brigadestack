//! `brigade work status`: current repo, task, session and dogfood work state.
//!
//! The first lines mirror `status` in `src/brigade/work_cmd/session/run_status.py`. The rows
//! after `next:` and the `--json` output are Rust additions. Everything here is read-only and
//! offline, and a value that cannot be read is reported as unknown, never as zero.

use std::path::{Path, PathBuf};
use std::time::Duration;

use brigade_work::brief::{ActiveClaim, Brief, BriefArgs, build_brief};
use brigade_work::claims::StaleClaim;
use brigade_work::json::{Value, object, string_array};
use brigade_work::ledger::Ledger;
use brigade_work::workspace::Workspace;
use clap::Args;

use crate::CommandOutcome;
use crate::commands::short_text;
use crate::commands::work::emit_work_error;
use crate::commands::work_resume::{ActiveSession, SHORT, field, open_target, truthy};
use crate::commands::work_verify::{
    py_field, read_verify_receipt, receipt_sort_key, verify_runs_root,
};
use crate::dogfood::{self, Dogfood};
use crate::work_mode::{
    ignored_repo_rails_note, mode_config_warning, rails_enabled, rails_record_error,
    rails_record_path, resolve_mode, supported_config,
};

/// Work state this command does not look at. Python's `work doctor` and `work brief` do.
const NOT_CHECKED: [&str; 8] = [
    "verify receipt signatures and coverage of the current tree",
    "plan coverage and task acceptance",
    "scanner imports, sweeps and inbox hygiene",
    "code reviews and phase ledger",
    "GitHub issue state",
    "memory, security, backup and tool catalog health",
    "code graph",
    "fleet claims and sessions",
];

#[derive(Debug, Args)]
pub struct WorkStatusArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Maximum dirty file entries to show.
    #[arg(long, default_value_t = 12, allow_negative_numbers = true)]
    pub limit: i64,
    /// Print machine-readable JSON (not in the Python CLI).
    #[arg(long)]
    pub json: bool,
}

struct Git {
    root: String,
    branch: String,
    /// `git status --short` entries; `None` when git could not report them.
    dirty: Option<Vec<String>>,
}

impl Git {
    fn read(target: &Path) -> Option<Git> {
        let root = git_value(target, &["rev-parse", "--show-toplevel"])?;
        let branch = git_value(target, &["branch", "--show-current"]).unwrap_or_else(|| {
            let head = git_value(target, &["rev-parse", "--short", "HEAD"]);
            format!("detached:{}", head.as_deref().unwrap_or("unknown"))
        });
        // Plain `git status` may refresh the index file and run or start `core.fsmonitor`.
        let args = [
            "--no-optional-locks",
            "-c",
            "core.fsmonitor=false",
            "status",
            "--short",
        ];
        let status = git_output_read_only(target, &args);
        let dirty = status.map(|text| text.lines().map(str::to_string).collect());
        Some(Git {
            root,
            branch,
            dirty,
        })
    }

    fn lines(&self, limit: usize) -> Vec<String> {
        let mut lines = vec![
            format!("repo: {}", self.root),
            format!("branch: {}", self.branch),
        ];
        let Some(dirty) = &self.dirty else {
            lines.push("dirty_files: unknown (git status failed)".to_string());
            return lines;
        };
        lines.push(format!("dirty_files: {}", dirty.len()));
        lines.extend(dirty.iter().take(limit).map(|entry| format!("  {entry}")));
        if dirty.len() > limit {
            lines.push(format!("  ... {} more", dirty.len() - limit));
        }
        lines
    }
}

fn git_output_read_only(target: &Path, args: &[&str]) -> Option<String> {
    let output = crate::commands::work_verify_push_gate::git_read_only_with_timeout(
        target,
        args,
        Duration::from_secs(30),
    )
    .ok()?;
    (output.status == 0).then_some(output.stdout)
}

fn git_value(target: &Path, args: &[&str]) -> Option<String> {
    let value = git_output_read_only(target, args)?.trim().to_string();
    (!value.is_empty()).then_some(value)
}

fn git_json(git: Option<&Git>, limit: usize) -> Value {
    let Some(git) = git else {
        return object([("available", Value::Bool(false))]);
    };
    let dirty = git.dirty.as_ref();
    object([
        ("available", Value::Bool(true)),
        ("repo", Value::str(git.root.clone())),
        ("branch", Value::str(git.branch.clone())),
        ("dirty_count", dirty.map(Vec::len).into()),
        (
            "dirty_files",
            dirty
                .map(|entries| string_array(entries.iter().take(limit).cloned()))
                .into(),
        ),
    ])
}

/// Saved verify receipts. Their signatures and coverage are not checked here.
struct Receipts {
    root: PathBuf,
    count: usize,
    /// Run directories without a readable `receipt.json`.
    unreadable: usize,
    latest: Option<[(&'static str, String); 3]>,
}

impl Receipts {
    fn read(target: &Path) -> Result<Receipts, String> {
        let root = verify_runs_root(target);
        match std::fs::symlink_metadata(&root) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Receipts {
                    root,
                    count: 0,
                    unreadable: 0,
                    latest: None,
                });
            }
            Err(err) => return Err(format!("failed to read {}: {err}", root.display())),
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return Err(format!("{} is not a directory", root.display()));
            }
            Ok(_) => {}
        }
        let entries = std::fs::read_dir(&root)
            .map_err(|err| format!("failed to read {}: {err}", root.display()))?;
        let mut receipts = Vec::new();
        let mut runs = 0usize;
        for entry in entries {
            let entry = entry.map_err(|err| format!("failed to read {}: {err}", root.display()))?;
            let kind = entry
                .file_type()
                .map_err(|err| format!("failed to read {}: {err}", root.display()))?;
            if !kind.is_dir() {
                continue;
            }
            runs += 1;
            if let Some(receipt) = read_verify_receipt(&entry.path()) {
                receipts.push(receipt);
            }
        }
        receipts.sort_by_cached_key(|receipt| std::cmp::Reverse(receipt_sort_key(receipt)));
        Ok(Receipts {
            root,
            count: receipts.len(),
            unreadable: runs.saturating_sub(receipts.len()),
            latest: receipts
                .first()
                .map(|run| ["run_id", "status", "started_at"].map(|key| (key, py_field(run, key)))),
        })
    }

    fn line(&self) -> String {
        let latest = match &self.latest {
            None => "latest none".to_string(),
            Some([(_, id), (_, status), (_, started)]) => {
                format!("latest {id} [{status}] {started}")
            }
        };
        format!(
            "verify_receipts: {} saved, {} unreadable; {latest}",
            self.count, self.unreadable
        )
    }

    fn to_json(&self) -> Value {
        let latest = self.latest.as_ref().map(|fields| {
            object(
                fields
                    .iter()
                    .map(|(key, value)| (*key, Value::str(value.clone()))),
            )
        });
        object([
            ("runs_root", Value::str(self.root.display().to_string())),
            ("receipt_count", self.count.into()),
            ("unreadable_count", self.unreadable.into()),
            ("latest", latest.into()),
        ])
    }
}

pub fn dispatch(args: &WorkStatusArgs) -> CommandOutcome {
    let limit = match usize::try_from(args.limit) {
        Ok(limit) if limit > 0 => limit,
        _ => return CommandOutcome::err(2, "error: --limit must be a positive integer"),
    };
    let (target, workspace) = match open_target(&args.target) {
        Ok(found) => found,
        Err(refusal) => return refusal,
    };
    let git = Git::read(&target);
    let ledger = Ledger::read(&workspace).map(|ledger| ledger.tasks().len());
    let work =
        ledger.and_then(|total| Ok((total, build_brief(&workspace, &BriefArgs::default())?)));
    let mut lines = vec![format!("work: {}", target.display())];
    match &git {
        None => lines.push("git: unavailable".to_string()),
        Some(git) => lines.extend(git.lines(limit)),
    }
    let (total, brief) = match work {
        Ok(work) => work,
        Err(err) => {
            // A broken ledger stops here in Python too, after the repo lines.
            let mut outcome = emit_work_error(&err, args.json);
            if !args.json {
                outcome.stdout = Some(lines.join("\n"));
            }
            return outcome;
        }
    };
    let state = State {
        dogfood: Dogfood::read(&target),
        receipts: Receipts::read(&target),
        active: ActiveSession::read(&workspace),
        rails_note: ignored_repo_rails_note(&target),
        rails_error: rails_record_error(&target),
        mode_warning: mode_config_warning(&target),
        target,
        workspace,
        git,
        total,
        brief,
    };
    if args.json {
        return CommandOutcome::ok(state.to_json(limit).to_pretty());
    }
    lines.extend(state.claim_lines(limit));
    lines.extend(state.dogfood_lines());
    let warnings: Vec<String> = [
        state.mode_warning.clone(),
        state.rails_note.clone(),
        state.rails_error.clone(),
    ]
    .into_iter()
    .flatten()
    .map(|note| format!("warning: {note}"))
    .collect();
    lines.extend(state.work_lines());
    CommandOutcome {
        exit_code: 0,
        stdout: Some(lines.join("\n")),
        stderr: (!warnings.is_empty()).then(|| warnings.join("\n")),
    }
}

struct State {
    target: PathBuf,
    workspace: Workspace,
    git: Option<Git>,
    /// Every task in the ledger, whatever its status.
    total: usize,
    brief: Brief,
    dogfood: Result<Dogfood, String>,
    receipts: Result<Receipts, String>,
    active: ActiveSession,
    rails_note: Option<String>,
    rails_error: Option<String>,
    mode_warning: Option<String>,
}

impl State {
    fn rails(&self) -> &'static str {
        if rails_enabled(&self.target) {
            "on"
        } else {
            "off"
        }
    }

    fn claim_lines(&self, limit: usize) -> Vec<String> {
        let stale = &self.brief.stale_claims;
        let mut lines = vec![format!(
            "stale_claims: {} (after {}h)",
            stale.len(),
            self.brief.stale_after_hours
        )];
        lines.extend(stale.iter().take(limit).map(|claim| {
            format!(
                "- claim {} holder={} age_hours={} {}",
                claim.task_id.py_str(),
                claim.assignee,
                Value::Float(claim.age_hours).py_str(),
                short_text(&claim.text, SHORT)
            )
        }));
        lines
    }

    fn dogfood_lines(&self) -> Vec<String> {
        let dogfood = match &self.dogfood {
            Ok(dogfood) => dogfood,
            Err(error) => return vec![format!("dogfood: not ready ({error})")],
        };
        let ready = if dogfood.ready() {
            "ready"
        } else {
            "not ready"
        };
        let missing = if dogfood.config_exists {
            ""
        } else {
            " (missing)"
        };
        let codex = dogfood
            .codex
            .as_ref()
            .map(|path| path.display().to_string());
        let mut lines = vec![
            format!("dogfood: {ready}"),
            format!("dogfood_config: {}{missing}", dogfood.config.display()),
            format!("dogfood_target: {}", dogfood.target.display()),
            format!("dogfood_artifacts: {}", dogfood.artifacts_dir.display()),
            format!("codex: {}", codex.as_deref().unwrap_or("missing")),
        ];
        if dogfood.handoff_enabled {
            lines.push(format!(
                "handoff_inbox: {}",
                dogfood.handoff_inbox.display()
            ));
        }
        match &dogfood.latest {
            Err(error) => {
                lines.push(format!("latest_run: unknown ({error})"));
                lines.push("next: unknown".to_string());
            }
            Ok(None) => {
                lines.push("latest_run: none".to_string());
                lines.push("next: none".to_string());
            }
            Ok(Some(run)) => {
                lines.push(format!(
                    "latest_run: {} [{}] {}",
                    field(&run.meta, "started_at", &dogfood::dir_name(&run.path)),
                    field(&run.meta, "status", "unknown"),
                    run.path.display()
                ));
                let task = truthy(&run.meta, "task").map(|task| short_text(&task, SHORT));
                lines.extend(
                    task.filter(|task| !task.is_empty())
                        .map(|task| format!("latest_task: {task}")),
                );
                let next = run.final_next.as_deref();
                let next = next.map_or_else(|| "none".to_string(), |next| short_text(next, SHORT));
                lines.push(format!("next: {next}"));
            }
        }
        lines
    }

    /// Rows the Python command does not print.
    fn work_lines(&self) -> Vec<String> {
        let brief = &self.brief;
        let readiness = &brief.readiness;
        let default = if supported_config(&self.target).is_none() {
            " (default: no readable .brigade/config.json)"
        } else {
            ""
        };
        let active = match &self.active {
            ActiveSession::None => "none".to_string(),
            ActiveSession::Invalid(path) => format!("invalid ({})", path.display()),
            ActiveSession::Valid(path, payload) => {
                format!(
                    "{} [{}]",
                    path.display(),
                    field(payload, "status", "unknown")
                )
            }
        };
        let mut lines = vec![format!(
            "work_mode: {}{default}",
            resolve_mode(&self.target)
        )];
        if let Some(warning) = &self.mode_warning {
            lines.push(format!("work_mode_warning: {warning}"));
        }
        lines.push(format!("safety_rails: {}", self.rails()));
        if let Some(error) = &self.rails_error {
            lines.push(format!("safety_rails_error: {error}"));
        }
        lines.extend([
            format!(
                "tasks: {} total, {} pending, {} ready, {} blocked, {} cycles, {} missing dependencies",
                self.total,
                brief.pending_tasks.len(),
                brief.ready_tasks.len(),
                readiness.blocked.len(),
                readiness.cycles.len(),
                readiness.orphans.len()
            ),
            format!("active_claims: {}", brief.active_claims.len()),
            format!(
                "task_next: {} (source={})",
                short_text(&brief.next, SHORT),
                brief.next_source.as_str()
            ),
            format!("active_session: {active}"),
        ]);
        match &brief.latest_session {
            None => lines.push("latest_session: none".to_string()),
            Some(info) => {
                let path = info.get("path").map(Value::py_str).unwrap_or_default();
                let status = field(info, "status", "unknown");
                lines.push(format!("latest_session: {path} [{status}]"));
                lines.extend(
                    truthy(info, "handoff").map(|path| format!("latest_session_handoff: {path}")),
                );
            }
        }
        if brief.skipped_sessions > 0 {
            lines.push(format!("unreadable_sessions: {}", brief.skipped_sessions));
        }
        lines.push(format!("suggested_command: {}", brief.suggested_command));
        lines.push(match &self.receipts {
            Ok(receipts) => receipts.line(),
            Err(error) => format!("verify_receipts: unknown ({error})"),
        });
        lines.push(format!("not_checked: {}", NOT_CHECKED.join("; ")));
        lines
    }

    fn to_json(&self, limit: usize) -> Value {
        let brief = &self.brief;
        let readiness = &brief.readiness;
        let tasks_path = self.workspace.tasks_path();
        let record = rails_record_path().map(|path| path.display().to_string());
        object([
            ("target", Value::str(self.target.display().to_string())),
            ("git", git_json(self.git.as_ref(), limit)),
            ("work_mode", Value::str(resolve_mode(&self.target))),
            (
                "config_loaded",
                Value::Bool(supported_config(&self.target).is_some()),
            ),
            ("rails", Value::str(self.rails())),
            ("rails_record", record.into()),
            ("rails_warning", self.rails_note.clone().into()),
            ("rails_error", self.rails_error.clone().into()),
            ("work_mode_warning", self.mode_warning.clone().into()),
            (
                "tasks",
                object([
                    ("path", Value::str(tasks_path.display().to_string())),
                    ("exists", Value::Bool(tasks_path.exists())),
                    ("total", self.total.into()),
                    ("pending", brief.pending_tasks.len().into()),
                    ("ready", brief.ready_tasks.len().into()),
                    ("blocked", readiness.blocked.len().into()),
                    ("cycles", readiness.cycles.len().into()),
                    ("missing_dependencies", readiness.orphans.len().into()),
                ]),
            ),
            (
                "claims",
                object([
                    (
                        "active",
                        Value::Array(
                            brief
                                .active_claims
                                .iter()
                                .map(ActiveClaim::to_json)
                                .collect(),
                        ),
                    ),
                    (
                        "stale",
                        Value::Array(brief.stale_claims.iter().map(StaleClaim::to_json).collect()),
                    ),
                    ("stale_after_hours", Value::Float(brief.stale_after_hours)),
                ]),
            ),
            ("next", Value::str(brief.next.clone())),
            ("next_source", Value::str(brief.next_source.as_str())),
            ("task_id", brief.next_task_id.clone().into()),
            (
                "suggested_command",
                Value::str(brief.suggested_command.clone()),
            ),
            ("active_session", self.active.to_json()),
            ("latest_session", brief.latest_session.clone().into()),
            ("skipped_sessions", brief.skipped_sessions.into()),
            (
                "dogfood",
                match &self.dogfood {
                    Ok(dogfood) => dogfood.to_json(),
                    Err(error) => dogfood::error_json(error),
                },
            ),
            (
                "verify",
                match &self.receipts {
                    Ok(receipts) => receipts.to_json(),
                    Err(error) => object([("error", Value::str(error.clone()))]),
                },
            ),
            ("not_checked", string_array(NOT_CHECKED)),
        ])
    }
}
