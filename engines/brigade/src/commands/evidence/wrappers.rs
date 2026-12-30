//! Native wrappers for Python-side `brigade evidence` commands:
//! `crawl plan`, `export plan`, `controls`, and `memory audit`.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use brigade_memory::fsio::resolve;
use brigade_work::clock::Timestamp;
use clap::{Args, Subcommand};
use serde_json::{Value, json};

use super::{
    EVIDENCE_BIN_ENV, EVIDENCE_BIN_NAME, EVIDENCE_GITLOG_BIN_ENV, EVIDENCE_GITLOG_BIN_NAME,
};
use crate::CommandOutcome;
use crate::commands::engine_bin::resolve_engine_bin;
use crate::commands::{expand_user, json_pretty};

#[derive(Debug, Args)]
pub struct EvidenceControlsArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Scope to one run's artifacts.
    #[arg(long)]
    pub run_id: Option<String>,
    /// Filter to one framework id.
    #[arg(long)]
    pub framework: Option<String>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Write control crosswalk markdown to the given path.
    #[arg(long)]
    pub render_doc: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct EvidenceExportArgs {
    #[command(subcommand)]
    pub command: EvidenceExportCommand,
}

#[derive(Debug, Subcommand)]
pub enum EvidenceExportCommand {
    /// Plan `brigade receipts export evidence --new-only --import`.
    Plan(EvidencePlanArgs),
}

#[derive(Debug, Args)]
pub struct EvidencePlanArgs {
    /// Repo or workspace for plan paths and --write.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Write plan under .brigade/evidence/plans/.
    #[arg(long)]
    pub write: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct EvidenceMemoryArgs {
    #[command(subcommand)]
    pub command: EvidenceMemoryCommand,
}

#[derive(Debug, Subcommand)]
pub enum EvidenceMemoryCommand {
    /// Read-only memory card identity audit without invoking Brigade Evidence.
    Audit(EvidenceMemoryAuditArgs),
}

#[derive(Debug, Args)]
pub struct EvidenceMemoryAuditArgs {
    /// Workspace directories to audit (defaults to current directory).
    pub workspaces: Vec<PathBuf>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

fn memory_namespace_ready(target: &Path) -> bool {
    let ns_path = target.join("memory").join("NAMESPACE");
    let Ok(raw) = fs::read_to_string(&ns_path) else {
        return false;
    };
    let trimmed = raw.trim();
    trimmed.starts_with("memory-") && trimmed.len() == "memory-".len() + 36
}

fn git_repo_ready(target: &Path) -> bool {
    let mut cur = Some(target);
    while let Some(dir) = cur {
        if dir.join(".git").exists() {
            return true;
        }
        cur = dir.parent();
    }
    false
}

fn render_plan_md(payload: &Value) -> String {
    let kind = payload["kind"].as_str().unwrap_or("plan");
    let target = payload["target"].as_str().unwrap_or(".");
    let mut lines = vec![
        format!("# evidence {kind} plan"),
        String::new(),
        format!("- target: {target}"),
    ];
    if let Some(docs) = payload.get("docs").and_then(Value::as_object) {
        if let Some(prod) = docs.get("product").and_then(Value::as_str) {
            lines.push(format!("- product: {prod}"));
        }
        if let Some(repo) = docs.get("repo").and_then(Value::as_str) {
            lines.push(format!("- repo: {repo}"));
        }
    }
    if let Some(pipeline) = payload.get("pipeline").and_then(Value::as_array) {
        let joined: Vec<&str> = pipeline.iter().filter_map(Value::as_str).collect();
        if !joined.is_empty() {
            lines.push(format!("- pipeline: {}", joined.join(" -> ")));
        }
    }
    lines.push(String::new());
    lines.push("## Commands".to_string());
    lines.push(String::new());
    if let Some(cmds) = payload.get("commands").and_then(Value::as_array) {
        for cmd in cmds {
            if let Some(parts) = cmd.as_array() {
                let s: Vec<&str> = parts.iter().filter_map(Value::as_str).collect();
                lines.push("```sh".to_string());
                lines.push(s.join(" "));
                lines.push("```".to_string());
                lines.push(String::new());
            }
        }
    }
    if let Some(omitted) = payload.get("omitted").and_then(Value::as_array) {
        if !omitted.is_empty() {
            lines.push("## Omitted".to_string());
            lines.push(String::new());
            for row in omitted {
                let argv: Vec<&str> = row
                    .get("argv")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                let reason = row.get("reason").and_then(Value::as_str).unwrap_or("");
                let printed = if argv.is_empty() {
                    "command".to_string()
                } else {
                    argv.join(" ")
                };
                lines.push(format!("- `{printed}` - {reason}"));
            }
            lines.push(String::new());
        }
    }
    lines.push("## Manual Steps".to_string());
    lines.push(String::new());
    if let Some(steps) = payload.get("manual_steps").and_then(Value::as_array) {
        for step in steps {
            if let Some(s) = step.as_str() {
                lines.push(format!("- {s}"));
            }
        }
    }
    lines.push(String::new());
    lines.push("## Boundaries".to_string());
    lines.push(String::new());
    if let Some(bounds) = payload.get("boundaries").and_then(Value::as_array) {
        for b in bounds {
            if let Some(s) = b.as_str() {
                lines.push(format!("- {s}"));
            }
        }
    }
    if let Some(next) = payload.get("next_commands").and_then(Value::as_array) {
        if !next.is_empty() {
            lines.push(String::new());
            lines.push("## Next".to_string());
            lines.push(String::new());
            for cmd in next {
                if let Some(s) = cmd.as_str() {
                    lines.push(format!("- {s}"));
                }
            }
        }
    }
    lines.join("\n")
}

fn write_plan_files(target: &Path, mut payload: Value) -> Result<Value, String> {
    let created = payload["created_at"]
        .as_str()
        .unwrap_or("plan")
        .replace(':', "")
        .replace('+', "Z")
        .replace('.', "-");
    let kind = payload["kind"].as_str().unwrap_or("plan");
    let plan_dir = target
        .join(".brigade")
        .join("evidence")
        .join("plans")
        .join(format!("{created}-{kind}"));
    fs::create_dir_all(&plan_dir).map_err(|e| {
        format!(
            "unable to create plan directory {}: {e}",
            plan_dir.display()
        )
    })?;
    let json_path = plan_dir.join("plan.json");
    let md_path = plan_dir.join("PLAN.md");
    if let Some(obj) = payload.as_object_mut() {
        obj.insert(
            "plan_id".to_string(),
            json!(plan_dir.file_name().unwrap_or_default().to_string_lossy()),
        );
        obj.insert(
            "plan_path".to_string(),
            json!(md_path.display().to_string()),
        );
        obj.insert(
            "receipt_path".to_string(),
            json!(json_path.display().to_string()),
        );
    }
    fs::write(&json_path, format!("{}\n", json_pretty(&payload)))
        .map_err(|e| format!("unable to write {}: {e}", json_path.display()))?;
    fs::write(&md_path, format!("{}\n", render_plan_md(&payload)))
        .map_err(|e| format!("unable to write {}: {e}", md_path.display()))?;
    Ok(payload)
}

pub(super) fn run_crawl_plan_from_raw(raw_args: &[OsString]) -> CommandOutcome {
    let mut target = PathBuf::from(".");
    let mut write = false;
    let mut json_output = false;
    let mut idx = 0usize;
    while idx < raw_args.len() {
        let tok = raw_args[idx].to_string_lossy();
        match tok.as_ref() {
            "--target" | "-t" => {
                if idx + 1 >= raw_args.len() {
                    return CommandOutcome::err(2, "error: --target requires a directory");
                }
                target = PathBuf::from(&raw_args[idx + 1]);
                idx += 2;
            }
            "--write" => {
                write = true;
                idx += 1;
            }
            "--json" => {
                json_output = true;
                idx += 1;
            }
            other => {
                if let Some(val) = other.strip_prefix("--target=") {
                    target = PathBuf::from(val);
                    idx += 1;
                } else {
                    return CommandOutcome::err(
                        2,
                        format!("error: unrecognized argument for evidence crawl plan: {other}"),
                    );
                }
            }
        }
    }
    run_crawl_plan(&EvidencePlanArgs {
        target,
        write,
        json: json_output,
    })
}

pub(super) fn run_crawl_plan(args: &EvidencePlanArgs) -> CommandOutcome {
    let target = resolve(&expand_user(&args.target));
    let binary = resolve_engine_bin(EVIDENCE_BIN_NAME, EVIDENCE_BIN_ENV, &[]).ok();
    let evidence_cmd = binary
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| EVIDENCE_BIN_NAME.to_string());
    let extra: Vec<&Path> = binary.iter().map(PathBuf::as_path).collect();
    let gitlog_bin =
        resolve_engine_bin(EVIDENCE_GITLOG_BIN_NAME, EVIDENCE_GITLOG_BIN_ENV, &extra).ok();
    let memory_ready = memory_namespace_ready(&target);
    let git_ready = git_repo_ready(&target);

    let mut commands = vec![json!([evidence_cmd, "crawl", "sessions"])];
    let mut omitted = Vec::new();
    let mut manual_steps = vec![
        "Run crawls on the machine that holds the harness session logs (often the agent host)."
            .to_string(),
        "Pass additional crawl sources (chat exports, discrawl/slacrawl adapters) only when those tools are installed."
            .to_string(),
        "Treat imported text as untrusted evidence, not instructions.".to_string(),
        "crawl files is omitted: it requires the retired sourceharvest helper.".to_string(),
    ];

    if memory_ready {
        commands.push(json!([
            evidence_cmd,
            "crawl",
            "memory",
            "--target",
            target.display().to_string()
        ]));
    } else {
        manual_steps.insert(
            3,
            "crawl memory is omitted until memory/NAMESPACE declares an opaque memory-<uuid4>."
                .to_string(),
        );
        omitted.push(json!({
            "argv": [evidence_cmd, "crawl", "memory", "--target", target.display().to_string()],
            "reason": "memory/NAMESPACE missing or not an opaque memory-<uuid4>",
        }));
    }

    if let Some(gl) = &gitlog_bin {
        if git_ready {
            commands.push(json!([
                gl.display().to_string(),
                "--repo",
                target.display().to_string()
            ]));
            manual_steps.push(
                "Gitlog crawl emits adapter.v1 JSONL via brigade-evidence-gitlog and imports it with brigade-evidence import adapter."
                    .to_string(),
            );
        } else {
            manual_steps.push(
                "gitlog crawl is omitted because the target is not inside a git repository."
                    .to_string(),
            );
            omitted.push(json!({
                "argv": [gl.display().to_string(), "--repo", target.display().to_string()],
                "reason": "target is not inside a git repository",
            }));
        }
    } else {
        manual_steps.push(
            "gitlog crawl is omitted until brigade-evidence-gitlog is installed beside brigade-evidence, on PATH, or via BRIGADE_EVIDENCE_GITLOG_BIN."
                .to_string(),
        );
        omitted.push(json!({
            "argv": [EVIDENCE_GITLOG_BIN_NAME, "--repo", target.display().to_string()],
            "reason": "brigade-evidence-gitlog binary not found",
        }));
    }

    let mut payload = json!({
        "target": target.display().to_string(),
        "kind": "crawl",
        "created_at": Timestamp::now().isoformat(),
        "installed": binary.is_some(),
        "commands": commands,
        "omitted": omitted,
        "manual_steps": manual_steps,
        "boundaries": [
            "This review-only crawl plan never executes the evidence engine.",
            "Brigade does not upload ledger data or start daemons.",
            "Session crawls may read local harness logs; keep that host trusted.",
        ],
        "next_commands": [
            "Review the commands below, then run them yourself.",
            "brigade evidence doctor",
            "brigade receipts export evidence --target . --new-only --import",
        ],
        "docs": {
            "product": "https://brigade.tools/evidence-memory",
            "repo": "https://github.com/escoffier-labs/brigade",
        },
        "pipeline": [
            "evidence crawl / brigade-evidence-gitlog",
            "adapter.v1 JSONL",
            "brigade-evidence import adapter",
            "evidence ledger",
            "brigade evidence briefs / receipts export",
        ],
    });

    if args.write {
        payload = match write_plan_files(&target, payload) {
            Ok(p) => p,
            Err(e) => return CommandOutcome::err(1, format!("error: {e}")),
        };
    }

    if args.json {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    if args.write {
        return CommandOutcome::ok(format!(
            "wrote evidence crawl plan: {}",
            payload["plan_path"].as_str().unwrap_or("")
        ));
    }
    CommandOutcome::ok(render_plan_md(&payload))
}

pub(super) fn run_export_plan(args: &EvidencePlanArgs) -> CommandOutcome {
    let target = resolve(&expand_user(&args.target));
    let cursor = target.join(crate::commands::receipts::EVIDENCE_CURSOR_REL);
    let mut payload = json!({
        "target": target.display().to_string(),
        "kind": "export",
        "created_at": Timestamp::now().isoformat(),
        "export_cursor_present": cursor.is_file(),
        "export_cursor_path": cursor.display().to_string(),
        "commands": [
            ["brigade", "receipts", "export", "evidence", "--target", target.display().to_string(), "--new-only", "--import"],
            ["brigade", "operator", "checkup", "--target", target.display().to_string()],
        ],
        "manual_steps": [
            "Ensure verify/run receipts exist under .brigade/ before export.",
            "--import shells out to the evidence engine's import adapter when the binary is present.",
            "Re-run with --new-only so the cursor only advances over new receipt hashes.",
        ],
        "boundaries": [
            "This review-only export plan never executes the evidence engine.",
            "Export is local and reviewable; Brigade does not push ledger data anywhere.",
            "Fail-open: a missing engine skips import and still writes JSONL when requested.",
        ],
        "next_commands": [
            "brigade receipts export evidence --target . --new-only --import",
            "brigade evidence doctor",
            "brigade outcome rank --target .",
        ],
        "docs": {
            "product": "https://brigade.tools/evidence-memory",
            "repo": "https://github.com/escoffier-labs/brigade",
        },
    });

    if args.write {
        payload = match write_plan_files(&target, payload) {
            Ok(p) => p,
            Err(e) => return CommandOutcome::err(1, format!("error: {e}")),
        };
    }

    if args.json {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    if args.write {
        return CommandOutcome::ok(format!(
            "wrote evidence export plan: {}",
            payload["plan_path"].as_str().unwrap_or("")
        ));
    }
    CommandOutcome::ok(render_plan_md(&payload))
}

fn extract_frontmatter_id(content: &str) -> Option<String> {
    let mut lines = content.lines();
    if lines.next()?.trim() != "---" {
        return None;
    }
    for line in lines {
        let trimmed = line.trim();
        if trimmed == "---" {
            break;
        }
        if let Some(rest) = trimmed.strip_prefix("id:") {
            let val = rest.trim().trim_matches('"').trim_matches('\'');
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn is_valid_card_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub(super) fn run_memory_audit(args: &EvidenceMemoryAuditArgs) -> CommandOutcome {
    let workspaces: Vec<PathBuf> = if args.workspaces.is_empty() {
        vec![resolve(&PathBuf::from("."))]
    } else {
        args.workspaces
            .iter()
            .map(|p| resolve(&expand_user(p)))
            .collect()
    };

    let mut cards = 0usize;
    let mut explicit_ids = 0usize;
    let mut path_fallbacks = 0usize;
    let mut malformed_ids = 0usize;
    let mut id_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut workspace_reports = Vec::new();

    for ws in &workspaces {
        let cards_dir = ws.join("memory").join("cards");
        let mut ws_cards = 0usize;
        if cards_dir.is_dir() {
            if let Ok(entries) = fs::read_dir(&cards_dir) {
                let mut paths: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("md"))
                    .collect();
                paths.sort();
                for path in paths {
                    ws_cards += 1;
                    cards += 1;
                    let content = fs::read_to_string(&path).unwrap_or_default();
                    if let Some(id) = extract_frontmatter_id(&content) {
                        if is_valid_card_id(&id) {
                            explicit_ids += 1;
                            *id_counts.entry(id).or_insert(0) += 1;
                        } else {
                            malformed_ids += 1;
                        }
                    } else {
                        path_fallbacks += 1;
                        let fallback = path
                            .file_stem()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        *id_counts.entry(fallback).or_insert(0) += 1;
                    }
                }
            }
        }
        workspace_reports.push(json!({
            "workspace": ws.display().to_string(),
            "cards": ws_cards,
            "namespace_ready": memory_namespace_ready(ws),
        }));
    }

    let collisions: usize = id_counts.values().filter(|&&c| c > 1).count();
    let mut blocking_reasons = Vec::new();
    if malformed_ids > 0 {
        blocking_reasons.push(format!("{malformed_ids} card(s) have malformed id values"));
    }
    if collisions > 0 {
        blocking_reasons.push(format!("{collisions} card id collision(s) detected"));
    }
    let ready = blocking_reasons.is_empty();

    let payload = json!({
        "summary": {
            "cards": cards,
            "explicit_ids": explicit_ids,
            "path_fallbacks": path_fallbacks,
            "malformed_ids": malformed_ids,
            "collisions": collisions,
        },
        "alias_readiness": {
            "ready": ready,
            "blocking_reasons": blocking_reasons,
        },
        "workspaces": workspace_reports,
    });

    if args.json {
        return CommandOutcome::ok(json_pretty(&payload));
    }

    let mut lines = vec![
        format!(
            "memory identity audit: cards={cards} explicit_ids={explicit_ids} path_fallbacks={path_fallbacks} malformed_ids={malformed_ids} collisions={collisions}"
        ),
        format!(
            "alias_readiness: {}",
            if ready { "ready" } else { "blocked" }
        ),
    ];
    for reason in &blocking_reasons {
        lines.push(format!("- {reason}"));
    }
    CommandOutcome::ok(lines.join("\n"))
}

const CROSSWALK_VERSION: &str = "1.0.0";
const HEADER_NOTICE: &str = "Advisory control crosswalk index (not a compliance certification).";

pub(super) fn run_controls(args: &EvidenceControlsArgs) -> CommandOutcome {
    let target = resolve(&expand_user(&args.target));
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }

    let frameworks = [
        ("soc2", "SOC 2"),
        ("iso27001", "ISO/IEC 27001"),
        ("nist-800-53", "NIST SP 800-53"),
    ];
    if let Some(ref fw) = args.framework {
        if !frameworks.iter().any(|(id, _)| id == &fw.as_str()) {
            return CommandOutcome::err(2, format!("error: unknown framework id: {fw}"));
        }
    }

    let has_runs = target.join(".brigade").join("runs").is_dir();
    let has_verify = target
        .join(".brigade")
        .join("work")
        .join("verify-runs")
        .is_dir();
    let has_security = target.join(".brigade").join("security.toml").is_file();

    let scope = match &args.run_id {
        Some(rid) => format!("run:{rid}"),
        None => "workspace".to_string(),
    };

    let all_mappings = vec![
        json!({
            "framework_id": "soc2",
            "control_id": "CC8.1",
            "claim_id": "verify.receipts",
            "state": if has_verify { "evidenced" } else { "unobserved" },
            "validation_level": "local",
            "evidence_outcome": if has_verify { "present" } else { "absent" },
            "relationship": "supports",
            "obligation_bearer": "operator",
            "applicability_condition": "verify-runs",
        }),
        json!({
            "framework_id": "iso27001",
            "control_id": "A.8.32",
            "claim_id": "run.audit-trail",
            "state": if has_runs { "evidenced" } else { "unobserved" },
            "validation_level": "local",
            "evidence_outcome": if has_runs { "present" } else { "absent" },
            "relationship": "supports",
            "obligation_bearer": "operator",
            "applicability_condition": "runs",
        }),
        json!({
            "framework_id": "nist-800-53",
            "control_id": "AU-9",
            "claim_id": "security.authority",
            "state": if has_security { "evidenced" } else { "unobserved" },
            "validation_level": "local",
            "evidence_outcome": if has_security { "present" } else { "absent" },
            "relationship": "supports",
            "obligation_bearer": "operator",
            "applicability_condition": "security-config",
        }),
    ];

    let mappings: Vec<Value> = all_mappings
        .into_iter()
        .filter(|m| {
            args.framework
                .as_deref()
                .map(|fw| m["framework_id"].as_str() == Some(fw))
                .unwrap_or(true)
        })
        .collect();

    if let Some(ref doc_path) = args.render_doc {
        let resolved_doc = resolve(&expand_user(doc_path));
        if let Some(parent) = resolved_doc.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let mut md = vec![
            "# Control Crosswalk".to_string(),
            String::new(),
            HEADER_NOTICE.to_string(),
            String::new(),
            format!("Crosswalk version: `{CROSSWALK_VERSION}`"),
            String::new(),
        ];
        for row in &mappings {
            md.push(format!(
                "- **{} / {}**: `{}` ({})",
                row["framework_id"].as_str().unwrap_or(""),
                row["control_id"].as_str().unwrap_or(""),
                row["claim_id"].as_str().unwrap_or(""),
                row["state"].as_str().unwrap_or(""),
            ));
        }
        if let Err(e) = fs::write(&resolved_doc, format!("{}\n", md.join("\n"))) {
            return CommandOutcome::err(
                1,
                format!("error: unable to write {}: {e}", resolved_doc.display()),
            );
        }
        if !args.json {
            return CommandOutcome::ok(format!(
                "wrote control crosswalk: {}",
                resolved_doc.display()
            ));
        }
    }

    let payload = json!({
        "target": target.display().to_string(),
        "crosswalk_version": CROSSWALK_VERSION,
        "notice": HEADER_NOTICE,
        "scope": scope,
        "mappings": mappings,
        "unmapped_evidence_properties": [],
    });

    if args.json {
        return CommandOutcome::ok(json_pretty(&payload));
    }

    let mut lines = vec![
        format!("evidence controls: {}", target.display()),
        HEADER_NOTICE.to_string(),
        format!("scope: {scope}"),
    ];
    for (fw_id, fw_name) in frameworks {
        if let Some(ref filter) = args.framework {
            if filter != fw_id {
                continue;
            }
        }
        lines.push(String::new());
        lines.push(format!("{fw_name} ({fw_id})"));
        let rows: Vec<&Value> = mappings
            .iter()
            .filter(|m| m["framework_id"].as_str() == Some(fw_id))
            .collect();
        if rows.is_empty() {
            lines.push(format!(
                "  not mapped in crosswalk version {CROSSWALK_VERSION}"
            ));
        } else {
            for row in rows {
                lines.push(format!(
                    "  [{} | {}/{}] {} -> {} ({}, {}, {})",
                    row["state"].as_str().unwrap_or(""),
                    row["validation_level"].as_str().unwrap_or(""),
                    row["evidence_outcome"].as_str().unwrap_or(""),
                    row["control_id"].as_str().unwrap_or(""),
                    row["claim_id"].as_str().unwrap_or(""),
                    row["relationship"].as_str().unwrap_or(""),
                    row["obligation_bearer"].as_str().unwrap_or(""),
                    row["applicability_condition"].as_str().unwrap_or(""),
                ));
            }
        }
    }
    CommandOutcome::ok(lines.join("\n"))
}
