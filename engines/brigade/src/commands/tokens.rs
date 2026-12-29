//! `brigade tokens ...` — inspect and plan Token Glace + usage-tracker station health.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::{Args, Subcommand};
use serde_json::{Map, Value as JsonValue, json};

use crate::CommandOutcome;
use crate::commands::search::{
    doctor_exit_code, health_rank, render_plan_md, resolve_target_dir, run_json_probe, which_bin,
    write_station_plan,
};
use crate::commands::security_models::utc_now_iso_z;
use crate::commands::{json_pretty, not_ported_subcommand};

const TOKEN_GLACE_DOC: &str = "https://brigade.tools/token-glace";
const USAGE_TRACKER_DOC: &str = "https://brigade.tools/usage-tracker";

const BOUNDARIES: &[&str] = &[
    "Token Glace and usage-tracker stay process-boundary tools; Brigade only installs, plans, and health-checks.",
    "Brigade does not rewrite host hooks or export private usage data from these commands.",
    "Tokens station tools are optional and fail-open for workspace doctor.",
];

#[derive(Debug, Args)]
pub struct TokensArgs {
    #[command(subcommand)]
    pub command: TokensCommand,
}

#[derive(Debug, Args)]
pub struct TokensStatusArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct TokensWireArgs {
    #[command(subcommand)]
    pub command: TokensWireCommand,
}

#[derive(Debug, Args)]
pub struct TokensWirePlanArgs {
    /// Repo or workspace for plan paths and --write.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Write plan under .brigade/tokens/plans/.
    #[arg(long)]
    pub write: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum TokensWireCommand {
    /// Plan token-glace host hooks and optional usage export.
    Plan(TokensWirePlanArgs),
    /// Unported `tokens wire` subcommand.
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Subcommand)]
pub enum TokensCommand {
    /// Show Token Glace and usage-tracker install health.
    Status(TokensStatusArgs),
    /// Advisory tokens health. Exits 1 on fail/incomplete/timeout.
    Doctor(TokensStatusArgs),
    /// Plan token-glace install without executing it.
    Wire(TokensWireArgs),
    /// Unported `tokens` subcommand.
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

pub fn dispatch(args: &TokensArgs) -> CommandOutcome {
    match &args.command {
        TokensCommand::Status(a) => run_status(&a.target, a.json),
        TokensCommand::Doctor(a) => run_doctor(&a.target, a.json),
        TokensCommand::Wire(w) => match &w.command {
            TokensWireCommand::Plan(p) => run_wire_plan(&p.target, p.write, p.json),
            TokensWireCommand::Unported(rest) => not_ported_subcommand("tokens wire", rest),
        },
        TokensCommand::Unported(rest) => not_ported_subcommand("tokens", rest),
    }
}

fn status_payload(target_raw: &Path) -> JsonValue {
    let target = resolve_target_dir(target_raw);
    let glace = which_bin("token-glace");
    let tracker = which_bin("usage-tracker");

    let mut glace_row = Map::new();
    glace_row.insert("installed".into(), json!(glace.is_some()));
    glace_row.insert(
        "binary".into(),
        glace
            .as_ref()
            .map(|p| json!(p.display().to_string()))
            .unwrap_or(JsonValue::Null),
    );

    let mut tracker_row = Map::new();
    tracker_row.insert("installed".into(), json!(tracker.is_some()));
    tracker_row.insert(
        "binary".into(),
        tracker
            .as_ref()
            .map(|p| json!(p.display().to_string()))
            .unwrap_or(JsonValue::Null),
    );

    let installed_any = glace.is_some() || tracker.is_some();
    let mut overall = "missing".to_string();
    let mut summary = "tokens tools not installed; run `brigade add tokens`".to_string();
    let mut next_commands = vec![
        "brigade add tokens".to_string(),
        "brigade tokens wire plan".to_string(),
        "brigade tokens doctor".to_string(),
    ];

    if installed_any {
        let mut levels: Vec<String> = Vec::new();
        let mut parts: Vec<String> = Vec::new();

        if let Some(ref bin) = glace {
            let probe = run_json_probe(bin, &["doctor", "hooks", "--format", "json"]);
            let status_str = probe
                .get("stdout_json")
                .and_then(JsonValue::as_object)
                .and_then(|o| o.get("status"))
                .and_then(JsonValue::as_str)
                .unwrap_or("unknown");
            let exit_code = probe.get("exit_code").and_then(JsonValue::as_i64);
            let gh = match status_str {
                "ok" => "ok",
                "warn" => "warn",
                "disabled" => "unwired",
                "broken" => "fail",
                _ => {
                    if exit_code.is_some_and(|c| c != 0) {
                        "incomplete"
                    } else {
                        "warn"
                    }
                }
            };
            let gs = format!("token-glace hook status: {status_str}");
            glace_row.insert("doctor".into(), probe);
            glace_row.insert("health".into(), json!(gh));
            glace_row.insert("summary".into(), json!(gs));
            levels.push(gh.to_string());
            parts.push(gs);
        }

        if let Some(ref bin) = tracker {
            let probe = run_json_probe(
                bin,
                &["export", "--since", "30d", "--summary-json", "--no-write"],
            );
            let code = probe.get("exit_code").and_then(JsonValue::as_i64);
            let (th, ts) = if code == Some(0) {
                if let Some(data) = probe.get("stdout_json").and_then(JsonValue::as_object) {
                    let spend = data
                        .get("total_cost_usd")
                        .or_else(|| data.get("api_spend_usd"))
                        .or_else(|| data.get("totalCostUsd"))
                        .filter(|v| !v.is_null());
                    let detail = match spend {
                        Some(v) => format!("usage-tracker export ok, cost={v}"),
                        None => "usage-tracker export ok".to_string(),
                    };
                    ("ok".to_string(), detail)
                } else {
                    (
                        "ok".to_string(),
                        "usage-tracker export ok (non-JSON summary)".to_string(),
                    )
                }
            } else {
                let help_code = Command::new(bin)
                    .args(["export", "--help"])
                    .output()
                    .ok()
                    .and_then(|o| o.status.code())
                    .unwrap_or(1);
                if help_code == 0 {
                    (
                        "warn".to_string(),
                        "usage-tracker installed; export --summary-json failed (see summary_probe)"
                            .to_string(),
                    )
                } else {
                    (
                        "incomplete".to_string(),
                        format!("usage-tracker not runnable (exit {help_code})"),
                    )
                }
            };
            tracker_row.insert("summary_probe".into(), probe);
            tracker_row.insert("health".into(), json!(th));
            tracker_row.insert("summary".into(), json!(ts));
            levels.push(th);
            parts.push(ts);
        }

        overall = levels
            .into_iter()
            .max_by_key(|h| health_rank(h))
            .unwrap_or_else(|| "missing".to_string());
        if !parts.is_empty() {
            summary = parts.join("; ");
        }

        if matches!(overall.as_str(), "fail" | "unwired" | "incomplete") {
            next_commands = vec![
                "brigade tokens wire plan".to_string(),
                "token-glace doctor hooks --format json".to_string(),
                "brigade tokens doctor".to_string(),
            ];
        } else {
            next_commands = vec![
                "brigade tokens wire plan".to_string(),
                "brigade tokens doctor".to_string(),
                "token-glace doctor hooks --format json".to_string(),
            ];
        }
    }

    let mut tools = Map::new();
    tools.insert("token-glace".into(), JsonValue::Object(glace_row));
    tools.insert("usage-tracker".into(), JsonValue::Object(tracker_row));

    json!({
        "target": target.display().to_string(),
        "station": "tokens",
        "installed": installed_any,
        "health": overall,
        "summary": summary,
        "advisory": true,
        "next_commands": next_commands,
        "docs": {
            "token_glace": TOKEN_GLACE_DOC,
            "usage_tracker": USAGE_TRACKER_DOC,
        },
        "boundaries": BOUNDARIES,
        "tools": JsonValue::Object(tools),
        "pipeline": [
            "token-glace install <host>",
            "host output compaction hooks",
            "optional usage-tracker export --summary-json",
        ],
        "created_at": utc_now_iso_z(),
    })
}

fn push_next(payload: &JsonValue, lines: &mut Vec<String>) {
    if let Some(items) = payload.get("next_commands").and_then(JsonValue::as_array) {
        if !items.is_empty() {
            lines.push("next:".into());
            for item in items {
                if let Some(s) = item.as_str() {
                    lines.push(format!("  {s}"));
                }
            }
        }
    }
}

fn run_status(target: &Path, json_output: bool) -> CommandOutcome {
    let payload = status_payload(target);
    if json_output {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    let mut lines = vec![
        format!(
            "tokens: {}",
            payload
                .get("summary")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
        ),
        format!(
            "health: {} (advisory; never fails workspace doctor)",
            payload
                .get("health")
                .and_then(JsonValue::as_str)
                .unwrap_or("unknown")
        ),
    ];
    if let Some(tools) = payload.get("tools").and_then(JsonValue::as_object) {
        for (name, row) in tools {
            if let Some(obj) = row.as_object() {
                let marker = if obj
                    .get("installed")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false)
                {
                    "installed"
                } else {
                    "missing"
                };
                let detail = obj.get("summary").and_then(JsonValue::as_str).unwrap_or("");
                if detail.is_empty() {
                    lines.push(format!("- {name}: {marker}"));
                } else {
                    lines.push(format!("- {name}: {marker} ({detail})"));
                }
            }
        }
    }
    push_next(&payload, &mut lines);
    CommandOutcome::ok(lines.join("\n"))
}

fn run_doctor(target: &Path, json_output: bool) -> CommandOutcome {
    let mut payload = status_payload(target);
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("command".into(), json!("tokens doctor"));
    }
    let health_str = payload
        .get("health")
        .and_then(JsonValue::as_str)
        .unwrap_or("missing")
        .to_string();
    let exit_code = doctor_exit_code(&health_str);
    let stdout = if json_output {
        json_pretty(&payload)
    } else {
        let mut lines = vec![
            format!(
                "tokens doctor: {}",
                payload
                    .get("summary")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
            ),
            format!("health: {health_str}"),
        ];
        if let Some(tools) = payload.get("tools").and_then(JsonValue::as_object) {
            for (name, row) in tools {
                if let Some(obj) = row.as_object() {
                    if obj
                        .get("installed")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false)
                    {
                        let h = obj.get("health").and_then(JsonValue::as_str).unwrap_or("?");
                        let s = obj.get("summary").and_then(JsonValue::as_str).unwrap_or("");
                        lines.push(format!("- {name}: {h} - {s}"));
                    }
                }
            }
        }
        push_next(&payload, &mut lines);
        lines.push(
            "note: tokens checks are advisory for workspace doctor; this command exits 1 on fail/incomplete/timeout"
                .into(),
        );
        lines.join("\n")
    };
    CommandOutcome {
        exit_code,
        stdout: Some(stdout),
        stderr: None,
    }
}

fn run_wire_plan(target_raw: &Path, write: bool, json_output: bool) -> CommandOutcome {
    let target = resolve_target_dir(target_raw);
    let payload = json!({
        "target": target.display().to_string(),
        "station": "tokens",
        "kind": "wire",
        "title": "tokens wire plan",
        "created_at": utc_now_iso_z(),
        "installed": {
            "token-glace": which_bin("token-glace").is_some(),
            "usage-tracker": which_bin("usage-tracker").is_some(),
        },
        "commands": [
            ["token-glace", "install", "claude-code"],
            ["token-glace", "install", "codex"],
            ["token-glace", "doctor", "hooks", "--format", "json"],
            ["usage-tracker", "export", "--summary-json"],
        ],
        "manual_steps": [
            "Install Token Glace hooks only for harnesses you actually use.",
            "Tell agents what the wrapper means so they do not fight compacted output.",
            "usage-tracker export is optional spend visibility; it never blocks work.",
        ],
        "boundaries": BOUNDARIES,
        "next_commands": [
            "Review the commands below, then run them yourself.",
            "brigade tokens doctor",
            "brigade add tokens",
        ],
        "docs": {
            "token_glace": TOKEN_GLACE_DOC,
            "usage_tracker": USAGE_TRACKER_DOC,
        },
        "pipeline": [
            "token-glace install",
            "host hooks",
            "optional usage-tracker export",
        ],
    });

    let payload = if write {
        match write_station_plan(&target, "tokens", payload) {
            Ok(p) => p,
            Err(err) => return CommandOutcome::err(1, format!("error: {err}")),
        }
    } else {
        payload
    };

    if json_output {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    if write {
        let path = payload
            .get("plan_path")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        return CommandOutcome::ok(format!("wrote tokens wire plan: {path}"));
    }
    CommandOutcome::ok(render_plan_md("tokens wire plan", &payload))
}
