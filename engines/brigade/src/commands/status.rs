//! `brigade status` CLI wiring.
//!
//! Read-only, offline station health summary mirroring `src/brigade/status.py`.
//! Reuses the ported target-scoped `doctor` checks for `core`, `skills`,
//! `memory`, and `guard`, probes local native engine binaries for `search` and
//! `evidence`, and reports unported optional stations honestly as `unchecked`.

use std::path::PathBuf;

use clap::Args;
use serde_json::{Map, Value, json};

use crate::CommandOutcome;
use crate::commands::engine_bin::resolve_engine_bin;
use crate::commands::json_pretty;
use crate::doctor::gather_station_checks;
use crate::hooks::doctor::{DoctorCheck, DoctorStatus};
use crate::work_mode::{rails_enabled, resolve_mode};

#[derive(Debug, Args)]
pub struct StatusArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Emit machine-readable JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

struct StatusRow {
    station: &'static str,
    health: &'static str,
    ok: usize,
    warn: usize,
    fail: usize,
    summary: &'static str,
}

impl StatusRow {
    fn to_json(&self) -> Value {
        json!({
            "station": self.station,
            "health": self.health,
            "ok": self.ok,
            "warn": self.warn,
            "fail": self.fail,
            "summary": self.summary,
        })
    }
}

fn health_from_checks(checks: &[DoctorCheck]) -> &'static str {
    let mut has_ok = false;
    let mut has_warn = false;
    let mut has_fail = false;
    let mut has_info = false;
    for item in checks {
        match item.status {
            DoctorStatus::Fail => has_fail = true,
            DoctorStatus::Warn => has_warn = true,
            DoctorStatus::Ok => has_ok = true,
            DoctorStatus::Info => has_info = true,
        }
    }
    if has_fail {
        "failed"
    } else if has_warn {
        "degraded"
    } else if has_ok {
        "ok"
    } else if has_info {
        "not-configured"
    } else {
        "unchecked"
    }
}

fn row_from_checks(
    station: &'static str,
    summary: &'static str,
    checks: &[DoctorCheck],
) -> StatusRow {
    let ok = checks
        .iter()
        .filter(|c| c.status == DoctorStatus::Ok)
        .count();
    let warn = checks
        .iter()
        .filter(|c| c.status == DoctorStatus::Warn)
        .count();
    let fail = checks
        .iter()
        .filter(|c| c.status == DoctorStatus::Fail)
        .count();
    StatusRow {
        station,
        health: health_from_checks(checks),
        ok,
        warn,
        fail,
        summary,
    }
}

fn engine_station_row(
    station: &'static str,
    summary: &'static str,
    bin_name: &str,
    env_var: &str,
    configured: bool,
) -> StatusRow {
    let installed = resolve_engine_bin(bin_name, env_var, &[]).is_ok();
    let health = if !installed {
        "not-installed"
    } else if configured {
        "ok"
    } else {
        "not-configured"
    };
    let ok = usize::from(health == "ok");
    StatusRow {
        station,
        health,
        ok,
        warn: 0,
        fail: 0,
        summary,
    }
}

fn unchecked_row(station: &'static str, summary: &'static str) -> StatusRow {
    StatusRow {
        station,
        health: "unchecked",
        ok: 0,
        warn: 0,
        fail: 0,
        summary,
    }
}

pub fn dispatch(args: &StatusArgs) -> CommandOutcome {
    let gathered = gather_station_checks(&args.target);
    let root = gathered.target.as_path();

    let code_graph_configured = root.join(".brigade").join("code-graph").is_dir();
    let evidence_configured = root.join(".brigade").join("evidence").is_dir()
        || root
            .join(".brigade")
            .join("work")
            .join("verify-runs")
            .is_dir();

    let rows = vec![
        row_from_checks(
            "core",
            "workspace bootstrap and harness adapters",
            &gathered.core,
        ),
        row_from_checks(
            "skills",
            "portable agent skills, Scout workflows, and runbooks",
            &gathered.skills,
        ),
        row_from_checks(
            "memory",
            "handoff inbox, ingest, memory-care, and embedded memory maintenance",
            &gathered.memory,
        ),
        row_from_checks(
            "guard",
            "embedded publish safety and content scrub, with optional demo plating",
            &gathered.guard,
        ),
        unchecked_row(
            "tokens",
            "Token Glace output compaction and optional usage export",
        ),
        engine_station_row(
            "search",
            "local code graph and semantic search, with MCP maintained by code-search-api/mcp",
            "brigade-code-graph",
            "BRIGADE_CODE_GRAPH_BIN",
            code_graph_configured,
        ),
        unchecked_row("security", "agent workspace security scanning"),
        unchecked_row("pantry", "agent session auth sync"),
        unchecked_row("notifications", "operator notification wiring"),
        engine_station_row(
            "evidence",
            "local-first evidence ledger with built-in session and source crawlers",
            "brigade-evidence",
            "BRIGADE_EVIDENCE_BIN",
            evidence_configured,
        ),
        unchecked_row("mcp", "canonical MCP server config sync"),
    ];

    let work_summary = if gathered.wired {
        let mode = resolve_mode(root);
        let rails = if rails_enabled(root) { "on" } else { "off" };
        Some((mode, rails))
    } else {
        None
    };

    if args.json {
        let mut payload = Map::new();
        payload.insert("target".into(), Value::String(root.display().to_string()));
        payload.insert(
            "stations".into(),
            Value::Array(rows.iter().map(StatusRow::to_json).collect()),
        );
        payload.insert("update".into(), Value::Null);
        if let Some((mode, rails)) = work_summary {
            payload.insert("work".into(), json!({ "mode": mode, "rails": rails }));
        }
        return CommandOutcome::ok(json_pretty(&Value::Object(payload)));
    }

    let mut lines = vec![format!("brigade status: {}", root.display())];
    if let Some((mode, rails)) = work_summary {
        lines.push(format!("work mode: {mode}; safety rails: {rails}"));
    }
    let width = rows.iter().map(|r| r.station.len()).max().unwrap_or(8);
    for row in &rows {
        lines.push(format!(
            "  {:<width$}  [{}]  {} ok, {} warn, {} fail  - {}",
            row.station, row.health, row.ok, row.warn, row.fail, row.summary
        ));
    }
    CommandOutcome::ok(lines.join("\n"))
}
