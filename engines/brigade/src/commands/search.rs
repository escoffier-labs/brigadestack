//! `brigade search ...` — inspect and plan code graph + code-search station health.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Command;

mod alias;
mod api_probe;
mod hint;
mod legacy;
pub(crate) mod process;
mod redact;

use clap::{Args, Parser, Subcommand};
use serde_json::{Map, Value as JsonValue, json};

use crate::CommandOutcome;
use crate::commands::code::{CODE_GRAPH_BIN_ENV, CODE_GRAPH_BIN_NAME, PassthroughArgs};
use crate::commands::engine_bin::{is_executable, resolve_engine_bin};
use crate::commands::work_verify_push_gate_log::{format_utc_iso_py, now_utc_parts};
use crate::commands::{expand_user, json_pretty, not_ported_subcommand};

pub use legacy::{LEGACY_CODE_GRAPH_DOC, LEGACY_CODE_GRAPH_TOOL};
use process::json_probe;

const CODE_GRAPH_DOC: &str = "https://brigade.tools/code-graph";
const CODE_SEARCH_DOC: &str = "https://brigade.tools/code-search";
const CODE_GRAPH_DB_REL: &str = ".brigade/code-graph/code-graph.db";
const CODE_GRAPH_DB_ENV: &str = "BRIGADE_CODE_GRAPH_DB";

const BOUNDARIES: &[&str] = &[
    "Code graph and code-search stay process-boundary binaries.",
    "Explicit `brigade code sync|context|impact` commands execute `brigade-code-graph` across a process boundary; `brigade search sync|context|impact` are compatibility aliases.",
    "`brigade search sync plan` is review-only and never executes `brigade-code-graph`.",
    "Brigade never starts code-search-api.",
    "Search station tools are optional and fail-open for workspace doctor.",
    "The code-search-mcp compatibility key is maintained by code-search-api/mcp.",
];

#[derive(Debug, Args)]
pub struct SearchArgs {
    #[command(subcommand)]
    pub command: SearchCommand,
}

#[derive(Debug, Args)]
pub struct SearchStatusArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Parser)]
#[command(name = "brigade search sync plan", no_binary_name = true)]
struct SyncPlanCli {
    /// Repo or workspace for plan paths and --write.
    #[arg(short = 't', long, default_value = ".")]
    target: PathBuf,
    /// Write plan under .brigade/search/plans/.
    #[arg(long)]
    write: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
pub enum SearchCommand {
    /// Show code-graph and code-search install health.
    Status(SearchStatusArgs),
    /// Advisory search health. Exits 1 on fail/incomplete/timeout.
    Doctor(SearchStatusArgs),
    /// Run `brigade-code-graph sync`, or use `sync plan` to preview setup.
    #[command(disable_help_flag = true)]
    Sync(PassthroughArgs),
    /// Compatibility alias for `brigade code context`.
    #[command(disable_help_flag = true)]
    Context(PassthroughArgs),
    /// Compatibility alias for `brigade code impact`.
    #[command(disable_help_flag = true)]
    Impact(PassthroughArgs),
    /// Any unported subcommand routes to explicit `NotPorted` (exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

pub fn dispatch(args: &SearchArgs) -> CommandOutcome {
    match &args.command {
        SearchCommand::Status(a) => run_status(&a.target, a.json),
        SearchCommand::Doctor(a) => run_doctor(&a.target, a.json),
        SearchCommand::Sync(pass) => {
            if pass.args.first().is_some_and(|a| a == "plan") {
                match SyncPlanCli::try_parse_from(&pass.args[1..]) {
                    Ok(plan_args) => {
                        run_sync_plan(&plan_args.target, plan_args.write, plan_args.json)
                    }
                    Err(err) => {
                        let code = if err.use_stderr() { 2 } else { 0 };
                        if code == 0 {
                            CommandOutcome::ok(err.to_string().trim_end_matches('\n').to_string())
                        } else {
                            CommandOutcome::err(
                                2,
                                err.to_string().trim_end_matches('\n').to_string(),
                            )
                        }
                    }
                }
            } else {
                alias::run("sync", &pass.args)
            }
        }
        SearchCommand::Context(pass) => alias::run("context", &pass.args),
        SearchCommand::Impact(pass) => alias::run("impact", &pass.args),
        SearchCommand::Unported(rest) => not_ported_subcommand("search", rest),
    }
}

pub(crate) fn which_bin(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    let exe_name = if cfg!(windows) && !name.ends_with(".exe") {
        format!("{name}.exe")
    } else {
        name.to_string()
    };
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(&exe_name);
        if is_executable(&candidate) {
            return Some(candidate);
        }
        if cfg!(windows) {
            let bare = dir.join(OsStr::new(name));
            if is_executable(&bare) {
                return Some(bare);
            }
        }
    }
    None
}

pub(crate) fn resolve_target_dir(path: &Path) -> PathBuf {
    let expanded = expand_user(path);
    expanded.canonicalize().unwrap_or_else(|_| {
        if expanded.is_absolute() {
            expanded
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(&expanded))
                .unwrap_or(expanded)
        }
    })
}

/// Python truthiness, for the `value or fallback` reads of tool JSON.
pub(crate) fn is_truthy(value: &JsonValue) -> bool {
    match value {
        JsonValue::Null => false,
        JsonValue::Bool(flag) => *flag,
        JsonValue::Number(number) => number.as_f64() != Some(0.0),
        JsonValue::String(text) => !text.is_empty(),
        JsonValue::Array(items) => !items.is_empty(),
        JsonValue::Object(map) => !map.is_empty(),
    }
}

/// Render a tool-supplied scalar without JSON string quotes.
pub(crate) fn display_scalar(value: &JsonValue) -> String {
    value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_string)
}

/// `datetime.now(timezone.utc).isoformat()`. The microseconds keep two plans
/// written in the same second in separate directories.
pub(crate) fn now_iso() -> String {
    let (secs, nanos) = now_utc_parts();
    format_utc_iso_py(secs, nanos)
}

pub(crate) fn health_rank(level: &str) -> u8 {
    match level {
        "fail" => 5,
        "timeout" => 4,
        "incomplete" => 3,
        "unwired" => 2,
        "warn" => 1,
        _ => 0,
    }
}

pub(crate) fn doctor_exit_code(health: &str) -> u8 {
    if matches!(health, "fail" | "incomplete" | "timeout") {
        1
    } else {
        0
    }
}

pub(crate) fn render_plan_md(title: &str, payload: &JsonValue) -> String {
    let mut lines = vec![
        format!("# {title}"),
        String::new(),
        format!(
            "- target: {}",
            payload
                .get("target")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
        ),
    ];
    if let Some(station) = payload.get("station").and_then(JsonValue::as_str) {
        lines.push(format!("- station: {station}"));
    }
    if let Some(docs) = payload.get("docs").and_then(JsonValue::as_object) {
        if let Some(product) = docs.get("product").and_then(JsonValue::as_str) {
            lines.push(format!("- product: {product}"));
        }
        if let Some(repo) = docs.get("repo").and_then(JsonValue::as_str) {
            lines.push(format!("- repo: {repo}"));
        }
    }
    if let Some(pipeline) = payload.get("pipeline").and_then(JsonValue::as_array) {
        if !pipeline.is_empty() {
            let joined = pipeline
                .iter()
                .filter_map(JsonValue::as_str)
                .collect::<Vec<_>>()
                .join(" -> ");
            lines.push(format!("- pipeline: {joined}"));
        }
    }
    lines.push(String::new());
    lines.push("## Commands".into());
    lines.push(String::new());
    if let Some(commands) = payload.get("commands").and_then(JsonValue::as_array) {
        for command in commands {
            lines.push("```sh".into());
            if let Some(arr) = command.as_array() {
                let argv: Vec<String> = arr
                    .iter()
                    .filter_map(JsonValue::as_str)
                    .map(str::to_string)
                    .collect();
                lines.push(hint::shell_command(&argv));
            } else if let Some(s) = command.as_str() {
                lines.push(s.to_string());
            }
            lines.push("```".into());
            lines.push(String::new());
        }
    }
    for (field, heading) in [
        ("manual_steps", "## Manual Steps"),
        ("boundaries", "## Boundaries"),
        ("next_commands", "## Next"),
    ] {
        if let Some(items) = payload.get(field).and_then(JsonValue::as_array) {
            if !items.is_empty() {
                lines.push(heading.into());
                lines.push(String::new());
                for item in items {
                    if let Some(s) = item.as_str() {
                        lines.push(format!("- {s}"));
                    }
                }
                lines.push(String::new());
            }
        }
    }
    lines.join("\n").trim_end().to_string()
}

pub(crate) fn write_station_plan(
    target: &Path,
    station: &str,
    mut payload: JsonValue,
) -> Result<JsonValue, String> {
    let created = payload
        .get("created_at")
        .and_then(JsonValue::as_str)
        .map(str::to_string)
        .unwrap_or_else(now_iso);
    let stamp = created.replace(':', "").replace('+', "Z").replace('.', "-");
    let kind = payload
        .get("kind")
        .and_then(JsonValue::as_str)
        .unwrap_or("plan")
        .to_string();
    let plan_dir = target
        .join(".brigade")
        .join(station)
        .join("plans")
        .join(format!("{stamp}-{kind}"));
    std::fs::create_dir_all(&plan_dir)
        .map_err(|err| format!("failed to create {}: {err}", plan_dir.display()))?;
    let json_path = plan_dir.join("plan.json");
    let md_path = plan_dir.join("PLAN.md");
    let plan_id = plan_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("plan")
        .to_string();
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("plan_id".into(), json!(plan_id));
        obj.insert("plan_path".into(), json!(md_path.display().to_string()));
        obj.insert(
            "receipt_path".into(),
            json!(json_path.display().to_string()),
        );
    }
    let title = payload
        .get("title")
        .and_then(JsonValue::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| format!("{station} {kind} plan"));
    let json_text = format!("{}\n", json_pretty(&payload));
    std::fs::write(&json_path, json_text)
        .map_err(|err| format!("failed to write {}: {err}", json_path.display()))?;
    let md_text = format!("{}\n", render_plan_md(&title, &payload));
    std::fs::write(&md_path, md_text)
        .map_err(|err| format!("failed to write {}: {err}", md_path.display()))?;
    Ok(payload)
}

fn code_graph_db(target: &Path) -> PathBuf {
    match std::env::var_os(CODE_GRAPH_DB_ENV).filter(|raw| !raw.is_empty()) {
        Some(raw) => target.join(expand_user(Path::new(&raw))),
        None => target.join(CODE_GRAPH_DB_REL),
    }
}

/// Check the index at `db` from inside `target`, wherever the caller is.
fn engine_doctor(binary: &Path, target: &Path, db: &Path) -> JsonValue {
    let mut command = Command::new(binary);
    command
        .args(["doctor", "--json", "--db"])
        .arg(db)
        .current_dir(target);
    json_probe(command)
}

/// The command that builds the index the doctor checked, runnable from any directory.
fn sync_hint(binary: Option<&Path>, target: &Path, db: &Path) -> String {
    let mut argv = match binary {
        Some(path) => vec![path.display().to_string()],
        None => vec!["brigade".to_string(), "code".to_string()],
    };
    argv.extend([
        "sync".to_string(),
        target.display().to_string(),
        "--db".to_string(),
        db.display().to_string(),
    ]);
    hint::shell_command(&argv)
}

fn station_command(verb: &[&str], target: &Path) -> String {
    let mut argv = vec!["brigade".to_string(), "search".to_string()];
    argv.extend(verb.iter().map(|part| (*part).to_string()));
    argv.extend(["--target".to_string(), target.display().to_string()]);
    hint::shell_command(&argv)
}

fn status_payload(target_raw: &Path) -> JsonValue {
    let target = resolve_target_dir(target_raw);
    // The doctor runs in another directory, so a relative override must be anchored first.
    let code_graph_bin = resolve_engine_bin(CODE_GRAPH_BIN_NAME, CODE_GRAPH_BIN_ENV, &[])
        .ok()
        .map(|bin| std::path::absolute(&bin).unwrap_or(bin));
    let api_bin = which_bin("code-search-api");
    let mcp_bin = which_bin("code-search-mcp");

    let db = code_graph_db(&target);
    let db_present = db.is_file();

    let mut code_graph_row = Map::new();
    code_graph_row.insert("installed".into(), json!(code_graph_bin.is_some()));
    code_graph_row.insert(
        "binary".into(),
        code_graph_bin
            .as_ref()
            .map(|p| json!(p.display().to_string()))
            .unwrap_or(JsonValue::Null),
    );
    code_graph_row.insert("db_present".into(), json!(db_present));
    code_graph_row.insert("db_path".into(), json!(db.display().to_string()));

    let mut api_row = Map::new();
    api_row.insert("installed".into(), json!(api_bin.is_some()));
    api_row.insert(
        "binary".into(),
        api_bin
            .as_ref()
            .map(|p| json!(p.display().to_string()))
            .unwrap_or(JsonValue::Null),
    );

    let mut mcp_row = Map::new();
    mcp_row.insert("installed".into(), json!(mcp_bin.is_some()));
    mcp_row.insert(
        "binary".into(),
        mcp_bin
            .as_ref()
            .map(|p| json!(p.display().to_string()))
            .unwrap_or(JsonValue::Null),
    );
    mcp_row.insert("owner".into(), json!("code-search-api/mcp"));
    mcp_row.insert("compatibility_key".into(), json!("code-search-mcp"));

    let installed_any = code_graph_bin.is_some() || api_bin.is_some() || mcp_bin.is_some();
    let mut overall = "missing".to_string();
    let mut summary = "search tools not installed; run `brigade setup`".to_string();
    let mut next_commands = vec![
        "brigade setup".to_string(),
        "brigade search sync plan".to_string(),
        "brigade search doctor".to_string(),
    ];

    if installed_any {
        let mut levels: Vec<String> = Vec::new();
        let mut parts: Vec<String> = Vec::new();

        if let Some(ref bin) = code_graph_bin {
            let doctor_res = engine_doctor(bin, &target, &db);
            let (gh, gs) = if !db_present {
                (
                    "unwired".to_string(),
                    format!(
                        "{} installed; {}",
                        bin.file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or(CODE_GRAPH_BIN_NAME),
                        if target.is_dir() {
                            let hint = sync_hint(Some(bin), &target, &db);
                            format!("run `{hint}` to build {}", db.display())
                        } else {
                            format!("target is not a directory: {}", target.display())
                        }
                    ),
                )
            } else {
                let code = doctor_res
                    .get("exit_code")
                    .and_then(JsonValue::as_i64)
                    .unwrap_or(0);
                if code == 124 {
                    (
                        "timeout".to_string(),
                        "code-graph doctor timed out".to_string(),
                    )
                } else if code != 0 {
                    ("fail".to_string(), format!("code-graph doctor exit {code}"))
                } else {
                    (
                        "ok".to_string(),
                        format!("code-graph db present at {}", db.display()),
                    )
                }
            };
            code_graph_row.insert("health".into(), json!(gh));
            code_graph_row.insert("summary".into(), json!(gs));
            code_graph_row.insert("doctor".into(), doctor_res);
            levels.push(gh);
            parts.push(gs);
        }

        if api_bin.is_some() {
            let api = api_probe::probe();
            api_row.insert("health".into(), json!(api.health));
            api_row.insert("summary".into(), json!(api.summary));
            api_row.insert("doctor_status".into(), json!(api.status));
            levels.push(api.health.to_string());
            parts.push(format!("code-search-api={}", api.health));
        }

        if mcp_bin.is_some() {
            mcp_row.insert("health".into(), json!("ok"));
            mcp_row.insert(
                "summary".into(),
                json!("installed; wire CODE_SEARCH_API_URL into MCP clients"),
            );
            levels.push("ok".to_string());
            parts.push("code-search-mcp=installed (owner=code-search-api/mcp)".to_string());
        }

        overall = levels
            .into_iter()
            .max_by_key(|h| health_rank(h))
            .unwrap_or_else(|| "missing".to_string());
        if !parts.is_empty() {
            summary = parts.join("; ");
        }

        if matches!(
            overall.as_str(),
            "fail" | "unwired" | "incomplete" | "timeout"
        ) {
            next_commands = vec![station_command(&["sync", "plan"], &target)];
            // The engine would create a missing target, so a mistyped path gets no sync command.
            if target.is_dir() {
                next_commands.push(sync_hint(code_graph_bin.as_deref(), &target, &db));
            }
            next_commands.push(station_command(&["doctor"], &target));
        } else if code_graph_bin.is_none() {
            next_commands = vec![
                "brigade setup".to_string(),
                "brigade search sync plan".to_string(),
            ];
        } else {
            next_commands = vec![
                "brigade search sync plan".to_string(),
                "brigade search doctor".to_string(),
                "brigade operator checkup --target .".to_string(),
            ];
        }
    }

    let mut tools = Map::new();
    tools.insert(
        LEGACY_CODE_GRAPH_TOOL.into(),
        JsonValue::Object(code_graph_row.clone()),
    );
    tools.insert(
        CODE_GRAPH_BIN_NAME.into(),
        JsonValue::Object(code_graph_row),
    );
    tools.insert("code-search-api".into(), JsonValue::Object(api_row));
    tools.insert("code-search-mcp".into(), JsonValue::Object(mcp_row));

    json!({
        "target": target.display().to_string(),
        "station": "search",
        "installed": installed_any,
        "health": overall,
        "summary": summary,
        "advisory": true,
        "next_commands": next_commands,
        "docs": {
            "code_graph": CODE_GRAPH_DOC,
            LEGACY_CODE_GRAPH_TOOL: LEGACY_CODE_GRAPH_DOC,
            "code_search": CODE_SEARCH_DOC,
        },
        "boundaries": BOUNDARIES,
        "tools": JsonValue::Object(tools),
        "pipeline": [
            "brigade code sync",
            CODE_GRAPH_DB_REL,
            "brigade code context / receipt code_graph_delta",
            "optional code-search-api serve + code-search-api/mcp bridge",
        ],
        "created_at": now_iso(),
    })
}

fn format_next_lines(payload: &JsonValue, out: &mut Vec<String>) {
    if let Some(items) = payload.get("next_commands").and_then(JsonValue::as_array) {
        if !items.is_empty() {
            out.push("next:".into());
            for item in items {
                if let Some(s) = item.as_str() {
                    out.push(format!("  {s}"));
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
            "search: {}",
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
        for (name, row) in tools
            .iter()
            .filter(|(name, _)| *name != LEGACY_CODE_GRAPH_TOOL)
        {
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
    if let Some(pipeline) = payload.get("pipeline").and_then(JsonValue::as_array) {
        let joined = pipeline
            .iter()
            .filter_map(JsonValue::as_str)
            .collect::<Vec<_>>()
            .join(" -> ");
        if !joined.is_empty() {
            lines.push(format!("pipeline: {joined}"));
        }
    }
    format_next_lines(&payload, &mut lines);
    CommandOutcome::ok(lines.join("\n"))
}

fn run_doctor(target: &Path, json_output: bool) -> CommandOutcome {
    let mut payload = status_payload(target);
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("command".into(), json!("search doctor"));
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
                "search doctor: {}",
                payload
                    .get("summary")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
            ),
            format!("health: {health_str}"),
        ];
        if let Some(tools) = payload.get("tools").and_then(JsonValue::as_object) {
            for (name, row) in tools
                .iter()
                .filter(|(name, _)| *name != LEGACY_CODE_GRAPH_TOOL)
            {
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
        format_next_lines(&payload, &mut lines);
        lines.push(
            "note: search checks are advisory for workspace doctor; this command exits 1 on fail/incomplete/timeout"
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

fn run_sync_plan(target_raw: &Path, write: bool, json_output: bool) -> CommandOutcome {
    let target = resolve_target_dir(target_raw);
    let code_graph_bin = resolve_engine_bin(CODE_GRAPH_BIN_NAME, CODE_GRAPH_BIN_ENV, &[]).ok();
    let graph_cmd = code_graph_bin
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| CODE_GRAPH_BIN_NAME.to_string());
    let payload = json!({
        "target": target.display().to_string(),
        "station": "search",
        "kind": "sync",
        "title": "search sync plan",
        "created_at": now_iso(),
        "installed": {
            CODE_GRAPH_BIN_NAME: code_graph_bin.is_some(),
            LEGACY_CODE_GRAPH_TOOL: code_graph_bin.is_some(),
            "code-search-api": which_bin("code-search-api").is_some(),
            "code-search-mcp": which_bin("code-search-mcp").is_some(),
        },
        "compatibility": { "code-search-mcp": { "owner": "code-search-api/mcp" } },
        "commands": [
            [graph_cmd, "sync", target.display().to_string()],
            [graph_cmd, "doctor", "--json"],
            [graph_cmd, "stats", "--json"],
            ["code-search-api", "index"],
            ["code-search-api", "serve"],
        ],
        "manual_steps": [
            "Run `brigade code sync` in each repo that should contribute code-graph deltas.",
            "Start code-search-api only when you want local semantic search (optional).",
            "Configure MCP clients with CODE_SEARCH_API_URL after the API is listening.",
        ],
        "boundaries": BOUNDARIES,
        "next_commands": [
            "Review the commands below, then run them yourself.",
            "brigade search doctor",
            "brigade operator checkup --target .",
        ],
        "docs": {
            "code_graph": CODE_GRAPH_DOC,
            LEGACY_CODE_GRAPH_TOOL: LEGACY_CODE_GRAPH_DOC,
            "code_search": CODE_SEARCH_DOC,
        },
        "pipeline": [
            "brigade code sync",
            "code-search-api index/serve (optional)",
            "receipt code_graph_delta / context briefs",
        ],
    });

    let payload = if write {
        match write_station_plan(&target, "search", payload) {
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
        return CommandOutcome::ok(format!("wrote search sync plan: {path}"));
    }
    CommandOutcome::ok(render_plan_md("search sync plan", &payload))
}
