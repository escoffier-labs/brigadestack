//! `brigade search ...` — inspect and plan code graph + code-search station health.

use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand};
use serde_json::{Map, Value as JsonValue, json};

use crate::CommandOutcome;
use crate::commands::code::{
    CODE_GRAPH_BIN_ENV, CODE_GRAPH_BIN_NAME, CodeArgs, CodeCommand, PassthroughArgs,
    dispatch as dispatch_code,
};
use crate::commands::engine_bin::{is_executable, resolve_engine_bin};
use crate::commands::security_models::utc_now_iso_z;
use crate::commands::{expand_user, json_pretty, not_ported_subcommand};

const CODE_GRAPH_DOC: &str = "https://brigade.tools/code-graph";
const CODE_SEARCH_DOC: &str = "https://brigade.tools/code-search";
const CODE_GRAPH_DB_REL: &str = ".brigade/code-graph/graph.db";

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
                dispatch_code(&CodeArgs {
                    command: CodeCommand::Sync(PassthroughArgs {
                        args: pass.args.clone(),
                    }),
                })
            }
        }
        SearchCommand::Context(pass) => dispatch_code(&CodeArgs {
            command: CodeCommand::Context(PassthroughArgs {
                args: pass.args.clone(),
            }),
        }),
        SearchCommand::Impact(pass) => dispatch_code(&CodeArgs {
            command: CodeCommand::Impact(PassthroughArgs {
                args: pass.args.clone(),
            }),
        }),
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

pub(crate) fn run_command_with_timeout(
    program: &Path,
    args: &[&str],
    timeout_secs: u64,
) -> Result<(i32, Vec<u8>, Vec<u8>), std::io::Error> {
    let mut child = Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout_buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let stderr_buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let stdout_handle = child.stdout.take().map(|mut pipe| {
        let dst = std::sync::Arc::clone(&stdout_buf);
        std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            while let Ok(n) = pipe.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                if let Ok(mut guard) = dst.lock() {
                    guard.extend_from_slice(&chunk[..n]);
                }
            }
        })
    });
    let stderr_handle = child.stderr.take().map(|mut pipe| {
        let dst = std::sync::Arc::clone(&stderr_buf);
        std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            while let Ok(n) = pipe.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                if let Ok(mut guard) = dst.lock() {
                    guard.extend_from_slice(&chunk[..n]);
                }
            }
        })
    });
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let mut timed_out = false;
    let status = loop {
        match child.try_wait()? {
            Some(st) => break Some(st),
            None => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    };
    if timed_out {
        // Snapshot already-captured output without blocking on grandchildren holding pipes open.
        let stdout = stdout_buf.lock().map(|g| g.clone()).unwrap_or_default();
        let stderr = stderr_buf.lock().map(|g| g.clone()).unwrap_or_default();
        return Ok((124, stdout, stderr));
    }
    if let Some(h) = stdout_handle {
        let _ = h.join();
    }
    if let Some(h) = stderr_handle {
        let _ = h.join();
    }
    let stdout = stdout_buf.lock().map(|g| g.clone()).unwrap_or_default();
    let stderr = stderr_buf.lock().map(|g| g.clone()).unwrap_or_default();
    let code = status.and_then(|s| s.code()).unwrap_or(1);
    Ok((code, stdout, stderr))
}

pub(crate) fn run_json_probe(program: &Path, args: &[&str]) -> JsonValue {
    let mut cmd_vec = vec![program.display().to_string()];
    cmd_vec.extend(args.iter().map(|s| (*s).to_string()));
    match run_command_with_timeout(program, args, 30) {
        Ok((code, stdout, stderr)) => {
            let stdout_str = String::from_utf8_lossy(&stdout);
            let stderr_str = String::from_utf8_lossy(&stderr);
            let parsed = serde_json::from_str::<JsonValue>(stdout_str.trim())
                .ok()
                .filter(|v| v.is_object());
            let stdout_unparsed = if parsed.is_some() {
                JsonValue::Null
            } else {
                JsonValue::String(stdout_str.chars().take(500).collect())
            };
            json!({
                "command": cmd_vec,
                "exit_code": code,
                "stdout_json": parsed,
                "stdout_unparsed": stdout_unparsed,
                "stderr": stderr_str.chars().take(500).collect::<String>(),
            })
        }
        Err(err) => json!({
            "command": cmd_vec,
            "exit_code": 127,
            "stdout_json": JsonValue::Null,
            "stdout_unparsed": "",
            "stderr": err.to_string(),
        }),
    }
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
                let joined = arr
                    .iter()
                    .filter_map(JsonValue::as_str)
                    .collect::<Vec<_>>()
                    .join(" ");
                lines.push(joined);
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
        .unwrap_or_else(utc_now_iso_z);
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

fn probe_code_search_api() -> (&'static str, String, &'static str) {
    let url = std::env::var("CODE_SEARCH_API_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "http://127.0.0.1:8000".to_string());
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        (false, url.as_str())
    };
    let (authority, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/')),
        None => (rest, ""),
    };
    let default_port = if is_https { 443 } else { 80 };
    let host_port = if authority.starts_with('[') {
        if authority.contains("]:") {
            authority.to_string()
        } else {
            format!("{authority}:{default_port}")
        }
    } else if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:{default_port}")
    };
    let Ok(addrs) = host_port.to_socket_addrs() else {
        return (
            "warn",
            format!("code-search-api installed; could not resolve {url}"),
            "WARN",
        );
    };
    let timeout = Duration::from_millis(500);
    for addr in addrs {
        if let Ok(mut stream) = TcpStream::connect_timeout(&addr, timeout) {
            if is_https {
                return ("ok", format!("code-search-api reachable at {url}"), "OK");
            }
            let _ = stream.set_read_timeout(Some(timeout));
            let _ = stream.set_write_timeout(Some(timeout));
            let path = format!("{base_path}/api/health");
            let mut req =
                format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n");
            if addr.ip().is_loopback() {
                if let Ok(key) = std::env::var("CODE_SEARCH_API_KEY") {
                    if !key.trim().is_empty() && !key.contains('\r') && !key.contains('\n') {
                        req.push_str(&format!("X-API-Key: {}\r\n", key.trim()));
                    }
                }
            }
            req.push_str("\r\n");
            if stream.write_all(req.as_bytes()).is_ok() {
                let mut buf = [0u8; 512];
                if let Ok(n) = stream.read(&mut buf) {
                    let head = String::from_utf8_lossy(&buf[..n]);
                    let status_code = head
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .and_then(|c| c.parse::<u16>().ok());
                    if matches!(status_code, Some(200..=299)) {
                        return (
                            "ok",
                            format!("code-search-api healthy at {url}/api/health"),
                            "OK",
                        );
                    }
                    if let Some(code) = status_code {
                        return (
                            "warn",
                            format!("code-search-api at {url}/api/health returned HTTP {code}"),
                            "WARN",
                        );
                    }
                }
            }
        }
    }
    (
        "warn",
        format!("code-search-api installed; server not listening at {url}"),
        "WARN",
    )
}

fn status_payload(target_raw: &Path) -> JsonValue {
    let target = resolve_target_dir(target_raw);
    let code_graph_bin = resolve_engine_bin(CODE_GRAPH_BIN_NAME, CODE_GRAPH_BIN_ENV, &[]).ok();
    let api_bin = which_bin("code-search-api");
    let mcp_bin = which_bin("code-search-mcp");

    let db = target.join(CODE_GRAPH_DB_REL);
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
            let doctor_res = run_json_probe(bin, &["doctor", "--json"]);
            let (gh, gs) = if !db_present {
                (
                    "unwired".to_string(),
                    format!(
                        "{} installed; run `{} sync` to build {}",
                        bin.file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or(CODE_GRAPH_BIN_NAME),
                        bin.display(),
                        db.display()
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
            let (ah, asummary, doc_status) = probe_code_search_api();
            api_row.insert("health".into(), json!(ah));
            api_row.insert("summary".into(), json!(asummary));
            api_row.insert("doctor_status".into(), json!(doc_status));
            levels.push(ah.to_string());
            parts.push(format!("code-search-api={ah}"));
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
            let sync_cmd = code_graph_bin
                .as_ref()
                .map(|p| format!("{} sync", p.display()))
                .unwrap_or_else(|| "brigade code sync".to_string());
            next_commands = vec![
                "brigade search sync plan".to_string(),
                sync_cmd,
                "brigade search doctor".to_string(),
            ];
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
        "created_at": utc_now_iso_z(),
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
        "created_at": utc_now_iso_z(),
        "installed": {
            CODE_GRAPH_BIN_NAME: code_graph_bin.is_some(),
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
