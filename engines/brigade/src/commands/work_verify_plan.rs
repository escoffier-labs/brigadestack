//! `brigade work verify plan` — plan local verification without running commands.
//!
//! Mirrors `src/brigade/work_cmd/verification.py::verify_plan`,
//! `src/brigade/work_cmd/verify_ranking.py`, and
//! `src/brigade/work_cmd/verify_scoreability.py::_print_graph_impact`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use brigade_work::brief::collect_sessions;
use brigade_work::json::shlex_quote;
use brigade_work::workspace::Workspace;
use clap::Args;
use serde_json::{Map as JsonMap, Value as JsonValue, json};

use crate::CommandOutcome;
use crate::commands::engine_bin::resolve_engine_bin;
use crate::commands::work_verify::{
    collect_verify_receipts, resolve_existing_dir, verify_runs_root,
};
use crate::commands::work_verify_manifest::resolve_manifest;
use crate::commands::work_verify_run::{
    PlannedInput, run_git_bounded, verify_parse_argv, verify_parse_command,
};
use crate::commands::{expand_user, json_pretty};

const DEFAULT_AFFECTED_DEPTH: usize = 3;
const CANDIDATE_FILE_CAP: usize = 12;
const AFFECTED_TIMEOUT: Duration = Duration::from_secs(15);
const CODE_GRAPH_DB_REL: &str = ".brigade/code-graph/code-graph.db";
const ATTRIBUTION_NOTE: &str = "tests statically attributed through incoming call edges; a lower bound, \
not coverage. Absence here does not mean untested.";

#[derive(Debug, Args)]
pub struct WorkVerifyPlanArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Verification command. May be repeated.
    #[arg(long = "command", action = clap::ArgAction::Append)]
    pub command: Vec<String>,
    /// Registered verifier manifest id. Selects scoreable checks; mutually exclusive with --command.
    #[arg(long = "manifest", value_name = "ID")]
    pub manifest: Option<String>,
    /// Repo-relative changed file for code-graph affected-test ranking (repeatable).
    #[arg(long = "file", action = clap::ArgAction::Append)]
    pub file: Vec<String>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

fn shlex_join(args: &[String]) -> String {
    args.iter()
        .map(|s| shlex_quote(s))
        .collect::<Vec<_>>()
        .join(" ")
}

fn quote_test_path(path: &str) -> String {
    let adjusted = if path.starts_with('-') {
        format!("./{path}")
    } else {
        path.to_string()
    };
    let quoted = shlex_quote(&adjusted);
    if cfg!(windows) && quoted != adjusted {
        format!("\"{adjusted}\"")
    } else {
        quoted
    }
}

fn unique_paths(paths: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in paths {
        if raw.is_empty() || raw.contains('\0') {
            continue;
        }
        let normalized = if cfg!(windows) {
            raw.replace('\\', "/")
        } else {
            raw.clone()
        };
        if seen.insert(normalized.clone()) {
            out.push(normalized);
        }
    }
    out
}

fn unique_strings(value: Option<&JsonValue>) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let Some(val) = value else {
        return out;
    };
    let items: Vec<&JsonValue> = match val {
        JsonValue::String(_) => vec![val],
        JsonValue::Array(arr) => arr.iter().collect(),
        _ => return out,
    };
    for item in items {
        let text = match item {
            JsonValue::String(s) => s.trim().replace('\\', "/"),
            JsonValue::Null => continue,
            other => other.to_string().trim().replace('\\', "/"),
        };
        if !text.is_empty() && seen.insert(text.clone()) {
            out.push(text);
        }
    }
    out
}

fn degraded_ranking(reason: &str, changed_files: &[String]) -> JsonMap<String, JsonValue> {
    let mut map = JsonMap::new();
    map.insert("degraded".into(), JsonValue::Bool(true));
    map.insert(
        "degraded_reason".into(),
        JsonValue::String(reason.to_string()),
    );
    map.insert(
        "changed_files".into(),
        JsonValue::Array(
            unique_paths(changed_files)
                .into_iter()
                .map(JsonValue::String)
                .collect(),
        ),
    );
    map.insert("missing_files".into(), JsonValue::Array(Vec::new()));
    map.insert("depth".into(), json!(DEFAULT_AFFECTED_DEPTH));
    map.insert(
        "attribution".into(),
        JsonValue::String(ATTRIBUTION_NOTE.to_string()),
    );
    map.insert("candidates".into(), JsonValue::Array(Vec::new()));
    map.insert("suggested_command".into(), JsonValue::Null);
    map
}

fn collect_changed_files(target: &Path, explicit_files: &[String]) -> Vec<String> {
    if !explicit_files.is_empty() {
        return unique_paths(explicit_files);
    }
    let args: Vec<OsString> = [
        "status",
        "--porcelain=v1",
        "-z",
        "--untracked-files=all",
        "--no-renames",
    ]
    .iter()
    .map(OsString::from)
    .collect();
    let Some(out) = run_git_bounded(target, &args, Duration::from_secs(30)) else {
        return Vec::new();
    };
    if !out.status.success() || !out.stdout.ends_with(b"\0") {
        return Vec::new();
    }
    let slice = &out.stdout[..out.stdout.len() - 1];
    let mut paths = Vec::new();
    for entry in slice.split(|&b| b == 0) {
        if entry.len() < 4 || entry[2] != b' ' {
            return Vec::new();
        }
        paths.push(String::from_utf8_lossy(&entry[3..]).into_owned());
    }
    unique_paths(&paths)
}

fn resolve_code_graph_db(target: &Path) -> PathBuf {
    if let Ok(explicit) = std::env::var("BRIGADE_CODE_GRAPH_DB") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            let expanded = expand_user(Path::new(trimmed));
            return if expanded.is_absolute() {
                expanded
            } else {
                target.join(expanded)
            };
        }
    }
    target.join(CODE_GRAPH_DB_REL)
}

fn run_code_graph_affected(
    target: &Path,
    binary: &Path,
    db_path: &Path,
    files: &[String],
    depth: usize,
) -> Option<JsonMap<String, JsonValue>> {
    let mut cmd = Command::new(binary);
    cmd.arg("--db")
        .arg(db_path)
        .arg("affected")
        .arg("--depth")
        .arg(depth.to_string())
        .arg("--json")
        .arg("--");
    for f in files {
        cmd.arg(f);
    }
    cmd.current_dir(target)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().ok()?;
    let stdout_pipe = child.stdout.take()?;
    let stderr_pipe = child.stderr.take()?;
    let stdout_handle = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        let mut reader = stdout_pipe;
        let _ = reader.read_to_end(&mut buf);
        buf
    });
    let stderr_handle = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        let mut reader = stderr_pipe;
        let _ = reader.read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + AFFECTED_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return None;
            }
        }
    };
    let stdout_bytes = stdout_handle.join().ok()?;
    let _ = stderr_handle.join();
    if !status.success() {
        return None;
    }
    let parsed: JsonValue = serde_json::from_slice(&stdout_bytes).ok()?;
    parsed.as_object().cloned()
}

fn confidence_for_hops(min_hops: i64) -> (f64, &'static str, i64) {
    let hops = min_hops.max(0);
    let raw = (1.0 - 0.2 * (hops as f64)).max(0.1);
    let score = (raw * 1000.0).round() / 1000.0;
    let band = if hops <= 1 {
        "high"
    } else if hops <= 3 {
        "medium"
    } else {
        "low"
    };
    (score, band, hops)
}

fn config_has_ini_section(path: &Path, section: &str) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let header = format!("[{section}]");
    raw.lines().any(|line| line.trim() == header)
}

fn line_includes_pytest(item: &str) -> bool {
    let trimmed = item.trim().to_ascii_lowercase();
    if !trimmed.starts_with("pytest") {
        return false;
    }
    let rest = &trimmed["pytest".len()..];
    rest.is_empty()
        || rest.starts_with(|c: char| {
            c.is_whitespace() || matches!(c, '[' | '<' | '>' | '=' | '!' | '~' | ';' | '@')
        })
}

fn toml_value_includes_pytest(value: &toml::Value) -> bool {
    match value {
        toml::Value::Table(tbl) => tbl.keys().any(|k| k.eq_ignore_ascii_case("pytest")),
        toml::Value::Array(arr) => arr
            .iter()
            .filter_map(toml::Value::as_str)
            .any(line_includes_pytest),
        _ => false,
    }
}

fn has_pytest_evidence(target: &Path) -> bool {
    if ["pytest.ini", "conftest.py", "tests/conftest.py"]
        .iter()
        .any(|p| target.join(p).is_file())
    {
        return true;
    }
    if config_has_ini_section(&target.join("setup.cfg"), "tool:pytest")
        || config_has_ini_section(&target.join("tox.ini"), "pytest")
    {
        return true;
    }
    if let Ok(req) = fs::read_to_string(target.join("requirements-dev.txt")) {
        if req.lines().any(line_includes_pytest) {
            return true;
        }
    }
    let Ok(raw) = fs::read_to_string(target.join("pyproject.toml")) else {
        return false;
    };
    let Ok(parsed) = raw.parse::<toml::Table>() else {
        return false;
    };
    if let Some(toml::Value::Table(tool)) = parsed.get("tool") {
        if tool.contains_key("pytest") {
            return true;
        }
        if let Some(toml::Value::Table(poetry)) = tool.get("poetry") {
            if poetry
                .get("dependencies")
                .is_some_and(toml_value_includes_pytest)
                || poetry
                    .get("dev-dependencies")
                    .is_some_and(toml_value_includes_pytest)
            {
                return true;
            }
            if let Some(toml::Value::Table(groups)) = poetry.get("group") {
                for g in groups.values() {
                    if g.as_table()
                        .and_then(|t| t.get("dependencies"))
                        .is_some_and(toml_value_includes_pytest)
                    {
                        return true;
                    }
                }
            }
        }
        if let Some(toml::Value::Table(pdm)) = tool.get("pdm") {
            if let Some(toml::Value::Table(dev)) = pdm.get("dev-dependencies") {
                if dev.values().any(toml_value_includes_pytest) {
                    return true;
                }
            }
        }
    }
    if let Some(toml::Value::Table(project)) = parsed.get("project") {
        if project
            .get("dependencies")
            .is_some_and(toml_value_includes_pytest)
        {
            return true;
        }
        if let Some(toml::Value::Table(opt)) = project.get("optional-dependencies") {
            if opt.values().any(toml_value_includes_pytest) {
                return true;
            }
        }
    }
    if let Some(toml::Value::Table(dep_groups)) = parsed.get("dependency-groups") {
        if dep_groups.values().any(toml_value_includes_pytest) {
            return true;
        }
    }
    false
}

fn verification_command_prefix(target: &Path) -> Option<&'static str> {
    if has_pytest_evidence(target) {
        if target.join("src").is_dir() {
            Some("PYTHONPATH=src python3 -m pytest -q")
        } else {
            Some("python3 -m pytest -q")
        }
    } else {
        None
    }
}

fn candidate_command_prefix(target: &Path) -> Option<&'static str> {
    if let Some(prefix) = verification_command_prefix(target) {
        return Some(prefix);
    }
    if target.join("package.json").is_file() {
        return Some("npm test --");
    }
    None
}

fn rank_verification_candidates(
    target: &Path,
    explicit_files: &[String],
) -> JsonMap<String, JsonValue> {
    let changed = collect_changed_files(target, explicit_files);
    let Ok(binary) = resolve_engine_bin("brigade-code-graph", "BRIGADE_CODE_GRAPH_BIN", &[]) else {
        return degraded_ranking("code-graph binary not found", &changed);
    };
    let db_path = resolve_code_graph_db(target);
    if !db_path.is_file() {
        return degraded_ranking("code-graph index not found", &changed);
    }
    if changed.is_empty() {
        let mut map = JsonMap::new();
        map.insert("degraded".into(), JsonValue::Bool(false));
        map.insert("changed_files".into(), JsonValue::Array(Vec::new()));
        map.insert("missing_files".into(), JsonValue::Array(Vec::new()));
        map.insert("depth".into(), json!(DEFAULT_AFFECTED_DEPTH));
        map.insert(
            "attribution".into(),
            JsonValue::String(ATTRIBUTION_NOTE.to_string()),
        );
        map.insert("candidates".into(), JsonValue::Array(Vec::new()));
        map.insert("suggested_command".into(), JsonValue::Null);
        map.insert(
            "note".into(),
            JsonValue::String("no changed files to attribute".to_string()),
        );
        return map;
    }

    let Some(report) =
        run_code_graph_affected(target, &binary, &db_path, &changed, DEFAULT_AFFECTED_DEPTH)
    else {
        return degraded_ranking("code-graph affected returned no usable report", &changed);
    };

    let changed_files: Vec<String> = report
        .get("changed_files")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .map(|v| unique_paths(&v))
        .unwrap_or_default();
    let missing_files: Vec<String> = report
        .get("missing_files")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .map(|v| unique_paths(&v))
        .unwrap_or_default();
    let attribution = report
        .get("attribution")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(ATTRIBUTION_NOTE)
        .to_string();
    let depth = report
        .get("depth")
        .and_then(JsonValue::as_u64)
        .filter(|&d| d > 0)
        .map(|d| d as usize)
        .unwrap_or(DEFAULT_AFFECTED_DEPTH);

    let candidate_prefix = candidate_command_prefix(target);
    let combined_prefix = verification_command_prefix(target);

    #[derive(Clone)]
    struct RankedItem {
        score: f64,
        min_hops: i64,
        test_path: String,
        value: JsonValue,
    }

    let mut by_path: BTreeMap<String, RankedItem> = BTreeMap::new();
    if let Some(rows) = report.get("affected_tests").and_then(JsonValue::as_array) {
        for row in rows {
            let Some(obj) = row.as_object() else {
                continue;
            };
            let path = obj
                .get("file_path")
                .or_else(|| obj.get("path"))
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty() && !s.contains('\0'));
            let Some(path) = path else {
                continue;
            };
            let min_hops = obj.get("min_hops").and_then(JsonValue::as_i64).unwrap_or(0);
            let via = unique_strings(obj.get("via"));
            let (score, band, hops) = confidence_for_hops(min_hops);
            let command = match candidate_prefix {
                Some(prefix) => format!("{prefix} {}", quote_test_path(path)),
                None => path.to_string(),
            };
            let candidate = json!({
                "command": command,
                "test_path": path,
                "confidence": {
                    "score": score,
                    "band": band,
                    "min_hops": hops,
                },
                "evidence": {
                    "file_path": path,
                    "min_hops": hops,
                    "via": via,
                    "source": "code-graph.affected",
                },
            });
            let item = RankedItem {
                score,
                min_hops: hops,
                test_path: path.to_string(),
                value: candidate,
            };
            let replace = match by_path.get(path) {
                None => true,
                Some(existing) => {
                    (-item.score, item.min_hops, item.test_path.as_str())
                        < (
                            -existing.score,
                            existing.min_hops,
                            existing.test_path.as_str(),
                        )
                }
            };
            if replace {
                by_path.insert(path.to_string(), item);
            }
        }
    }

    let mut ranked: Vec<RankedItem> = by_path.into_values().collect();
    ranked.sort_by(|a, b| {
        (-a.score)
            .total_cmp(&(-b.score))
            .then_with(|| a.min_hops.cmp(&b.min_hops))
            .then_with(|| a.test_path.cmp(&b.test_path))
    });
    ranked.truncate(CANDIDATE_FILE_CAP);

    let suggested_command = if let Some(prefix) = combined_prefix {
        if ranked.is_empty() {
            None
        } else {
            let joined = ranked
                .iter()
                .map(|r| quote_test_path(&r.test_path))
                .collect::<Vec<_>>()
                .join(" ");
            Some(format!("{prefix} {joined}"))
        }
    } else {
        None
    };

    let mut map = JsonMap::new();
    map.insert("degraded".into(), JsonValue::Bool(false));
    map.insert(
        "changed_files".into(),
        JsonValue::Array(changed_files.into_iter().map(JsonValue::String).collect()),
    );
    map.insert(
        "missing_files".into(),
        JsonValue::Array(missing_files.into_iter().map(JsonValue::String).collect()),
    );
    map.insert("depth".into(), json!(depth));
    map.insert("attribution".into(), JsonValue::String(attribution));
    map.insert(
        "candidates".into(),
        JsonValue::Array(ranked.into_iter().map(|r| r.value).collect()),
    );
    map.insert(
        "suggested_command".into(),
        suggested_command
            .map(JsonValue::String)
            .unwrap_or(JsonValue::Null),
    );
    map.insert(
        "truncated".into(),
        JsonValue::Bool(
            report
                .get("truncated")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
        ),
    );
    map
}

fn verify_run_suggestion(
    target: &Path,
    commands: Option<&[String]>,
    manifest_id: Option<&str>,
) -> String {
    let mut argv = vec![
        "brigade".to_string(),
        "work".to_string(),
        "verify".to_string(),
        "run".to_string(),
        format!("--target={}", target.display()),
    ];
    if let Some(id) = manifest_id {
        argv.push(format!("--manifest={id}"));
    } else if let Some(cmds) = commands.filter(|c| !c.is_empty()) {
        for cmd in cmds {
            argv.push(format!("--command={cmd}"));
        }
    } else {
        argv.push("--command=<focused test command>".to_string());
    }
    shlex_join(&argv)
}

fn verify_receipt_reference(receipt: Option<&JsonMap<String, JsonValue>>) -> JsonValue {
    let Some(r) = receipt else {
        return JsonValue::Null;
    };
    let command_count = r
        .get("commands")
        .and_then(JsonValue::as_array)
        .map_or(0, Vec::len);
    json!({
        "run_id": r.get("run_id").cloned().unwrap_or(JsonValue::Null),
        "status": r.get("status").cloned().unwrap_or(JsonValue::Null),
        "started_at": r.get("started_at").cloned().unwrap_or(JsonValue::Null),
        "completed_at": r.get("completed_at").cloned().unwrap_or(JsonValue::Null),
        "path": r.get("path").cloned().unwrap_or(JsonValue::Null),
        "command_count": command_count,
    })
}

fn build_plan_evidence(target: &Path) -> JsonValue {
    let mut session_info = JsonValue::Null;
    let mut task = JsonValue::Null;
    let mut task_acceptance = JsonValue::Array(Vec::new());
    if let Ok(ws) = Workspace::open(target) {
        let (sessions, _) = collect_sessions(&ws);
        if let Some((session_path, payload)) = sessions.first() {
            if let Ok(parsed) = serde_json::from_str::<JsonValue>(&payload.to_pretty()) {
                if let Some(obj) = parsed.as_object() {
                    let id = obj
                        .get("id")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| {
                            session_path
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_default()
                        });
                    session_info = json!({
                        "id": id,
                        "status": obj.get("status").cloned().unwrap_or(JsonValue::Null),
                        "title": obj.get("title").cloned().unwrap_or(JsonValue::Null),
                        "started_at": obj.get("started_at").cloned().unwrap_or(JsonValue::Null),
                        "ended_at": obj.get("ended_at").cloned().unwrap_or(JsonValue::Null),
                        "path": session_path.display().to_string(),
                    });
                    if let Some(task_obj) = obj.get("task").and_then(JsonValue::as_object) {
                        task = JsonValue::Object(task_obj.clone());
                        if let Some(acc) = task_obj.get("acceptance").and_then(JsonValue::as_array)
                        {
                            task_acceptance = JsonValue::Array(acc.clone());
                        }
                    }
                }
            }
        }
    }
    let latest_verify = collect_verify_receipts(target)
        .ok()
        .and_then(|mut list| (!list.is_empty()).then(|| list.remove(0)));
    json!({
        "target": target.display().to_string(),
        "session": session_info,
        "task": task,
        "task_acceptance": task_acceptance,
        "latest_verify": verify_receipt_reference(latest_verify.as_ref()),
        "scanner_sweep": {
            "latest": JsonValue::Null,
            "issue_count": 0,
            "top_issue": JsonValue::Null,
            "due_count": 0,
        },
        "code_review": {
            "latest_run": JsonValue::Null,
            "latest_unclosed_run": JsonValue::Null,
            "unresolved_finding_count": 0,
            "top_unresolved_finding": JsonValue::Null,
        },
        "handoff_drafts": {
            "counts": {},
            "issue_count": 0,
            "top_issue": JsonValue::Null,
            "latest_ingest_run": JsonValue::Null,
        },
    })
}

fn format_graph_impact_lines(ranking: &JsonMap<String, JsonValue>) -> Vec<String> {
    let mut lines = Vec::new();
    if ranking.get("degraded").and_then(JsonValue::as_bool) == Some(true) {
        let reason = ranking
            .get("degraded_reason")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("code-graph unavailable");
        lines.push(format!("graph_impact: degraded ({reason})"));
        return lines;
    }
    let candidates = ranking
        .get("candidates")
        .and_then(JsonValue::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let changed = ranking
        .get("changed_files")
        .and_then(JsonValue::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    lines.push(format!(
        "graph_impact: {} candidate(s) from {} changed file(s)",
        candidates.len(),
        changed.len()
    ));
    for item in candidates {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let conf = obj.get("confidence").and_then(JsonValue::as_object);
        let band = conf
            .and_then(|c| c.get("band"))
            .and_then(JsonValue::as_str)
            .unwrap_or("unknown");
        let score = conf
            .and_then(|c| c.get("score"))
            .map(|v| v.to_string())
            .unwrap_or_else(|| "None".to_string());
        let hops = conf
            .and_then(|c| c.get("min_hops"))
            .map(|v| v.to_string())
            .unwrap_or_else(|| "None".to_string());
        let via: Vec<&str> = obj
            .get("evidence")
            .and_then(JsonValue::as_object)
            .and_then(|e| e.get("via"))
            .and_then(JsonValue::as_array)
            .map(|arr| arr.iter().filter_map(JsonValue::as_str).take(3).collect())
            .unwrap_or_default();
        let via_text = if via.is_empty() {
            "-".to_string()
        } else {
            via.join(",")
        };
        let cmd = obj
            .get("command")
            .and_then(JsonValue::as_str)
            .unwrap_or("None");
        lines.push(format!(
            "- [{band} score={score} hops={hops} via={via_text}] {cmd}"
        ));
    }
    if !candidates.is_empty() {
        if let Some(note) = ranking
            .get("attribution")
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            lines.push(format!("graph_impact_note: {note}"));
        }
    }
    lines
}

pub(super) fn run_plan(args: &WorkVerifyPlanArgs) -> CommandOutcome {
    if args.manifest.is_some() && !args.command.is_empty() {
        return CommandOutcome::err(2, "error: --manifest and --command are mutually exclusive");
    }
    let resolved = match resolve_existing_dir(&args.target) {
        Ok(dir) => dir,
        Err(bad) => {
            return CommandOutcome::err(
                2,
                format!("error: --target is not a directory: {}", bad.display()),
            );
        }
    };

    let ranking = rank_verification_candidates(&resolved, &args.file);
    let ranked_candidates = ranking
        .get("candidates")
        .cloned()
        .unwrap_or_else(|| JsonValue::Array(Vec::new()));
    let runs_root = verify_runs_root(&resolved);
    let evidence = build_plan_evidence(&resolved);

    let mut payload = JsonMap::new();
    let mut blockers: Vec<String> = Vec::new();
    let mut display_commands: Vec<String> = Vec::new();

    if let Some(manifest_id) = args.manifest.as_deref() {
        match resolve_manifest(&resolved, manifest_id) {
            Err(err) => {
                blockers.push(err);
                let suggested = verify_run_suggestion(&resolved, None, Some(manifest_id));
                payload.insert(
                    "target".into(),
                    JsonValue::String(resolved.display().to_string()),
                );
                payload.insert(
                    "verify_runs_root".into(),
                    JsonValue::String(runs_root.display().to_string()),
                );
                payload.insert("commands".into(), JsonValue::Array(Vec::new()));
                payload.insert(
                    "blockers".into(),
                    JsonValue::Array(blockers.iter().cloned().map(JsonValue::String).collect()),
                );
                payload.insert("evidence".into(), evidence);
                payload.insert("graph_impact".into(), JsonValue::Object(ranking.clone()));
                payload.insert("ranked_candidates".into(), ranked_candidates);
                payload.insert("suggested_command".into(), JsonValue::String(suggested));
                payload.insert(
                    "suggested_command_shell".into(),
                    JsonValue::String("posix".into()),
                );
            }
            Ok(manifest) => {
                let planned = manifest.planned_commands();
                if planned.is_empty() {
                    blockers.push(
                        "Choose a focused test selector with --command or pass --manifest."
                            .to_string(),
                    );
                }
                for item in &planned {
                    match item {
                        PlannedInput::StringCommand(cmd) => {
                            display_commands.push(cmd.clone());
                            if let Err((_, err)) = verify_parse_command(cmd, &resolved) {
                                blockers.push(format!("{cmd}: {err}"));
                            }
                        }
                        PlannedInput::Argv(argv) => {
                            let disp = shlex_join(argv);
                            display_commands.push(disp.clone());
                            if let Err((_, err)) = verify_parse_argv(argv, &resolved) {
                                blockers.push(format!("{disp}: {err}"));
                            }
                        }
                    }
                }
                let suggested = verify_run_suggestion(&resolved, None, Some(&manifest.manifest_id));
                payload.insert(
                    "target".into(),
                    JsonValue::String(resolved.display().to_string()),
                );
                payload.insert(
                    "verify_runs_root".into(),
                    JsonValue::String(runs_root.display().to_string()),
                );
                payload.insert(
                    "commands".into(),
                    JsonValue::Array(
                        display_commands
                            .iter()
                            .cloned()
                            .map(JsonValue::String)
                            .collect(),
                    ),
                );
                payload.insert("evidence".into(), evidence);
                payload.insert("graph_impact".into(), JsonValue::Object(ranking.clone()));
                payload.insert("ranked_candidates".into(), ranked_candidates);
                payload.insert("suggested_command".into(), JsonValue::String(suggested));
                payload.insert(
                    "suggested_command_shell".into(),
                    JsonValue::String("posix".into()),
                );
                payload.insert(
                    "manifest_id".into(),
                    JsonValue::String(manifest.manifest_id.clone()),
                );
                payload.insert("scoreable".into(), JsonValue::Bool(true));
                payload.insert(
                    "consequential".into(),
                    JsonValue::Bool(manifest.consequential),
                );
                payload.insert(
                    "blockers".into(),
                    JsonValue::Array(blockers.iter().cloned().map(JsonValue::String).collect()),
                );
            }
        }
    } else {
        let mut from_ranking = false;
        let explicit_commands = !args.command.is_empty();
        if explicit_commands {
            display_commands = args.command.clone();
        } else if let Some(ranked) = ranking
            .get("suggested_command")
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            from_ranking = true;
            display_commands = vec![ranked.to_string()];
        }
        if display_commands.is_empty() {
            blockers.push(
                "Choose a focused test selector with --command or pass --manifest.".to_string(),
            );
        }
        for cmd in &display_commands {
            if let Err((_, err)) = verify_parse_command(cmd, &resolved) {
                blockers.push(format!("{cmd}: {err}"));
            }
        }
        let suggested = verify_run_suggestion(&resolved, Some(&display_commands), None);
        payload.insert(
            "target".into(),
            JsonValue::String(resolved.display().to_string()),
        );
        payload.insert(
            "verify_runs_root".into(),
            JsonValue::String(runs_root.display().to_string()),
        );
        payload.insert(
            "commands".into(),
            JsonValue::Array(
                display_commands
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        payload.insert(
            "blockers".into(),
            JsonValue::Array(blockers.iter().cloned().map(JsonValue::String).collect()),
        );
        payload.insert("evidence".into(), evidence);
        payload.insert("graph_impact".into(), JsonValue::Object(ranking.clone()));
        payload.insert("ranked_candidates".into(), ranked_candidates);
        payload.insert("suggested_command".into(), JsonValue::String(suggested));
        payload.insert(
            "suggested_command_shell".into(),
            JsonValue::String("posix".into()),
        );
        if from_ranking {
            payload.insert("suggested_from_graph_impact".into(), JsonValue::Bool(true));
        } else if explicit_commands {
            payload.insert("scoreable".into(), JsonValue::Bool(false));
        }
    }

    let exit_code = if blockers.is_empty() { 0 } else { 1 };
    if args.json {
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(&JsonValue::Object(payload))),
            stderr: None,
        };
    }

    let mut lines = vec![
        format!("work verify plan: {}", resolved.display()),
        format!("verify_runs_root: {}", runs_root.display()),
        format!("commands: {}", display_commands.len()),
    ];
    for cmd in &display_commands {
        lines.push(format!("- {cmd}"));
    }
    lines.extend(format_graph_impact_lines(&ranking));
    if !blockers.is_empty() {
        lines.push("blockers:".to_string());
        for blocker in &blockers {
            lines.push(format!("  - {blocker}"));
        }
    }
    if let Some(suggested) = payload.get("suggested_command").and_then(JsonValue::as_str) {
        lines.push(format!("run (POSIX shell): {suggested}"));
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}
