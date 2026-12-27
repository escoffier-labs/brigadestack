//! Additional doctor check families: security station, receipts, MCP catalog,
//! handoff sources, Hermes adapter, OpenClaw operator checks, Codex instruction chain,
//! instruction budgets, legacy config keys, and host-global operator checks.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use brigade_memory::fsio::{expand_user, resolve};
use serde_json::Value;

use crate::commands::receipts;
use crate::commands::security::security_health_payload;
use crate::hooks::doctor::{DoctorCheck, DoctorStatus};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Ok,
    Info,
    Warn,
    Manual,
    Fail,
}

impl CheckStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Manual => "MANUAL",
            Self::Fail => "FAIL",
        }
    }
}

impl From<DoctorStatus> for CheckStatus {
    fn from(status: DoctorStatus) -> Self {
        match status {
            DoctorStatus::Ok => Self::Ok,
            DoctorStatus::Info => Self::Info,
            DoctorStatus::Warn => Self::Warn,
            DoctorStatus::Fail => Self::Fail,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckScope {
    Target,
    Operator,
}

impl CheckScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Target => "target",
            Self::Operator => "operator",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedCheck {
    pub status: CheckStatus,
    pub name: String,
    pub detail: String,
    pub scope: CheckScope,
}

impl ScopedCheck {
    pub fn target(status: CheckStatus, name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            status,
            name: name.into(),
            detail: detail.into(),
            scope: CheckScope::Target,
        }
    }

    pub fn operator(
        status: CheckStatus,
        name: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            status,
            name: name.into(),
            detail: detail.into(),
            scope: CheckScope::Operator,
        }
    }

    pub fn from_doctor(check: DoctorCheck) -> Self {
        Self {
            status: check.status.into(),
            name: check.name,
            detail: check.detail,
            scope: CheckScope::Target,
        }
    }
}

fn sanitize_detail(input: &str) -> String {
    input
        .chars()
        .map(|c| {
            if c == '`' {
                '\''
            } else if c.is_control() {
                ' '
            } else {
                c
            }
        })
        .collect()
}

/// Security station checks (`security_station_checks` in `src/brigade/doctor.py`).
pub fn security_station_checks(target: &Path) -> Vec<ScopedCheck> {
    let health = security_health_payload(target);
    let mut results = vec![ScopedCheck::target(
        CheckStatus::Ok,
        "security: built-in scanner",
        "available",
    )];

    let cfg = &health["config"];
    let cfg_path = cfg["path"].as_str().unwrap_or(".brigade/security.toml");
    let cfg_present = cfg["present"].as_bool().unwrap_or(false);
    let cfg_valid = cfg["valid"].as_bool().unwrap_or(true);

    if cfg_present {
        if !cfg_valid {
            // Strip backticks from parser errors so untrusted workspace config
            // content cannot be promoted into agent remediation commands.
            let sanitized_err = cfg["error"]
                .as_str()
                .unwrap_or("invalid config")
                .replace('`', "'");
            results.push(ScopedCheck::target(
                CheckStatus::Fail,
                "security: config",
                format!("invalid {cfg_path}: {sanitized_err}"),
            ));
        } else {
            let policy = cfg["policy"].as_str().unwrap_or("personal");
            results.push(ScopedCheck::target(
                CheckStatus::Ok,
                "security: config",
                format!("{cfg_path} (policy={policy})"),
            ));
            let enrichment = &health["enrichment"];
            if enrichment["configured"].as_bool().unwrap_or(false) {
                results.push(ScopedCheck::target(
                    CheckStatus::Ok,
                    "security: enrichment",
                    format!(
                        "{} ({})",
                        enrichment["provider"].as_str().unwrap_or("local"),
                        enrichment["status"].as_str().unwrap_or("ready")
                    ),
                ));
            } else {
                results.push(ScopedCheck::target(
                    CheckStatus::Warn,
                    "security: enrichment",
                    enrichment["status"].as_str().unwrap_or("not configured"),
                ));
            }
        }
    } else {
        results.push(ScopedCheck::target(
            CheckStatus::Warn,
            "security: config",
            format!("missing at {cfg_path}; run `brigade security init --target .`"),
        ));
    }

    if cfg_valid {
        let sup = &health["suppressions"];
        if let Some(err) = sup.get("error").and_then(Value::as_str) {
            results.push(ScopedCheck::target(
                CheckStatus::Fail,
                "security: suppressions",
                format!("invalid: {}", sanitize_detail(err)),
            ));
        } else {
            let count = sup["suppression_count"].as_u64().unwrap_or(0);
            let stale: Vec<String> = sup["stale"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(sanitize_detail)
                        .collect()
                })
                .unwrap_or_default();
            let missing_reasons: Vec<String> = sup["missing_reasons"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(sanitize_detail)
                        .collect()
                })
                .unwrap_or_default();
            if !stale.is_empty() {
                let preview = stale.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
                results.push(ScopedCheck::target(
                    CheckStatus::Warn,
                    "security: stale suppressions",
                    format!(
                        "{} no longer match current findings: {preview}",
                        stale.len()
                    ),
                ));
            }
            if !missing_reasons.is_empty() {
                let preview = missing_reasons
                    .iter()
                    .take(5)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                results.push(ScopedCheck::target(
                    CheckStatus::Warn,
                    "security: suppression reasons",
                    format!("{} missing reason: {preview}", missing_reasons.len()),
                ));
            }
            if stale.is_empty() && missing_reasons.is_empty() {
                results.push(ScopedCheck::target(
                    CheckStatus::Ok,
                    "security: suppressions",
                    format!("{count} configured"),
                ));
            }
        }
    }

    let bundle = &health["evidence_bundle"];
    let bundle_path = bundle["path"]
        .as_str()
        .unwrap_or(".brigade/security/latest");
    if bundle["ready"].as_bool().unwrap_or(false) {
        results.push(ScopedCheck::target(
            CheckStatus::Ok,
            "security: evidence bundle",
            format!(
                "{bundle_path} (generated_at={}, findings={})",
                bundle["generated_at"].as_str().unwrap_or("unknown"),
                bundle["finding_count"].as_u64().unwrap_or(0),
            ),
        ));
    } else {
        let safe_reason = sanitize_detail(bundle["reason"].as_str().unwrap_or("missing"));
        let safe_bundle_path = sanitize_detail(bundle_path);
        results.push(ScopedCheck::target(
            CheckStatus::Warn,
            "security: evidence bundle",
            format!(
                "{safe_reason} at {safe_bundle_path}; run `brigade security scan --output-dir {safe_bundle_path}`"
            ),
        ));
    }

    let ignored = health["evidence_ignored"].as_str().unwrap_or("unknown");
    let ignored_status = if matches!(ignored, "yes" | "outside-target") {
        CheckStatus::Ok
    } else {
        CheckStatus::Warn
    };
    results.push(ScopedCheck::target(
        ignored_status,
        "security: evidence ignored",
        ignored,
    ));

    results
}

/// Receipt digest chain verification (`_check_receipts` in `src/brigade/doctor.py`).
pub fn receipts_check(target: &Path) -> ScopedCheck {
    let report = receipts::verify_payload(target);
    let summary = &report.summary;
    let status = if summary.mismatch > 0 || summary.missing > 0 {
        CheckStatus::Warn
    } else {
        CheckStatus::Ok
    };
    ScopedCheck::target(
        status,
        "receipts: verify",
        format!(
            "checked={} ok={} mismatch={} missing={} legacy={}",
            summary.total, summary.ok, summary.mismatch, summary.missing, summary.legacy
        ),
    )
}

/// MCP canonical catalog checks (`mcp_station_checks` in `src/brigade/doctor.py`).
pub fn mcp_station_checks(target: &Path) -> Vec<ScopedCheck> {
    let path = target.join(".brigade").join("mcp.json");
    if !path.exists() {
        return vec![ScopedCheck::target(
            CheckStatus::Info,
            "mcp: catalog",
            "no .brigade/mcp.json (run `brigade mcp init` to start)",
        )];
    }
    let safe_path = sanitize_detail(&path.display().to_string());
    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            return vec![ScopedCheck::target(
                CheckStatus::Fail,
                "mcp: catalog",
                format!(
                    "unable to read {safe_path}: {}",
                    sanitize_detail(&e.to_string())
                ),
            )];
        }
    };
    let val: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            return vec![ScopedCheck::target(
                CheckStatus::Fail,
                "mcp: catalog",
                format!(
                    "invalid JSON in {safe_path}: {}",
                    sanitize_detail(&e.to_string())
                ),
            )];
        }
    };
    let Some(obj) = val.as_object() else {
        return vec![ScopedCheck::target(
            CheckStatus::Fail,
            "mcp: catalog",
            format!("{safe_path} must contain a JSON object"),
        )];
    };
    let servers = obj
        .get("mcpServers")
        .or_else(|| obj.get("servers"))
        .and_then(Value::as_object);
    let Some(servers) = servers else {
        return vec![ScopedCheck::target(
            CheckStatus::Fail,
            "mcp: catalog",
            format!("{safe_path} missing servers or mcpServers object"),
        )];
    };
    vec![ScopedCheck::target(
        CheckStatus::Ok,
        "mcp: catalog",
        format!("{safe_path} ({} server(s))", servers.len()),
    )]
}

/// Handoff sources manifest check.
pub fn handoff_source_checks(target: &Path) -> Vec<ScopedCheck> {
    let path = target.join(".brigade").join("handoff-sources.json");
    if !path.exists() {
        return Vec::new();
    }
    let safe_path = sanitize_detail(&path.display().to_string());
    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            return vec![ScopedCheck::target(
                CheckStatus::Fail,
                "handoff: sources",
                format!(
                    "unable to read {safe_path}: {}",
                    sanitize_detail(&e.to_string())
                ),
            )];
        }
    };
    let val: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            return vec![ScopedCheck::target(
                CheckStatus::Fail,
                "handoff: sources",
                format!(
                    "invalid JSON in {safe_path}: {}",
                    sanitize_detail(&e.to_string())
                ),
            )];
        }
    };
    let Some(sources) = val
        .as_object()
        .and_then(|o| o.get("sources"))
        .and_then(Value::as_array)
    else {
        return vec![ScopedCheck::target(
            CheckStatus::Fail,
            "handoff: sources",
            format!("{safe_path} must be a JSON object with a sources array"),
        )];
    };
    vec![ScopedCheck::target(
        CheckStatus::Ok,
        "handoff: sources",
        format!("{safe_path} ({} source(s))", sources.len()),
    )]
}

/// Hermes adapter fragment and inbox contract checks (`_check_hermes` in `src/brigade/doctor.py`).
pub fn hermes_checks(target: &Path) -> Vec<ScopedCheck> {
    let inbox_rel = ".hermes/memory-handoffs";
    let processed_rel = ".hermes/memory-handoffs/processed";
    let fragments_dir = target.join(".brigade").join("hermes");
    let expected_files = [
        "workspace.harness.json",
        "memory-handoff.harness.json",
        "model-lanes.harness.json",
        "README.md",
    ];
    let mut results = Vec::new();
    for name in expected_files {
        let path = fragments_dir.join(name);
        if path.is_file() {
            results.push(ScopedCheck::target(
                CheckStatus::Ok,
                format!("hermes: {name}"),
                path.display().to_string(),
            ));
        } else {
            results.push(ScopedCheck::target(
                CheckStatus::Warn,
                format!("hermes: {name}"),
                format!(
                    "missing at {}; run `brigade harness fragments --harness hermes --out .brigade/hermes`",
                    path.display()
                ),
            ));
        }
    }

    let ws_path = fragments_dir.join("workspace.harness.json");
    if ws_path.is_file() {
        match fs::read_to_string(&ws_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        {
            Some(Value::Object(obj)) => {
                let inbox = obj
                    .get("workspace")
                    .and_then(|w| w.get("handoff_inbox"))
                    .and_then(Value::as_str);
                if inbox == Some(inbox_rel) {
                    results.push(ScopedCheck::target(
                        CheckStatus::Ok,
                        "hermes: workspace handoff inbox",
                        inbox_rel,
                    ));
                } else {
                    results.push(ScopedCheck::target(
                        CheckStatus::Fail,
                        "hermes: workspace handoff inbox",
                        format!("expected {inbox_rel}, found {inbox:?}"),
                    ));
                }
            }
            _ => {
                results.push(ScopedCheck::target(
                    CheckStatus::Fail,
                    "hermes: workspace.harness.json",
                    "invalid JSON object",
                ));
            }
        }
    }

    let handoff_path = fragments_dir.join("memory-handoff.harness.json");
    if handoff_path.is_file() {
        match fs::read_to_string(&handoff_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        {
            Some(Value::Object(obj)) => {
                let mh = obj.get("memory_handoff");
                let inbox = mh.and_then(|m| m.get("inbox_dir")).and_then(Value::as_str);
                let proc_dir = mh
                    .and_then(|m| m.get("processed_dir"))
                    .and_then(Value::as_str);
                if inbox == Some(inbox_rel) {
                    results.push(ScopedCheck::target(
                        CheckStatus::Ok,
                        "hermes: memory handoff inbox",
                        inbox_rel,
                    ));
                } else {
                    results.push(ScopedCheck::target(
                        CheckStatus::Fail,
                        "hermes: memory handoff inbox",
                        format!("expected {inbox_rel}, found {inbox:?}"),
                    ));
                }
                if proc_dir == Some(processed_rel) {
                    results.push(ScopedCheck::target(
                        CheckStatus::Ok,
                        "hermes: processed handoff inbox",
                        processed_rel,
                    ));
                } else {
                    results.push(ScopedCheck::target(
                        CheckStatus::Fail,
                        "hermes: processed handoff inbox",
                        format!("expected {processed_rel}, found {proc_dir:?}"),
                    ));
                }
            }
            _ => {
                results.push(ScopedCheck::target(
                    CheckStatus::Fail,
                    "hermes: memory-handoff.harness.json",
                    "invalid JSON object",
                ));
            }
        }
    }

    let inbox_path = target.join(inbox_rel);
    let ignored =
        match crate::commands::security_models::check_git_ignored(target, &inbox_path).as_str() {
            "yes" => true,
            "no" => false,
            _ => {
                let gitignore_path = target.join(".gitignore");
                let mut state = false;
                if let Ok(raw) = fs::read_to_string(&gitignore_path) {
                    for line in raw.lines() {
                        let trimmed = line.trim();
                        if trimmed.is_empty() || trimmed.starts_with('#') {
                            continue;
                        }
                        let (negated, pat) = match trimmed.strip_prefix('!') {
                            Some(rest) => (true, rest.trim()),
                            None => (false, trimmed),
                        };
                        let norm = pat.trim_start_matches('/').trim_end_matches('/');
                        if norm == inbox_rel.trim_end_matches('/')
                            || norm == ".hermes/memory-handoffs"
                            || norm == ".hermes"
                            || norm == ".hermes/*"
                        {
                            state = !negated;
                        }
                    }
                }
                state
            }
        };
    results.push(ScopedCheck::target(
        if ignored {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        "hermes: handoff inbox ignored",
        if ignored {
            format!("{inbox_rel} is gitignored")
        } else {
            format!("{inbox_rel} is not listed in .gitignore")
        },
    ));

    results
}

/// OpenClaw host-global checks (`_check_openclaw` in `src/brigade/doctor.py`), scoped as operator.
pub fn openclaw_operator_checks() -> Vec<ScopedCheck> {
    let config_path = expand_user(Path::new("~/.openclaw/openclaw.json"));
    let safe_cfg = sanitize_detail(&config_path.display().to_string());
    if !config_path.is_file() {
        return vec![ScopedCheck::operator(
            CheckStatus::Manual,
            "openclaw: config",
            format!("not found at {safe_cfg}"),
        )];
    }
    let raw = match fs::read_to_string(&config_path) {
        Ok(s) => s,
        Err(e) => {
            return vec![ScopedCheck::operator(
                CheckStatus::Fail,
                "openclaw: config",
                format!("unreadable {safe_cfg}: {}", sanitize_detail(&e.to_string())),
            )];
        }
    };
    let val: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            return vec![ScopedCheck::operator(
                CheckStatus::Fail,
                "openclaw: config",
                format!(
                    "invalid JSON in {safe_cfg}: {}",
                    sanitize_detail(&e.to_string())
                ),
            )];
        }
    };
    let mut results = vec![ScopedCheck::operator(
        CheckStatus::Ok,
        "openclaw: config",
        safe_cfg,
    )];
    let plugins_count = val
        .get("plugins")
        .and_then(|p| p.get("entries"))
        .and_then(Value::as_object)
        .map_or(0, |m| m.len());
    results.push(ScopedCheck::operator(
        if plugins_count == 0 {
            CheckStatus::Warn
        } else {
            CheckStatus::Ok
        },
        "openclaw: plugins",
        format!("{plugins_count} plugin entry(ies) configured"),
    ));
    let primary_model = val
        .get("agents")
        .and_then(|a| a.get("defaults"))
        .and_then(|d| d.get("model"))
        .and_then(|m| m.get("primary"))
        .and_then(Value::as_str)
        .unwrap_or("(unset)");
    results.push(ScopedCheck::operator(
        if primary_model == "(unset)" {
            CheckStatus::Warn
        } else {
            CheckStatus::Ok
        },
        "openclaw: primary model",
        primary_model,
    ));
    results
}

/// Codex instruction chain check (`src/brigade/doctor_instruction_chain.py`).
pub fn codex_instruction_chain_checks(target: &Path, cwd: Option<&Path>) -> Vec<ScopedCheck> {
    const CODEX_CAP_BYTES: usize = 32_768;
    let explicit_cwd = cwd.is_some();
    if let Some(raw_cwd) = cwd {
        if raw_cwd
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return vec![ScopedCheck::target(
                CheckStatus::Manual,
                "instruction-chain: codex",
                "not evaluated (cwd_parent_component_not_evaluated). Pass --cwd without '..' components.",
            )];
        }
    }
    let effective_cwd = cwd
        .map(|p| resolve(&expand_user(p)))
        .unwrap_or_else(|| target.to_path_buf());
    let mut chain_files: Vec<(PathBuf, usize)> = Vec::new();

    // Only inspect user-global ~/.codex when an explicit --cwd was provided (matching Python).
    if explicit_cwd {
        let codex_home = expand_user(Path::new("~/.codex"));
        for name in ["AGENTS.override.md", "AGENTS.md"] {
            let p = codex_home.join(name);
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if !meta.file_type().is_symlink() && meta.is_file() {
                    chain_files.push((p, meta.len() as usize));
                }
                break;
            }
        }
    }

    // Walk from target down to effective_cwd (inclusive) if effective_cwd is under target.
    let (dirs, cwd_label) = if effective_cwd.starts_with(target) {
        let mut collected = Vec::new();
        let mut cur = effective_cwd.as_path();
        loop {
            collected.push(cur.to_path_buf());
            if cur == target {
                break;
            }
            let Some(parent) = cur.parent() else {
                break;
            };
            cur = parent;
        }
        collected.reverse();
        let label = if explicit_cwd {
            sanitize_detail(&effective_cwd.display().to_string())
        } else {
            "target".to_string()
        };
        (collected, label)
    } else {
        (
            vec![target.to_path_buf()],
            "explicit (outside target)".to_string(),
        )
    };

    for dir in dirs {
        for name in ["AGENTS.override.md", "AGENTS.md"] {
            let p = dir.join(name);
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if !meta.file_type().is_symlink() && meta.is_file() {
                    chain_files.push((p, meta.len() as usize));
                }
                break;
            }
        }
    }

    let total_bytes: usize = chain_files.iter().map(|(_, sz)| *sz).sum();
    let status = if total_bytes > CODEX_CAP_BYTES {
        CheckStatus::Warn
    } else {
        CheckStatus::Ok
    };
    let detail = format!(
        "{} file(s), {total_bytes}/{CODEX_CAP_BYTES} bytes from cwd={cwd_label}",
        chain_files.len(),
    );
    vec![ScopedCheck::target(
        status,
        "instruction-chain: codex",
        detail,
    )]
}

/// Workspace instruction file byte budgets (`src/brigade/doctor_instruction_budget.py`).
pub fn instruction_budget_checks(target: &Path) -> Vec<ScopedCheck> {
    const WARN_BYTES: usize = 16_384;
    let mut results = Vec::new();
    for name in ["AGENTS.md", "CLAUDE.md"] {
        let path = target.join(name);
        if !path.is_file() {
            continue;
        }
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        let bytes = meta.len() as usize;
        if bytes > WARN_BYTES {
            results.push(ScopedCheck::target(
                CheckStatus::Warn,
                format!("bootstrap-budget: {name}"),
                format!("{bytes} bytes exceeds recommended {WARN_BYTES}-byte budget"),
            ));
        } else {
            results.push(ScopedCheck::target(
                CheckStatus::Ok,
                format!("bootstrap-budget: {name}"),
                format!("{bytes} bytes (within {WARN_BYTES}-byte budget)"),
            ));
        }
    }
    results
}

/// Deprecated top-level keys in `.brigade/config.json`.
pub fn legacy_config_key_checks(target: &Path) -> Vec<ScopedCheck> {
    let path = target.join(".brigade").join("config.json");
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&raw) else {
        return Vec::new();
    };
    let deprecated = [(
        concat!("graph", "trail_delta_timeout_seconds"),
        "code_graph_delta_timeout_seconds",
    )];
    let mut results = Vec::new();
    for (legacy, replacement) in deprecated {
        if obj.contains_key(legacy) {
            results.push(ScopedCheck::target(
                CheckStatus::Warn,
                "unknown config key",
                format!("{legacy} is ignored. If needed, set {replacement} and remove {legacy}."),
            ));
        }
    }
    results
}

/// Host-global operator environment checks (only shown with `--operator`).
pub fn operator_host_checks() -> Vec<ScopedCheck> {
    let mut results = Vec::new();
    let user_dir = expand_user(Path::new("~/.brigade"));
    if user_dir.is_dir() {
        results.push(ScopedCheck::operator(
            CheckStatus::Ok,
            "operator: user directory",
            user_dir.display().to_string(),
        ));
    } else {
        results.push(ScopedCheck::operator(
            CheckStatus::Info,
            "operator: user directory",
            format!("not initialized at {}", user_dir.display()),
        ));
    }
    let git_ok = Command::new("git")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    results.push(ScopedCheck::operator(
        if git_ok {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        "operator: git",
        if git_ok {
            "available"
        } else {
            "git not found on PATH"
        },
    ));
    results
}
