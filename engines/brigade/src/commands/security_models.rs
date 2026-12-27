//! Models, configuration, sanitization, and workspace-state helpers for `brigade security`.
//!
//! Mirrors `src/brigade/security_cmd/models.py` and `src/brigade/security_cmd/config.py`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use brigade_memory::fsio::{expand_user, resolve};
use serde_json::{Map, Value, json};

use crate::commands::json_pretty;

pub const CONFIG_REL_PATH: &str = ".brigade/security.toml";
pub const ARTIFACTS_REL_PATH: &str = ".brigade/security/latest";
pub const SUPPRESSION_HEALTH_CACHE_REL_PATH: &str =
    ".brigade/security/suppression-health-cache.json";
pub const FINGERPRINT_MIGRATION_MAP_REL_PATH: &str =
    ".brigade/security/fingerprint-migration-map.json";
pub const FINGERPRINT_MIGRATION_MAP_SCHEMA: &str = "brigade.security.fingerprint-migration-map.v1";
pub const SUPPRESSION_HEALTH_CACHE_VERSION: u64 = 1;

pub const AUTHORITY_STORE_ISOLATION_OFF: &str = "off";
pub const AUTHORITY_STORE_ISOLATION_EXTERNAL_KEY: &str = "external-key";

pub const ENRICHMENT_MARKDOWN_START: &str = "<!-- brigade-security-enrichment:start -->";
pub const ENRICHMENT_MARKDOWN_END: &str = "<!-- brigade-security-enrichment:end -->";

pub const SECURITY_CHECKS: &[&str] = &[
    "automation",
    "handoff-injection",
    "mcp",
    "permissions",
    "prompt-injection",
    "secrets",
    "supply-chain",
];

pub const DEFAULT_EXCLUDE_PATHS: &[&str] = &[".brigade/**"];

pub const TEMPLATE_AUDIT_ROOTS: &[&str] = &["src/brigade/templates", "templates", "docs"];

pub const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".tox",
    ".venv",
    "__pycache__",
    "node_modules",
];

pub const SKIP_PREFIXES: &[(&str, &str)] = &[
    (".brigade", "runs"),
    (".brigade", "security"),
    (".brigade", "work"),
    (".claude", "memory-handoffs"),
    (".codex", "memory-handoffs"),
    (".opencode", "memory-handoffs"),
    (".antigravity", "memory-handoffs"),
    (".pi", "memory-handoffs"),
    (".cursor", "memory-handoffs"),
    (".aider", "memory-handoffs"),
    (".goose", "memory-handoffs"),
    (".continue", "memory-handoffs"),
    (".copilot", "memory-handoffs"),
    (".qwen", "memory-handoffs"),
    (".kimi", "memory-handoffs"),
    (".adal", "memory-handoffs"),
    (".openhands", "memory-handoffs"),
    (".grok", "memory-handoffs"),
    (".amp", "memory-handoffs"),
    (".crush", "memory-handoffs"),
    (".hermes", "memory-handoffs"),
    (".devin", "memory-handoffs"),
];

pub const WRITER_INBOXES: &[&str] = &[
    ".adal/memory-handoffs",
    ".aider/memory-handoffs",
    ".amp/memory-handoffs",
    ".antigravity/memory-handoffs",
    ".claude/memory-handoffs",
    ".codex/memory-handoffs",
    ".continue/memory-handoffs",
    ".copilot/memory-handoffs",
    ".crush/memory-handoffs",
    ".cursor/memory-handoffs",
    ".devin/memory-handoffs",
    ".goose/memory-handoffs",
    ".grok/memory-handoffs",
    ".hermes/memory-handoffs",
    ".kimi/memory-handoffs",
    ".opencode/memory-handoffs",
    ".openhands/memory-handoffs",
    ".pi/memory-handoffs",
    ".qwen/memory-handoffs",
];

pub const TEXT_SUFFIXES: &[&str] = &[
    "", ".bash", ".cfg", ".conf", ".env", ".ini", ".json", ".jsonl", ".md", ".mjs", ".py", ".sh",
    ".toml", ".txt", ".yaml", ".yml",
];

pub const HARNESS_ROOTS: &[&str] = &[
    ".adal",
    ".aider",
    ".amp",
    ".antigravity",
    ".brigade",
    ".claude",
    ".codex",
    ".continue",
    ".copilot",
    ".crush",
    ".cursor",
    ".devin",
    ".goose",
    ".grok",
    ".hermes",
    ".kimi",
    ".openclaw",
    ".opencode",
    ".openhands",
    ".pi",
    ".qwen",
];

pub const HARNESS_WIRING_LOCKFILE_NAMES: &[&str] = &[
    "Cargo.lock",
    "Gemfile.lock",
    "Pipfile.lock",
    "composer.lock",
    "go.sum",
    "npm-shrinkwrap.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "poetry.lock",
    "uv.lock",
    "yarn.lock",
];

pub const HARNESS_PATH_KEYS: &[&str] = &[
    "bootstrap_files",
    "cache_path",
    "document_targets_allowed",
    "dst",
    "handoff_inbox",
    "inbox",
    "inboxes",
    "inbox_dir",
    "last_run_log",
    "path",
    "processed_dir",
    "review_inbox",
    "root",
    "routing_targets",
    "src",
];

pub const HARNESS_COMMAND_KEYS: &[&str] = &["args", "command", "commands", "script", "scripts"];
pub const HARNESS_URL_KEYS: &[&str] = &["baseUrl", "endpoint", "host", "misp_url", "url"];

pub const MCP_BROAD_PATHS: &[&str] = &["~", "$HOME", "/", "/home", "/Users"];
pub const MCP_HIGH_RISK_COMMANDS: &[&str] = &[
    "bash",
    "sh",
    "zsh",
    "fish",
    "powershell",
    "pwsh",
    "docker",
    "podman",
    "ssh",
    "scp",
    "rsync",
];
pub const MCP_SERVER_COUNT_WARN: usize = 8;

pub const GITHUB_ACTION_FLOATING_REFS: &[&str] = &[
    "main", "master", "latest", "dev", "develop", "trunk", "head",
];

pub const SESSION_CHAT_PARTS: &[&str] = &[
    "chat",
    "chats",
    "conversation",
    "conversations",
    "session",
    "sessions",
    "transcript",
    "transcripts",
];

const CONFIG_TOP_LEVEL_KEYS: &[&str] = &[
    "policy",
    "scan_profile",
    "fail_on",
    "include_templates",
    "enabled_checks",
    "include_paths",
    "exclude_paths",
    "severity_threshold",
    "output_path",
];
const CONFIG_SUPPRESSIONS_KEYS: &[&str] = &["fingerprints"];
const CONFIG_ENRICHMENT_KEYS: &[&str] = &[
    "provider",
    "misp_url",
    "misp_api_key_env",
    "timeout_seconds",
    "cache_path",
];
const CONFIG_AUTHORITY_STORE_KEYS: &[&str] = &["isolation"];

pub fn severity_rank(severity: &str) -> u8 {
    match severity {
        "info" => 0,
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        "critical" => 4,
        _ => 0,
    }
}

pub fn is_valid_severity(severity: &str) -> bool {
    matches!(severity, "info" | "low" | "medium" | "high" | "critical")
}

pub fn policy_preset(policy: &str) -> Option<(&'static str, bool)> {
    match policy {
        "personal" => Some(("critical", false)),
        "public-repo" => Some(("high", false)),
        "ci" => Some(("high", true)),
        "strict" => Some(("medium", true)),
        _ => None,
    }
}

pub fn is_valid_scan_profile(profile: &str) -> bool {
    matches!(
        profile,
        "public-repo" | "internal-workspace" | "local-only-audit"
    )
}

pub fn is_valid_fingerprint(value: &str) -> bool {
    value.len() == 16
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Debug, Clone)]
pub struct SecurityEnrichmentConfig {
    pub provider: Option<String>,
    pub misp_url: Option<String>,
    pub misp_api_key_env: String,
    pub timeout_seconds: i64,
    pub cache_path: String,
}

impl Default for SecurityEnrichmentConfig {
    fn default() -> Self {
        Self {
            provider: None,
            misp_url: None,
            misp_api_key_env: "MISP_API_KEY".to_string(),
            timeout_seconds: 10,
            cache_path: ".brigade/security/enrichment-cache.json".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SecurityConfig {
    pub policy: String,
    pub scan_profile: String,
    pub fail_on: Option<String>,
    pub include_templates: Option<bool>,
    pub enabled_checks: Vec<String>,
    pub include_paths: Vec<String>,
    pub exclude_paths: Vec<String>,
    pub severity_threshold: String,
    pub output_path: String,
    pub suppressions: Vec<String>,
    pub suppression_reasons: BTreeMap<String, String>,
    pub enrichment: SecurityEnrichmentConfig,
    pub authority_store_isolation: String,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            policy: "personal".to_string(),
            scan_profile: "local-only-audit".to_string(),
            fail_on: None,
            include_templates: None,
            enabled_checks: SECURITY_CHECKS.iter().map(|s| (*s).to_string()).collect(),
            include_paths: Vec::new(),
            exclude_paths: DEFAULT_EXCLUDE_PATHS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            severity_threshold: "low".to_string(),
            output_path: ARTIFACTS_REL_PATH.to_string(),
            suppressions: Vec::new(),
            suppression_reasons: BTreeMap::new(),
            enrichment: SecurityEnrichmentConfig::default(),
            authority_store_isolation: AUTHORITY_STORE_ISOLATION_OFF.to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct EffectivePolicy {
    pub policy: String,
    pub scan_profile: String,
    pub fail_on: String,
    pub include_templates: bool,
    pub enabled_checks: Vec<String>,
    pub include_paths: Vec<String>,
    pub exclude_paths: Vec<String>,
    pub severity_threshold: String,
    pub output_path: String,
    pub suppressions: Vec<String>,
    pub config_path: PathBuf,
    pub config_loaded: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileClassification {
    pub surface: &'static str,
    pub confidence: &'static str,
}

pub fn resolve_target(target: &Path) -> PathBuf {
    resolve(&expand_user(target))
}

pub fn config_path(target: &Path) -> PathBuf {
    target.join(CONFIG_REL_PATH)
}

pub fn default_artifacts_dir(target: &Path) -> PathBuf {
    target.join(ARTIFACTS_REL_PATH)
}

pub fn suppression_health_cache_path(target: &Path) -> PathBuf {
    target.join(SUPPRESSION_HEALTH_CACHE_REL_PATH)
}

pub fn fingerprint_migration_map_path(target: &Path) -> PathBuf {
    target.join(FINGERPRINT_MIGRATION_MAP_REL_PATH)
}

pub fn closeouts_root(target: &Path) -> PathBuf {
    target.join(".brigade").join("security").join("closeouts")
}

/// UTC ISO-8601 timestamp with `Z` suffix (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn utc_now_iso_z() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs()) as i64;
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

/// Returns true when `path` is under `target` and no component from `target` to `path` is a symlink.
pub fn workspace_state_path_is_safe(target: &Path, path: &Path) -> bool {
    let target_resolved = resolve_target(target);
    let Ok(relative) = path.strip_prefix(&target_resolved) else {
        return false;
    };
    let mut candidate = target_resolved.clone();
    for component in relative.components() {
        match component {
            Component::Normal(part) => {
                candidate.push(part);
                if candidate
                    .symlink_metadata()
                    .is_ok_and(|m| m.file_type().is_symlink())
                {
                    return false;
                }
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return false,
            Component::CurDir => {}
        }
    }
    let resolved = resolve(path);
    resolved.starts_with(&target_resolved)
}

fn is_symlink(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink())
}

fn path_contained_in(path: &Path, root: &Path) -> bool {
    let Ok(resolved_path) = fs::canonicalize(path) else {
        return false;
    };
    let Ok(resolved_root) = fs::canonicalize(root) else {
        return false;
    };
    resolved_path.starts_with(&resolved_root)
}

fn open_unique_temp_file(path: &Path) -> Result<(PathBuf, fs::File), String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write through symlink: {}",
                path.display()
            ));
        }
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("missing parent directory for {}", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
    if let Ok(meta) = fs::symlink_metadata(parent) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write inside symlinked directory: {}",
                parent.display()
            ));
        }
    }

    let base = path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let pid = std::process::id();
    for _ in 0..64 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".{base}.{pid}.{nanos}.{seq}.tmp"));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(file) => return Ok((tmp, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("failed to create temp file {}: {e}", tmp.display())),
        }
    }
    Err(format!(
        "failed to allocate unique temp file for {}",
        path.display()
    ))
}

pub fn write_json_atomic(path: &Path, value: &Value) -> Result<(), String> {
    let rendered = format!("{}\n", json_pretty(value));
    write_text_atomic(path, &rendered)
}

pub fn write_text_atomic(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    let (tmp, mut file) = open_unique_temp_file(path)?;
    if let Err(e) = file
        .write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to write {}: {e}", tmp.display()));
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to replace {}: {e}", path.display()));
    }
    Ok(())
}

fn validate_relative_no_parent(raw: &str, field: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{field} must be a non-empty relative path"));
    }
    let p = Path::new(trimmed);
    if p.is_absolute()
        || p.components()
            .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_)))
    {
        return Err(format!(
            "{field} must be relative and must not contain '..'"
        ));
    }
    Ok(trimmed.to_string())
}

fn parse_string_list(
    raw: Option<&toml::Value>,
    field_name: &str,
    allowed: Option<&[&str]>,
) -> Result<Vec<String>, String> {
    let Some(val) = raw else {
        return Ok(Vec::new());
    };
    let Some(arr) = val.as_array() else {
        return Err(format!("{field_name} must be a list of strings"));
    };
    let mut out = Vec::new();
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(format!("{field_name} must be a list of strings"));
        };
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            out.push(trimmed.to_string());
        }
    }
    if let Some(allowed) = allowed {
        if out.iter().any(|item| !allowed.contains(&item.as_str())) {
            return Err(format!(
                "{field_name} entries must be one of: {}",
                allowed.join(", ")
            ));
        }
    }
    Ok(out)
}

pub fn load_config(target: &Path) -> Result<Option<SecurityConfig>, String> {
    let target = resolve_target(target);
    let path = config_path(&target);
    if !path.is_file() {
        return Ok(None);
    }
    let raw =
        fs::read_to_string(&path).map_err(|e| format!("unable to read {}: {e}", path.display()))?;
    let table: toml::Table =
        toml::from_str(&raw).map_err(|e| format!("invalid security config TOML: {e}"))?;

    let allowed_tables = [
        "suppressions",
        "suppression_reasons",
        "enrichment",
        "authority_store",
    ];
    let mut unknown_top = Vec::new();
    for key in table.keys() {
        if !CONFIG_TOP_LEVEL_KEYS.contains(&key.as_str()) && !allowed_tables.contains(&key.as_str())
        {
            unknown_top.push(key.as_str());
        }
    }
    if !unknown_top.is_empty() {
        unknown_top.sort_unstable();
        return Err(format!(
            "unsupported security config key: {}",
            unknown_top.join(", ")
        ));
    }

    let policy = match table.get("policy") {
        None => "personal".to_string(),
        Some(v) => match v.as_str() {
            Some(s) if policy_preset(s).is_some() => s.to_string(),
            _ => {
                return Err("policy must be one of: ci, personal, public-repo, strict".to_string());
            }
        },
    };
    let scan_profile = match table.get("scan_profile") {
        None => "local-only-audit".to_string(),
        Some(v) => match v.as_str() {
            Some(s) if is_valid_scan_profile(s) => s.to_string(),
            _ => {
                return Err(
                    "scan_profile must be one of: public-repo, internal-workspace, local-only-audit"
                        .to_string(),
                );
            }
        },
    };
    let fail_on = match table.get("fail_on") {
        None => None,
        Some(v) => match v.as_str() {
            Some(s) if s == "none" || is_valid_severity(s) => Some(s.to_string()),
            _ => {
                return Err("fail_on must be one of: none, low, medium, high, critical".to_string());
            }
        },
    };
    let include_templates = match table.get("include_templates") {
        None => None,
        Some(v) => match v.as_bool() {
            Some(b) => Some(b),
            None => return Err("include_templates must be true or false".to_string()),
        },
    };
    let enabled_checks = if let Some(v) = table.get("enabled_checks") {
        parse_string_list(Some(v), "enabled_checks", Some(SECURITY_CHECKS))?
    } else {
        SECURITY_CHECKS.iter().map(|s| (*s).to_string()).collect()
    };
    let include_paths = parse_string_list(table.get("include_paths"), "include_paths", None)?;
    let exclude_paths = if table.contains_key("exclude_paths") {
        parse_string_list(table.get("exclude_paths"), "exclude_paths", None)?
    } else {
        DEFAULT_EXCLUDE_PATHS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    };
    let severity_threshold = match table.get("severity_threshold") {
        None => "low".to_string(),
        Some(v) => match v.as_str() {
            Some(s) if is_valid_severity(s) => s.to_string(),
            _ => {
                return Err(
                    "severity_threshold must be one of: info, low, medium, high, critical"
                        .to_string(),
                );
            }
        },
    };
    let output_path = match table.get("output_path") {
        None => ARTIFACTS_REL_PATH.to_string(),
        Some(v) => match v.as_str() {
            Some(s) => validate_relative_no_parent(s, "output_path")?,
            None => return Err("output_path must be a non-empty relative path".to_string()),
        },
    };

    let mut suppressions = Vec::new();
    if let Some(raw_sup) = table.get("suppressions") {
        let Some(sup_table) = raw_sup.as_table() else {
            return Err("suppressions must be a table".to_string());
        };
        let mut unknown: Vec<&str> = sup_table
            .keys()
            .map(String::as_str)
            .filter(|k| !CONFIG_SUPPRESSIONS_KEYS.contains(k))
            .collect();
        if !unknown.is_empty() {
            unknown.sort_unstable();
            return Err(format!(
                "unsupported suppressions key: {}",
                unknown.join(", ")
            ));
        }
        if let Some(fps) = sup_table.get("fingerprints") {
            let Some(arr) = fps.as_array() else {
                return Err("suppressions.fingerprints must be a list of strings".to_string());
            };
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Err("suppressions.fingerprints must be a list of strings".to_string());
                };
                if !s.trim().is_empty() {
                    suppressions.push(s.trim().to_string());
                }
            }
        }
    }

    let mut suppression_reasons = BTreeMap::new();
    if let Some(raw_reasons) = table.get("suppression_reasons") {
        let Some(r_table) = raw_reasons.as_table() else {
            return Err("suppression_reasons must be a table".to_string());
        };
        for (fp, reason) in r_table {
            let Some(r_str) = reason.as_str() else {
                return Err("suppression_reasons entries must be string = string".to_string());
            };
            if !fp.trim().is_empty() && !r_str.trim().is_empty() {
                suppression_reasons.insert(fp.trim().to_string(), r_str.trim().to_string());
            }
        }
    }

    let enrichment = parse_enrichment_config(table.get("enrichment"))?;
    let authority_store_isolation = parse_authority_store_isolation(table.get("authority_store"))?;

    Ok(Some(SecurityConfig {
        policy,
        scan_profile,
        fail_on,
        include_templates,
        enabled_checks,
        include_paths,
        exclude_paths,
        severity_threshold,
        output_path,
        suppressions,
        suppression_reasons,
        enrichment,
        authority_store_isolation,
    }))
}

fn parse_enrichment_config(raw: Option<&toml::Value>) -> Result<SecurityEnrichmentConfig, String> {
    let Some(val) = raw else {
        return Ok(SecurityEnrichmentConfig::default());
    };
    let Some(table) = val.as_table() else {
        return Err("enrichment must be a table".to_string());
    };
    if table.is_empty() {
        return Ok(SecurityEnrichmentConfig::default());
    }
    let mut unknown: Vec<&str> = table
        .keys()
        .map(String::as_str)
        .filter(|k| !CONFIG_ENRICHMENT_KEYS.contains(k))
        .collect();
    if !unknown.is_empty() {
        unknown.sort_unstable();
        return Err(format!(
            "unsupported enrichment key: {}",
            unknown.join(", ")
        ));
    }
    let provider = match table.get("provider") {
        None => None,
        Some(v) => match v.as_str() {
            Some(s) if matches!(s, "local" | "misp") => Some(s.to_string()),
            _ => return Err("enrichment.provider must be one of: local, misp".to_string()),
        },
    };
    let misp_url = match table.get("misp_url") {
        None => None,
        Some(v) => match v.as_str() {
            Some(s) => {
                let t = s.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.to_string())
                }
            }
            None => return Err("enrichment.misp_url must be a string".to_string()),
        },
    };
    let misp_api_key_env = match table.get("misp_api_key_env") {
        None => "MISP_API_KEY".to_string(),
        Some(v) => match v.as_str() {
            Some(s) if !s.trim().is_empty() => s.trim().to_string(),
            _ => return Err("enrichment.misp_api_key_env must be a non-empty string".to_string()),
        },
    };
    let timeout_seconds = match table.get("timeout_seconds") {
        None => 10,
        Some(v) => match v.as_integer() {
            Some(n) if n > 0 => n,
            _ => return Err("enrichment.timeout_seconds must be a positive integer".to_string()),
        },
    };
    let cache_path = match table.get("cache_path") {
        None => ".brigade/security/enrichment-cache.json".to_string(),
        Some(v) => match v.as_str() {
            Some(s) => validate_relative_no_parent(s, "enrichment.cache_path")?,
            None => {
                return Err("enrichment.cache_path must be a non-empty relative path".to_string());
            }
        },
    };
    Ok(SecurityEnrichmentConfig {
        provider,
        misp_url,
        misp_api_key_env,
        timeout_seconds,
        cache_path,
    })
}

fn parse_authority_store_isolation(raw: Option<&toml::Value>) -> Result<String, String> {
    let Some(val) = raw else {
        return Ok(AUTHORITY_STORE_ISOLATION_OFF.to_string());
    };
    let Some(table) = val.as_table() else {
        return Err("authority_store must be a table".to_string());
    };
    let mut unknown: Vec<&str> = table
        .keys()
        .map(String::as_str)
        .filter(|k| !CONFIG_AUTHORITY_STORE_KEYS.contains(k))
        .collect();
    if !unknown.is_empty() {
        unknown.sort_unstable();
        return Err(format!(
            "unsupported authority_store key: {}",
            unknown.join(", ")
        ));
    }
    match table.get("isolation") {
        None => Ok(AUTHORITY_STORE_ISOLATION_OFF.to_string()),
        Some(v) => match v.as_str() {
            Some(s)
                if matches!(
                    s,
                    AUTHORITY_STORE_ISOLATION_OFF | AUTHORITY_STORE_ISOLATION_EXTERNAL_KEY
                ) =>
            {
                Ok(s.to_string())
            }
            _ => Err("authority_store.isolation must be one of: off, external-key".to_string()),
        },
    }
}

pub fn load_config_or_default(target: &Path) -> Result<SecurityConfig, String> {
    Ok(load_config(target)?.unwrap_or_default())
}

pub fn effective_policy(
    target: &Path,
    policy: Option<&str>,
    fail_on: Option<&str>,
    include_templates: Option<bool>,
) -> Result<EffectivePolicy, String> {
    let target = resolve_target(target);
    let loaded = load_config(&target)?;
    let policy_name = policy
        .map(String::from)
        .or_else(|| loaded.as_ref().map(|c| c.policy.clone()))
        .unwrap_or_else(|| "personal".to_string());
    let Some((preset_fail_on, preset_include_templates)) = policy_preset(&policy_name) else {
        return Err("policy must be one of: ci, personal, public-repo, strict".to_string());
    };
    let effective_fail_on = fail_on
        .map(String::from)
        .or_else(|| loaded.as_ref().and_then(|c| c.fail_on.clone()))
        .unwrap_or_else(|| preset_fail_on.to_string());
    if effective_fail_on != "none" && !is_valid_severity(&effective_fail_on) {
        return Err("fail_on must be one of: none, low, medium, high, critical".to_string());
    }
    let effective_include_templates = include_templates
        .or_else(|| loaded.as_ref().and_then(|c| c.include_templates))
        .unwrap_or(preset_include_templates);
    let cfg = loaded.as_ref();
    Ok(EffectivePolicy {
        policy: policy_name,
        scan_profile: cfg.map_or_else(
            || "local-only-audit".to_string(),
            |c| c.scan_profile.clone(),
        ),
        fail_on: effective_fail_on,
        include_templates: effective_include_templates,
        enabled_checks: cfg.map_or_else(
            || SECURITY_CHECKS.iter().map(|s| (*s).to_string()).collect(),
            |c| c.enabled_checks.clone(),
        ),
        include_paths: cfg.map_or_else(Vec::new, |c| c.include_paths.clone()),
        exclude_paths: cfg.map_or_else(
            || {
                DEFAULT_EXCLUDE_PATHS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect()
            },
            |c| c.exclude_paths.clone(),
        ),
        severity_threshold: cfg.map_or_else(|| "low".to_string(), |c| c.severity_threshold.clone()),
        output_path: cfg.map_or_else(|| ARTIFACTS_REL_PATH.to_string(), |c| c.output_path.clone()),
        suppressions: cfg.map_or_else(Vec::new, |c| c.suppressions.clone()),
        config_path: config_path(&target),
        config_loaded: loaded.is_some(),
    })
}

pub fn write_default_config(target: &Path, force: bool) -> Result<PathBuf, (bool, String)> {
    let target = resolve_target(target);
    let path = config_path(&target);
    if !workspace_state_path_is_safe(&target, &path) {
        return Err((false, format!("unsafe config path: {}", path.display())));
    }
    if path.exists() && !force {
        return Err((true, path.display().to_string()));
    }
    let content = [
        "# Local security scanner config. Keep secrets and host-private paths out of this file.",
        "# scan_profile options: public-repo, internal-workspace, local-only-audit",
        "# policy options: personal, public-repo, ci, strict",
        r#"policy = "personal""#,
        r#"scan_profile = "local-only-audit""#,
        r#"fail_on = "critical""#,
        "include_templates = false",
        r#"enabled_checks = ["automation", "mcp", "permissions", "prompt-injection", "secrets", "supply-chain"]"#,
        "include_paths = []",
        r#"exclude_paths = [".brigade/**"]"#,
        r#"severity_threshold = "low""#,
        r#"output_path = ".brigade/security/latest""#,
        "",
        "[suppressions]",
        "fingerprints = []",
        "",
        "[suppression_reasons]",
        "",
        "[enrichment]",
        r#"provider = "local""#,
        r#"misp_url = """#,
        r#"misp_api_key_env = "MISP_API_KEY""#,
        "timeout_seconds = 10",
        r#"cache_path = ".brigade/security/enrichment-cache.json""#,
        "",
        "[authority_store]",
        "# off (default): same-uid scanner children stay inside the trust boundary.",
        "# external-key: HMAC-sign bindings with a 0600 key outside the scanner-reachable tree.",
        r#"isolation = "off""#,
        "",
    ]
    .join("\n");
    write_text_atomic(&path, &content).map_err(|e| (false, e))?;
    Ok(path)
}

fn toml_string(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_string())
}

pub fn write_config(target: &Path, config: &SecurityConfig) -> Result<PathBuf, String> {
    let target = resolve_target(target);
    let path = config_path(&target);
    if !workspace_state_path_is_safe(&target, &path) {
        return Err(format!("unsafe config path: {}", path.display()));
    }
    let (preset_fail_on, preset_include_templates) =
        policy_preset(&config.policy).unwrap_or(("critical", false));
    let fail_on_value = config.fail_on.as_deref().unwrap_or(preset_fail_on);
    let include_templates = config.include_templates.unwrap_or(preset_include_templates);
    let fmt_list = |items: &[String]| {
        items
            .iter()
            .map(|s| toml_string(s))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut lines = vec![
        format!("policy = {}", toml_string(&config.policy)),
        format!("scan_profile = {}", toml_string(&config.scan_profile)),
        format!("fail_on = {}", toml_string(fail_on_value)),
        format!("include_templates = {include_templates}"),
        format!("enabled_checks = [{}]", fmt_list(&config.enabled_checks)),
        format!("include_paths = [{}]", fmt_list(&config.include_paths)),
        format!("exclude_paths = [{}]", fmt_list(&config.exclude_paths)),
        format!(
            "severity_threshold = {}",
            toml_string(&config.severity_threshold)
        ),
        format!("output_path = {}", toml_string(&config.output_path)),
        String::new(),
        "[suppressions]".to_string(),
        format!("fingerprints = [{}]", fmt_list(&config.suppressions)),
        String::new(),
        "[suppression_reasons]".to_string(),
    ];
    for fp in &config.suppressions {
        if let Some(reason) = config.suppression_reasons.get(fp) {
            lines.push(format!("{fp} = {}", toml_string(reason)));
        }
    }
    lines.extend([
        String::new(),
        "[enrichment]".to_string(),
        format!(
            "provider = {}",
            toml_string(config.enrichment.provider.as_deref().unwrap_or("local"))
        ),
        format!(
            "misp_url = {}",
            toml_string(config.enrichment.misp_url.as_deref().unwrap_or(""))
        ),
        format!(
            "misp_api_key_env = {}",
            toml_string(&config.enrichment.misp_api_key_env)
        ),
        format!("timeout_seconds = {}", config.enrichment.timeout_seconds),
        format!(
            "cache_path = {}",
            toml_string(&config.enrichment.cache_path)
        ),
        String::new(),
        "[authority_store]".to_string(),
        format!(
            "isolation = {}",
            toml_string(&config.authority_store_isolation)
        ),
        String::new(),
    ]);
    write_text_atomic(&path, &lines.join("\n"))?;
    Ok(path)
}

pub fn config_payload(target: &Path) -> Result<Value, String> {
    let target = resolve_target(target);
    let path = config_path(&target);
    let loaded = load_config(&target)?;
    let Some(config) = loaded else {
        return Ok(json!({
            "config_path": path.display().to_string(),
            "configured": false,
            "config": Value::Null,
        }));
    };
    let (preset_fail_on, preset_include_templates) =
        policy_preset(&config.policy).unwrap_or(("critical", false));
    Ok(json!({
        "config_path": path.display().to_string(),
        "configured": true,
        "config": {
            "policy": config.policy,
            "scan_profile": config.scan_profile,
            "fail_on": config.fail_on.as_deref().unwrap_or(preset_fail_on),
            "include_templates": config.include_templates.unwrap_or(preset_include_templates),
            "enabled_checks": config.enabled_checks,
            "include_paths": config.include_paths,
            "exclude_paths": config.exclude_paths,
            "severity_threshold": config.severity_threshold,
            "output_path": config.output_path,
            "suppressions": config.suppressions,
            "suppression_reasons": config.suppression_reasons,
            "enrichment": {
                "provider": config.enrichment.provider,
                "misp_url_configured": config.enrichment.misp_url.is_some(),
                "misp_api_key_env": config.enrichment.misp_api_key_env,
                "timeout_seconds": config.enrichment.timeout_seconds,
                "cache_path": config.enrichment.cache_path,
            }
        }
    }))
}

pub fn clean_reason(reason: &str) -> String {
    reason
        .replace('#', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn enrichment_health(target: &Path) -> Result<Value, String> {
    let target = resolve_target(target);
    let Some(config) = load_config(&target)? else {
        return Ok(
            json!({"configured": false, "provider": Value::Null, "status": "missing config"}),
        );
    };
    let Some(provider) = config.enrichment.provider.as_deref() else {
        return Ok(
            json!({"configured": false, "provider": Value::Null, "status": "missing provider"}),
        );
    };
    if provider == "local" {
        return Ok(
            json!({"configured": true, "provider": "local", "status": "offline local provider"}),
        );
    }
    if provider == "misp" {
        let mut missing = Vec::new();
        if config.enrichment.misp_url.is_none() {
            missing.push("misp_url".to_string());
        }
        if std::env::var(&config.enrichment.misp_api_key_env)
            .ok()
            .filter(|v| !v.is_empty())
            .is_none()
        {
            missing.push(config.enrichment.misp_api_key_env.clone());
        }
        let configured = missing.is_empty();
        let status = if configured {
            "ready".to_string()
        } else {
            format!("missing {}", missing.join(", "))
        };
        return Ok(json!({"configured": configured, "provider": "misp", "status": status}));
    }
    Ok(json!({"configured": false, "provider": provider, "status": "unsupported provider"}))
}

pub fn read_fingerprint_migration_map(target: &Path) -> BTreeMap<String, String> {
    let target_resolved = resolve_target(target);
    let path = fingerprint_migration_map_path(&target_resolved);
    if !workspace_state_path_is_safe(&target_resolved, &path) {
        return BTreeMap::new();
    }
    let Ok(raw) = fs::read_to_string(&path) else {
        return BTreeMap::new();
    };
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&raw) else {
        return BTreeMap::new();
    };
    if map.get("schema").and_then(Value::as_str) != Some(FINGERPRINT_MIGRATION_MAP_SCHEMA) {
        return BTreeMap::new();
    }
    let Some(Value::Object(raw_migrations)) = map.get("migrations") else {
        return BTreeMap::new();
    };
    let mut migrations = BTreeMap::new();
    for (legacy, primary) in raw_migrations {
        let Some(primary_str) = primary.as_str() else {
            continue;
        };
        let legacy = legacy.trim();
        let primary = primary_str.trim();
        if is_valid_fingerprint(legacy) && is_valid_fingerprint(primary) {
            migrations.insert(legacy.to_string(), primary.to_string());
        }
    }
    migrations
}

pub fn merge_fingerprint_migration_map(target: &Path, entries: &[(String, String)]) -> bool {
    let mut merged = read_fingerprint_migration_map(target);
    let mut changed = false;
    for (legacy, primary) in entries {
        let legacy = legacy.trim();
        let primary = primary.trim();
        if legacy.is_empty() || primary.is_empty() {
            continue;
        }
        if merged.get(legacy).map(String::as_str) == Some(primary) {
            continue;
        }
        merged.insert(legacy.to_string(), primary.to_string());
        changed = true;
    }
    if !changed {
        return true;
    }
    let target_resolved = resolve_target(target);
    let path = fingerprint_migration_map_path(&target_resolved);
    if !workspace_state_path_is_safe(&target_resolved, &path) {
        return false;
    }
    write_json_atomic(
        &path,
        &json!({
            "schema": FINGERPRINT_MIGRATION_MAP_SCHEMA,
            "migrations": merged,
        }),
    )
    .is_ok()
}

pub fn read_closeouts(target: &Path) -> Vec<Value> {
    let target_resolved = resolve_target(target);
    let root = closeouts_root(&target_resolved);
    let mut receipts = Vec::new();
    if !root.is_dir() || is_symlink(&root) || !path_contained_in(&root, &target_resolved) {
        return receipts;
    }
    let Ok(entries) = fs::read_dir(&root) else {
        return receipts;
    };
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    for dir in dirs {
        if is_symlink(&dir) || !path_contained_in(&dir, &root) {
            continue;
        }
        let closeout_json = dir.join("closeout.json");
        if !closeout_json.is_file()
            || is_symlink(&closeout_json)
            || !path_contained_in(&closeout_json, &root)
        {
            continue;
        }
        let Ok(trusted_path) = fs::canonicalize(&closeout_json) else {
            continue;
        };
        let Ok(raw) = fs::read_to_string(&trusted_path) else {
            continue;
        };
        let Ok(Value::Object(mut obj)) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        if !obj.contains_key("closeout_id") {
            if let Some(name) = dir.file_name().and_then(|n| n.to_str()) {
                obj.insert("closeout_id".to_string(), json!(name));
            }
        }
        obj.insert(
            "path".to_string(),
            json!(trusted_path.display().to_string()),
        );
        receipts.push(Value::Object(obj));
    }
    receipts.sort_by(|a, b| {
        let ka = a
            .get("created_at")
            .or_else(|| a.get("closeout_id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let kb = b
            .get("created_at")
            .or_else(|| b.get("closeout_id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        kb.cmp(ka)
    });
    receipts
}

pub fn inspect_evidence_bundle(path: &Path) -> Value {
    let path = resolve_target(path);
    let json_path = path.join("security-report.json");
    let markdown_path = path.join("security-report.md");
    let sarif_path = path.join("security-report.sarif");
    let enrichment_path = path.join("security-enrichment.json");
    let path_str = path.display().to_string();
    if !path.is_dir() {
        return json!({"ready": false, "path": path_str, "reason": "missing"});
    }
    let mut missing = Vec::new();
    if !json_path.is_file() {
        missing.push("security-report.json");
    }
    if !markdown_path.is_file() {
        missing.push("security-report.md");
    }
    if !missing.is_empty() {
        return json!({
            "ready": false,
            "path": path_str,
            "reason": format!("missing {}", missing.join(", ")),
        });
    }
    let raw_bytes = match fs::read(&json_path) {
        Ok(b) => b,
        Err(_) => {
            return json!({"ready": false, "path": path_str, "reason": "unreadable security-report.json"});
        }
    };
    let text = match String::from_utf8(raw_bytes) {
        Ok(s) => s,
        Err(_) => {
            return json!({"ready": false, "path": path_str, "reason": "security-report.json must be UTF-8"});
        }
    };
    let payload: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(_) => {
            return json!({"ready": false, "path": path_str, "reason": "security-report.json is invalid JSON"});
        }
    };
    let Some(obj) = payload.as_object() else {
        return json!({"ready": false, "path": path_str, "reason": "security-report.json must contain an object"});
    };
    let Some(findings) = obj.get("findings").and_then(Value::as_array) else {
        return json!({"ready": false, "path": path_str, "reason": "security-report.json findings must be a list"});
    };
    let empty_vec = Vec::new();
    let suppressed = match obj.get("suppressed_findings") {
        None => &empty_vec,
        Some(Value::Array(arr)) => arr,
        Some(_) => {
            return json!({"ready": false, "path": path_str, "reason": "security-report.json suppressed_findings must be a list"});
        }
    };
    if findings
        .iter()
        .chain(suppressed.iter())
        .any(|v| !v.is_object())
    {
        return json!({"ready": false, "path": path_str, "reason": "security-report.json findings must contain objects"});
    }
    let sarif_ready = sarif_path.is_file();
    json!({
        "ready": true,
        "path": path_str,
        "generated_at": obj.get("generated_at").cloned().unwrap_or(Value::Null),
        "candidate_commit": obj.get("candidate_commit").cloned().unwrap_or(Value::Null),
        "finding_count": obj.get("finding_count").cloned().unwrap_or(Value::Null),
        "policy": obj.get("policy").cloned().unwrap_or(Value::Null),
        "sarif_ready": sarif_ready,
        "sarif_path": if sarif_ready { json!(sarif_path.display().to_string()) } else { Value::Null },
        "enrichment_ready": enrichment_path.is_file(),
    })
}

/// Sanitize a finding string at the output boundary: replace control/format chars,
/// redact URLs, tokens, secret assignments, and host-private paths, collapse whitespace.
pub fn sanitize_finding_text(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .map(|c| {
            if c.is_control()
                || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{FEFF}')
            {
                ' '
            } else {
                c
            }
        })
        .collect();
    let s = redact_urls(&cleaned);
    let s = redact_tokens(&s);
    let s = redact_private_values(&s);
    let s = redact_private_paths(&s);
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn redact_urls(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if starts_with_ignore_ascii_case(&input[i..], "http://")
            || starts_with_ignore_ascii_case(&input[i..], "https://")
        {
            out.push_str("[REDACTED-URL]");
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

pub fn redact_tokens(input: &str) -> String {
    let prefixes = [
        "github_pat_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "xoxb-",
        "xoxa-",
        "xoxp-",
        "xoxr-",
        "xoxs-",
        "sk-live-",
        "sk-test-",
        "sk-proj-",
        "AKIA",
    ];
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let bytes = input.as_bytes();
    while i < bytes.len() {
        let prev_word = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if !prev_word {
            // Check "bearer <token>"
            if starts_with_ignore_ascii_case(&input[i..], "bearer") {
                let mut j = i + 6;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j > i + 6 {
                    let start = j;
                    while j < bytes.len() && is_token_char(bytes[j]) {
                        j += 1;
                    }
                    if j - start >= 8 {
                        out.push_str("[REDACTED]");
                        i = j;
                        continue;
                    }
                }
            }
            let mut matched = false;
            for pfx in prefixes {
                let matches_pfx = if pfx == "AKIA" {
                    input[i..].starts_with(pfx)
                } else {
                    starts_with_ignore_ascii_case(&input[i..], pfx)
                };
                if matches_pfx {
                    let start = i + pfx.len();
                    let mut j = start;
                    while j < bytes.len() && is_token_char(bytes[j]) {
                        j += 1;
                    }
                    let min_tail = if pfx == "AKIA" { 12 } else { 8 };
                    if j - start >= min_tail {
                        out.push_str("[REDACTED]");
                        i = j;
                        matched = true;
                        break;
                    }
                }
            }
            if matched {
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_private_values(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' {
            let key_start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-')
            {
                i += 1;
            }
            let key = &input[key_start..i];
            if key_looks_like_secret_name(key) {
                let mut j = i;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && (bytes[j] == b'=' || bytes[j] == b':') {
                    j += 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < bytes.len() && (bytes[j] == b'\'' || bytes[j] == b'"') {
                        j += 1;
                    }
                    let val_start = j;
                    while j < bytes.len() && is_secret_val_char(bytes[j]) {
                        j += 1;
                    }
                    if j - val_start >= 8 {
                        out.push_str(key);
                        out.push_str("=[REDACTED]");
                        i = j;
                        continue;
                    }
                }
            }
            out.push_str(key);
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn redact_private_paths(input: &str) -> String {
    let prefixes = ["/home/", "/Users/", "/private/", "/mnt/", "/Volumes/"];
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let preceded_by_backtick = i > 0 && bytes[i - 1] == b'`';
        if !preceded_by_backtick {
            if let Some(pfx) = prefixes.iter().find(|p| input[i..].starts_with(**p)) {
                let mut j = i + pfx.len();
                while j < bytes.len()
                    && !bytes[j].is_ascii_whitespace()
                    && bytes[j] != b'`'
                    && bytes[j] != b')'
                {
                    j += 1;
                }
                if j > i + pfx.len() {
                    out.push_str("[REDACTED-PATH]");
                    i = j;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub fn sanitize_finding_for_output(finding: &Value) -> Value {
    fn sanitize_val(v: &Value) -> Value {
        match v {
            Value::String(s) => Value::String(sanitize_finding_text(s)),
            Value::Array(arr) => Value::Array(arr.iter().map(sanitize_val).collect()),
            Value::Object(map) => {
                let mut out = Map::new();
                for (k, val) in map {
                    out.insert(k.clone(), sanitize_val(val));
                }
                Value::Object(out)
            }
            other => other.clone(),
        }
    }
    sanitize_val(finding)
}

pub fn escape_finding_markdown(value: &str) -> String {
    let sanitized = sanitize_finding_text(value);
    let mut escaped = String::with_capacity(sanitized.len());
    for ch in sanitized.chars() {
        if matches!(
            ch,
            '\\' | '`'
                | '*'
                | '{'
                | '}'
                | '['
                | ']'
                | '('
                | ')'
                | '<'
                | '>'
                | '#'
                | '+'
                | '.'
                | '!'
                | '_'
                | '-'
                | '|'
        ) {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    for placeholder in ["[REDACTED-URL]", "[REDACTED-PATH]", "[REDACTED]"] {
        let mut esc_placeholder = String::new();
        for ch in placeholder.chars() {
            if matches!(ch, '[' | ']' | '-') {
                esc_placeholder.push('\\');
            }
            esc_placeholder.push(ch);
        }
        escaped = escaped.replace(&esc_placeholder, placeholder);
    }
    escaped
}

pub fn starts_with_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    haystack.len() >= needle.len()
        && haystack.is_char_boundary(needle.len())
        && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
}

fn is_secret_val_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'+' | b'=' | b':' | b'-')
}

fn key_looks_like_secret_name(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("api_key")
        || lower.contains("api-key")
        || lower.contains("apikey")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("pwd")
}

/// Check whether `path` is ignored by Git inside `target`, matching `localio.check_git_ignored`.
pub fn check_git_ignored(target: &Path, path: &Path) -> String {
    let target = resolve_target(target);
    let path = resolve_target(path);
    let Ok(rel) = path.strip_prefix(&target) else {
        return "outside-target".to_string();
    };
    let output = Command::new("git")
        .arg("-C")
        .arg(&target)
        .args(["check-ignore", "-q", "--"])
        .arg(rel)
        .output();
    match output {
        Ok(out) if out.status.code() == Some(0) => "yes".to_string(),
        Ok(out) if out.status.code() == Some(1) => "no".to_string(),
        _ => "unknown".to_string(),
    }
}

pub fn expand_suppression_fingerprints(
    fingerprints: &BTreeSet<String>,
    migration_map: &BTreeMap<String, String>,
) -> BTreeSet<String> {
    let mut expanded = fingerprints.clone();
    for (legacy, primary) in migration_map {
        if fingerprints.contains(primary) {
            expanded.insert(legacy.clone());
        }
        if fingerprints.contains(legacy) {
            expanded.insert(primary.clone());
        }
    }
    expanded
}
