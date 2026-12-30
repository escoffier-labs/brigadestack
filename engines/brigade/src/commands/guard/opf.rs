//! Optional OPF (Open PII Filter) external CLI detector backend for `brigade guard`.
//!
//! Mirrors `src/brigade/guard/detectors/opf.py` and the OPF pass in
//! `src/brigade/guard/engine.py`: invokes `opf --device <device> -f <tmpfile>`
//! when `--opf` or policy `opf_backend.enabled` is set, emits `opf-pii`,
//! `opf-error`, or `opf-unavailable` findings, and applies OPF redaction when
//! the effective `opf-pii` action is `redact` or `block`.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::commands::expand_user;
use crate::commands::guard::apply_redactions;
use crate::commands::handoff_guard::{Policy, ScanFinding, ScanOptions, ScanResult, scan_text};

const OPF_TIMEOUT: Duration = Duration::from_secs(120);
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Default)]
pub(crate) struct OpfArgs {
    pub enabled: bool,
    pub bin: Option<String>,
    pub device: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct EffectiveOpf {
    pub enabled: bool,
    pub bin: Option<String>,
    pub device: String,
    pub action: &'static str,
}

impl Default for EffectiveOpf {
    fn default() -> Self {
        Self {
            enabled: false,
            bin: None,
            device: "cpu".to_string(),
            action: "warn",
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct OpfResult {
    pub available: bool,
    pub changed: bool,
    pub redacted_text: String,
    pub error: String,
}

#[derive(Default)]
struct PolicyOpfMeta {
    enabled: bool,
    bin: Option<String>,
    device: Option<String>,
    opf_backend_action: Option<&'static str>,
    explicit_opf_rule_action: Option<&'static str>,
    default_pii_action: Option<&'static str>,
}

fn parse_action(raw: &str) -> Option<&'static str> {
    match raw {
        "allow" => Some("allow"),
        "warn" => Some("warn"),
        "redact" => Some("redact"),
        "block" => Some("block"),
        _ => None,
    }
}

fn bundled_policy_json(name: &str) -> Option<&'static str> {
    match name {
        "personal" => Some(include_str!(
            "../../../../../src/brigade/templates/policies/personal.json"
        )),
        "public-repo" => Some(include_str!(
            "../../../../../src/brigade/guard/policies/public-repo.json"
        )),
        "public-content" => Some(include_str!(
            "../../../../../src/brigade/guard/policies/public-content.json"
        )),
        "in-house-repo" => Some(include_str!(
            "../../../../../src/brigade/guard/policies/in-house-repo.json"
        )),
        "openclaw-message" => Some(include_str!(
            "../../../../../src/brigade/guard/policies/openclaw-message.json"
        )),
        "pr-draft" => Some(include_str!(
            "../../../../../src/brigade/guard/policies/pr-draft.json"
        )),
        _ => None,
    }
}

fn load_policy_value(base: &Path, spec: &str) -> Result<Option<(Value, PathBuf)>, String> {
    let looks_like_path = spec.contains('/') || spec.contains('\\') || spec.ends_with(".json");
    if looks_like_path {
        let expanded = expand_user(Path::new(spec));
        let candidate = if expanded.is_absolute() || expanded.is_file() {
            expanded
        } else {
            base.join(spec)
        };
        if !candidate.is_file() {
            return Ok(None);
        }
        let text = std::fs::read_to_string(&candidate)
            .map_err(|err| format!("could not read policy '{spec}': {err}"))?;
        let val: Value = serde_json::from_str(&text)
            .map_err(|err| format!("malformed policy JSON '{spec}': {err}"))?;
        let parent = candidate
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| base.to_path_buf());
        return Ok(Some((val, parent)));
    }

    let safe = spec.trim();
    if safe.is_empty() || safe.contains('/') || safe.contains('\\') || safe.contains("..") {
        return Ok(None);
    }

    let repo_candidate = base
        .join(".brigade")
        .join("policies")
        .join(format!("{safe}.json"));
    if repo_candidate.is_file() {
        let text = std::fs::read_to_string(&repo_candidate)
            .map_err(|err| format!("could not read policy '{spec}': {err}"))?;
        let val: Value = serde_json::from_str(&text)
            .map_err(|err| format!("malformed policy JSON '{spec}': {err}"))?;
        let parent = repo_candidate
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| base.to_path_buf());
        return Ok(Some((val, parent)));
    }

    if let Some(raw) = bundled_policy_json(safe) {
        let val: Value = serde_json::from_str(raw)
            .map_err(|err| format!("invalid bundled policy '{safe}': {err}"))?;
        return Ok(Some((val, base.to_path_buf())));
    }

    Ok(None)
}

fn extract_policy_meta(base: &Path, spec: &str, depth: usize) -> Result<PolicyOpfMeta, String> {
    if depth > 8 {
        return Err(format!("policy extends depth exceeded for '{spec}'"));
    }
    let Some((val, parent)) = load_policy_value(base, spec)? else {
        return Ok(PolicyOpfMeta::default());
    };
    let Some(obj) = val.as_object() else {
        return Err(format!("policy '{spec}' must be a JSON object"));
    };
    let mut meta = match obj.get("extends").and_then(Value::as_str) {
        Some(parent_spec) => extract_policy_meta(&parent, parent_spec, depth + 1)?,
        None => PolicyOpfMeta::default(),
    };
    if let Some(defaults) = obj.get("defaults").and_then(Value::as_object) {
        if let Some(pii) = defaults
            .get("pii")
            .and_then(Value::as_str)
            .and_then(parse_action)
        {
            meta.default_pii_action = Some(pii);
        }
    }
    if let Some(rules_val) = obj.get("rules").filter(|v| !v.is_null()) {
        let Some(rules) = rules_val.as_object() else {
            return Err(format!("policy '{spec}': 'rules' must be a JSON object"));
        };
        if let Some(opf_rule_val) = rules.get("opf-pii").filter(|v| !v.is_null()) {
            let Some(action) = opf_rule_val.as_str().and_then(parse_action) else {
                return Err(format!("policy '{spec}': invalid action for rules.opf-pii"));
            };
            meta.explicit_opf_rule_action = Some(action);
        }
    }
    if let Some(backends_val) = obj.get("backends").filter(|v| !v.is_null()) {
        let Some(backends) = backends_val.as_object() else {
            return Err(format!("policy '{spec}': 'backends' must be a JSON object"));
        };
        if let Some(opf_val) = backends.get("opf").filter(|v| !v.is_null()) {
            let Some(backend) = opf_val.as_object() else {
                return Err(format!(
                    "policy '{spec}': 'backends.opf' must be a JSON object"
                ));
            };
            for key in backend.keys() {
                if !matches!(
                    key.as_str(),
                    "enabled" | "bin" | "device" | "action" | "timeout_s" | "min_score"
                ) {
                    return Err(format!("policy '{spec}': unknown key 'backends.opf.{key}'"));
                }
            }
            if let Some(enabled_val) = backend.get("enabled").filter(|v| !v.is_null()) {
                let Some(enabled) = enabled_val.as_bool() else {
                    return Err(format!(
                        "policy '{spec}': 'backends.opf.enabled' must be a boolean"
                    ));
                };
                meta.enabled = enabled;
            }
            if let Some(bin_val) = backend.get("bin").filter(|v| !v.is_null()) {
                let Some(bin) = bin_val.as_str().filter(|s| !s.is_empty()) else {
                    return Err(format!(
                        "policy '{spec}': 'backends.opf.bin' must be a non-empty string"
                    ));
                };
                meta.bin = Some(bin.to_string());
            }
            if let Some(device_val) = backend.get("device").filter(|v| !v.is_null()) {
                let Some(device) = device_val.as_str().filter(|s| !s.is_empty()) else {
                    return Err(format!(
                        "policy '{spec}': 'backends.opf.device' must be a non-empty string"
                    ));
                };
                meta.device = Some(device.to_string());
            }
            if let Some(action_val) = backend.get("action").filter(|v| !v.is_null()) {
                let Some(action) = action_val.as_str().and_then(parse_action) else {
                    return Err(format!(
                        "policy '{spec}': invalid action for 'backends.opf.action'"
                    ));
                };
                meta.opf_backend_action = Some(action);
                meta.explicit_opf_rule_action = Some(action);
            }
        }
    }
    Ok(meta)
}

pub(crate) fn resolve_effective_opf(
    policy_base: &Path,
    policy_spec: Option<&str>,
    args: &OpfArgs,
) -> Result<EffectiveOpf, String> {
    let meta = match policy_spec {
        Some(spec) => extract_policy_meta(policy_base, spec, 0)?,
        None => PolicyOpfMeta::default(),
    };
    let action = meta
        .explicit_opf_rule_action
        .or(meta.opf_backend_action)
        .or(meta.default_pii_action)
        .unwrap_or("warn");
    Ok(EffectiveOpf {
        enabled: args.enabled || meta.enabled,
        bin: args.bin.clone().or(meta.bin),
        device: args
            .device
            .clone()
            .or(meta.device)
            .unwrap_or_else(|| "cpu".to_string()),
        action,
    })
}

pub(crate) fn default_opf_bin() -> PathBuf {
    if let Ok(env_bin) = std::env::var("CONTENT_GUARD_OPF_BIN") {
        if !env_bin.is_empty() {
            return expand_user(Path::new(&env_bin));
        }
    }
    expand_user(Path::new("~/.opf-venv/bin/opf"))
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

struct TempOpfFile {
    path: PathBuf,
}

impl TempOpfFile {
    fn create(content: &str) -> std::io::Result<Self> {
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        for _ in 0..32 {
            let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!("brigade-guard-opf-{pid}-{nanos}-{seq}.txt"));
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&path) {
                Ok(mut file) => {
                    file.write_all(content.as_bytes())?;
                    file.flush()?;
                    return Ok(Self { path });
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "could not allocate unique temp file for opf",
        ))
    }
}

impl Drop for TempOpfFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

pub(crate) fn run_opf(text: &str, opf_bin: Option<&str>, device: &str) -> OpfResult {
    let opf = match opf_bin {
        Some(raw) if !raw.is_empty() => expand_user(Path::new(raw)),
        _ => default_opf_bin(),
    };
    if !is_executable_file(&opf) {
        return OpfResult {
            available: false,
            changed: false,
            redacted_text: text.to_string(),
            error: format!("opf binary not found: {}", opf.display()),
        };
    }

    let temp_file = match TempOpfFile::create(text) {
        Ok(f) => f,
        Err(err) => {
            return OpfResult {
                available: true,
                changed: false,
                redacted_text: text.to_string(),
                error: err.to_string(),
            };
        }
    };

    let mut child = match Command::new(&opf)
        .args(["--device", device, "-f"])
        .arg(&temp_file.path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(err) => {
            return OpfResult {
                available: true,
                changed: false,
                redacted_text: text.to_string(),
                error: err.to_string(),
            };
        }
    };

    let mut child_stdout = child.stdout.take();
    let mut child_stderr = child.stderr.take();
    let stdout_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = child_stdout.take() {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = child_stderr.take() {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + OPF_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Ok(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(format!(
                        "Command '{}' timed out after {} seconds",
                        opf.display(),
                        OPF_TIMEOUT.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => break Err(err.to_string()),
        }
    };

    let stdout_bytes = stdout_handle.join().unwrap_or_default();
    let stderr_bytes = stderr_handle.join().unwrap_or_default();

    let status = match status {
        Ok(st) => st,
        Err(msg) => {
            return OpfResult {
                available: true,
                changed: false,
                redacted_text: text.to_string(),
                error: msg,
            };
        }
    };

    let stdout_text = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr_text = String::from_utf8_lossy(&stderr_bytes).into_owned();

    if !status.success() {
        let error = if !stderr_text.trim().is_empty() {
            stderr_text.trim().to_string()
        } else if !stdout_text.trim().is_empty() {
            stdout_text.trim().to_string()
        } else {
            "opf failed".to_string()
        };
        return OpfResult {
            available: true,
            changed: false,
            redacted_text: text.to_string(),
            error,
        };
    }

    let changed = stdout_text != text;
    OpfResult {
        available: true,
        changed,
        redacted_text: stdout_text,
        error: String::new(),
    }
}

pub(crate) fn scan_text_with_opf(
    text: &str,
    policy: &Policy,
    options: &ScanOptions,
    opf: &EffectiveOpf,
) -> Result<(ScanResult, String), String> {
    let mut result = scan_text(text, policy, options)?;
    let mut redacted = apply_redactions(text, &result.findings);

    if opf.enabled {
        let opf_res = run_opf(text, opf.bin.as_deref(), &opf.device);
        if opf_res.changed {
            result.findings.push(ScanFinding {
                rule_id: "opf-pii".to_string(),
                category: "pii".to_string(),
                action: opf.action,
                source: "opf",
                line: 1,
                column: 1,
                start: 0,
                end: 0,
                matched: "<OPF_DETECTED_PII>".to_string(),
                replacement: "<PRIVATE_DATA>".to_string(),
                allowed_by: None,
                message: "OPF redacted one or more spans.".to_string(),
            });
            if matches!(opf.action, "redact" | "block") {
                redacted = run_opf(&redacted, opf.bin.as_deref(), &opf.device).redacted_text;
                if redacted != text {
                    result.changed = true;
                }
            }
            if opf.action == "block" {
                result.blocked = true;
            }
        } else if opf_res.available && !opf_res.error.is_empty() {
            result.findings.push(ScanFinding {
                rule_id: "opf-error".to_string(),
                category: "tooling".to_string(),
                action: "warn",
                source: "opf",
                line: 1,
                column: 1,
                start: 0,
                end: 0,
                matched: "opf".to_string(),
                replacement: String::new(),
                allowed_by: None,
                message: opf_res.error,
            });
        } else if !opf_res.available {
            result.findings.push(ScanFinding {
                rule_id: "opf-unavailable".to_string(),
                category: "tooling".to_string(),
                action: "warn",
                source: "opf",
                line: 1,
                column: 1,
                start: 0,
                end: 0,
                matched: "opf".to_string(),
                replacement: String::new(),
                allowed_by: None,
                message: opf_res.error,
            });
        }
        result.findings.sort_by(|a, b| {
            a.line
                .cmp(&b.line)
                .then_with(|| a.column.cmp(&b.column))
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });
    }

    Ok((result, redacted))
}
