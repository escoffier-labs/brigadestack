//! Native Rust implementation of `brigade operator sync-mcp`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use brigade_verify_engine::sha256_hex;
use serde_json::{Map, Value, json};

use crate::CommandOutcome;
use crate::commands::{expand_user, json_pretty};

use super::OperatorSyncMcpArgs;
use super::sync_tools::path_confined_no_symlinks;

#[derive(Debug, Clone)]
struct CanonicalServer {
    name: String,
    transport: String,
    command: Option<String>,
    args: Vec<String>,
    env: BTreeMap<String, Value>,
    url: Option<String>,
    headers: BTreeMap<String, Value>,
    timeout: Option<i64>,
    enabled: bool,
    targets: Option<Vec<String>>,
    bearer_token_env_var: Option<String>,
    http_headers: BTreeMap<String, String>,
    env_http_headers: BTreeMap<String, String>,
    description: String,
    opencode_native: Option<Value>,
}

impl CanonicalServer {
    fn is_remote(&self) -> bool {
        matches!(self.transport.as_str(), "http" | "sse")
    }

    fn targets_harness(&self, harness: &str) -> bool {
        let Some(ref targets) = self.targets else {
            return true;
        };
        let base = harness.strip_suffix("-user").unwrap_or(harness);
        targets.iter().any(|t| t == harness || t == base)
    }

    fn canonical_fingerprint(&self) -> String {
        // Matches Python mcp_adapters.server_to_dict + localio.stable_hash:
        // only non-empty fields are serialized, compact sorted JSON, first 16 hex chars.
        let mut out = Map::new();
        out.insert("transport".to_string(), json!(self.transport));
        out.insert("enabled".to_string(), json!(self.enabled));
        if let Some(ref c) = self.command {
            if !c.is_empty() {
                out.insert("command".to_string(), json!(c));
            }
        }
        if !self.args.is_empty() {
            out.insert("args".to_string(), json!(self.args));
        }
        if !self.env.is_empty() {
            out.insert("env".to_string(), json!(self.env));
        }
        if let Some(ref u) = self.url {
            if !u.is_empty() {
                out.insert("url".to_string(), json!(u));
            }
        }
        if !self.headers.is_empty() {
            out.insert("headers".to_string(), json!(self.headers));
        }
        if let Some(t) = self.timeout {
            out.insert("timeout".to_string(), json!(t));
        }
        if let Some(ref t) = self.targets {
            out.insert("targets".to_string(), json!(t));
        }
        if !self.description.is_empty() {
            out.insert("description".to_string(), json!(self.description));
        }
        if let Some(ref native) = self.opencode_native {
            if native.as_object().is_some_and(|m| !m.is_empty()) {
                out.insert("opencode_native".to_string(), native.clone());
            }
        }
        if !self.http_headers.is_empty() {
            out.insert("http_headers".to_string(), json!(self.http_headers));
        }
        if !self.env_http_headers.is_empty() {
            out.insert("env_http_headers".to_string(), json!(self.env_http_headers));
        }
        if let Some(ref b) = self.bearer_token_env_var {
            if !b.is_empty() {
                out.insert("bearer_token_env_var".to_string(), json!(b));
            }
        }
        stable_hash(&Value::Object(out))
    }
}

fn stable_hash(val: &Value) -> String {
    let hex = sha256_hex(python_canonical_json(val).as_bytes());
    hex.chars().take(16).collect()
}

fn python_json_escape(s: &str) -> String {
    let mut out = String::from("\"");
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) > 0x7f => {
                let cp = c as u32;
                if cp <= 0xffff {
                    out.push_str(&format!("\\u{:04x}", cp));
                } else {
                    let v = cp - 0x10000;
                    out.push_str(&format!(
                        "\\u{:04x}\\u{:04x}",
                        0xd800 + (v >> 10),
                        0xdc00 + (v & 0x3ff)
                    ));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn python_canonical_json(val: &Value) -> String {
    match val {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => python_json_escape(s),
        Value::Array(arr) => {
            let items: Vec<String> = arr.iter().map(python_canonical_json).collect();
            format!("[{}]", items.join(","))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let items: Vec<String> = keys
                .iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        python_json_escape(k),
                        python_canonical_json(&map[*k])
                    )
                })
                .collect();
            format!("{{{}}}", items.join(","))
        }
    }
}

fn fingerprint_ignored_keys(harness: &str) -> &'static [&'static str] {
    match harness {
        "claude" | "claude-user" => &["headersHelper"],
        "devin" | "devin-user" => &[
            "disabled",
            "disabledTools",
            "oauthClientId",
            "oauthClientSecret",
            "oauthResource",
            "oauthScopes",
        ],
        _ => &[],
    }
}

fn blocked_native_keys(harness: &str) -> &'static [&'static str] {
    match harness {
        "codex" | "codex-user" => &["cwd", "env_vars", "oauth_resource"],
        other => fingerprint_ignored_keys(other),
    }
}

fn value_is_truthy(val: &Value) -> bool {
    match val {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

fn modeled_entry_keys(harness: &str) -> &'static [&'static str] {
    match harness {
        "codex" | "codex-user" => &[
            "command", "args", "env", "timeout", "url", "type", "headers",
        ],
        "opencode" | "opencode-user" => &[
            "type",
            "url",
            "command",
            "environment",
            "headers",
            "enabled",
            "timeout",
        ],
        "devin" | "devin-user" => &["command", "args", "env", "url", "transport", "headers"],
        "antigravity" => &[
            "command",
            "args",
            "env",
            "timeout",
            "serverUrl",
            "url",
            "type",
            "headers",
        ],
        _ => &[
            "command", "args", "env", "timeout", "url", "type", "headers",
        ],
    }
}

fn has_blocked_native_keys(harness: &str, val: &Value, owned_clean: bool) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    if blocked_native_keys(harness)
        .iter()
        .any(|k| obj.contains_key(*k))
    {
        return true;
    }
    let modeled = modeled_entry_keys(harness);
    let owned_codex_auth = owned_clean
        && matches!(harness, "codex" | "codex-user")
        && obj.keys().all(|k| {
            modeled.contains(&k.as_str())
                || matches!(
                    k.as_str(),
                    "http_headers" | "env_http_headers" | "bearer_token_env_var"
                )
        });
    if owned_codex_auth {
        return false;
    }
    obj.keys().any(|k| !modeled.contains(&k.as_str()))
}

fn entry_fingerprint(harness: &str, val: &Value) -> String {
    let keys = fingerprint_ignored_keys(harness);
    if keys.is_empty() {
        return stable_hash(val);
    }
    if let Some(obj) = val.as_object() {
        let mut stripped = Map::new();
        for (k, v) in obj {
            if !keys.contains(&k.as_str()) {
                stripped.insert(k.clone(), v.clone());
            }
        }
        return stable_hash(&Value::Object(stripped));
    }
    stable_hash(val)
}

#[derive(Debug, Clone, Copy)]
struct McpAdapter {
    harness: &'static str,
    path: &'static str,
    fmt: &'static str,
    top_key: &'static str,
    user_scope: bool,
    env_style: &'static str,
    remote_url_key: &'static str,
}

const ADAPTERS: &[McpAdapter] = &[
    McpAdapter {
        harness: "claude",
        path: ".mcp.json",
        fmt: "json",
        top_key: "mcpServers",
        user_scope: false,
        env_style: "expand",
        remote_url_key: "url",
    },
    McpAdapter {
        harness: "cursor",
        path: ".cursor/mcp.json",
        fmt: "json",
        top_key: "mcpServers",
        user_scope: false,
        env_style: "expand",
        remote_url_key: "url",
    },
    McpAdapter {
        harness: "codex",
        path: ".codex/config.toml",
        fmt: "toml",
        top_key: "mcp_servers",
        user_scope: false,
        env_style: "passthrough",
        remote_url_key: "url",
    },
    McpAdapter {
        harness: "grok",
        path: ".grok/config.toml",
        fmt: "toml",
        top_key: "mcp_servers",
        user_scope: false,
        env_style: "passthrough",
        remote_url_key: "url",
    },
    McpAdapter {
        harness: "vscode",
        path: ".vscode/mcp.json",
        fmt: "json",
        top_key: "servers",
        user_scope: false,
        env_style: "vscode-inputs",
        remote_url_key: "url",
    },
    McpAdapter {
        harness: "opencode",
        path: "opencode.json",
        fmt: "json",
        top_key: "mcp",
        user_scope: false,
        env_style: "expand",
        remote_url_key: "url",
    },
    McpAdapter {
        harness: "devin",
        path: ".devin/mcp_config.json",
        fmt: "json",
        top_key: "mcpServers",
        user_scope: false,
        env_style: "expand-env",
        remote_url_key: "url",
    },
    McpAdapter {
        harness: "antigravity",
        path: "~/.gemini/config/mcp_config.json",
        fmt: "json",
        top_key: "mcpServers",
        user_scope: true,
        env_style: "expand",
        remote_url_key: "serverUrl",
    },
    McpAdapter {
        harness: "claude-user",
        path: "~/.claude.json",
        fmt: "json",
        top_key: "mcpServers",
        user_scope: true,
        env_style: "expand",
        remote_url_key: "url",
    },
    McpAdapter {
        harness: "cursor-user",
        path: "~/.cursor/mcp.json",
        fmt: "json",
        top_key: "mcpServers",
        user_scope: true,
        env_style: "expand",
        remote_url_key: "url",
    },
    McpAdapter {
        harness: "kimi-user",
        path: "~/.kimi-code/mcp.json",
        fmt: "json",
        top_key: "mcpServers",
        user_scope: true,
        env_style: "expand",
        remote_url_key: "url",
    },
    McpAdapter {
        harness: "opencode-user",
        path: "~/.config/opencode/opencode.json",
        fmt: "json",
        top_key: "mcp",
        user_scope: true,
        env_style: "expand",
        remote_url_key: "url",
    },
    McpAdapter {
        harness: "codex-user",
        path: "~/.codex/config.toml",
        fmt: "toml",
        top_key: "mcp_servers",
        user_scope: true,
        env_style: "passthrough",
        remote_url_key: "url",
    },
    McpAdapter {
        harness: "grok-user",
        path: "~/.grok/config.toml",
        fmt: "toml",
        top_key: "mcp_servers",
        user_scope: true,
        env_style: "passthrough",
        remote_url_key: "url",
    },
    McpAdapter {
        harness: "devin-user",
        path: "~/.config/devin/mcp_config.json",
        fmt: "json",
        top_key: "mcpServers",
        user_scope: true,
        env_style: "expand-env",
        remote_url_key: "url",
    },
];

fn canonical_path(target: &Path) -> PathBuf {
    target.join(".brigade").join("mcp.json")
}

fn state_path(target: &Path) -> PathBuf {
    target.join(".brigade").join("mcp").join("state.json")
}

fn is_valid_env_name(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_high_risk_command(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    lower.contains("rm -rf")
        || lower.contains("sudo ")
        || lower == "sudo"
        || lower.contains("sh -c")
        || lower.contains("bash -c")
        || (lower.contains("curl ") && (lower.contains("| sh") || lower.contains("| bash")))
}

fn is_unsafe_field_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("password")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("credential")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("api-key")
}

fn is_sensitive_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization" | "proxy-authorization" | "cookie" | "set-cookie"
    ) || is_unsafe_field_name(&lower)
}

fn normalize_env_map(raw: Option<&Value>) -> (BTreeMap<String, Value>, Vec<String>) {
    let mut out = BTreeMap::new();
    let mut warns = Vec::new();
    let Some(obj) = raw.and_then(Value::as_object) else {
        return (out, warns);
    };
    for (k, v) in obj {
        if let Some(m) = v.as_object() {
            if let Some(r) = m.get("ref").and_then(Value::as_str) {
                out.insert(k.clone(), json!({"ref": r}));
                continue;
            }
            if let Some(l) = m.get("literal").and_then(Value::as_str) {
                out.insert(k.clone(), json!({"literal": l}));
                continue;
            }
        }
        if let Some(s) = v.as_str() {
            out.insert(k.clone(), json!({"literal": s}));
        } else {
            warns.push(format!("env/header {k} has unsupported value shape"));
        }
    }
    (out, warns)
}

fn load_canonical(target: &Path) -> (BTreeMap<String, CanonicalServer>, Vec<String>, Vec<String>) {
    let path = canonical_path(target);
    let mut servers = BTreeMap::new();
    let mut warnings = Vec::new();
    if !path_confined_no_symlinks(target, &path) {
        return (
            servers,
            vec![format!(
                "refusing to read MCP catalog outside workspace via symlink: {}",
                path.display()
            )],
            warnings,
        );
    }
    if !path.exists() {
        return (
            servers,
            vec![format!(
                "{}: not found (run `brigade mcp init`)",
                path.display()
            )],
            warnings,
        );
    }
    let raw = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(_) => {
            return (
                servers,
                vec![format!("{}: not a valid JSON object", path.display())],
                warnings,
            );
        }
    };
    let doc: Value = match serde_json::from_str::<Value>(&raw) {
        Ok(v) if v.is_object() => v,
        _ => {
            return (
                servers,
                vec![format!("{}: not a valid JSON object", path.display())],
                warnings,
            );
        }
    };
    let Some(raw_servers) = doc.get("servers").and_then(Value::as_object) else {
        return (
            servers,
            vec![format!("{}: missing a 'servers' object", path.display())],
            warnings,
        );
    };
    for (name, val) in raw_servers {
        let Some(obj) = val.as_object() else {
            warnings.push(format!("{name}: not an object, skipped"));
            continue;
        };
        if let Some(native) = obj.get("opencode_native") {
            if !native.is_null() && !native.is_object() {
                return (
                    BTreeMap::new(),
                    vec![format!("{name}: opencode_native must be an object")],
                    warnings,
                );
            }
        }
        let mut transport = obj
            .get("transport")
            .and_then(Value::as_str)
            .unwrap_or("stdio")
            .to_string();
        if !matches!(transport.as_str(), "stdio" | "http" | "sse") {
            warnings.push(format!(
                "{name}: unknown transport '{transport}', defaulting to stdio"
            ));
            transport = "stdio".to_string();
        }
        let (env, env_w) = normalize_env_map(obj.get("env"));
        let (headers, hdr_w) = normalize_env_map(obj.get("headers"));
        for w in env_w.into_iter().chain(hdr_w) {
            warnings.push(format!("{name}: {w}"));
        }
        let bearer_token_env_var = match obj.get("bearer_token_env_var") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if !s.is_empty() => {
                if !is_valid_env_name(s.as_str()) {
                    return (
                        BTreeMap::new(),
                        vec![format!(
                            "{name}: Codex bearer_token_env_var requires an environment variable name"
                        )],
                        warnings,
                    );
                }
                Some(s.clone())
            }
            Some(Value::String(_)) => None,
            _ => {
                return (
                    BTreeMap::new(),
                    vec![format!(
                        "{name}: Codex bearer_token_env_var requires an environment variable name"
                    )],
                    warnings,
                );
            }
        };
        let mut http_headers = BTreeMap::new();
        if let Some(hh) = obj.get("http_headers") {
            if !hh.is_null() {
                let Some(map) = hh.as_object() else {
                    return (
                        BTreeMap::new(),
                        vec![format!("{name}: Codex http_headers requires a string map")],
                        warnings,
                    );
                };
                for (k, v) in map {
                    let Some(s) = v.as_str() else {
                        return (
                            BTreeMap::new(),
                            vec![format!("{name}: Codex http_headers requires a string map")],
                            warnings,
                        );
                    };
                    http_headers.insert(k.clone(), s.to_string());
                }
            }
        }
        let mut env_http_headers = BTreeMap::new();
        if let Some(eh) = obj.get("env_http_headers") {
            if !eh.is_null() {
                let Some(map) = eh.as_object() else {
                    return (
                        BTreeMap::new(),
                        vec![format!(
                            "{name}: Codex env_http_headers requires a string map"
                        )],
                        warnings,
                    );
                };
                for (k, v) in map {
                    let Some(s) = v.as_str() else {
                        return (
                            BTreeMap::new(),
                            vec![format!(
                                "{name}: Codex env_http_headers requires a string map"
                            )],
                            warnings,
                        );
                    };
                    if !is_valid_env_name(s) {
                        return (
                            BTreeMap::new(),
                            vec![format!(
                                "{name}: Codex env_http_headers requires environment variable names; interpolation is unsupported"
                            )],
                            warnings,
                        );
                    }
                    env_http_headers.insert(k.clone(), s.to_string());
                }
            }
        }
        let args = obj
            .get("args")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let targets = obj.get("targets").and_then(Value::as_array).map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        });
        let timeout = obj
            .get("timeout")
            .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)));
        let server = CanonicalServer {
            name: name.clone(),
            transport,
            command: obj
                .get("command")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            args,
            env,
            url: obj
                .get("url")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            headers,
            timeout,
            enabled: obj.get("enabled").and_then(Value::as_bool).unwrap_or(true),
            targets,
            bearer_token_env_var,
            http_headers,
            env_http_headers,
            description: obj
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            opencode_native: obj
                .get("opencode_native")
                .filter(|v| v.is_object())
                .cloned(),
        };
        servers.insert(name.clone(), server);
    }
    (servers, Vec::new(), warnings)
}

fn validate_server(server: &CanonicalServer) -> Vec<(&'static str, String)> {
    let mut issues = Vec::new();
    if server.is_remote() {
        if server.url.is_none() {
            issues.push((
                "error",
                format!("{}: remote transport requires a url", server.name),
            ));
        }
    } else {
        match server.command.as_deref() {
            None => issues.push((
                "error",
                format!("{}: stdio transport requires a command", server.name),
            )),
            Some(cmd) if is_high_risk_command(cmd) => issues.push((
                "error",
                format!("{}: command shape is high risk", server.name),
            )),
            _ => {}
        }
    }
    if server.timeout.is_none() {
        issues.push(("warn", format!("{}: no timeout set", server.name)));
    }
    for (k, v) in &server.env {
        if v.get("literal").is_some() && is_unsafe_field_name(k) {
            issues.push((
                "warn",
                format!(
                    "{}: env {} is an inlined secret; prefer {{\"ref\": ...}}",
                    server.name, k
                ),
            ));
        }
    }
    for (k, v) in &server.headers {
        if v.get("literal").is_some() && is_sensitive_header(k) {
            issues.push((
                "warn",
                format!(
                    "{}: headers {} is an inlined secret; prefer {{\"ref\": ...}}",
                    server.name, k
                ),
            ));
        }
    }
    for k in server.http_headers.keys() {
        if is_sensitive_header(k) {
            issues.push((
                "warn",
                format!(
                    "{}: http_headers {} is an inlined secret; prefer env_http_headers",
                    server.name, k
                ),
            ));
        }
    }
    issues
}

fn configured_harnesses(target: &Path) -> Option<BTreeSet<String>> {
    let raw = std::fs::read_to_string(target.join(".brigade").join("config.json")).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    let arr = val.get("harnesses")?.as_array()?;
    Some(
        arr.iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
    )
}

fn active_adapters(target: &Path, user_scope: bool) -> Vec<&'static McpAdapter> {
    let configured = configured_harnesses(target);
    let mut out = Vec::new();
    for adapter in ADAPTERS {
        if adapter.user_scope && !user_scope {
            continue;
        }
        if adapter.harness == "cursor-user" {
            continue;
        }
        if adapter.harness == "vscode" && !target.join(".vscode").is_dir() {
            continue;
        }
        if !adapter.user_scope && adapter.harness != "vscode" {
            if let Some(ref cfg) = configured {
                let base = adapter
                    .harness
                    .strip_suffix("-user")
                    .unwrap_or(adapter.harness);
                if !cfg.contains(adapter.harness) && !cfg.contains(base) {
                    continue;
                }
            }
        }
        out.push(adapter);
    }
    out
}

fn adapter_file_path(target: &Path, adapter: &McpAdapter) -> PathBuf {
    if adapter.path.starts_with("~/") {
        expand_user(Path::new(adapter.path))
    } else {
        target.join(adapter.path)
    }
}

fn render_env_ref(var: &str, env_style: &str) -> String {
    match env_style {
        "vscode-inputs" => format!("${{input:{var}}}"),
        "expand-env" => format!("${{env:{var}}}"),
        _ => format!("${{{var}}}"),
    }
}

fn emit_env_map(map: &BTreeMap<String, Value>, env_style: &str) -> Map<String, Value> {
    let mut out = Map::new();
    for (k, v) in map {
        if let Some(r) = v.get("ref").and_then(Value::as_str) {
            out.insert(k.clone(), json!(render_env_ref(r, env_style)));
        } else if let Some(l) = v.get("literal").and_then(Value::as_str) {
            out.insert(k.clone(), json!(l));
        }
    }
    out
}

/// Shared projection of server headers + Codex-native auth carriers for non-Codex harnesses.
/// Mirrors Python mcp_adapters._emit_headers and refuses unrepresentable native semantics.
fn emit_headers(server: &CanonicalServer, env_style: &str) -> Result<Map<String, Value>, String> {
    let mut native_names: Vec<String> = Vec::new();
    for k in server
        .http_headers
        .keys()
        .chain(server.env_http_headers.keys())
    {
        native_names.push(k.to_ascii_lowercase());
    }
    if server.bearer_token_env_var.is_some() {
        native_names.push("authorization".to_string());
    }
    let unique: BTreeSet<String> = native_names.iter().cloned().collect();
    if unique.len() != native_names.len() || server.http_headers.values().any(|v| v.contains("${"))
    {
        return Err(
            "cannot preserve Codex native header semantics in this harness; scope the server to Codex"
                .to_string(),
        );
    }
    let mut out = Map::new();
    let generic = server
        .headers
        .iter()
        .filter(|(k, _)| !unique.contains(&k.to_ascii_lowercase()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect::<BTreeMap<_, _>>();
    for (k, v) in emit_env_map(&generic, env_style) {
        out.insert(k, v);
    }
    for (k, v) in &server.http_headers {
        out.insert(k.clone(), json!(v));
    }
    for (k, v) in &server.env_http_headers {
        out.insert(k.clone(), json!(render_env_ref(v, env_style)));
    }
    if let Some(ref b) = server.bearer_token_env_var {
        out.insert(
            "Authorization".to_string(),
            json!(format!("Bearer {}", render_env_ref(b, env_style))),
        );
    }
    Ok(out)
}

fn parse_ref_template(text: &str) -> Option<&str> {
    let inner = text.strip_prefix("${")?.strip_suffix('}')?;
    let var = inner.strip_prefix("input:").unwrap_or(inner);
    if is_valid_env_name(var) {
        Some(var)
    } else {
        None
    }
}

fn project_codex_remote(
    server: &CanonicalServer,
    adapter: &McpAdapter,
    obj: &mut Map<String, Value>,
) -> Result<(), String> {
    let native_http = server.http_headers.clone();
    let native_env = server.env_http_headers.clone();
    let native_bearer = server.bearer_token_env_var.clone();
    let mut explicit: BTreeSet<String> = native_http
        .keys()
        .chain(native_env.keys())
        .map(|k| k.to_ascii_lowercase())
        .collect();
    if native_bearer.is_some() {
        explicit.insert("authorization".to_string());
    }
    let mut static_headers: BTreeMap<String, String> = BTreeMap::new();
    let mut env_headers: BTreeMap<String, String> = BTreeMap::new();
    let mut generic_bearer: Option<String> = None;
    for (k, v) in &server.headers {
        if explicit.contains(&k.to_ascii_lowercase()) {
            continue;
        }
        if let Some(r) = v.get("ref").and_then(Value::as_str) {
            if !is_valid_env_name(r) {
                return Err(
                    "Codex header ref requires an environment variable name; interpolation is unsupported"
                        .to_string(),
                );
            }
            env_headers.insert(k.clone(), r.to_string());
            continue;
        }
        let literal = v.get("literal").and_then(Value::as_str).unwrap_or("");
        if let Some(var) = parse_ref_template(literal) {
            if !literal.starts_with("${input:") {
                env_headers.insert(k.clone(), var.to_string());
                continue;
            }
            return Err(
                "Codex headers contain unsupported interpolation; use native header or bearer environment references"
                    .to_string(),
            );
        }
        if k.eq_ignore_ascii_case("authorization") {
            if let Some(rest) = literal.strip_prefix("Bearer ") {
                if let Some(var) = parse_ref_template(rest) {
                    if !rest.starts_with("${input:") {
                        generic_bearer = Some(var.to_string());
                        continue;
                    }
                }
            }
        }
        if literal.contains("${") {
            return Err(
                "Codex headers contain unsupported interpolation; use native header or bearer environment references"
                    .to_string(),
            );
        }
        static_headers.insert(k.clone(), literal.to_string());
    }
    for (k, v) in &native_http {
        static_headers.insert(k.clone(), v.clone());
    }
    for (k, v) in &native_env {
        env_headers.insert(k.clone(), v.clone());
    }
    let token = native_bearer.or(generic_bearer);
    if let Some(ref bv) = token {
        obj.insert("bearer_token_env_var".to_string(), json!(bv));
    }
    if !static_headers.is_empty() {
        obj.insert("http_headers".to_string(), json!(static_headers));
    }
    if !env_headers.is_empty() {
        obj.insert("env_http_headers".to_string(), json!(env_headers));
    }
    let _ = adapter;
    Ok(())
}

fn project_server_entry(server: &CanonicalServer, adapter: &McpAdapter) -> Result<Value, String> {
    if server
        .opencode_native
        .as_ref()
        .is_some_and(|v| v.as_object().is_some_and(|m| !m.is_empty()))
    {
        return Err(
            "server.opencode_native metadata is not supported by native sync-mcp; reconcile manually with Python or remove the metadata"
                .to_string(),
        );
    }
    if !server.is_remote()
        && (!server.headers.is_empty()
            || !server.http_headers.is_empty()
            || !server.env_http_headers.is_empty()
            || server.bearer_token_env_var.is_some())
    {
        return Err(
            "stdio MCP server carries remote auth fields; refusing unsupported projection"
                .to_string(),
        );
    }
    let mut obj = Map::new();
    if adapter.harness == "opencode" || adapter.harness == "opencode-user" {
        if server.is_remote() {
            obj.insert("type".to_string(), json!("remote"));
            if let Some(ref u) = server.url {
                obj.insert("url".to_string(), json!(u));
            }
            let headers = emit_headers(server, adapter.env_style)?;
            if !headers.is_empty() {
                obj.insert("headers".to_string(), Value::Object(headers));
            }
        } else {
            obj.insert("type".to_string(), json!("local"));
            let mut cmd_vec = Vec::new();
            if let Some(ref c) = server.command {
                cmd_vec.push(json!(c));
            }
            for a in &server.args {
                cmd_vec.push(json!(a));
            }
            obj.insert("command".to_string(), Value::Array(cmd_vec));
            if !server.env.is_empty() {
                obj.insert(
                    "environment".to_string(),
                    Value::Object(emit_env_map(&server.env, adapter.env_style)),
                );
            }
        }
        obj.insert("enabled".to_string(), json!(server.enabled));
        if let Some(t) = server.timeout {
            let ms = t
                .checked_mul(1000)
                .ok_or_else(|| "OpenCode timeout milliseconds overflow".to_string())?;
            obj.insert("timeout".to_string(), json!(ms));
        }
        return Ok(Value::Object(obj));
    }

    if server.is_remote() {
        if adapter.harness == "devin" || adapter.harness == "devin-user" {
            obj.insert("transport".to_string(), json!(server.transport));
        } else if adapter.remote_url_key == "url" {
            obj.insert("type".to_string(), json!(server.transport));
        }
        if let Some(ref u) = server.url {
            obj.insert(adapter.remote_url_key.to_string(), json!(u));
        }
        if adapter.harness == "codex" || adapter.harness == "codex-user" {
            project_codex_remote(server, adapter, &mut obj)?;
        } else {
            let headers = emit_headers(server, adapter.env_style)?;
            if !headers.is_empty() {
                obj.insert("headers".to_string(), Value::Object(headers));
            }
        }
    } else {
        if adapter.harness == "vscode" {
            obj.insert("type".to_string(), json!("stdio"));
        }
        if let Some(ref c) = server.command {
            obj.insert("command".to_string(), json!(c));
        }
        if !server.args.is_empty() {
            obj.insert("args".to_string(), json!(server.args));
        }
        if !server.env.is_empty() {
            obj.insert(
                "env".to_string(),
                Value::Object(emit_env_map(&server.env, adapter.env_style)),
            );
        }
    }
    if let Some(t) = server.timeout {
        if !server.is_remote() && !matches!(adapter.harness, "vscode" | "devin" | "devin-user") {
            obj.insert("timeout".to_string(), json!(t));
        }
    }
    Ok(Value::Object(obj))
}

fn parse_json_object(text: &str, path: &Path) -> Result<Map<String, Value>, String> {
    let parsed: Value = serde_json::from_str(text).map_err(|err| {
        format!(
            "native_config_malformed: invalid JSON in {}: {err}",
            path.display()
        )
    })?;
    parsed.as_object().cloned().ok_or_else(|| {
        format!(
            "native_config_malformed: {} root must be an object",
            path.display()
        )
    })
}

fn toml_to_json_object(text: &str, path: &Path) -> Result<Map<String, Value>, String> {
    let parsed: toml::Value = toml::from_str(text).map_err(|err| {
        format!(
            "native_config_malformed: invalid TOML in {}: {err}",
            path.display()
        )
    })?;
    let jval = serde_json::to_value(parsed).map_err(|err| {
        format!(
            "native_config_malformed: invalid TOML in {}: {err}",
            path.display()
        )
    })?;
    jval.as_object().cloned().ok_or_else(|| {
        format!(
            "native_config_malformed: {} root must be a table",
            path.display()
        )
    })
}

fn read_native_servers(
    path: &Path,
    adapter: &McpAdapter,
) -> Result<BTreeMap<String, Value>, String> {
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let raw = std::fs::read_to_string(path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok(BTreeMap::new());
    }
    let root = if adapter.fmt == "toml" {
        toml_to_json_object(&raw, path)?
    } else {
        parse_json_object(&raw, path)?
    };
    if matches!(adapter.harness, "opencode" | "opencode-user")
        && root
            .get("mcp")
            .and_then(Value::as_object)
            .is_some_and(|mcp| mcp.get("servers").is_some_and(Value::is_object))
    {
        return Err(format!(
            "{}: nested OpenCode mcp.servers layout is not supported by native sync-mcp; refusing to modify",
            path.display()
        ));
    }
    let Some(section_val) = root.get(adapter.top_key) else {
        return Ok(BTreeMap::new());
    };
    let Some(tbl) = section_val.as_object() else {
        return Err(format!(
            "native_config_malformed: {} '{}' section must be an object/table",
            path.display(),
            adapter.top_key
        ));
    };
    let mut map = BTreeMap::new();
    for (k, v) in tbl {
        if matches!(adapter.harness, "opencode" | "opencode-user")
            && k == "timeout"
            && !v.is_object()
        {
            continue;
        }
        if !v.is_object() {
            return Err(format!(
                "native_config_malformed: {} server '{}' must be an object/table",
                path.display(),
                k
            ));
        }
        map.insert(k.clone(), v.clone());
    }
    if adapter.harness == "vscode" {
        validate_vscode_inputs(&root, path)?;
    }
    Ok(map)
}

fn validate_vscode_inputs(root: &Map<String, Value>, path: &Path) -> Result<(), String> {
    if let Some(inputs) = root.get("inputs") {
        let Some(arr) = inputs.as_array() else {
            return Err(format!(
                "native_config_malformed: {} 'inputs' must be an array",
                path.display()
            ));
        };
        for item in arr {
            let Some(obj) = item.as_object() else {
                return Err(format!(
                    "native_config_malformed: {} 'inputs' entries must be objects",
                    path.display()
                ));
            };
            if !obj.get("id").is_some_and(Value::is_string) {
                return Err(format!(
                    "native_config_malformed: {} 'inputs' entry id must be a string",
                    path.display()
                ));
            }
        }
    }
    Ok(())
}

fn merge_vscode_inputs(root: &mut Map<String, Value>, section: &Map<String, Value>) {
    let mut referenced = BTreeSet::new();
    for server in section.values() {
        let Some(obj) = server.as_object() else {
            continue;
        };
        for field in ["env", "headers"] {
            if let Some(vals) = obj.get(field).and_then(Value::as_object) {
                for val in vals.values() {
                    let Some(s) = val.as_str() else {
                        continue;
                    };
                    let mut rest = s;
                    while let Some(pos) = rest.find("${input:") {
                        let after = &rest[pos + "${input:".len()..];
                        let Some(end) = after.find('}') else {
                            break;
                        };
                        let name = &after[..end];
                        let valid = !name.is_empty()
                            && name
                                .chars()
                                .next()
                                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
                        if valid {
                            referenced.insert(name.to_string());
                        }
                        rest = if end < after.len() {
                            &after[end + 1..]
                        } else {
                            ""
                        };
                    }
                }
            }
        }
    }
    if referenced.is_empty() {
        return;
    }
    let mut inputs: Vec<Value> = root
        .get("inputs")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter(|v| v.is_object()).cloned().collect())
        .unwrap_or_default();
    let have: BTreeSet<String> = inputs
        .iter()
        .filter_map(|v| v.get("id").and_then(Value::as_str).map(str::to_string))
        .collect();
    for var in referenced {
        if !have.contains(&var) {
            inputs.push(json!({
                "id": var,
                "type": "promptString",
                "description": format!("{var} for MCP"),
                "password": true,
            }));
        }
    }
    root.insert("inputs".to_string(), Value::Array(inputs));
}

fn toml_quote_key(key: &str) -> String {
    if !key.is_empty()
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        key.to_string()
    } else {
        serde_json::to_string(key).unwrap_or_else(|_| "\"\"".to_string())
    }
}

fn toml_inline_value(val: &Value) -> Result<String, String> {
    match val {
        Value::String(s) => Ok(serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())),
        Value::Bool(b) => Ok(b.to_string()),
        Value::Number(n) => Ok(n.to_string()),
        Value::Array(arr) => {
            let mut parts = Vec::new();
            for item in arr {
                parts.push(toml_inline_value(item)?);
            }
            Ok(format!("[{}]", parts.join(", ")))
        }
        Value::Object(map) => {
            let mut parts = Vec::new();
            for (k, v) in map {
                parts.push(format!("{} = {}", toml_quote_key(k), toml_inline_value(v)?));
            }
            Ok(format!("{{ {} }}", parts.join(", ")))
        }
        Value::Null => Err("null cannot be represented in TOML".to_string()),
    }
}

fn render_toml_table(key: &str, name: &str, val: &Value) -> Result<String, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| format!("MCP server {name} projection must be an object"))?;
    let mut out = format!("[{}.{}]\n", key, toml_quote_key(name));
    for (field, value) in obj {
        out.push_str(&format!(
            "{} = {}\n",
            toml_quote_key(field),
            toml_inline_value(value)?
        ));
    }
    Ok(out)
}

fn toml_split_path(inner: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            if q == '"' && c == '\\' {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            } else if c == q {
                quote = None;
            } else {
                cur.push(c);
            }
        } else if c == '"' || c == '\'' {
            quote = Some(c);
        } else if c == '.' {
            parts.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    parts.push(cur.trim().to_string());
    parts
}

fn codex_table_server_name(header: &str, top_key: &str) -> Option<String> {
    let trimmed = header.trim_start();
    if !trimmed.starts_with('[') {
        return None;
    }
    let chars: Vec<char> = trimmed.chars().collect();
    let mut quote: Option<char> = None;
    let mut close = None;
    let mut idx = 1;
    while idx < chars.len() {
        let c = chars[idx];
        if let Some(q) = quote {
            if q == '"' && c == '\\' {
                idx += 1;
            } else if c == q {
                quote = None;
            }
        } else if c == '"' || c == '\'' {
            quote = Some(c);
        } else if c == ']' {
            close = Some(idx);
            break;
        }
        idx += 1;
    }
    let close = close?;
    let mut inner: String = chars[1..close].iter().collect();
    if let Some(stripped) = inner.strip_prefix('[') {
        inner = stripped.to_string();
    }
    let parts = toml_split_path(&inner);
    if parts.len() < 2 || parts[0] != top_key {
        return None;
    }
    Some(parts[1].clone())
}

fn toml_scan_line(line: &str, multiline: &mut Option<char>) {
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if let Some(q) = *multiline {
            if q == '"' && chars[i] == '\\' {
                i += 2;
                continue;
            }
            if i + 2 < chars.len() && chars[i] == q && chars[i + 1] == q && chars[i + 2] == q {
                *multiline = None;
                i += 3;
                continue;
            }
            i += 1;
            continue;
        }
        let c = chars[i];
        if c == '#' {
            break;
        }
        if c == '"' || c == '\'' {
            if i + 2 < chars.len() && chars[i + 1] == c && chars[i + 2] == c {
                *multiline = Some(c);
                i += 3;
                continue;
            }
            let q = c;
            i += 1;
            while i < chars.len() {
                if q == '"' && chars[i] == '\\' {
                    i += 2;
                    continue;
                }
                if chars[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        i += 1;
    }
}

fn render_surgical_toml(
    existing: Option<&str>,
    top_key: &str,
    upserts: &BTreeMap<String, Value>,
    removes: &BTreeSet<String>,
) -> Result<String, String> {
    let mut kept: Vec<String> = Vec::new();
    let mut insert_at: Option<usize> = None;
    let preamble_trim: Option<String>;
    if let Some(text) = existing {
        let mut blocks: Vec<(Option<String>, String)> = Vec::new();
        let mut preamble = String::new();
        let mut current: Option<(Option<String>, String)> = None;
        let mut multiline: Option<char> = None;
        for line in text.split_inclusive('\n') {
            let starts_header = multiline.is_none() && line.trim_start().starts_with('[');
            if starts_header {
                if let Some(block) = current.take() {
                    blocks.push(block);
                }
                let name = codex_table_server_name(line, top_key);
                current = Some((name, line.to_string()));
            } else if let Some((_, ref mut body)) = current {
                body.push_str(line);
            } else {
                preamble.push_str(line);
            }
            if multiline.is_none() || starts_header {
                // scan only content lines/headers; a header line has no multiline string
                if !starts_header {
                    toml_scan_line(line, &mut multiline);
                }
            } else {
                toml_scan_line(line, &mut multiline);
            }
        }
        if let Some(block) = current.take() {
            blocks.push(block);
        }
        for (name, body) in blocks {
            if let Some(ref server_name) = name {
                if upserts.contains_key(server_name) || removes.contains(server_name) {
                    if insert_at.is_none() {
                        insert_at = Some(kept.len());
                    }
                    continue;
                }
            }
            kept.push(body.trim_end_matches('\n').to_string());
        }
        preamble_trim = if preamble.trim().is_empty() {
            None
        } else {
            Some(preamble.trim_end_matches('\n').to_string())
        };
    } else {
        preamble_trim = None;
    }
    let mut rendered_tables = Vec::new();
    for (name, val) in upserts {
        rendered_tables.push(render_toml_table(top_key, name, val)?);
    }
    let idx = insert_at.unwrap_or(kept.len()).min(kept.len());
    let mut kept_trim: Vec<String> = kept
        .into_iter()
        .map(|b| b.trim_end_matches('\n').to_string())
        .filter(|b| !b.trim().is_empty())
        .collect();
    let insert_idx = idx.min(kept_trim.len());
    let table_sections: Vec<String> = rendered_tables
        .into_iter()
        .map(|t| t.trim_end_matches('\n').to_string())
        .collect();
    kept_trim.splice(insert_idx..insert_idx, table_sections);
    if let Some(p) = preamble_trim {
        kept_trim.insert(0, p);
    }
    let rendered = if kept_trim.is_empty() {
        String::new()
    } else {
        format!("{}\n", kept_trim.join("\n\n"))
    };
    if !rendered.trim().is_empty() {
        toml::from_str::<toml::Value>(&rendered).map_err(|err| {
            format!(
                "surgical TOML rewrite would produce invalid TOML; refusing to overwrite: {err}"
            )
        })?;
    }
    Ok(rendered)
}

fn write_native_servers(
    target: &Path,
    path: &Path,
    adapter: &McpAdapter,
    upserts: &BTreeMap<String, Value>,
    removes: &BTreeSet<String>,
) -> Result<(), String> {
    if !adapter.user_scope && !path_confined_no_symlinks(target, path) {
        return Err(format!(
            "refusing to write MCP config outside workspace via symlink: {}",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
    }
    if !adapter.user_scope && !path_confined_no_symlinks(target, path) {
        return Err(format!(
            "refusing to write MCP config outside workspace via symlink: {}",
            path.display()
        ));
    }
    if adapter.fmt == "toml" {
        let existing_raw = if path.exists() {
            let raw = std::fs::read_to_string(path)
                .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
            if raw.trim().is_empty() {
                None
            } else {
                let parsed: toml::Value = toml::from_str(&raw).map_err(|err| {
                    format!(
                        "native_config_malformed: invalid TOML in {}: {err}",
                        path.display()
                    )
                })?;
                let root = parsed.as_table().ok_or_else(|| {
                    format!(
                        "native_config_malformed: non-table root in {}",
                        path.display()
                    )
                })?;
                if let Some(section) = root.get(adapter.top_key) {
                    let table = section.as_table().ok_or_else(|| {
                        format!(
                            "native_config_malformed: {} '{}' section must be a table",
                            path.display(),
                            adapter.top_key
                        )
                    })?;
                    for (name, val) in table {
                        if !val.is_table() {
                            return Err(format!(
                                "native_config_malformed: {} server '{}' must be a table",
                                path.display(),
                                name
                            ));
                        }
                    }
                }
                Some(raw)
            }
        } else {
            None
        };
        let rendered =
            render_surgical_toml(existing_raw.as_deref(), adapter.top_key, upserts, removes)?;
        std::fs::write(path, rendered)
            .map_err(|err| format!("failed to write {}: {err}", path.display()))?;
        return Ok(());
    }

    let mut root: Map<String, Value> = if path.exists() {
        let raw = std::fs::read_to_string(path)
            .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
        if raw.trim().is_empty() {
            Map::new()
        } else {
            parse_json_object(&raw, path)?
        }
    } else {
        Map::new()
    };
    if matches!(adapter.harness, "opencode" | "opencode-user")
        && root
            .get("mcp")
            .and_then(Value::as_object)
            .is_some_and(|mcp| mcp.get("servers").is_some_and(Value::is_object))
    {
        return Err(format!(
            "{}: nested OpenCode mcp.servers layout is not supported by native sync-mcp; refusing to modify",
            path.display()
        ));
    }
    let mut section = match root.remove(adapter.top_key) {
        None => Map::new(),
        Some(Value::Object(m)) => m,
        Some(_) => {
            return Err(format!(
                "native_config_malformed: {} '{}' section must be an object",
                path.display(),
                adapter.top_key
            ));
        }
    };
    for (name, val) in &section {
        if matches!(adapter.harness, "opencode" | "opencode-user")
            && name == "timeout"
            && !val.is_object()
        {
            continue;
        }
        if !val.is_object() {
            return Err(format!(
                "native_config_malformed: {} server '{}' must be an object",
                path.display(),
                name
            ));
        }
    }
    if adapter.harness == "vscode" {
        validate_vscode_inputs(&root, path)?;
    }
    for name in removes {
        section.remove(name);
    }
    for (name, val) in upserts {
        if matches!(adapter.harness, "opencode" | "opencode-user")
            && name == "timeout"
            && section.get(name).is_some_and(|v| !v.is_object())
        {
            return Err(format!(
                "{}: OpenCode server 'timeout' would overwrite scalar mcp.timeout setting",
                path.display()
            ));
        }
        section.insert(name.clone(), val.clone());
    }
    if adapter.harness == "vscode" {
        merge_vscode_inputs(&mut root, &section);
    }
    root.insert(adapter.top_key.to_string(), Value::Object(section));
    let rendered = format!("{}\n", json_pretty(&Value::Object(root)));
    std::fs::write(path, rendered)
        .map_err(|err| format!("failed to write {}: {err}", path.display()))?;
    Ok(())
}

fn load_state(target: &Path) -> Result<Value, String> {
    let path = state_path(target);
    if !path_confined_no_symlinks(target, &path) {
        return Err(format!(
            "refusing to read MCP state outside workspace via symlink: {}",
            path.display()
        ));
    }
    if let Ok(raw) = std::fs::read_to_string(&path) {
        if let Ok(val) = serde_json::from_str::<Value>(&raw) {
            if val.get("ownership").is_some_and(Value::is_object) {
                return Ok(val);
            }
        }
    }
    Ok(json!({"version": 1, "ownership": {}}))
}

fn save_state(target: &Path, state: &Value) -> Result<(), String> {
    let path = state_path(target);
    if !path_confined_no_symlinks(target, &path) {
        return Err(format!(
            "refusing to write MCP state outside workspace via symlink: {}",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
    }
    if !path_confined_no_symlinks(target, &path) {
        return Err(format!(
            "refusing to write MCP state outside workspace via symlink: {}",
            path.display()
        ));
    }
    std::fs::write(&path, format!("{}\n", json_pretty(state)))
        .map_err(|err| format!("failed to write {}: {err}", path.display()))
}

fn run_doctor(target: &Path) -> (u8, Value, BTreeMap<String, CanonicalServer>) {
    let (servers, errors, warnings) = load_canonical(target);
    let mut issues = Vec::new();
    for e in errors {
        issues.push(json!({"severity": "error", "message": e}));
    }
    for w in warnings {
        issues.push(json!({"severity": "warn", "message": w}));
    }
    for server in servers.values() {
        for (sev, msg) in validate_server(server) {
            issues.push(json!({"severity": sev, "message": msg}));
        }
    }
    let valid = !issues
        .iter()
        .any(|i| i.get("severity").and_then(Value::as_str) == Some("error"));
    let payload = json!({
        "valid": valid,
        "canonical_path": canonical_path(target).display().to_string(),
        "server_count": servers.len(),
        "issues": issues,
    });
    (if valid { 0 } else { 1 }, payload, servers)
}

pub(crate) fn run_sync_mcp(args: &OperatorSyncMcpArgs) -> CommandOutcome {
    let target = std::fs::canonicalize(expand_user(&args.target))
        .unwrap_or_else(|_| expand_user(&args.target));
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }
    let (doctor_rc, doctor_payload, servers) = run_doctor(&target);
    if doctor_rc != 0 {
        let payload = json!({
            "target": target.display().to_string(),
            "write": args.write,
            "doctor": doctor_payload,
            "sync": Value::Null,
            "status": "warn",
        });
        if args.json {
            return CommandOutcome {
                exit_code: 1,
                stdout: Some(json_pretty(&payload)),
                stderr: None,
            };
        }
        let mut lines = vec![
            format!("operator sync-mcp: {}", target.display()),
            "doctor: failed".to_string(),
        ];
        if let Some(issues) = payload["doctor"]["issues"].as_array() {
            for issue in issues {
                if issue.get("severity").and_then(Value::as_str) == Some("error") {
                    lines.push(format!(
                        "error: {}",
                        issue.get("message").and_then(Value::as_str).unwrap_or("")
                    ));
                }
            }
        }
        return CommandOutcome {
            exit_code: 1,
            stdout: Some(lines.join("\n")),
            stderr: None,
        };
    }

    let adapters = active_adapters(&target, args.user_scope);
    let mut state = match load_state(&target) {
        Ok(v) => v,
        Err(err) => {
            let payload = json!({
                "target": target.display().to_string(),
                "write": args.write,
                "doctor": {
                    "valid": doctor_payload["valid"],
                    "server_count": doctor_payload["server_count"],
                },
                "sync": {
                    "target": target.display().to_string(),
                    "wrote": false,
                    "files_written": [],
                    "errors": [err.clone()],
                    "terminal_state": "error",
                },
                "status": "warn",
            });
            return CommandOutcome {
                exit_code: 1,
                stdout: Some(if args.json {
                    json_pretty(&payload)
                } else {
                    format!("operator sync-mcp: {}\nerror: {err}", target.display())
                }),
                stderr: None,
            };
        }
    };
    let mut items = Vec::new();
    let mut counts = BTreeMap::from([
        ("create", 0usize),
        ("update", 0usize),
        ("conflict", 0usize),
        ("remove", 0usize),
        ("unchanged", 0usize),
        ("skip", 0usize),
    ]);
    let mut files_written = Vec::new();
    let mut destination_files = Vec::new();
    let mut stdio_exposures = Vec::new();
    let mut gated_harnesses = Vec::new();
    type PlannedMcpWrite = (
        &'static McpAdapter,
        PathBuf,
        BTreeMap<String, Value>,
        BTreeSet<String>,
    );
    let mut planned_writes: Vec<PlannedMcpWrite> = Vec::new();
    let mut dead_ownership: Vec<(String, String, Vec<String>)> = Vec::new();
    let mut reconcile_ownership: Vec<(String, String, String, String, String)> = Vec::new();

    if args.user_scope {
        for adapter in &adapters {
            destination_files.push(adapter_file_path(&target, adapter).display().to_string());
            if !adapter.user_scope {
                continue;
            }
            for server in servers.values() {
                if args.write
                    && !args.allow_global_stdio
                    && server.enabled
                    && !server.is_remote()
                    && server.targets_harness(adapter.harness)
                    && !gated_harnesses.contains(&adapter.harness.to_string())
                {
                    gated_harnesses.push(adapter.harness.to_string());
                }
            }
        }
        let mut errors = vec![
            "refusing unported user-scoped targets openclaw, hermes; native sync-mcp is fail-closed for them"
                .to_string(),
        ];
        if !gated_harnesses.is_empty() {
            errors.push(format!(
                "refusing to write stdio MCP server(s) to user-scoped config ({}); operator review required",
                gated_harnesses.join(", ")
            ));
        }
        let terminal_state = "error";
        let sync_payload = json!({
            "target": target.display().to_string(),
            "source_catalog": canonical_path(&target).display().to_string(),
            "destination_files": destination_files,
            "harnesses": adapters.iter().map(|a| a.harness).collect::<Vec<_>>(),
            "wrote": false,
            "files_written": [],
            "stdio_exposures": stdio_exposures,
            "items": items,
            "counts": counts,
            "errors": errors,
            "terminal_state": terminal_state,
        });
        let payload = json!({
            "target": target.display().to_string(),
            "write": args.write,
            "doctor": {
                "valid": doctor_payload["valid"],
                "server_count": doctor_payload["server_count"],
            },
            "sync": sync_payload,
            "status": "warn",
        });
        return CommandOutcome {
            exit_code: 1,
            stdout: Some(if args.json {
                json_pretty(&payload)
            } else {
                let mut lines = vec![format!("operator sync-mcp: {}", target.display())];
                for e in &errors {
                    lines.push(format!("error: {e}"));
                }
                lines.join("\n")
            }),
            stderr: None,
        };
    }

    for adapter in &adapters {
        let dest_path = adapter_file_path(&target, adapter);
        destination_files.push(dest_path.display().to_string());
        if !adapter.user_scope && !path_confined_no_symlinks(&target, &dest_path) {
            let err = format!(
                "{}: project MCP config path escapes workspace via symlink",
                adapter.harness
            );
            let sync_payload = json!({
                "target": target.display().to_string(),
                "errors": [err],
                "counts": counts,
                "items": items,
                "files_written": [],
            });
            let payload = json!({
                "target": target.display().to_string(),
                "write": args.write,
                "doctor": {
                    "valid": doctor_payload["valid"],
                    "server_count": doctor_payload["server_count"],
                },
                "sync": sync_payload,
                "status": "warn",
            });
            return CommandOutcome {
                exit_code: 1,
                stdout: Some(if args.json {
                    json_pretty(&payload)
                } else {
                    format!(
                        "operator sync-mcp: {}\n",
                        sync_payload["errors"][0].as_str().unwrap_or("path error")
                    )
                }),
                stderr: None,
            };
        }
        let existing = match read_native_servers(&dest_path, adapter) {
            Ok(m) => m,
            Err(err) => {
                let sync_payload = json!({
                    "target": target.display().to_string(),
                    "errors": [err],
                    "counts": counts,
                    "items": items,
                    "files_written": [],
                });
                let payload = json!({
                    "target": target.display().to_string(),
                    "write": args.write,
                    "doctor": {
                        "valid": doctor_payload["valid"],
                        "server_count": doctor_payload["server_count"],
                    },
                    "sync": sync_payload,
                    "status": "warn",
                });
                return CommandOutcome {
                    exit_code: 1,
                    stdout: Some(if args.json {
                        json_pretty(&payload)
                    } else {
                        format!("operator sync-mcp: {}\nerror: {err}", target.display())
                    }),
                    stderr: None,
                };
            }
        };

        if let Some(hval) = state.get("ownership").and_then(|o| o.get(adapter.harness)) {
            if !hval.is_object() {
                return CommandOutcome {
                    exit_code: 1,
                    stdout: Some(if args.json {
                        json_pretty(&json!({
                            "target": target.display().to_string(),
                            "write": args.write,
                            "error": format!("corrupt MCP ownership container for harness {}", adapter.harness),
                        }))
                    } else {
                        format!(
                            "operator sync-mcp: {}\nerror: corrupt MCP ownership container for harness {}",
                            target.display(),
                            adapter.harness
                        )
                    }),
                    stderr: None,
                };
            }
            if let Some(pval) = hval.get(adapter.path) {
                if !pval.is_object() {
                    return CommandOutcome {
                        exit_code: 1,
                        stdout: Some(if args.json {
                            json_pretty(&json!({
                                "target": target.display().to_string(),
                                "write": args.write,
                                "error": format!("corrupt MCP ownership container for {} {}", adapter.harness, adapter.path),
                            }))
                        } else {
                            format!(
                                "operator sync-mcp: {}\nerror: corrupt MCP ownership container for {} {}",
                                target.display(),
                                adapter.harness,
                                adapter.path
                            )
                        }),
                        stderr: None,
                    };
                }
            }
        }
        let owned_map = state
            .get("ownership")
            .and_then(|o| o.get(adapter.harness))
            .and_then(|h| h.get(adapter.path))
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        if let Some((bad_name, _)) = owned_map.iter().find(|(_, v)| !v.is_object()) {
            return CommandOutcome {
                exit_code: 1,
                stdout: Some(if args.json {
                    json_pretty(&json!({
                        "target": target.display().to_string(),
                        "write": args.write,
                        "error": format!("corrupt MCP ownership record for {bad_name}"),
                    }))
                } else {
                    format!(
                        "operator sync-mcp: {}\nerror: corrupt MCP ownership record for {bad_name}",
                        target.display()
                    )
                }),
                stderr: None,
            };
        }

        let mut upserts = BTreeMap::new();
        let mut removes = BTreeSet::new();
        let mut active_names = BTreeSet::new();

        for server in servers.values() {
            if !server.enabled || !server.targets_harness(adapter.harness) {
                continue;
            }
            active_names.insert(server.name.clone());
            if adapter.user_scope && !server.is_remote() {
                stdio_exposures.push(json!({
                    "harness": adapter.harness,
                    "server": server.name,
                    "file": dest_path.display().to_string(),
                }));
                if args.write && !args.allow_global_stdio {
                    if !gated_harnesses.contains(&adapter.harness.to_string()) {
                        gated_harnesses.push(adapter.harness.to_string());
                    }
                    continue;
                }
            }
            let projected = match project_server_entry(server, adapter) {
                Ok(v) => v,
                Err(err) => {
                    if let Some(c) = counts.get_mut("conflict") {
                        *c += 1;
                    }
                    items.push(json!({
                        "harness": adapter.harness,
                        "file": dest_path.display().to_string(),
                        "server": server.name,
                        "status": "invalid",
                        "action": "conflict",
                        "detail": err,
                    }));
                    continue;
                }
            };
            let proj_fp = entry_fingerprint(adapter.harness, &projected);
            let canon_fp = server.canonical_fingerprint();
            let owned = owned_map.get(&server.name).and_then(Value::as_object);
            let live = existing.get(&server.name);
            if let Some(rec) = owned {
                if ["native_auth_keys", "opencode_native_keys"]
                    .iter()
                    .any(|k| rec.get(*k).is_some_and(value_is_truthy))
                {
                    if let Some(c) = counts.get_mut("conflict") {
                        *c += 1;
                    }
                    items.push(json!({
                        "harness": adapter.harness,
                        "file": dest_path.display().to_string(),
                        "server": server.name,
                        "status": "native-metadata",
                        "action": "conflict",
                        "canon_fp": canon_fp,
                        "proj_fp": proj_fp,
                        "detail": "ownership record carries Python native metadata; reconcile manually",
                    }));
                    continue;
                }
            }

            let (mut status, mut action, mut detail) = match (live, owned) {
                (None, _) => ("missing", "create", ""),
                (Some(live_val), Some(rec)) => {
                    let live_fp = entry_fingerprint(adapter.harness, live_val);
                    let rec_proj = rec
                        .get("projected_fingerprint")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let rec_canon = rec
                        .get("canonical_fingerprint")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if live_fp != rec_proj {
                        if args.force {
                            ("edited", "update", "")
                        } else {
                            (
                                "edited",
                                "conflict",
                                "edited outside Brigade; reconcile manually",
                            )
                        }
                    } else if live_fp != proj_fp || rec_canon != canon_fp {
                        ("stale", "update", "")
                    } else {
                        ("current", "unchanged", "")
                    }
                }
                (Some(live_val), None) => {
                    let live_fp = entry_fingerprint(adapter.harness, live_val);
                    if live_fp == proj_fp {
                        ("current", "unchanged", "")
                    } else if args.adopt {
                        ("foreign", "update", "adopted")
                    } else {
                        (
                            "foreign",
                            "conflict",
                            "foreign server exists; reconcile manually or adopt explicitly",
                        )
                    }
                }
            };
            if action == "update"
                && live
                    .is_some_and(|l| has_blocked_native_keys(adapter.harness, l, owned.is_some()))
            {
                status = "native-auth";
                action = "conflict";
                detail = "live entry carries preserved native keys; reconcile manually";
            }
            if let Some(c) = counts.get_mut(action) {
                *c += 1;
            }
            if action == "create" || action == "update" {
                upserts.insert(server.name.clone(), projected);
            }
            if action == "unchanged" && owned.is_none() && live.is_some() {
                reconcile_ownership.push((
                    adapter.harness.to_string(),
                    adapter.path.to_string(),
                    server.name.clone(),
                    canon_fp.clone(),
                    proj_fp.clone(),
                ));
            }
            items.push(json!({
                "harness": adapter.harness,
                "file": dest_path.display().to_string(),
                "server": server.name,
                "status": status,
                "action": action,
                "canon_fp": canon_fp,
                "proj_fp": proj_fp,
                "detail": detail,
            }));
        }

        // Check for orphaned managed servers.
        let mut dead_owned: Vec<String> = Vec::new();
        for (owned_name, rec) in &owned_map {
            if active_names.contains(owned_name) {
                continue;
            }
            let Some(live_val) = existing.get(owned_name) else {
                dead_owned.push(owned_name.clone());
                continue;
            };
            let live_fp = entry_fingerprint(adapter.harness, live_val);
            let rec_proj = rec
                .get("projected_fingerprint")
                .and_then(Value::as_str)
                .unwrap_or("");
            let record_native_meta = ["native_auth_keys", "opencode_native_keys"]
                .iter()
                .any(|k| rec.get(*k).is_some_and(value_is_truthy));
            let (status, action, detail) = if live_fp != rec_proj {
                (
                    "orphan-edited",
                    "skip",
                    "removed from canonical but edited in place; left untouched",
                )
            } else if args.prune {
                if record_native_meta {
                    (
                        "orphan-native-metadata",
                        "conflict",
                        "ownership record carries Python native metadata; reconcile manually",
                    )
                } else if has_blocked_native_keys(adapter.harness, live_val, true) {
                    (
                        "orphan-native-auth",
                        "conflict",
                        "live entry carries preserved native keys; leaving untouched",
                    )
                } else {
                    removes.insert(owned_name.clone());
                    ("orphan", "remove", "")
                }
            } else {
                ("orphan", "skip", "pass --prune to remove")
            };
            if let Some(c) = counts.get_mut(action) {
                *c += 1;
            }
            items.push(json!({
                "harness": adapter.harness,
                "file": dest_path.display().to_string(),
                "server": owned_name,
                "status": status,
                "action": action,
                "detail": detail,
            }));
        }

        if !dead_owned.is_empty() {
            dead_ownership.push((
                adapter.harness.to_string(),
                adapter.path.to_string(),
                dead_owned,
            ));
        }
        if matches!(adapter.harness, "opencode" | "opencode-user")
            && upserts.contains_key("timeout")
            && existing.get("timeout").is_some_and(|v| !v.is_object())
        {
            if let Some(c) = counts.get_mut("conflict") {
                *c += 1;
            }
            items.push(json!({
                "harness": adapter.harness,
                "file": dest_path.display().to_string(),
                "server": "timeout",
                "status": "conflict",
                "action": "conflict",
                "detail": "OpenCode server 'timeout' would overwrite scalar mcp.timeout setting",
            }));
            upserts.clear();
            removes.clear();
        }
        if adapter.fmt == "toml" && (!upserts.is_empty() || !removes.is_empty()) {
            let existing_raw = if dest_path.exists() {
                std::fs::read_to_string(&dest_path).ok()
            } else {
                None
            };
            if let Err(err) =
                render_surgical_toml(existing_raw.as_deref(), adapter.top_key, &upserts, &removes)
            {
                if let Some(c) = counts.get_mut("conflict") {
                    *c += 1;
                }
                items.push(json!({
                    "harness": adapter.harness,
                    "file": dest_path.display().to_string(),
                    "server": Value::Null,
                    "status": "conflict",
                    "action": "conflict",
                    "detail": err,
                }));
                upserts.clear();
                removes.clear();
            }
        }
        if !upserts.is_empty() || !removes.is_empty() {
            planned_writes.push((adapter, dest_path, upserts, removes));
        }
    }

    let gate_error = if !gated_harnesses.is_empty() {
        Some(format!(
            "refusing to write stdio MCP server(s) to user-scoped config ({}); operator review required",
            gated_harnesses.join(", ")
        ))
    } else {
        None
    };
    let mut write_error: Option<String> = None;
    if args.write && gate_error.is_none() && counts["conflict"] == 0 {
        let sp = state_path(&target);
        if !path_confined_no_symlinks(&target, &sp) {
            write_error = Some(format!(
                "refusing to write MCP state outside workspace via symlink: {}",
                sp.display()
            ));
        }
    }
    if args.write && gate_error.is_none() && counts["conflict"] == 0 && write_error.is_none() {
        for (adapter, dest_path, upserts, removes) in &planned_writes {
            if let Err(err) = write_native_servers(&target, dest_path, adapter, upserts, removes) {
                write_error = Some(err);
                break;
            }
            files_written.push(dest_path.display().to_string());
            let ownership = state
                .as_object_mut()
                .and_then(|o| o.get_mut("ownership"))
                .and_then(Value::as_object_mut);
            if let Some(own) = ownership {
                let h_entry = own
                    .entry(adapter.harness.to_string())
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Some(h_map) = h_entry.as_object_mut() {
                    let p_entry = h_map
                        .entry(adapter.path.to_string())
                        .or_insert_with(|| Value::Object(Map::new()));
                    if let Some(p_map) = p_entry.as_object_mut() {
                        for r in removes {
                            p_map.remove(r);
                        }
                        for (name, val) in upserts {
                            let c_fp = servers
                                .get(name)
                                .map(CanonicalServer::canonical_fingerprint)
                                .unwrap_or_default();
                            let mut rec = p_map
                                .get(name)
                                .and_then(Value::as_object)
                                .cloned()
                                .unwrap_or_default();
                            rec.insert("canonical_fingerprint".to_string(), json!(c_fp));
                            rec.insert(
                                "projected_fingerprint".to_string(),
                                json!(entry_fingerprint(adapter.harness, val)),
                            );
                            p_map.insert(name.clone(), Value::Object(rec));
                        }
                    }
                }
            }
            // Persist ownership for each adapter immediately so a later adapter failure
            // never leaves an earlier write without its state record.
            if let Err(err) = save_state(&target, &state) {
                write_error = Some(err);
                break;
            }
        }
        if write_error.is_none() && !dead_ownership.is_empty() {
            if let Some(own) = state
                .as_object_mut()
                .and_then(|o| o.get_mut("ownership"))
                .and_then(Value::as_object_mut)
            {
                for (harness, path, names) in &dead_ownership {
                    if let Some(h_map) = own.get_mut(harness).and_then(Value::as_object_mut) {
                        if let Some(p_map) = h_map.get_mut(path).and_then(Value::as_object_mut) {
                            for name in names {
                                p_map.remove(name);
                            }
                        }
                    }
                }
            }
            if let Err(err) = save_state(&target, &state) {
                write_error = Some(err);
            }
        }
        if write_error.is_none() && !reconcile_ownership.is_empty() {
            if let Some(own) = state
                .as_object_mut()
                .and_then(|o| o.get_mut("ownership"))
                .and_then(Value::as_object_mut)
            {
                for (harness, path, name, canon_fp, proj_fp) in &reconcile_ownership {
                    let h_entry = own
                        .entry(harness.clone())
                        .or_insert_with(|| Value::Object(Map::new()));
                    if let Some(h_map) = h_entry.as_object_mut() {
                        let p_entry = h_map
                            .entry(path.clone())
                            .or_insert_with(|| Value::Object(Map::new()));
                        if let Some(p_map) = p_entry.as_object_mut() {
                            p_map.entry(name.clone()).or_insert_with(|| {
                                json!({
                                    "canonical_fingerprint": canon_fp,
                                    "projected_fingerprint": proj_fp,
                                })
                            });
                        }
                    }
                }
            }
            if let Err(err) = save_state(&target, &state) {
                write_error = Some(err);
            }
        }
    }

    let mut errors = Vec::new();
    if let Some(ref e) = gate_error {
        errors.push(e.clone());
    }
    if let Some(ref e) = write_error {
        errors.push(e.clone());
    }
    let ok = errors.is_empty() && counts["conflict"] == 0;
    let sync_payload = json!({
        "target": target.display().to_string(),
        "source_catalog": canonical_path(&target).display().to_string(),
        "destination_files": destination_files,
        "harnesses": adapters.iter().map(|a| a.harness).collect::<Vec<_>>(),
        "wrote": args.write && !files_written.is_empty(),
        "files_written": files_written,
        "stdio_exposures": stdio_exposures,
        "items": items,
        "counts": counts,
        "errors": errors,
        "terminal_state": if !args.write { "planned" } else if !ok { "error" } else if files_written.is_empty() { "unchanged" } else { "committed" },
    });
    let payload = json!({
        "target": target.display().to_string(),
        "write": args.write,
        "doctor": {
            "valid": doctor_payload["valid"],
            "server_count": doctor_payload["server_count"],
        },
        "sync": sync_payload,
        "status": if ok { "ok" } else { "warn" },
    });
    let exit_code = if ok { 0 } else { 1 };
    if args.json {
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(&payload)),
            stderr: None,
        };
    }
    let mut lines = vec![
        format!("operator sync-mcp: {}", target.display()),
        format!("write: {}", if args.write { "True" } else { "False" }),
        format!("servers: {}", servers.len()),
        format!("created: {}", counts["create"]),
        format!("updated: {}", counts["update"]),
        format!("conflicts: {}", counts["conflict"]),
        format!("removed: {}", counts["remove"]),
    ];
    for path in &files_written {
        lines.push(format!("- wrote: {path}"));
    }
    for err in &errors {
        lines.push(format!("error: {err}"));
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}
