//! Hub-mode fused search, replica fallback, and refused-scope cache (`memory_hub_search.py`,
//! `memory_hub_client.py`, `memory_hub_store.py`).
//!
//! In `read` and `sync` modes, `memory search` queries the configured hub
//! within an 800 ms budget for the configured `read_scopes`, fuses hub matches
//! with local BM25 matches via reciprocal rank fusion (RRF), and falls back to
//! local + replica on transient unavailability (never on 401/403 or coded
//! refusals, except per-scope probing on 403 `memory_grant_missing`).
//!
//! Network transport is injected via [`HubTransport`] so `brigade-memory` stays
//! free of HTTP/async crate dependencies while `brigade-cli` wires it over
//! `brigade-fleet-client`.
use crate::bm25;
use crate::cards::CardFields;
use crate::config::CONFIG_REL_PATH;
use crate::frontmatter::{Frontmatter, Value as FmValue};
use crate::fsio::{self, FileLock};
use crate::handoff::rules::derive_card_id;
use crate::identity;
use crate::pyjson::{self, Style};
use crate::pytext::py_trim;
use crate::search;
use crate::search_log::LoggedMatch;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const RRF_K: f64 = 60.0;
pub const WIDE: usize = 200;
pub const HUB_LIMIT_MAX: usize = 20;
pub const SEARCH_BUDGET: Duration = Duration::from_millis(800);
pub const DEFAULT_REPLICA_MAX_MB: u64 = 50;
pub const READ_SCOPES_MAX: usize = 64;
pub const MAX_META_BYTES: u64 = 8 * 1024 * 1024;
pub const REFUSED_SCOPES_TTL_SECONDS: f64 = 600.0;
pub const REFUSED_SCOPES_MAX: usize = 64;
pub const REFUSED_SCOPES_MAX_BYTES: u64 = 64 * 1024;

pub const ENV_HUB_URL: &str = "BRIGADE_MEMORY_HUB_URL";
pub const ENV_HUB_TOKEN_FILE: &str = "BRIGADE_MEMORY_HUB_TOKEN_FILE";
pub const ENV_REPLICA_PRINCIPAL: &str = "BRIGADE_MEMORY_REPLICA_PRINCIPAL";
pub const SOURCE_ENV: &str = "env";
pub const SOURCE_TABLE: &str = "[memory_hub]";
pub const SOURCE_FLEET: &str = "fleet";

const HUB_ROOT_REL: &str = ".brigade/memory/hub";
const HUB_PARENT_REL: &str = ".brigade/memory";
const REPLICA_DIR: &str = "replica";
const LEGACY_HEADS: &str = "heads.json";
const REFUSED_SCOPES_FILE: &str = "refused-scopes.json";
const HUB_LOCK_FILE: &str = "lock";
const IGNORE_MARKER: &str = "*\n";

const CODED_429_REFUSALS: &[&str] = &[
    "memory_proposal_principal_quota",
    "memory_proposal_scope_quota",
    "memory_evidence_retained_principal_quota",
    "memory_evidence_retained_scope_quota",
    "memory_evidence_lifetime_principal_quota",
    "memory_anchor_quota_reserve",
    "memory_read_stats_rate_limited",
];

fn hubs_without_search_sessions() -> &'static Mutex<HashSet<String>> {
    static SET: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    SET.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Clear the process-wide session-compatibility cache (for tests).
pub fn clear_session_compat_cache() {
    if let Ok(mut guard) = hubs_without_search_sessions().lock() {
        guard.clear();
    }
}

/// Record a hub identity as rejecting session fields (for tests).
pub fn mark_hub_without_search_sessions(identity: &str) {
    if let Ok(mut guard) = hubs_without_search_sessions().lock() {
        guard.insert(identity.to_string());
    }
}

/// Whether `identity` is currently remembered as rejecting session fields.
pub fn hub_lacks_search_sessions(identity: &str) -> bool {
    hubs_without_search_sessions()
        .lock()
        .map(|guard| guard.contains(identity))
        .unwrap_or(false)
}

/// Errors from hub search configuration or local hub store inspection.
#[derive(Debug)]
pub enum HubSearchError {
    /// Invalid `[hub]` config or invalid `.brigade/memory-care.toml` (exit 2).
    Config(String),
    /// Unsafe or unreadable state under `.brigade/memory/hub` (exit 2).
    Store(String),
}

impl std::fmt::Display for HubSearchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HubSearchError::Config(msg) | HubSearchError::Store(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for HubSearchError {}

/// Validated `[hub]` settings plus resolved endpoint and credential.
#[derive(Clone, PartialEq, Eq)]
pub struct HubSettings {
    pub mode: String,
    pub scope: Option<String>,
    pub read_scopes: Vec<String>,
    pub replica_max_bytes: u64,
    pub hub_url: String,
    pub token: String,
    pub source: String,
}

impl std::fmt::Debug for HubSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HubSettings")
            .field("mode", &self.mode)
            .field("scope", &self.scope)
            .field("read_scopes", &self.read_scopes)
            .field("replica_max_bytes", &self.replica_max_bytes)
            .field("hub_url", &self.hub_url)
            .field("token", &"<redacted>")
            .field("source", &self.source)
            .finish()
    }
}

impl Default for HubSettings {
    fn default() -> Self {
        Self {
            mode: "off".to_string(),
            scope: None,
            read_scopes: Vec::new(),
            replica_max_bytes: DEFAULT_REPLICA_MAX_MB * 1024 * 1024,
            hub_url: String::new(),
            token: String::new(),
            source: SOURCE_FLEET.to_string(),
        }
    }
}

impl HubSettings {
    pub fn enabled(&self) -> bool {
        self.mode != "off"
    }
}

/// Validate a hub scope (`memory_hub_client.valid_scope`).
pub fn valid_scope(scope: &str) -> bool {
    if scope == "fleet" {
        return true;
    }
    for prefix in ["repo:", "collection:", "principal:"] {
        if let Some(rest) = scope.strip_prefix(prefix) {
            return !rest.is_empty()
                && rest.len() <= 200
                && rest
                    .bytes()
                    .all(|b| (33..=126).contains(&b) && !matches!(b, b'*' | b'"' | b'\\'));
        }
    }
    false
}

/// Validate a hub card id (`memory_hub_client.valid_card_id`).
pub fn valid_card_id(card_id: &str) -> bool {
    let bytes = card_id.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    let first = bytes[0];
    (first.is_ascii_lowercase() || first.is_ascii_digit())
        && bytes[1..].iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// Whether `memory search` should route to hub mode (`memory_hub_search.enabled`).
///
/// Missing, unreadable, or unparseable config stays on the local path; a
/// readable config with a `[hub]` table whose mode is not `"off"` (or an
/// invalid `[hub]` table) routes here so the error is reported consistently.
pub fn enabled(target: &Path) -> bool {
    let target = fsio::resolve(&fsio::expand_user(target));
    let path = target.join(CONFIG_REL_PATH);
    let Ok(raw) = fs::read_to_string(&path) else {
        return false;
    };
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let Ok(table) = toml::from_str::<toml::Table>(raw) else {
        return false;
    };
    match table.get("hub") {
        None => false,
        Some(toml::Value::Table(hub)) => match hub.get("mode") {
            None => false,
            Some(toml::Value::String(mode)) if mode == "off" => false,
            Some(_) => true,
        },
        Some(_) => true,
    }
}

/// Parse and validate `[hub]` from `.brigade/memory-care.toml` without resolving credentials.
pub fn load_workspace_hub_settings(target: &Path) -> Result<HubSettings, HubSearchError> {
    let target = fsio::resolve(&fsio::expand_user(target));
    let path = target.join(CONFIG_REL_PATH);
    let raw = match fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(HubSettings::default()),
        Err(e) => {
            return Err(HubSearchError::Config(format!(
                "invalid memory-care config: {e}"
            )));
        }
    };
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let data: toml::Table = toml::from_str(raw)
        .map_err(|e| HubSearchError::Config(format!("invalid memory-care config: {e}")))?;
    hub_settings_from_table(&data)
}

/// Validate `[hub]` inside a parsed TOML document (`memory_hub_client._hub_settings`).
pub fn hub_settings_from_table(data: &toml::Table) -> Result<HubSettings, HubSearchError> {
    let table = match data.get("hub") {
        None => return Ok(HubSettings::default()),
        Some(toml::Value::Table(t)) => t,
        Some(_) => return Err(HubSearchError::Config("[hub] must be a table".to_string())),
    };
    for moved in ["hub_url", "node_token_file"] {
        if table.contains_key(moved) {
            return Err(HubSearchError::Config(format!(
                "[hub] {moved} is not read from the workspace: set hub_url and node_token_file in [memory_hub] in ~/.brigade/fleet.toml, or set {ENV_HUB_URL} and {ENV_HUB_TOKEN_FILE}"
            )));
        }
    }
    let mut unknown: Vec<&str> = table
        .keys()
        .map(String::as_str)
        .filter(|k| !matches!(*k, "mode" | "scope" | "read_scopes" | "replica_max_mb"))
        .collect();
    if !unknown.is_empty() {
        unknown.sort_unstable();
        return Err(HubSearchError::Config(format!(
            "[hub] has unknown keys: {}",
            unknown.join(", ")
        )));
    }
    let mode = match table.get("mode") {
        None => "off".to_string(),
        Some(toml::Value::String(s)) if matches!(s.as_str(), "off" | "read" | "sync") => s.clone(),
        Some(_) => {
            return Err(HubSearchError::Config(
                "[hub] mode must be one of: off, read, sync".to_string(),
            ));
        }
    };
    let scope = match table.get("scope") {
        None => None,
        Some(toml::Value::String(s)) if valid_scope(s) => Some(s.clone()),
        Some(_) => {
            return Err(HubSearchError::Config(
                "[hub] scope must be fleet, repo:<identity>, collection:<name> or principal:<id>"
                    .to_string(),
            ));
        }
    };
    if mode == "sync" && scope.is_none() {
        return Err(HubSearchError::Config(
            "[hub] mode = \"sync\" needs a scope to publish into".to_string(),
        ));
    }
    let read_scopes = match table.get("read_scopes") {
        None => scope.clone().into_iter().collect(),
        Some(toml::Value::Array(items)) => {
            if items.is_empty() || items.len() > READ_SCOPES_MAX {
                return Err(HubSearchError::Config(format!(
                    "[hub] read_scopes must be a list of 1 to {READ_SCOPES_MAX} scopes: fleet, repo:<identity>, collection:<name> or principal:<id>"
                )));
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Some(s) = item.as_str().filter(|s| valid_scope(s)) else {
                    return Err(HubSearchError::Config(format!(
                        "[hub] read_scopes must be a list of 1 to {READ_SCOPES_MAX} scopes: fleet, repo:<identity>, collection:<name> or principal:<id>"
                    )));
                };
                if !out.iter().any(|existing| existing == s) {
                    out.push(s.to_string());
                }
            }
            out
        }
        Some(_) => {
            return Err(HubSearchError::Config(format!(
                "[hub] read_scopes must be a list of 1 to {READ_SCOPES_MAX} scopes: fleet, repo:<identity>, collection:<name> or principal:<id>"
            )));
        }
    };
    if mode != "off" && read_scopes.is_empty() {
        return Err(HubSearchError::Config(format!(
            "[hub] mode = \"{mode}\" needs a scope or read_scopes to read from"
        )));
    }
    let max_mb: u64 = match table.get("replica_max_mb") {
        None => DEFAULT_REPLICA_MAX_MB,
        Some(toml::Value::Integer(n)) if *n >= 1 => *n as u64,
        Some(_) => {
            return Err(HubSearchError::Config(
                "[hub] replica_max_mb must be a positive integer".to_string(),
            ));
        }
    };
    Ok(HubSettings {
        mode,
        scope,
        read_scopes,
        replica_max_bytes: max_mb.saturating_mul(1024 * 1024),
        ..HubSettings::default()
    })
}

/// Canonical scheme, host, port, and path identity for a hub URL (`memory_hub_client.hub_identity`).
pub fn hub_identity(hub_url: &str) -> String {
    let trimmed = hub_url.trim();
    let Some((scheme_raw, rest)) = trimmed.split_once("://") else {
        return trimmed.to_ascii_lowercase();
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    // Strip query and fragment
    let before_qf = rest.split(['?', '#']).next().unwrap_or(rest);
    let (authority, path) = match before_qf.find('/') {
        Some(idx) => (&before_qf[..idx], &before_qf[idx..]),
        None => (before_qf, ""),
    };
    // Strip userinfo if present
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let (host, explicit_port) = if let Some(after_bracket) = hostport.strip_prefix('[') {
        if let Some((ipv6, tail)) = after_bracket.split_once(']') {
            let port = tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
            (ipv6.to_ascii_lowercase(), port)
        } else {
            (hostport.to_ascii_lowercase(), None)
        }
    } else if let Some((h, p)) = hostport.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            (h.to_ascii_lowercase(), Some(port))
        } else {
            (hostport.to_ascii_lowercase(), None)
        }
    } else {
        (hostport.to_ascii_lowercase(), None)
    };
    let port = explicit_port.or(match scheme.as_str() {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    });
    let port_str = port.map_or_else(|| "None".to_string(), |p| p.to_string());
    let path_clean = path.trim_end_matches('/');
    format!("{scheme}://{host}:{port_str}{path_clean}")
}

/// Normalize text as the hub stores a card: LF endings and exactly one trailing newline.
pub fn normalize_text(text: &str) -> String {
    let lf = text.replace("\r\n", "\n").replace('\r', "\n");
    let stripped = lf.trim_end_matches('\n');
    let mut out = String::with_capacity(stripped.len() + 1);
    out.push_str(stripped);
    out.push('\n');
    out
}

/// SHA-256 hex digest of normalized card text (`memory_hub_client.content_hash`).
pub fn content_hash(text: &str) -> String {
    let digest = Sha256::digest(normalize_text(text).as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Frontmatter card id accepted by the hub (`memory_hub_import.frontmatter_card_id`).
pub fn frontmatter_card_id(text: &str) -> Option<String> {
    let cleaned = text
        .strip_prefix('\u{feff}')
        .unwrap_or(text)
        .replace("\r\n", "\n");
    let fm = Frontmatter::parse(&cleaned);
    for key in ["id", "card_id"] {
        if let Some(raw) = fm.str(key) {
            let candidate = py_trim(raw);
            if valid_card_id(candidate) {
                return Some(candidate.to_string());
            }
            if let Some(minted) = identity::valid_card_id(candidate) {
                if valid_card_id(&minted) {
                    return Some(minted);
                }
            }
        }
    }
    None
}

/// Card id push assigns to a local note (`memory_hub_sync.publication_card_id`).
pub fn publication_card_id(text: &str, rel: &str, legacy_id: &str) -> String {
    if valid_card_id(legacy_id) {
        legacy_id.to_string()
    } else {
        frontmatter_card_id(text).unwrap_or_else(|| derive_card_id(rel))
    }
}

/// Transport-layer failure returned by [`HubTransport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportError {
    Timeout,
    Unreachable,
    ResponseBudget,
    Config(String),
}

/// Synchronous JSON POST transport for `POST <hub_url>/memory`.
pub trait HubTransport {
    fn post_json(
        &self,
        url: &str,
        token: &str,
        body: &Value,
        timeout: Duration,
    ) -> Result<(u16, Option<Value>), TransportError>;
}

/// Classified hub call error (`HubUnavailable`, `HubRefusal`, `HubConfigError`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HubCallError {
    Unavailable {
        reason: String,
        status: Option<u16>,
    },
    Refusal {
        status: u16,
        code: String,
        error: String,
    },
    Config(String),
}

impl HubCallError {
    fn is_missing_grant(&self) -> bool {
        matches!(
            self,
            HubCallError::Refusal {
                status: 403,
                code,
                ..
            } if code == "memory_grant_missing"
        )
    }
}

/// One hub, one credential, and an injected transport (`MemoryHubClient`).
pub struct MemoryHubClient<'a> {
    pub hub_url: String,
    pub identity: String,
    token: String,
    transport: &'a dyn HubTransport,
}

impl<'a> MemoryHubClient<'a> {
    pub fn new(
        hub_url: &str,
        token: &str,
        transport: &'a dyn HubTransport,
    ) -> Result<Self, HubCallError> {
        if hub_url.is_empty() {
            return Err(HubCallError::Unavailable {
                reason: "no-hub-configured".to_string(),
                status: None,
            });
        }
        if token.is_empty() {
            return Err(HubCallError::Unavailable {
                reason: "no-node-credential".to_string(),
                status: None,
            });
        }
        let cleaned = hub_url.trim_end_matches('/').to_string();
        let identity = hub_identity(&cleaned);
        Ok(Self {
            hub_url: cleaned,
            identity,
            token: token.to_string(),
            transport,
        })
    }

    pub fn call(
        &self,
        action: &str,
        mut fields: Map<String, Value>,
        timeout: Duration,
    ) -> Result<Map<String, Value>, HubCallError> {
        fields.insert("action".to_string(), Value::String(action.to_string()));
        let url = format!("{}/memory", self.hub_url);
        let (status, decoded) =
            match self
                .transport
                .post_json(&url, &self.token, &Value::Object(fields), timeout)
            {
                Ok(pair) => pair,
                Err(TransportError::Timeout) => {
                    return Err(HubCallError::Unavailable {
                        reason: "timeout".to_string(),
                        status: None,
                    });
                }
                Err(TransportError::Unreachable) => {
                    return Err(HubCallError::Unavailable {
                        reason: "unreachable".to_string(),
                        status: None,
                    });
                }
                Err(TransportError::ResponseBudget) => {
                    return Err(HubCallError::Unavailable {
                        reason: "response-budget".to_string(),
                        status: None,
                    });
                }
                Err(TransportError::Config(msg)) => return Err(HubCallError::Config(msg)),
            };

        let payload = match decoded {
            Some(Value::Object(map)) => map,
            _ => Map::new(),
        };

        if (200..300).contains(&status) {
            if action == "rescan" && status != 200 {
                return Err(HubCallError::Refusal {
                    status,
                    code: "memory_rescan_status".to_string(),
                    error: "rescan requires HTTP 200".to_string(),
                });
            }
            return Ok(payload);
        }

        let code = payload.get("code").and_then(Value::as_str).unwrap_or("");
        let error = payload.get("error").and_then(Value::as_str).unwrap_or("");

        if status == 429
            && (CODED_429_REFUSALS.contains(&code)
                || (action == "auto_apply" && code == "memory_auto_apply_rate_limited"))
        {
            return Err(HubCallError::Refusal {
                status,
                code: code.to_string(),
                error: error.to_string(),
            });
        }
        if (300..400).contains(&status) || matches!(status, 408 | 429) {
            return Err(HubCallError::Unavailable {
                reason: format!("http-{status}"),
                status: Some(status),
            });
        }
        if status == 404 && code.is_empty() {
            return Err(HubCallError::Unavailable {
                reason: "no-hub-memory".to_string(),
                status: Some(404),
            });
        }
        if status == 503 && code.is_empty() {
            let reason = payload
                .get("reason")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("hub-busy");
            return Err(HubCallError::Unavailable {
                reason: reason.to_string(),
                status: Some(503),
            });
        }
        if status == 401 {
            return Err(HubCallError::Refusal {
                status: 401,
                code: "unauthorized".to_string(),
                error: if error.is_empty() {
                    "unauthorized".to_string()
                } else {
                    error.to_string()
                },
            });
        }
        if status >= 500 && code.is_empty() {
            return Err(HubCallError::Unavailable {
                reason: format!("http-{status}"),
                status: Some(status),
            });
        }
        Err(HubCallError::Refusal {
            status,
            code: code.to_string(),
            error: error.to_string(),
        })
    }
}

/// Interactive session context from environment (`memory_retrieval_eval.live.interactive_session`).
pub fn interactive_session_from_env() -> Option<(String, String)> {
    let non_empty = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    if non_empty("BRIGADE_RUN_ID").is_some() || non_empty("BRIGADE_SCANNER_RUN_ID").is_some() {
        return None;
    }
    let kind = non_empty("BRIGADE_SESSION_KIND")?;
    let sid = non_empty("BRIGADE_SESSION_ID")?;
    if kind != "interactive" || sid.is_empty() || sid.len() > 128 {
        return None;
    }
    if !sid
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return None;
    }
    Some((sid, "interactive".to_string()))
}

// ---------------------------------------------------------------------------
// Private hub state store (replica + refused-scopes.json)
// ---------------------------------------------------------------------------

fn hub_root(target: &Path) -> PathBuf {
    target.join(HUB_ROOT_REL)
}

#[cfg(unix)]
fn current_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    if let Ok(meta) = fs::metadata("/proc/self") {
        return Some(meta.uid());
    }
    static CACHED_UID: OnceLock<Option<u32>> = OnceLock::new();
    *CACHED_UID.get_or_init(|| {
        std::process::Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .trim()
                    .parse::<u32>()
                    .ok()
            })
    })
}

fn ensure_private_dir(path: &Path) -> Result<(), HubSearchError> {
    if fsio::is_symlink(path) {
        return Err(HubSearchError::Store(format!(
            "{} is a symlink",
            path.display()
        )));
    }
    if let Some(parent) = path.parent() {
        if !parent.exists() {
            ensure_private_dir(parent)?;
        }
    }
    fs::create_dir_all(path)
        .map_err(|e| HubSearchError::Store(format!("{}: {e}", path.display())))?;
    let meta = fs::symlink_metadata(path)
        .map_err(|e| HubSearchError::Store(format!("{}: {e}", path.display())))?;
    if !meta.file_type().is_dir() {
        return Err(HubSearchError::Store(format!(
            "{} is not a directory",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if let Some(uid) = current_uid() {
            if meta.uid() != uid {
                return Err(HubSearchError::Store(format!(
                    "{} has another owner",
                    path.display()
                )));
            }
        }
        if meta.mode() & 0o7777 != 0o700 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                .map_err(|e| HubSearchError::Store(format!("{}: {e}", path.display())))?;
        }
    }
    Ok(())
}

fn write_private_file(path: &Path, data: &str) -> Result<(), HubSearchError> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    if fsio::is_symlink(path) {
        return Err(HubSearchError::Store(format!(
            "{} is a symlink",
            path.display()
        )));
    }
    let rand = fsio::random_hex(4).unwrap_or_else(|_| "00000000".to_string());
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let tmp = path.with_file_name(format!(".{name}.{}.{rand}.tmp", std::process::id()));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> io::Result<()> {
        use std::io::Write;
        let mut f = opts.open(&tmp)?;
        f.write_all(data.as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(HubSearchError::Store(format!("{}: {e}", path.display())));
    }
    Ok(())
}

fn read_private_file(
    path: &Path,
    max_bytes: Option<u64>,
) -> Result<Option<String>, HubSearchError> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(HubSearchError::Store(format!(
                "{} is a symlink",
                path.display()
            )));
        }
        Err(e) => return Err(HubSearchError::Store(format!("{}: {e}", path.display()))),
    };
    let meta = file
        .metadata()
        .map_err(|e| HubSearchError::Store(format!("{}: {e}", path.display())))?;
    if !meta.file_type().is_file() {
        return Err(HubSearchError::Store(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if let Some(limit) = max_bytes {
        if meta.len() > limit {
            return Err(HubSearchError::Store(
                "hub reflect replica metadata limit exceeded".to_string(),
            ));
        }
        let mut bytes = Vec::new();
        io::Read::take(file, limit.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| HubSearchError::Store(format!("{}: {e}", path.display())))?;
        if bytes.len() as u64 > limit {
            return Err(HubSearchError::Store(
                "hub reflect replica metadata limit exceeded".to_string(),
            ));
        }
        String::from_utf8(bytes)
            .map(Some)
            .map_err(|e| HubSearchError::Store(format!("{}: {e}", path.display())))
    } else {
        let mut text = String::new();
        file.read_to_string(&mut text)
            .map_err(|e| HubSearchError::Store(format!("{}: {e}", path.display())))?;
        Ok(Some(text))
    }
}

fn is_real_dir(path: &Path) -> Result<bool, HubSearchError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                Err(HubSearchError::Store(format!(
                    "{} is a symlink",
                    path.display()
                )))
            } else {
                Ok(meta.file_type().is_dir())
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(HubSearchError::Store(format!("{}: {e}", path.display()))),
    }
}

fn read_private_json(path: &Path, max_bytes: Option<u64>) -> Result<Option<Value>, HubSearchError> {
    let Some(raw) = read_private_file(path, max_bytes)? else {
        return Ok(None);
    };
    serde_json::from_str(&raw)
        .map(Some)
        .map_err(|_| HubSearchError::Store(format!("{} is not valid JSON", path.display())))
}

fn ensure_hub_root(target: &Path) -> Result<PathBuf, HubSearchError> {
    let parent = target.join(HUB_PARENT_REL);
    if fsio::is_symlink(&parent) {
        return Err(HubSearchError::Store(format!(
            "{} is a symlink",
            parent.display()
        )));
    }
    fs::create_dir_all(&parent)
        .map_err(|e| HubSearchError::Store(format!("{}: {e}", parent.display())))?;
    let base = hub_root(target);
    ensure_private_dir(&base)?;
    let marker = base.join(".gitignore");
    if read_private_file(&marker, None)?.as_deref() != Some(IGNORE_MARKER) {
        write_private_file(&marker, IGNORE_MARKER)?;
    }
    Ok(base)
}

fn heads_path(directory: &Path, meta: &Map<String, Value>) -> Result<PathBuf, HubSearchError> {
    match meta.get("heads_sha256") {
        None | Some(Value::Null) => Ok(directory.join(LEGACY_HEADS)),
        Some(Value::String(digest))
            if digest.len() == 64
                && digest
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) =>
        {
            Ok(directory.join(format!("heads-{digest}.json")))
        }
        Some(_) => Err(HubSearchError::Store(
            "invalid replica snapshot digest".to_string(),
        )),
    }
}

/// Whether the live replica's `meta.json` names a heads snapshot that is gone.
pub fn replica_snapshot_missing(target: &Path) -> Result<bool, HubSearchError> {
    let hub = hub_root(target);
    if !is_real_dir(&hub)? {
        return Ok(false);
    }
    let directory = hub.join(REPLICA_DIR);
    if !is_real_dir(&directory)? {
        return Ok(false);
    }
    let Some(Value::Object(meta)) =
        read_private_json(&directory.join("meta.json"), Some(MAX_META_BYTES))?
    else {
        return Ok(false);
    };
    if matches!(meta.get("heads_sha256"), None | Some(Value::Null)) {
        return Ok(false);
    }
    let path = heads_path(&directory, &meta)?;
    match fs::symlink_metadata(&path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(err) => Err(HubSearchError::Store(format!(
            "could not inspect replica heads snapshot: {err}"
        ))),
        Ok(meta) if meta.file_type().is_symlink() => Err(HubSearchError::Store(
            "refusing symlinked replica heads snapshot".into(),
        )),
        Ok(meta) if !meta.file_type().is_file() => Err(HubSearchError::Store(
            "replica heads snapshot must be a regular file".into(),
        )),
        Ok(_) => Ok(false),
    }
}

fn replica_principal_allowed(recorded: Option<&str>) -> bool {
    let expected = std::env::var(ENV_REPLICA_PRINCIPAL).unwrap_or_default();
    let expected = expected.trim();
    expected.is_empty() || recorded == Some(expected)
}

fn replica_matches(
    target: &Path,
    query: &str,
    hub: &str,
    settings: &HubSettings,
) -> Result<(Vec<Map<String, Value>>, bool), HubSearchError> {
    let hub_dir = hub_root(target);
    let directory = hub_dir.join(REPLICA_DIR);
    let mut meta = Map::new();
    let mut heads: Option<Map<String, Value>> = None;
    for _ in 0..2 {
        meta = if is_real_dir(&hub_dir)? && is_real_dir(&directory)? {
            match read_private_json(&directory.join("meta.json"), Some(MAX_META_BYTES))? {
                Some(Value::Object(m)) => m,
                _ => Map::new(),
            }
        } else {
            Map::new()
        };
        if meta.is_empty() {
            break;
        }
        let path = heads_path(&directory, &meta)?;
        heads = match read_private_json(&path, None)? {
            Some(Value::Object(h)) => Some(h),
            _ => None,
        };
        if heads.is_some() {
            break;
        }
    }
    if heads.is_none() && !matches!(meta.get("heads_sha256"), None | Some(Value::Null)) {
        meta.clear();
    }
    let heads = heads.unwrap_or_default();

    // Watermark check
    let has_watermark = meta.get("hub").and_then(Value::as_str) == Some(hub)
        && meta.get("seq").is_some_and(Value::is_i64);
    let principal = meta
        .get("principal")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    if !has_watermark || principal.is_none() || !replica_principal_allowed(principal) {
        return Ok((Vec::new(), false));
    }

    let meta_scopes: HashSet<&str> = meta
        .get("read_scopes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let allowed: HashSet<&str> = settings
        .read_scopes
        .iter()
        .map(String::as_str)
        .filter(|s| meta_scopes.contains(s))
        .collect();

    let mut selected_heads: Vec<&Map<String, Value>> = Vec::new();
    let mut fields: Vec<CardFields> = Vec::new();
    for value in heads.values() {
        let Some(head) = value.as_object() else {
            continue;
        };
        let Some(scope) = head.get("scope").and_then(Value::as_str) else {
            continue;
        };
        if !allowed.contains(scope) {
            continue;
        }
        let Some(card_id) = head.get("card_id").and_then(Value::as_str) else {
            continue;
        };
        let text = head.get("text").and_then(Value::as_str).unwrap_or("");
        let fm = Frontmatter::parse(text);
        let title = match fm.get("title") {
            Some(v) if v.truthy() => v.py_str(),
            _ => card_id.to_string(),
        };
        let tags: Vec<String> = match fm.get("tags") {
            Some(FmValue::Lit(
                crate::pytext::Lit::List(items) | crate::pytext::Lit::Tuple(items),
            )) => items.iter().map(|lit| lit.py_str()).collect(),
            Some(v) if v.truthy() => vec![v.py_str()],
            _ => Vec::new(),
        };
        let summary = match fm.get("description") {
            Some(v) if v.truthy() => v.py_str(),
            _ => match fm.get("summary") {
                Some(v) if v.truthy() => v.py_str(),
                _ => String::new(),
            },
        };
        selected_heads.push(head);
        fields.push(CardFields {
            rel: format!("cards/{card_id}.md"),
            card_id: card_id.to_string(),
            card_aliases: Vec::new(),
            title,
            tags,
            summary,
            body: text.to_string(),
        });
    }

    let texts: Vec<String> = fields.iter().map(bm25::card_text).collect();
    let ranked = bm25::rank(&texts, query);
    let mut matches: Vec<(f64, String, Map<String, Value>)> = Vec::with_capacity(ranked.len());
    for (idx, score) in ranked {
        let f = &fields[idx];
        let head = selected_heads[idx];
        let mut m = Map::new();
        m.insert("path".to_string(), json!(f.rel));
        m.insert("card_id".to_string(), json!(f.card_id));
        m.insert("card_aliases".to_string(), json!(f.card_aliases));
        m.insert("title".to_string(), json!(f.title));
        m.insert("tags".to_string(), json!(f.tags));
        m.insert("summary".to_string(), json!(f.summary));
        m.insert("score".to_string(), json!(score));
        if let Some(scope) = head.get("scope") {
            m.insert("scope".to_string(), scope.clone());
        }
        m.insert(
            "revision".to_string(),
            head.get("revision").cloned().unwrap_or(Value::Null),
        );
        m.insert(
            "content_hash".to_string(),
            head.get("content_hash").cloned().unwrap_or(Value::Null),
        );
        m.insert(
            "trust".to_string(),
            head.get("trust").cloned().unwrap_or(Value::Null),
        );
        matches.push((score, f.rel.clone(), m));
    }
    matches.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let incomplete = meta
        .get("missing")
        .and_then(Value::as_object)
        .is_some_and(|m| !m.is_empty());
    let out = matches.into_iter().take(WIDE).map(|(_, _, m)| m).collect();
    Ok((out, incomplete))
}

/// Read live refused scopes within TTL (`memory_hub_store.refused_scopes`).
/// Missing, oversized, or malformed files return an empty map.
pub fn refused_scopes(target: &Path, now: f64) -> BTreeMap<String, f64> {
    let path = hub_root(target).join(REFUSED_SCOPES_FILE);
    let Ok(Some(Value::Object(doc))) = read_private_json(&path, Some(REFUSED_SCOPES_MAX_BYTES))
    else {
        return BTreeMap::new();
    };
    let Some(Value::Object(entries)) = doc.get("scopes") else {
        return BTreeMap::new();
    };
    let ceiling = now + REFUSED_SCOPES_TTL_SECONDS;
    let mut live = BTreeMap::new();
    for (name, val) in entries {
        if let Some(expires) = val.as_f64() {
            if expires.is_finite() && expires > now {
                live.insert(name.clone(), expires.min(ceiling));
            }
        }
    }
    live
}

fn acquire_refused_lock(target: &Path, deadline: Option<Instant>) -> Option<FileLock> {
    let base = ensure_hub_root(target).ok()?;
    let wait = match deadline {
        Some(dl) => Duration::from_millis(100).min(dl.saturating_duration_since(Instant::now())),
        None => Duration::from_millis(100),
    };
    FileLock::acquire(&base.join(HUB_LOCK_FILE), wait).ok()
}

fn remember_refused_scopes(target: &Path, scopes: &[String], now: f64, deadline: Option<Instant>) {
    let Some(_lock) = acquire_refused_lock(target, deadline) else {
        return;
    };
    let expires = now + REFUSED_SCOPES_TTL_SECONDS;
    let mut remembered = refused_scopes(target, now);
    for name in scopes {
        remembered.insert(name.clone(), expires);
    }
    let mut pairs: Vec<(String, f64)> = remembered.into_iter().collect();
    pairs.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    pairs.truncate(REFUSED_SCOPES_MAX);
    let mut obj = Map::new();
    for (k, v) in pairs {
        obj.insert(k, json!(v));
    }
    let payload = json!({ "scopes": Value::Object(obj) });
    let text = pyjson::dumps(&payload, Style::Compact) + "\n";
    let _ = write_private_file(&hub_root(target).join(REFUSED_SCOPES_FILE), &text);
}

fn forget_refused_scopes(target: &Path, scopes: &[String], now: f64, deadline: Option<Instant>) {
    let current = refused_scopes(target, now);
    if !scopes.iter().any(|s| current.contains_key(s)) {
        return;
    }
    let Some(_lock) = acquire_refused_lock(target, deadline) else {
        return;
    };
    let mut kept = refused_scopes(target, now);
    let before = kept.len();
    for s in scopes {
        kept.remove(s);
    }
    if kept.len() == before {
        return;
    }
    let path = hub_root(target).join(REFUSED_SCOPES_FILE);
    if kept.is_empty() {
        let _ = fs::remove_file(&path);
        return;
    }
    let mut obj = Map::new();
    for (k, v) in kept {
        obj.insert(k, json!(v));
    }
    let payload = json!({ "scopes": Value::Object(obj) });
    let text = pyjson::dumps(&payload, Style::Compact) + "\n";
    let _ = write_private_file(&path, &text);
}

// ---------------------------------------------------------------------------
// RRF fusion & scope merging
// ---------------------------------------------------------------------------

fn source_order(source: &str) -> u8 {
    match source {
        "hub" => 0,
        "local" => 1,
        "replica" => 2,
        _ => 3,
    }
}

fn val_non_empty_str(map: &Map<String, Value>, key: &str) -> Option<String> {
    map.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Reciprocal rank fusion over named lists (`memory_hub_search.fuse`).
pub fn fuse(
    lists: &BTreeMap<&str, Vec<Map<String, Value>>>,
    limit: usize,
    home_scope: Option<&str>,
) -> Vec<Map<String, Value>> {
    struct Entry {
        data: Map<String, Value>,
        source: String,
        ranks: Map<String, Value>,
        rrf: f64,
        best_rank: usize,
        best_source: String,
    }

    let mut entries: Vec<Entry> = Vec::new();
    let mut by_content: HashMap<(String, String), Vec<usize>> = HashMap::new();

    let mut sources: Vec<&str> = lists.keys().copied().collect();
    sources.sort_by_key(|s| source_order(s));

    for source in sources {
        let Some(items) = lists.get(source) else {
            continue;
        };
        for (idx, item) in items.iter().enumerate() {
            let rank = idx + 1;
            let fusion_id = if source == "local" {
                val_non_empty_str(item, "publication_id")
            } else {
                None
            };
            let card_id_part = fusion_id.unwrap_or_else(|| match item.get("card_id") {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Null) | None => "None".to_string(),
                Some(other) => other.to_string(),
            });
            let hash_part = val_non_empty_str(item, "content_hash").unwrap_or_else(|| {
                let p = match item.get("path") {
                    Some(Value::String(s)) => s.clone(),
                    Some(Value::Null) | None => "None".to_string(),
                    Some(other) => other.to_string(),
                };
                format!("{source}:{p}")
            });
            let content_key = (card_id_part, hash_part);

            let item_scope = val_non_empty_str(item, "scope");
            let found_idx = by_content.get(&content_key).and_then(|candidates| {
                if let Some(ref sc) = item_scope {
                    candidates
                        .iter()
                        .copied()
                        .find(|&ei| {
                            val_non_empty_str(&entries[ei].data, "scope").as_deref()
                                == Some(sc.as_str())
                        })
                        .or_else(|| {
                            candidates
                                .iter()
                                .copied()
                                .find(|&ei| val_non_empty_str(&entries[ei].data, "scope").is_none())
                        })
                } else {
                    candidates
                        .iter()
                        .copied()
                        .find(|&ei| {
                            home_scope.is_some()
                                && val_non_empty_str(&entries[ei].data, "scope").as_deref()
                                    == home_scope
                        })
                        .or_else(|| candidates.first().copied())
                }
            });

            let entry_idx = match found_idx {
                Some(ei) => ei,
                None => {
                    let ei = entries.len();
                    let mut data = item.clone();
                    data.remove("ranks");
                    entries.push(Entry {
                        data,
                        source: source.to_string(),
                        ranks: Map::new(),
                        rrf: 0.0,
                        best_rank: rank,
                        best_source: source.to_string(),
                    });
                    by_content.entry(content_key).or_default().push(ei);
                    ei
                }
            };

            let entry = &mut entries[entry_idx];
            // Deduplicated aliases from entry and incoming match
            let mut aliases: Vec<String> = Vec::new();
            for src_val in [entry.data.get("card_aliases"), item.get("card_aliases")] {
                if let Some(Value::Array(arr)) = src_val {
                    for a in arr {
                        if let Some(s) = a.as_str() {
                            if !aliases.iter().any(|existing| existing == s) {
                                aliases.push(s.to_string());
                            }
                        }
                    }
                }
            }

            if source == "hub" {
                if let Some(Value::Object(hub_ranks)) = item.get("ranks") {
                    entry
                        .data
                        .insert("hub_ranks".to_string(), Value::Object(hub_ranks.clone()));
                } else {
                    entry.data.remove("hub_ranks");
                }
            }

            entry.ranks.insert(source.to_string(), json!(rank));
            entry.rrf += 1.0 / (RRF_K + rank as f64);

            let combined_scope = val_non_empty_str(&entry.data, "scope").or(item_scope.clone());
            let scoped_id = if item_scope.is_some() {
                item.get("card_id").cloned()
            } else {
                entry.data.get("card_id").cloned()
            };

            if (rank, source_order(source)) < (entry.best_rank, source_order(&entry.best_source)) {
                entry.best_rank = rank;
                entry.best_source = source.to_string();
                for (k, v) in item {
                    if k != "ranks" {
                        entry.data.insert(k.clone(), v.clone());
                    }
                }
                entry.source = source.to_string();
            }

            entry
                .data
                .insert("card_aliases".to_string(), json!(aliases));
            if let Some(sc) = combined_scope {
                entry.data.insert("scope".to_string(), Value::String(sc));
                if let Some(id_val) = scoped_id {
                    entry.data.insert("card_id".to_string(), id_val);
                }
            }
        }
    }

    entries.sort_by(|a, b| {
        let a_path = a.data.get("path").and_then(Value::as_str).unwrap_or("None");
        let b_path = b.data.get("path").and_then(Value::as_str).unwrap_or("None");
        b.rrf
            .total_cmp(&a.rrf)
            .then_with(|| source_order(&a.source).cmp(&source_order(&b.source)))
            .then_with(|| a_path.cmp(b_path))
    });

    entries
        .into_iter()
        .take(limit)
        .map(|mut entry| {
            let rounded = round_py_6(entry.rrf);
            entry
                .data
                .insert("source".to_string(), Value::String(entry.source));
            entry
                .data
                .insert("ranks".to_string(), Value::Object(entry.ranks));
            entry.data.insert("score".to_string(), json!(rounded));
            entry.data
        })
        .collect()
}

/// Match Python's `round(value, 6)` decimal round-half-to-even without
/// binary64 pre-scaling drift (e.g. `1/80 + 1/128` -> `0.020313`).
fn round_py_6(value: f64) -> f64 {
    format!("{value:.6}").parse::<f64>().unwrap_or(value)
}

/// Merge per-scope hub replies (`memory_hub_search._merge_scope_replies`).
pub fn merge_scope_replies(replies: &[Map<String, Value>], limit: usize) -> Map<String, Value> {
    let mut ranked: Vec<(bool, usize, usize, Map<String, Value>)> = Vec::new();
    for (position, reply) in replies.iter().enumerate() {
        if let Some(Value::Array(matches)) = reply.get("matches") {
            for (rank, m) in matches.iter().enumerate() {
                if let Some(obj) = m.as_object() {
                    let demoted = obj
                        .get("source_demoted")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    ranked.push((demoted, rank, position, obj.clone()));
                }
            }
        }
    }
    ranked.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    let merged_matches: Vec<Value> = ranked
        .into_iter()
        .take(limit)
        .map(|(_, _, _, m)| Value::Object(m))
        .collect();

    let mut merged = Map::new();
    merged.insert("matches".to_string(), Value::Array(merged_matches));

    let all_int_counts = !replies.is_empty()
        && replies
            .iter()
            .all(|r| r.get("match_count").is_some_and(Value::is_i64));
    if all_int_counts {
        let total: i64 = replies
            .iter()
            .filter_map(|r| r.get("match_count").and_then(Value::as_i64))
            .sum();
        merged.insert("match_count".to_string(), json!(total));
    }

    let mut mode: Option<String> = None;
    let mut stale = false;
    for reply in replies {
        if let Some(Value::Object(ret)) = reply.get("retrieval") {
            if mode.is_none() {
                if let Some(m) = ret.get("mode").and_then(Value::as_str) {
                    mode = Some(m.to_string());
                }
            }
            if ret.get("stale").and_then(Value::as_bool) == Some(true) {
                stale = true;
            }
        }
    }
    merged.insert(
        "retrieval".to_string(),
        json!({ "mode": mode, "stale": stale }),
    );
    merged
}

// ---------------------------------------------------------------------------
// Hub search orchestration
// ---------------------------------------------------------------------------

struct ScopeSearch {
    body: Option<Map<String, Value>>,
    refused: Vec<String>,
    unprobed: Vec<String>,
    remembered: Vec<String>,
}

fn hub_search_once(
    client: &MemoryHubClient<'_>,
    query: &str,
    limit: usize,
    query_source: &str,
    scopes: &[String],
    deadline: Instant,
) -> Result<Map<String, Value>, HubCallError> {
    let mut fields = Map::new();
    fields.insert("query".to_string(), json!(query));
    fields.insert("limit".to_string(), json!(limit));
    fields.insert("query_source".to_string(), json!(query_source));
    fields.insert("scopes".to_string(), json!(scopes));

    let mut has_session = false;
    if !hub_lacks_search_sessions(&client.identity) {
        if let Some((sid, kind)) = interactive_session_from_env() {
            fields.insert("session_id".to_string(), json!(sid));
            fields.insert("session_kind".to_string(), json!(kind));
            has_session = true;
        }
    }

    let call = |f: Map<String, Value>| -> Result<Map<String, Value>, HubCallError> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(HubCallError::Unavailable {
                reason: "timeout".to_string(),
                status: None,
            });
        }
        client.call("search", f, remaining)
    };

    match call(fields.clone()) {
        Ok(body) => Ok(body),
        Err(HubCallError::Refusal {
            status,
            code,
            error,
        }) => {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if code != "memory_query_invalid" || !has_session || remaining.is_zero() {
                return Err(HubCallError::Refusal {
                    status,
                    code,
                    error,
                });
            }
            fields.remove("session_id");
            fields.remove("session_kind");
            let body = call(fields)?;
            mark_hub_without_search_sessions(&client.identity);
            Ok(body)
        }
        Err(err) => Err(err),
    }
}

fn unix_now_seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

#[allow(clippy::too_many_arguments)]
fn search_readable_scopes(
    target: &Path,
    client: &MemoryHubClient<'_>,
    query: &str,
    limit: usize,
    query_source: &str,
    scopes: &[String],
    deadline: Instant,
    now_epoch: f64,
) -> Result<ScopeSearch, HubCallError> {
    let live_refused = refused_scopes(target, now_epoch);
    let remembered: Vec<String> = scopes
        .iter()
        .filter(|s| live_refused.contains_key(s.as_str()))
        .cloned()
        .collect();
    let mut refused = remembered.clone();
    let send: Vec<String> = scopes
        .iter()
        .filter(|s| !live_refused.contains_key(s.as_str()))
        .cloned()
        .collect();

    if send.is_empty() {
        return Ok(ScopeSearch {
            body: None,
            refused,
            unprobed: Vec::new(),
            remembered,
        });
    }

    match hub_search_once(client, query, limit, query_source, &send, deadline) {
        Ok(body) => {
            forget_refused_scopes(target, &send, now_epoch, Some(deadline));
            return Ok(ScopeSearch {
                body: Some(body),
                refused,
                unprobed: Vec::new(),
                remembered,
            });
        }
        Err(err) if err.is_missing_grant() => {
            if send.len() == 1 {
                remember_refused_scopes(target, &send, now_epoch, Some(deadline));
                refused.extend(send);
                return Ok(ScopeSearch {
                    body: None,
                    refused,
                    unprobed: Vec::new(),
                    remembered,
                });
            }
        }
        Err(err) => return Err(err),
    }

    let mut replies: Vec<Map<String, Value>> = Vec::new();
    let mut unprobed: Vec<String> = Vec::new();
    for (idx, scope) in send.iter().enumerate() {
        if deadline.saturating_duration_since(Instant::now()).is_zero() {
            unprobed = send[idx..].to_vec();
            break;
        }
        match hub_search_once(
            client,
            query,
            limit,
            query_source,
            std::slice::from_ref(scope),
            deadline,
        ) {
            Ok(reply) => replies.push(reply),
            Err(err) if err.is_missing_grant() => {
                remember_refused_scopes(
                    target,
                    std::slice::from_ref(scope),
                    now_epoch,
                    Some(deadline),
                );
                refused.push(scope.clone());
            }
            Err(HubCallError::Unavailable { reason, .. }) if reason == "timeout" => {
                unprobed = send[idx..].to_vec();
                break;
            }
            Err(err) => return Err(err),
        }
    }

    let body = if replies.is_empty() {
        None
    } else {
        Some(merge_scope_replies(&replies, limit))
    };
    Ok(ScopeSearch {
        body,
        refused,
        unprobed,
        remembered,
    })
}

fn local_matches(target: &Path, query: &str) -> Result<Vec<Map<String, Value>>, HubSearchError> {
    let payload = search::search_cards(target, query, WIDE, None)
        .map_err(|e| HubSearchError::Config(e.to_string()))?;
    let mut out = Vec::with_capacity(payload.matches.len());
    for m in payload.matches {
        let mut obj = match m.to_json() {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        match fs::read_to_string(target.join(&m.path)) {
            Ok(text) => {
                obj.insert("content_hash".to_string(), json!(content_hash(&text)));
                let pub_id = publication_card_id(&text, &m.path, &m.card_id);
                if pub_id != m.card_id {
                    let mut aliases = vec![m.card_id.clone()];
                    for a in &m.card_aliases {
                        if !aliases.contains(a) {
                            aliases.push(a.clone());
                        }
                    }
                    obj.insert("card_aliases".to_string(), json!(aliases));
                }
                obj.insert("publication_id".to_string(), json!(pub_id));
            }
            Err(_) => {
                obj.insert("content_hash".to_string(), Value::Null);
            }
        }
        out.push(obj);
    }
    Ok(out)
}

/// LoggedMatch adapter for fused JSON match objects.
pub struct FusedLoggedMatch {
    card_id: String,
    path: String,
    card_aliases: Vec<String>,
}

impl LoggedMatch for FusedLoggedMatch {
    fn card_id(&self) -> &str {
        &self.card_id
    }
    fn path(&self) -> &str {
        &self.path
    }
    fn card_aliases(&self) -> &[String] {
        &self.card_aliases
    }
}

/// Result of a hub-mode fused search (`memory_hub_search.search_payload`).
#[derive(Clone, Debug)]
pub struct HubSearchPayload {
    pub value: Map<String, Value>,
}

impl HubSearchPayload {
    pub fn to_json_text(&self) -> String {
        pyjson::dumps(&Value::Object(self.value.clone()), Style::Indent2)
    }

    pub fn to_text(&self) -> String {
        let query = self
            .value
            .get("query")
            .and_then(Value::as_str)
            .unwrap_or("");
        let match_count = self
            .value
            .get("match_count")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let hub_count = match self.value.get("hub_match_count").and_then(Value::as_i64) {
            Some(c) => format!(", hub reports {c}"),
            None => String::new(),
        };
        let mut lines = vec![format!(
            "memory search: {query} ({match_count} match(es){hub_count})"
        )];
        if let Some(warning) = self.value.get("warning").and_then(Value::as_str) {
            lines.push(format!("warning: {warning}"));
        }
        if let Some(Value::Array(matches)) = self.value.get("matches") {
            for item in matches {
                if let Some(obj) = item.as_object() {
                    let path = obj.get("path").and_then(Value::as_str).unwrap_or("");
                    let source = obj.get("source").and_then(Value::as_str).unwrap_or("");
                    let title = obj.get("title").and_then(Value::as_str).unwrap_or("");
                    lines.push(format!("- {path}  [{source}]  {title}"));
                }
            }
        }
        lines.join("\n")
    }

    pub fn logged_matches(&self) -> Vec<FusedLoggedMatch> {
        self.value
            .get("matches")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .map(|obj| FusedLoggedMatch {
                card_id: obj
                    .get("card_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                path: obj
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                card_aliases: obj
                    .get("card_aliases")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect(),
            })
            .collect()
    }
}

/// Run hub-mode fused search (`memory_hub_search.search_payload`).
pub fn search_payload(
    target: &Path,
    query: &str,
    limit: usize,
    query_source: &str,
    settings: &HubSettings,
    transport: &dyn HubTransport,
) -> Result<HubSearchPayload, HubSearchError> {
    search_payload_with_budget(
        target,
        query,
        limit,
        query_source,
        settings,
        transport,
        SEARCH_BUDGET,
        unix_now_seconds(),
    )
}

/// Run hub-mode fused search with explicit budget and wall clock (for deterministic tests).
#[allow(clippy::too_many_arguments)]
pub fn search_payload_with_budget(
    target: &Path,
    query: &str,
    limit: usize,
    query_source: &str,
    settings: &HubSettings,
    transport: &dyn HubTransport,
    budget: Duration,
    now_epoch: f64,
) -> Result<HubSearchPayload, HubSearchError> {
    let target = fsio::resolve(&fsio::expand_user(target));
    let local = local_matches(&target, query)?;
    let deadline = Instant::now() + budget;

    let mut lists: BTreeMap<&str, Vec<Map<String, Value>>> = BTreeMap::new();
    lists.insert("local", local);

    let mut retrieval = Map::new();
    retrieval.insert("hub".to_string(), json!("ok"));
    retrieval.insert("degraded".to_string(), json!(false));

    let hub_limit = limit.min(HUB_LIMIT_MAX);
    let mut hub_match_count: Option<i64> = None;
    let mut notes: Vec<String> = Vec::new();
    let mut refused: Vec<String> = Vec::new();
    let mut unprobed: Vec<String> = Vec::new();
    let mut remembered: Vec<String> = Vec::new();
    let mut hub_id = String::new();

    let call_outcome = (|| -> Result<(), HubCallError> {
        let client = MemoryHubClient::new(&settings.hub_url, &settings.token, transport)?;
        hub_id = client.identity.clone();
        let found = search_readable_scopes(
            &target,
            &client,
            query,
            hub_limit,
            query_source,
            &settings.read_scopes,
            deadline,
            now_epoch,
        )?;
        refused = found.refused;
        unprobed = found.unprobed;
        remembered = found.remembered;
        match found.body {
            None => {
                retrieval.insert("hub".to_string(), json!("refused"));
                retrieval.insert("degraded".to_string(), json!(true));
                retrieval.insert("reason".to_string(), json!("memory_grant_missing"));
                retrieval.insert("status".to_string(), json!(403));
                let fallback: Vec<&str> = lists.keys().copied().collect();
                retrieval.insert("fallback".to_string(), json!(fallback));
            }
            Some(body) => {
                let mut hub_list = Vec::new();
                if let Some(Value::Array(raw_matches)) = body.get("matches") {
                    for raw in raw_matches {
                        let Some(obj) = raw.as_object() else {
                            continue;
                        };
                        let Some(scope) = obj.get("scope").and_then(Value::as_str) else {
                            continue;
                        };
                        if !settings.read_scopes.iter().any(|s| s == scope) {
                            continue;
                        }
                        let mut m = obj.clone();
                        let needs_path = match m.get("path") {
                            Some(Value::String(s)) => s.is_empty(),
                            _ => true,
                        };
                        if needs_path {
                            let cid = m.get("card_id").and_then(Value::as_str).unwrap_or("None");
                            m.insert("path".to_string(), json!(format!("cards/{cid}.md")));
                        }
                        hub_list.push(m);
                    }
                }
                lists.insert("hub", hub_list);
                let hub_ret = body.get("retrieval").and_then(Value::as_object);
                retrieval.insert(
                    "effective".to_string(),
                    hub_ret
                        .and_then(|r| r.get("mode"))
                        .cloned()
                        .unwrap_or(Value::Null),
                );
                retrieval.insert(
                    "stale".to_string(),
                    hub_ret
                        .and_then(|r| r.get("stale"))
                        .cloned()
                        .unwrap_or(Value::Null),
                );
                if let Some(count) = body.get("match_count").and_then(Value::as_i64) {
                    hub_match_count = Some(count);
                }
                if limit > HUB_LIMIT_MAX {
                    retrieval.insert("hub_limit".to_string(), json!(HUB_LIMIT_MAX));
                    notes.push(format!(
                        "the hub returns at most {HUB_LIMIT_MAX} matches per search; --limit {limit} was capped there"
                    ));
                }
            }
        }
        Ok(())
    })();

    if let Err(err) = call_outcome {
        match err {
            HubCallError::Unavailable { reason, .. } => {
                retrieval.insert("hub".to_string(), json!("unavailable"));
                retrieval.insert("degraded".to_string(), json!(true));
                retrieval.insert("reason".to_string(), json!(reason));
                if !hub_id.is_empty() {
                    let (replica, incomplete) = replica_matches(&target, query, &hub_id, settings)?;
                    let has_replica = !replica.is_empty();
                    if has_replica {
                        lists.insert("replica", replica);
                    }
                    if incomplete {
                        retrieval.insert("replica_incomplete".to_string(), json!(true));
                    }
                    if !has_replica && replica_snapshot_missing(&target)? {
                        retrieval.insert("replica_unusable".to_string(), json!("snapshot-missing"));
                        notes.push("the replica's heads snapshot is missing, so it was not used; run memory hub pull".to_string());
                    }
                }
                let fallback: Vec<&str> = lists.keys().copied().collect();
                retrieval.insert("fallback".to_string(), json!(fallback));
            }
            HubCallError::Refusal { status, code, .. } => {
                retrieval.insert("hub".to_string(), json!("refused"));
                retrieval.insert("degraded".to_string(), json!(true));
                let reason = if code.is_empty() {
                    format!("http-{status}")
                } else {
                    code
                };
                retrieval.insert("reason".to_string(), json!(reason));
                retrieval.insert("status".to_string(), json!(status));
                let fallback: Vec<&str> = lists.keys().copied().collect();
                retrieval.insert("fallback".to_string(), json!(fallback));
            }
            HubCallError::Config(_) => {
                retrieval.insert("hub".to_string(), json!("unavailable"));
                retrieval.insert("degraded".to_string(), json!(true));
                retrieval.insert("reason".to_string(), json!("hub-config-invalid"));
                let fallback: Vec<&str> = lists.keys().copied().collect();
                retrieval.insert("fallback".to_string(), json!(fallback));
            }
        }
    }

    if !refused.is_empty() {
        retrieval.insert("skipped_scopes".to_string(), json!(refused));
    }
    if !unprobed.is_empty() {
        retrieval.insert("unprobed_scopes".to_string(), json!(unprobed));
    }

    let all_fused = fuse(&lists, usize::MAX, settings.scope.as_deref());
    let match_count = all_fused.len();
    let matches: Vec<Value> = all_fused
        .into_iter()
        .take(limit)
        .map(Value::Object)
        .collect();

    if retrieval.get("degraded").and_then(Value::as_bool) == Some(true) {
        let is_refused = retrieval.get("hub").and_then(Value::as_str) == Some("refused");
        let verb = if is_refused { "refused" } else { "unavailable" };
        let status_prefix = if is_refused {
            match retrieval.get("status").and_then(Value::as_u64) {
                Some(s) => format!("{s} "),
                None => String::new(),
            }
        } else {
            String::new()
        };
        let reason = retrieval
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("");
        let fallback_joined = retrieval
            .get("fallback")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" and ")
            })
            .unwrap_or_default();
        let mut warning =
            format!("hub search {verb} ({status_prefix}{reason}); answered from {fallback_joined}");
        if retrieval.get("replica_incomplete").and_then(Value::as_bool) == Some(true) {
            warning.push_str("; the replica is incomplete (it reached its size cap)");
        }
        notes.insert(0, warning);
    }

    if let Some(Value::Array(skipped)) = retrieval.get("skipped_scopes") {
        let names: Vec<&str> = skipped.iter().filter_map(Value::as_str).collect();
        if !names.is_empty() {
            notes.push(format!(
                "the hub refused a read grant on {}",
                names.join(", ")
            ));
        }
    }
    if let Some(Value::Array(unp)) = retrieval.get("unprobed_scopes") {
        let names: Vec<&str> = unp.iter().filter_map(Value::as_str).collect();
        if !names.is_empty() {
            notes.push(format!(
                "the search budget ended before {} could be searched",
                names.join(", ")
            ));
        }
    }
    if !remembered.is_empty() {
        let minutes = (REFUSED_SCOPES_TTL_SECONDS as u64) / 60;
        notes.push(format!(
            "those refusals are remembered for {minutes} minutes, then those scopes are tried again"
        ));
    }

    let mut payload = Map::new();
    payload.insert(
        "target".to_string(),
        json!(target.to_string_lossy().into_owned()),
    );
    payload.insert("query".to_string(), json!(query));
    payload.insert("mode".to_string(), json!(settings.mode));
    payload.insert("match_count".to_string(), json!(match_count));
    payload.insert("matches".to_string(), Value::Array(matches));
    payload.insert("retrieval".to_string(), Value::Object(retrieval));
    if let Some(hc) = hub_match_count {
        payload.insert("hub_match_count".to_string(), json!(hc));
    }
    if !notes.is_empty() {
        payload.insert("warning".to_string(), json!(notes.join("; ")));
    }
    Ok(HubSearchPayload { value: payload })
}
