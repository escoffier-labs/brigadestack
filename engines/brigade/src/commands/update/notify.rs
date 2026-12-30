//! Passive update-notice cache refresh (`brigade update --notify-refresh`).
//!
//! Mirrors `src/brigade/update_notify.py::run_refresh`.

use std::collections::BTreeMap;
use std::fs;
use std::time::Duration;

use serde_json::{Map, Value, json};

use crate::commands::json_pretty;
use crate::commands::setup::paths::{cache_root, update_notify_cache_path};
use crate::commands::setup::state::write_bytes_atomic;
use crate::commands::setup::transport::{HttpTransport, RedirectPolicy};

pub const CHECK_URL: &str = "https://check.brigade.tools/v1/version";
const STATE_LOCK_TIMEOUT: Duration = Duration::from_millis(250);
const REFRESH_TIMEOUT_SECS: u64 = 5;

const ALLOWED_INSTALL_CHANNELS: &[&str] = &["pipx", "pip", "uvx", "npm", "source", "plugin"];

fn is_explicit_false(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off"
    )
}

fn is_falsey(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.is_empty() || is_explicit_false(trimmed)
}

pub fn update_check_disabled(env: &BTreeMap<String, String>) -> bool {
    env.get("BRIGADE_NO_UPDATE_CHECK")
        .is_some_and(|v| !is_falsey(v))
}

fn telemetry_uncounted(env: &BTreeMap<String, String>) -> bool {
    env.get("DO_NOT_TRACK").is_some_and(|v| !is_falsey(v))
        || env
            .get("BRIGADE_TELEMETRY")
            .is_some_and(|v| is_explicit_false(v))
}

fn resolved_install_channel(env: &BTreeMap<String, String>) -> &'static str {
    if let Some(raw) = env.get("BRIGADE_INSTALL_CHANNEL") {
        if let Some(&allowed) = ALLOWED_INSTALL_CHANNELS.iter().find(|&&ch| ch == raw) {
            return allowed;
        }
    }
    "source"
}

pub fn parse_plain_version(text: &str) -> Option<Vec<u64>> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    for part in trimmed.split('.') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        out.push(part.parse::<u64>().ok()?);
    }
    Some(out)
}

/// Fetch the latest version into `<cache_root>/brigade/update-notify.json`.
/// Always exits 0, even on network error, invalid payload, or unwritable cache.
pub fn run_refresh_with(
    env: &BTreeMap<String, String>,
    now_secs: f64,
    http: &dyn HttpTransport,
) -> u8 {
    if update_check_disabled(env) || env.get("CI").is_some_and(|v| !v.is_empty()) {
        return 0;
    }
    let Ok(cache) = cache_root(env, None) else {
        return 0;
    };
    let path = update_notify_cache_path(&cache);

    let ua_owned;
    let mut headers: Vec<(&str, &str)> = Vec::new();
    if telemetry_uncounted(env) {
        headers.push(("User-Agent", "brigadestack-update-check"));
    } else {
        let os_label = match std::env::consts::OS {
            "macos" => "Darwin",
            "linux" => "Linux",
            "windows" => "Windows",
            other => other,
        };
        ua_owned = format!("brigadestack/{} ({os_label})", crate::VERSION);
        headers.push(("User-Agent", ua_owned.as_str()));
        headers.push(("X-Brigade-Channel", resolved_install_channel(env)));
    }

    let Ok(payload) = http.get_json(
        CHECK_URL,
        &headers,
        None,
        REFRESH_TIMEOUT_SECS,
        &RedirectPolicy::RejectAll,
    ) else {
        return 0;
    };
    let Some(latest) = payload
        .as_object()
        .and_then(|o| o.get("latest"))
        .and_then(Value::as_str)
    else {
        return 0;
    };
    if parse_plain_version(latest).is_none() {
        return 0;
    }

    let Some(parent) = path.parent() else {
        return 0;
    };
    if fs::create_dir_all(parent).is_err() {
        return 0;
    }
    let lock_path = parent.join("update-notify.lock");
    let Ok(_lock) = brigade_memory::fsio::FileLock::acquire(&lock_path, STATE_LOCK_TIMEOUT) else {
        return 0;
    };

    let mut state: Map<String, Value> = fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    state.insert("checked_at".to_string(), json!(now_secs));
    state.insert("latest".to_string(), json!(latest));
    let mut rendered = json_pretty(&Value::Object(state));
    rendered.push('\n');
    let _ = write_bytes_atomic(&path, rendered.as_bytes());
    0
}
