//! Installed native component state schema v1.
//!
//! Mirrors `src/brigade/component_state.py`.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;

use serde_json::{Map, Value, json};

use crate::commands::json_pretty;

use super::manifest::SUPPORTED_PLATFORMS;
use super::paths::{is_sha256, safe_basename};

pub const SCHEMA_VERSION: u64 = 1;

const TOP_LEVEL_KEYS: &[&str] = &[
    "brigade_version",
    "components",
    "installed_at",
    "manifest_revision",
    "platform",
    "schema_version",
];

const RECORD_KEYS: &[&str] = &[
    "asset_name",
    "byte_size",
    "component_revision",
    "download_url",
    "executable",
    "sha256",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledComponentRecord {
    pub component_revision: String,
    pub asset_name: String,
    pub byte_size: u64,
    pub sha256: String,
    pub download_url: String,
    pub executable: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledState {
    pub schema_version: u64,
    pub brigade_version: String,
    pub manifest_revision: String,
    pub platform: String,
    pub installed_at: String,
    pub components: BTreeMap<String, InstalledComponentRecord>,
}

fn non_empty_str(val: &Value) -> Option<String> {
    let s = val.as_str()?.trim();
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

fn has_exact_keys(obj: &Map<String, Value>, expected: &[&str]) -> bool {
    obj.len() == expected.len() && expected.iter().all(|k| obj.contains_key(*k))
}

fn parse_record(val: &Value) -> Option<InstalledComponentRecord> {
    let obj = val.as_object()?;
    if !has_exact_keys(obj, RECORD_KEYS) {
        return None;
    }
    let byte_size = obj.get("byte_size")?.as_u64().filter(|&n| n > 0)?;
    let component_revision = non_empty_str(obj.get("component_revision")?)?;
    let asset_name = non_empty_str(obj.get("asset_name")?)?;
    let download_url = non_empty_str(obj.get("download_url")?)?;
    let executable = non_empty_str(obj.get("executable")?)?;
    let sha256 = obj.get("sha256")?.as_str()?;
    if !is_sha256(sha256) {
        return None;
    }
    Some(InstalledComponentRecord {
        component_revision,
        asset_name,
        byte_size,
        sha256: sha256.to_string(),
        download_url,
        executable,
    })
}

pub fn is_valid_iso_datetime(text: &str) -> bool {
    // Accept ISO-8601 date-time timestamps (e.g. `2026-07-19T12:00:00Z`,
    // `2026-07-19T12:00:00.123456+00:00`) using strict field and offset checks.
    let trimmed = text.trim();
    if trimmed.is_empty() || !trimmed.is_ascii() {
        return false;
    }
    let Some(sep_idx) = trimmed
        .char_indices()
        .find(|(i, c)| *i >= 8 && matches!(c, 'T' | 't' | ' '))
        .map(|(i, _)| i)
    else {
        return false;
    };
    let time_part = &trimmed[sep_idx + 1..];
    if time_part.is_empty()
        || !time_part.bytes().all(|b| {
            b.is_ascii_digit() || matches!(b, b':' | b'.' | b',' | b'+' | b'-' | b'Z' | b'z')
        })
    {
        return false;
    }
    let mut normalized = trimmed.to_string();
    if normalized.as_bytes()[sep_idx] == b't' {
        normalized.replace_range(sep_idx..=sep_idx, "T");
    }
    if normalized.ends_with('z') {
        normalized.pop();
        normalized.push('Z');
    }
    if let Some(off_idx) = normalized[sep_idx + 1..].find(['+', '-']) {
        let off = &normalized[sep_idx + 1 + off_idx + 1..];
        let valid_off = match off.split_once(':') {
            Some((h, m)) => h.len() == 2 && m.len() == 2,
            None => off.len() == 2 || off.len() == 4,
        };
        if !valid_off {
            return false;
        }
    }
    brigade_memory::pytime::parse_timestamp_micros(&normalized).is_some()
}

pub fn load_installed_state(path: &Path) -> Option<InstalledState> {
    let raw = fs::read_to_string(path).ok()?;
    let payload: Value = serde_json::from_str(&raw).ok()?;
    let obj = payload.as_object()?;
    if !has_exact_keys(obj, TOP_LEVEL_KEYS) {
        return None;
    }
    let schema_version = obj.get("schema_version")?.as_u64()?;
    if schema_version != SCHEMA_VERSION {
        return None;
    }
    let brigade_version = non_empty_str(obj.get("brigade_version")?)?;
    let manifest_revision = non_empty_str(obj.get("manifest_revision")?)?;
    let platform = non_empty_str(obj.get("platform")?)?;
    let installed_at = non_empty_str(obj.get("installed_at")?)?;
    if !SUPPORTED_PLATFORMS.contains(&platform.as_str()) || !is_valid_iso_datetime(&installed_at) {
        return None;
    }
    let comp_obj = obj.get("components")?.as_object()?;
    let mut components = BTreeMap::new();
    for (key, val) in comp_obj {
        if key.trim().is_empty() || !safe_basename(key) {
            return None;
        }
        let rec = parse_record(val)?;
        components.insert(key.clone(), rec);
    }
    Some(InstalledState {
        schema_version,
        brigade_version,
        manifest_revision,
        platform,
        installed_at,
        components,
    })
}

pub fn render_installed_state(state: &InstalledState) -> Value {
    let mut comp_map = Map::new();
    for (key, rec) in &state.components {
        comp_map.insert(
            key.clone(),
            json!({
                "asset_name": rec.asset_name,
                "byte_size": rec.byte_size,
                "component_revision": rec.component_revision,
                "download_url": rec.download_url,
                "executable": rec.executable,
                "sha256": rec.sha256,
            }),
        );
    }
    json!({
        "brigade_version": state.brigade_version,
        "components": Value::Object(comp_map),
        "installed_at": state.installed_at,
        "manifest_revision": state.manifest_revision,
        "platform": state.platform,
        "schema_version": state.schema_version,
    })
}

pub fn state_digest_map(state: &InstalledState) -> BTreeMap<&str, &str> {
    state
        .components
        .iter()
        .map(|(k, v)| (k.as_str(), v.sha256.as_str()))
        .collect()
}

pub fn should_rotate_previous(current: Option<&InstalledState>, next: &InstalledState) -> bool {
    let Some(current) = current else {
        return false;
    };
    if current.manifest_revision != next.manifest_revision {
        return true;
    }
    state_digest_map(current) != state_digest_map(next)
}

pub fn write_bytes_atomic_with_mode(
    path: &Path,
    bytes: &[u8],
    #[cfg(unix)] mode: Option<u32>,
) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("invalid path without parent: {}", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("state");
    let pid = std::process::id();
    let mut attempt = 0u64;
    let tmp_path = loop {
        let candidate = parent.join(format!(".{name}.{pid}.{attempt}.tmp"));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(mut file) => {
                if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
                    let _ = fs::remove_file(&candidate);
                    return Err(format!("failed to write {}: {err}", path.display()));
                }
                #[cfg(unix)]
                if let Some(m) = mode {
                    use std::os::unix::fs::PermissionsExt;
                    if let Err(err) = file.set_permissions(fs::Permissions::from_mode(m)) {
                        let _ = fs::remove_file(&candidate);
                        return Err(format!("failed to set mode on {}: {err}", path.display()));
                    }
                }
                break candidate;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                attempt += 1;
            }
            Err(err) => {
                return Err(format!(
                    "failed to create temp file for {}: {err}",
                    path.display()
                ));
            }
        }
    };
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to replace {}: {err}", path.display()));
    }
    Ok(())
}

pub fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        write_bytes_atomic_with_mode(path, bytes, None)
    }
    #[cfg(not(unix))]
    {
        write_bytes_atomic_with_mode(path, bytes)
    }
}

pub fn write_installed_state(path: &Path, state: &InstalledState) -> Result<(), String> {
    let rendered = json_pretty(&render_installed_state(state));
    let mut content = rendered;
    content.push('\n');
    write_bytes_atomic(path, content.as_bytes())
}
