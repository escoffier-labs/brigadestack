//! User-local install and cache path invariants for native components.
//!
//! Mirrors `src/brigade/component_paths.py`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn is_git_sha(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn host_system() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        std::env::consts::OS
    }
}

pub fn normalize_system(system: Option<&str>) -> Result<&'static str, String> {
    let raw = match system {
        Some(s) => s.to_ascii_lowercase(),
        None => host_system().to_ascii_lowercase(),
    };
    match raw.as_str() {
        "darwin" | "macos" | "mac os x" => Ok("darwin"),
        "windows" | "nt" => Ok("windows"),
        "linux" => Ok("linux"),
        _ => Err(format!(
            "unsupported component path platform system '{raw}'; supported systems: darwin, linux, windows"
        )),
    }
}

pub fn is_windows_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    path.contains('\\') || (bytes.len() > 1 && bytes[1] == b':')
}

pub fn safe_basename(name: &str) -> bool {
    if name.is_empty() || name == "." || name == ".." {
        return false;
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return false;
    }
    // Reject Windows drive-relative names like `C:foo`.
    let bytes = name.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return false;
    }
    true
}

fn join_parts(parts: &[&str], windows: bool) -> String {
    let sep = if windows { '\\' } else { '/' };
    let mut out = String::new();
    for (idx, part) in parts.iter().enumerate() {
        if idx == 0 {
            let trimmed = if windows {
                part.trim_end_matches(['\\', '/'])
            } else if *part == "/" {
                "/"
            } else {
                part.trim_end_matches('/')
            };
            out.push_str(trimmed);
        } else {
            let trimmed = part.trim_matches(['/', '\\']);
            if trimmed.is_empty() {
                continue;
            }
            if !out.is_empty() && !out.ends_with(sep) {
                out.push(sep);
            }
            out.push_str(trimmed);
        }
    }
    out
}

fn normalize_root(path: &str, windows: bool) -> String {
    if windows {
        let replaced = path.replace('/', "\\");
        let trimmed = replaced.trim_end_matches('\\');
        if trimmed.len() == 2 && trimmed.as_bytes()[1] == b':' {
            format!("{trimmed}\\")
        } else {
            trimmed.to_string()
        }
    } else if path == "/" {
        "/".to_string()
    } else {
        path.trim_end_matches('/').to_string()
    }
}

pub fn current_env() -> BTreeMap<String, String> {
    std::env::vars().collect()
}

pub fn data_root(
    env: &BTreeMap<String, String>,
    system: Option<&str>,
) -> Result<String, String> {
    let os_name = normalize_system(system)?;
    if os_name == "windows" {
        let local = env
            .get("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| "windows component data root requires LOCALAPPDATA".to_string())?;
        return Ok(normalize_root(local, true));
    }
    let home = env
        .get("HOME")
        .filter(|v| !v.is_empty())
        .ok_or_else(|| "component data root requires HOME".to_string())?;
    if os_name == "darwin" {
        return Ok(join_parts(&[home, "Library", "Application Support"], false));
    }
    if let Some(xdg) = env.get("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return Ok(normalize_root(xdg, false));
    }
    Ok(join_parts(&[home, ".local", "share"], false))
}

pub fn cache_root(
    env: &BTreeMap<String, String>,
    system: Option<&str>,
) -> Result<String, String> {
    let os_name = normalize_system(system)?;
    if os_name == "windows" {
        let local = env
            .get("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| "windows component cache root requires LOCALAPPDATA".to_string())?;
        return Ok(normalize_root(local, true));
    }
    let home = env
        .get("HOME")
        .filter(|v| !v.is_empty())
        .ok_or_else(|| "component cache root requires HOME".to_string())?;
    if os_name == "darwin" {
        return Ok(join_parts(&[home, "Library", "Caches"], false));
    }
    if let Some(xdg) = env.get("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
        return Ok(normalize_root(xdg, false));
    }
    Ok(join_parts(&[home, ".cache"], false))
}

pub fn components_dir(data_root_path: &str) -> String {
    join_parts(
        &[data_root_path, "brigade", "components"],
        is_windows_path(data_root_path),
    )
}

pub fn managed_executable_path(data_root_path: &str, executable: &str) -> String {
    let windows = is_windows_path(data_root_path);
    let owned;
    let name = if windows && !executable.to_ascii_lowercase().ends_with(".exe") {
        owned = format!("{executable}.exe");
        owned.as_str()
    } else {
        executable
    };
    join_parts(&[data_root_path, "brigade", "bin", name], windows)
}

pub fn installed_state_path(data_root_path: &str) -> String {
    join_parts(
        &[data_root_path, "brigade", "installed.json"],
        is_windows_path(data_root_path),
    )
}

pub fn installed_previous_state_path(data_root_path: &str) -> String {
    join_parts(
        &[data_root_path, "brigade", "installed.previous.json"],
        is_windows_path(data_root_path),
    )
}

pub fn update_state_path(data_root_path: &str) -> String {
    join_parts(
        &[data_root_path, "brigade", "update-state.json"],
        is_windows_path(data_root_path),
    )
}

pub fn update_lock_path(data_root_path: &str) -> String {
    join_parts(
        &[data_root_path, "brigade", "update.lock"],
        is_windows_path(data_root_path),
    )
}

pub fn verified_manifest_path(cache_root_path: &str, sha256: &str) -> Result<String, String> {
    if !is_sha256(sha256) {
        return Err("sha256 must be 64 lowercase hex characters".to_string());
    }
    let file = format!("{sha256}.json");
    Ok(join_parts(
        &[cache_root_path, "brigade", "release-manifests", &file],
        is_windows_path(cache_root_path),
    ))
}

pub fn cached_asset_path(
    cache_root_path: &str,
    sha256: &str,
    asset_name: &str,
) -> Result<String, String> {
    if !is_sha256(sha256) {
        return Err("sha256 must be 64 lowercase hex characters".to_string());
    }
    if !safe_basename(asset_name) {
        return Err("asset_name must be a safe basename".to_string());
    }
    Ok(join_parts(
        &[cache_root_path, "brigade", "components", sha256, asset_name],
        is_windows_path(cache_root_path),
    ))
}

pub fn update_notify_cache_path(cache_root_path: &str) -> PathBuf {
    Path::new(cache_root_path)
        .join("brigade")
        .join("update-notify.json")
}
