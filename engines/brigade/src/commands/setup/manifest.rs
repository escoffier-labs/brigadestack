//! Versioned manifest for pinned native Brigade components.
//!
//! Mirrors `src/brigade/component_manifest.py`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use super::paths::{is_git_sha, is_sha256, safe_basename};

pub const SCHEMA_VERSION: u64 = 1;

pub const SUPPORTED_PLATFORMS: &[&str] = &[
    "linux-amd64",
    "linux-arm64",
    "darwin-amd64",
    "darwin-arm64",
    "windows-amd64",
];

pub const KNOWN_COMPONENT_IDS: &[&str] = &[
    "agent-notify",
    "brigade-code-graph",
    "brigade-code-graph-mcp",
    "brigade-evidence",
    "brigade-evidence-gitlog",
    "brigade-verify",
    "sessionfind",
    "brigade-hub",
    "brigade",
    "brigade-hook",
];

pub const OPT_IN_COMPONENT_IDS: &[&str] = &["brigade-hub"];
pub const STANDALONE_COMPONENT_IDS: &[&str] = &["brigade", "brigade-hook"];

pub const DEFAULT_COMPONENT_IDS: &[&str] = &[
    "agent-notify",
    "brigade-code-graph",
    "brigade-code-graph-mcp",
    "brigade-evidence",
    "brigade-evidence-gitlog",
    "brigade-verify",
    "sessionfind",
];

pub const UNPUBLISHED_COMPONENT_IDS: &[&str] = &[
    "agent-notify",
    "brigade-evidence-gitlog",
    "brigade-hub",
    "brigade-verify",
];

const HUB_PLATFORMS: &[&str] = &["linux-amd64", "linux-arm64"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentSource {
    pub repository: String,
    pub release_tag: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentAsset {
    pub asset_name: String,
    pub byte_size: u64,
    pub sha256: String,
    pub download_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    pub component_revision: String,
    pub source: ComponentSource,
    pub executable: String,
    pub assets: BTreeMap<String, ComponentAsset>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentManifest {
    pub path: PathBuf,
    pub schema_version: u64,
    pub brigade_version: String,
    pub manifest_revision: String,
    pub supported_platforms: Vec<String>,
    pub components: BTreeMap<String, Component>,
    pub unknown_component_diagnostics: Vec<String>,
}

pub fn component_platforms(name: &str) -> &'static [&'static str] {
    if name == "brigade-hub" {
        HUB_PLATFORMS
    } else {
        SUPPORTED_PLATFORMS
    }
}

pub fn is_valid_platform_key(key: &str) -> bool {
    matches!(
        key,
        "linux-amd64"
            | "linux-arm64"
            | "darwin-amd64"
            | "darwin-arm64"
            | "windows-amd64"
            | "windows-arm64"
    )
}

pub fn platform_key(system: Option<&str>, machine: Option<&str>) -> Result<String, String> {
    let sys_raw =
        system
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_else(|| match std::env::consts::OS {
                "macos" => "darwin".to_string(),
                other => other.to_string(),
            });
    let mach_raw = machine
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| std::env::consts::ARCH.to_string());

    let os_name = match sys_raw.as_str() {
        "linux" => Some("linux"),
        "darwin" | "macos" => Some("darwin"),
        "windows" => Some("windows"),
        _ => None,
    };
    let arch = match mach_raw.as_str() {
        "x86_64" | "amd64" => Some("amd64"),
        "aarch64" | "arm64" => Some("arm64"),
        _ => None,
    };
    let supported = SUPPORTED_PLATFORMS.join(", ");
    let (Some(os_name), Some(arch)) = (os_name, arch) else {
        return Err(format!(
            "unsupported platform {sys_raw}-{mach_raw}; supported platform keys: {supported}"
        ));
    };
    let key = format!("{os_name}-{arch}");
    if !SUPPORTED_PLATFORMS.contains(&key.as_str()) {
        return Err(format!(
            "unsupported platform {key}; supported platform keys: {supported}"
        ));
    }
    Ok(key)
}

pub fn published_component_ids(manifest: &ComponentManifest) -> Vec<String> {
    let mut out = Vec::new();
    for &cid in KNOWN_COMPONENT_IDS {
        if STANDALONE_COMPONENT_IDS.contains(&cid) {
            continue;
        }
        if let Some(comp) = manifest.components.get(cid) {
            if !comp.assets.is_empty() {
                out.push(cid.to_string());
            }
        }
    }
    out
}

pub fn resolve_asset<'a>(
    manifest: &'a ComponentManifest,
    component_id: &str,
    platform: &str,
) -> Result<&'a ComponentAsset, String> {
    let Some(component) = manifest.components.get(component_id) else {
        let known = KNOWN_COMPONENT_IDS.join(", ");
        return Err(format!(
            "unknown component '{component_id}'; known components: {known}"
        ));
    };
    if !SUPPORTED_PLATFORMS.contains(&platform) {
        let supported = SUPPORTED_PLATFORMS.join(", ");
        return Err(format!(
            "unsupported platform '{platform}'; supported platform keys: {supported}"
        ));
    }
    let Some(asset) = component.assets.get(platform) else {
        let published = if component.assets.is_empty() {
            "none".to_string()
        } else {
            component
                .assets
                .keys()
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        };
        return Err(format!(
            "unsupported-component-platform: component '{component_id}' has no pinned native asset for '{platform}'; published platforms: {published}"
        ));
    };
    Ok(asset)
}

pub fn load(
    path: &Path,
    allow_standalone_legacy_revisions: bool,
    allow_compatible_stable_manifest: bool,
) -> Result<ComponentManifest, String> {
    let bytes = fs::read(path)
        .map_err(|_| format!("component manifest could not be loaded: {}", path.display()))?;
    load_bytes(
        &bytes,
        path,
        allow_standalone_legacy_revisions,
        allow_compatible_stable_manifest,
    )
}

pub fn load_bytes(
    content: &[u8],
    source: &Path,
    allow_standalone_legacy_revisions: bool,
    allow_compatible_stable_manifest: bool,
) -> Result<ComponentManifest, String> {
    let text = std::str::from_utf8(content).map_err(|_| {
        format!(
            "component manifest could not be loaded: {}",
            source.display()
        )
    })?;
    let raw: Value = serde_json::from_str(text).map_err(|_| {
        format!(
            "component manifest could not be loaded: {}",
            source.display()
        )
    })?;
    parse_raw(
        source,
        &raw,
        allow_standalone_legacy_revisions,
        allow_compatible_stable_manifest,
    )
}

fn reject_unexpected_keys(
    obj: &Map<String, Value>,
    allowed: &[&str],
    owner: &str,
) -> Result<(), String> {
    let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
    keys.sort_unstable();
    for key in keys {
        if !allowed.contains(&key) {
            return Err(format!("{owner} field '{key}' is not supported"));
        }
    }
    Ok(())
}

fn required_str(obj: &Map<String, Value>, key: &str, owner: &str) -> Result<String, String> {
    let Some(val) = obj.get(key).and_then(Value::as_str) else {
        return Err(format!(
            "component '{owner}' field '{key}' must be a non-empty string"
        ));
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "component '{owner}' field '{key}' must be a non-empty string"
        ));
    }
    Ok(trimmed.to_string())
}

fn parse_supported_platforms(obj: &Map<String, Value>) -> Result<Vec<String>, String> {
    let Some(arr) = obj.get("supported_platforms").and_then(Value::as_array) else {
        return Err(
            "component manifest field 'supported_platforms' must be a non-empty array".to_string(),
        );
    };
    if arr.is_empty() {
        return Err(
            "component manifest field 'supported_platforms' must be a non-empty array".to_string(),
        );
    }
    let mut platforms = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(
                "component manifest field 'supported_platforms' must list Go-style platform keys"
                    .to_string(),
            );
        };
        if !is_valid_platform_key(s) {
            return Err(
                "component manifest field 'supported_platforms' must list Go-style platform keys"
                    .to_string(),
            );
        }
        platforms.push(s.to_string());
    }
    let matches_exact = platforms.len() == SUPPORTED_PLATFORMS.len()
        && platforms
            .iter()
            .zip(SUPPORTED_PLATFORMS.iter())
            .all(|(a, b)| a == b);
    if !matches_exact {
        let expected = SUPPORTED_PLATFORMS.join(", ");
        let found = platforms.join(", ");
        return Err(format!(
            "component manifest field 'supported_platforms' must be exactly: {expected} (found: {found})"
        ));
    }
    Ok(platforms)
}

fn expected_asset_name(executable: &str, platform: &str) -> String {
    if platform == "windows-amd64" {
        format!("{executable}-{platform}.exe")
    } else {
        format!("{executable}-{platform}")
    }
}

fn validate_download_url(
    component: &str,
    platform: &str,
    asset_name: &str,
    download_url: &str,
) -> Result<(), String> {
    let Some(rest) = download_url.strip_prefix("https://") else {
        return Err(format!(
            "component '{component}' platform '{platform}' field 'download_url' must be an immutable https URL with a hostname"
        ));
    };
    let (authority, path_and_more) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err(format!(
            "component '{component}' platform '{platform}' field 'download_url' must be an immutable https URL with a hostname"
        ));
    }
    if authority != "github.com" {
        return Err(format!(
            "component '{component}' platform '{platform}' field 'download_url' must use the allowed GitHub asset host"
        ));
    }
    if path_and_more.contains('?') || path_and_more.contains('#') {
        return Err(format!(
            "component '{component}' platform '{platform}' field 'download_url' must not include query or fragment components"
        ));
    }
    let final_segment = path_and_more.rsplit('/').next().unwrap_or("");
    if final_segment != asset_name {
        return Err(format!(
            "component '{component}' platform '{platform}' field 'download_url' final path segment must equal asset_name"
        ));
    }
    Ok(())
}

fn parse_asset(
    component: &str,
    executable: &str,
    platform: &str,
    raw: &Map<String, Value>,
) -> Result<ComponentAsset, String> {
    let owner = format!("component '{component}' platform '{platform}'");
    reject_unexpected_keys(
        raw,
        &["asset_name", "byte_size", "sha256", "download_url"],
        &owner,
    )?;
    let asset_name = required_str(raw, "asset_name", &format!("{component}/{platform}"))?;
    let expected = expected_asset_name(executable, platform);
    if asset_name != expected {
        return Err(format!(
            "component '{component}' platform '{platform}' field 'asset_name' must be '{expected}'"
        ));
    }
    if !safe_basename(&asset_name) {
        return Err(format!(
            "component '{component}' platform '{platform}' field 'asset_name' must be a basename"
        ));
    }
    let byte_size = raw
        .get("byte_size")
        .and_then(Value::as_u64)
        .filter(|&n| n > 0)
        .ok_or_else(|| {
            format!(
                "component '{component}' platform '{platform}' field 'byte_size' must be a positive integer"
            )
        })?;
    let sha256 = raw
        .get("sha256")
        .and_then(Value::as_str)
        .filter(|s| is_sha256(s))
        .ok_or_else(|| {
            format!(
                "component '{component}' platform '{platform}' field 'sha256' must be 64 lowercase hex characters"
            )
        })?
        .to_string();
    let download_url = required_str(raw, "download_url", &format!("{component}/{platform}"))?;
    validate_download_url(component, platform, &asset_name, &download_url)?;
    Ok(ComponentAsset {
        asset_name,
        byte_size,
        sha256,
        download_url,
    })
}

fn validate_asset_coverage(
    name: &str,
    assets: &BTreeMap<String, ComponentAsset>,
) -> Result<(), String> {
    if assets.is_empty() {
        if !UNPUBLISHED_COMPONENT_IDS.contains(&name) {
            return Err(format!(
                "component '{name}' must publish assets for every supported platform"
            ));
        }
        return Ok(());
    }
    let published: BTreeSet<&str> = assets.keys().map(String::as_str).collect();
    let expected: BTreeSet<&str> = component_platforms(name).iter().copied().collect();
    if published != expected {
        let missing: Vec<&str> = expected.difference(&published).copied().collect();
        let extra: Vec<&str> = published.difference(&expected).copied().collect();
        let mut details = Vec::new();
        if !missing.is_empty() {
            details.push(format!("missing: {}", missing.join(", ")));
        }
        if !extra.is_empty() {
            details.push(format!("unexpected: {}", extra.join(", ")));
        }
        return Err(format!(
            "component '{name}' must publish the full supported platform matrix or no assets ({})",
            details.join("; ")
        ));
    }
    Ok(())
}

fn validate_release_tag_coverage(
    name: &str,
    assets: &BTreeMap<String, ComponentAsset>,
    release_tag: Option<&str>,
) -> Result<(), String> {
    if !assets.is_empty() {
        if release_tag.is_none() {
            return Err(format!(
                "component '{name}' field 'source.release_tag' must be set when assets are published"
            ));
        }
        return Ok(());
    }
    if release_tag.is_some() {
        return Err(format!(
            "component '{name}' field 'source.release_tag' must be omitted when assets are unpublished"
        ));
    }
    Ok(())
}

fn parse_known_component(
    name: &str,
    raw: &Map<String, Value>,
    allow_standalone_legacy_revisions: bool,
) -> Result<Component, String> {
    reject_unexpected_keys(
        raw,
        &["component_revision", "source", "executable", "assets"],
        &format!("component '{name}'"),
    )?;
    let component_revision = required_str(raw, "component_revision", name)?;
    if !allow_standalone_legacy_revisions && !is_git_sha(&component_revision) {
        return Err(format!(
            "component '{name}' field 'component_revision' must be a 40-character lowercase git SHA"
        ));
    }
    let Some(source_raw) = raw.get("source").and_then(Value::as_object) else {
        return Err(format!(
            "component '{name}' field 'source' must be an object"
        ));
    };
    reject_unexpected_keys(
        source_raw,
        &["repository", "release_tag"],
        &format!("component '{name}' source"),
    )?;
    let repository = required_str(source_raw, "repository", name)?;
    if repository.matches('/').count() != 1 {
        return Err(format!(
            "component '{name}' source.repository must be an owner/name pair"
        ));
    }
    let release_tag = match source_raw.get("release_tag") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        _ => {
            return Err(format!(
                "component '{name}' field 'source.release_tag' must be a non-empty string when present"
            ));
        }
    };
    let executable = required_str(raw, "executable", name)?;
    if executable != name {
        return Err(format!(
            "component '{name}' field 'executable' must equal the component id '{name}'"
        ));
    }
    let Some(assets_raw) = raw.get("assets").and_then(Value::as_object) else {
        return Err(format!(
            "component '{name}' field 'assets' must be an object"
        ));
    };
    let mut assets = BTreeMap::new();
    for (key, val) in assets_raw {
        if !is_valid_platform_key(key) {
            return Err(format!(
                "component '{name}' has invalid platform key '{key}'"
            ));
        }
        if !SUPPORTED_PLATFORMS.contains(&key.as_str()) {
            return Err(format!(
                "component '{name}' platform '{key}' is outside the Phase 1 support matrix"
            ));
        }
        let Some(asset_obj) = val.as_object() else {
            return Err(format!(
                "component '{name}' platform '{key}' asset must be an object"
            ));
        };
        assets.insert(key.clone(), parse_asset(name, &executable, key, asset_obj)?);
    }
    validate_asset_coverage(name, &assets)?;
    validate_release_tag_coverage(name, &assets, release_tag.as_deref())?;
    Ok(Component {
        component_revision,
        source: ComponentSource {
            repository,
            release_tag,
        },
        executable,
        assets,
    })
}

fn unknown_component_diagnostics(unknown_ids: &[String]) -> Vec<String> {
    if unknown_ids.is_empty() {
        return Vec::new();
    }
    let known = KNOWN_COMPONENT_IDS.join(", ");
    unknown_ids
        .iter()
        .map(|cid| {
            format!("component manifest lists unknown component '{cid}'; known components: {known}")
        })
        .collect()
}

pub fn parse_raw(
    source: &Path,
    raw: &Value,
    allow_standalone_legacy_revisions: bool,
    allow_compatible_stable_manifest: bool,
) -> Result<ComponentManifest, String> {
    let Some(obj) = raw.as_object() else {
        return Err(format!(
            "unsupported component manifest schema version None; this Brigade supports {SCHEMA_VERSION}"
        ));
    };
    let schema_version = obj.get("schema_version").and_then(Value::as_u64);
    if schema_version != Some(SCHEMA_VERSION) {
        return Err(format!(
            "unsupported component manifest schema version {:?}; this Brigade supports {SCHEMA_VERSION}",
            obj.get("schema_version")
        ));
    }
    reject_unexpected_keys(
        obj,
        &[
            "schema_version",
            "brigade_version",
            "manifest_revision",
            "supported_platforms",
            "components",
        ],
        "manifest",
    )?;
    let brigade_version = required_str(obj, "brigade_version", "manifest")?;
    let manifest_revision = required_str(obj, "manifest_revision", "manifest")?;
    let supported_platforms = parse_supported_platforms(obj)?;
    let Some(components_raw) = obj.get("components").and_then(Value::as_object) else {
        return Err("component manifest field 'components' must be an object".to_string());
    };

    let mut unknown_ids = Vec::new();
    let mut components = BTreeMap::new();
    for (name, value) in components_raw {
        if name.is_empty() {
            return Err("component manifest components must be named objects".to_string());
        }
        if !KNOWN_COMPONENT_IDS.contains(&name.as_str()) {
            unknown_ids.push(name.clone());
            continue;
        }
        let Some(comp_obj) = value.as_object() else {
            return Err(format!(
                "component manifest component '{name}' must be an object"
            ));
        };
        let comp = parse_known_component(name, comp_obj, allow_standalone_legacy_revisions)?;
        components.insert(name.clone(), comp);
    }

    let missing: Vec<&str> = DEFAULT_COMPONENT_IDS
        .iter()
        .copied()
        .filter(|cid| !components.contains_key(*cid))
        .collect();
    if !missing.is_empty() {
        let rejected: Vec<&str> = if allow_compatible_stable_manifest {
            missing
                .into_iter()
                .filter(|cid| !UNPUBLISHED_COMPONENT_IDS.contains(cid))
                .collect()
        } else {
            missing
        };
        if !rejected.is_empty() {
            return Err(format!(
                "component manifest is missing required components: {}",
                rejected.join(", ")
            ));
        }
    }

    let diagnostics = unknown_component_diagnostics(&unknown_ids);
    if allow_compatible_stable_manifest && !diagnostics.is_empty() {
        return Err(diagnostics.join("; "));
    }

    Ok(ComponentManifest {
        path: source.to_path_buf(),
        schema_version: SCHEMA_VERSION,
        brigade_version,
        manifest_revision,
        supported_platforms,
        components,
        unknown_component_diagnostics: diagnostics,
    })
}

/// Parse PEP 440 / SemVer release segments into a comparable tuple of ints,
/// padded to at least 3 segments. Mirrors `component_install.release_version_tuple`.
pub fn release_version_tuple(value: &str) -> Option<Vec<u64>> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    let s = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    // Strip optional epoch `N!`
    let s = if let Some((epoch, rest)) = s.split_once('!') {
        if epoch.is_empty() || !epoch.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        rest
    } else {
        s
    };
    // Strip optional local version `+...`
    let (s, local) = match s.split_once('+') {
        Some((head, tail)) => (head, Some(tail)),
        None => (s, None),
    };
    if let Some(local) = local {
        if local.is_empty()
            || !local
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return None;
        }
    }
    // Extract leading numeric release segments `N(.N)*`
    let mut idx = 0usize;
    let bytes = s.as_bytes();
    while idx < bytes.len() && (bytes[idx].is_ascii_digit() || bytes[idx] == b'.') {
        idx += 1;
    }
    // Trim trailing dot (e.g. `.dev0` starts with `.`)
    let mut rel_end = idx;
    while rel_end > 0 && bytes[rel_end - 1] == b'.' {
        rel_end -= 1;
    }
    let rel_str = &s[..rel_end];
    if rel_str.is_empty() {
        return None;
    }
    let mut release = Vec::new();
    for seg in rel_str.split('.') {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        release.push(seg.parse::<u64>().ok()?);
    }
    let tail = &s[rel_end..];
    if !tail.is_empty() && !is_valid_pep440_tail(tail) {
        return None;
    }
    while release.len() > 3 && release.last() == Some(&0) {
        release.pop();
    }
    while release.len() < 3 {
        release.push(0);
    }
    Some(release)
}

fn is_valid_pep440_tail(tail: &str) -> bool {
    let lower = tail.to_ascii_lowercase();
    let rest = lower.trim_start_matches(['-', '_', '.']);
    for prefix in [
        "alpha", "beta", "preview", "pre", "rc", "post", "rev", "dev", "a", "b", "c", "r",
    ] {
        if let Some(after) = rest.strip_prefix(prefix) {
            let after = after.trim_start_matches(['-', '_', '.']);
            let after = after.trim_start_matches(|c: char| c.is_ascii_digit());
            if after.is_empty() {
                return true;
            }
            return is_valid_pep440_tail(after);
        }
    }
    // Also allow `-<digits>` post-release shorthand.
    if let Some(after) = lower.strip_prefix('-') {
        if !after.is_empty() && after.bytes().all(|b| b.is_ascii_digit()) {
            return true;
        }
    }
    false
}
