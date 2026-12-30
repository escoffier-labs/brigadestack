//! Immutable GitHub release & PyPI beta resolution and manifest provenance checks.
//!
//! Mirrors `src/brigade/update_cmd.py`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::commands::setup::manifest::{ComponentManifest, load_bytes};
use crate::commands::setup::paths::{is_git_sha, is_sha256, verified_manifest_path};
use crate::commands::setup::state::write_bytes_atomic;
use crate::commands::setup::transport::{HttpTransport, RedirectPolicy, TransportError};

pub const REPOSITORY: &str = "escoffier-labs/brigade";
pub const RENAMED_REPOSITORY: &str = "escoffier-labs/brigadestack";
pub const REPOSITORY_ID: u64 = 1238165856;
pub const RELEASE_REPOSITORIES: &[&str] = &[REPOSITORY, RENAMED_REPOSITORY];
pub const MANIFEST_ASSET: &str = "component-manifest-v1.json";
pub const PYPI_PROJECT: &str = "brigadestack";
pub const LEGACY_PYPI_PROJECT: &str = "brigade-cli";
pub const PYPI_PROJECT_JSON_URL: &str = "https://pypi.org/pypi/brigadestack/json";
pub const BETA_PREVIEW_BASE: &str = "0.33.0";
pub const MAX_TAG_DEREFERENCE_DEPTH: usize = 5;
pub const HTTP_TIMEOUT_SECS: u64 = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRelease {
    pub release_id: u64,
    pub tag: String,
    pub version: String,
    pub target_commit: String,
    pub manifest_url: String,
    pub manifest_size: u64,
    pub manifest_sha256: String,
    pub manifest_bytes: Vec<u8>,
}

pub fn parse_semver(value: &str) -> Option<String> {
    let parts: Vec<&str> = value.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    for part in &parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
    }
    Some(value.to_string())
}

pub fn parse_tag(tag: &str) -> Option<String> {
    let rest = tag.strip_prefix('v')?;
    parse_semver(rest)
}

pub fn parse_digest(digest: &str) -> Option<String> {
    let hex = digest.strip_prefix("sha256:")?;
    if is_sha256(hex) {
        Some(hex.to_string())
    } else {
        None
    }
}

pub fn is_release_url(url: &str, tag: &str, name: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://github.com") else {
        return false;
    };
    if rest.contains('?') || rest.contains('#') {
        return false;
    }
    RELEASE_REPOSITORIES
        .iter()
        .any(|repo| rest == format!("/{repo}/releases/download/{tag}/{name}"))
}

pub fn is_manifest_release_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://github.com") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    parts.len() == 7 && is_release_url(url, parts[5], MANIFEST_ASSET)
}

fn github_token_from_env() -> Option<String> {
    std::env::var("GITHUB_TOKEN")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("GH_TOKEN").ok().filter(|s| !s.is_empty()))
}

fn fetch_github_json(
    http: &dyn HttpTransport,
    url: &str,
    allow_rename_redirect: bool,
) -> Result<Value, TransportError> {
    let headers = [("Accept", "application/vnd.github+json")];
    let policy = RedirectPolicy::ExactUrl {
        expected: url.to_string(),
        allow_rename_redirect,
    };
    let token = github_token_from_env();
    if let Some(ref tok) = token {
        match http.get_json(
            url,
            &headers,
            Some(tok.as_str()),
            HTTP_TIMEOUT_SECS,
            &policy,
        ) {
            Ok(v) => return Ok(v),
            Err(TransportError::HttpStatus { status, .. }) if status == 401 || status == 403 => {
                // Retry unauthenticated, matching Python `_DefaultHttp._read`.
            }
            Err(e) => return Err(e),
        }
    }
    http.get_json(url, &headers, None, HTTP_TIMEOUT_SECS, &policy)
}

fn tag_target(value: &Value, source: &str) -> Result<(String, String), String> {
    let Some(obj) = value.as_object() else {
        return Err(format!("GitHub {source} must be an object"));
    };
    let Some(object_val) = obj.get("object").and_then(Value::as_object) else {
        return Err(format!("GitHub {source} is missing its object"));
    };
    let object_type = object_val.get("type").and_then(Value::as_str).unwrap_or("");
    let sha = object_val.get("sha").and_then(Value::as_str).unwrap_or("");
    if (object_type != "commit" && object_type != "tag") || !is_git_sha(sha) {
        return Err(format!("GitHub {source} has an invalid object type or SHA"));
    }
    Ok((object_type.to_string(), sha.to_string()))
}

pub fn resolve_tag_commit(
    http: &dyn HttpTransport,
    tag: &str,
    repository: &str,
) -> Result<String, String> {
    if parse_tag(tag).is_none() {
        return Err("GitHub release tag must be vX.Y.Z".to_string());
    }
    let ref_url = format!("https://api.github.com/repos/{repository}/git/ref/tags/{tag}");
    let ref_val = fetch_github_json(http, &ref_url, false)
        .map_err(|e| format!("GitHub request failed: {e}"))?;
    let expected_ref = format!("refs/tags/{tag}");
    if ref_val
        .as_object()
        .and_then(|o| o.get("ref"))
        .and_then(Value::as_str)
        != Some(expected_ref.as_str())
    {
        return Err(format!(
            "GitHub tag ref did not report exact tag {expected_ref}"
        ));
    }
    let (mut object_type, mut sha) = tag_target(&ref_val, "tag ref")?;
    let mut seen = BTreeSet::new();
    let mut depth = 0usize;
    while object_type == "tag" {
        if !seen.insert(sha.clone()) {
            return Err("GitHub tag dereference detected a cycle".to_string());
        }
        if depth >= MAX_TAG_DEREFERENCE_DEPTH {
            return Err("GitHub tag dereference exceeded the maximum depth".to_string());
        }
        let tag_url = format!("https://api.github.com/repos/{repository}/git/tags/{sha}");
        let annotated = fetch_github_json(http, &tag_url, false)
            .map_err(|e| format!("GitHub request failed: {e}"))?;
        if annotated
            .as_object()
            .and_then(|o| o.get("tag"))
            .and_then(Value::as_str)
            != Some(tag)
        {
            return Err(format!("GitHub tag object did not report exact tag {tag}"));
        }
        let (next_type, next_sha) = tag_target(&annotated, "tag object")?;
        object_type = next_type;
        sha = next_sha;
        depth += 1;
    }
    Ok(sha)
}

fn verify_repository_identity(http: &dyn HttpTransport, repository: &str) -> Result<(), String> {
    let url = format!("https://api.github.com/repos/{repository}");
    let raw =
        fetch_github_json(http, &url, false).map_err(|e| format!("GitHub request failed: {e}"))?;
    let Some(obj) = raw.as_object() else {
        return Err(format!(
            "GitHub repository lookup is not an object: {repository}"
        ));
    };
    let id = obj.get("id").and_then(Value::as_u64);
    let full_name = obj.get("full_name").and_then(Value::as_str);
    if id != Some(REPOSITORY_ID) || full_name != Some(repository) {
        return Err(format!(
            "GitHub repository {repository} is not repository ID {REPOSITORY_ID}"
        ));
    }
    Ok(())
}

fn lookup_release(http: &dyn HttpTransport, suffix: &str) -> Result<(Value, &'static str), String> {
    let first = RELEASE_REPOSITORIES[0];
    let first_url = format!("https://api.github.com/repos/{first}/releases/{suffix}");
    match fetch_github_json(http, &first_url, true) {
        Ok(raw) => {
            verify_repository_identity(http, first)?;
            Ok((raw, first))
        }
        Err(TransportError::RepositoryRenamed { .. }) => {
            let alias = RELEASE_REPOSITORIES[1];
            verify_repository_identity(http, alias)?;
            let alias_url = format!("https://api.github.com/repos/{alias}/releases/{suffix}");
            let raw = fetch_github_json(http, &alias_url, false)
                .map_err(|e| format!("GitHub request failed: {e}"))?;
            Ok((raw, alias))
        }
        Err(e) => Err(format!("GitHub request failed: {e}")),
    }
}

pub fn resolve_release(
    http: &dyn HttpTransport,
    latest: bool,
    tag: Option<&str>,
    cache_root: Option<&Path>,
    manifest_bytes: Option<Vec<u8>>,
) -> Result<ResolvedRelease, String> {
    if latest == tag.is_some() {
        return Err("choose exactly one release lookup mode".to_string());
    }
    let suffix = match tag {
        Some(t) => format!("tags/{t}"),
        None => "latest".to_string(),
    };
    let (raw, repository) = lookup_release(http, &suffix)?;
    let Some(obj) = raw.as_object() else {
        return Err("GitHub release must be a published non-prerelease".to_string());
    };
    if obj.get("draft").and_then(Value::as_bool) != Some(false)
        || obj.get("prerelease").and_then(Value::as_bool) != Some(false)
    {
        return Err("GitHub release must be a published non-prerelease".to_string());
    }
    let release_tag = obj
        .get("tag_name")
        .and_then(Value::as_str)
        .ok_or_else(|| "GitHub release tag must be vX.Y.Z".to_string())?;
    let version =
        parse_tag(release_tag).ok_or_else(|| "GitHub release tag must be vX.Y.Z".to_string())?;
    if let Some(expected_tag) = tag {
        if release_tag != expected_tag {
            return Err(format!(
                "GitHub release lookup did not return exact tag {expected_tag}"
            ));
        }
    }
    let release_id = obj
        .get("id")
        .and_then(Value::as_u64)
        .ok_or_else(|| "GitHub release is missing an immutable release ID".to_string())?;
    let target_commit = resolve_tag_commit(http, release_tag, repository)?;

    let assets = obj
        .get("assets")
        .and_then(Value::as_array)
        .ok_or_else(|| "GitHub release is missing its assets array".to_string())?;
    let matching: Vec<&serde_json::Map<String, Value>> = assets
        .iter()
        .filter_map(Value::as_object)
        .filter(|a| a.get("name").and_then(Value::as_str) == Some(MANIFEST_ASSET))
        .collect();
    if matching.len() != 1 {
        return Err(format!(
            "GitHub release must contain exactly one {MANIFEST_ASSET}"
        ));
    }
    let asset = matching[0];
    let url = asset
        .get("browser_download_url")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            "component manifest asset URL is not the exact Brigade release URL".to_string()
        })?;
    if !is_release_url(url, release_tag, MANIFEST_ASSET) {
        return Err(
            "component manifest asset URL is not the exact Brigade release URL".to_string(),
        );
    }
    let size = asset
        .get("size")
        .and_then(Value::as_u64)
        .filter(|&s| s > 0)
        .ok_or_else(|| {
            "component manifest asset is missing a valid size or SHA-256 release digest".to_string()
        })?;
    let digest_str = asset.get("digest").and_then(Value::as_str).ok_or_else(|| {
        "component manifest asset is missing a valid size or SHA-256 release digest".to_string()
    })?;
    let sha256 = parse_digest(digest_str).ok_or_else(|| {
        "component manifest asset is missing a valid size or SHA-256 release digest".to_string()
    })?;

    let mut content = manifest_bytes;
    if content.is_none() {
        if let Some(root) = cache_root {
            if let Ok(cached_str) = verified_manifest_path(&root.display().to_string(), &sha256) {
                if let Ok(cached_bytes) = fs::read(&cached_str) {
                    if cached_bytes.len() as u64 == size
                        && brigade_verify_engine::sha256_hex(&cached_bytes) == sha256
                    {
                        content = Some(cached_bytes);
                    }
                }
            }
        }
    }
    let content = match content {
        Some(b) => b,
        None => {
            if !is_manifest_release_url(url) {
                return Err(format!(
                    "GitHub release asset is not an exact manifest URL: {url}"
                ));
            }
            let headers = [("Accept", "application/octet-stream")];
            let policy = RedirectPolicy::GitHubReleaseAsset {
                original: url.to_string(),
                allow_github_web: false,
            };
            http.get_bytes(url, &headers, None, Some(size), HTTP_TIMEOUT_SECS, &policy)
                .map_err(|e| format!("GitHub request failed: {e}"))?
        }
    };
    if content.len() as u64 != size || brigade_verify_engine::sha256_hex(&content) != sha256 {
        return Err("component manifest asset size or SHA-256 verification failed".to_string());
    }
    Ok(ResolvedRelease {
        release_id,
        tag: release_tag.to_string(),
        version,
        target_commit,
        manifest_url: url.to_string(),
        manifest_size: size,
        manifest_sha256: sha256,
        manifest_bytes: content,
    })
}

pub fn validate_manifest_coordinates(
    release: &ResolvedRelease,
    manifest: ComponentManifest,
) -> Result<ComponentManifest, String> {
    if manifest.brigade_version != release.version {
        return Err(
            "component manifest brigade_version does not match the resolved Brigade release"
                .to_string(),
        );
    }
    for component in manifest.components.values() {
        if component.component_revision != release.target_commit {
            return Err(
                "component manifest component_revision does not match the resolved release target commit"
                    .to_string(),
            );
        }
        if !RELEASE_REPOSITORIES.contains(&component.source.repository.as_str())
            || component.source.release_tag.as_deref() != Some(release.tag.as_str())
        {
            return Err(
                "component manifest contains components outside the resolved Brigade release"
                    .to_string(),
            );
        }
        for asset in component.assets.values() {
            if !is_release_url(&asset.download_url, &release.tag, &asset.asset_name) {
                return Err(
                    "component manifest contains a non-exact component release URL".to_string(),
                );
            }
        }
    }
    Ok(manifest)
}

pub fn validate_release_manifest_bytes(
    release: &ResolvedRelease,
    allow_compatible_stable_manifest: bool,
) -> Result<ComponentManifest, String> {
    let manifest = load_bytes(
        &release.manifest_bytes,
        Path::new(&release.manifest_url),
        false,
        allow_compatible_stable_manifest,
    )?;
    validate_manifest_coordinates(release, manifest)
}

pub fn cache_manifest(cache_root: &Path, release: &ResolvedRelease) -> Result<PathBuf, String> {
    let target = PathBuf::from(verified_manifest_path(
        &cache_root.display().to_string(),
        &release.manifest_sha256,
    )?);
    if target.is_file() {
        let existing = fs::read(&target)
            .map_err(|e| format!("failed to read cached manifest {}: {e}", target.display()))?;
        if existing == release.manifest_bytes {
            return Ok(target);
        }
        if brigade_verify_engine::sha256_hex(&existing) == release.manifest_sha256 {
            return Err(format!(
                "verified manifest cache digest collision: {}",
                target.display()
            ));
        }
    }
    write_bytes_atomic(&target, &release.manifest_bytes)?;
    Ok(target)
}

pub fn parse_beta_dev_version(version: &str) -> Option<&str> {
    let prefix = format!("{BETA_PREVIEW_BASE}.dev");
    let suffix = version.strip_prefix(&prefix)?;
    if suffix.len() == 8 && suffix.bytes().all(|b| b.is_ascii_digit()) {
        Some(suffix)
    } else {
        None
    }
}

fn is_installable_wheel_file(entry: &Value) -> bool {
    let Some(obj) = entry.as_object() else {
        return false;
    };
    if obj.get("yanked").and_then(Value::as_bool) == Some(true) {
        return false;
    }
    let Some(filename) = obj.get("filename").and_then(Value::as_str) else {
        return false;
    };
    if !filename.ends_with(".whl") {
        return false;
    }
    match obj.get("packagetype") {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s == "bdist_wheel",
        _ => false,
    }
}

pub fn resolve_beta_cli_version(http: &dyn HttpTransport) -> Result<String, String> {
    let headers = [("Accept", "application/json")];
    let policy = RedirectPolicy::ExactUrl {
        expected: PYPI_PROJECT_JSON_URL.to_string(),
        allow_rename_redirect: false,
    };
    let raw = http
        .get_json(
            PYPI_PROJECT_JSON_URL,
            &headers,
            None,
            HTTP_TIMEOUT_SECS,
            &policy,
        )
        .map_err(|e| format!("PyPI request failed: {e}"))?;
    let Some(releases) = raw
        .as_object()
        .and_then(|o| o.get("releases"))
        .and_then(Value::as_object)
    else {
        return Err("PyPI project JSON is missing its releases map; beta fails closed".to_string());
    };
    let mut candidates: Vec<String> = Vec::new();
    for (version, files) in releases {
        if parse_beta_dev_version(version).is_none() {
            continue;
        }
        let has_wheel = files
            .as_array()
            .is_some_and(|arr| arr.iter().any(is_installable_wheel_file));
        if has_wheel {
            candidates.push(version.clone());
        }
    }
    candidates.sort();
    candidates.pop().ok_or_else(|| {
        format!(
            "no non-yanked {BETA_PREVIEW_BASE}.devYYYYMMDD {PYPI_PROJECT} wheel on PyPI; beta fails closed"
        )
    })
}
