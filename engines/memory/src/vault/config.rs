//! Vault configuration (`vault.toml`) parsing, validation, and fingerprinting
//! (`memory_vault.py`).

use crate::pyjson::{self, Style};
use crate::vault::fs as vfs;
use crate::{Error, Result, fsio};
use serde_json::json;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

pub const CONFIG_REL_PATH: &str = ".brigade/vault.toml";
pub const INDEX_REL_PATH: &str = ".brigade/vault-index/index.json";
pub const INDEX_SCHEMA: &str = "brigade.vault-index.v1";
pub const RECEIPT_SCHEMA: &str = "brigade.vault-index.receipt.v1";
pub const SEARCH_SCHEMA: &str = "brigade.vault-search.v1";
pub const SHOW_SCHEMA: &str = "brigade.vault-show.v1";
pub const DOCTOR_SCHEMA: &str = "brigade.vault-doctor.v1";
pub const PROPOSE_SCHEMA: &str = "brigade.vault-propose.v1";
pub const SCHEMA_VERSION: i64 = 1;
pub const TRUST_UNTRUSTED_VAULT: &str = "untrusted_vault_content";
pub const VAULT_REDACTED: &str = "redacted:operator-vault";
pub const PROJECTION_FOLDER: &str = "Brigade Memory";
pub const STAGING_REL_PATH: &str = ".brigade/vault-propose";

/// One configured allowlisted root under the operator vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultRoot {
    pub scope: String,
    pub path: String,
    pub optional: bool,
}

/// Validated `.brigade/vault.toml` configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultConfig {
    pub schema_version: i64,
    pub vault: PathBuf,
    pub roots: Vec<VaultRoot>,
}

pub fn config_path(target: &Path) -> PathBuf {
    fsio::resolve(&fsio::expand_user(target)).join(CONFIG_REL_PATH)
}

pub fn index_path(target: &Path) -> PathBuf {
    fsio::resolve(&fsio::expand_user(target)).join(INDEX_REL_PATH)
}

/// Return the configured vault surface, or `Ok(None)` when `vault.toml` is absent.
pub fn load_config(target: &Path) -> Result<Option<VaultConfig>> {
    let target_resolved = fsio::resolve(&fsio::expand_user(target));
    let path = target_resolved.join(CONFIG_REL_PATH);
    if !path.is_file() {
        return Ok(None);
    }
    let raw_bytes =
        fs::read(&path).map_err(|exc| Error::Invalid(format!("unreadable vault config: {exc}")))?;
    let raw_text = String::from_utf8(raw_bytes)
        .map_err(|exc| Error::Invalid(format!("unreadable vault config: {exc}")))?;
    let text = raw_text.strip_prefix('\u{feff}').unwrap_or(&raw_text);
    let data: toml::Value = toml::from_str(text)
        .map_err(|exc| Error::Invalid(format!("invalid vault config: {exc}")))?;
    let Some(table) = data.as_table() else {
        return Err(Error::Invalid("vault config must be a TOML object".into()));
    };

    let schema_version = match table.get("schema_version") {
        Some(toml::Value::Integer(n)) => *n,
        _ => {
            return Err(Error::Invalid("schema_version must be an integer".into()));
        }
    };
    if schema_version != SCHEMA_VERSION {
        return Err(Error::Invalid(format!(
            "unsupported vault schema_version: {schema_version}"
        )));
    }

    let vault_raw = match table.get("vault") {
        Some(toml::Value::String(s)) if !s.trim().is_empty() => s.trim(),
        _ => {
            return Err(Error::Invalid("vault must be a non-empty string".into()));
        }
    };
    let expanded = fsio::expand_user(Path::new(vault_raw));
    let vault_path = if expanded.is_absolute() {
        fsio::resolve(&expanded)
    } else {
        fsio::resolve(&target_resolved.join(expanded))
    };

    let roots_raw = match table.get("roots") {
        None => Vec::new(),
        Some(toml::Value::Array(items)) => items.clone(),
        Some(_) => {
            return Err(Error::Invalid("roots must be an array of tables".into()));
        }
    };

    let mut roots = Vec::with_capacity(roots_raw.len());
    let mut seen = HashSet::new();
    for (idx, item) in roots_raw.iter().enumerate() {
        let label = format!("roots[{}]", idx + 1);
        let Some(root_table) = item.as_table() else {
            return Err(Error::Invalid(format!("{label} must be a table")));
        };
        let scope = match root_table.get("scope") {
            Some(toml::Value::String(s)) if !s.trim().is_empty() => s.trim().to_string(),
            _ => {
                return Err(Error::Invalid(format!(
                    "{label}.scope must be a non-empty string"
                )));
            }
        };
        if scope.contains('/') || scope.contains('\\') || scope.contains("..") {
            return Err(Error::Invalid(format!(
                "{label}.scope must be a name, not a path"
            )));
        }
        if !seen.insert(scope.clone()) {
            return Err(Error::Invalid(format!("duplicate root scope: {scope}")));
        }
        let rel = match root_table.get("path") {
            Some(toml::Value::String(s)) if !s.trim().is_empty() => s.trim().replace('\\', "/"),
            _ => {
                return Err(Error::Invalid(format!(
                    "{label}.path must be a non-empty string"
                )));
            }
        };
        validate_root_path(&rel, &format!("{label}.path"))?;
        let normalized = vfs::relative_parts(&rel)
            .map(|parts| parts.join("/"))
            .ok_or_else(|| Error::Invalid(format!("{label}.path must be a relative vault path")))?;
        let optional = match root_table.get("optional") {
            None => false,
            Some(toml::Value::Boolean(b)) => *b,
            Some(_) => {
                return Err(Error::Invalid(format!(
                    "{label}.optional must be true or false"
                )));
            }
        };
        roots.push(VaultRoot {
            scope,
            path: normalized,
            optional,
        });
    }

    Ok(Some(VaultConfig {
        schema_version,
        vault: vault_path,
        roots,
    }))
}

pub fn validate_root_path(value: &str, field: &str) -> Result<()> {
    if value.starts_with('/') || value.starts_with('~') || value.split('/').any(|part| part == "..")
    {
        return Err(Error::Invalid(format!(
            "{field} must be a vault-relative path without '..'"
        )));
    }
    Ok(())
}

/// Load `vault.toml` and require that both the config and vault directory exist.
pub fn require_config(target: &Path) -> Result<VaultConfig> {
    let config = load_config(target)?.ok_or_else(|| {
        Error::Invalid("vault is not configured; write .brigade/vault.toml".into())
    })?;
    if !config.vault.is_dir() {
        return Err(Error::Invalid("configured vault is not a directory".into()));
    }
    Ok(config)
}

/// Resolve an optional scope name against the configured allowlist.
pub fn resolve_scope(config: &VaultConfig, scope: Option<&str>) -> Result<Option<String>> {
    let Some(raw) = scope else {
        return Ok(None);
    };
    let name = raw.trim();
    if name.is_empty() {
        return Ok(None);
    }
    if config.roots.iter().any(|root| root.scope == name) {
        Ok(Some(name.to_string()))
    } else {
        Err(Error::Invalid(format!("unknown scope: {name}")))
    }
}

/// Hash the vault path and the sorted allowlist `(scope, path, optional)`.
pub fn vault_fingerprint(config: &VaultConfig) -> String {
    let mut sorted = config.roots.clone();
    sorted.sort_by(|a, b| {
        a.scope
            .cmp(&b.scope)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.optional.cmp(&b.optional))
    });
    let roots: Vec<serde_json::Value> = sorted
        .into_iter()
        .map(|root| {
            json!({
                "optional": root.optional,
                "path": root.path,
                "scope": root.scope,
            })
        })
        .collect();
    let payload = pyjson::dumps(
        &json!({
            "roots": roots,
            "vault": config.vault.to_string_lossy().as_ref(),
        }),
        Style::Default,
    );
    vfs::sha256_hex(payload.as_bytes())
}
