//! Additive operator-vault inbox proposal write-back (`memory_vault.propose`).

use crate::pyjson;
use crate::vault::config::{
    PROJECTION_FOLDER, PROPOSE_SCHEMA, STAGING_REL_PATH, VAULT_REDACTED, VaultConfig,
    require_config, resolve_scope,
};
use crate::vault::fs as vfs;
use crate::vault::kernel::{self, MutationKind, MutationSpec};
use crate::vault::redact::Redactor;
use crate::{Error, Result, fsio};
use regex::Regex;
use serde_json::{Value, json};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

pub const PROJECTOR: &str = "vault-propose";
pub const MAX_PROPOSE_CHARS: usize = 512_000;
pub const SLUG_MAX_CHARS: usize = 80;

static SLUG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[^A-Za-z0-9]+").expect("static regex"));

/// Stage a proposal outside the vault, then deliver it into an allowlisted inbox.
pub fn propose_payload(
    target: &Path,
    title: &str,
    scope: &str,
    body: &str,
    dry_run: bool,
    redactor: Redactor<'_>,
) -> Result<Value> {
    let target_resolved = fsio::resolve(&fsio::expand_user(target));
    let config = require_config(&target_resolved)?;
    let selected = resolve_scope(&config, Some(scope))?
        .ok_or_else(|| Error::Invalid("vault-propose requires --scope".into()))?;

    let cleaned_title = title.trim();
    if cleaned_title.is_empty() {
        return Err(Error::Invalid("title must not be empty".into()));
    }
    if cleaned_title.contains('/') || cleaned_title.contains('\\') || cleaned_title.contains('\0') {
        return Err(Error::Invalid("title must be a name, not a path".into()));
    }
    if body.chars().count() > MAX_PROPOSE_CHARS {
        return Err(Error::Invalid(format!(
            "proposal body exceeds {MAX_PROPOSE_CHARS} characters"
        )));
    }

    let root = config
        .roots
        .iter()
        .find(|item| item.scope == selected)
        .ok_or_else(|| Error::Invalid(format!("unknown scope: {selected}")))?;
    if path_has_projection_folder(&root.path) {
        return Err(Error::Invalid(
            "refusing to write into the Brigade Memory projection".into(),
        ));
    }

    let slug = proposal_slug(cleaned_title)?;
    let filename = format!("{slug}.md");
    let normalized_root = vfs::relative_parts(&root.path)
        .map(|parts| parts.join("/"))
        .unwrap_or_else(|| root.path.trim_end_matches('/').to_string());
    let relative_path = if normalized_root.is_empty() {
        filename.clone()
    } else {
        format!("{normalized_root}/{filename}")
    };
    if path_has_projection_folder(&relative_path) {
        return Err(Error::Invalid(
            "refusing to write into the Brigade Memory projection".into(),
        ));
    }

    let note_id = vfs::mint_card_id()?;
    let rendered = render_proposal(cleaned_title, body, &note_id);
    let digest = format!("sha256:{}", vfs::sha256_hex(&rendered));
    let rendered_str = String::from_utf8_lossy(&rendered).into_owned();

    let mut payload = json!({
        "schema": PROPOSE_SCHEMA,
        "dry_run": dry_run,
        "title": redactor(&one_line(cleaned_title)),
        "scope": selected,
        "relative_path": relative_path,
        "id": note_id,
        "content_hash": digest,
        "bytes": rendered.len(),
        "rendered": rendered_str,
        "vault": VAULT_REDACTED,
        "receipt": Value::Null,
        "staging": STAGING_REL_PATH,
    });

    let inbox_dir = open_contained_inbox(&config.vault, &root.path)?;
    reject_existing_note(&inbox_dir, &filename)?;
    if dry_run {
        return Ok(payload);
    }

    deliver_proposal(
        &target_resolved,
        &config,
        &inbox_dir,
        &filename,
        &relative_path,
        &rendered,
        &mut payload,
    )?;
    Ok(payload)
}

pub fn format_propose_text(payload: &Value) -> String {
    let dry_run = payload
        .get("dry_run")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let label = if dry_run {
        "memory vault-propose dry-run"
    } else {
        "memory vault-propose"
    };
    let rel = payload
        .get("relative_path")
        .and_then(Value::as_str)
        .unwrap_or("");
    let id = payload.get("id").and_then(Value::as_str).unwrap_or("");
    let scope = payload.get("scope").and_then(Value::as_str).unwrap_or("");
    let bytes = payload.get("bytes").and_then(Value::as_u64).unwrap_or(0);
    let mut lines = vec![
        format!("{label}: {rel}"),
        format!("id: {id}"),
        format!("scope: {scope}"),
        format!("bytes: {bytes}"),
    ];
    if dry_run {
        let rendered = payload
            .get("rendered")
            .and_then(Value::as_str)
            .unwrap_or("");
        lines.push(String::new());
        lines.push(rendered.trim_end_matches('\n').to_string());
    }
    lines.join("\n")
}

pub fn proposal_slug(title: &str) -> Result<String> {
    let replaced = SLUG_RE.replace_all(title.trim(), "-");
    let cleaned = replaced.trim_matches('-').to_lowercase();
    if cleaned.is_empty() {
        return Err(Error::Invalid(
            "title does not produce a usable filename".into(),
        ));
    }
    Ok(cleaned.chars().take(SLUG_MAX_CHARS).collect())
}

pub fn render_proposal(title: &str, body: &str, note_id: &str) -> Vec<u8> {
    let normalized = body.replace("\r\n", "\n").replace('\r', "\n");
    let mut lines = vec![
        "---".to_string(),
        format!("title: {}", yaml_scalar(title)),
        format!("canonical_id: {note_id}"),
        format!("id: {note_id}"),
        "---".to_string(),
        String::new(),
    ];
    if !normalized.trim().is_empty() {
        lines.push(normalized.trim_end_matches('\n').to_string());
        lines.push(String::new());
    } else {
        lines.push(format!("# {title}"));
        lines.push(String::new());
    }
    lines.join("\n").into_bytes()
}

fn path_has_projection_folder(relative: &str) -> bool {
    relative
        .replace('\\', "/")
        .split('/')
        .any(|part| part == PROJECTION_FOLDER)
}

fn yaml_scalar(value: &str) -> String {
    const SPECIAL_PREFIX: &[char] = &[
        '-', '\'', '"', '[', '{', '*', '&', '!', '|', '>', '%', '@', '`',
    ];
    if value.is_empty()
        || value != value.trim()
        || value
            .chars()
            .next()
            .is_some_and(|c| SPECIAL_PREFIX.contains(&c))
        || value
            .chars()
            .any(|c| matches!(c, ':' | '#' | '{' | '}' | '[' | ']' | ',' | '\n'))
    {
        return pyjson::quote(value);
    }
    value.to_string()
}

fn one_line(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn open_contained_inbox(vault: &Path, relative: &str) -> Result<PathBuf> {
    vfs::verify_contained_dir(vault, relative).map_err(|exc| {
        let message = exc.to_string();
        if message.contains("unavailable on this platform") {
            Error::Invalid(message)
        } else if message.contains("unreadable") {
            Error::Invalid(format!("configured vault is unreadable: {exc}"))
        } else if message.contains("must be a real directory") {
            Error::Invalid("configured vault must be a real directory".into())
        } else if message.contains("path is unsafe") {
            Error::Invalid("inbox path is unsafe".into())
        } else {
            Error::Invalid(format!(
                "required inbox missing or escapes the vault: {exc}"
            ))
        }
    })
}

fn reject_existing_note(inbox_dir: &Path, filename: &str) -> Result<()> {
    if !vfs::containment_primitives_available() {
        return Err(Error::Invalid(
            "vault containment checks are unavailable on this platform".into(),
        ));
    }
    let candidate = inbox_dir.join(filename);
    match fs::symlink_metadata(&candidate) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::Invalid(format!(
            "refusing to overwrite an existing note: {e}"
        ))),
        Ok(_) => Err(Error::Invalid(
            "refusing to overwrite an existing note".into(),
        )),
    }
}

fn prepare_staging_dir(target: &Path, vault: &Path) -> Result<PathBuf> {
    if !vfs::containment_primitives_available() {
        return Err(Error::Invalid(
            "vault containment checks are unavailable on this platform".into(),
        ));
    }
    // Reject symlinked ancestors (.brigade, .brigade/vault-propose) and any
    // path resolving inside the vault BEFORE creating or chmodding directories.
    let mut cur = target.to_path_buf();
    for comp in Path::new(STAGING_REL_PATH).components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(Error::Invalid(
                        "staging directory must be a real owner-only directory".into(),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(Error::Invalid(format!(
                    "could not inspect staging directory: {e}"
                )));
            }
        }
    }
    let staging = target.join(STAGING_REL_PATH);
    if vfs::is_within(&staging, vault) {
        return Err(Error::Invalid(
            "staging directory resolves inside the vault".into(),
        ));
    }
    fs::create_dir_all(&staging)
        .map_err(|e| Error::Invalid(format!("could not create staging directory: {e}")))?;
    vfs::set_mode(&staging, 0o700).map_err(|e| {
        Error::Invalid(format!("could not set owner-only staging permissions: {e}"))
    })?;
    if fsio::is_symlink(&staging) {
        return Err(Error::Invalid(
            "staging directory must not be a symlink".into(),
        ));
    }
    if vfs::is_within(&staging, vault) {
        return Err(Error::Invalid(
            "staging directory resolves inside the vault".into(),
        ));
    }
    let mode = vfs::file_mode(&staging);
    match mode {
        None => {
            return Err(Error::Invalid(
                "staging directory permissions are unreadable".into(),
            ));
        }
        Some(m) if m & 0o077 != 0 => {
            return Err(Error::Invalid(format!(
                "staging directory must be owner-accessible only (got {m:04o})"
            )));
        }
        _ => {}
    }
    Ok(staging)
}

fn stage_proposal(staging_dir: &Path, data: &[u8]) -> Result<(File, PathBuf, Vec<u8>)> {
    if !vfs::containment_primitives_available() {
        return Err(Error::Invalid(
            "vault containment checks are unavailable on this platform".into(),
        ));
    }
    let path = staging_dir.join(format!("{}.md", vfs::random_uuid_hex()?));
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts
        .open(&path)
        .map_err(|e| Error::Invalid(format!("could not create staged proposal: {e}")))?;

    let staged_result = (|| -> Result<Vec<u8>> {
        file.write_all(data)
            .map_err(|e| Error::Invalid(format!("short write to staged proposal: {e}")))?;
        file.sync_all()
            .map_err(|e| Error::Invalid(format!("fsync staged proposal failed: {e}")))?;
        file.seek(SeekFrom::Start(0))
            .map_err(|e| Error::Invalid(format!("seek staged proposal failed: {e}")))?;
        let mut validated = Vec::new();
        Read::by_ref(&mut file)
            .take((data.len() + 1) as u64)
            .read_to_end(&mut validated)
            .map_err(|e| Error::Invalid(format!("read staged proposal failed: {e}")))?;
        if validated != data {
            return Err(Error::Invalid("staged bytes changed during write".into()));
        }
        if let Some(mode) = vfs::open_file_mode(&file) {
            if mode & 0o077 != 0 {
                return Err(Error::Invalid(format!(
                    "staged proposal must be owner-readable only (got {mode:04o})"
                )));
            }
        }
        file.seek(SeekFrom::Start(0))
            .map_err(|e| Error::Invalid(format!("seek staged proposal failed: {e}")))?;
        Ok(validated)
    })();

    match staged_result {
        Ok(validated) => Ok((file, path, validated)),
        Err(err) => {
            drop(file);
            let _ = fs::remove_file(&path);
            Err(err)
        }
    }
}

fn deliver_proposal(
    target: &Path,
    config: &VaultConfig,
    inbox_dir: &Path,
    filename: &str,
    relative_path: &str,
    rendered: &[u8],
    payload: &mut Value,
) -> Result<()> {
    let staging_dir = prepare_staging_dir(target, &config.vault)?;
    let (staged_file, staged_path, delivered) = stage_proposal(&staging_dir, rendered)?;

    let result = (|| -> Result<()> {
        let source_digest = vfs::sha256_hex(&delivered);
        let suffix = &vfs::random_uuid_hex()?[..12];
        let operation_id = format!("vault-propose-{}-{suffix}", &source_digest[..16]);
        let destination = inbox_dir.join(filename);
        let plan = kernel::build_plan(
            operation_id,
            PROJECTOR.to_string(),
            source_digest,
            vec![MutationSpec {
                destination,
                display_path: format!("vault/{relative_path}"),
                mutation: MutationKind::Create,
                expected_before: kernel::ABSENT.to_string(),
                desired_after: kernel::content_digest(Some(&delivered)),
                staged_bytes: Some(delivered.clone()),
                mode: Some(0o644),
                propagate_error: true,
                containment_root: Some(inbox_dir.to_path_buf()),
            }],
            target,
        )
        .map_err(|e| Error::Invalid(e.diagnostic))?;

        let receipt = kernel::execute(&plan, target)
            .map_err(|e| Error::Invalid(e.diagnostic))?
            .to_json();
        let terminal = receipt
            .get("terminal_state")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("receipt".into(), receipt.clone());
        }
        if terminal != "committed" {
            let diag = receipt
                .get("diagnostic")
                .and_then(Value::as_str)
                .map(ToString::to_string)
                .unwrap_or_else(|| format!("proposal delivery {terminal}"));
            return Err(Error::Invalid(diag));
        }
        Ok(())
    })();

    drop(staged_file);
    let _ = fs::remove_file(&staged_path);
    result
}
