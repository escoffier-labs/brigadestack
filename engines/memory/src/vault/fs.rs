//! Symlink-safe filesystem containment helpers for operator vaults (100% safe Rust).

use crate::fsio;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

/// Whether platform symlink-refusal primitives (`O_NOFOLLOW` + `O_DIRECTORY`) are available.
pub fn containment_primitives_available() -> bool {
    cfg!(unix)
}

/// Split a vault-relative POSIX path into safe path components.
/// Matches Python `PurePosixPath(relative).parts`: harmless `.` segments are
/// normalized away while leading `/`, `..`, and empty results are rejected.
pub fn relative_parts(relative: &str) -> Option<Vec<String>> {
    let normalized = relative.replace('\\', "/");
    if normalized.starts_with('/') {
        return None;
    }
    let mut parts = Vec::new();
    for segment in normalized.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return None;
        }
        parts.push(segment.to_string());
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts)
}

/// Resolve the canonical path of an already-open file descriptor.
/// On Linux, inspects `/proc/self/fd/<fd>` (zero `unsafe`) to defeat ancestor
/// directory-swap races after open; falls back to `fs::canonicalize(path)` if
/// procfs is unavailable or on non-Linux platforms.
fn canonical_open_path(file: &File, path: &Path) -> io::Result<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let fd_path = format!("/proc/self/fd/{}", file.as_raw_fd());
        match fs::read_link(&fd_path) {
            Ok(p) => Ok(p),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                ) =>
            {
                fs::canonicalize(path)
            }
            Err(err) => Err(err),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
        fs::canonicalize(path)
    }
}

/// Verify that an already-open file descriptor resolves inside `canonical_root`.
/// `canonical_root` must already be a canonicalized path (e.g. returned by
/// `verify_contained_dir` or `verify_vault_dir`) so a subsequent directory swap
/// on the root itself cannot bypass containment.
pub fn verify_open_file_within(file: &File, path: &Path, canonical_root: &Path) -> io::Result<()> {
    let resolved = canonical_open_path(file, path)?;
    if !resolved.starts_with(canonical_root) {
        return Err(io::Error::other("opened file escapes the vault"));
    }
    Ok(())
}

/// Return true if `path` resolves inside (or equal to) `root`.
pub fn is_within(path: &Path, root: &Path) -> bool {
    let p = fsio::resolve(path);
    let r = fsio::resolve(root);
    p.starts_with(&r)
}

/// Return the Unix permission bits (`0o7777`) of `path`, or `None` on non-Unix/errors.
pub fn file_mode(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .ok()
            .map(|meta| meta.permissions().mode() & 0o7777)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Return the Unix permission bits of an open `File`.
pub fn open_file_mode(file: &File) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.metadata()
            .ok()
            .map(|meta| meta.permissions().mode() & 0o7777)
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        None
    }
}

/// Set Unix mode bits on `path` (no-op on non-Unix).
pub fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

/// Open a real directory without following symlinks and verify `fstat` is a directory.
fn open_dir_nofollow(path: &Path) -> io::Result<File> {
    if !containment_primitives_available() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "vault containment checks are unavailable on this platform",
        ));
    }
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::other(
            "path component is a symlink or unexpected type",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY);
    }
    let file = opts.open(path)?;
    let opened = file.metadata()?;
    if !opened.is_dir() {
        return Err(io::Error::other(
            "path component is a symlink or unexpected type",
        ));
    }
    Ok(file)
}

/// Open a regular file without following symlinks and verify `fstat` is a regular file.
pub fn open_file_nofollow(path: &Path) -> io::Result<File> {
    if !containment_primitives_available() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "vault containment checks are unavailable on this platform",
        ));
    }
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::other(
            "path component is a symlink or unexpected type",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() {
        return Err(io::Error::other(
            "path component is a symlink or unexpected type",
        ));
    }
    Ok(file)
}

/// Verify the vault itself is a real directory (not a symlink) and return its
/// canonical path captured from the verified open directory handle.
pub fn verify_vault_dir(vault: &Path) -> io::Result<PathBuf> {
    if !containment_primitives_available() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "vault containment checks are unavailable on this platform",
        ));
    }
    let meta = fs::symlink_metadata(vault).map_err(|exc| {
        io::Error::new(exc.kind(), format!("configured vault is unreadable: {exc}"))
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::other(
            "configured vault must be a real directory",
        ));
    }
    let handle = open_dir_nofollow(vault)?;
    canonical_open_path(&handle, vault)
}

/// Walk `relative` under `vault` rejecting every symlink component, confirming
/// directory type, and returning the fixed canonical path of the verified directory.
pub fn verify_contained_dir(vault: &Path, relative: &str) -> io::Result<PathBuf> {
    let parts = relative_parts(relative).ok_or_else(|| io::Error::other("path is unsafe"))?;
    let canonical_vault = verify_vault_dir(vault)?;
    let mut current = canonical_vault.clone();
    let mut last_handle: Option<File> = None;
    for part in parts {
        current.push(part);
        let handle = open_dir_nofollow(&current)?;
        verify_open_file_within(&handle, &current, &canonical_vault)?;
        last_handle = Some(handle);
    }
    let canonical_dir = match last_handle {
        Some(handle) => canonical_open_path(&handle, &current)?,
        None => canonical_vault.clone(),
    };
    if !canonical_dir.starts_with(&canonical_vault) {
        return Err(io::Error::other("path escapes the vault"));
    }
    Ok(canonical_dir)
}

/// Walk `relative` under `vault`, open the regular file without following any symlink,
/// and return `(bytes, mtime_seconds)`.
pub fn read_contained_file(vault: &Path, relative: &str) -> io::Result<(Vec<u8>, f64)> {
    let parts = relative_parts(relative).ok_or_else(|| io::Error::other("path is unsafe"))?;
    let canonical_vault = verify_vault_dir(vault)?;
    let mut current = canonical_vault.clone();
    let last = parts.len() - 1;
    for (idx, part) in parts.iter().enumerate() {
        current.push(part);
        if idx < last {
            let dir_handle = open_dir_nofollow(&current)?;
            verify_open_file_within(&dir_handle, &current, &canonical_vault)?;
        }
    }
    let mut file = open_file_nofollow(&current)?;
    verify_open_file_within(&file, &current, &canonical_vault)?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)?;
    let mtime = mtime_seconds(&file.metadata()?);
    Ok((data, mtime))
}

/// Walk markdown files under an allowlisted vault root without following any symlink.
pub fn iter_contained_markdown(
    vault: &Path,
    root_rel: &str,
) -> io::Result<Vec<(String, Vec<u8>, f64)>> {
    let root_dir = verify_contained_dir(vault, root_rel)?;
    let normalized_root_rel = relative_parts(root_rel)
        .map(|parts| parts.join("/"))
        .unwrap_or_default();
    let mut found: Vec<(String, Vec<u8>, f64)> = Vec::new();
    let mut stack: Vec<(PathBuf, String)> = vec![(root_dir.clone(), normalized_root_rel)];

    while let Some((current_dir, current_rel)) = stack.pop() {
        let Ok(dir_handle) = open_dir_nofollow(&current_dir) else {
            continue;
        };
        if verify_open_file_within(&dir_handle, &current_dir, &root_dir).is_err() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&current_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                continue;
            };
            if name.starts_with('.') || name == "." || name == ".." {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let child_path = current_dir.join(name);
            let child_rel = if current_rel.is_empty() {
                name.to_string()
            } else {
                format!("{current_rel}/{name}")
            };
            if ft.is_dir() {
                if let Ok(sub_handle) = open_dir_nofollow(&child_path) {
                    if verify_open_file_within(&sub_handle, &child_path, &root_dir).is_ok() {
                        stack.push((child_path, child_rel));
                    }
                }
                continue;
            }
            if !name.ends_with(".md") || !ft.is_file() {
                continue;
            }
            let Ok(mut file) = open_file_nofollow(&child_path) else {
                continue;
            };
            if verify_open_file_within(&file, &child_path, &root_dir).is_err() {
                continue;
            }
            let mut data = Vec::new();
            if file.read_to_end(&mut data).is_err() {
                continue;
            }
            let Ok(meta) = file.metadata() else {
                continue;
            };
            found.push((child_rel, data, mtime_seconds(&meta)));
        }
    }

    found.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(found)
}

/// Write an owner-only file atomically (parent dir `0o700`, file `0o600`).
pub fn write_owner_only(path: &Path, data: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        let _ = set_mode(parent, 0o700);
    }
    fsio::write_text_atomic(path, data)?;
    let _ = set_mode(path, 0o600);
    Ok(())
}

/// Create a brand-new regular file without following symlinks (`O_CREAT | O_EXCL | O_NOFOLLOW`).
/// Cleans up the created file if writing or syncing fails (e.g. ENOSPC).
pub fn create_new_nofollow(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    if fsio::is_symlink(path) {
        return Err(io::Error::other("refusing to follow symlink destination"));
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = opts.open(path)?;
    if let Err(err) = file.write_all(data).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(err);
    }
    Ok(())
}

pub fn mtime_seconds(meta: &fs::Metadata) -> f64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Mint a canonical `card-<uuid4>` identifier.
pub fn mint_card_id() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(format!(
        "card-{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    ))
}

/// Generate a 32-hex-char random token (like `uuid.uuid4().hex`).
pub fn random_uuid_hex() -> io::Result<String> {
    fsio::random_hex(16)
}
