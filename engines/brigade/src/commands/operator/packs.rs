//! Native Rust portable tool/skill pack import for `operator quickstart --tool-pack/--skill-pack`.

use std::collections::BTreeMap;
use std::path::{Component, Path};

use brigade_verify_engine::sha256_hex;
use serde_json::{Value, json};

use crate::commands::expand_user;

use super::sync_tools::{
    ToolEntry, config_path, format_tool_entries, path_confined_no_symlinks, read_tool_entries,
    sync_tools_json, validate_tool_entry_value,
};

fn is_safe_relative(path: &Path) -> bool {
    !path.is_absolute()
        && !path.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
}

fn stable_hash(val: &Value) -> String {
    let raw = serde_json::to_string(val).unwrap_or_default();
    sha256_hex(raw.as_bytes())
}

fn slug(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            out.push(ch);
            prev_dash = ch == '-';
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_matches('-').to_string()
}

fn lexical_abs(path: &Path) -> std::path::PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| std::path::PathBuf::from("."))
            .join(path)
    }
}

/// Refuse lexical state-root pack paths that traverse symlinks (Python serves those only
/// through its anchored state-root snapshot, which is not ported here).
fn state_root_pack_error(target: &Path, raw_pack: &Path) -> Option<String> {
    let target_abs = std::fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    let expanded = expand_user(raw_pack);
    let raw_abs = if expanded.is_absolute() {
        expanded.clone()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| std::path::PathBuf::from("."))
            .join(&expanded)
    };
    let mut parts: Vec<std::ffi::OsString> = Vec::new();
    let mut prefix_root = std::path::PathBuf::new();
    for comp in raw_abs.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => prefix_root.push(comp.as_os_str()),
            Component::Normal(part) => parts.push(part.to_os_string()),
            Component::ParentDir => parts.push(std::ffi::OsString::from("..")),
            _ => {}
        }
    }
    for brigade_idx in parts
        .iter()
        .enumerate()
        .filter(|(_, part)| part.to_string_lossy().eq_ignore_ascii_case(".brigade"))
        .map(|(idx, _)| idx)
    {
        let mut prefix = prefix_root.clone();
        for part in &parts[..brigade_idx] {
            prefix.push(part);
        }
        let Ok(resolved_prefix) = std::fs::canonicalize(&prefix) else {
            continue;
        };
        if resolved_prefix != target_abs {
            continue;
        }
        let mut anchored = target_abs.clone();
        for part in &parts[brigade_idx..] {
            anchored.push(part);
        }
        if !path_confined_no_symlinks(&target_abs, &anchored) {
            return Some(format!(
                "refusing state-root pack path through symlink or '..': {}",
                raw_abs.display()
            ));
        }
        return None;
    }
    None
}

pub(crate) fn tool_pack_import(target: &Path, raw_pack: &Path, force: bool) -> (u8, Value) {
    if let Some(err) = state_root_pack_error(target, raw_pack) {
        return (
            1,
            json!({
                "target": target.display().to_string(),
                "pack": lexical_abs(&expand_user(raw_pack)).display().to_string(),
                "valid": false,
                "errors": [err],
                "imported": [],
                "copied_sources": [],
                "skipped_existing": [],
                "conflicts": [],
            }),
        );
    }
    let pack =
        std::fs::canonicalize(expand_user(raw_pack)).unwrap_or_else(|_| expand_user(raw_pack));
    let source_root = pack.join("source-files");
    if source_root.symlink_metadata().is_ok() && !path_confined_no_symlinks(&pack, &source_root) {
        return (
            1,
            json!({
                "target": target.display().to_string(),
                "pack": pack.display().to_string(),
                "valid": false,
                "errors": [format!("tool pack source-files escapes pack via symlink: {}", source_root.display())],
                "imported": [], "copied_sources": [], "skipped_existing": [], "conflicts": [],
            }),
        );
    }
    let manifest_path = pack.join("tool-pack.json");
    if !path_confined_no_symlinks(&pack, &manifest_path) {
        return (
            1,
            json!({
                "target": target.display().to_string(),
                "pack": pack.display().to_string(),
                "valid": false,
                "errors": [format!("tool pack manifest escapes pack via symlink: {}", manifest_path.display())],
                "imported": [],
                "copied_sources": [],
                "skipped_existing": [],
                "conflicts": [],
            }),
        );
    }
    let manifest: Value = match std::fs::read_to_string(&manifest_path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
    {
        Some(v) if v.is_object() => v,
        _ => {
            return (
                2,
                json!({
                    "valid": false,
                    "errors": [format!("not a tool pack: {}", pack.display())],
                    "pack": pack.display().to_string(),
                }),
            );
        }
    };
    let mut entry_conflicts: Vec<Value> = Vec::new();
    let mut entries: Vec<ToolEntry> = Vec::new();
    if let Some(arr) = manifest
        .get("portable_catalog")
        .and_then(|c| c.get("entries"))
        .and_then(Value::as_array)
    {
        let mut seen_pack_ids = std::collections::BTreeSet::new();
        for item in arr {
            match validate_tool_entry_value(item) {
                Ok(entry) => {
                    if !seen_pack_ids.insert(entry.id.clone()) {
                        entry_conflicts.push(json!({
                            "tool_id": entry.id,
                            "reason": "duplicate packed tool id",
                        }));
                        continue;
                    }
                    entries.push(entry);
                }
                Err(err) => entry_conflicts.push(json!({
                    "tool_id": item.get("id").and_then(Value::as_str).unwrap_or(""),
                    "reason": err,
                })),
            }
        }
    }
    let portable_catalog = pack.join("portable-tools.toml");
    if entries.is_empty()
        && entry_conflicts.is_empty()
        && portable_catalog.symlink_metadata().is_ok()
    {
        if !path_confined_no_symlinks(&pack, &portable_catalog) {
            entry_conflicts.push(json!({
                "tool_id": Value::Null,
                "reason": "portable-tools.toml escapes pack via symlink",
            }));
        } else if portable_catalog.is_file() {
            match read_tool_entries(&portable_catalog) {
                Ok(from_toml) => entries = from_toml,
                Err(errs) => entry_conflicts.push(json!({
                    "tool_id": Value::Null,
                    "reason": "portable-tools.toml errors",
                    "errors": errs,
                })),
            }
        }
    }
    let cfg_path = config_path(target);
    if !path_confined_no_symlinks(target, &cfg_path) {
        return (
            1,
            json!({
                "target": target.display().to_string(),
                "pack": pack.display().to_string(),
                "valid": false,
                "errors": [format!(
                    "refusing to read/write tool catalog outside workspace via symlink: {}",
                    cfg_path.display()
                )],
                "imported": [],
                "copied_sources": [],
                "skipped_existing": [],
                "conflicts": [],
            }),
        );
    }
    let (current_entries, errors) = match read_tool_entries(&cfg_path) {
        Ok(e) => (e, Vec::new()),
        Err(errs) => (Vec::new(), errs),
    };
    let existing_by_id: BTreeMap<String, ToolEntry> = current_entries
        .iter()
        .map(|e| (e.id.clone(), e.clone()))
        .collect();
    let mut conflicts = entry_conflicts;
    for entry in &entries {
        if let Some(existing) = existing_by_id.get(&entry.id) {
            if !force && stable_hash(&existing.to_value()) != stable_hash(&entry.to_value()) {
                conflicts.push(json!({
                    "tool_id": entry.id,
                    "reason": "tool id already exists with different definition",
                    "existing_source_path": existing.source_path,
                }));
            }
        }
        if let Some(ref sp) = entry.source_path {
            let rel = Path::new(sp);
            if !is_safe_relative(rel) {
                conflicts.push(json!({
                    "tool_id": entry.id,
                    "reason": "source path is not repo-relative",
                    "source_path": sp,
                }));
                continue;
            }
            let source_root = pack.join("source-files");
            let packed_src = source_root.join(rel);
            let target_src = target.join(rel);
            if (packed_src.exists() || packed_src.symlink_metadata().is_ok())
                && !path_confined_no_symlinks(&pack, &packed_src)
            {
                conflicts.push(json!({
                    "tool_id": entry.id,
                    "reason": "packed source escapes pack directory via symlink",
                    "source_path": sp,
                }));
                continue;
            }
            if !path_confined_no_symlinks(target, &target_src) {
                conflicts.push(json!({
                    "tool_id": entry.id,
                    "reason": "target source path escapes workspace via symlink",
                    "source_path": sp,
                }));
                continue;
            }
            if packed_src.is_file()
                && target_src.is_file()
                && !force
                && std::fs::read(&packed_src).ok() != std::fs::read(&target_src).ok()
            {
                conflicts.push(json!({
                    "tool_id": entry.id,
                    "reason": "source file already exists with different content",
                    "source_path": sp,
                }));
            }
        }
    }
    if !errors.is_empty() {
        conflicts.push(json!({
            "tool_id": Value::Null,
            "reason": "existing catalog errors",
            "errors": errors,
        }));
    }
    if !conflicts.is_empty() {
        return (
            1,
            json!({
                "target": target.display().to_string(),
                "pack": pack.display().to_string(),
                "valid": false,
                "imported": [],
                "copied_sources": [],
                "skipped_existing": [],
                "conflicts": conflicts,
            }),
        );
    }

    let mut merged = existing_by_id.clone();
    let mut imported = Vec::new();
    let mut skipped_existing = Vec::new();
    for entry in &entries {
        if existing_by_id.contains_key(&entry.id) && !force {
            skipped_existing.push(json!({
                "tool_id": entry.id,
                "reason": "identical entry already exists",
                "source_path": entry.source_path,
            }));
            continue;
        }
        merged.insert(entry.id.clone(), entry.clone());
        imported.push(json!({
            "tool_id": entry.id,
            "source_path": entry.source_path,
        }));
    }
    if !path_confined_no_symlinks(target, &cfg_path) {
        return (
            1,
            json!({
                "target": target.display().to_string(),
                "pack": pack.display().to_string(),
                "valid": false,
                "errors": [format!(
                    "refusing to write tool catalog outside workspace via symlink: {}",
                    cfg_path.display()
                )],
            }),
        );
    }
    let merged_vec: Vec<ToolEntry> = merged.into_values().collect();
    let rendered = match format_tool_entries(&merged_vec) {
        Ok(s) => s,
        Err(err) => {
            return (
                1,
                json!({
                    "target": target.display().to_string(),
                    "pack": pack.display().to_string(),
                    "valid": false,
                    "errors": [err],
                    "imported": [],
                    "copied_sources": [],
                    "skipped_existing": [],
                    "conflicts": [],
                }),
            );
        }
    };
    // Stage every packed source in memory before mutating the target.
    let mut copy_plan = Vec::new();
    let mut copy_errors: Vec<String> = Vec::new();
    for entry in &entries {
        let Some(ref sp) = entry.source_path else {
            continue;
        };
        let rel = Path::new(sp);
        let packed_src = pack.join("source-files").join(rel);
        let target_src = target.join(rel);
        if !(packed_src.exists() || packed_src.symlink_metadata().is_ok()) {
            continue;
        }
        if !path_confined_no_symlinks(&pack, &packed_src) {
            copy_errors.push(format!("packed source escapes pack directory: {sp}"));
            continue;
        }
        if !path_confined_no_symlinks(target, &target_src) {
            copy_errors.push(format!("target source path escapes workspace: {sp}"));
            continue;
        }
        if packed_src.is_file() {
            match std::fs::read(&packed_src) {
                Ok(bytes) => copy_plan.push((entry.id.clone(), sp.clone(), target_src, bytes)),
                Err(err) => {
                    copy_errors.push(format!("failed to read {}: {err}", packed_src.display()))
                }
            }
        }
    }
    if !copy_errors.is_empty() {
        return (
            1,
            json!({
                "target": target.display().to_string(),
                "pack": pack.display().to_string(),
                "valid": false,
                "errors": copy_errors,
                "imported": [],
                "copied_sources": [],
                "skipped_existing": [],
                "conflicts": [],
            }),
        );
    }
    let mut copied_sources = Vec::new();
    for (tool_id, sp, target_src, bytes) in copy_plan {
        if let Some(parent) = target_src.parent() {
            if let Err(err) = std::fs::create_dir_all(parent) {
                copy_errors.push(format!("failed to create {}: {err}", parent.display()));
                continue;
            }
        }
        if !path_confined_no_symlinks(target, &target_src) {
            copy_errors.push(format!("target source path escapes workspace: {sp}"));
            continue;
        }
        match std::fs::write(&target_src, bytes) {
            Ok(()) => copied_sources.push(json!({
                "tool_id": tool_id,
                "source_path": sp,
                "target_path": target_src.display().to_string(),
            })),
            Err(err) => {
                copy_errors.push(format!("failed to write {}: {err}", target_src.display()))
            }
        }
    }
    if !copy_errors.is_empty() {
        return (
            1,
            json!({
                "target": target.display().to_string(),
                "pack": pack.display().to_string(),
                "valid": false,
                "errors": copy_errors,
                "imported": [],
                "copied_sources": copied_sources,
                "skipped_existing": [],
                "conflicts": [],
            }),
        );
    }
    if let Some(parent) = cfg_path.parent() {
        if let Err(err) = std::fs::create_dir_all(parent) {
            return (
                1,
                json!({
                    "target": target.display().to_string(),
                    "pack": pack.display().to_string(),
                    "valid": false,
                    "errors": [format!("failed to create {}: {err}", parent.display())],
                }),
            );
        }
    }
    if !path_confined_no_symlinks(target, &cfg_path) {
        return (
            1,
            json!({
                "target": target.display().to_string(),
                "pack": pack.display().to_string(),
                "valid": false,
                "errors": [format!(
                    "refusing to write tool catalog outside workspace via symlink: {}",
                    cfg_path.display()
                )],
            }),
        );
    }
    if let Err(err) = std::fs::write(&cfg_path, rendered) {
        return (
            1,
            json!({
                "target": target.display().to_string(),
                "pack": pack.display().to_string(),
                "valid": false,
                "errors": [format!("failed to write {}: {err}", cfg_path.display())],
                "copied_sources": copied_sources,
            }),
        );
    }
    (
        0,
        json!({
            "target": target.display().to_string(),
            "pack": pack.display().to_string(),
            "pack_id": manifest.get("pack_id").cloned().unwrap_or(Value::Null),
            "valid": true,
            "imported_count": imported.len(),
            "imported": imported,
            "copied_sources": copied_sources,
            "skipped_existing": skipped_existing,
            "skipped_existing_count": skipped_existing.len(),
            "next_command": "brigade tools plan --target .",
        }),
    )
}

fn copy_dir_no_symlinks(src: &Path, dst: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dst)
        .map_err(|err| format!("failed to create {}: {err}", dst.display()))?;
    for entry in
        std::fs::read_dir(src).map_err(|err| format!("failed to read {}: {err}", src.display()))?
    {
        let entry = entry.map_err(|err| format!("dir entry error: {err}"))?;
        let ft = entry
            .file_type()
            .map_err(|err| format!("file type error: {err}"))?;
        if ft.is_symlink() {
            return Err(format!(
                "symlink not permitted in skill pack: {}",
                entry.path().display()
            ));
        }
        let target_path = dst.join(entry.file_name());
        if ft.is_dir() {
            copy_dir_no_symlinks(&entry.path(), &target_path)?;
        } else if ft.is_file() {
            std::fs::copy(entry.path(), &target_path)
                .map_err(|err| format!("failed to copy {}: {err}", target_path.display()))?;
        }
    }
    Ok(())
}

pub(crate) fn skill_pack_import(target: &Path, raw_pack: &Path, force: bool) -> (u8, Value) {
    if let Some(err) = state_root_pack_error(target, raw_pack) {
        return (
            1,
            json!({
                "target": target.display().to_string(),
                "pack": lexical_abs(&expand_user(raw_pack)).display().to_string(),
                "valid": false,
                "imported": [],
                "conflicts": [],
                "errors": [err],
            }),
        );
    }
    let pack =
        std::fs::canonicalize(expand_user(raw_pack)).unwrap_or_else(|_| expand_user(raw_pack));
    let manifest_path = pack.join("skill-pack.json");
    let skills_dir = pack.join("skills");
    if skills_dir.symlink_metadata().is_ok() && !path_confined_no_symlinks(&pack, &skills_dir) {
        return (
            1,
            json!({
                "target": target.display().to_string(),
                "pack": pack.display().to_string(),
                "valid": false,
                "imported": [],
                "conflicts": [],
                "errors": [format!(
                    "skill pack skills directory escapes pack via symlink: {}",
                    skills_dir.display()
                )],
            }),
        );
    }
    if !path_confined_no_symlinks(&pack, &manifest_path) {
        return (
            1,
            json!({
                "target": target.display().to_string(),
                "pack": pack.display().to_string(),
                "valid": false,
                "imported": [],
                "conflicts": [],
                "errors": [format!("skill pack manifest escapes pack via symlink: {}", manifest_path.display())],
            }),
        );
    }
    let manifest: Value = match std::fs::read_to_string(&manifest_path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
    {
        Some(v) if v.is_object() && skills_dir.is_dir() => v,
        _ => {
            return (
                2,
                json!({
                    "valid": false,
                    "errors": [format!("not a skill pack: {}", pack.display())],
                    "pack": pack.display().to_string(),
                }),
            );
        }
    };
    if !path_confined_no_symlinks(&pack, &skills_dir) {
        return (
            1,
            json!({
                "target": target.display().to_string(),
                "pack": pack.display().to_string(),
                "valid": false,
                "imported": [],
                "conflicts": [],
                "errors": [format!(
                    "skill pack skills directory escapes pack via symlink: {}",
                    skills_dir.display()
                )],
            }),
        );
    }
    let mut skill_dirs = Vec::new();
    let rd = match std::fs::read_dir(&skills_dir) {
        Ok(rd) => rd,
        Err(err) => {
            return (
                1,
                json!({
                    "target": target.display().to_string(),
                    "pack": pack.display().to_string(),
                    "valid": false,
                    "imported": [],
                    "conflicts": [],
                    "errors": [format!("failed to read {}: {err}", skills_dir.display())],
                }),
            );
        }
    };
    for entry in rd {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                return (
                    1,
                    json!({
                        "target": target.display().to_string(),
                        "pack": pack.display().to_string(),
                        "valid": false,
                        "imported": [],
                        "conflicts": [],
                        "errors": [format!("failed to read {} entry: {err}", skills_dir.display())],
                    }),
                );
            }
        };
        let p = entry.path();
        if p.is_dir() && !p.is_symlink() {
            skill_dirs.push(p);
        }
    }
    skill_dirs.sort();
    let registry_root = target.join(".brigade").join("skills").join("registry");
    let mut conflicts = Vec::new();
    let mut planned = Vec::new();
    let mut seen_skill_ids = std::collections::BTreeSet::new();
    for sdir in &skill_dirs {
        let meta_path = sdir.join("skill.json");
        if meta_path.symlink_metadata().is_ok() && !path_confined_no_symlinks(&pack, &meta_path) {
            conflicts.push(json!({
                "skill_id": sdir.file_name().and_then(|n| n.to_str()).unwrap_or(""),
                "reason": "skill.json escapes pack via symlink",
                "source": sdir.display().to_string(),
            }));
            continue;
        }
        let meta: Value = std::fs::read_to_string(&meta_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .unwrap_or(Value::Null);
        let raw_id = meta
            .get("id")
            .and_then(Value::as_str)
            .or_else(|| sdir.file_name().and_then(|n| n.to_str()))
            .unwrap_or("");
        let skill_id = slug(raw_id);
        if skill_id.is_empty()
            || skill_id
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
            || skill_id == "."
            || skill_id == ".."
        {
            conflicts.push(json!({
                "skill_id": skill_id,
                "reason": "invalid skill id",
                "source": sdir.display().to_string(),
            }));
            continue;
        }
        if !seen_skill_ids.insert(skill_id.clone()) {
            conflicts.push(json!({
                "skill_id": skill_id,
                "reason": "duplicate skill id in pack",
                "source": sdir.display().to_string(),
            }));
            continue;
        }
        let dest = registry_root.join(&skill_id);
        if !path_confined_no_symlinks(target, &dest) {
            conflicts.push(json!({
                "skill_id": skill_id,
                "reason": "target skill path escapes workspace via symlink",
                "existing": dest.display().to_string(),
                "source": sdir.display().to_string(),
            }));
            continue;
        }
        if dest.symlink_metadata().is_ok() && !force {
            conflicts.push(json!({
                "skill_id": skill_id,
                "existing": dest.display().to_string(),
                "source": sdir.display().to_string(),
            }));
        }
        planned.push((skill_id, sdir.clone(), dest));
    }
    if !conflicts.is_empty() {
        return (
            1,
            json!({
                "target": target.display().to_string(),
                "pack": pack.display().to_string(),
                "imported": [],
                "conflicts": conflicts,
                "errors": [],
                "valid": false,
            }),
        );
    }
    let mut imported = Vec::new();
    let mut errors = Vec::new();
    if !planned.is_empty() {
        if let Err(err) = std::fs::create_dir_all(&registry_root) {
            return (
                1,
                json!({
                    "target": target.display().to_string(),
                    "pack": pack.display().to_string(),
                    "valid": false,
                    "imported": [],
                    "conflicts": conflicts,
                    "errors": [format!(
                        "failed to create {}: {err}",
                        registry_root.display()
                    )],
                }),
            );
        }
        if !path_confined_no_symlinks(target, &registry_root) {
            return (
                1,
                json!({
                    "target": target.display().to_string(),
                    "pack": pack.display().to_string(),
                    "valid": false,
                    "imported": [],
                    "conflicts": conflicts,
                    "errors": [format!(
                        "refusing to write skill pack outside workspace via symlink: {}",
                        registry_root.display()
                    )],
                }),
            );
        }
    }
    for (idx, (skill_id, src, dest)) in planned.into_iter().enumerate() {
        if !path_confined_no_symlinks(target, &dest) {
            errors.push(format!(
                "refusing to write skill pack outside workspace via symlink: {}",
                dest.display()
            ));
            continue;
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let staging = registry_root.join(format!(
            ".{skill_id}.staging-{}-{idx}-{nanos}",
            std::process::id()
        ));
        if !path_confined_no_symlinks(target, &staging) {
            errors.push(format!(
                "refusing to stage skill pack outside workspace via symlink: {}",
                staging.display()
            ));
            continue;
        }
        if let Err(err) = copy_dir_no_symlinks(&src, &staging) {
            errors.push(err);
            let _ = std::fs::remove_dir_all(&staging);
            continue;
        }
        let mut backup: Option<std::path::PathBuf> = None;
        if dest.symlink_metadata().is_ok() && force {
            let backup_path = registry_root.join(format!(
                ".{skill_id}.backup-{}-{idx}-{nanos}",
                std::process::id()
            ));
            match std::fs::rename(&dest, &backup_path) {
                Ok(()) => backup = Some(backup_path),
                Err(err) => {
                    errors.push(format!(
                        "failed to stage existing skill {} for replacement: {err}",
                        dest.display()
                    ));
                    let _ = std::fs::remove_dir_all(&staging);
                    continue;
                }
            }
        }
        match std::fs::rename(&staging, &dest) {
            Ok(()) => {
                if let Some(ref backup_path) = backup {
                    let cleanup = if backup_path.is_dir() {
                        std::fs::remove_dir_all(backup_path)
                    } else {
                        std::fs::remove_file(backup_path)
                    };
                    if let Err(err) = cleanup {
                        errors.push(format!(
                            "failed to remove skill backup {}: {err}",
                            backup_path.display()
                        ));
                    }
                }
                imported.push(json!({
                    "skill_id": skill_id,
                    "skill_dir": dest.display().to_string(),
                    "returncode": 0,
                }));
            }
            Err(err) => {
                if let Some(ref backup_path) = backup {
                    let _ = std::fs::rename(backup_path, &dest);
                }
                errors.push(format!("failed to install skill {}: {err}", dest.display()));
                let _ = std::fs::remove_dir_all(&staging);
            }
        }
    }
    let ok = errors.is_empty();
    (
        if ok { 0 } else { 1 },
        json!({
            "target": target.display().to_string(),
            "pack": pack.display().to_string(),
            "pack_id": manifest.get("pack_id").cloned().unwrap_or(Value::Null),
            "valid": ok,
            "imported_count": imported.len(),
            "imported": imported,
            "conflicts": conflicts,
            "errors": errors,
        }),
    )
}

pub(crate) fn bootstrap_portable(
    target: &Path,
    tool_pack: Option<&Path>,
    skill_pack: Option<&Path>,
    dry_run: bool,
    force: bool,
) -> (u8, Value) {
    let mut steps = Vec::new();
    if let Some(tp) = tool_pack {
        if dry_run {
            steps.push(json!({
                "id": "tools-pack-import",
                "status": "skipped",
                "reason": "dry-run",
                "pack": tp.display().to_string(),
            }));
        } else {
            let (rc, payload) = tool_pack_import(target, tp, force);
            steps.push(json!({
                "id": "tools-pack-import",
                "status": if rc == 0 { "ok" } else { "error" },
                "return_code": rc,
                "pack": tp.display().to_string(),
                "payload": payload,
            }));
        }
    }
    if let Some(sp) = skill_pack {
        if dry_run {
            steps.push(json!({
                "id": "skills-pack-import",
                "status": "skipped",
                "reason": "dry-run",
                "pack": sp.display().to_string(),
            }));
        } else {
            let (rc, payload) = skill_pack_import(target, sp, force);
            steps.push(json!({
                "id": "skills-pack-import",
                "status": if rc == 0 { "ok" } else { "error" },
                "return_code": rc,
                "pack": sp.display().to_string(),
                "payload": payload,
            }));
        }
    }
    let (mut sync_rc, sync_payload) = sync_tools_json(target, dry_run, force);
    let mut sync_status = if sync_rc == 0 { "ok" } else { "error" };
    if dry_run
        && sync_payload
            .get("defaults")
            .and_then(|d| d.get("valid"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
        && sync_payload
            .pointer("/apply/conflict_count")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            == 0
        && sync_payload
            .pointer("/apply/valid")
            .and_then(Value::as_bool)
            .unwrap_or(true)
    {
        sync_rc = 0;
        sync_status = "planned";
    }
    steps.push(json!({
        "id": "operator-sync-tools",
        "status": sync_status,
        "return_code": sync_rc,
        "payload": sync_payload,
    }));

    let ok = steps.iter().all(|s| {
        s.get("status").and_then(Value::as_str) == Some("skipped")
            || s.get("return_code").and_then(Value::as_u64).unwrap_or(0) == 0
    });
    let payload = json!({
        "target": target.display().to_string(),
        "dry_run": dry_run,
        "force": force,
        "tool_pack": tool_pack.map(|p| p.display().to_string()),
        "skill_pack": skill_pack.map(|p| p.display().to_string()),
        "steps": steps,
        "status": if ok { "ok" } else { "warn" },
        "next_commands": [
            "brigade tools list --target .",
            "brigade skills doctor --target .",
            "brigade security scan --target . --output-dir .brigade/security/latest",
        ],
    });
    (if ok { 0 } else { 1 }, payload)
}
