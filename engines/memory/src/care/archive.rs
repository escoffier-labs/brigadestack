//! Archive, restore, undo, and recover operations (`memory_archive.py` + `memory_care_tend.py`).

use crate::care::frontmatter::care_frontmatter;
use crate::care::journal::{self, Change, Decision};
use crate::care::scan::{card_paths, is_read_only};
use crate::config::{self, MemoryCareConfig};
use crate::fsio;
use crate::identity::card_identity;
use crate::pyjson::{self, Style};
use crate::vault::kernel;
use regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

pub const ARCHIVE_ROOT: &str = "memory/archive";

static ARCHIVE_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)^\s*(?:'archive'|"archive"|archive)\s*:(.*)$"#).expect("static regex")
});

#[derive(Debug, Clone)]
pub struct CareCommandResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub fn archive_rel(card_rel: &str) -> Result<String, String> {
    journal::safe_path(Path::new("."), card_rel)?;
    let suffix = card_rel.strip_prefix("memory/").unwrap_or(card_rel);
    Ok(format!("{ARCHIVE_ROOT}/{suffix}"))
}

pub fn is_archived_path(rel: &str) -> bool {
    rel == ARCHIVE_ROOT || rel.starts_with(&format!("{ARCHIVE_ROOT}/"))
}

/// Shared archive safety check matching `memory_archive.frontmatter_refusal`.
pub fn frontmatter_refusal(text: &str) -> Option<&'static str> {
    let normalized = text
        .strip_prefix('\u{feff}')
        .unwrap_or(text)
        .replace("\r\n", "\n");
    let normalized = normalized.trim_start_matches('\n');
    if !normalized.trim_start().starts_with("---") {
        return None;
    }
    let lines: Vec<&str> = normalized.lines().collect();
    if lines.is_empty() || lines[0] != "---" {
        return Some("malformed frontmatter");
    }
    let Some(end) = (1..lines.len()).find(|&n| lines[n].trim() == "---") else {
        return Some("malformed frontmatter");
    };
    let mut have_key = false;
    for &line in &lines[1..end] {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        if let Some(caps) = ARCHIVE_LINE_RE.captures(line) {
            let raw_val = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            let pin = raw_val
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches(|c| c == '"' || c == '\'')
                .to_ascii_lowercase();
            if pin.starts_with("never")
                || matches!(pin.as_str(), "" | "|" | ">" | "|-" | ">-" | "|+" | ">+")
            {
                return Some("archive: never");
            }
        }
        if line.starts_with(|c: char| c.is_whitespace()) && have_key {
            continue;
        }
        let Some((key, value_raw)) = line.split_once(':') else {
            return Some("malformed frontmatter");
        };
        if key.trim().is_empty() {
            return Some("malformed frontmatter");
        }
        have_key = true;
        let value = value_raw.split('#').next().unwrap_or("").trim();
        if let Some(first) = value.chars().next() {
            let closer = match first {
                '[' => Some(']'),
                '{' => Some('}'),
                '\'' => Some('\''),
                '"' => Some('"'),
                _ => None,
            };
            if let Some(c) = closer {
                let rest = &value[first.len_utf8()..];
                if !rest.contains(c) {
                    return Some("malformed frontmatter");
                }
            }
        }
    }
    None
}

fn split_lines_keepends(s: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut start = 0;
    for (idx, b) in s.bytes().enumerate() {
        if b == b'\n' {
            lines.push(s[start..=idx].to_string());
            start = idx + 1;
        }
    }
    if start < s.len() {
        lines.push(s[start..].to_string());
    }
    lines
}

fn is_canonical_posix_rel(rel: &str) -> bool {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.ends_with('/')
        || rel.contains("//")
        || rel.contains('\\')
    {
        return false;
    }
    !rel.split('/')
        .any(|seg| seg == "." || seg == ".." || seg.is_empty())
}

fn file_mode(target: &Path, rel: &str) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let p = journal::safe_path(target, rel).ok()?;
        let meta = fs::metadata(p).ok()?;
        Some(meta.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = (target, rel);
        None
    }
}

pub fn archive_card(
    target: &Path,
    card_rel: &str,
    reason: &str,
    cfg: &MemoryCareConfig,
) -> Result<Decision, String> {
    if !is_canonical_posix_rel(card_rel) {
        return Err(format!("{card_rel}: non-canonical path"));
    }
    let allowed: BTreeSet<String> = card_paths(target, cfg)
        .into_iter()
        .map(|(_, rel)| rel)
        .collect();
    if !allowed.contains(card_rel) {
        return Err(format!("{card_rel}: not an enumerated card"));
    }
    if cfg.index_paths.iter().any(|p| p == card_rel) {
        return Err(format!("{card_rel}: configured index"));
    }
    if is_archived_path(card_rel) || is_read_only(cfg, card_rel) {
        return Err(format!("{card_rel}: archived or read-only"));
    }
    let before =
        journal::current(target, card_rel)?.ok_or_else(|| format!("{card_rel}: missing card"))?;
    let text =
        String::from_utf8(before.clone()).map_err(|e| format!("{card_rel}: invalid utf-8: {e}"))?;
    if let Some(refusal) = frontmatter_refusal(&text) {
        return Err(format!("{card_rel}: {refusal}"));
    }
    let dest = archive_rel(card_rel)?;
    if journal::current(target, &dest)?.is_some() || is_read_only(cfg, &dest) {
        return Err(format!("{dest}: occupied or read-only"));
    }

    let (meta, _) = care_frontmatter(&text);
    let ident = card_identity(&meta, card_rel);
    let card_id = ident.card_id;

    let mut changes = vec![
        Change {
            path: dest.clone(),
            before: None,
            after: Some(before.clone()),
            mode: file_mode(target, card_rel),
        },
        Change {
            path: card_rel.to_string(),
            before: Some(before),
            after: None,
            mode: None,
        },
    ];

    let mut index_lines: Vec<Value> = Vec::new();
    let mut index_warnings: Vec<Value> = Vec::new();
    let mut index_paths_touched: BTreeSet<String> = BTreeSet::new();

    let escaped = regex::escape(card_rel);
    let link_re =
        Regex::new(&format!(r"\[[^\]]*\]\({escaped}(?:#[^)]*)?\)")).map_err(|e| e.to_string())?;
    let full_link_re = Regex::new(&format!(
        r"^\s*(?:[-+*] |[0-9]+[.)] )?\[[^\]]*\]\({escaped}(?:#[^)]*)?\)\s*$"
    ))
    .map_err(|e| e.to_string())?;

    for index in &cfg.index_paths {
        if is_read_only(cfg, index) {
            continue;
        }
        let Some(data) = journal::current(target, index)? else {
            continue;
        };
        let idx_text =
            String::from_utf8(data.clone()).map_err(|e| format!("{index}: invalid utf-8: {e}"))?;
        let lines = split_lines_keepends(&idx_text);
        let mut removed: BTreeSet<usize> = BTreeSet::new();
        for (n, line) in lines.iter().enumerate() {
            if link_re.is_match(line) {
                if full_link_re.is_match(line) {
                    removed.insert(n);
                } else {
                    index_warnings.push(json!({
                        "path": index,
                        "number": n,
                        "reason": "mixed-content link retained",
                    }));
                }
            }
        }
        if removed.is_empty() {
            continue;
        }
        index_paths_touched.insert(index.clone());
        for &n in &removed {
            let neighbor = if n + 1 < lines.len() {
                Value::String(lines[n + 1].clone())
            } else {
                Value::Null
            };
            index_lines.push(json!({
                "path": index,
                "line": lines[n],
                "number": n,
                "neighbor": neighbor,
            }));
        }
        let kept: String = lines
            .iter()
            .enumerate()
            .filter(|(n, _)| !removed.contains(n))
            .map(|(_, line)| line.as_str())
            .collect();
        changes.push(Change {
            path: index.clone(),
            before: Some(data),
            after: Some(kept.into_bytes()),
            mode: None,
        });
    }

    let mut metadata = Map::new();
    metadata.insert("state_paths".to_string(), json!([]));
    metadata.insert(
        "index_paths".to_string(),
        json!(index_paths_touched.into_iter().collect::<Vec<_>>()),
    );
    metadata.insert("index_lines".to_string(), Value::Array(index_lines));
    metadata.insert("index_warnings".to_string(), Value::Array(index_warnings));

    let hub_payload = json!({
        "status": "skipped",
        "action": "retire",
        "path": card_rel,
    });
    journal::commit_phased(
        target,
        "archive",
        reason,
        Some(&card_id),
        &changes,
        &[dest],
        Some(hub_payload),
        None,
        Some(metadata),
    )
}

pub fn restore(target: &Path, decision: &Decision) -> Result<Decision, String> {
    let d = journal::load(target, &decision.decision_id)?;
    let metadata = journal::load_payload(target, &d.decision_id)?;
    if metadata.get("phase").and_then(Value::as_str) == Some("abandoned")
        && metadata.get("restorable").and_then(Value::as_bool) != Some(true)
    {
        return Err("decision abandoned after card changed".to_string());
    }
    if d.undone_by.is_some() || d.kind != "archive" {
        return Err("decision is not an active archive".to_string());
    }
    let indices = journal::index_paths_from_payload(&metadata);
    let state_paths: BTreeSet<String> = metadata
        .get("state_paths")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    let modes = metadata.get("modes").and_then(Value::as_object);

    let mut changes = Vec::new();
    let mut prepared_paths = Vec::new();

    for path in &d.paths {
        if indices.contains(path) {
            continue;
        }
        let live = journal::current(target, path)?;
        let digest = live.as_deref().map(|b| kernel::content_digest(Some(b)));
        let expected = d.after_sha256.get(path).cloned().flatten();
        if digest != expected {
            return Err(format!("{path}: changed after archive"));
        }
        let before = journal::before_bytes(target, &d, path)?;
        let mode = modes
            .and_then(|m| m.get(path))
            .and_then(Value::as_u64)
            .map(|v| v as u32);
        if before.is_some() && !state_paths.contains(path) {
            prepared_paths.push(path.clone());
        }
        changes.push(Change {
            path: path.clone(),
            before: live,
            after: before,
            mode,
        });
    }

    let cfg = config::config_or_default(target).map_err(|e| e.to_string())?;
    let index_before_map = metadata.get("index_before").and_then(Value::as_object);
    let index_lines_arr = metadata
        .get("index_lines")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    for index in &indices {
        if is_read_only(&cfg, index) {
            return Err(format!("{index}: read-only"));
        }
        let live = journal::current(target, index)?
            .ok_or_else(|| format!("{index}: index removed after archive"))?;
        let live_digest = kernel::content_digest(Some(&live));
        let expected = d.after_sha256.get(index).cloned().flatten();
        if Some(live_digest) == expected {
            let exact = if let Some(saved) = index_before_map
                .and_then(|m| m.get(index))
                .and_then(Value::as_str)
            {
                Some(journal::decode_base64(saved)?)
            } else {
                journal::before_bytes(target, &d, index)?
            };
            changes.push(Change {
                path: index.clone(),
                before: Some(live),
                after: exact,
                mode: None,
            });
            continue;
        }
        let live_text =
            String::from_utf8(live.clone()).map_err(|e| format!("{index}: invalid utf-8: {e}"))?;
        let mut lines = split_lines_keepends(&live_text);
        let rows: Vec<&Value> = index_lines_arr
            .iter()
            .filter(|r| r.get("path").and_then(Value::as_str) == Some(index.as_str()))
            .collect();
        for row in rows.into_iter().rev() {
            let Some(mut line) = row
                .get("line")
                .and_then(Value::as_str)
                .map(ToString::to_string)
            else {
                continue;
            };
            if lines.iter().any(|l| l == &line) {
                continue;
            }
            let neighbor = row.get("neighbor").and_then(Value::as_str);
            let number = row.get("number").and_then(Value::as_u64).unwrap_or(0) as usize;
            let anchor = number.min(lines.len());
            let position = if let Some(nb) = neighbor {
                lines
                    .iter()
                    .enumerate()
                    .filter(|(_, l)| l.as_str() == nb)
                    .min_by_key(|(n, _)| n.abs_diff(anchor))
                    .map(|(n, _)| n)
                    .unwrap_or(anchor)
            } else {
                anchor
            };
            if position < lines.len() && !line.ends_with('\n') {
                line.push('\n');
            }
            if position > 0 && position == lines.len() {
                if let Some(last) = lines.last_mut() {
                    if !last.ends_with('\n') {
                        last.push('\n');
                    }
                }
            }
            lines.insert(position, line);
        }
        changes.push(Change {
            path: index.clone(),
            before: Some(live),
            after: Some(lines.concat().into_bytes()),
            mode: None,
        });
    }

    let restored = journal::commit_phased(
        target,
        "undo",
        &format!("undo {}", d.decision_id),
        d.card_id.as_deref(),
        &changes,
        &prepared_paths,
        None,
        Some(&d.decision_id),
        None,
    )?;
    for c in &changes {
        if prepared_paths.contains(&c.path) {
            if let Some(ref bytes) = c.after {
                if let Ok(text) = std::str::from_utf8(bytes) {
                    crate::card_reads::record_content(target, text, &c.path);
                }
            }
        }
    }
    Ok(restored)
}

pub fn undo_command(target: &Path, decision_id: &str, json_output: bool) -> CareCommandResult {
    let resolved = fsio::resolve(&fsio::expand_user(target));
    let _lock = match journal::acquire_care_lock(&resolved) {
        Ok(guard) => guard,
        Err(err) => {
            return CareCommandResult {
                exit_code: 1,
                stdout: String::new(),
                stderr: format!("memory care: {err}\n"),
            };
        }
    };
    let mut stderr = String::new();
    match journal::resolve_prepared(&resolved, Some(decision_id)) {
        Ok(recovery) => {
            for item in recovery {
                let phase = item.get("phase").and_then(Value::as_str).unwrap_or("");
                if matches!(phase, "abandoned" | "quarantined" | "unreadable") {
                    let id = item
                        .get("decision_id")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let reason = item.get("reason").and_then(Value::as_str).unwrap_or("");
                    stderr.push_str(&format!("memory care: {phase} {id}: {reason}\n"));
                }
            }
        }
        Err(err) => {
            return CareCommandResult {
                exit_code: 1,
                stdout: String::new(),
                stderr: format!("memory care: {err}\n"),
            };
        }
    }

    let result: Result<Decision, (i32, String)> = (|| {
        let d = journal::load(&resolved, decision_id).map_err(|e| (1, e))?;
        if d.kind == "undo" {
            return Err((1, "cannot undo an undo decision".to_string()));
        }
        if d.kind == "instructions" {
            return Err((3, "instructions undo is not yet ported in Rust".to_string()));
        }
        if let Some(ref undone_by) = d.undone_by {
            if journal::load_payload(&resolved, undone_by)
                .ok()
                .and_then(|p| {
                    p.get("phase")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                })
                .as_deref()
                != Some("abandoned")
            {
                return journal::load(&resolved, undone_by).map_err(|e| (1, e));
            }
        }
        if d.kind == "archive" {
            return restore(&resolved, &d).map_err(|e| (1, e));
        }
        let reverted = journal::revert(&resolved, decision_id, "undo").map_err(|e| (1, e))?;
        if d.kind == "lifecycle" {
            for p in &d.paths {
                if let Ok(Some(bytes)) = journal::current(&resolved, p) {
                    if let Ok(text) = std::str::from_utf8(&bytes) {
                        crate::card_reads::record_content(&resolved, text, p);
                    }
                }
            }
        }
        Ok(reverted)
    })();

    match result {
        Ok(decision) => {
            let payload = decision.to_json();
            let style = if json_output {
                Style::Compact
            } else {
                Style::Indent2
            };
            CareCommandResult {
                exit_code: 0,
                stdout: format!("{}\n", pyjson::dumps(&payload, style)),
                stderr,
            }
        }
        Err((code, err)) => {
            stderr.push_str(&format!("memory care: {err}\n"));
            CareCommandResult {
                exit_code: code,
                stdout: String::new(),
                stderr,
            }
        }
    }
}

pub fn recover_command(
    target: &Path,
    decision_id: Option<&str>,
    json_output: bool,
) -> CareCommandResult {
    let resolved = fsio::resolve(&fsio::expand_user(target));
    let _lock = match journal::acquire_care_lock(&resolved) {
        Ok(guard) => guard,
        Err(err) => {
            return CareCommandResult {
                exit_code: 1,
                stdout: String::new(),
                stderr: format!("memory care: {err}\n"),
            };
        }
    };
    match journal::resolve_prepared(&resolved, decision_id) {
        Ok(recovery) => {
            let payload = json!({ "recovery": recovery });
            let style = if json_output {
                Style::Compact
            } else {
                Style::Indent2
            };
            CareCommandResult {
                exit_code: 0,
                stdout: format!("{}\n", pyjson::dumps(&payload, style)),
                stderr: String::new(),
            }
        }
        Err(err) => CareCommandResult {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("memory care: {err}\n"),
        },
    }
}

pub fn archive_command(
    target: &Path,
    from_file: &Path,
    limit: Option<i64>,
    json_output: bool,
) -> CareCommandResult {
    let resolved = fsio::resolve(&fsio::expand_user(target));
    let _lock = match journal::acquire_care_lock(&resolved) {
        Ok(guard) => guard,
        Err(err) => {
            return CareCommandResult {
                exit_code: 1,
                stdout: String::new(),
                stderr: format!("memory care: {err}\n"),
            };
        }
    };
    if let Some(lim) = limit {
        if lim < 1 {
            return CareCommandResult {
                exit_code: 1,
                stdout: String::new(),
                stderr: "memory care: limit must be positive\n".to_string(),
            };
        }
    }
    let cfg = match config::config_or_default(&resolved) {
        Ok(c) => c,
        Err(err) => {
            return CareCommandResult {
                exit_code: 1,
                stdout: String::new(),
                stderr: format!("memory care: {err}\n"),
            };
        }
    };
    let raw = match fs::read_to_string(from_file) {
        Ok(s) => s,
        Err(err) => {
            return CareCommandResult {
                exit_code: 1,
                stdout: String::new(),
                stderr: format!("memory care: {err}\n"),
            };
        }
    };

    let mut decisions: Vec<String> = Vec::new();
    let mut warnings: Vec<Value> = Vec::new();
    let mut hub_results: BTreeMap<String, Value> = BTreeMap::new();
    let mut refused: Vec<Value> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let recovery: Vec<Value> = Vec::new();
    let failed = 0usize;

    for (idx, line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        if let Some(lim) = limit {
            if decisions.len() >= lim as usize {
                break;
            }
        }
        let outcome: Result<(), String> = (|| {
            let row: Value = serde_json::from_str(line).map_err(|e| e.to_string())?;
            let obj = row
                .as_object()
                .ok_or_else(|| "each line needs card and reason".to_string())?;
            let card = obj
                .get("card")
                .or_else(|| obj.get("file"))
                .and_then(Value::as_str);
            let reason = obj.get("reason").and_then(Value::as_str);
            let (Some(card), Some(reason)) = (card, reason) else {
                return Err("each line needs card and reason".to_string());
            };
            if reason.trim().is_empty() {
                return Err("each line needs card and reason".to_string());
            }
            if !seen.insert(card.to_string()) {
                return Err("duplicate card".to_string());
            }
            let d = archive_card(&resolved, card, reason, &cfg)?;
            if let Ok(p) = journal::load_payload(&resolved, &d.decision_id) {
                if let Some(w) = p.get("index_warnings").and_then(Value::as_array) {
                    warnings.extend(w.iter().cloned());
                }
            }
            hub_results.insert(d.decision_id.clone(), d.hub.clone().unwrap_or(Value::Null));
            decisions.push(d.decision_id);
            Ok(())
        })();
        if let Err(reason) = outcome {
            refused.push(json!({
                "line": line_no,
                "reason": reason,
            }));
        }
    }

    let mut hub_map = Map::new();
    for (k, v) in hub_results {
        hub_map.insert(k, v);
    }
    let payload = json!({
        "archived": decisions.len(),
        "decision_ids": decisions,
        "refused": refused,
        "recovery": recovery,
        "failed": failed,
        "warnings": warnings,
        "hub": Value::Object(hub_map),
    });
    let style = if json_output {
        Style::Compact
    } else {
        Style::Indent2
    };
    CareCommandResult {
        exit_code: if failed > 0 { 1 } else { 0 },
        stdout: format!("{}\n", pyjson::dumps(&payload, style)),
        stderr: String::new(),
    }
}
