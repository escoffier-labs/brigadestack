//! Work-loop mode and the read side of the per-user safety-rails record.
//!
//! Mirrors `src/brigade/work_mode.py`. Readers fail safe: an unreadable or invalid config
//! resolves to `strict`, and an unreadable or invalid rails record leaves rails on. Changing
//! the rails record (`brigade work rails`) is not ported.

use std::fs;
use std::ops::Range;
use std::path::{Path, PathBuf};

use brigade_memory::fsio::resolve;
use serde_json::{Map, Value, json};

use crate::hooks::install::{load_workspace_config, write_text_atomic};

pub const MODE_STRICT: &str = "strict";
pub const MODE_OBSERVE: &str = "observe";
pub const MODE_OFF: &str = "off";

const CONFIG_REL_PATH: &str = ".brigade/config.json";
const LEGACY_CONFIG_REL_PATH: &str = ".solo-mise/config.json";
const RAILS_HOOK_MARKER: &str = "brigade work rails check";

/// The canonical mode for `value`; legacy names map to their current mode.
pub fn canonical_mode(value: &str) -> Option<&'static str> {
    match value {
        "strict" | "engineer" | "enforced" => Some(MODE_STRICT),
        "observe" => Some(MODE_OBSERVE),
        "off" | "yolo" => Some(MODE_OFF),
        _ => None,
    }
}

fn config_candidates(target: &Path) -> [PathBuf; 2] {
    [CONFIG_REL_PATH, LEGACY_CONFIG_REL_PATH].map(|rel| target.join(rel))
}

/// The first existing workspace config, as `config._existing_config_path`.
pub(crate) fn existing_config_path(target: &Path) -> Option<PathBuf> {
    config_candidates(target)
        .into_iter()
        .find(|path| path.is_file())
}

fn read_config_object(path: &Path) -> Option<Map<String, Value>> {
    let raw = fs::read_to_string(path).ok()?;
    let text = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    match serde_json::from_str(text) {
        Ok(Value::Object(data)) => Some(data),
        _ => None,
    }
}

/// The parsed workspace config when it is readable and has a supported version.
pub(crate) fn supported_config(target: &Path) -> Option<Map<String, Value>> {
    let data = read_config_object(&existing_config_path(target)?)?;
    (data.get("version").and_then(Value::as_i64) == Some(1)).then_some(data)
}

/// The persisted work mode, or `strict` when unset or unreadable.
pub fn resolve_mode(target: &Path) -> String {
    supported_config(target)
        .and_then(|data| canonical_mode(data.get("work")?.get("mode")?.as_str()?))
        .unwrap_or(MODE_STRICT)
        .to_string()
}

/// Persist `mode` in `.brigade/config.json`, leaving every other byte of the config in place.
///
/// Python rewrites the file from its known fields, which drops unknown keys.
pub fn set_mode(target: &Path, mode: &str) -> Result<(), String> {
    let mode = canonical_mode(mode)
        .ok_or_else(|| "mode must be one of: strict, observe, off".to_string())?;
    let load_error = |detail: &str| format!("unable to load Brigade config: {detail}");
    let config = load_workspace_config(target).map_err(|err| {
        let detail = err
            .split_once("Error: ")
            .map_or(err.as_str(), |(_, rest)| rest);
        load_error(detail)
    })?;
    let source = existing_config_path(target).filter(|_| config.is_some());
    let Some(source) = source else {
        return Err(format!(
            "target is not Brigade-wired (no {CONFIG_REL_PATH}): {}; run brigade init first",
            target.display()
        ));
    };
    let original = fs::read_to_string(&source).map_err(|err| load_error(&err.to_string()))?;
    let updated = splice_mode(&original, mode)
        .ok_or_else(|| load_error("work.mode could not be updated in place"))?;
    let destination = target.join(CONFIG_REL_PATH);
    if source == destination && updated == original {
        return Ok(());
    }
    let resolved_target = resolve(target);
    let resolved_destination = resolve(&destination);
    if !resolved_destination.starts_with(&resolved_target) {
        return Err(format!(
            "refusing to write Brigade config outside target: {}",
            destination.display()
        ));
    }
    // Re-check the source bytes and resolved destination immediately before the
    // atomic replace so a concurrent edit or symlink retarget is not clobbered.
    if resolve(&destination) != resolved_destination
        || fs::read_to_string(&source).ok().as_deref() != Some(original.as_str())
    {
        return Err("Brigade config changed while updating; retry".to_string());
    }
    write_text_atomic(&resolved_destination, &updated)
        .map_err(|err| format!("unable to write Brigade config: {err}"))
}

/// One `"key": value` pair of a JSON object, as byte ranges of the source text.
struct Member {
    key: String,
    start: usize,
    value: Range<usize>,
}

fn skip_space(text: &str, pos: usize) -> usize {
    let rest = &text.as_bytes()[pos..];
    pos + rest
        .iter()
        .take_while(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
        .count()
}

/// The end of the JSON value starting at `pos`. `text` must already be valid JSON.
fn value_end(text: &str, pos: usize) -> usize {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut index = pos;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' if in_string => index += 1,
            b'"' => {
                in_string = !in_string;
                if !in_string && depth == 0 {
                    return index + 1;
                }
            }
            _ if in_string => {}
            b'{' | b'[' => depth += 1,
            b'}' | b']' if depth == 0 => return index,
            b'}' | b']' => {
                depth -= 1;
                if depth == 0 {
                    return index + 1;
                }
            }
            b',' | b' ' | b'\t' | b'\r' | b'\n' if depth == 0 => return index,
            _ => {}
        }
        index += 1;
    }
    index
}

/// The members of the JSON object whose `{` is at `open`. `text` must already be valid JSON.
fn object_members(text: &str, open: usize) -> Option<Vec<Member>> {
    let mut members = Vec::new();
    let mut pos = skip_space(text, open + 1);
    while text.as_bytes().get(pos) == Some(&b'"') {
        let key_end = value_end(text, pos);
        let value_start = skip_space(text, skip_space(text, key_end) + 1);
        let end = value_end(text, value_start);
        members.push(Member {
            key: serde_json::from_str(text.get(pos..key_end)?).ok()?,
            start: pos,
            value: value_start..end,
        });
        pos = skip_space(text, end);
        if text.as_bytes().get(pos) == Some(&b',') {
            pos = skip_space(text, pos + 1);
        }
    }
    Some(members)
}

/// `text` with `work.mode` set to `mode`, checked against the same change to the parsed config.
fn splice_mode(text: &str, mode: &str) -> Option<String> {
    let open = text.find('{')?;
    let root = object_members(text, open)?;
    let replace = |range: Range<usize>, with: &str| {
        format!("{}{with}{}", &text[..range.start], &text[range.end..])
    };
    let mode_member = format!("\"mode\": \"{mode}\"");
    // Duplicate keys resolve to the last one, as both parsers do.
    let updated = match root.iter().rev().find(|member| member.key == "work") {
        Some(work) if text[work.value.clone()].starts_with('{') => {
            let members = object_members(text, work.value.start)?;
            match members.iter().rev().find(|member| member.key == "mode") {
                Some(current) => replace(current.value.clone(), &format!("\"{mode}\"")),
                None => match (members.first(), members.last()) {
                    (Some(first), Some(last)) => {
                        let space = &text[work.value.start + 1..first.start];
                        replace(
                            last.value.end..last.value.end,
                            &format!(",{space}{mode_member}"),
                        )
                    }
                    _ => replace(work.value.clone(), &format!("{{{mode_member}}}")),
                },
            }
        }
        Some(work) => replace(work.value.clone(), &format!("{{{mode_member}}}")),
        None => {
            let space = &text[open + 1..root.first()?.start];
            let last = root.last()?.value.end;
            let member = if space.contains('\n') {
                format!(",{space}\"work\": {{{space}  {mode_member}{space}}}")
            } else {
                format!(",{space}\"work\": {{{mode_member}}}")
            };
            replace(last..last, &member)
        }
    };

    let parse = |raw: &str| -> Option<Value> {
        serde_json::from_str(raw.strip_prefix('\u{feff}').unwrap_or(raw)).ok()
    };
    let mut expected = parse(text)?;
    let settings = expected.as_object_mut()?;
    match settings.get_mut("work").and_then(Value::as_object_mut) {
        Some(work) => {
            work.insert("mode".to_string(), json!(mode));
        }
        None => {
            settings.insert("work".to_string(), json!({ "mode": mode }));
        }
    }
    (parse(&updated)? == expected).then_some(updated)
}

/// The OS-specific user config root (`component_paths.config_root`).
fn config_root() -> Option<PathBuf> {
    let var = |name: &str| {
        std::env::var_os(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    if cfg!(windows) {
        return var("LOCALAPPDATA");
    }
    let home = var("HOME")?;
    if cfg!(target_os = "macos") {
        return Some(home.join("Library").join("Application Support"));
    }
    Some(var("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config")))
}

/// The per-user rails record, outside every repository.
pub(crate) fn rails_record_path() -> Option<PathBuf> {
    Some(config_root()?.join("brigade").join("work-rails.json"))
}

/// Python's `str.casefold` for lowercase mappings, sharp s, long s, final sigma, micro sign and
/// Latin ligatures. A rarer character that folds differently leaves the rails reading as on.
fn casefold(text: &str) -> String {
    let mut folded = String::with_capacity(text.len());
    for lower in text.chars().flat_map(char::to_lowercase) {
        match lower {
            'ß' => folded.push_str("ss"),
            'ſ' => folded.push('s'),
            'ς' => folded.push('σ'),
            '\u{b5}' => folded.push('\u{3bc}'),
            '\u{149}' => folded.push_str("\u{2bc}n"),
            '\u{fb00}' => folded.push_str("ff"),
            '\u{fb01}' => folded.push_str("fi"),
            '\u{fb02}' => folded.push_str("fl"),
            '\u{fb03}' => folded.push_str("ffi"),
            '\u{fb04}' => folded.push_str("ffl"),
            '\u{fb05}' | '\u{fb06}' => folded.push_str("st"),
            _ => folded.push(lower),
        }
    }
    folded
}

/// Canonical key for `target` in the rails record, case-folded where filesystems ignore case.
fn repository_key(target: &Path) -> String {
    let real = resolve(target).to_string_lossy().into_owned();
    if cfg!(any(windows, target_os = "macos")) {
        casefold(&real)
    } else {
        real
    }
}

/// True when `record` sits in `target` or in a work tree that encloses it, so a push could carry it.
fn record_in_repository(record: &Path, target: &Path) -> bool {
    let record = resolve(record);
    let target = resolve(target);
    record.starts_with(&target)
        || target
            .ancestors()
            .any(|dir| dir.join(".git").exists() && record.starts_with(dir))
}

/// False only when the per-user record turns rails off for this exact canonical path.
pub fn rails_enabled(target: &Path) -> bool {
    let Some(record) = rails_record_path().filter(|path| !record_in_repository(path, target))
    else {
        return true;
    };
    let entries = fs::read_to_string(record)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .filter(|data| data.get("version").and_then(Value::as_i64) == Some(1));
    !entries
        .as_ref()
        .and_then(|data| data.get("rails_off"))
        .and_then(Value::as_object)
        .is_some_and(|off| off.contains_key(&repository_key(target)))
}

/// Why an in-repository `work.rails` value has no effect, when one is present.
pub(crate) fn ignored_repo_rails_note(target: &Path) -> Option<String> {
    let shown = [CONFIG_REL_PATH, LEGACY_CONFIG_REL_PATH]
        .into_iter()
        .find(|rel| {
            read_config_object(&target.join(rel))
                .and_then(|data| data.get("work")?.as_object().cloned())
                .is_some_and(|work| work.contains_key("rails"))
        })?;
    Some(format!(
        "{shown} sets work.rails, which is ignored: safety rails are a per-user setting kept outside the repository; use `brigade work rails on|off` and remove the key from the file"
    ))
}

/// Whether `hooks/pre-push` consults the rails setting; `None` when absent.
pub(crate) fn pre_push_hook_gated(target: &Path) -> Option<bool> {
    fs::read_to_string(target.join("hooks").join("pre-push"))
        .ok()
        .map(|text| text.contains(RAILS_HOOK_MARKER))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn casefold_matches_python() {
        assert_eq!(
            casefold("/Straße/ΟΔΟΣ/ẞ/ﬁn/İ"),
            "/strasse/οδοσ/ss/fin/i\u{307}"
        );
    }

    #[test]
    fn splice_changes_only_the_mode() {
        let cases = [
            (
                r#"{"version": 1, "work": {"mode": "strict", "x": [1, "}"]}, "z": "\"{"}"#,
                r#"{"version": 1, "work": {"mode": "off", "x": [1, "}"]}, "z": "\"{"}"#,
            ),
            (
                r#"{"version": 1, "work": {"x": 1}}"#,
                r#"{"version": 1, "work": {"x": 1,"mode": "off"}}"#,
            ),
            (
                r#"{"version": 1, "work": {}, "a": null}"#,
                r#"{"version": 1, "work": {"mode": "off"}, "a": null}"#,
            ),
            (
                r#"{"version": 1, "work": 7}"#,
                r#"{"version": 1, "work": {"mode": "off"}}"#,
            ),
            (
                r#"{"work": {"mode": "observe"}, "work": {"mode": "strict"}, "version": 1}"#,
                r#"{"work": {"mode": "observe"}, "work": {"mode": "off"}, "version": 1}"#,
            ),
            (
                "\u{feff}{\n  \"zeta\": 1,\n  \"version\": 1\n}\n",
                "\u{feff}{\n  \"zeta\": 1,\n  \"version\": 1,\n  \"work\": {\n    \"mode\": \"off\"\n  }\n}\n",
            ),
        ];
        for (before, after) in cases {
            assert_eq!(splice_mode(before, MODE_OFF).as_deref(), Some(after));
        }
    }
}
