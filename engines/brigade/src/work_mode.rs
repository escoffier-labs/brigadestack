//! Work-loop mode and the per-user safety-rails record.
//!
//! Mirrors `src/brigade/work_mode.py`. Readers fail safe: an unreadable or invalid config
//! resolves to `strict`, and an unreadable or invalid rails record leaves rails on. The rails
//! record is never read from, or written to, a path inside the target's repository.

use std::fs;
use std::io;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::time::Duration;

use brigade_memory::fsio::{is_symlink, resolve};
use brigade_work::clock::Timestamp;
use brigade_work::json as work_json;
use serde_json::{Map, Value, json};

use crate::commands::work_verify_push_gate::git_with_timeout;
use crate::hooks::install::{load_workspace_config, write_text_atomic};

pub const MODE_STRICT: &str = "strict";
pub const MODE_OBSERVE: &str = "observe";
pub const MODE_OFF: &str = "off";

const CONFIG_REL_PATH: &str = ".brigade/config.json";
const LEGACY_CONFIG_REL_PATH: &str = ".solo-mise/config.json";
/// Exit status of `brigade work rails check` when rails are off for the target. The
/// `hooks/pre-push` template skips its scans on this status only. It equals
/// [`crate::EXIT_NOT_PORTED`], so no `rails` path may ever report `NotPorted`.
pub const RAILS_OFF_EXIT: u8 = 3;
const RAILS_RECORD_VERSION: i64 = 1;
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

fn load_error(detail: &str) -> String {
    format!("unable to load Brigade config: {detail}")
}

/// The config file of a Brigade-wired target, or why it is not one.
fn require_wired(target: &Path) -> Result<PathBuf, String> {
    let config = load_workspace_config(target).map_err(|err| {
        let detail = err
            .split_once("Error: ")
            .map_or(err.as_str(), |(_, rest)| rest);
        load_error(detail)
    })?;
    existing_config_path(target)
        .filter(|_| config.is_some())
        .ok_or_else(|| {
            format!(
                "target is not Brigade-wired (no {CONFIG_REL_PATH}): {}; run brigade init first",
                target.display()
            )
        })
}

/// Persist `mode` in `.brigade/config.json`, leaving every other byte of the config in place.
///
/// Python rewrites the file from its known fields, which drops unknown keys.
pub fn set_mode(target: &Path, mode: &str) -> Result<(), String> {
    let mode = canonical_mode(mode)
        .ok_or_else(|| "mode must be one of: strict, observe, off".to_string())?;
    let source = require_wired(target)?;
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
/// `None` when the path is not UTF-8, because a lossy key could name another repository.
fn repository_key(target: &Path) -> Option<String> {
    let real = resolve(target).to_str()?.to_string();
    Some(if cfg!(any(windows, target_os = "macos")) {
        casefold(&real)
    } else {
        real
    })
}

/// True when `record` sits in `target` or in a work tree that encloses it, so a push could carry it.
///
/// Both the file a link points at and the directory that holds the link count, and the raw
/// lexical path is checked too so a symlinked ancestor inside the repository cannot hide it.
fn lexical_absolute(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    };
    let mut out = PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

fn folded_components(path: &Path) -> Vec<String> {
    path.components()
        .map(|component| {
            let text = component.as_os_str().to_string_lossy().into_owned();
            if cfg!(any(windows, target_os = "macos")) {
                casefold(&text)
            } else {
                text
            }
        })
        .collect()
}

fn path_within(path: &Path, root: &Path) -> bool {
    let inner = folded_components(path);
    let outer = folded_components(root);
    inner.len() >= outer.len() && inner[..outer.len()] == outer[..]
}

fn record_in_repository(record: &Path, target: &Path) -> bool {
    let target_real = resolve(target);
    let mut places = vec![resolve(record), lexical_absolute(record)];
    if let (Some(dir), Some(name)) = (record.parent(), record.file_name()) {
        places.push(resolve(dir).join(name));
    }
    let mut roots = vec![target_real.clone()];
    for dir in target_real.ancestors() {
        if dir.join(".git").exists() && !roots.iter().any(|root| root == dir) {
            roots.push(dir.to_path_buf());
        }
    }
    places
        .iter()
        .any(|place| roots.iter().any(|root| path_within(place, root)))
}

/// The parsed record: `None` when it does not exist, an error when it is unreadable or invalid.
fn read_rails_record(record: &Path) -> Result<Option<work_json::Map>, String> {
    let bytes = match fs::read(record) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.to_string()),
    };
    let Ok(work_json::Value::Object(data)) = work_json::parse_bytes(&bytes) else {
        return Err("not a JSON object".to_string());
    };
    let version = work_json::Value::int(RAILS_RECORD_VERSION);
    if !data
        .get("version")
        .is_some_and(|found| found.py_eq(&version))
    {
        return Err(format!(
            "unsupported version (expected {RAILS_RECORD_VERSION})"
        ));
    }
    match data.get("rails_off") {
        None | Some(work_json::Value::Object(_)) => Ok(Some(data)),
        Some(_) => Err("rails_off is not an object".to_string()),
    }
}

fn rails_off_entries(data: &work_json::Map) -> work_json::Map {
    data.get("rails_off")
        .and_then(work_json::Value::as_object)
        .cloned()
        .unwrap_or_default()
}

/// False only when the per-user record turns rails off for this exact canonical path.
pub fn rails_enabled(target: &Path) -> bool {
    let Some(record) = rails_record_path().filter(|path| !record_in_repository(path, target))
    else {
        return true;
    };
    let (Some(key), Ok(Some(data))) = (repository_key(target), read_rails_record(&record)) else {
        return true;
    };
    // Membership, not the value, turns rails off.
    !rails_off_entries(&data).contains_key(&key)
}

/// Record rails `on` or off for `target` in the per-user record, never inside the repository.
///
/// `off` needs a Brigade-wired target; `on` always clears the entry. Unlike Python, a record
/// that is a symbolic link or that cannot be read is refused rather than replaced.
pub fn set_rails(target: &Path, on: bool) -> Result<(), String> {
    let record = rails_record_path().ok_or_else(|| {
        "no per-user config directory (HOME, or LOCALAPPDATA on Windows, is unset)".to_string()
    })?;
    if record_in_repository(&record, target) {
        return Err(format!(
            "the per-user rails record {} sits inside the repository at or above {}; rails stay on",
            record.display(),
            target.display()
        ));
    }
    if is_symlink(&record) {
        return Err(format!(
            "refusing to replace the per-user rails record {}: it is a symbolic link",
            record.display()
        ));
    }
    if !on {
        require_wired(target)?;
    }
    let key = repository_key(target).ok_or_else(|| {
        format!(
            "{} is not a UTF-8 path, so it cannot be recorded; rails stay on",
            target.display()
        )
    })?;
    let mut data = match read_rails_record(&record) {
        Ok(found) => found.unwrap_or_default(),
        // Rails already read as on, so there is no entry to clear.
        Err(_) if on => return Ok(()),
        Err(detail) => {
            return Err(format!(
                "refusing to replace the per-user rails record {}: {detail}; repair or remove it first",
                record.display()
            ));
        }
    };
    let before = data.clone();
    let mut entries = rails_off_entries(&data);
    if !on {
        let now = Timestamp(Timestamp::now().0.div_euclid(1_000_000) * 1_000_000);
        let entry = work_json::object([("set_at", work_json::Value::str(now.isoformat()))]);
        entries.insert(key, entry);
    } else if entries.remove(&key).is_none() {
        return Ok(());
    }
    if read_rails_record(&record)
        .ok()
        .map(Option::unwrap_or_default)
        != Some(before)
    {
        return Err(format!(
            "the per-user rails record {} changed while updating; retry",
            record.display()
        ));
    }
    data.insert(
        "version".to_string(),
        work_json::Value::int(RAILS_RECORD_VERSION),
    );
    data.insert("rails_off".to_string(), work_json::Value::Object(entries));
    let rendered = format!("{}\n", work_json::Value::Object(data).to_pretty());
    write_rails_record(&record, &rendered)
}

fn write_rails_record(record: &Path, rendered: &str) -> Result<(), String> {
    let parent = record.parent().ok_or_else(|| {
        format!(
            "unable to write the per-user rails record {}: no parent directory",
            record.display()
        )
    })?;
    fs::create_dir_all(parent).map_err(|err| {
        format!(
            "unable to write the per-user rails record {}: {err}",
            record.display()
        )
    })?;
    #[cfg(unix)]
    {
        use crate::hooks::unix_io::{open_directory_nofollow, replace_file_atomic};
        let name = record
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| {
                format!(
                    "unable to write the per-user rails record {}: invalid file name",
                    record.display()
                )
            })?;
        if fs::symlink_metadata(record).is_ok_and(|meta| meta.file_type().is_symlink()) {
            return Err(format!(
                "refusing to replace the per-user rails record {}: it is a symbolic link",
                record.display()
            ));
        }
        let resolved_parent = resolve(parent);
        let dir = open_directory_nofollow(&resolved_parent).map_err(|err| {
            format!(
                "unable to write the per-user rails record {}: {err}",
                record.display()
            )
        })?;
        replace_file_atomic(&dir, name, rendered.as_bytes(), 0o600).map_err(|err| {
            format!(
                "unable to write the per-user rails record {}: {err}",
                record.display()
            )
        })
    }
    #[cfg(not(unix))]
    {
        let resolved = resolve(record);
        if is_symlink(&resolved) {
            return Err(format!(
                "refusing to replace the per-user rails record {}: it is a symbolic link",
                record.display()
            ));
        }
        brigade_work::fsio::write_text_atomic(&resolved, rendered).map_err(|err| {
            format!(
                "unable to write the per-user rails record {}: {err}",
                record.display()
            )
        })
    }
}

/// Warning when the per-user rails record exists but cannot be parsed, so status can say why
/// rails fail safe to on. A record inside the repository is ignored and produces no warning.
pub(crate) fn rails_record_error(target: &Path) -> Option<String> {
    let record = rails_record_path()?;
    if record_in_repository(&record, target) {
        return None;
    }
    match fs::symlink_metadata(&record) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => Some(format!(
            "per-user safety-rails record {} is unreadable ({err}); rails stay on",
            record.display()
        )),
        Ok(_) => match read_rails_record(&record) {
            Ok(_) => None,
            Err(detail) => Some(format!(
                "per-user safety-rails record {} is unusable ({detail}); rails stay on",
                record.display()
            )),
        },
    }
}

/// Warning when a readable config has an invalid `work.mode` (which resolves to strict).
pub(crate) fn mode_config_warning(target: &Path) -> Option<String> {
    let data = supported_config(target)?;
    match data.get("work") {
        None => None,
        Some(Value::Object(work)) => match work.get("mode") {
            None => None,
            Some(Value::String(mode)) if canonical_mode(mode).is_some() => None,
            Some(_) => Some("work.mode is invalid; using strict".to_string()),
        },
        Some(_) => Some("work is not an object; using strict".to_string()),
    }
}

/// What turning rails off stops checking.
pub(crate) fn rails_off_warning(target: &Path) -> String {
    format!(
        "warning: safety rails are off for {}. Brigade's pre-push hook no longer scans for secrets, credentials, private hosts, or private paths before a push, and the history scan of pushed commits is skipped. Guard policies and baselines are unchanged; `brigade work rails on` restores the previous checks.",
        target.display()
    )
}

/// The Git top level when it differs from `target`: the pre-push hook checks that path instead.
pub(crate) fn hook_root_mismatch(target: &Path) -> Option<String> {
    let args = ["rev-parse", "--show-toplevel"];
    let output = git_with_timeout(target, &args, Duration::from_secs(5)).ok()?;
    let top = output.stdout.trim();
    let differs = output.status == 0
        && !top.is_empty()
        && repository_key(Path::new(top)) != repository_key(target);
    differs.then(|| top.to_string())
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
