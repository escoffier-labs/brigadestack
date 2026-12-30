//! Publish shipped memory-care runbooks without destroying operator files.
//!
//! Port of `src/brigade/care_runbooks.py` + `src/brigade/shipped_history.py`
//! for `brigade memory care init --with-runbooks`.

use crate::fsio;
use crate::pyjson::{self, Style};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

pub const MEMORY_CARE_RUNBOOKS_REL: &str = ".brigade/memory-care/runbooks";
const MAX_INSTALLED_BYTES: usize = 1 << 20;

const SHIPPED_TEMPLATES: &[(&str, &str)] = &[
    (
        "lesson-review.json",
        include_str!("../../../../src/brigade/templates/memory-care/runbooks/lesson-review.json"),
    ),
    (
        "daily-care-pass.json",
        include_str!("../../../../src/brigade/templates/memory-care/runbooks/daily-care-pass.json"),
    ),
    (
        "ingest-sweep.json",
        include_str!("../../../../src/brigade/templates/memory-care/runbooks/ingest-sweep.json"),
    ),
    (
        "weekly-outcome-ratchet.json",
        include_str!(
            "../../../../src/brigade/templates/memory-care/runbooks/weekly-outcome-ratchet.json"
        ),
    ),
];

const SHIPPED_HISTORY_JSON: &str =
    include_str!("../../../../src/brigade/templates/shipped-file-history.json");

const PIN_FIELDS: &[&str] = &["command", "path", "sha256", "version_cmd", "version"];

#[derive(Debug, Clone)]
pub struct RunbookSpec {
    pub rel: String,
    pub payload: Map<String, Value>,
}

struct WorkItem {
    spec: RunbookSpec,
    dest: PathBuf,
    exists: bool,
    expected: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct PublishResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

fn shipped_specs() -> Result<Vec<RunbookSpec>, (i32, String)> {
    let mut specs = Vec::with_capacity(SHIPPED_TEMPLATES.len());
    for (name, raw) in SHIPPED_TEMPLATES {
        let parsed: Value = serde_json::from_str(raw).map_err(|exc| {
            (
                2,
                format!("error: invalid memory-care runbook template {name}: {exc}\n"),
            )
        })?;
        let Some(obj) = parsed.as_object() else {
            return Err((
                2,
                format!("error: memory-care runbook template must be a JSON object: {name}\n"),
            ));
        };
        specs.push(RunbookSpec {
            rel: format!("{MEMORY_CARE_RUNBOOKS_REL}/{name}"),
            payload: obj.clone(),
        });
    }
    Ok(specs)
}

fn history_digests(rel: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(SHIPPED_HISTORY_JSON) else {
        return out;
    };
    let Some(Value::Object(files)) = root.get("files") else {
        return out;
    };
    let key = format!("runbook:{rel}");
    let Some(Value::Array(entries)) = files.get(&key) else {
        return out;
    };
    for entry in entries {
        if let Some(sha) = entry.get("sha256").and_then(Value::as_str) {
            if sha.len() == 64 && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                out.insert(sha.to_string());
            }
        }
    }
    out
}

fn canonical_without_pins(obj: &Map<String, Value>) -> String {
    let mut body = Map::new();
    for (k, v) in obj {
        if k != "pins" {
            body.insert(k.clone(), v.clone());
        }
    }
    pyjson::dumps(&Value::Object(body), Style::Compact)
}

fn runbook_payload_digest(obj: &Map<String, Value>) -> String {
    sha256_hex(canonical_without_pins(obj).as_bytes())
}

fn runbook_bytes_digest(raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?;
    let Value::Object(obj) = serde_json::from_str::<Value>(text).ok()? else {
        return None;
    };
    Some(runbook_payload_digest(&obj))
}

fn same_without_pins(existing: &[u8], wanted: &[u8]) -> bool {
    let Ok(Value::Object(left)) = serde_json::from_slice::<Value>(existing) else {
        return false;
    };
    let Ok(Value::Object(right)) = serde_json::from_slice::<Value>(wanted) else {
        return false;
    };
    canonical_without_pins(&left) == canonical_without_pins(&right)
}

fn read_regular_file(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = opts.open(path)?;
    let info = file.metadata()?;
    if !info.is_file() {
        return Err(io::Error::other(format!(
            "not a regular file: {}",
            path.display()
        )));
    }
    let named = fs::symlink_metadata(path)?;
    if named.file_type().is_symlink() {
        return Err(io::Error::other(format!(
            "path is a link, not the opened file: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    if (info.dev(), info.ino()) != (named.dev(), named.ino()) {
        return Err(io::Error::other(format!(
            "path is a link, not the opened file: {}",
            path.display()
        )));
    }
    if info.len() > limit as u64 {
        return Err(io::Error::other(format!(
            "file exceeds {limit} bytes: {}",
            path.display()
        )));
    }
    let mut out = Vec::with_capacity(info.len() as usize);
    (&mut file).take(limit as u64 + 1).read_to_end(&mut out)?;
    if out.len() > limit {
        return Err(io::Error::other(format!(
            "file exceeds {limit} bytes: {}",
            path.display()
        )));
    }
    Ok(out)
}

fn command_tokens(run_str: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in run_str.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\' {
                escaped = true;
            } else {
                current.push(ch);
            }
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '\'' => in_single = true,
            '"' => in_double = true,
            c if c.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if in_single || in_double || escaped {
        return None;
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    if tokens.is_empty() {
        None
    } else {
        Some(tokens)
    }
}

fn installed_pins(raw: &[u8]) -> Vec<Value> {
    let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(raw) else {
        return Vec::new();
    };
    obj.get("pins")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

fn pins_survive_refresh(spec: &RunbookSpec, raw: &[u8]) -> bool {
    let mut commands = BTreeSet::new();
    if let Some(steps) = spec.payload.get("steps").and_then(Value::as_array) {
        for step in steps {
            if let Some(run_str) = step.get("run").and_then(Value::as_str) {
                if let Some(tokens) = command_tokens(run_str) {
                    if let Some(name) = Path::new(&tokens[0]).file_name().and_then(|s| s.to_str()) {
                        commands.insert(name.to_string());
                    }
                }
            }
        }
    }
    for pin in installed_pins(raw) {
        let Some(obj) = pin.as_object() else {
            return false;
        };
        if !obj.keys().all(|k| PIN_FIELDS.contains(&k.as_str())) {
            return false;
        }
        if obj
            .get("version_cmd")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
        {
            let cmd = obj.get("command").and_then(Value::as_str).unwrap_or("");
            let name = Path::new(cmd)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            if !commands.contains(name) {
                return false;
            }
        }
    }
    true
}

fn classify(spec: &RunbookSpec, dest: &Path) -> (&'static str, Option<Vec<u8>>) {
    let Ok(raw) = read_regular_file(dest, MAX_INSTALLED_BYTES) else {
        return ("drifted", None);
    };
    let Some(digest) = runbook_bytes_digest(&raw) else {
        return ("drifted", Some(raw));
    };
    let wanted = runbook_payload_digest(&spec.payload);
    if digest == wanted {
        return ("same", Some(raw));
    }
    let known = history_digests(&spec.rel);
    if known.contains(&digest) && known.contains(&wanted) && pins_survive_refresh(spec, &raw) {
        return ("pristine", Some(raw));
    }
    ("drifted", Some(raw))
}

fn dir_problem(target: &Path, dest_dir: &Path) -> Option<String> {
    let rel = dest_dir.strip_prefix(target).ok()?;
    let mut current = target.to_path_buf();
    for part in rel.components() {
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Some(format!(
                        "refusing to write runbooks through a symlink: {}",
                        current.display()
                    ));
                }
                if !meta.is_dir() {
                    return Some(format!(
                        "refusing to write runbooks: not a directory: {}",
                        current.display()
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(_) => {
                return Some(format!(
                    "refusing to write runbooks: cannot inspect {}",
                    current.display()
                ));
            }
        }
    }
    let resolved_target = fsio::resolve(target);
    let resolved_dest = fsio::resolve(dest_dir);
    if !resolved_dest.starts_with(&resolved_target) {
        return Some(format!(
            "refusing to write runbooks outside the target: {}",
            dest_dir.display()
        ));
    }
    None
}

fn is_regular_file(path: &Path) -> Option<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Some(meta.is_file() && !meta.file_type().is_symlink()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(_) => Some(false),
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn resolve_step_argv0(argv0: &str, cwd: &Path) -> Option<PathBuf> {
    let expanded = fsio::expand_user(Path::new(argv0));
    let explicit =
        expanded.is_absolute() || expanded.parent().is_some_and(|p| !p.as_os_str().is_empty());
    let candidates: Vec<PathBuf> = if explicit {
        vec![if expanded.is_absolute() {
            expanded
        } else {
            cwd.join(expanded)
        }]
    } else {
        let mut cands: Vec<PathBuf> = std::env::var_os("PATH")
            .map(|path_var| {
                std::env::split_paths(&path_var)
                    .map(|dir| {
                        let base = if dir.is_absolute() {
                            dir
                        } else {
                            cwd.join(dir)
                        };
                        base.join(argv0)
                    })
                    .collect()
            })
            .unwrap_or_default();
        if argv0 == "brigade" {
            if let Ok(exe) = std::env::current_exe() {
                cands.push(exe);
            }
        }
        cands
    };
    for candidate in candidates {
        if is_executable_file(&candidate) {
            return Some(fsio::resolve(&candidate));
        }
    }
    None
}

fn run_version_cmd(resolved: &Path, version_cmd: &str) -> String {
    let Some(tokens) = command_tokens(version_cmd) else {
        return String::new();
    };
    let mut cmd = Command::new(resolved);
    if tokens.len() > 1 {
        cmd.args(&tokens[1..]);
    }
    match cmd.output() {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !stdout.is_empty() {
                stdout
            } else {
                String::from_utf8_lossy(&out.stderr).trim().to_string()
            }
        }
        Err(_) => String::new(),
    }
}

fn pin_payload_from_runbook(
    target: &Path,
    payload: &Map<String, Value>,
    existing_pins: &[Value],
) -> Result<Vec<Value>, String> {
    let Some(steps) = payload.get("steps").and_then(Value::as_array) else {
        return Err("runbook must define a non-empty steps list".to_string());
    };
    let mut pins = Vec::new();
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    for (idx, step) in steps.iter().enumerate() {
        let step_num = idx + 1;
        let run_str = step.get("run").and_then(Value::as_str).unwrap_or("");
        let Some(tokens) = command_tokens(run_str) else {
            return Err(format!(
                "runbook step {step_num} command could not be parsed"
            ));
        };
        let argv0 = &tokens[0];
        let command = Path::new(argv0)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(argv0)
            .to_string();
        let step_cwd = match step.get("cwd").and_then(Value::as_str) {
            Some(c) if !c.is_empty() => {
                let p = fsio::expand_user(Path::new(c));
                if p.is_absolute() {
                    fsio::resolve(&p)
                } else {
                    fsio::resolve(&target.join(p))
                }
            }
            _ => fsio::resolve(target),
        };
        let Some(resolved) = resolve_step_argv0(argv0, &step_cwd) else {
            return Err(format!(
                "runbook step {step_num} argv[0] could not be resolved: {argv0}"
            ));
        };
        let sha256 = sha256_file(&resolved)
            .map_err(|exc| format!("runbook step {step_num} argv[0] could not be hashed: {exc}"))?;
        if let Some(prev) = seen.get(&command) {
            if prev != &sha256 {
                return Err(format!(
                    "runbook steps resolve command '{command}' to different executables; use distinct command names"
                ));
            }
            continue;
        }
        let mut entry = Map::new();
        entry.insert("command".to_string(), json!(command));
        entry.insert(
            "path".to_string(),
            json!(resolved.to_string_lossy().to_string()),
        );
        entry.insert("sha256".to_string(), json!(sha256));
        if let Some(existing) = existing_pins.iter().find(|p| {
            p.get("command").and_then(Value::as_str).map(|c| {
                Path::new(c)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(c)
            }) == Some(command.as_str())
        }) {
            if let Some(vcmd) = existing
                .get("version_cmd")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                entry.insert("version_cmd".to_string(), json!(vcmd));
                entry.insert(
                    "version".to_string(),
                    json!(run_version_cmd(&resolved, vcmd)),
                );
            }
        }
        pins.push(Value::Object(entry));
        seen.insert(command, sha256);
    }
    Ok(pins)
}

fn backup_file(dest: &Path, stamp: &str) -> io::Result<PathBuf> {
    let fname = dest
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| io::Error::other("invalid runbook filename"))?;
    let parent = dest
        .parent()
        .ok_or_else(|| io::Error::other("missing runbook parent directory"))?;
    for attempt in 0..1000usize {
        let backup_name = if attempt == 0 {
            format!("{fname}.bak-{stamp}")
        } else {
            format!("{fname}.bak-{stamp}-{attempt}")
        };
        let backup = parent.join(backup_name);
        let bytes = read_regular_file(dest, MAX_INSTALLED_BYTES)?;
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&backup)
        {
            Ok(mut out) => {
                out.write_all(&bytes)?;
                out.sync_all()?;
                return Ok(backup);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("no free backup name beside {}", dest.display()),
    ))
}

fn publish_one(
    staged: &Path,
    dest: &Path,
    replace: bool,
    stamp: &str,
) -> io::Result<Option<String>> {
    if !replace {
        match fs::hard_link(staged, dest) {
            Ok(()) => return Ok(Some(format!("wrote runbook: {}", dest.display()))),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => return Ok(None),
            Err(_) => {
                if is_regular_file(dest).is_some() {
                    return Ok(None);
                }
                fs::rename(staged, dest)?;
                return Ok(Some(format!("wrote runbook: {}", dest.display())));
            }
        }
    }
    if is_regular_file(dest) != Some(true) {
        return Err(io::Error::other(format!(
            "runbook is no longer a regular file: {}",
            dest.display()
        )));
    }
    let current = read_regular_file(dest, MAX_INSTALLED_BYTES)?;
    let wanted = fs::read(staged)?;
    if current == wanted {
        return Ok(None);
    }
    if same_without_pins(&current, &wanted) {
        fs::rename(staged, dest)?;
        return Ok(Some(format!("re-pinned runbook: {}", dest.display())));
    }
    let backup = backup_file(dest, stamp)?;
    fs::rename(staged, dest)?;
    Ok(Some(format!(
        "replaced shipped runbook: {} (backup: {})",
        dest.display(),
        backup.display()
    )))
}

fn publish_pristine(staged: &Path, dest: &Path, expected: &[u8]) -> Option<String> {
    let Ok(current) = read_regular_file(dest, MAX_INSTALLED_BYTES) else {
        return None;
    };
    if current != expected {
        return None;
    }
    if fs::rename(staged, dest).is_ok() {
        Some(format!("refreshed (pristine): {}", dest.display()))
    } else {
        None
    }
}

fn utc_compact_stamp() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = now.div_euclid(86_400);
    let secs_in_day = now.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let hh = secs_in_day / 3600;
    let mm = (secs_in_day % 3600) / 60;
    let ss = secs_in_day % 60;
    format!("{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}Z")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

/// Publish the shipped memory-care runbook templates into `target`.
pub fn ensure_memory_care_runbooks(target: &Path, refresh: bool) -> PublishResult {
    let specs = match shipped_specs() {
        Ok(s) => s,
        Err((code, msg)) => {
            return PublishResult {
                exit_code: code,
                stdout: String::new(),
                stderr: msg,
            };
        }
    };
    let mut stdout = String::new();
    let mut work: Vec<WorkItem> = Vec::new();
    for spec in specs {
        let dest = target.join(&spec.rel);
        let Some(parent) = dest.parent() else {
            return PublishResult {
                exit_code: 2,
                stdout,
                stderr: format!("error: invalid runbook destination: {}\n", dest.display()),
            };
        };
        if let Some(problem) = dir_problem(target, parent) {
            return PublishResult {
                exit_code: 2,
                stdout,
                stderr: format!("error: {problem}\n"),
            };
        }
        let regular = is_regular_file(&dest);
        if regular == Some(false) {
            return PublishResult {
                exit_code: 2,
                stdout,
                stderr: format!(
                    "error: refusing to replace a runbook that is not a regular file (symlink, directory or other): {}\n",
                    dest.display()
                ),
            };
        }
        if regular.is_none() || refresh {
            work.push(WorkItem {
                spec,
                dest,
                exists: regular == Some(true),
                expected: None,
            });
            continue;
        }
        let (state, raw) = classify(&spec, &dest);
        if state == "pristine" {
            work.push(WorkItem {
                spec,
                dest,
                exists: true,
                expected: raw,
            });
        } else if state == "drifted" {
            stdout.push_str(&format!("kept (drifted): {}\n", dest.display()));
        }
    }
    if work.is_empty() {
        return PublishResult {
            exit_code: 0,
            stdout,
            stderr: String::new(),
        };
    }

    let mut stage_dirs: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();
    let cleanup = |dirs: &BTreeMap<PathBuf, PathBuf>| {
        for d in dirs.values() {
            let _ = fs::remove_dir_all(d);
        }
    };

    let mut staged: Vec<(PathBuf, WorkItem)> = Vec::new();
    for item in work {
        let Some(dest_parent) = item.dest.parent().map(Path::to_path_buf) else {
            cleanup(&stage_dirs);
            return PublishResult {
                exit_code: 2,
                stdout,
                stderr: format!(
                    "error: invalid runbook destination: {}\n",
                    item.dest.display()
                ),
            };
        };
        let stage_dir = if let Some(existing) = stage_dirs.get(&dest_parent) {
            existing.clone()
        } else {
            let Some(grandparent) = dest_parent.parent() else {
                cleanup(&stage_dirs);
                return PublishResult {
                    exit_code: 2,
                    stdout,
                    stderr: format!("error: invalid runbook parent: {}\n", dest_parent.display()),
                };
            };
            if let Err(err) = fs::create_dir_all(grandparent) {
                cleanup(&stage_dirs);
                return PublishResult {
                    exit_code: 2,
                    stdout,
                    stderr: format!("error: cannot write care runbooks: {err}\n"),
                };
            }
            if let Some(problem) = dir_problem(target, &dest_parent) {
                cleanup(&stage_dirs);
                return PublishResult {
                    exit_code: 2,
                    stdout,
                    stderr: format!("error: {problem}\n"),
                };
            }
            let suffix = fsio::random_hex(6).unwrap_or_else(|_| "stage".to_string());
            let dir = grandparent.join(format!(".runbooks-{suffix}"));
            if let Err(err) = fs::create_dir(&dir) {
                cleanup(&stage_dirs);
                return PublishResult {
                    exit_code: 2,
                    stdout,
                    stderr: format!("error: cannot write care runbooks: {err}\n"),
                };
            }
            stage_dirs.insert(dest_parent.clone(), dir.clone());
            dir
        };

        let existing_pins = item
            .expected
            .as_deref()
            .map(installed_pins)
            .unwrap_or_default();
        let pins = match pin_payload_from_runbook(target, &item.spec.payload, &existing_pins) {
            Ok(p) => p,
            Err(err) => {
                cleanup(&stage_dirs);
                return PublishResult {
                    exit_code: 2,
                    stdout,
                    stderr: format!("error: {err}\n"),
                };
            }
        };
        let mut final_obj = item.spec.payload.clone();
        final_obj.insert("pins".to_string(), Value::Array(pins));
        let rendered = format!(
            "{}\n",
            pyjson::dumps(&Value::Object(final_obj), Style::Indent2)
        );
        let staged_path = stage_dir.join(
            item.dest
                .file_name()
                .unwrap_or_else(|| std::ffi::OsStr::new("runbook.json")),
        );
        if let Err(err) = fs::write(&staged_path, rendered.as_bytes()) {
            cleanup(&stage_dirs);
            return PublishResult {
                exit_code: 2,
                stdout,
                stderr: format!("error: cannot write care runbooks: {err}\n"),
            };
        }
        staged.push((staged_path, item));
    }

    let stamp = utc_compact_stamp();
    let mut done: Vec<String> = Vec::new();
    for (staged_path, item) in staged {
        let dest = &item.dest;
        if let Some(parent) = dest.parent() {
            if let Err(err) = fs::create_dir_all(parent) {
                cleanup(&stage_dirs);
                let mut stderr =
                    format!("error: cannot publish runbook {}: {err}\n", dest.display());
                if !done.is_empty() {
                    stderr.push_str(&format!(
                        "already published before the failure: {}\n",
                        done.join(", ")
                    ));
                }
                return PublishResult {
                    exit_code: 2,
                    stdout,
                    stderr,
                };
            }
            if let Some(problem) = dir_problem(target, parent) {
                cleanup(&stage_dirs);
                let mut stderr = format!(
                    "error: cannot publish runbook {}: {problem}\n",
                    dest.display()
                );
                if !done.is_empty() {
                    stderr.push_str(&format!(
                        "already published before the failure: {}\n",
                        done.join(", ")
                    ));
                }
                return PublishResult {
                    exit_code: 2,
                    stdout,
                    stderr,
                };
            }
        }
        if let Some(expected) = item.expected.as_deref() {
            let line = publish_pristine(&staged_path, dest, expected);
            stdout.push_str(&format!(
                "{}\n",
                line.clone()
                    .unwrap_or_else(|| format!("kept (drifted): {}", dest.display()))
            ));
            if line.is_some() {
                if let Some(name) = dest.file_name().and_then(|s| s.to_str()) {
                    done.push(name.to_string());
                }
            }
            continue;
        }
        match publish_one(&staged_path, dest, item.exists, &stamp) {
            Ok(Some(line)) => {
                if let Some(name) = dest.file_name().and_then(|s| s.to_str()) {
                    done.push(name.to_string());
                }
                if refresh {
                    stdout.push_str(&format!("{line}\n"));
                }
            }
            Ok(None) => {}
            Err(err) => {
                cleanup(&stage_dirs);
                let mut stderr =
                    format!("error: cannot publish runbook {}: {err}\n", dest.display());
                if !done.is_empty() {
                    stderr.push_str(&format!(
                        "already published before the failure: {}\n",
                        done.join(", ")
                    ));
                }
                return PublishResult {
                    exit_code: 2,
                    stdout,
                    stderr,
                };
            }
        }
    }

    cleanup(&stage_dirs);
    PublishResult {
        exit_code: 0,
        stdout,
        stderr: String::new(),
    }
}
