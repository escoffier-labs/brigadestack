//! Exact, locally reviewed memory proposals (`memory_proposals.py`,
//! `memory_proposal_v2.py`, `preference_replace.py`).

pub mod ops;

use crate::care::has_symlink_component;
use crate::care::scan::{card_paths, is_read_only};
use crate::config::{self, DEFAULT_OUTPUT_PATH, MemoryCareConfig};
use crate::fsio::{self, FileLock};
use crate::identity::card_identity;
use crate::proposals::ops::{
    MAX_CARD_BYTES, MAX_FILES, MAX_INDEXES, MAX_LIST, MAX_SOURCES, MAX_STATE_BYTES, ProposalError,
    anchor_card_text, apply_v2_op, blocks, canonical_json_bytes, check_clean, check_reason,
    check_relative, parse_card_meta, parse_handoff_sections, reservations, sha256_hex,
    update_metadata,
};
use crate::pyjson::{self, Style};
use crate::vault::kernel::{self, MutationKind, MutationSpec};
use regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const SCHEMA_V1: &str = "brigade.memory-proposal.v1";
pub const SCHEMA_V2: &str = "brigade.memory-proposal.v2";
pub const SCHEMA_PREF: &str = "brigade.memory-preference-proposal.v1";
pub const RECEIPT_SCHEMA: &str = "brigade.memory-proposal-apply.v1";
pub const STATE_REL: &str = ".brigade/memory/proposals";
pub const EVENT_SCHEMA: &str = "brigade.provenance-event.v1";
pub const WORK_EVENTS_REL: &str = ".brigade/work/provenance-events.jsonl";
const LEGACY_OUTPUT_PATH: &str = "memory/cards/decay";
const LOCK_DEADLINE: Duration = Duration::from_secs(2);

static PROPOSAL_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^proposal-[0-9a-f]{32}$").expect("static regex"));
static HEX64_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9a-f]{64}$").expect("static regex"));
static OPERATION_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^memory-proposal-[0-9a-f]{32}$").expect("static regex"));

#[derive(Debug, Clone)]
pub struct ProposalCommandResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone)]
pub struct CreateOptions {
    pub target: PathBuf,
    pub relation: String,
    pub reason: String,
    pub issue_id: Option<String>,
    pub survivor: Option<String>,
    pub source_paths: Vec<String>,
    pub ops_file: Option<PathBuf>,
    pub anchor_blocks: bool,
    pub handoff_path: Option<String>,
    pub json_output: bool,
}

fn utc_now_iso() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = now.div_euclid(86_400);
    let secs = now.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let y = if m <= 2 { y + 1 } else { y };
    let hh = secs / 3600;
    let mm = (secs % 3600) / 60;
    let ss = secs % 60;
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}+00:00")
}

fn resolve_target(target: &Path) -> Result<PathBuf, ProposalError> {
    let resolved = fsio::resolve(&fsio::expand_user(target));
    if !resolved.is_dir() {
        return Err(ProposalError::input("target is not a directory"));
    }
    Ok(resolved)
}

fn validate_proposal_id(proposal_id: &str) -> Result<(), ProposalError> {
    if !PROPOSAL_ID_RE.is_match(proposal_id) {
        return Err(ProposalError::input("invalid proposal ID"));
    }
    Ok(())
}

fn validate_digest(digest: &str) -> Result<(), ProposalError> {
    if !HEX64_RE.is_match(digest) {
        return Err(ProposalError::input("invalid proposal digest"));
    }
    Ok(())
}

fn read_bounded(
    target: &Path,
    rel: &str,
    limit: usize,
    absent_ok: bool,
) -> Result<Option<Vec<u8>>, ProposalError> {
    if has_symlink_component(target, rel) {
        return Err(ProposalError::input(format!("symlink path refused: {rel}")));
    }
    let path = target.join(rel);
    match fs::symlink_metadata(&path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if absent_ok {
                return Ok(None);
            }
            return Err(ProposalError::input(format!("missing path: {rel}")));
        }
        Err(_) => return Err(ProposalError::input(format!("unreadable path: {rel}"))),
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(ProposalError::input(format!("not a regular file: {rel}")));
            }
            if meta.len() as usize > limit {
                return Err(ProposalError::input(format!(
                    "file exceeds size limit: {rel}"
                )));
            }
        }
    }
    let data =
        fs::read(&path).map_err(|_| ProposalError::input(format!("unreadable path: {rel}")))?;
    if data.len() > limit {
        return Err(ProposalError::input(format!(
            "file exceeds size limit: {rel}"
        )));
    }
    Ok(Some(data))
}

fn read_text_bounded(
    target: &Path,
    rel: &str,
    limit: usize,
    absent_ok: bool,
) -> Result<Option<String>, ProposalError> {
    match read_bounded(target, rel, limit, absent_ok)? {
        None => Ok(None),
        Some(bytes) => String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| ProposalError::input(format!("invalid UTF-8: {rel}"))),
    }
}

fn file_mode(target: &Path, rel: &str) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if has_symlink_component(target, rel) {
            return None;
        }
        let meta = fs::symlink_metadata(target.join(rel)).ok()?;
        Some(meta.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = (target, rel);
        None
    }
}

fn acquire_proposal_lock(target: &Path) -> Result<FileLock, ProposalError> {
    let lock_rel = format!("{STATE_REL}/proposal.lock");
    if has_symlink_component(target, &lock_rel) {
        return Err(ProposalError::state("symlink in proposal state"));
    }
    let lock_path = target.join(&lock_rel);
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|_| ProposalError::state("cannot create proposal state"))?;
    }
    FileLock::acquire(&lock_path, LOCK_DEADLINE)
        .map_err(|_| ProposalError::state("proposal lock busy"))
}

fn write_exclusive_private(path: &Path, bytes: &[u8]) -> Result<(), ProposalError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|_| ProposalError::state("cannot create proposal directory"))?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|_| ProposalError::state("proposal file already exists or cannot be created"))?;
    file.write_all(bytes)
        .map_err(|_| ProposalError::state("cannot write proposal"))?;
    let _ = file.sync_all();
    Ok(())
}

fn workspace_fingerprint(target: &Path) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = fs::metadata(target) {
            return sha256_hex(&canonical_json_bytes(&json!([
                target.display().to_string(),
                meta.dev(),
                meta.ino(),
            ])));
        }
    }
    sha256_hex(&canonical_json_bytes(&json!([
        target.display().to_string(),
        0,
        0,
    ])))
}

fn load_workspace_owner_and_scope(target: &Path) -> (String, String, Vec<String>) {
    let mut owner = "this-repo".to_string();
    let mut depth = "repo".to_string();
    let mut harnesses = Vec::new();
    if let Ok(Some(raw)) = read_text_bounded(target, ".brigade/config.json", MAX_STATE_BYTES, true)
    {
        if let Ok(val) = serde_json::from_str::<Value>(&raw) {
            if let Some(sel) = val.get("selection").and_then(Value::as_object) {
                if let Some(o) = sel.get("owner").and_then(Value::as_str) {
                    owner = o.to_string();
                }
                if let Some(d) = sel.get("depth").and_then(Value::as_str) {
                    depth = d.to_string();
                }
                if let Some(h) = sel.get("harnesses").and_then(Value::as_array) {
                    harnesses = h
                        .iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string)
                        .collect();
                }
            }
        }
    }
    (owner, depth, harnesses)
}

fn load_configuration(
    target: &Path,
    require_card_roots: bool,
) -> Result<(MemoryCareConfig, Value), ProposalError> {
    let mut digests = Map::new();
    for name in [
        ".brigade/config.json",
        ".agents-brigade/config.json",
        ".brigade/memory-care.toml",
    ] {
        let raw = read_bounded(target, name, MAX_STATE_BYTES, true)?;
        let d = match raw {
            Some(bytes) => sha256_hex(&bytes),
            None => "absent".to_string(),
        };
        digests.insert(name.to_string(), Value::String(d));
    }
    let care = config::config_or_default(target)
        .map_err(|_| ProposalError::input("invalid memory-care config"))?;
    for list in [
        &care.card_roots,
        &care.index_paths,
        &care.include_paths,
        &care.exclude_paths,
    ] {
        if list.len() > MAX_LIST {
            return Err(ProposalError::input("configuration list limit exceeded"));
        }
        for item in list {
            check_relative(item)?;
        }
    }
    check_relative(&care.output_path)?;
    if care.index_paths.len() > MAX_INDEXES || care.card_roots.is_empty() {
        return Err(ProposalError::input(
            "card roots or index count unsupported",
        ));
    }
    if require_card_roots {
        for root in &care.card_roots {
            if has_symlink_component(target, root) || !target.join(root).is_dir() {
                return Err(ProposalError::input(format!(
                    "card root missing or symlink: {root}"
                )));
            }
        }
    }
    let (owner, depth, harnesses) = load_workspace_owner_and_scope(target);
    let mut care_obj = Map::new();
    care_obj.insert("card_roots".to_string(), json!(care.card_roots));
    care_obj.insert("index_paths".to_string(), json!(care.index_paths));
    care_obj.insert("stale_after_days".to_string(), json!(care.stale_after_days));
    care_obj.insert(
        "created_only_fresh_days".to_string(),
        json!(care.created_only_fresh_days),
    );
    care_obj.insert(
        "expiry_warning_days".to_string(),
        json!(care.expiry_warning_days),
    );
    care_obj.insert(
        "minimum_confidence".to_string(),
        json!(care.minimum_confidence),
    );
    care_obj.insert("require_evidence".to_string(), json!(care.require_evidence));
    care_obj.insert("include_paths".to_string(), json!(care.include_paths));
    care_obj.insert("exclude_paths".to_string(), json!(care.exclude_paths));
    care_obj.insert("output_path".to_string(), json!(care.output_path));
    care_obj.insert("enabled_checks".to_string(), json!(care.enabled_checks));
    care_obj.insert("max_card_bytes".to_string(), json!(care.max_card_bytes));
    if !care.read_only_paths.is_empty() {
        care_obj.insert("read_only_paths".to_string(), json!(care.read_only_paths));
    }
    let binding = json!({
        "owner": owner,
        "workspace": target.display().to_string(),
        "workspace_fingerprint": workspace_fingerprint(target),
        "config_digests": Value::Object(digests),
        "available_scope": {
            "depth": depth,
            "harnesses": harnesses,
        },
        "care_config": Value::Object(care_obj),
    });
    Ok((care, binding))
}

fn refuse_read_only(care: &MemoryCareConfig, paths: &[String]) -> Result<(), ProposalError> {
    for path in paths {
        if is_read_only(care, path) {
            return Err(ProposalError::input(format!(
                "{path} is read-only: it matches read_only_paths"
            )));
        }
    }
    Ok(())
}

fn outside_roots(
    state_dir: &Path,
    target: &Path,
    care: &MemoryCareConfig,
) -> Result<(), ProposalError> {
    for root in &care.card_roots {
        if state_dir.starts_with(target.join(root)) {
            return Err(ProposalError::input(
                "proposal state or notification overlaps a canonical card root",
            ));
        }
    }
    Ok(())
}

fn make_change(target: &Path, path: &str, before: Option<&str>, after: Option<&str>) -> Value {
    let before_sha = match before {
        Some(s) => sha256_hex(s.as_bytes()),
        None => "absent".to_string(),
    };
    let after_sha = match after {
        Some(s) => sha256_hex(s.as_bytes()),
        None => "absent".to_string(),
    };
    let before_mode = if before.is_some() {
        file_mode(target, path)
    } else {
        None
    };
    let after_mode = if after.is_some() {
        before_mode.or(Some(0o644))
    } else {
        None
    };
    json!({
        "path": path,
        "before": before,
        "after": after,
        "before_sha256": before_sha,
        "after_sha256": after_sha,
        "before_mode": before_mode,
        "after_mode": after_mode,
    })
}

fn scan_path(target: &Path, care: &MemoryCareConfig) -> PathBuf {
    let primary = target.join(&care.output_path).join("scan-latest.json");
    if primary.is_file() || care.output_path != DEFAULT_OUTPUT_PATH {
        return primary;
    }
    let legacy = target.join(LEGACY_OUTPUT_PATH).join("scan-latest.json");
    if legacy.is_file() { legacy } else { primary }
}

fn load_finding(
    target: &Path,
    care: &MemoryCareConfig,
    issue_id: &str,
) -> Result<Map<String, Value>, ProposalError> {
    let spath = scan_path(target, care);
    let rel = spath
        .strip_prefix(target)
        .map_err(|_| ProposalError::input("scan path outside workspace"))?
        .to_string_lossy()
        .replace('\\', "/");
    let raw = read_text_bounded(target, &rel, MAX_STATE_BYTES, false)?
        .ok_or_else(|| ProposalError::input("saved scan not found"))?;
    let scan: Value =
        serde_json::from_str(&raw).map_err(|_| ProposalError::input("saved scan invalid JSON"))?;
    let scan_obj = scan
        .as_object()
        .ok_or_else(|| ProposalError::input("saved scan must be an object"))?;
    if scan_obj.get("target").and_then(Value::as_str) != Some(&target.display().to_string()) {
        return Err(ProposalError::input(
            "saved scan target does not match selected workspace",
        ));
    }
    let issues = scan_obj
        .get("issues")
        .and_then(Value::as_array)
        .ok_or_else(|| ProposalError::input("saved finding list invalid or oversized"))?;
    if issues.len() > MAX_FILES {
        return Err(ProposalError::input(
            "saved finding list invalid or oversized",
        ));
    }
    let found: Vec<&Map<String, Value>> = issues
        .iter()
        .filter_map(Value::as_object)
        .filter(|item| item.get("id").and_then(Value::as_str) == Some(issue_id))
        .collect();
    if found.len() != 1
        || found[0].get("issue_type").and_then(Value::as_str) != Some("contradictory")
    {
        return Err(ProposalError::input(
            "one saved contradictory finding is required",
        ));
    }
    let issue = found[0];
    let refs = issue
        .get("evidence_references")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ProposalError::input("finding must name exactly two distinct canonical card paths")
        })?;
    if refs.len() != 2 {
        return Err(ProposalError::input(
            "finding must name exactly two distinct canonical card paths",
        ));
    }
    let p0 = refs[0]
        .as_str()
        .ok_or_else(|| ProposalError::input("invalid evidence reference"))?;
    let p1 = refs[1]
        .as_str()
        .ok_or_else(|| ProposalError::input("invalid evidence reference"))?;
    if p0 == p1 {
        return Err(ProposalError::input(
            "finding must name exactly two distinct canonical card paths",
        ));
    }
    check_relative(p0)?;
    check_relative(p1)?;
    let fp = issue
        .get("source_fingerprint")
        .and_then(Value::as_str)
        .unwrap_or("");
    if fp.is_empty() {
        return Err(ProposalError::input("saved finding fingerprint missing"));
    }
    Ok(issue.clone())
}

fn normalize_posix_components(parts: &[&str]) -> Option<Vec<String>> {
    let mut stack: Vec<String> = Vec::new();
    for part in parts {
        match *part {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            seg => stack.push((*seg).to_string()),
        }
    }
    Some(stack)
}

fn posix_relpath(from_dir: &[String], target: &[String]) -> String {
    let mut common = 0;
    while common < from_dir.len() && common < target.len() && from_dir[common] == target[common] {
        common += 1;
    }
    let mut out: Vec<String> = Vec::new();
    for _ in common..from_dir.len() {
        out.push("..".to_string());
    }
    for seg in &target[common..] {
        out.push(seg.clone());
    }
    if out.is_empty() {
        ".".to_string()
    } else {
        out.join("/")
    }
}

fn has_uri_scheme(dest: &str) -> bool {
    let Some((scheme, _)) = dest.split_once(':') else {
        return false;
    };
    !scheme.is_empty()
        && scheme.as_bytes()[0].is_ascii_alphabetic()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn rewrite_relative_links_segment(
    segment: &str,
    from_parts: &[&str],
    to_parts: &[String],
    link_re: &Regex,
) -> String {
    link_re
        .replace_all(segment, |caps: &regex::Captures<'_>| {
            let dest = &caps[1];
            let suffix = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            if dest.starts_with('#') || dest.starts_with('/') || has_uri_scheme(dest) {
                return caps[0].to_string();
            }
            let (path_part, frag) = match dest.split_once('#') {
                Some((p, f)) => (p, Some(f)),
                None => (dest, None),
            };
            if path_part.is_empty() {
                return caps[0].to_string();
            }
            let mut combined: Vec<&str> = from_parts.to_vec();
            combined.extend(path_part.split('/'));
            let Some(norm_target) = normalize_posix_components(&combined) else {
                return caps[0].to_string();
            };
            let rel = posix_relpath(to_parts, &norm_target);
            match frag {
                Some(f) => format!("]({rel}#{f}{suffix})"),
                None => format!("]({rel}{suffix})"),
            }
        })
        .into_owned()
}

fn rewrite_relative_links_outside_inline_code(
    line: &str,
    from_parts: &[&str],
    to_parts: &[String],
    link_re: &Regex,
) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(tick_pos) = rest.find('`') {
        let before = &rest[..tick_pos];
        out.push_str(&rewrite_relative_links_segment(
            before, from_parts, to_parts, link_re,
        ));
        let after_start = &rest[tick_pos..];
        let ticks = after_start.bytes().take_while(|&b| b == b'`').count();
        let delim = &after_start[..ticks];
        let search = &after_start[ticks..];
        if let Some(close_rel) = search.find(delim) {
            let span_end = ticks + close_rel + ticks;
            out.push_str(&after_start[..span_end]);
            rest = &after_start[span_end..];
        } else {
            out.push_str(after_start);
            return out;
        }
    }
    out.push_str(&rewrite_relative_links_segment(
        rest, from_parts, to_parts, link_re,
    ));
    out
}

fn rewrite_relative_links(body: &str, from_card: &str, to_card: &str) -> String {
    let from_dir = Path::new(from_card)
        .parent()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    let to_dir = Path::new(to_card)
        .parent()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    if from_dir == to_dir {
        return body.to_string();
    }
    let from_parts: Vec<&str> = from_dir.split('/').filter(|s| !s.is_empty()).collect();
    let to_parts: Vec<String> = to_dir
        .split('/')
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    let link_re = Regex::new(r"\]\(([^)\s]+)(\s[^)]*)?\)").expect("static regex");
    let mut out_lines: Vec<String> = Vec::new();
    let mut fence: Option<(char, usize)> = None;
    for line in body.lines() {
        let trimmed = line.trim_start();
        if let Some((ch, len)) = fence {
            out_lines.push(line.to_string());
            let count = trimmed.chars().take_while(|&c| c == ch).count();
            if count >= len && trimmed[count..].trim().is_empty() {
                fence = None;
            }
            continue;
        }
        let first = trimmed.chars().next();
        if matches!(first, Some('`') | Some('~')) {
            let ch = first.unwrap();
            let count = trimmed.chars().take_while(|&c| c == ch).count();
            if count >= 3 {
                fence = Some((ch, count));
                out_lines.push(line.to_string());
                continue;
            }
        }
        out_lines.push(rewrite_relative_links_outside_inline_code(
            line,
            &from_parts,
            &to_parts,
            &link_re,
        ));
    }
    out_lines.join("\n")
}

#[allow(clippy::too_many_arguments)]
fn compose_v1(
    target: &Path,
    care: &MemoryCareConfig,
    finding: &Map<String, Value>,
    binding: &Value,
    survivor: &str,
    relation: &str,
    reason: &str,
    proposal_id: &str,
) -> Result<Map<String, Value>, ProposalError> {
    let refs = finding
        .get("evidence_references")
        .and_then(Value::as_array)
        .ok_or_else(|| ProposalError::input("finding missing evidence_references"))?;
    let mut pair: Vec<String> = refs
        .iter()
        .filter_map(Value::as_str)
        .map(ToString::to_string)
        .collect();
    pair.sort();
    if pair.len() != 2 || !pair.iter().any(|p| p == survivor) {
        return Err(ProposalError::input(
            "survivor must be one of the two finding cards",
        ));
    }
    let other = pair
        .iter()
        .find(|p| p.as_str() != survivor)
        .cloned()
        .ok_or_else(|| ProposalError::input("missing secondary card"))?;

    let discovered = card_paths(target, care);
    if discovered.len() > MAX_FILES {
        return Err(ProposalError::input("canonical corpus file limit exceeded"));
    }
    let allowed: BTreeSet<String> = discovered.into_iter().map(|(_, rel)| rel).collect();
    if !allowed.contains(survivor) || !allowed.contains(&other) {
        return Err(ProposalError::input(
            "source is outside canonical card allowlist",
        ));
    }
    refuse_read_only(care, &[survivor.to_string(), other.clone()])?;

    let surv_text = read_text_bounded(target, survivor, MAX_CARD_BYTES, false)?
        .ok_or_else(|| ProposalError::input("missing survivor card"))?;
    let other_text = read_text_bounded(target, &other, MAX_CARD_BYTES, false)?
        .ok_or_else(|| ProposalError::input("missing secondary card"))?;
    check_clean(&surv_text)?;
    check_clean(&other_text)?;

    // Single configured card-root check.
    let mut shared_root: Option<String> = None;
    for path in [survivor, other.as_str()] {
        let matching_roots: Vec<String> = care
            .card_roots
            .iter()
            .filter(|root| target.join(path).starts_with(target.join(root)))
            .map(|r| r.trim_end_matches('/').to_string())
            .collect();
        if matching_roots.len() != 1 {
            return Err(ProposalError::input(
                "sources must share exactly one configured card root",
            ));
        }
        if let Some(ref prev) = shared_root {
            if prev != &matching_roots[0] {
                return Err(ProposalError::input(
                    "sources must share exactly one configured card root",
                ));
            }
        } else {
            shared_root = Some(matching_roots[0].clone());
        }
    }

    let classification = finding
        .get("classification")
        .and_then(Value::as_str)
        .unwrap_or("contradictory")
        .to_string();
    if relation == "merge" && classification == "opposite_polarity" {
        return Err(ProposalError::input(
            "opposite_polarity cards cannot be merged; use supersede",
        ));
    }

    let surv_meta = parse_card_meta(&surv_text)?;
    let other_meta = parse_card_meta(&other_text)?;
    let surv_id = card_identity(&surv_meta, survivor);
    let other_id = card_identity(&other_meta, &other);
    if surv_id.card_id == other_id.card_id {
        return Err(ProposalError::input(
            "identity collision between survivor and secondary card",
        ));
    }

    let mut aliases: BTreeSet<String> = surv_id.aliases.iter().cloned().collect();
    aliases.insert(other_id.card_id.clone());
    for a in &other_id.aliases {
        aliases.insert(a.clone());
    }
    aliases.remove(&surv_id.card_id);

    let mut surv_updates = BTreeMap::new();
    if crate::identity::valid_card_id(&surv_id.card_id).is_some() {
        surv_updates.insert("id".to_string(), json!(surv_id.card_id));
    }
    if !aliases.is_empty() {
        let alias_vec: Vec<String> = aliases.iter().cloned().collect();
        surv_updates.insert("aliases".to_string(), json!(alias_vec));
    }
    if relation == "merge" {
        surv_updates.insert("merged_from".to_string(), json!(other_id.card_id));
    } else {
        surv_updates.insert("supersedes".to_string(), json!(other_id.card_id));
    }
    surv_updates.insert("memory_proposal".to_string(), json!(proposal_id));
    surv_updates.insert(
        "memory_proposal_sources".to_string(),
        json!([survivor, other]),
    );
    if relation == "merge" {
        let mut refs: BTreeSet<String> = BTreeSet::new();
        for meta in [&surv_meta, &other_meta] {
            for key in ["evidence", "evidence_references", "source_evidence"] {
                match meta.get(key) {
                    Some(crate::frontmatter::Value::Lit(crate::frontmatter::Lit::Str(ps)))
                        if !ps.text.trim().is_empty() =>
                    {
                        refs.insert(ps.text.trim().to_string());
                    }
                    Some(crate::frontmatter::Value::Lit(crate::frontmatter::Lit::List(arr))) => {
                        for item in arr {
                            if let crate::frontmatter::Lit::Str(ps) = item {
                                if !ps.text.trim().is_empty() {
                                    refs.insert(ps.text.trim().to_string());
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        if !refs.is_empty() {
            surv_updates.insert(
                "evidence".to_string(),
                json!(refs.into_iter().collect::<Vec<_>>()),
            );
        }
    }
    let mut surv_after = if surv_updates.is_empty() {
        surv_text.clone()
    } else {
        update_metadata(&surv_text, &surv_updates)
    };
    if relation == "merge" {
        let loser_body = crate::proposals::ops::claim_body(&other_text);
        let loser_trimmed = loser_body.trim();
        if !loser_trimmed.is_empty() && !surv_after.contains(loser_trimmed) {
            if surv_meta.get("provenance").is_some() || surv_meta.get("metadata").is_some() {
                return Err(ProposalError::input(
                    "merging distinct body into provenance-enveloped card requires supersede",
                ));
            }
            let rewritten_body = rewrite_relative_links(loser_trimmed, &other, survivor);
            if !surv_after.ends_with('\n') {
                surv_after.push('\n');
            }
            surv_after.push_str(&format!("\n## Merged from {other}\n\n{rewritten_body}\n"));
        }
    }

    // Match Python memory_proposals.py:707: delete the losing card on merge/supersede,
    // after verifying no non-index card links directly to the losing card.
    let other_parts: Vec<String> = other.split('/').map(ToString::to_string).collect();
    let surv_parts: Vec<String> = survivor.split('/').map(ToString::to_string).collect();
    let link_re = Regex::new(r"\]\(([^)#\s]+)(#[^)\s]*)?(\s[^)]*)?\)").expect("static regex");
    let wiki_re = Regex::new(r"\[\[([^\]|#]+)(#[^\]|]*)?(?:\|[^\]]*)?\]\]").expect("static regex");
    let index_set: BTreeSet<&str> = care.index_paths.iter().map(String::as_str).collect();
    let other_stem = Path::new(&other)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let survivor_aliases_active = crate::identity::valid_card_id(&surv_id.card_id).is_some();
    for (_card_abs, card_rel) in crate::care::scan::card_paths(target, care) {
        if card_rel == survivor || card_rel == other || index_set.contains(card_rel.as_str()) {
            continue;
        }
        let card_text = match read_text_bounded(target, &card_rel, MAX_CARD_BYTES, true) {
            Ok(Some(text)) => text,
            Ok(None) => continue,
            Err(err) => {
                return Err(ProposalError::input(format!(
                    "cannot inspect inbound links in {card_rel}: {}",
                    err.message
                )));
            }
        };
        let card_dir = Path::new(&card_rel)
            .parent()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        let card_parts: Vec<String> = card_dir
            .split('/')
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        let rel_to_other = posix_relpath(&card_parts, &other_parts);
        let mut prose = String::with_capacity(card_text.len());
        let mut in_fence: Option<(char, usize)> = None;
        for line in card_text.lines() {
            let trimmed = line.trim_start();
            if let Some((ch, len)) = in_fence {
                let count = trimmed.chars().take_while(|&c| c == ch).count();
                if count >= len && trimmed[count..].trim().is_empty() {
                    in_fence = None;
                }
                continue;
            }
            if let Some(first) = trimmed.chars().next().filter(|&c| c == '`' || c == '~') {
                let count = trimmed.chars().take_while(|&c| c == first).count();
                if count >= 3 {
                    in_fence = Some((first, count));
                    continue;
                }
            }
            // Strip inline backtick code spans before scanning for links.
            let bytes = line.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'`' {
                    let start = i;
                    while i < bytes.len() && bytes[i] == b'`' {
                        i += 1;
                    }
                    let tick_len = i - start;
                    let mut j = i;
                    let mut closed = false;
                    while j < bytes.len() {
                        if bytes[j] == b'`' {
                            let c_start = j;
                            while j < bytes.len() && bytes[j] == b'`' {
                                j += 1;
                            }
                            if j - c_start == tick_len {
                                i = j;
                                closed = true;
                                break;
                            }
                        } else {
                            j += 1;
                        }
                    }
                    if !closed {
                        prose.push_str(&line[start..i]);
                    }
                } else {
                    let next = line[i..].find('`').map(|p| i + p).unwrap_or(bytes.len());
                    prose.push_str(&line[i..next]);
                    i = next;
                }
            }
            prose.push('\n');
        }
        let has_md_link = link_re.captures_iter(&prose).any(|caps| {
            let dest = caps[1].trim_matches(|c| c == '<' || c == '>');
            dest == rel_to_other || dest == other
        });
        // Stem-only wiki links ([[stem]]) keep resolving only when the survivor has a
        // valid explicit id (so identity.rs loads its inherited aliases), the stem is
        // actually in the survivor's inherited aliases, and no heading fragment is
        // dropped by supersede.
        let stem_in_aliases = !other_stem.is_empty() && aliases.contains(other_stem);
        let has_wiki_link = wiki_re.captures_iter(&prose).any(|caps| {
            let target_ref = caps[1].trim();
            let has_fragment = caps.get(2).is_some();
            if target_ref == other || target_ref == rel_to_other {
                return true;
            }
            if !other_stem.is_empty() && target_ref == other_stem {
                return !survivor_aliases_active
                    || !stem_in_aliases
                    || (relation == "supersede" && has_fragment);
            }
            false
        });
        if has_md_link || has_wiki_link {
            return Err(ProposalError::input(format!(
                "non-index card {card_rel} links to losing card {other}; update inbound links first"
            )));
        }
    }

    let mut mutations = Vec::new();
    if surv_after != surv_text {
        mutations.push(make_change(
            target,
            survivor,
            Some(&surv_text),
            Some(&surv_after),
        ));
    }
    mutations.push(make_change(target, &other, Some(&other_text), None));
    let mut index_fences = Map::new();
    for idx_rel in &care.index_paths {
        if is_read_only(care, idx_rel) {
            continue;
        }
        if let Ok(Some(idx_text)) = read_text_bounded(target, idx_rel, MAX_CARD_BYTES, true) {
            index_fences.insert(idx_rel.clone(), json!(sha256_hex(idx_text.as_bytes())));
            let idx_dir = Path::new(idx_rel)
                .parent()
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            let idx_parts: Vec<String> = idx_dir
                .split('/')
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
            let rel_other = posix_relpath(&idx_parts, &other_parts);
            let rel_surv = posix_relpath(&idx_parts, &surv_parts);
            let mut rewritten = String::with_capacity(idx_text.len());
            let mut in_fence: Option<(char, usize)> = None;
            let rewrite_segment = |seg: &str| -> String {
                link_re
                    .replace_all(seg, |caps: &regex::Captures<'_>| {
                        let raw_dest = &caps[1];
                        let wrapped = raw_dest.starts_with('<') && raw_dest.ends_with('>');
                        let dest = raw_dest.trim_matches(|c| c == '<' || c == '>');
                        let frag = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                        let suffix = caps.get(3).map(|m| m.as_str()).unwrap_or("");
                        if dest == rel_other || dest == other {
                            if wrapped {
                                format!("](<{rel_surv}>{frag}{suffix})")
                            } else {
                                format!("]({rel_surv}{frag}{suffix})")
                            }
                        } else {
                            caps[0].to_string()
                        }
                    })
                    .into_owned()
            };
            for line in idx_text.split_inclusive('\n') {
                let (body, nl) = match line.strip_suffix('\n') {
                    Some(b) => (b, "\n"),
                    None => (line, ""),
                };
                let trimmed = body.trim_start();
                if let Some((ch, len)) = in_fence {
                    let count = trimmed.chars().take_while(|&c| c == ch).count();
                    if count >= len && trimmed[count..].trim().is_empty() {
                        in_fence = None;
                    }
                    rewritten.push_str(line);
                    continue;
                }
                if let Some(first) = trimmed.chars().next().filter(|&c| c == '`' || c == '~') {
                    let count = trimmed.chars().take_while(|&c| c == first).count();
                    if count >= 3 {
                        in_fence = Some((first, count));
                        rewritten.push_str(line);
                        continue;
                    }
                }
                let bytes = body.as_bytes();
                let mut i = 0;
                while i < bytes.len() {
                    if bytes[i] == b'`' {
                        let start = i;
                        while i < bytes.len() && bytes[i] == b'`' {
                            i += 1;
                        }
                        let tick_len = i - start;
                        let mut j = i;
                        let mut closed = false;
                        while j < bytes.len() {
                            if bytes[j] == b'`' {
                                let c_start = j;
                                while j < bytes.len() && bytes[j] == b'`' {
                                    j += 1;
                                }
                                if j - c_start == tick_len {
                                    rewritten.push_str(&body[start..j]);
                                    i = j;
                                    closed = true;
                                    break;
                                }
                            } else {
                                j += 1;
                            }
                        }
                        if !closed {
                            rewritten.push_str(&body[start..i]);
                        }
                    } else {
                        let next = body[i..].find('`').map(|p| i + p).unwrap_or(bytes.len());
                        rewritten.push_str(&rewrite_segment(&body[i..next]));
                        i = next;
                    }
                }
                rewritten.push_str(nl);
            }
            if rewritten != idx_text {
                mutations.push(make_change(
                    target,
                    idx_rel,
                    Some(&idx_text),
                    Some(&rewritten),
                ));
            }
        }
    }

    let surv_sha = sha256_hex(surv_text.as_bytes());
    let other_sha = sha256_hex(other_text.as_bytes());
    let sources = json!([
        {
            "path": survivor,
            "text": surv_text,
            "sha256": surv_sha,
            "id": surv_id.card_id,
        },
        {
            "path": other,
            "text": other_text,
            "sha256": other_sha,
            "id": other_id.card_id,
        },
    ]);

    let finding_val = Value::Object(finding.clone());
    let mut proposal = Map::new();
    proposal.insert("schema".to_string(), json!(SCHEMA_V1));
    proposal.insert("revision".to_string(), json!(1));
    proposal.insert("id".to_string(), json!(proposal_id));
    proposal.insert(
        "issue_id".to_string(),
        finding.get("id").cloned().unwrap_or(Value::Null),
    );
    proposal.insert("classification".to_string(), json!(classification));
    proposal.insert("citations".to_string(), json!([]));
    proposal.insert("index_fences".to_string(), Value::Object(index_fences));
    proposal.insert("handoff_path".to_string(), Value::Null);
    proposal.insert("finding".to_string(), finding_val.clone());
    proposal.insert(
        "finding_digest".to_string(),
        json!(sha256_hex(&canonical_json_bytes(&finding_val))),
    );
    proposal.insert("binding".to_string(), binding.clone());
    proposal.insert(
        "scope".to_string(),
        binding
            .get("available_scope")
            .cloned()
            .unwrap_or_else(|| json!({})),
    );
    proposal.insert("reason".to_string(), json!(reason));
    proposal.insert("survivor".to_string(), json!(survivor));
    proposal.insert("relation".to_string(), json!(relation));
    proposal.insert("sources".to_string(), sources);
    proposal.insert(
        "alias_migration".to_string(),
        json!(aliases.into_iter().collect::<Vec<_>>()),
    );
    proposal.insert(
        "relationship".to_string(),
        json!({
            "relation": relation,
            "survivor": survivor,
            "other": other,
            "source_revision": other_sha,
            "replacement_revision": sha256_hex(surv_after.as_bytes()),
        }),
    );
    proposal.insert("mutations".to_string(), Value::Array(mutations));
    Ok(proposal)
}

fn read_evidence_ref_bytes(target: &Path, r: &str) -> Result<Option<Vec<u8>>, ProposalError> {
    if let (true, bundle_opt) = crate::reflect::candidates::evidence_bundle_path(r) {
        let Some(bundle_path) = bundle_opt else {
            return Ok(None);
        };
        return crate::reflect::io::read_bytes(&bundle_path, MAX_CARD_BYTES, true, false)
            .map_err(|_| ProposalError::input("op evidence does not resolve"));
    }
    if !r.starts_with("receipt:") {
        if let Ok(rel) = check_relative(r) {
            if let Some(bytes) = read_bounded(target, &rel, MAX_CARD_BYTES, true)? {
                return Ok(Some(bytes));
            }
        }
    }
    let trimmed = r
        .strip_prefix("receipt:")
        .unwrap_or(r)
        .split('#')
        .next()
        .unwrap_or("");
    let rel = check_relative(trimmed)
        .map_err(|_| ProposalError::input("op evidence does not resolve"))?;
    read_bounded(target, &rel, MAX_CARD_BYTES, true)
}

fn resolve_v2_evidence(
    target: &Path,
    ops: &[Map<String, Value>],
    source_texts: &BTreeMap<String, String>,
) -> Result<(BTreeMap<String, String>, BTreeSet<String>), ProposalError> {
    let mut explicit_refs: BTreeSet<String> = BTreeSet::new();
    for op in ops {
        if let Some(arr) = op.get("evidence_ids").and_then(Value::as_array) {
            if arr.len() > MAX_LIST {
                return Err(ProposalError::input("op evidence count exceeded"));
            }
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Err(ProposalError::input("op evidence does not resolve"));
                };
                if s.len() > 1024 {
                    return Err(ProposalError::input("op evidence does not resolve"));
                }
                explicit_refs.insert(s.to_string());
            }
        }
    }
    if explicit_refs.len() > MAX_LIST {
        return Err(ProposalError::input("op evidence count exceeded"));
    }
    let mut digests = BTreeMap::new();
    let mut resolved = BTreeSet::new();
    for r in &explicit_refs {
        let bytes = read_evidence_ref_bytes(target, r)?
            .ok_or_else(|| ProposalError::input("op evidence does not resolve"))?;
        let s = std::str::from_utf8(&bytes)
            .map_err(|_| ProposalError::input("op evidence is not valid UTF-8"))?;
        check_clean(s)?;
        digests.insert(r.clone(), sha256_hex(&bytes));
        resolved.insert(r.clone());
    }
    // Also fingerprint existing relative evidence refs cited by addressed source cards.
    for text in source_texts.values() {
        if let Ok(meta) = parse_card_meta(text) {
            for key in ["evidence", "evidence_references", "source_evidence"] {
                let mut items: Vec<String> = Vec::new();
                match meta.get(key) {
                    Some(crate::frontmatter::Value::Lit(crate::frontmatter::Lit::Str(ps)))
                        if !ps.text.trim().is_empty() =>
                    {
                        items.push(ps.text.trim().to_string());
                    }
                    Some(crate::frontmatter::Value::Lit(crate::frontmatter::Lit::List(arr))) => {
                        for item in arr {
                            if let crate::frontmatter::Lit::Str(ps) = item {
                                if !ps.text.trim().is_empty() {
                                    items.push(ps.text.trim().to_string());
                                }
                            }
                        }
                    }
                    _ => {}
                }
                for r in items {
                    if digests.contains_key(&r) {
                        continue;
                    }
                    if let Ok(Some(bytes)) = read_evidence_ref_bytes(target, &r) {
                        if let Ok(s) = std::str::from_utf8(&bytes) {
                            if check_clean(s).is_ok() {
                                digests.insert(r.clone(), sha256_hex(&bytes));
                                resolved.insert(r);
                            }
                        }
                    }
                }
            }
        }
    }
    Ok((digests, resolved))
}

#[allow(clippy::too_many_arguments)]
fn compose_v2(
    target: &Path,
    care: &MemoryCareConfig,
    binding: &Value,
    source_paths: &[String],
    ops_list: &[Map<String, Value>],
    anchor_blocks: bool,
    reason: &str,
    proposal_id: &str,
) -> Result<Map<String, Value>, ProposalError> {
    if ops_list.len() > MAX_LIST {
        return Err(ProposalError::input("typed op count limit exceeded"));
    }
    let unique: BTreeSet<String> = source_paths.iter().cloned().collect();
    if source_paths.is_empty()
        || source_paths.len() > MAX_SOURCES
        || unique.len() != source_paths.len()
    {
        return Err(ProposalError::input(
            "consolidate requires one to eight distinct source cards",
        ));
    }
    let discovered = card_paths(target, care);
    if discovered.len() > MAX_FILES {
        return Err(ProposalError::input("canonical corpus file limit exceeded"));
    }
    let allowed: BTreeSet<String> = discovered.into_iter().map(|(_, rel)| rel).collect();

    let mut sorted_names: Vec<String> = source_paths.to_vec();
    sorted_names.sort();
    refuse_read_only(care, &sorted_names)?;

    let mut originals: BTreeMap<String, String> = BTreeMap::new();
    let mut working: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut sources_json: Vec<Value> = Vec::new();
    let mut shared_root: Option<String> = None;

    for name in &sorted_names {
        check_relative(name)?;
        if !allowed.contains(name) {
            return Err(ProposalError::input(
                "source is outside canonical card allowlist",
            ));
        }
        let matching_roots: Vec<String> = care
            .card_roots
            .iter()
            .filter(|root| target.join(name).starts_with(target.join(root)))
            .map(|r| r.trim_end_matches('/').to_string())
            .collect();
        if matching_roots.len() != 1 {
            return Err(ProposalError::input(
                "sources must share exactly one configured card root",
            ));
        }
        if let Some(ref prev) = shared_root {
            if prev != &matching_roots[0] {
                return Err(ProposalError::input(
                    "sources must share exactly one configured card root",
                ));
            }
        } else {
            shared_root = Some(matching_roots[0].clone());
        }

        let text = read_text_bounded(target, name, MAX_CARD_BYTES, false)?
            .ok_or_else(|| ProposalError::input("missing source card"))?;
        check_clean(&text)?;
        let meta = parse_card_meta(&text)?;
        let _ = blocks(&text)?;
        let _ = reservations(&text)?;
        let ident = card_identity(&meta, name);
        sources_json.push(json!({
            "path": name,
            "sha256": sha256_hex(text.as_bytes()),
            "id": ident.card_id,
            "aliases": ident.aliases,
        }));
        originals.insert(name.clone(), text.clone());
        working.insert(name.clone(), Some(text));
    }

    if anchor_blocks {
        for name in &sorted_names {
            if let Some(Some(cur)) = working.get(name).cloned() {
                let anchored = anchor_card_text(&cur, name)?;
                working.insert(name.clone(), Some(anchored));
            }
        }
    }

    let (evidence_digests, resolved) = resolve_v2_evidence(target, ops_list, &originals)?;
    for op in ops_list {
        apply_v2_op(target, &mut working, op, &resolved)?;
    }
    let removed_paths: BTreeSet<String> = working
        .iter()
        .filter_map(|(k, v)| if v.is_none() { Some(k.clone()) } else { None })
        .collect();
    if !removed_paths.is_empty() {
        for fin in working.values().flatten() {
            if let Ok(meta) = parse_card_meta(fin) {
                if let Some(crate::frontmatter::Value::Lit(crate::frontmatter::Lit::Str(ps))) =
                    meta.get("superseded_by")
                {
                    if removed_paths.contains(ps.text.trim()) {
                        return Err(ProposalError::input(
                            "superseded_by cannot target a removed card",
                        ));
                    }
                }
            }
        }
    }

    // Refuse if any removed claim anchor (^c-xxxxxx) is still cited by another card or index.
    let anchor_re = Regex::new(r"\^(c-[0-9a-f]{6})\b").expect("static regex");
    let mut orig_anchors: BTreeSet<String> = BTreeSet::new();
    let mut final_anchors: BTreeSet<String> = BTreeSet::new();
    for name in &sorted_names {
        if let Some(orig) = originals.get(name) {
            for cap in anchor_re.captures_iter(orig) {
                orig_anchors.insert(cap[1].to_string());
            }
        }
        if let Some(Some(fin)) = working.get(name) {
            for cap in anchor_re.captures_iter(fin) {
                final_anchors.insert(cap[1].to_string());
            }
        }
    }
    let removed_anchors: BTreeSet<String> =
        orig_anchors.difference(&final_anchors).cloned().collect();
    if !removed_anchors.is_empty() {
        let mut docs_to_check: Vec<(String, String)> = Vec::new();
        for name in &sorted_names {
            if let Some(Some(fin)) = working.get(name) {
                docs_to_check.push((name.clone(), fin.clone()));
            }
        }
        for (_, rel) in card_paths(target, care) {
            if originals.contains_key(&rel) {
                continue;
            }
            if let Ok(Some(t)) = read_text_bounded(target, &rel, MAX_CARD_BYTES, true) {
                docs_to_check.push((rel, t));
            }
        }
        for idx_rel in &care.index_paths {
            if let Ok(Some(t)) = read_text_bounded(target, idx_rel, MAX_CARD_BYTES, true) {
                docs_to_check.push((idx_rel.clone(), t));
            }
        }
        for (doc_path, content) in &docs_to_check {
            for aid in &removed_anchors {
                if content.contains(&format!("#^{aid}")) || content.contains(&format!("^{aid}")) {
                    return Err(ProposalError::input(format!(
                        "removed claim anchor ^{aid} is still cited in {doc_path}"
                    )));
                }
            }
        }
    }

    let mut mutations = Vec::new();
    for name in &sorted_names {
        let before = originals.get(name).map(String::as_str);
        let after = working.get(name).and_then(|o| o.as_deref());
        if before != after {
            mutations.push(make_change(target, name, before, after));
        }
    }
    if mutations.is_empty() {
        return Err(ProposalError::input("proposal produces no changes"));
    }

    let mut proposal = Map::new();
    proposal.insert("schema".to_string(), json!(SCHEMA_V2));
    proposal.insert("revision".to_string(), json!(1));
    proposal.insert("id".to_string(), json!(proposal_id));
    proposal.insert("binding".to_string(), binding.clone());
    proposal.insert(
        "scope".to_string(),
        binding
            .get("available_scope")
            .cloned()
            .unwrap_or_else(|| json!({})),
    );
    proposal.insert("reason".to_string(), json!(reason));
    proposal.insert("relation".to_string(), json!("consolidate"));
    proposal.insert("anchor_blocks".to_string(), json!(anchor_blocks));
    proposal.insert("sources".to_string(), Value::Array(sources_json));
    proposal.insert(
        "ops".to_string(),
        Value::Array(ops_list.iter().cloned().map(Value::Object).collect()),
    );
    proposal.insert("evidence_digests".to_string(), json!(evidence_digests));
    proposal.insert(
        "relationship".to_string(),
        json!({
            "relation": "consolidate",
            "sources": sorted_names,
        }),
    );
    proposal.insert("mutations".to_string(), Value::Array(mutations));
    Ok(proposal)
}

fn compose_preference(
    target: &Path,
    handoff_text: &str,
    proposal_id: &str,
    created_at: &str,
    reason: &str,
) -> Result<Map<String, Value>, ProposalError> {
    check_clean(handoff_text)?;
    let sections = parse_handoff_sections(handoff_text);
    const KNOWN_SECTIONS: &[&str] = &[
        "type",
        "title",
        "summary",
        "durable facts",
        "evidence",
        "recommended memory action",
        "target card",
        "expected target sha256",
        "suggested card content",
        "target document",
        "suggested document content",
        "superseded preference",
    ];
    if sections
        .keys()
        .any(|k| !KNOWN_SECTIONS.contains(&k.as_str()))
    {
        return Err(ProposalError::input(
            "preference handoff contains unknown sections",
        ));
    }
    let kind = sections
        .get("type")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let action = sections
        .get("recommended memory action")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let target_doc = sections
        .get("target document")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if kind != "preference" || action != "no-card" || target_doc != "USER.md" {
        return Err(ProposalError::input(
            "preference replacement requires type preference, action no-card and USER.md",
        ));
    }
    let old = sections
        .get("superseded preference")
        .cloned()
        .unwrap_or_default();
    let new = sections
        .get("suggested document content")
        .cloned()
        .unwrap_or_default();
    for line in [&old, &new] {
        if line.trim().is_empty() || line.lines().count() != 1 || line.trim_start().starts_with('#')
        {
            return Err(ProposalError::input(
                "old and new preferences must each be one nonempty non-heading line",
            ));
        }
        check_clean(line)?;
    }
    if old == new {
        return Err(ProposalError::input(
            "old and new preferences are identical",
        ));
    }

    let (care, binding) = load_configuration(target, false)?;
    outside_roots(&target.join(STATE_REL), target, &care)?;
    let before = read_text_bounded(target, "USER.md", MAX_CARD_BYTES, true)?.ok_or_else(|| {
        ProposalError::input("preference target line no longer exists in USER.md, nothing changed")
    })?;
    let mut lines: Vec<String> = Vec::new();
    let mut start = 0;
    for (idx, b) in before.bytes().enumerate() {
        if b == b'\n' {
            lines.push(before[start..=idx].to_string());
            start = idx + 1;
        }
    }
    if start < before.len() {
        lines.push(before[start..].to_string());
    }
    let matches: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.trim_end_matches(['\r', '\n']) == old.as_str())
        .map(|(i, _)| i)
        .collect();
    if matches.is_empty() {
        return Err(ProposalError::input(
            "preference target line no longer exists in USER.md, nothing changed",
        ));
    }
    if matches.len() != 1 {
        return Err(ProposalError::input(
            "preference target line is ambiguous in USER.md, nothing changed",
        ));
    }
    let idx = matches[0];
    let ending = lines[idx][old.len()..].to_string();
    lines[idx] = format!("{new}{ending}");
    let after = lines.concat();
    let budget = before.len().max(4000);
    if after.len() > budget {
        return Err(ProposalError::input(
            "replacement would exceed the USER.md bootstrap budget",
        ));
    }

    let history_path = format!("{STATE_REL}/{proposal_id}/history.md");
    let history = format!("# Preference history\n\n## {created_at}\n\n{old}\n");
    let mut user_change = make_change(target, "USER.md", Some(&before), Some(&after));
    let mut hist_change = make_change(target, &history_path, None, Some(&history));
    if let Some(obj) = hist_change.as_object_mut() {
        obj.insert("after_mode".to_string(), json!(0o600));
    }
    if let Some(obj) = user_change.as_object_mut() {
        if obj.get("before_mode").is_none() || obj.get("before_mode") == Some(&Value::Null) {
            obj.insert("after_mode".to_string(), json!(0o600));
        }
    }
    refuse_read_only(&care, &["USER.md".to_string(), history_path.clone()])?;

    let mut proposal = Map::new();
    proposal.insert("schema".to_string(), json!(SCHEMA_PREF));
    proposal.insert("revision".to_string(), json!(1));
    proposal.insert("id".to_string(), json!(proposal_id));
    proposal.insert("binding".to_string(), binding.clone());
    proposal.insert(
        "scope".to_string(),
        binding
            .get("available_scope")
            .cloned()
            .unwrap_or_else(|| json!({})),
    );
    proposal.insert("reason".to_string(), json!(reason));
    proposal.insert("created_at".to_string(), json!(created_at));
    proposal.insert("relation".to_string(), json!("replace-preference"));
    proposal.insert(
        "preference_diff".to_string(),
        json!({ "old": old, "new": new }),
    );
    proposal.insert("history_path".to_string(), json!(history_path));
    proposal.insert(
        "sources".to_string(),
        json!([{
            "path": "USER.md",
            "text": before,
            "sha256": sha256_hex(before.as_bytes()),
        }]),
    );
    proposal.insert("handoff_text".to_string(), json!(handoff_text));
    proposal.insert("mutations".to_string(), json!([user_change, hist_change]));
    proposal.insert(
        "relationship".to_string(),
        json!({
            "relation": "replace-preference",
            "history_path": history_path,
        }),
    );
    Ok(proposal)
}

fn load_proposal(
    target: &Path,
    proposal_id: &str,
    expected_digest: Option<&str>,
) -> Result<Map<String, Value>, ProposalError> {
    validate_proposal_id(proposal_id)?;
    let rel = format!("{STATE_REL}/{proposal_id}/revision-1.json");
    let raw = read_text_bounded(target, &rel, MAX_STATE_BYTES, false)
        .map_err(|_| ProposalError::state("proposal not found"))?
        .ok_or_else(|| ProposalError::state("proposal not found"))?;
    let val: Value =
        serde_json::from_str(&raw).map_err(|_| ProposalError::state("malformed proposal JSON"))?;
    let obj = val
        .as_object()
        .cloned()
        .ok_or_else(|| ProposalError::state("malformed proposal JSON"))?;
    let schema = obj.get("schema").and_then(Value::as_str).unwrap_or("");
    if !matches!(schema, SCHEMA_V1 | SCHEMA_V2 | SCHEMA_PREF) {
        return Err(ProposalError::state("unsupported proposal schema"));
    }
    if obj.get("revision").and_then(Value::as_i64) != Some(1) {
        return Err(ProposalError::state("unsupported proposal revision"));
    }
    if obj.get("id").and_then(Value::as_str) != Some(proposal_id) {
        return Err(ProposalError::state("proposal ID mismatch"));
    }
    if schema == SCHEMA_V1 {
        let Some(sources) = obj.get("sources").and_then(Value::as_array) else {
            return Err(ProposalError::state("v1 proposal missing sources"));
        };
        if sources.is_empty() {
            return Err(ProposalError::state("v1 proposal has empty sources"));
        }
        for s in sources {
            let Some(text) = s.get("text").and_then(Value::as_str) else {
                return Err(ProposalError::state("v1 proposal source missing text"));
            };
            let Some(expected_sha) = s.get("sha256").and_then(Value::as_str) else {
                return Err(ProposalError::state("v1 proposal source missing sha256"));
            };
            if sha256_hex(text.as_bytes()) != expected_sha {
                return Err(ProposalError::state("proposal source digest mismatch"));
            }
        }
    } else if let Some(sources) = obj.get("sources").and_then(Value::as_array) {
        for s in sources {
            if let Some(text) = s.get("text").and_then(Value::as_str) {
                let Some(expected_sha) = s.get("sha256").and_then(Value::as_str) else {
                    return Err(ProposalError::state("proposal source missing sha256"));
                };
                if sha256_hex(text.as_bytes()) != expected_sha {
                    return Err(ProposalError::state("proposal source digest mismatch"));
                }
            }
        }
    }
    let stored_digest = obj
        .get("digest")
        .and_then(Value::as_str)
        .ok_or_else(|| ProposalError::state("proposal missing digest"))?;
    validate_digest(stored_digest).map_err(|e| e.with_exit(1))?;
    let mut without_digest = obj.clone();
    without_digest.remove("digest");
    let recomputed = sha256_hex(&canonical_json_bytes(&Value::Object(without_digest)));
    if recomputed != stored_digest {
        return Err(ProposalError::state("proposal digest verification failed"));
    }
    if let Some(exp) = expected_digest {
        if exp != stored_digest {
            return Err(ProposalError::state("proposal digest mismatch"));
        }
    }
    Ok(obj)
}

fn validate_owner(target: &Path, proposal: &Map<String, Value>) -> Result<(), ProposalError> {
    let schema = proposal.get("schema").and_then(Value::as_str).unwrap_or("");
    let require_roots = schema != SCHEMA_PREF;
    let (_care, current_binding) =
        load_configuration(target, require_roots).map_err(|e| e.with_exit(1))?;
    let expected_owner = proposal
        .get("binding")
        .and_then(|b| b.get("owner"))
        .and_then(Value::as_str);
    let actual_owner = current_binding.get("owner").and_then(Value::as_str);
    let expected_fp = proposal
        .get("binding")
        .and_then(|b| b.get("workspace_fingerprint"))
        .and_then(Value::as_str);
    let actual_fp = current_binding
        .get("workspace_fingerprint")
        .and_then(Value::as_str);
    if expected_owner != actual_owner || expected_fp != actual_fp {
        return Err(ProposalError::state(
            "proposal workspace or owner binding mismatch",
        ));
    }
    Ok(())
}

fn validate_live(target: &Path, proposal: &Map<String, Value>) -> Result<(), ProposalError> {
    let schema = proposal.get("schema").and_then(Value::as_str).unwrap_or("");
    let require_roots = schema != SCHEMA_PREF;
    let (_care, current_binding) =
        load_configuration(target, require_roots).map_err(|e| e.with_exit(1))?;
    if proposal.get("binding") != Some(&current_binding) {
        return Err(ProposalError::state(
            "workspace configuration or binding changed",
        ));
    }
    let mutations = proposal
        .get("mutations")
        .and_then(Value::as_array)
        .ok_or_else(|| ProposalError::state("proposal missing mutations"))?;
    for m in mutations {
        let m_obj = m
            .as_object()
            .ok_or_else(|| ProposalError::state("malformed mutation"))?;
        let path = m_obj
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| ProposalError::state("malformed mutation path"))?;
        check_relative(path).map_err(|e| e.with_exit(1))?;
        let raw = read_bounded(target, path, MAX_CARD_BYTES, true).map_err(|e| e.with_exit(1))?;
        let live_digest = match raw {
            Some(bytes) => sha256_hex(&bytes),
            None => "absent".to_string(),
        };
        let expected_before = m_obj
            .get("before_sha256")
            .and_then(Value::as_str)
            .unwrap_or("");
        if live_digest != expected_before {
            return Err(ProposalError::state("source or index before-state drift"));
        }
        #[cfg(unix)]
        if let Some(exp_mode) = m_obj.get("before_mode").and_then(Value::as_u64) {
            use std::os::unix::fs::PermissionsExt;
            let live_mode = fs::symlink_metadata(target.join(path))
                .ok()
                .map(|m| (m.permissions().mode() & 0o777) as u64);
            if live_mode != Some(exp_mode) {
                return Err(ProposalError::state("source or index file mode drift"));
            }
        }
    }
    if let Some(sources) = proposal.get("sources").and_then(Value::as_array) {
        for s in sources {
            let Some(s_obj) = s.as_object() else {
                continue;
            };
            let Some(path) = s_obj.get("path").and_then(Value::as_str) else {
                continue;
            };
            let Some(expected_sha) = s_obj.get("sha256").and_then(Value::as_str) else {
                continue;
            };
            check_relative(path).map_err(|e| e.with_exit(1))?;
            let raw =
                read_bounded(target, path, MAX_CARD_BYTES, true).map_err(|e| e.with_exit(1))?;
            let live_sha = match raw {
                Some(bytes) => sha256_hex(&bytes),
                None => "absent".to_string(),
            };
            if live_sha != expected_sha {
                return Err(ProposalError::state("source card changed since proposal"));
            }
        }
    }
    if let Some(ev_map) = proposal.get("evidence_digests").and_then(Value::as_object) {
        for (ev_path, expected_val) in ev_map {
            let Some(expected_sha) = expected_val.as_str() else {
                continue;
            };
            let raw = read_evidence_ref_bytes(target, ev_path).map_err(|e| e.with_exit(1))?;
            let live_sha = match raw {
                Some(bytes) => sha256_hex(&bytes),
                None => "absent".to_string(),
            };
            if live_sha != expected_sha {
                return Err(ProposalError::state(
                    "cited evidence changed since proposal",
                ));
            }
        }
    }
    if schema == SCHEMA_V1 {
        if let (Some(issue_id), Some(expected_fd)) = (
            proposal.get("issue_id").and_then(Value::as_str),
            proposal.get("finding_digest").and_then(Value::as_str),
        ) {
            let live_finding =
                load_finding(target, &_care, issue_id).map_err(|e| e.with_exit(1))?;
            let live_fd = sha256_hex(&canonical_json_bytes(&Value::Object(live_finding)));
            if live_fd != expected_fd {
                return Err(ProposalError::state("saved finding changed since proposal"));
            }
        }
    }
    if schema == SCHEMA_PREF {
        if let Some(hp) = proposal.get("history_path").and_then(Value::as_str) {
            if read_bounded(target, hp, MAX_CARD_BYTES, true)
                .map_err(|e| e.with_exit(1))?
                .is_some()
            {
                return Err(ProposalError::state(
                    "preference history already exists, nothing changed",
                ));
            }
        }
    }
    Ok(())
}

fn decision_evidence(proposal: &Map<String, Value>) -> Value {
    json!({
        "kind": "memory-proposal-decision",
        "id": proposal.get("id").cloned().unwrap_or(Value::Null),
        "revision": proposal.get("revision").cloned().unwrap_or(json!(1)),
        "digest": proposal.get("digest").cloned().unwrap_or(Value::Null),
        "owner": proposal
            .get("binding")
            .and_then(|b| b.get("owner"))
            .cloned()
            .unwrap_or(Value::Null),
        "scope": proposal.get("scope").cloned().unwrap_or(json!({})),
        "workspace_fingerprint": proposal
            .get("binding")
            .and_then(|b| b.get("workspace_fingerprint"))
            .cloned()
            .unwrap_or(Value::Null),
    })
}

fn find_decision(
    target: &Path,
    proposal: &Map<String, Value>,
    label: &str,
) -> Result<Option<Value>, ProposalError> {
    let raw = read_text_bounded(target, WORK_EVENTS_REL, MAX_STATE_BYTES, true)
        .map_err(|e| e.with_exit(1))?;
    let Some(content) = raw else {
        return Ok(None);
    };
    let expected_schema = proposal.get("schema").and_then(Value::as_str).unwrap_or("");
    let expected_cmd = if label == "edit-accepted" {
        "operator:brigade memory proposal review"
    } else {
        "operator:brigade memory proposal reject"
    };
    let expected_item_ref = format!(
        "memory-proposal:{}:1",
        proposal.get("id").and_then(Value::as_str).unwrap_or("")
    );
    let expected_digest = proposal.get("digest").and_then(Value::as_str).unwrap_or("");
    let expected_ev = decision_evidence(proposal);
    let expected_ev_map = expected_ev.as_object();

    let mut matched = None;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed)
            .map_err(|_| ProposalError::state("malformed provenance event ledger"))?;
        let Some(ev) = val.as_object() else {
            return Err(ProposalError::state("malformed provenance event ledger"));
        };
        if ev.get("schema").and_then(Value::as_str) == Some(EVENT_SCHEMA)
            && ev.get("schema_version").and_then(Value::as_i64) == Some(1)
            && ev.get("content_scope").and_then(Value::as_str) == Some(expected_schema)
            && ev.get("operator_command").and_then(Value::as_str) == Some(expected_cmd)
            && ev.get("item_ref").and_then(Value::as_str) == Some(expected_item_ref.as_str())
            && ev.get("to_label").and_then(Value::as_str) == Some(label)
            && ev.get("envelope_content_hash").and_then(Value::as_str) == Some(expected_digest)
        {
            if let (Some(actual_ev), Some(exp_map)) = (
                ev.get("evidence").and_then(Value::as_object),
                expected_ev_map,
            ) {
                let all_match = exp_map.iter().all(|(k, v)| actual_ev.get(k) == Some(v));
                let has_reason = actual_ev
                    .get("reason")
                    .and_then(Value::as_str)
                    .is_some_and(|r| check_reason(r).is_ok());
                if all_match && has_reason {
                    matched = Some(val);
                }
            }
        }
    }
    Ok(matched)
}

fn append_work_event(target: &Path, event: &Value) -> Result<(), ProposalError> {
    if has_symlink_component(target, WORK_EVENTS_REL) {
        return Err(ProposalError::state("symlink in provenance events path"));
    }
    let path = target.join(WORK_EVENTS_REL);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|_| ProposalError::state("cannot create provenance events directory"))?;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts
        .open(&path)
        .map_err(|_| ProposalError::state("cannot open provenance events ledger"))?;
    let line = format!("{}\n", pyjson::dumps(event, Style::Compact));
    file.write_all(line.as_bytes())
        .map_err(|_| ProposalError::state("cannot write provenance event"))?;
    let _ = file.sync_all();
    Ok(())
}

fn already_applied(
    target: &Path,
    proposal: &Map<String, Value>,
) -> Result<Option<Value>, ProposalError> {
    let proposal_id = proposal.get("id").and_then(Value::as_str).unwrap_or("");
    let digest = proposal.get("digest").and_then(Value::as_str).unwrap_or("");
    let receipt_rel = format!("{STATE_REL}/{proposal_id}/apply-receipt.json");
    let Some(data) =
        read_bounded(target, &receipt_rel, MAX_STATE_BYTES, true).map_err(|e| e.with_exit(1))?
    else {
        return Ok(None);
    };
    let domain: Value = serde_json::from_slice(&data)
        .map_err(|_| ProposalError::state("retained apply receipt mismatch"))?;
    let domain_obj = domain
        .as_object()
        .ok_or_else(|| ProposalError::state("retained apply receipt mismatch"))?;

    let mut expected_after = Map::new();
    if let Some(muts) = proposal.get("mutations").and_then(Value::as_array) {
        for m in muts {
            if let (Some(p), Some(a)) = (
                m.get("path").and_then(Value::as_str),
                m.get("after_sha256").cloned(),
            ) {
                expected_after.insert(p.to_string(), a);
            }
        }
    }
    if domain_obj.get("schema").and_then(Value::as_str) != Some(RECEIPT_SCHEMA)
        || domain_obj.get("proposal_digest").and_then(Value::as_str) != Some(digest)
        || domain_obj.get("relationship") != proposal.get("relationship")
        || domain_obj.get("decision") != Some(&decision_evidence(proposal))
        || domain_obj.get("after") != Some(&Value::Object(expected_after))
    {
        return Err(ProposalError::state("retained apply receipt mismatch"));
    }
    let op_id = domain_obj
        .get("operation_id")
        .and_then(Value::as_str)
        .ok_or_else(|| ProposalError::state("retained operation ID malformed"))?;
    if !OPERATION_ID_RE.is_match(op_id) {
        return Err(ProposalError::state("retained operation ID malformed"));
    }
    let kernel_dir = kernel::operation_dir(target, op_id)
        .map_err(|_| ProposalError::state("retained operation ID malformed"))?;
    let kernel_receipt_path = kernel_dir.join("receipt.json");
    let kernel_raw = fs::read(&kernel_receipt_path).map_err(|_| {
        ProposalError::state(format!(
            "apply marker without committed kernel receipt; run brigade projection recover {op_id} --target ."
        ))
    })?;
    let kernel_val: Value = serde_json::from_slice(&kernel_raw).map_err(|_| {
        ProposalError::state(format!(
            "apply marker without committed kernel receipt; run brigade projection recover {op_id} --target ."
        ))
    })?;
    if kernel_val.get("terminal_state").and_then(Value::as_str) != Some("committed")
        || kernel_val.get("operation_id").and_then(Value::as_str) != Some(op_id)
        || kernel_val.get("projector").and_then(Value::as_str) != Some("memory-proposal")
        || kernel_val.get("source_digest").and_then(Value::as_str) != Some(digest)
    {
        return Err(ProposalError::state(format!(
            "apply marker without committed kernel receipt; run brigade projection recover {op_id} --target ."
        )));
    }
    let mut expected_destinations: BTreeSet<String> = BTreeSet::new();
    if let Some(muts) = proposal.get("mutations").and_then(Value::as_array) {
        for m in muts {
            if let Some(p) = m.get("path").and_then(Value::as_str) {
                expected_destinations.insert(p.to_string());
            }
        }
    }
    expected_destinations.insert(receipt_rel.clone());
    let actual_destinations: Option<BTreeSet<String>> = kernel_val
        .get("destinations")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| {
                    v.as_str()
                        .or_else(|| v.get("display_path").and_then(Value::as_str))
                        .or_else(|| v.get("path").and_then(Value::as_str))
                        .map(ToString::to_string)
                })
                .collect()
        });
    if actual_destinations.as_ref() != Some(&expected_destinations) {
        return Err(ProposalError::state(
            "retained kernel receipt destinations mismatch",
        ));
    }
    if let Some(muts) = proposal.get("mutations").and_then(Value::as_array) {
        for m in muts {
            let p = m.get("path").and_then(Value::as_str).unwrap_or("");
            let expected_sha = m.get("after_sha256").and_then(Value::as_str).unwrap_or("");
            let live = read_bounded(target, p, MAX_CARD_BYTES, true).map_err(|e| e.with_exit(1))?;
            let actual_sha = match live {
                Some(bytes) => sha256_hex(&bytes),
                None => "absent".to_string(),
            };
            if actual_sha != expected_sha {
                return Err(ProposalError::state(
                    "committed after-state drift; a separate reviewed edit is required",
                ));
            }
            #[cfg(unix)]
            if let Some(exp_mode) = m.get("after_mode").and_then(Value::as_u64) {
                if expected_sha != "absent" {
                    use std::os::unix::fs::PermissionsExt;
                    let live_mode = fs::symlink_metadata(target.join(p))
                        .ok()
                        .map(|md| (md.permissions().mode() & 0o777) as u64);
                    if live_mode != Some(exp_mode) {
                        return Err(ProposalError::state(
                            "committed after-state file mode drift",
                        ));
                    }
                }
            }
        }
    }
    Ok(Some(json!({
        "status": "already-applied",
        "id": proposal_id,
        "digest": digest,
        "operation_id": op_id,
    })))
}

fn format_proposal_output(payload: &Value, json_output: bool) -> String {
    let mut out = String::new();
    if !json_output {
        if let Some(diff) = payload.get("preference_diff").and_then(Value::as_object) {
            let old = diff
                .get("old")
                .and_then(Value::as_str)
                .unwrap_or("")
                .replace('|', r"\|");
            let new = diff
                .get("new")
                .and_then(Value::as_str)
                .unwrap_or("")
                .replace('|', r"\|");
            out.push_str(&format!(
                "| Old preference | New preference |\n| --- | --- |\n| {old} | {new} |\n\n"
            ));
        }
    }
    out.push_str(&pyjson::dumps(payload, Style::Indent2));
    out.push('\n');
    out
}

fn format_error_result(err: ProposalError, json_output: bool) -> ProposalCommandResult {
    if json_output {
        let payload = json!({
            "status": "refused",
            "error": err.message,
        });
        ProposalCommandResult {
            exit_code: err.exit_code,
            stdout: format!("{}\n", pyjson::dumps(&payload, Style::Compact)),
            stderr: String::new(),
        }
    } else {
        ProposalCommandResult {
            exit_code: err.exit_code,
            stdout: String::new(),
            stderr: format!("error: {}\n", err.message),
        }
    }
}

pub fn create_command(opts: &CreateOptions) -> ProposalCommandResult {
    if opts.relation != "consolidate"
        && (!opts.source_paths.is_empty() || opts.ops_file.is_some() || opts.anchor_blocks)
    {
        return ProposalCommandResult {
            exit_code: 2,
            stdout: String::new(),
            stderr: "error: typed operations require --relation consolidate\n".to_string(),
        };
    }

    let ops_list: Vec<Map<String, Value>> = if opts.relation == "consolidate" {
        if let Some(ref ops_path) = opts.ops_file {
            let raw_res: Result<String, ()> = (|| {
                let meta = fs::symlink_metadata(ops_path).map_err(|_| ())?;
                if meta.file_type().is_symlink()
                    || !meta.file_type().is_file()
                    || meta.len() > MAX_STATE_BYTES as u64
                {
                    return Err(());
                }
                let bytes = fs::read(ops_path).map_err(|_| ())?;
                if bytes.len() > MAX_STATE_BYTES {
                    return Err(());
                }
                String::from_utf8(bytes).map_err(|_| ())
            })();
            match raw_res {
                Ok(raw) => match serde_json::from_str::<Value>(&raw) {
                    Ok(Value::Array(arr)) => {
                        let mut parsed = Vec::with_capacity(arr.len());
                        for item in arr {
                            let Some(obj) = item.as_object() else {
                                return ProposalCommandResult {
                                    exit_code: 2,
                                    stdout: String::new(),
                                    stderr: "error: invalid or unreadable ops file\n".to_string(),
                                };
                            };
                            parsed.push(obj.clone());
                        }
                        parsed
                    }
                    _ => {
                        return ProposalCommandResult {
                            exit_code: 2,
                            stdout: String::new(),
                            stderr: "error: invalid or unreadable ops file\n".to_string(),
                        };
                    }
                },
                Err(_) => {
                    return ProposalCommandResult {
                        exit_code: 2,
                        stdout: String::new(),
                        stderr: "error: invalid or unreadable ops file\n".to_string(),
                    };
                }
            }
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    let result: Result<Value, ProposalError> = (|| {
        let target = resolve_target(&opts.target)?;
        let reason = check_reason(&opts.reason)?;
        let _lock = acquire_proposal_lock(&target)?;
        let hex32 = fsio::random_hex(16)
            .map_err(|_| ProposalError::state("cannot generate proposal id"))?;
        let proposal_id = format!("proposal-{hex32}");
        let proposal_path = format!("{STATE_REL}/{proposal_id}/revision-1.json");

        let mut proposal = match opts.relation.as_str() {
            "replace-preference" => {
                let hp = opts.handoff_path.as_deref().ok_or_else(|| {
                    ProposalError::input("replace-preference requires a handoff path")
                })?;
                let hp = check_relative(hp)?;
                let handoff_text = read_text_bounded(&target, &hp, MAX_CARD_BYTES, false)?
                    .ok_or_else(|| ProposalError::input("handoff not found"))?;
                let mut p = compose_preference(
                    &target,
                    &handoff_text,
                    &proposal_id,
                    &utc_now_iso(),
                    &reason,
                )?;
                p.insert("handoff_path".to_string(), json!(hp));
                p
            }
            "consolidate" => {
                if opts.handoff_path.is_some() {
                    return Err(ProposalError::input(
                        "handoff requires relation replace-preference",
                    ));
                }
                let (care, binding) = load_configuration(&target, true)?;
                outside_roots(&target.join(STATE_REL), &target, &care)?;
                compose_v2(
                    &target,
                    &care,
                    &binding,
                    &opts.source_paths,
                    &ops_list,
                    opts.anchor_blocks,
                    &reason,
                    &proposal_id,
                )?
            }
            "merge" | "supersede" => {
                if opts.handoff_path.is_some() {
                    return Err(ProposalError::input(
                        "handoff requires relation replace-preference",
                    ));
                }
                let issue_id = opts.issue_id.as_deref().ok_or_else(|| {
                    ProposalError::input("issue and survivor are required for v1")
                })?;
                let survivor_raw = opts.survivor.as_deref().ok_or_else(|| {
                    ProposalError::input("issue and survivor are required for v1")
                })?;
                let survivor = check_relative(survivor_raw)?;
                let (care, binding) = load_configuration(&target, true)?;
                outside_roots(&target.join(STATE_REL), &target, &care)?;
                let finding = load_finding(&target, &care, issue_id)?;
                compose_v1(
                    &target,
                    &care,
                    &finding,
                    &binding,
                    &survivor,
                    &opts.relation,
                    &reason,
                    &proposal_id,
                )?
            }
            _ => {
                return Err(ProposalError::input(
                    "relation must be merge, supersede, consolidate, or replace-preference",
                ));
            }
        };

        proposal.insert("proposal_path".to_string(), json!(proposal_path));
        let digest = sha256_hex(&canonical_json_bytes(&Value::Object(proposal.clone())));
        proposal.insert("digest".to_string(), json!(digest));

        let bytes = canonical_json_bytes(&Value::Object(proposal.clone()));
        write_exclusive_private(&target.join(&proposal_path), &bytes)?;
        Ok(Value::Object(proposal))
    })();

    match result {
        Ok(payload) => ProposalCommandResult {
            exit_code: 0,
            stdout: format_proposal_output(&payload, opts.json_output),
            stderr: String::new(),
        },
        Err(err) => format_error_result(err, opts.json_output),
    }
}

/// Load workspace care configuration and binding digests without mutating state (used by `reflect preflight`).
pub(crate) fn configuration_binding(target: &Path) -> Result<(MemoryCareConfig, Value), String> {
    let target = resolve_target(target).map_err(|e| e.message)?;
    load_configuration(&target, true).map_err(|e| e.message)
}

fn verify_expected_source_hashes(
    proposal: &Map<String, Value>,
    expected_source_sha256: Option<&BTreeMap<String, String>>,
) -> Result<(), String> {
    let Some(expected) = expected_source_sha256 else {
        return Ok(());
    };
    let Some(sources) = proposal.get("sources").and_then(Value::as_array) else {
        return Err("proposal sources missing".to_string());
    };
    if sources.len() != expected.len() {
        return Err("source card set drift".to_string());
    }
    for src in sources {
        let path = src
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| "proposal source path missing".to_string())?;
        let sha = src
            .get("sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| "proposal source sha256 missing".to_string())?;
        let Some(exp) = expected.get(path) else {
            return Err("source card set drift".to_string());
        };
        if exp != sha {
            return Err("source card hash drift".to_string());
        }
    }
    Ok(())
}

/// Create and persist a v2 `consolidate` proposal directly from typed ops (used by `reflect propose`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_v2_from_ops(
    target: &Path,
    source_paths: &[String],
    ops_list: &[Map<String, Value>],
    reason: &str,
    anchor_blocks: bool,
    reflect_meta: Option<(&str, &str)>,
    expected_source_sha256: Option<&BTreeMap<String, String>>,
) -> Result<Value, String> {
    let target = resolve_target(target).map_err(|e| e.message)?;
    let reason = check_reason(reason).map_err(|e| e.message)?;
    let _lock = acquire_proposal_lock(&target).map_err(|e| e.message)?;
    let hex32 = fsio::random_hex(16).map_err(|_| "cannot generate proposal id".to_string())?;
    let proposal_id = format!("proposal-{hex32}");
    let proposal_path = format!("{STATE_REL}/{proposal_id}/revision-1.json");
    let (care, binding) = load_configuration(&target, true).map_err(|e| e.message)?;
    outside_roots(&target.join(STATE_REL), &target, &care).map_err(|e| e.message)?;
    let mut proposal = compose_v2(
        &target,
        &care,
        &binding,
        source_paths,
        ops_list,
        anchor_blocks,
        &reason,
        &proposal_id,
    )
    .map_err(|e| e.message)?;
    verify_expected_source_hashes(&proposal, expected_source_sha256)?;
    if let Some((run_id, candidate_id)) = reflect_meta {
        proposal.insert(
            "reflect".to_string(),
            json!({
                "run_id": run_id,
                "candidate_id": candidate_id,
            }),
        );
    }
    proposal.insert("proposal_path".to_string(), json!(proposal_path));
    let digest = sha256_hex(&canonical_json_bytes(&Value::Object(proposal.clone())));
    proposal.insert("digest".to_string(), json!(digest));
    let bytes = canonical_json_bytes(&Value::Object(proposal.clone()));
    write_exclusive_private(&target.join(&proposal_path), &bytes).map_err(|e| e.message)?;
    Ok(Value::Object(proposal))
}

/// Dry-run compose a v2 `consolidate` proposal without persisting (used by `reflect preflight`).
pub(crate) fn preview_v2_from_ops(
    target: &Path,
    source_paths: &[String],
    ops_list: &[Map<String, Value>],
    reason: &str,
    expected_source_sha256: Option<&BTreeMap<String, String>>,
) -> Result<Map<String, Value>, String> {
    let target = resolve_target(target).map_err(|e| e.message)?;
    let reason = check_reason(reason).map_err(|e| e.message)?;
    let (care, binding) = load_configuration(&target, true).map_err(|e| e.message)?;
    let proposal = compose_v2(
        &target,
        &care,
        &binding,
        source_paths,
        ops_list,
        true,
        &reason,
        "preflight",
    )
    .map_err(|e| e.message)?;
    verify_expected_source_hashes(&proposal, expected_source_sha256)?;
    Ok(proposal)
}

pub fn show_command(target: &Path, proposal_id: &str, json_output: bool) -> ProposalCommandResult {
    let result: Result<Value, ProposalError> = (|| {
        validate_proposal_id(proposal_id)?;
        let resolved = resolve_target(target).map_err(|e| e.with_exit(1))?;
        let proposal = load_proposal(&resolved, proposal_id, None)?;
        validate_owner(&resolved, &proposal)?;
        Ok(Value::Object(proposal))
    })();

    match result {
        Ok(payload) => ProposalCommandResult {
            exit_code: 0,
            stdout: format_proposal_output(&payload, json_output),
            stderr: String::new(),
        },
        Err(err) => format_error_result(err, json_output),
    }
}

fn review_or_reject(
    target: &Path,
    proposal_id: &str,
    digest: &str,
    reason: &str,
    reject: bool,
    json_output: bool,
) -> ProposalCommandResult {
    let result: Result<Value, ProposalError> = (|| {
        validate_proposal_id(proposal_id)?;
        validate_digest(digest)?;
        let reason = check_reason(reason)?;
        let resolved = resolve_target(target).map_err(|e| e.with_exit(1))?;
        let _lock = acquire_proposal_lock(&resolved)?;
        let proposal = load_proposal(&resolved, proposal_id, Some(digest))?;
        validate_owner(&resolved, &proposal)?;
        if reject {
            if already_applied(&resolved, &proposal)?.is_some() {
                return Err(ProposalError::state(
                    "committed proposal requires a separate reviewed compensating change",
                ));
            }
        } else {
            validate_live(&resolved, &proposal)?;
        }
        if find_decision(&resolved, &proposal, "edit-rejected")?.is_some() {
            if reject {
                return Ok(json!({
                    "status": "rejected",
                    "id": proposal_id,
                    "digest": digest,
                }));
            }
            return Err(ProposalError::state(
                "proposal digest was rejected; rejection is terminal",
            ));
        }
        let label = if reject {
            "edit-rejected"
        } else {
            "edit-accepted"
        };
        if find_decision(&resolved, &proposal, label)?.is_none() {
            let mut ev = decision_evidence(&proposal)
                .as_object()
                .cloned()
                .unwrap_or_default();
            ev.insert("reason".to_string(), json!(reason));
            let event = json!({
                "schema": EVENT_SCHEMA,
                "schema_version": 1,
                "at": utc_now_iso(),
                "item_ref": format!("memory-proposal:{proposal_id}:1"),
                "from_label": "pending-edit",
                "to_label": label,
                "envelope_content_hash": digest,
                "content_scope": proposal.get("schema").cloned().unwrap_or(Value::Null),
                "operator_command": if reject {
                    "operator:brigade memory proposal reject"
                } else {
                    "operator:brigade memory proposal review"
                },
                "evidence": Value::Object(ev),
            });
            append_work_event(&resolved, &event)?;
        }
        Ok(json!({
            "status": if reject { "rejected" } else { "accepted" },
            "id": proposal_id,
            "digest": digest,
        }))
    })();

    match result {
        Ok(payload) => ProposalCommandResult {
            exit_code: 0,
            stdout: format_proposal_output(&payload, json_output),
            stderr: String::new(),
        },
        Err(err) => format_error_result(err, json_output),
    }
}

pub fn review_command(
    target: &Path,
    proposal_id: &str,
    digest: &str,
    reason: &str,
    json_output: bool,
) -> ProposalCommandResult {
    review_or_reject(target, proposal_id, digest, reason, false, json_output)
}

pub fn reject_command(
    target: &Path,
    proposal_id: &str,
    digest: &str,
    reason: &str,
    json_output: bool,
) -> ProposalCommandResult {
    review_or_reject(target, proposal_id, digest, reason, true, json_output)
}

pub fn apply_command(
    target: &Path,
    proposal_id: &str,
    digest: &str,
    json_output: bool,
) -> ProposalCommandResult {
    let result: Result<Value, ProposalError> = (|| {
        validate_proposal_id(proposal_id)?;
        validate_digest(digest)?;
        let resolved = resolve_target(target).map_err(|e| e.with_exit(1))?;
        let _lock = acquire_proposal_lock(&resolved)?;
        let proposal = load_proposal(&resolved, proposal_id, Some(digest))?;
        validate_owner(&resolved, &proposal)?;
        if find_decision(&resolved, &proposal, "edit-rejected")?.is_some() {
            return Err(ProposalError::state("proposal digest was rejected"));
        }
        if find_decision(&resolved, &proposal, "edit-accepted")?.is_none() {
            return Err(ProposalError::state(
                "exact proposal edit has not been accepted",
            ));
        }
        if let Some(already) = already_applied(&resolved, &proposal)? {
            return Ok(already);
        }
        let care = config::config_or_default(&resolved)
            .map_err(|_| ProposalError::state("invalid memory-care config"))?;
        let muts = proposal
            .get("mutations")
            .and_then(Value::as_array)
            .ok_or_else(|| ProposalError::state("proposal missing mutations"))?;
        let mut_paths: Vec<String> = muts
            .iter()
            .filter_map(|m| {
                m.get("path")
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
            })
            .collect();
        let _doc_lock = if proposal.get("schema").and_then(Value::as_str) == Some(SCHEMA_PREF) {
            let lock_path = resolved.join(".brigade/locks/user-md.lock");
            if let Some(parent) = lock_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            Some(
                FileLock::acquire(&lock_path, LOCK_DEADLINE)
                    .map_err(|_| ProposalError::state("USER.md document lock busy"))?,
            )
        } else {
            None
        };
        if let Some(op_name) = kernel::unfinished_overlap(&resolved, &mut_paths) {
            return Err(ProposalError::state(format!(
                "unfinished overlapping kernel operation {op_name} under .brigade/projection/operations/{op_name}"
            )));
        }
        refuse_read_only(&care, &mut_paths).map_err(|e| e.with_exit(1))?;
        validate_live(&resolved, &proposal)?;

        let op_hex = fsio::random_hex(16)
            .map_err(|_| ProposalError::state("cannot generate operation id"))?;
        let operation_id = format!("memory-proposal-{op_hex}");
        let mut after_map = Map::new();
        for m in muts {
            if let (Some(p), Some(a)) = (
                m.get("path").and_then(Value::as_str),
                m.get("after_sha256").cloned(),
            ) {
                after_map.insert(p.to_string(), a);
            }
        }
        let domain = json!({
            "schema": RECEIPT_SCHEMA,
            "proposal_id": proposal_id,
            "revision": 1,
            "proposal_digest": digest,
            "operation_id": operation_id,
            "decision": decision_evidence(&proposal),
            "relationship": proposal.get("relationship").cloned().unwrap_or(json!({})),
            "after": Value::Object(after_map),
        });
        let receipt_bytes = canonical_json_bytes(&domain);
        let receipt_rel = format!("{STATE_REL}/{proposal_id}/apply-receipt.json");

        let mut specs: Vec<MutationSpec> = Vec::with_capacity(muts.len() + 1);
        for m in muts {
            let path = m
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| ProposalError::state("malformed mutation path"))?;
            let before = m.get("before").and_then(Value::as_str);
            let after = m.get("after").and_then(Value::as_str);
            let before_sha = m
                .get("before_sha256")
                .and_then(Value::as_str)
                .unwrap_or("absent")
                .to_string();
            let after_sha = m
                .get("after_sha256")
                .and_then(Value::as_str)
                .unwrap_or("absent")
                .to_string();
            let after_mode = m
                .get("after_mode")
                .and_then(Value::as_u64)
                .map(|v| v as u32);
            let kind = match (before, after) {
                (None, Some(_)) => MutationKind::Create,
                (Some(_), Some(_)) => MutationKind::Replace,
                (Some(_), None) => MutationKind::Remove,
                (None, None) => continue,
            };
            specs.push(MutationSpec {
                destination: resolved.join(path),
                display_path: path.to_string(),
                mutation: kind,
                expected_before: before_sha,
                desired_after: after_sha,
                staged_bytes: after.map(|s| s.as_bytes().to_vec()),
                mode: after_mode,
                propagate_error: false,
                containment_root: Some(resolved.clone()),
            });
        }
        specs.push(MutationSpec {
            destination: resolved.join(&receipt_rel),
            display_path: receipt_rel,
            mutation: MutationKind::Create,
            expected_before: kernel::ABSENT.to_string(),
            desired_after: sha256_hex(&receipt_bytes),
            staged_bytes: Some(receipt_bytes),
            mode: Some(0o600),
            propagate_error: false,
            containment_root: Some(resolved.clone()),
        });

        let plan = kernel::build_plan(
            operation_id.clone(),
            "memory-proposal".to_string(),
            digest.to_string(),
            specs,
            &resolved,
        )
        .map_err(|e| ProposalError::state(e.diagnostic))?;
        let receipt =
            kernel::execute(&plan, &resolved).map_err(|e| ProposalError::state(e.diagnostic))?;
        Ok(json!({
            "status": receipt.terminal_state,
            "id": proposal_id,
            "digest": digest,
            "operation_id": operation_id,
            "recovery_command": receipt.recovery_command,
            "receipt": receipt.to_json(),
        }))
    })();

    match result {
        Ok(payload) => ProposalCommandResult {
            exit_code: 0,
            stdout: format_proposal_output(&payload, json_output),
            stderr: String::new(),
        },
        Err(err) => format_error_result(err, json_output),
    }
}
