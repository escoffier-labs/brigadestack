//! Evidence log reader and outcome receipt verification (`memory_evidence_log.py`, `memory_reflect._evidence_log`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use serde_json::{Map, Value, json};

use crate::config::MemoryCareConfig;
use crate::frontmatter::{Frontmatter, Lit, Value as FmValue};
use crate::identity::{CardIdentity, valid_card_id};
use crate::pytime::{parse_iso_date, parse_timestamp_micros};

use super::io::{
    self, MAX_CARD_BYTES, MAX_CORPUS_BYTES, MAX_FILES, MAX_INPUT_BYTES, ReflectIoError,
};

pub const LOG_PATH: &str = ".brigade/memory/reflect/evidence-log.jsonl";
pub const MAX_LINE_BYTES: usize = 4096;
pub const MAX_SCAN_BYTES: usize = 4 * 1024 * 1024;
const KINDS: &[&str] = &[
    "near-match",
    "opposite-polarity",
    "reinforced",
    "outcome",
    "negative-outcome",
];

#[derive(Debug, Clone)]
pub struct EvidenceRow {
    pub ts: String,
    pub card_id: String,
    pub card_path: String,
    pub evidence_id: String,
    pub kind: String,
    pub similarity: f64,
}

#[derive(Debug, Clone)]
pub struct EvidenceLog {
    pub summary: Map<String, Value>,
    pub by_identity: HashMap<String, Vec<EvidenceRow>>,
    pub scan_window_truncated: bool,
    pub invalid_warning_count: usize,
    pub unsupported: bool,
}

fn is_retraction_row(val: &Value) -> Option<&str> {
    let obj = val.as_object()?;
    if obj.len() != 1 {
        return None;
    }
    let sha = obj.get("retract_sha256")?.as_str()?;
    if sha.len() == 64 && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Some(sha)
    } else {
        None
    }
}

fn parse_valid_row(val: &Value) -> Option<EvidenceRow> {
    let obj = val.as_object()?;
    if obj.len() != 6 {
        return None;
    }
    let ts = obj.get("ts")?.as_str()?;
    let card_id = obj.get("card_id")?.as_str()?;
    let card_path = obj.get("card_path")?.as_str()?;
    let evidence_id = obj.get("evidence_id")?.as_str()?;
    let kind = obj.get("kind")?.as_str()?;
    let sim_val = obj.get("similarity")?;
    if sim_val.is_boolean() {
        return None;
    }
    let similarity = sim_val.as_f64()?;
    if !(0.0..=1.0).contains(&similarity) || !similarity.is_finite() {
        return None;
    }
    for s in [ts, card_id, card_path, evidence_id, kind] {
        if s.is_empty() || s.chars().any(|c| (c as u32) < 32) {
            return None;
        }
    }
    if !KINDS.contains(&kind) {
        return None;
    }
    if io::relative(card_path).is_err() {
        return None;
    }
    parse_timestamp_micros(ts)?;
    Some(EvidenceRow {
        ts: ts.to_string(),
        card_id: card_id.to_string(),
        card_path: card_path.to_string(),
        evidence_id: evidence_id.to_string(),
        kind: kind.to_string(),
        similarity,
    })
}

#[cfg(unix)]
fn stat_signature(meta: &fs::Metadata) -> (u64, u64, u64, i64, i64, i64, i64) {
    use std::os::unix::fs::MetadataExt;
    (
        meta.dev(),
        meta.ino(),
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    )
}

#[cfg(not(unix))]
fn stat_signature(meta: &fs::Metadata) -> (u64, u64, u64, i64, i64, i64, i64) {
    (0, 0, meta.len(), 0, 0, 0, 0)
}

pub(super) fn local_utc_offset_micros() -> i64 {
    let Ok(out) = std::process::Command::new("date").arg("+%z").output() else {
        return 0;
    };
    if !out.status.success() {
        return 0;
    }
    let s = String::from_utf8_lossy(&out.stdout);
    let trimmed = s.trim();
    if trimmed.len() != 5 {
        return 0;
    }
    let sign: i64 = match trimmed.as_bytes()[0] {
        b'+' => 1,
        b'-' => -1,
        _ => return 0,
    };
    let Ok(hours) = trimmed[1..3].parse::<i64>() else {
        return 0;
    };
    let Ok(mins) = trimmed[3..5].parse::<i64>() else {
        return 0;
    };
    sign * (hours * 3600 + mins * 60) * 1_000_000
}

impl EvidenceLog {
    pub fn load_checked(target: &Path) -> Result<Self, ReflectIoError> {
        let log_path = target.join(LOG_PATH);
        let parent = log_path
            .parent()
            .ok_or_else(|| ReflectIoError::Io("invalid evidence log path".into()))?;

        // Check parent dir without following symlinks; missing parent means no log yet.
        match io::check_directory(parent, false) {
            Ok(()) => {}
            Err(ReflectIoError::NotFound(_)) => return Ok(Self::empty()),
            Err(e) => return Err(e),
        }

        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let mut file = match opts.open(&log_path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::empty()),
            Err(e) => return Err(ReflectIoError::Io(e.to_string())),
        };

        let before = file
            .metadata()
            .map_err(|e| ReflectIoError::Io(e.to_string()))?;
        if !before.file_type().is_file() {
            return Err(ReflectIoError::Io(
                "file must be regular and single-link".into(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if before.nlink() != 1 {
                return Err(ReflectIoError::Io(
                    "file must be regular and single-link".into(),
                ));
            }
        }

        let truncated = (before.len() as usize) > MAX_SCAN_BYTES;
        let mut warning_count = 0usize;
        let mut parsed_rows: Vec<(Value, Vec<u8>)> = Vec::new();
        let mut remaining = before.len();
        let mut drop_partial_first_line = false;
        if remaining > MAX_SCAN_BYTES as u64 {
            warning_count += 1;
            let seek_pos = remaining - MAX_SCAN_BYTES as u64 - 1;
            if file.seek(SeekFrom::Start(seek_pos)).is_ok() {
                let mut b = [0u8; 1];
                let boundary = file.read_exact(&mut b).is_ok() && b[0] == b'\n';
                remaining = MAX_SCAN_BYTES as u64;
                drop_partial_first_line = !boundary;
            }
        }

        let mut reader = BufReader::new((&mut file).take(remaining));
        if drop_partial_first_line {
            let mut skip = Vec::new();
            let _ = reader.read_until(b'\n', &mut skip);
        }
        loop {
            let mut raw_line = Vec::new();
            let n = match reader.read_until(b'\n', &mut raw_line) {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => {
                    warning_count += 1;
                    break;
                }
            };
            if n > MAX_LINE_BYTES || !raw_line.ends_with(b"\n") {
                warning_count += 1;
                continue;
            }
            let Ok(line_str) = std::str::from_utf8(&raw_line) else {
                warning_count += 1;
                continue;
            };
            let trimmed = line_str.trim();
            if trimmed.is_empty() {
                continue;
            }
            match serde_json::from_str::<Value>(trimmed) {
                Ok(val) if is_retraction_row(&val).is_some() => {
                    parsed_rows.push((val, raw_line));
                }
                Ok(val) if parse_valid_row(&val).is_some() => {
                    parsed_rows.push((val, raw_line));
                }
                _ => warning_count += 1,
            }
        }

        // Verify unchanged regular file (before, after, live).
        let after = file
            .metadata()
            .map_err(|e| ReflectIoError::Io(e.to_string()))?;
        let live =
            fs::symlink_metadata(&log_path).map_err(|e| ReflectIoError::Io(e.to_string()))?;
        let sig_before = stat_signature(&before);
        if sig_before != stat_signature(&after) || sig_before != stat_signature(&live) {
            return Err(ReflectIoError::Invalid(
                "evidence log changed during reflection; retry the run".into(),
            ));
        }

        let retracted: HashSet<String> = parsed_rows
            .iter()
            .filter_map(|(val, _)| is_retraction_row(val).map(str::to_string))
            .collect();
        let mut rows: Vec<EvidenceRow> = Vec::new();
        for (val, raw) in parsed_rows {
            if is_retraction_row(&val).is_some() {
                continue;
            }
            let hex = io::sha256(&raw);
            if retracted.contains(&hex) {
                continue;
            }
            if let Some(row) = parse_valid_row(&val) {
                rows.push(row);
            }
        }

        let mut by_identity: HashMap<String, Vec<EvidenceRow>> = HashMap::new();
        for row in &rows {
            let key = valid_card_id(&row.card_id).unwrap_or_else(|| row.card_path.clone());
            if !key.is_empty() {
                by_identity.entry(key).or_default().push(row.clone());
            }
        }

        let invalid_warning_count = warning_count.saturating_sub(usize::from(truncated));
        let mut summary = Map::new();
        summary.insert("path".into(), json!(LOG_PATH));
        summary.insert("row_count".into(), json!(rows.len()));
        summary.insert("warning_count".into(), json!(warning_count));
        summary.insert("unsupported".into(), json!(false));
        summary.insert("scan_window_truncated".into(), json!(truncated));
        summary.insert("invalid_warning_count".into(), json!(invalid_warning_count));

        Ok(Self {
            summary,
            by_identity,
            scan_window_truncated: truncated,
            invalid_warning_count,
            unsupported: false,
        })
    }

    fn empty() -> Self {
        let mut summary = Map::new();
        summary.insert("path".into(), json!(LOG_PATH));
        summary.insert("row_count".into(), json!(0));
        summary.insert("warning_count".into(), json!(0));
        summary.insert("unsupported".into(), json!(false));
        summary.insert("scan_window_truncated".into(), json!(false));
        summary.insert("invalid_warning_count".into(), json!(0));
        Self {
            summary,
            by_identity: HashMap::new(),
            scan_window_truncated: false,
            invalid_warning_count: 0,
            unsupported: false,
        }
    }

    pub fn unconsolidated_refs(
        &self,
        config: &MemoryCareConfig,
        identity: &CardIdentity,
        meta: &Frontmatter,
    ) -> Vec<String> {
        if !config
            .enabled_checks
            .iter()
            .any(|c| c == "unconsolidated-evidence")
        {
            return Vec::new();
        }
        let mut reference_str = fm_str(meta, "last_consolidated");
        let mut consolidated = reference_str.and_then(parse_timestamp_micros).is_some();
        if !consolidated {
            reference_str =
                fm_first_str(meta, &["last_reviewed", "last_reviewed_at", "reviewed_at"]);
            consolidated = false;
        }
        let Some(ref_str) = reference_str else {
            return Vec::new();
        };
        let Some(ref_micros) = parse_timestamp_micros(ref_str) else {
            return Vec::new();
        };
        let date_only = parse_iso_date(ref_str).is_some();
        let ref_days = parse_iso_date(ref_str);

        let mut matching: Vec<(&EvidenceRow, i64)> = Vec::new();
        for key in std::iter::once(identity.card_id.as_str())
            .chain(identity.aliases.iter().map(String::as_str))
        {
            if let Some(rows) = self.by_identity.get(key) {
                for row in rows {
                    if let Some(ts) = parse_timestamp_micros(&row.ts) {
                        matching.push((row, ts));
                    }
                }
            }
        }
        let local_offset =
            if date_only && !consolidated && matching.iter().any(|(r, _)| r.kind == "reinforced") {
                local_utc_offset_micros()
            } else {
                0
            };
        let machine_review = !consolidated
            && matching.iter().any(|(row, ts)| {
                if row.kind != "reinforced" {
                    return false;
                }
                if date_only {
                    let row_local_days = ts.saturating_add(local_offset).div_euclid(86_400_000_000);
                    ref_days.is_some_and(|rd| row_local_days >= rd)
                } else {
                    *ts >= ref_micros
                }
            });
        let mut references: BTreeSet<String> = BTreeSet::new();
        for (row, ts) in matching {
            if row.kind == "reinforced" {
                continue;
            }
            let newer = if machine_review {
                true
            } else if date_only {
                let row_days = ts.div_euclid(86_400_000_000);
                ref_days.is_some_and(|rd| row_days > rd)
            } else {
                ts > ref_micros
            };
            if newer {
                references.insert(row.evidence_id.clone());
            }
        }
        references.into_iter().collect()
    }
}

pub fn fm_str<'a>(meta: &'a Frontmatter, key: &str) -> Option<&'a str> {
    match meta.get(key) {
        Some(FmValue::Str(s)) => {
            let t = s.trim();
            if t.is_empty() { None } else { Some(t) }
        }
        Some(FmValue::Lit(Lit::Str(s))) => {
            let t = s.text.trim();
            if t.is_empty() { None } else { Some(t) }
        }
        _ => None,
    }
}

pub fn fm_first_str<'a>(meta: &'a Frontmatter, keys: &[&str]) -> Option<&'a str> {
    for k in keys {
        if let Some(s) = fm_str(meta, k) {
            return Some(s);
        }
    }
    None
}

pub fn verify_outcome_ref(r: &str) -> bool {
    if io::relative(r).is_err() {
        return false;
    }
    let parts: Vec<&str> = r.split('/').collect();
    parts.len() == 5
        && parts[0] == ".brigade"
        && parts[1] == "work"
        && parts[2] == "verify-runs"
        && parts[4] == "receipt.json"
}

fn is_native_verify_run_id(name: &str) -> bool {
    // \d{8}-\d{6}-work-verify-[0-9a-f]{6}
    let b = name.as_bytes();
    b.len() == 34
        && b[0..8].iter().all(|c| c.is_ascii_digit())
        && b[8] == b'-'
        && b[9..15].iter().all(|c| c.is_ascii_digit())
        && &name[15..28] == "-work-verify-"
        && b[28..34]
            .iter()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn receipt_digest_ok(receipt: &Map<String, Value>) -> bool {
    let Some(expected) = receipt
        .get("digests")
        .and_then(Value::as_object)
        .and_then(|d| d.get("receipt_sha256"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let mut stripped = receipt.clone();
    stripped.remove("digests");
    let rendered = crate::pyjson::dumps(&Value::Object(stripped), crate::pyjson::Style::Compact);
    let actual = io::sha256(rendered.as_bytes());
    actual == expected
}

fn manifest_binding_structure_complete(mb: &Map<String, Value>) -> bool {
    let mid_ok = mb
        .get("manifest_id")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty());
    let sha_ok = mb
        .get("payload_sha256")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty());
    let base_ok = match mb.get("base_source") {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => matches!(s.as_str(), "default_branch" | "no_remote"),
        _ => false,
    };
    mid_ok && sha_ok && base_ok
}

fn verifier_identity_complete(binding: &Map<String, Value>) -> bool {
    let Some(verifier) = binding.get("verifier_identity").and_then(Value::as_object) else {
        return false;
    };
    verifier
        .get("verifier_id")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
        && verifier
            .get("session_id")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
}

fn verify_trial_eligible(
    receipt: &Map<String, Value>,
    binding: &Map<String, Value>,
    target: &Path,
) -> bool {
    if !receipt_digest_ok(receipt) {
        return false;
    }
    let Some(commands) = receipt.get("commands").and_then(Value::as_array) else {
        return false;
    };
    if commands.is_empty()
        || commands.iter().any(|c| {
            c.as_object()
                .and_then(|o| o.get("check_role"))
                .and_then(Value::as_str)
                .is_none_or(|s| s.trim().is_empty())
        })
    {
        return false;
    }
    let Some(mb) = binding.get("manifest_binding").and_then(Value::as_object) else {
        return false;
    };
    if !manifest_binding_structure_complete(mb) || !verifier_identity_complete(binding) {
        return false;
    }
    if receipt.get("verify_manifest_id").and_then(Value::as_str)
        != mb.get("manifest_id").and_then(Value::as_str)
    {
        return false;
    }
    match binding.get("binding_mode").and_then(Value::as_str) {
        Some("patch_backed") => {
            let Some(pb) = binding.get("patch_binding").and_then(Value::as_object) else {
                return false;
            };
            let (Some(subject_path), Some(subject_hash)) = (
                pb.get("subject_path")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty()),
                pb.get("subject_hash")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty()),
            ) else {
                return false;
            };
            for key in [
                "baseline_commit",
                "tree_fingerprint",
                "changes_patch_sha256",
            ] {
                let Some(val) = pb
                    .get(key)
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                else {
                    return false;
                };
                if receipt.get(key).and_then(Value::as_str) != Some(val) {
                    return false;
                }
            }
            let Some(receipt_dir) = receipt.get("path").and_then(Value::as_str) else {
                return false;
            };
            let patch_file = Path::new(receipt_dir).join("changes.patch");
            let Ok(Some(patch_bytes)) = io::read_bytes(&patch_file, MAX_INPUT_BYTES, false, false)
            else {
                return false;
            };
            if patch_bytes.iter().all(|b| b.is_ascii_whitespace()) {
                return false;
            }
            let Some(expected_patch_sha) =
                receipt.get("changes_patch_sha256").and_then(Value::as_str)
            else {
                return false;
            };
            if io::sha256(&patch_bytes) != expected_patch_sha {
                return false;
            }
            let Some(producer) = binding.get("producer_binding").and_then(Value::as_object) else {
                return false;
            };
            if binding.get("patch_source").and_then(Value::as_str) == Some("generated") {
                let verifier_session = binding
                    .get("verifier_identity")
                    .and_then(Value::as_object)
                    .and_then(|v| v.get("session_id"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let producer_session = producer
                    .get("work_session_id")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if verifier_session.is_empty()
                    || producer_session.is_empty()
                    || verifier_session == producer_session
                {
                    return false;
                }
            }
            let Ok(rel_subject) = io::relative(subject_path) else {
                return false;
            };
            let Ok(Some(subject_bytes)) =
                io::read_bytes(&target.join(&rel_subject), MAX_INPUT_BYTES, false, false)
            else {
                return false;
            };
            format!("sha256:{}", io::sha256(&subject_bytes)) == subject_hash
        }
        Some("fixture_eval") => {
            let Some(fb) = binding.get("fixture_binding").and_then(Value::as_object) else {
                return false;
            };
            ["manifest_id", "case_id", "check_id"].iter().all(|k| {
                fb.get(*k)
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
            })
        }
        _ => false,
    }
}

fn generic_completed_verify(receipt: &Map<String, Value>, run_id: &str, native: bool) -> bool {
    if receipt.get("status").and_then(Value::as_str) != Some("completed")
        || receipt.get("run_id").and_then(Value::as_str) != Some(run_id)
    {
        return false;
    }
    let Some(commands) = receipt.get("commands").and_then(Value::as_array) else {
        return false;
    };
    if commands.is_empty() {
        return false;
    }
    for cmd in commands {
        let Some(obj) = cmd.as_object() else {
            return false;
        };
        if obj.get("status").and_then(Value::as_str) != Some("completed")
            || obj.get("exit_code").and_then(Value::as_i64) != Some(0)
            || obj
                .get("command")
                .and_then(Value::as_str)
                .is_none_or(|s| s.trim().is_empty())
        {
            return false;
        }
    }
    if receipt
        .get("started_at")
        .and_then(Value::as_str)
        .and_then(parse_timestamp_micros)
        .is_none()
        || receipt
            .get("completed_at")
            .and_then(Value::as_str)
            .and_then(parse_timestamp_micros)
            .is_none()
    {
        return false;
    }
    if native
        && !receipt
            .get("schema_version")
            .and_then(Value::as_i64)
            .is_some_and(|v| v >= 1)
    {
        return false;
    }
    if (native || receipt.contains_key("digests")) && !receipt_digest_ok(receipt) {
        return false;
    }
    if !receipt.contains_key("subject_binding") {
        return receipt
            .get("verify_manifest_id")
            .is_none_or(|v| v.is_null() || v.as_str() == Some(""));
    }
    let Some(binding) = receipt.get("subject_binding").and_then(Value::as_object) else {
        return false;
    };
    let Some(mb) = binding.get("manifest_binding").and_then(Value::as_object) else {
        return false;
    };
    binding.get("artifact_kind").and_then(Value::as_str) == Some("skill")
        && binding
            .get("artifact_id")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
        && binding
            .get("content_fingerprint")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
        && manifest_binding_structure_complete(mb)
        && verifier_identity_complete(binding)
        && mb
            .get("manifest_id")
            .and_then(Value::as_str)
            .is_some_and(|mid| {
                receipt.get("verify_manifest_id").and_then(Value::as_str) == Some(mid)
            })
}

pub fn outcome_ref_requires_support(target: &Path, r: &str) -> bool {
    if !verify_outcome_ref(r) {
        return false;
    }
    let path = target.join(r);
    let run_id = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let native = is_native_verify_run_id(run_id);
    let raw = match io::read_bytes(&path, MAX_INPUT_BYTES, false, false) {
        Ok(Some(b)) => b,
        _ => return true,
    };
    let mut trimmed = raw.as_slice();
    while trimmed.first().is_some_and(|b| b.is_ascii_whitespace()) {
        trimmed = &trimmed[1..];
    }
    if trimmed.starts_with(b"\xef\xbb\xbf") {
        trimmed = &trimmed[3..];
        while trimmed.first().is_some_and(|b| b.is_ascii_whitespace()) {
            trimmed = &trimmed[1..];
        }
    }
    if !trimmed.is_empty() && !trimmed.starts_with(b"{") {
        return native;
    }
    let Ok(Value::Object(receipt)) = serde_json::from_slice::<Value>(&raw) else {
        return true;
    };
    let structured = native
        || receipt.contains_key("schema_version")
        || receipt.contains_key("run_id")
        || receipt.contains_key("commands")
        || receipt.contains_key("subject_binding");
    if structured {
        return !generic_completed_verify(&receipt, run_id, native);
    }
    !matches!(
        receipt.get("status").and_then(Value::as_str),
        None | Some("completed") | Some("passed") | Some("ok") | Some("success")
    )
}

fn safe_card_id_component(artifact_id: &str) -> Option<&str> {
    if artifact_id.is_empty()
        || artifact_id.contains('/')
        || artifact_id.contains('\\')
        || artifact_id == "."
        || artifact_id == ".."
        || artifact_id.contains("..")
    {
        return None;
    }
    Some(artifact_id)
}

fn link_target_slug(link: &str) -> String {
    let base = link.split('|').next().unwrap_or(link);
    let base = base.split('#').next().unwrap_or(base).trim();
    let base = base.strip_suffix(".md").unwrap_or(base);
    base.rsplit('/').next().unwrap_or(base).trim().to_string()
}

fn extract_wiki_links(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 3 < bytes.len() {
        if bytes[i] == b'[' && bytes[i + 1] == b'[' {
            if let Some(rel_end) = text[i + 2..].find("]]") {
                let inner = &text[i + 2..i + 2 + rel_end];
                if !inner.is_empty() && !inner.contains('\n') {
                    out.push(inner.to_string());
                }
                i = i + 2 + rel_end + 2;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn linked_snapshot(path: &Path) -> Result<BTreeMap<String, Vec<u8>>, ReflectIoError> {
    let parent = path
        .parent()
        .ok_or_else(|| ReflectIoError::Invalid("missing card parent".into()))?;
    io::check_directory(parent, false)?;
    let mut stems: HashMap<String, String> = HashMap::new();
    let entries = fs::read_dir(parent).map_err(|e| ReflectIoError::Io(e.to_string()))?;
    for (count, entry) in entries.enumerate() {
        if count + 1 > MAX_FILES {
            return Err(ReflectIoError::Invalid(
                "card directory entry limit exceeded".into(),
            ));
        }
        let entry = entry.map_err(|e| ReflectIoError::Io(e.to_string()))?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.ends_with(".md") {
            continue;
        }
        io::relative(name_str)?;
        let stem = &name_str[..name_str.len() - 3];
        let lower = stem.to_lowercase();
        if stems.insert(lower, stem.to_string()).is_some() {
            return Err(ReflectIoError::Invalid("ambiguous card stem".into()));
        }
    }
    let root_stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| ReflectIoError::Invalid("invalid card stem".into()))?
        .to_string();
    let mut pending = vec![root_stem.clone()];
    let mut queued: HashSet<String> = HashSet::from([root_stem.to_lowercase()]);
    let mut snapshot: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total = 0usize;
    while let Some(stem) = pending.pop() {
        if snapshot.len() >= MAX_FILES {
            return Err(ReflectIoError::Invalid(
                "linked card count limit exceeded".into(),
            ));
        }
        let budget = MAX_CARD_BYTES.min(MAX_CORPUS_BYTES.saturating_sub(total));
        let raw = io::read_bytes(&parent.join(format!("{stem}.md")), budget, false, false)?
            .ok_or_else(|| ReflectIoError::NotFound("missing linked card".into()))?;
        total += raw.len();
        let decoded = String::from_utf8_lossy(&raw).into_owned();
        snapshot.insert(stem, raw);
        for link in extract_wiki_links(&decoded) {
            let slug = link_target_slug(&link).to_lowercase();
            let Some(actual) = stems.get(&slug) else {
                continue;
            };
            if queued.contains(&slug) {
                continue;
            }
            io::relative(&format!("{actual}.md"))?;
            if queued.len() >= MAX_FILES {
                return Err(ReflectIoError::Invalid(
                    "linked card count limit exceeded".into(),
                ));
            }
            queued.insert(slug);
            pending.push(actual.clone());
        }
    }
    Ok(snapshot)
}

fn snapshot_fingerprint(
    target: &Path,
    card_path: &str,
    text: &str,
    artifact_id: &str,
) -> Option<String> {
    safe_card_id_component(artifact_id)?;
    let rel = io::relative(card_path).ok()?;
    let path = target
        .join("memory")
        .join("cards")
        .join(format!("{artifact_id}.md"));
    if path != target.join(&rel) {
        return None;
    }
    let mut snap = linked_snapshot(&path).ok()?;
    let stem = path.file_stem()?.to_str()?.to_string();
    let raw = snap.remove(&stem)?;
    if raw != text.as_bytes() {
        return None;
    }
    let fp = if snap.is_empty() {
        io::sha256(&raw)
    } else {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(io::sha256(&raw).as_bytes());
        h.update([0u8]);
        for (linked_stem, linked_bytes) in &snap {
            h.update(linked_stem.as_bytes());
            h.update([0u8]);
            h.update(io::sha256(linked_bytes).as_bytes());
            h.update([0u8]);
        }
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    };
    snap.insert(stem, raw);
    if linked_snapshot(&path).ok().as_ref() == Some(&snap) {
        Some(fp)
    } else {
        None
    }
}

fn effectiveness_outcome(receipt: &Map<String, Value>) -> Option<i32> {
    let status = receipt.get("status").and_then(Value::as_str)?;
    let commands = receipt.get("commands").and_then(Value::as_array)?;
    if commands.is_empty() {
        return None;
    }
    if status == "completed" {
        let all_ok = commands.iter().all(|c| {
            c.as_object().is_some_and(|o| {
                o.get("status").and_then(Value::as_str) == Some("completed")
                    && o.get("exit_code").and_then(Value::as_i64) == Some(0)
            })
        });
        if all_ok { Some(1) } else { None }
    } else if status == "failed" {
        let any_failed = commands.iter().any(|c| {
            c.as_object().is_some_and(|o| {
                o.get("status").and_then(Value::as_str) == Some("failed")
                    || o.get("exit_code")
                        .and_then(Value::as_i64)
                        .is_some_and(|ec| ec != 0)
            })
        });
        if any_failed { Some(-1) } else { None }
    } else {
        None
    }
}

fn validate_outcome(
    target: &Path,
    card_path: &str,
    card_text: &str,
    r: &str,
    timestamp: Option<&str>,
    negative: bool,
) -> Option<(Vec<u8>, Map<String, Value>)> {
    if !verify_outcome_ref(r) {
        return None;
    }
    let path = target.join(r);
    let raw = io::read_bytes(&path, MAX_INPUT_BYTES, false, false).ok()??;
    let Value::Object(receipt) = serde_json::from_slice::<Value>(&raw).ok()? else {
        return None;
    };
    let parent = path.parent()?;
    let parent_name = parent.file_name()?.to_str()?;
    if receipt.get("run_id").and_then(Value::as_str) != Some(parent_name)
        || receipt.get("path").and_then(Value::as_str) != Some(&parent.to_string_lossy())
    {
        return None;
    }
    let expected_status = if negative { "failed" } else { "completed" };
    if receipt.get("status").and_then(Value::as_str) != Some(expected_status) {
        return None;
    }
    if receipt
        .get("reused_from")
        .is_some_and(|v| !v.is_null() && v.as_str() != Some(""))
    {
        return None;
    }
    let binding = receipt.get("subject_binding")?.as_object()?;
    if binding.get("artifact_kind").and_then(Value::as_str) != Some("card") {
        return None;
    }
    let artifact_id = binding.get("artifact_id")?.as_str()?;
    let stamp = receipt
        .get("completed_at")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| receipt.get("started_at").and_then(Value::as_str))?;
    parse_timestamp_micros(stamp)?;
    if let Some(ts) = timestamp {
        if ts != stamp {
            return None;
        }
    }
    if !verify_trial_eligible(&receipt, binding, target) {
        return None;
    }
    let expected_outcome = if negative { -1 } else { 1 };
    if effectiveness_outcome(&receipt) != Some(expected_outcome) {
        return None;
    }
    let fp = snapshot_fingerprint(target, card_path, card_text, artifact_id)?;
    if binding.get("content_fingerprint").and_then(Value::as_str) != Some(fp.as_str()) {
        return None;
    }
    let reread = io::read_bytes(&path, MAX_INPUT_BYTES, false, false).ok()??;
    if reread != raw {
        return None;
    }
    Some((raw, receipt))
}

pub fn validate_outcome_support(
    target: &Path,
    card_path: &str,
    card_text: &str,
    r: &str,
    timestamp: Option<&str>,
) -> bool {
    validate_outcome(target, card_path, card_text, r, timestamp, false).is_some()
}

pub fn negative_outcome_binding(
    target: &Path,
    card_path: &str,
    card_text: &str,
    r: &str,
    timestamp: &str,
) -> Option<Value> {
    let (raw, receipt) = validate_outcome(target, card_path, card_text, r, Some(timestamp), true)?;
    Some(json!({
        "run_id": receipt.get("run_id").cloned().unwrap_or(Value::Null),
        "timestamp": timestamp,
        "receipt_sha256": io::sha256(&raw),
        "subject_binding": receipt.get("subject_binding").cloned().unwrap_or(Value::Null),
    }))
}
