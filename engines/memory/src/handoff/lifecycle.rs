//! Mutating handoff lifecycle operations:
//! - `handoff archive` (`handoff_cmd/drafts.py`)
//! - `handoff closeout` (`handoff_cmd/drafts.py`)
//! - `handoff receipt plan` / `handoff receipt record` (`handoff_cmd/receipts.py`)
//! - `handoff reconcile` (`handoff_cmd/receipts.py`, `handoff_cmd/sources.py`)
//! - `handoff migrate` (`handoff_cmd/migrate_ops.py`, `handoff_cmd/linting.py`)
//! - `handoff sources init` (`handoff_cmd/issue_ops.py`)

use super::diagnostics::{DEFAULT_STALE_AFTER_MINUTES, DEFAULT_WARNING_PATTERNS, SourceConfig};
use super::draft::{DraftText, render_handoff_draft};
use super::lint::{LintContext, lint_file};
use super::queue::{
    HandoffDraft, WatchedInbox, draft_queue, drafts, find_draft, normalize_ingest_receipt,
};
use super::rules::sha256_hex;
use super::sections::{canonicalize, parse_sections};
use super::{
    CARD_ACTIONS, DEFAULT_DRAFT_INBOX, HANDOFF_ACTIONS, IGNORED_HANDOFF_NAME, SOURCES_REL,
    WRITER_INBOXES, archive_records_path, ingest_runs_root, state_root,
};
use crate::pyjson::{self, Style};
use crate::pytext::{py_splitlines, py_trim};
use crate::untrusted::scan_untrusted;
use crate::{Error, Result, fsio, pytime};
use regex::{Regex, RegexBuilder};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::UNIX_EPOCH;

// ---------------------------------------------------------------------------
// Minimal pure-Rust SHA-1 (FIPS 180-4) for Python hashlib.sha1 parity
// (used only for archive filename collision suffixes and reconcile run_id digests).
// ---------------------------------------------------------------------------

fn sha1_hex(data: &[u8]) -> String {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }
    format!("{h0:08x}{h1:08x}{h2:08x}{h3:08x}{h4:08x}")
}

fn resolve_target_dir(target: &Path) -> Result<PathBuf> {
    let resolved = fsio::resolve(&fsio::expand_user(target));
    if !resolved.is_dir() {
        return Err(Error::Invalid(format!(
            "--target is not a directory: {}",
            resolved.display()
        )));
    }
    Ok(resolved)
}

fn safe_label(value: &str, fallback: &str) -> String {
    static NON_LABEL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[^A-Za-z0-9._-]+").expect("static regex"));
    let lower = py_trim(value).to_ascii_lowercase();
    let slug = NON_LABEL.replace_all(&lower, "-");
    let slug = slug.trim_matches('-');
    if slug.is_empty() {
        fallback.to_string()
    } else {
        slug.to_string()
    }
}

fn timestamp_id(now_secs: f64) -> String {
    let iso = pytime::iso_offset_from_seconds(now_secs);
    // YYYY-MM-DDTHH:MM:SS+00:00 -> YYYYMMDDTHHMMSSZ
    let compact: String = iso
        .chars()
        .take(19)
        .filter(|&c| c != '-' && c != ':')
        .collect();
    format!("{compact}Z")
}

fn move_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    if fsio::is_symlink(src) || fsio::is_symlink(dst) {
        return Err(std::io::Error::other("refusing to move symlinked file"));
    }
    #[cfg(unix)]
    let move_res = match fs::hard_link(src, dst) {
        Ok(()) => match fs::remove_file(src) {
            Ok(()) => Ok(()),
            Err(err) => {
                let _ = fs::remove_file(dst);
                Err(err)
            }
        },
        Err(err) => Err(err),
    };
    #[cfg(not(unix))]
    let move_res = if dst.exists() {
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "destination already exists",
        ))
    } else {
        fs::rename(src, dst)
    };
    match move_res {
        Ok(()) => Ok(()),
        Err(err) => {
            #[cfg(unix)]
            let is_exdev = err.raw_os_error() == Some(libc::EXDEV);
            #[cfg(not(unix))]
            let is_exdev = false;
            if !is_exdev {
                return Err(err);
            }
            let mut src_opts = OpenOptions::new();
            src_opts.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                src_opts.custom_flags(libc::O_NOFOLLOW);
            }
            let mut reader = src_opts.open(src)?;
            if !reader.metadata()?.file_type().is_file() {
                return Err(std::io::Error::other("source is not a regular file"));
            }
            let mut dst_opts = OpenOptions::new();
            dst_opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                dst_opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
            }
            let mut writer = dst_opts.open(dst)?;
            if let Err(copy_err) = std::io::copy(&mut reader, &mut writer) {
                let _ = fs::remove_file(dst);
                return Err(copy_err);
            }
            writer.sync_all()?;
            drop(writer);
            fs::remove_file(src)?;
            Ok(())
        }
    }
}

fn write_raw_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let stem = path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let tmp = parent.join(format!(".{stem}.tmp.{}", fsio::random_hex(6)?));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

fn append_archive_record(target: &Path, record: &Value) -> Result<()> {
    let path = archive_records_path(target);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
    writeln!(file, "{}", pyjson::dumps(record, Style::Default))?;
    Ok(())
}

/// Recompute ingest outcomes for `.brigade/handoffs/archive.jsonl` and rewrite
/// atomically if any record changed.
pub fn refresh_archive_ingest_outcomes(target: &Path) -> Result<Vec<Value>> {
    let path = archive_records_path(target);
    let raw_text = match fsio::read_bounded(&path, fsio::MAX_STATE_BYTES) {
        Ok(data) => match String::from_utf8(data) {
            Ok(text) => text,
            Err(_) => return Ok(Vec::new()),
        },
        Err(_) => return Ok(Vec::new()),
    };
    let mut raw_records: Vec<Value> = Vec::new();
    let mut unparseable_lines: Vec<String> = Vec::new();
    for line in raw_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(trimmed) {
            Ok(Value::Object(map)) => raw_records.push(Value::Object(map)),
            _ => unparseable_lines.push(line.to_string()),
        }
    }
    if raw_records.is_empty() {
        return Ok(Vec::new());
    }
    let refreshed = draft_queue(target, None).archives;
    if refreshed != raw_records {
        let mut out = String::new();
        for record in &refreshed {
            out.push_str(&pyjson::dumps(record, Style::Default));
            out.push('\n');
        }
        for line in &unparseable_lines {
            out.push_str(line);
            out.push('\n');
        }
        fsio::write_text_atomic(&path, &out)?;
    }
    Ok(refreshed)
}

// ---------------------------------------------------------------------------
// handoff archive
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct ArchiveRequest<'a> {
    pub target: &'a Path,
    pub draft_id: Option<&'a str>,
    pub all_reviewed: bool,
    pub reason: Option<&'a str>,
    pub sources: Option<&'a Path>,
}

#[derive(Clone, Debug)]
pub struct ArchiveReport {
    pub target: PathBuf,
    pub archive_path: PathBuf,
    pub records: Vec<Value>,
}

impl ArchiveReport {
    pub fn to_json(&self) -> Value {
        json!({
            "target": self.target.to_string_lossy(),
            "archive_path": self.archive_path.to_string_lossy(),
            "archived": self.records.len(),
            "records": self.records,
        })
    }

    pub fn to_json_text(&self) -> String {
        pyjson::dumps(&self.to_json(), Style::Indent2)
    }

    pub fn to_text(&self) -> String {
        let mut lines = vec![
            format!("handoff archive: {}", self.target.display()),
            format!("archived: {}", self.records.len()),
        ];
        for record in &self.records {
            let id = record.get("id").and_then(Value::as_str).unwrap_or("");
            let archive_path = record
                .get("archive_path")
                .and_then(Value::as_str)
                .unwrap_or("");
            lines.push(format!("- {id} -> {archive_path}"));
        }
        lines.join("\n")
    }
}

fn archive_one(target: &Path, draft: &HandoffDraft, reason: Option<&str>) -> Result<Value> {
    let archived_at = pytime::iso_offset_from_seconds(pytime::now_seconds());
    let day = &archived_at[..10];
    let archive_dir = state_root(target).join("archive").join(day);
    fs::create_dir_all(&archive_dir)?;
    let file_name = draft
        .path
        .file_name()
        .ok_or_else(|| Error::Invalid(format!("invalid draft path: {}", draft.path.display())))?;
    let mut destination = archive_dir.join(file_name);
    if destination.exists() || fsio::is_symlink(&destination) {
        let stem = draft
            .path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let suffix = draft
            .path
            .extension()
            .map(|e| format!(".{}", e.to_string_lossy()))
            .unwrap_or_default();
        let digest = sha1_hex(draft.path.to_string_lossy().as_bytes());
        destination = archive_dir.join(format!("{stem}-{}{suffix}", &digest[..8]));
    }
    move_file(&draft.path, &destination)?;
    let record = json!({
        "id": draft.id,
        "status": "archived",
        "previous_status": draft.status,
        "path": draft.path.to_string_lossy(),
        "archive_path": destination.to_string_lossy(),
        "archived_at": archived_at,
        "review_reason": reason.unwrap_or("reviewed handoff draft archived"),
        "reviewed_at": archived_at,
        "source_import_id": draft.source_import_id,
        "source_fingerprint": draft.source_fingerprint,
        "target_card": draft.target_card,
        "target_document": draft.target_document,
        "ingestion_status": draft.ingestion_status,
        "ingest_run_id": draft.ingest_run_id,
        "ingest_log_path": draft.ingest_log_path,
    });
    append_archive_record(target, &record)?;
    Ok(record)
}

pub fn archive_drafts(req: &ArchiveRequest<'_>) -> Result<ArchiveReport> {
    let target = resolve_target_dir(req.target)?;
    if req.all_reviewed && req.draft_id.is_some() {
        return Err(Error::Invalid(
            "pass a handoff id/path or --all-reviewed, not both".into(),
        ));
    }
    let mut records = Vec::new();
    if req.all_reviewed {
        let (all, errors, _) = drafts(&target, req.sources);
        if !errors.is_empty() {
            return Err(Error::Invalid(errors.join("; ")));
        }
        for item in all {
            if item.lint.valid {
                records.push(archive_one(&target, &item, req.reason)?);
            }
        }
    } else {
        let Some(id) = req.draft_id.filter(|s| !s.is_empty()) else {
            return Err(Error::Invalid(
                "handoff id/path is required unless --all-reviewed is passed".into(),
            ));
        };
        let single = find_draft(&target, id, req.sources)?;
        records.push(archive_one(&target, &single, req.reason)?);
    }
    Ok(ArchiveReport {
        archive_path: archive_records_path(&target),
        target,
        records,
    })
}

// ---------------------------------------------------------------------------
// handoff closeout
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct CloseoutRequest<'a> {
    pub target: &'a Path,
    pub draft_id: Option<&'a str>,
    pub all_pending: bool,
    pub reason: Option<&'a str>,
    pub defer: bool,
    pub sources: Option<&'a Path>,
}

#[derive(Clone, Debug)]
pub struct CloseoutReport {
    pub payload: Value,
}

impl CloseoutReport {
    pub fn to_json(&self) -> &Value {
        &self.payload
    }

    pub fn to_json_text(&self) -> String {
        pyjson::dumps(&self.payload, Style::Indent2)
    }

    pub fn to_text(&self) -> String {
        let closeout_id = self
            .payload
            .get("closeout_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        let status = self
            .payload
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("");
        let path = self
            .payload
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or("");
        let drafts = self
            .payload
            .get("drafts")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut lines = vec![
            format!("handoff closeout: {closeout_id}"),
            format!("status: {status}"),
            format!("drafts: {}", drafts.len()),
            format!("path: {path}"),
        ];
        for record in drafts.iter().take(20) {
            let id = record.get("id").and_then(Value::as_str).unwrap_or("");
            let st = record.get("status").and_then(Value::as_str).unwrap_or("");
            let ingest = record
                .get("ingestion_status")
                .and_then(Value::as_str)
                .unwrap_or("unreconciled");
            lines.push(format!("- {id} [{st}] ingest={ingest}"));
        }
        lines.join("\n")
    }
}

fn draft_closeout_fingerprint(draft: &HandoffDraft) -> String {
    if let Some(fp) = &draft.source_fingerprint {
        if !fp.is_empty() {
            return fp.clone();
        }
    }
    let stable = json!({
        "id": draft.id,
        "path": draft.path.to_string_lossy(),
        "modified_at": draft.modified_at,
        "target_card": draft.target_card,
        "target_document": draft.target_document,
        "ingestion_status": draft.ingestion_status,
    });
    let encoded = pyjson::dumps(&stable, Style::Default);
    sha256_hex(encoded.as_bytes())[..16].to_string()
}

pub fn closeout_drafts(req: &CloseoutRequest<'_>) -> Result<CloseoutReport> {
    let target = resolve_target_dir(req.target)?;
    if req.draft_id.is_some() && req.all_pending {
        return Err(Error::Invalid(
            "pass a handoff id/path or --all, not both".into(),
        ));
    }
    let all_pending = req.all_pending || req.draft_id.is_none();
    let selected = if all_pending {
        let (all, errors, _) = drafts(&target, req.sources);
        if !errors.is_empty() {
            return Err(Error::Invalid(errors.join("; ")));
        }
        all.into_iter()
            .filter(|d| d.status != "archived")
            .collect::<Vec<_>>()
    } else {
        vec![find_draft(
            &target,
            req.draft_id.unwrap_or(""),
            req.sources,
        )?]
    };
    let created_at = pytime::iso_offset_from_seconds(pytime::now_seconds());
    let base_closeout_id = format!(
        "{}-handoff-closeout",
        created_at.replace(':', "").replace('+', "Z")
    );
    let closeouts_dir = state_root(&target).join("closeouts");
    let mut closeout_id = base_closeout_id.clone();
    let mut out_path = closeouts_dir.join(&closeout_id).join("closeout.json");
    let mut suffix = 2usize;
    while out_path.exists() || fsio::is_symlink(&out_path) {
        closeout_id = format!("{base_closeout_id}-{suffix}");
        out_path = closeouts_dir.join(&closeout_id).join("closeout.json");
        suffix += 1;
    }
    let status = if req.defer { "deferred" } else { "reviewed" };
    let mut records = Vec::with_capacity(selected.len());
    let mut fingerprints = Vec::with_capacity(selected.len());
    for draft in &selected {
        let fp = draft_closeout_fingerprint(draft);
        fingerprints.push(Value::String(fp.clone()));
        records.push(json!({
            "id": draft.id,
            "path": draft.path.to_string_lossy(),
            "status": draft.status,
            "lint_valid": draft.lint.valid,
            "ingestion_status": draft.ingestion_status,
            "target_card": draft.target_card,
            "target_document": draft.target_document,
            "source_import_id": draft.source_import_id,
            "source_fingerprint": draft.source_fingerprint,
            "closeout_fingerprint": fp,
        }));
    }
    let reason = req.reason.unwrap_or(if req.defer {
        "handoff drafts deferred"
    } else {
        "handoff drafts reviewed"
    });
    let payload = json!({
        "target": target.to_string_lossy(),
        "closeout_id": closeout_id,
        "created_at": created_at,
        "status": status,
        "reason": reason,
        "draft_count": records.len(),
        "drafts": records,
        "source_fingerprints": fingerprints,
        "path": out_path.to_string_lossy(),
    });
    fsio::write_text_atomic(
        &out_path,
        &format!("{}\n", pyjson::dumps(&payload, Style::Indent2)),
    )?;
    Ok(CloseoutReport { payload })
}

// ---------------------------------------------------------------------------
// handoff receipt plan / record
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct ReceiptRequest<'a> {
    pub target: &'a Path,
    pub draft_ids: &'a [String],
    pub all_reviewed: bool,
    pub sources: Option<&'a Path>,
    pub status: &'a str,
    pub owner: &'a str,
    pub run_id: Option<&'a str>,
    pub safe_summary: Option<&'a str>,
    pub log_path: Option<&'a str>,
    pub force: bool,
}

#[derive(Clone, Debug)]
pub struct ReceiptReport {
    pub payload: Value,
    pub recorded: bool,
}

impl ReceiptReport {
    pub fn to_json(&self) -> &Value {
        &self.payload
    }

    pub fn to_json_text(&self) -> String {
        pyjson::dumps(&self.payload, Style::Indent2)
    }

    pub fn to_text(&self) -> String {
        let target = self
            .payload
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or("");
        let receipt_path = self
            .payload
            .get("receipt_path")
            .and_then(Value::as_str)
            .unwrap_or("");
        let run_id = self
            .payload
            .get("run")
            .and_then(|r| r.get("run_id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let owner = self
            .payload
            .get("owner")
            .and_then(Value::as_str)
            .unwrap_or("");
        let status = self
            .payload
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("");
        let drafts = self
            .payload
            .get("drafts")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if self.recorded {
            let refreshed = self
                .payload
                .get("archive_records_refreshed")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            [
                format!("handoff receipt record: {target}"),
                format!("receipt: {receipt_path}"),
                format!("run_id: {run_id}"),
                format!("owner: {owner}"),
                format!("status: {status}"),
                format!("drafts: {}", drafts.len()),
                format!("archive_records_refreshed: {refreshed}"),
            ]
            .join("\n")
        } else {
            let mut lines = vec![
                format!("handoff receipt plan: {target}"),
                "would_write: false".to_string(),
                format!("receipt: {receipt_path}"),
                format!("run_id: {run_id}"),
                format!("owner: {owner}"),
                format!("status: {status}"),
                format!("drafts: {}", drafts.len()),
            ];
            for draft in drafts {
                let id = draft.get("id").and_then(Value::as_str).unwrap_or("");
                let path = draft.get("path").and_then(Value::as_str).unwrap_or("");
                lines.push(format!("- {id} -> {path}"));
            }
            lines.join("\n")
        }
    }
}

fn select_receipt_drafts(
    target: &Path,
    draft_ids: &[String],
    all_reviewed: bool,
    sources: Option<&Path>,
) -> Result<Vec<HandoffDraft>> {
    if all_reviewed && !draft_ids.is_empty() {
        return Err(Error::Invalid(
            "pass draft ids or --all-reviewed, not both".into(),
        ));
    }
    if !all_reviewed && draft_ids.is_empty() {
        return Err(Error::Invalid(
            "pass at least one draft id/path or --all-reviewed".into(),
        ));
    }
    let selected = if all_reviewed {
        let (all, errors, _) = drafts(target, sources);
        if !errors.is_empty() {
            return Err(Error::Invalid(errors.join("; ")));
        }
        all.into_iter().filter(|d| d.lint.valid).collect::<Vec<_>>()
    } else {
        let mut out = Vec::with_capacity(draft_ids.len());
        for id in draft_ids {
            out.push(find_draft(target, id, sources)?);
        }
        out
    };
    let mut seen = BTreeSet::new();
    let mut deduped = Vec::new();
    for draft in selected {
        let key = draft.path.to_string_lossy().into_owned();
        if seen.insert(key) {
            deduped.push(draft);
        }
    }
    if deduped.is_empty() {
        return Err(Error::Invalid("no reviewed handoff drafts selected".into()));
    }
    let invalid: Vec<&str> = deduped
        .iter()
        .filter(|d| !d.lint.valid)
        .map(|d| d.id.as_str())
        .collect();
    if !invalid.is_empty() {
        return Err(Error::Invalid(format!(
            "selected handoff draft is not lint-valid: {}",
            invalid.join(", ")
        )));
    }
    Ok(deduped)
}

fn ingest_receipt_path(target: &Path, run_id: &str) -> PathBuf {
    let safe_id = safe_label(run_id, "handoff-ingest");
    ingest_runs_root(target).join(format!("{safe_id}.json"))
}

fn build_receipt_plan_payload(target: &Path, req: &ReceiptRequest<'_>) -> Result<Value> {
    if !matches!(req.status, "ingested" | "skipped" | "failed") {
        return Err(Error::Invalid(format!(
            "invalid receipt status: {}",
            req.status
        )));
    }
    let selected = select_receipt_drafts(target, req.draft_ids, req.all_reviewed, req.sources)?;
    let now_secs = pytime::now_seconds();
    let now = pytime::iso_offset_from_seconds(now_secs);
    let ts_id = timestamp_id(now_secs);
    let owner_label = safe_label(req.owner, "external");
    let default_run_id = format!("{owner_label}-handoff-ingest-{ts_id}");
    let fallback_run_id = format!("handoff-ingest-{ts_id}");
    let run_id = safe_label(req.run_id.unwrap_or(&default_run_id), &fallback_run_id);

    let inbox_paths: Vec<String> = selected
        .iter()
        .filter_map(|d| d.path.parent().map(|p| p.to_string_lossy().into_owned()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let handoff_paths: Vec<String> = selected
        .iter()
        .map(|d| d.path.to_string_lossy().into_owned())
        .collect();

    let mut promoted = Vec::new();
    let mut routed = Vec::new();
    if req.status == "ingested" {
        for draft in &selected {
            if let Some(card) = &draft.target_card {
                promoted.push(json!({
                    "handoff_path": draft.path.to_string_lossy(),
                    "target": card,
                }));
            }
            if let Some(doc) = &draft.target_document {
                routed.push(json!({
                    "handoff_path": draft.path.to_string_lossy(),
                    "target": doc,
                }));
            }
        }
    }

    let default_summary = format!(
        "{owner_label} recorded {} {} reviewed handoff{}.",
        selected.len(),
        req.status,
        if selected.len() == 1 { "" } else { "s" }
    );
    let mut raw_receipt = Map::new();
    raw_receipt.insert("run_id".into(), json!(run_id));
    raw_receipt.insert("started_at".into(), json!(now));
    raw_receipt.insert("completed_at".into(), json!(now));
    raw_receipt.insert("source_root".into(), json!(target.to_string_lossy()));
    raw_receipt.insert("inbox_paths".into(), json!(inbox_paths));
    raw_receipt.insert(
        "processed_handoff_paths".into(),
        json!(if req.status == "ingested" {
            handoff_paths.clone()
        } else {
            Vec::new()
        }),
    );
    raw_receipt.insert("promoted_card_targets".into(), json!(promoted));
    raw_receipt.insert("routed_document_targets".into(), json!(routed));
    raw_receipt.insert(
        "skipped_handoff_paths".into(),
        json!(if req.status == "skipped" {
            handoff_paths.clone()
        } else {
            Vec::new()
        }),
    );
    raw_receipt.insert(
        "failed_handoff_paths".into(),
        json!(if req.status == "failed" {
            handoff_paths
        } else {
            Vec::new()
        }),
    );
    raw_receipt.insert("malformed_handoff_paths".into(), json!([]));
    raw_receipt.insert("unreachable_sources".into(), json!([]));
    raw_receipt.insert("warning_events".into(), json!([]));
    raw_receipt.insert("warning_count".into(), json!(0));
    raw_receipt.insert("no_reply".into(), json!(false));
    raw_receipt.insert(
        "safe_summary".into(),
        json!(req.safe_summary.unwrap_or(&default_summary)),
    );
    raw_receipt.insert("log_path".into(), json!(req.log_path.unwrap_or("")));
    raw_receipt.insert("owner".into(), json!(owner_label));
    raw_receipt.insert(
        "recorded_by".into(),
        json!("brigade handoff receipt record"),
    );
    raw_receipt.insert("recorded_at".into(), json!(now));
    if let Ok(producer_run_id) = std::env::var("BRIGADE_RUN_ID") {
        let trimmed = producer_run_id.trim();
        if !trimmed.is_empty() {
            raw_receipt.insert("producer_run_id".into(), json!(trimmed));
        }
    }

    let normalized = normalize_ingest_receipt(target, &raw_receipt, None)
        .ok_or_else(|| Error::Invalid("failed to normalize ingest receipt".into()))?;
    let receipt_run_id = normalized.run_id.clone();
    let receipt_path = ingest_receipt_path(target, &receipt_run_id);
    let summary = normalized.summary();
    let drafts_json: Vec<Value> = selected.iter().map(HandoffDraft::to_json).collect();
    let owner_val = normalized.raw.get("owner").cloned().unwrap_or(Value::Null);

    Ok(json!({
        "target": target.to_string_lossy(),
        "status": req.status,
        "owner": owner_val,
        "would_write": false,
        "receipt_path": receipt_path.to_string_lossy(),
        "drafts": drafts_json,
        "run": Value::Object(normalized.raw),
        "summary": summary,
    }))
}

pub fn receipt_plan(req: &ReceiptRequest<'_>) -> Result<ReceiptReport> {
    let target = resolve_target_dir(req.target)?;
    let payload = build_receipt_plan_payload(&target, req)?;
    Ok(ReceiptReport {
        payload,
        recorded: false,
    })
}

pub fn receipt_record(req: &ReceiptRequest<'_>) -> Result<ReceiptReport> {
    let target = resolve_target_dir(req.target)?;
    let mut payload = build_receipt_plan_payload(&target, req)?;
    let receipt_path = PathBuf::from(
        payload
            .get("receipt_path")
            .and_then(Value::as_str)
            .unwrap_or(""),
    );
    if (receipt_path.exists() || fsio::is_symlink(&receipt_path)) && !req.force {
        return Err(Error::Invalid(format!(
            "handoff ingest receipt already exists: {}",
            receipt_path.display()
        )));
    }
    if let Some(run) = payload.get("run") {
        fsio::write_text_atomic(
            &receipt_path,
            &format!("{}\n", pyjson::dumps(run, Style::Indent2)),
        )?;
    }
    let archives = refresh_archive_ingest_outcomes(&target)?;
    if let Some(map) = payload.as_object_mut() {
        map.insert("would_write".into(), json!(true));
        map.insert("written".into(), json!(true));
        map.insert("archive_records_refreshed".into(), json!(archives.len()));
    }
    Ok(ReceiptReport {
        payload,
        recorded: true,
    })
}

// ---------------------------------------------------------------------------
// handoff reconcile
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct ReconcileReport {
    pub payload: Value,
}

impl ReconcileReport {
    pub fn to_json(&self) -> &Value {
        &self.payload
    }

    pub fn to_json_text(&self) -> String {
        pyjson::dumps(&self.payload, Style::Indent2)
    }

    pub fn to_text(&self) -> String {
        let target = self
            .payload
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or("");
        let receipt_path = self
            .payload
            .get("receipt_path")
            .and_then(Value::as_str)
            .unwrap_or("");
        let run = self.payload.get("run").and_then(Value::as_object);
        let run_id = run
            .and_then(|r| r.get("run_id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let len_of = |key: &str| {
            run.and_then(|r| r.get(key))
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0)
        };
        let warnings = run
            .and_then(|r| r.get("warning_count"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        [
            format!("handoff reconcile: {target}"),
            format!("receipt: {receipt_path}"),
            format!("run_id: {run_id}"),
            format!("processed: {}", len_of("processed_handoff_paths")),
            format!("skipped: {}", len_of("skipped_handoff_paths")),
            format!("failed: {}", len_of("failed_handoff_paths")),
            format!("warnings: {warnings}"),
        ]
        .join("\n")
    }
}

fn is_windows_drive_colon(value: &str, index: usize) -> bool {
    let bytes = value.as_bytes();
    index == 1
        && bytes.len() > 2
        && bytes[0].is_ascii_alphabetic()
        && matches!(bytes[2], b'/' | b'\\')
}

fn split_outcome_line(raw: &str) -> (Option<String>, Option<String>) {
    let mut value = py_trim(raw);
    if value.is_empty() {
        return (None, None);
    }
    let mut target_value = None;
    if let Some((left, right)) = value.split_once(" -> ") {
        value = left;
        let trimmed = py_trim(right);
        if !trimmed.is_empty() {
            target_value = Some(trimmed.to_string());
        }
    }
    if let Some((left, _)) = value.split_once(": ") {
        value = left;
    } else if let Some(idx) = value.find(':') {
        if !is_windows_drive_colon(value, idx) {
            value = &value[..idx];
        }
    }
    value = py_trim(value).trim_matches('`');
    if value.starts_with('[') {
        if let Some((_, rest)) = value.split_once(']') {
            value = py_trim(rest);
        }
    }
    let path_val = (!value.is_empty()).then(|| value.to_string());
    (path_val, target_value)
}

fn looks_unreachable(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    [
        "unreachable",
        "unavailable",
        "cannot reach",
        "could not reach",
        "timed out",
        "timeout",
        "no route",
    ]
    .iter()
    .any(|tok| lower.contains(tok))
}

fn looks_no_reply(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    upper.contains("NO_REPLY") || upper.contains("NO_UPDATES")
}

fn looks_malformed(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.starts_with("malformed ")
        || lower.starts_with("invalid ")
        || lower.starts_with("parse-error ")
        || lower.starts_with("parse error ")
        || lower.contains("malformed handoff")
        || lower.contains("invalid handoff")
}

fn safe_log_subject(line: &str) -> String {
    let subject = line.split_once(": ").map_or(line, |(left, _)| left);
    let trimmed = py_trim(subject);
    if trimmed.len() > 160 {
        trimmed.chars().take(160).collect()
    } else {
        trimmed.to_string()
    }
}

fn warning_event(category: &str, line: &str, line_number: usize) -> Value {
    json!({
        "category": category,
        "line_number": line_number,
        "subject": safe_log_subject(line),
    })
}

fn load_full_source_config(
    target: &Path,
    sources_override: Option<&Path>,
) -> Result<(SourceConfig, Option<PathBuf>)> {
    let path = match sources_override {
        Some(p) => {
            let expanded = fsio::expand_user(p);
            if expanded.is_absolute() {
                fsio::resolve(&expanded)
            } else {
                fsio::resolve(&target.join(expanded))
            }
        }
        None => target.join(SOURCES_REL),
    };
    if !path.is_file() {
        return Err(Error::Invalid(format!(
            "handoff source config not found: {}",
            path.display()
        )));
    }
    let watched = super::queue::load_sources(target, &path).map_err(Error::Invalid)?;
    let data = fsio::read_bounded(&path, fsio::MAX_STATE_BYTES).map_err(|e| match e {
        fsio::ReadError::TooLarge => Error::Invalid("source config file is too large".into()),
        fsio::ReadError::Io(err) => Error::Invalid(err.to_string()),
    })?;
    let payload: Value =
        serde_json::from_slice(&data).map_err(|e| Error::Invalid(format!("invalid JSON: {e}")))?;
    let ingestor = payload
        .get("ingestor")
        .and_then(Value::as_object)
        .and_then(|ing| {
            let log = ing
                .get("last_run_log")
                .or_else(|| ing.get("log_path"))
                .or_else(|| ing.get("latest_log"))
                .and_then(Value::as_str)
                .map(py_trim)
                .filter(|s| !s.is_empty())?;
            let log_path = {
                let p = fsio::expand_user(Path::new(log));
                if p.is_absolute() {
                    fsio::resolve(&p)
                } else {
                    fsio::resolve(&target.join(p))
                }
            };
            let stale_after_minutes = ing
                .get("stale_after_minutes")
                .and_then(Value::as_i64)
                .unwrap_or(DEFAULT_STALE_AFTER_MINUTES);
            let warning_patterns = ing
                .get("warning_patterns")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_else(|| {
                    DEFAULT_WARNING_PATTERNS
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect()
                });
            Some(super::diagnostics::IngestorConfig {
                log_path,
                stale_after_minutes,
                warning_patterns,
            })
        });
    Ok((SourceConfig { watched, ingestor }, Some(path)))
}

fn parse_ingestor_log_receipt(
    target: &Path,
    config: &SourceConfig,
    log_path: &Path,
    text: &str,
) -> Map<String, Value> {
    static WARNING_NUM: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)Warnings?:\s*(\d+)").expect("static regex"));

    let timestamp = fs::metadata(log_path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs_f64())
        .unwrap_or_else(pytime::now_seconds);

    let digest = &sha1_hex(text.as_bytes())[..10];
    let stamp = pytime::compact_stamp_from_seconds(timestamp).replace('-', "");
    let run_id = format!("handoff-ingest-{stamp}-{digest}");

    let mut processed: Vec<String> = Vec::new();
    let mut promoted: Vec<Value> = Vec::new();
    let mut routed: Vec<Value> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut failed: Vec<String> = Vec::new();
    let mut malformed: Vec<String> = Vec::new();
    let mut unreachable: Vec<String> = Vec::new();
    let mut warning_events: Vec<Value> = Vec::new();
    let mut warning_count: usize = 0;
    let mut no_reply = false;

    for (idx, line) in py_splitlines(text).iter().enumerate() {
        let line_number = idx + 1;
        let stripped = py_trim(line);
        if stripped.is_empty() {
            continue;
        }
        let lower = stripped.to_ascii_lowercase();
        if lower.starts_with("warnings:") || lower.starts_with("warning:") {
            let count = WARNING_NUM
                .captures(stripped)
                .and_then(|c| c.get(1))
                .and_then(|m| m.as_str().parse::<usize>().ok())
                .unwrap_or(1);
            warning_count += count;
            warning_events.push(warning_event("warning-summary", stripped, line_number));
            continue;
        }
        if looks_no_reply(stripped) {
            no_reply = true;
            warning_events.push(warning_event("no-reply", stripped, line_number));
        }
        if lower.starts_with("promoted ") || lower.starts_with("promote ") {
            if let Some((_, rest)) = stripped.split_once(' ') {
                let (path_val, target_val) = split_outcome_line(rest);
                if let Some(p) = path_val {
                    promoted.push(json!({"handoff_path": p, "target": target_val}));
                    if !processed.contains(&p) {
                        processed.push(p);
                    }
                }
            }
            continue;
        }
        if lower.starts_with("routed ") || lower.starts_with("route ") {
            if let Some((_, rest)) = stripped.split_once(' ') {
                let (path_val, target_val) = split_outcome_line(rest);
                if let Some(p) = path_val {
                    routed.push(json!({"handoff_path": p, "target": target_val}));
                    if !processed.contains(&p) {
                        processed.push(p);
                    }
                }
            }
            continue;
        }
        if lower.starts_with("processed ") || lower.starts_with("ingested ") {
            if let Some((_, rest)) = stripped.split_once(' ') {
                let (path_val, _) = split_outcome_line(rest);
                if let Some(p) = path_val {
                    if p.ends_with(".md") && !processed.contains(&p) {
                        processed.push(p);
                    }
                }
            }
            continue;
        }
        if lower.starts_with("skip ")
            || lower.starts_with("skipped ")
            || lower.starts_with("promote-skip ")
            || lower.starts_with("route-skip ")
        {
            if let Some((_, rest)) = stripped.split_once(' ') {
                let (path_val, _) = split_outcome_line(rest);
                if let Some(p) = path_val {
                    skipped.push(p);
                }
            }
            warning_events.push(warning_event("skip", stripped, line_number));
            continue;
        }
        if lower.starts_with("fail ") || lower.starts_with("failed ") || lower.starts_with("error ")
        {
            if let Some((_, rest)) = stripped.split_once(' ') {
                let (path_val, _) = split_outcome_line(rest);
                if let Some(p) = path_val {
                    failed.push(p);
                }
            }
            warning_events.push(warning_event("failed", stripped, line_number));
            continue;
        }
        if looks_malformed(stripped) {
            let rest = stripped.split_once(' ').map_or(stripped, |(_, r)| r);
            let (path_val, _) = split_outcome_line(rest);
            if let Some(p) = path_val {
                malformed.push(p);
            }
            warning_events.push(warning_event("malformed", stripped, line_number));
            continue;
        }
        if looks_unreachable(stripped) {
            unreachable.push(safe_log_subject(stripped));
            warning_events.push(warning_event("source-unreachable", stripped, line_number));
        }
    }

    if no_reply && warning_count == 0 {
        warning_count = 1;
    }
    let concrete_warnings = warning_events
        .iter()
        .filter(|e| e.get("category").and_then(Value::as_str) != Some("warning-summary"))
        .count();
    if !warning_events.is_empty() && warning_count < concrete_warnings {
        warning_count = concrete_warnings;
    }
    let inbox_paths: Vec<String> = config
        .watched
        .iter()
        .map(|w: &WatchedInbox| w.root.join(&w.inbox).to_string_lossy().into_owned())
        .collect();
    let safe_summary = format!(
        "processed={}, skipped={}, failed={}, malformed={}, unreachable={}, warnings={}",
        processed.len(),
        skipped.len(),
        failed.len(),
        malformed.len(),
        unreachable.len(),
        warning_count
    );
    let iso = pytime::iso_offset_from_seconds(timestamp);
    let mut receipt = Map::new();
    receipt.insert("run_id".into(), json!(run_id));
    receipt.insert("started_at".into(), json!(iso));
    receipt.insert("completed_at".into(), json!(iso));
    receipt.insert("source_root".into(), json!(target.to_string_lossy()));
    receipt.insert("inbox_paths".into(), json!(inbox_paths));
    receipt.insert("processed_handoff_paths".into(), json!(processed));
    receipt.insert("promoted_card_targets".into(), json!(promoted));
    receipt.insert("routed_document_targets".into(), json!(routed));
    receipt.insert("skipped_handoff_paths".into(), json!(skipped));
    receipt.insert("failed_handoff_paths".into(), json!(failed));
    receipt.insert("malformed_handoff_paths".into(), json!(malformed));
    receipt.insert("unreachable_sources".into(), json!(unreachable));
    receipt.insert("no_reply".into(), json!(no_reply));
    receipt.insert("warning_events".into(), json!(warning_events));
    receipt.insert("warning_count".into(), json!(warning_count));
    receipt.insert("safe_summary".into(), json!(safe_summary));
    receipt.insert("log_path".into(), json!(log_path.to_string_lossy()));
    normalize_ingest_receipt(target, &receipt, None)
        .map(|r| r.raw)
        .unwrap_or(receipt)
}

pub fn reconcile_ingestor(target: &Path, sources: Option<&Path>) -> Result<ReconcileReport> {
    let target = resolve_target_dir(target)?;
    let (config, sources_path) = load_full_source_config(&target, sources)?;
    let Some(ingestor) = &config.ingestor else {
        return Err(Error::Invalid(
            "ingestor.last_run_log is not configured".into(),
        ));
    };
    let log_path = &ingestor.log_path;
    if !log_path.is_file() {
        return Err(Error::NotFound(format!(
            "ingestor last_run_log not found: {}",
            log_path.display()
        )));
    }
    let data = fsio::read_bounded(log_path, fsio::MAX_STATE_BYTES).map_err(|err| match err {
        fsio::ReadError::TooLarge => Error::NotFound("cannot read ingestor log: too large".into()),
        fsio::ReadError::Io(e) => Error::NotFound(format!("cannot read ingestor log: {e}")),
    })?;
    let text = fsio::decode_replace(&data);
    let receipt = parse_ingestor_log_receipt(&target, &config, log_path, &text);
    let run_id = receipt
        .get("run_id")
        .and_then(Value::as_str)
        .unwrap_or("handoff-ingest");
    let receipt_path = ingest_receipt_path(&target, run_id);
    let run_val = Value::Object(receipt);
    fsio::write_text_atomic(
        &receipt_path,
        &format!("{}\n", pyjson::dumps(&run_val, Style::Indent2)),
    )?;
    let archives = refresh_archive_ingest_outcomes(&target)?;
    let payload = json!({
        "target": target.to_string_lossy(),
        "sources_path": sources_path.map(|p| p.to_string_lossy().into_owned()),
        "receipt_path": receipt_path.to_string_lossy(),
        "run": run_val,
        "archive_records_refreshed": archives.len(),
    });
    Ok(ReconcileReport { payload })
}

// ---------------------------------------------------------------------------
// handoff migrate
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct MigrateReport {
    pub payload: Value,
}

impl MigrateReport {
    pub fn to_json(&self) -> &Value {
        &self.payload
    }

    pub fn to_json_text(&self) -> String {
        pyjson::dumps(&self.payload, Style::Indent2)
    }

    pub fn to_text(&self) -> String {
        let target = self
            .payload
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or("");
        let apply = self
            .payload
            .get("apply")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let apply_str = if apply { "True" } else { "False" };
        let items = self
            .payload
            .get("items")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let migratable = self
            .payload
            .get("migratable_count")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let blocked = self
            .payload
            .get("blocked_count")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let unmigratable = self
            .payload
            .get("unmigratable_count")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let mut lines = vec![
            format!("handoff migrate: {target}"),
            format!("apply: {apply_str}"),
            format!(
                "items: {} (migratable={migratable}, blocked={blocked}, unmigratable={unmigratable})",
                items.len()
            ),
        ];
        for item in items.iter().take(15) {
            let file = item.get("file").and_then(Value::as_str).unwrap_or("");
            let status = item.get("status").and_then(Value::as_str).unwrap_or("");
            let extra = item
                .get("missing")
                .and_then(Value::as_array)
                .filter(|arr| !arr.is_empty())
                .map(|arr| {
                    let parts: Vec<&str> = arr.iter().take(4).filter_map(Value::as_str).collect();
                    format!(" missing: {}", parts.join(", "))
                })
                .unwrap_or_default();
            lines.push(format!("- {file} [{status}]{extra}"));
        }
        if let Some(receipt) = self.payload.get("receipt_path").and_then(Value::as_str) {
            lines.push(format!("receipt: {receipt}"));
        }
        let next = self
            .payload
            .get("next_command")
            .and_then(Value::as_str)
            .unwrap_or("brigade handoff lint");
        lines.push(format!("next_command: {next}"));
        lines.join("\n")
    }
}

fn loose_field(text: &str, name: &str) -> Option<String> {
    let pattern = format!(
        r"(?im)^\s*[-*]?\s*\**{}\**\s*:\s*(.+)$",
        regex::escape(name)
    );
    let re = RegexBuilder::new(&pattern).build().ok()?;
    let caps = re.captures(text)?;
    let val = py_trim(caps.get(1)?.as_str());
    (!val.is_empty()).then(|| val.to_string())
}

fn migrate_extract(text: &str) -> (BTreeMap<&'static str, String>, Vec<String>) {
    let raw_sections = parse_sections(text);
    let canonical = canonicalize(&raw_sections);
    let sections = &canonical.sections;
    let section_value = |name: &str| -> String {
        sections
            .get(name)
            .map(|v| py_trim(v).to_string())
            .unwrap_or_default()
    };
    let field = |name: &str| -> String {
        let s = section_value(name);
        if !s.is_empty() {
            s
        } else {
            loose_field(text, name).unwrap_or_default()
        }
    };
    let action_raw = field("Recommended memory action");
    let action = py_splitlines(&action_raw)
        .first()
        .map(|s| py_trim(s).to_ascii_lowercase())
        .unwrap_or_default();
    let mut extracted = BTreeMap::new();
    extracted.insert("type", field("Type"));
    extracted.insert("title", field("Title"));
    extracted.insert("summary", field("Summary"));
    extracted.insert("action", action.clone());
    extracted.insert("target_card", field("Target card"));
    extracted.insert("target_document", field("Target document"));
    extracted.insert("card_content", section_value("Suggested card content"));
    extracted.insert(
        "document_content",
        section_value("Suggested document content"),
    );

    let mut missing = Vec::new();
    for key in ["type", "title", "summary"] {
        if extracted.get(key).is_none_or(String::is_empty) {
            missing.push(key.to_string());
        }
    }
    if !HANDOFF_ACTIONS.contains(&action.as_str()) {
        missing.push("recommended memory action".to_string());
    } else if CARD_ACTIONS.contains(&action.as_str()) {
        if extracted.get("target_card").is_none_or(String::is_empty) {
            missing.push("target card".to_string());
        }
        if extracted.get("card_content").is_none_or(String::is_empty) {
            missing.push("suggested card content".to_string());
        }
    } else {
        if extracted
            .get("target_document")
            .is_none_or(String::is_empty)
        {
            missing.push("target document".to_string());
        }
        if extracted
            .get("document_content")
            .is_none_or(String::is_empty)
        {
            missing.push("suggested document content".to_string());
        }
    }
    (extracted, missing)
}

fn resolve_inbox_arg(target: &Path, inbox: &str) -> PathBuf {
    let trimmed = py_trim(inbox);
    let label = if trimmed.is_empty() {
        DEFAULT_DRAFT_INBOX
    } else {
        WRITER_INBOXES
            .iter()
            .find(|(h, _)| *h == trimmed)
            .map_or(trimmed, |(_, rel)| *rel)
    };
    let p = fsio::expand_user(Path::new(label));
    if p.is_absolute() {
        fsio::resolve(&p)
    } else {
        fsio::resolve(&target.join(p))
    }
}

pub fn migrate_handoffs(target: &Path, inbox: Option<&str>, apply: bool) -> Result<MigrateReport> {
    let target = resolve_target_dir(target)?;
    let inbox_paths: Vec<PathBuf> = match inbox {
        Some(spec) => vec![resolve_inbox_arg(&target, spec)],
        None => WRITER_INBOXES
            .iter()
            .map(|(_, rel)| target.join(rel))
            .filter(|p| p.is_dir())
            .collect(),
    };

    let mut items: Vec<Value> = Vec::new();
    let mut migrated: usize = 0;

    for inbox_path in &inbox_paths {
        let Ok(entries) = fs::read_dir(inbox_path) else {
            continue;
        };
        let mut md_files: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.is_file()
                    && !fsio::is_symlink(p)
                    && p.extension().and_then(|e| e.to_str()) == Some("md")
                    && p.file_name().and_then(|n| n.to_str()) != Some(IGNORED_HANDOFF_NAME)
            })
            .collect();
        md_files.sort();

        for path in md_files {
            if lint_file(&path, &mut LintContext::default()).valid {
                continue;
            }
            let rel = path
                .strip_prefix(&target)
                .unwrap_or(&path)
                .to_string_lossy()
                .into_owned();
            let raw = match fsio::read_bounded(&path, fsio::MAX_HANDOFF_BYTES) {
                Ok(data) => data,
                Err(_) => continue,
            };
            let text = fsio::decode_replace(&raw);
            if scan_untrusted(&text).flagged {
                items.push(json!({
                    "file": rel,
                    "status": "blocked-injection",
                    "detail": "carries prompt-injection signals; review manually before any conversion",
                }));
                continue;
            }
            let (extracted, missing) = migrate_extract(&text);
            if !missing.is_empty() {
                items.push(json!({
                    "file": rel,
                    "status": "unmigratable",
                    "missing": missing,
                }));
                continue;
            }
            let action = extracted["action"].clone();
            let suggested_content = if CARD_ACTIONS.contains(&action.as_str()) {
                extracted["card_content"].as_str()
            } else {
                extracted["document_content"].as_str()
            };
            let rendered = render_handoff_draft(&DraftText {
                handoff_type: &extracted["type"],
                title: &extracted["title"],
                summary: &extracted["summary"],
                facts: &[],
                evidence: &[],
                action: &action,
                target_card: (!extracted["target_card"].is_empty())
                    .then_some(extracted["target_card"].as_str()),
                target_document: (!extracted["target_document"].is_empty())
                    .then_some(extracted["target_document"].as_str()),
                suggested_content,
                expected_sha: "",
                superseded_preference: None,
            });
            let mut item = Map::new();
            item.insert("file".into(), json!(rel));
            item.insert("status".into(), json!("migratable"));
            item.insert("action".into(), json!(action));

            if apply {
                let originals = inbox_path.join("migrated-originals");
                fs::create_dir_all(&originals)?;
                let fname = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| Error::Invalid("invalid handoff file name".into()))?;
                let mut backup = originals.join(fname);
                if backup.exists() || fsio::is_symlink(&backup) {
                    let stem = path
                        .file_stem()
                        .and_then(|n| n.to_str())
                        .unwrap_or("handoff");
                    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("md");
                    let mut idx = 2usize;
                    loop {
                        let candidate = originals.join(format!("{stem}-{idx}.{ext}"));
                        if !candidate.exists() && !fsio::is_symlink(&candidate) {
                            backup = candidate;
                            break;
                        }
                        idx += 1;
                    }
                }
                #[cfg(unix)]
                let orig_mode = fs::symlink_metadata(&path).ok().map(|m| {
                    use std::os::unix::fs::PermissionsExt;
                    m.permissions().mode() & 0o777
                });
                write_raw_atomic(&backup, &raw)?;
                fsio::write_text_atomic(&path, &rendered)?;
                let converted = lint_file(&path, &mut LintContext::default());
                if !converted.valid {
                    write_raw_atomic(&path, &raw)?;
                    #[cfg(unix)]
                    if let Some(mode) = orig_mode {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(mode));
                    }
                    let _ = fs::remove_file(&backup);
                    item.insert("status".into(), json!("unmigratable"));
                    item.insert("missing".into(), json!(converted.errors));
                } else {
                    #[cfg(unix)]
                    if let Some(mode) = orig_mode {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(mode));
                    }
                    item.insert("status".into(), json!("migrated"));
                    migrated += 1;
                }
            }
            items.push(Value::Object(item));
        }
    }

    let mut receipt_path: Option<PathBuf> = None;
    if apply && migrated > 0 {
        let migrations_dir = state_root(&target).join("migrations");
        fs::create_dir_all(&migrations_dir)?;
        let stamp = timestamp_id(pytime::now_seconds())
            .trim_end_matches('Z')
            .to_string();
        let mut path = migrations_dir.join(format!("{stamp}.json"));
        let mut suffix = 2usize;
        while path.exists() || fsio::is_symlink(&path) {
            path = migrations_dir.join(format!("{stamp}-{suffix}.json"));
            suffix += 1;
        }
        let receipt = json!({
            "target": target.to_string_lossy(),
            "migrated_count": migrated,
            "items": items,
        });
        fsio::write_text_atomic(
            &path,
            &format!("{}\n", pyjson::dumps(&receipt, Style::Indent2)),
        )?;
        receipt_path = Some(path);
    }

    let migratable_count = items
        .iter()
        .filter(|i| {
            matches!(
                i.get("status").and_then(Value::as_str),
                Some("migratable" | "migrated")
            )
        })
        .count();
    let blocked_count = items
        .iter()
        .filter(|i| i.get("status").and_then(Value::as_str) == Some("blocked-injection"))
        .count();
    let unmigratable_count = items
        .iter()
        .filter(|i| i.get("status").and_then(Value::as_str) == Some("unmigratable"))
        .count();
    let next_command = if !apply
        && items
            .iter()
            .any(|i| i.get("status").and_then(Value::as_str) == Some("migratable"))
    {
        "brigade handoff migrate --apply"
    } else {
        "brigade handoff lint"
    };

    let payload = json!({
        "target": target.to_string_lossy(),
        "apply": apply,
        "item_count": items.len(),
        "migratable_count": migratable_count,
        "migrated_count": migrated,
        "blocked_count": blocked_count,
        "unmigratable_count": unmigratable_count,
        "receipt_path": receipt_path.map(|p| p.to_string_lossy().into_owned()),
        "items": items,
        "next_command": next_command,
    });
    Ok(MigrateReport { payload })
}

// ---------------------------------------------------------------------------
// handoff sources init
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct SourcesInitReport {
    pub payload: Value,
    pub stderr_note: Option<String>,
}

impl SourcesInitReport {
    pub fn to_json(&self) -> &Value {
        &self.payload
    }

    pub fn to_json_text(&self) -> String {
        pyjson::dumps(&self.payload, Style::Indent2)
    }

    pub fn to_text(&self) -> String {
        let path = self
            .payload
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or("");
        let inboxes: Vec<&str> = self
            .payload
            .get("inboxes")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let inbox_str = if inboxes.is_empty() {
            "(none)".to_string()
        } else {
            inboxes.join(", ")
        };
        [
            format!("handoff_sources: {path}"),
            format!("inboxes: {inbox_str}"),
            "next_command: brigade handoff doctor".to_string(),
        ]
        .join("\n")
    }
}

fn harness_inboxes(harnesses: &[String]) -> Result<Vec<String>> {
    let mut ids = Vec::new();
    for raw in harnesses {
        for part in raw.split(',') {
            let trimmed = py_trim(part).to_ascii_lowercase();
            if !trimmed.is_empty() && !ids.contains(&trimmed) {
                ids.push(trimmed);
            }
        }
    }
    if ids.is_empty() {
        return Err(Error::Invalid(
            "--harnesses requires at least one harness id".into(),
        ));
    }
    const READER_ONLY_HARNESSES: &[&str] = &["openclaw"];
    let mut inboxes = Vec::new();
    let mut unknown = Vec::new();
    for id in &ids {
        if let Some((_, rel)) = WRITER_INBOXES.iter().find(|(h, _)| h == id) {
            inboxes.push((*rel).to_string());
        } else if !READER_ONLY_HARNESSES.contains(&id.as_str()) {
            unknown.push(id.clone());
        }
    }
    if !unknown.is_empty() {
        let mut valid: Vec<&str> = WRITER_INBOXES
            .iter()
            .map(|(h, _)| *h)
            .chain(READER_ONLY_HARNESSES.iter().copied())
            .collect();
        valid.sort();
        return Err(Error::Invalid(format!(
            "unknown harness id(s) for --harnesses: {}. Valid ids: {}",
            unknown.join(", "),
            valid.join(", ")
        )));
    }
    if inboxes.is_empty() {
        return Err(Error::Invalid(format!(
            "--harnesses names no harness with a memory-handoff inbox: {}",
            ids.join(", ")
        )));
    }
    Ok(inboxes)
}

fn merge_local_source_inboxes(
    existing: Value,
    inbox_values: &[String],
) -> Result<(Value, bool, Vec<String>)> {
    let mut root = match existing {
        Value::Object(map) => map,
        _ => return Err(Error::Invalid("root must be a JSON object".into())),
    };
    let sources = root
        .get_mut("sources")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| Error::Invalid("sources must be a list".into()))?;
    let mut written = false;
    let mut effective: Vec<String> = Vec::new();
    let mut found_local = false;
    for entry in sources.iter_mut() {
        let is_local = match entry {
            Value::String(s) => s == ".",
            Value::Object(obj) => obj.get("root").and_then(Value::as_str).unwrap_or(".") == ".",
            _ => false,
        };
        if !is_local {
            continue;
        }
        found_local = true;
        if let Value::String(_) = entry {
            *entry = json!({
                "root": ".",
                "inboxes": WRITER_INBOXES.iter().map(|(_, r)| *r).collect::<Vec<_>>(),
            });
            written = true;
        }
        if let Value::Object(obj) = entry {
            let arr = obj
                .entry("inboxes".to_string())
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .ok_or_else(|| Error::Invalid("sources[].inboxes must be a list".into()))?;
            for item in arr.iter().filter_map(Value::as_str) {
                if !effective.iter().any(|e| e == item) {
                    effective.push(item.to_string());
                }
            }
            for inbox in inbox_values {
                if !effective.iter().any(|e| e == inbox) {
                    effective.push(inbox.clone());
                    arr.push(json!(inbox));
                    written = true;
                }
            }
        }
        break;
    }
    if !found_local {
        sources.push(json!({
            "root": ".",
            "inboxes": inbox_values,
        }));
        effective = inbox_values.to_vec();
        written = true;
    }
    Ok((Value::Object(root), written, effective))
}

pub fn sources_init(
    target: &Path,
    force: bool,
    inboxes: Option<&[String]>,
    harnesses: Option<&[String]>,
) -> Result<SourcesInitReport> {
    let target = resolve_target_dir(target)?;
    if harnesses.is_some() && inboxes.is_some() {
        return Err(Error::Invalid(
            "pass either inboxes or --harnesses, not both".into(),
        ));
    }
    let inbox_values: Vec<String> = if let Some(h) = harnesses {
        harness_inboxes(h)?
    } else if let Some(i) = inboxes {
        i.to_vec()
    } else {
        let mut defaults: Vec<String> = WRITER_INBOXES
            .iter()
            .map(|(_, rel)| (*rel).to_string())
            .collect();
        if let Ok(selected) = super::origin::selection_writer_inbox_rels(&target) {
            if !selected.is_empty() && target.join(".brigade/config.json").is_file() {
                defaults = selected;
            }
        }
        defaults
    };

    let path = target.join(SOURCES_REL);
    if fsio::is_symlink(&path) {
        return Err(Error::Invalid(format!(
            "invalid handoff source config {}: symlinked config path refused",
            path.display()
        )));
    }
    let (payload, written, effective_inboxes) = if path.exists() && !force {
        let raw = fsio::read_bounded(&path, fsio::MAX_STATE_BYTES).map_err(|e| match e {
            fsio::ReadError::TooLarge => Error::Invalid(format!(
                "invalid handoff source config {}: too large",
                path.display()
            )),
            fsio::ReadError::Io(err) => Error::Invalid(format!(
                "invalid handoff source config {}: {err}",
                path.display()
            )),
        })?;
        let existing: Value = serde_json::from_slice(&raw).map_err(|e| {
            Error::Invalid(format!(
                "invalid handoff source config {}: {e}",
                path.display()
            ))
        })?;
        merge_local_source_inboxes(existing, &inbox_values).map_err(|e| {
            Error::Invalid(format!(
                "invalid handoff source config {}: {e}",
                path.display()
            ))
        })?
    } else {
        let doc = json!({
            "_description": "Local handoff source coverage. Relative roots resolve from this repo or workspace target.",
            "canonical_owner": "openclaw",
            "ingestor": {
                "last_run_log": ".brigade/handoff-ingest/latest.log",
                "stale_after_minutes": DEFAULT_STALE_AFTER_MINUTES,
                "warning_patterns": DEFAULT_WARNING_PATTERNS,
            },
            "sources": [
                {
                    "root": ".",
                    "inboxes": inbox_values,
                }
            ],
        });
        (doc, true, inbox_values.clone())
    };

    if written {
        fsio::write_text_atomic(
            &path,
            &format!("{}\n", pyjson::dumps(&payload, Style::Indent2)),
        )?;
    }

    let stderr_note = if harnesses.is_some() && !force {
        let extra: Vec<&str> = effective_inboxes
            .iter()
            .filter(|i| !inbox_values.contains(i))
            .map(String::as_str)
            .collect();
        (!extra.is_empty()).then(|| {
            format!(
                "note: the existing source file also covers {}. --harnesses adds inboxes and does not remove any.",
                extra.join(", ")
            )
        })
    } else {
        None
    };

    let output = json!({
        "target": target.to_string_lossy(),
        "path": path.to_string_lossy(),
        "written": written,
        "inboxes": effective_inboxes,
    });
    Ok(SourcesInitReport {
        payload: output,
        stderr_note,
    })
}
