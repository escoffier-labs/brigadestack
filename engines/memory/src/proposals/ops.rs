//! Typed v2 delta operations, block addressing, and frontmatter helpers
//! (`memory_proposal_v2_ops.py`, `preference_replace.py`).

use crate::care::anchor::{anchor_text, body_offset, extract_blocks, read_reservations};
use crate::care::frontmatter::care_frontmatter;
use crate::frontmatter::Frontmatter;
use crate::pyjson::{self, Style};
use regex::Regex;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

pub const MAX_CARD_BYTES: usize = 256 * 1024;
pub const MAX_STATE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_LIST: usize = 64;
pub const MAX_FILES: usize = 1024;
pub const MAX_INDEXES: usize = 32;
pub const MAX_REASON_BYTES: usize = 4096;
pub const MAX_ANCHORS: usize = 4096;
pub const MAX_SOURCES: usize = 8;

static ANCHOR_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^c-[0-9a-f]{6}$").expect("static regex"));
static ANCHOR_SUFFIX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r" \^(c-[0-9a-f]{6})[ \t]*$").expect("static regex"));

#[derive(Debug, Clone)]
pub struct ProposalError {
    pub message: String,
    pub exit_code: i32,
}

impl ProposalError {
    pub fn input(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            exit_code: 2,
        }
    }

    pub fn state(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            exit_code: 1,
        }
    }

    pub fn with_exit(mut self, exit_code: i32) -> Self {
        self.exit_code = exit_code;
        self
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn canonical_json_bytes(value: &Value) -> Vec<u8> {
    let mut s = pyjson::dumps_utf8(value, Style::Compact);
    s.push('\n');
    s.into_bytes()
}

pub fn check_clean(text: &str) -> Result<(), ProposalError> {
    if crate::untrusted::scan_untrusted(text).flagged {
        return Err(ProposalError::input(
            "injection scan denied proposed material",
        ));
    }
    Ok(())
}

pub fn check_reason(reason: &str) -> Result<String, ProposalError> {
    if reason.trim().is_empty() || reason.len() > MAX_REASON_BYTES {
        return Err(ProposalError::input("reason must be nonempty and bounded"));
    }
    check_clean(reason)?;
    Ok(reason.to_string())
}

pub fn check_relative(rel: &str) -> Result<String, ProposalError> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.ends_with('/')
        || rel.contains('\\')
        || rel.contains("//")
        || rel.contains('\0')
    {
        return Err(ProposalError::input(
            "path must be a clean relative POSIX path",
        ));
    }
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ProposalError::input(
                "path must not contain traversal segments",
            ));
        }
    }
    Ok(rel.to_string())
}

#[derive(Debug, Clone)]
pub struct ClaimBlockView {
    pub start: usize,
    pub end: usize,
    pub text: String,
    pub block_id: Option<String>,
    pub sha256: String,
}

pub fn blocks(text: &str) -> Result<Vec<ClaimBlockView>, ProposalError> {
    let raw = extract_blocks(text)
        .map_err(|e| ProposalError::input(format!("invalid claim blocks: {e}")))?;
    let mut out = Vec::with_capacity(raw.len());
    for b in raw {
        let slice = text[b.start_byte..b.end_byte].to_string();
        let digest = sha256_hex(slice.as_bytes());
        out.push(ClaimBlockView {
            start: b.start_byte,
            end: b.end_byte,
            text: slice,
            block_id: b.block_id,
            sha256: digest,
        });
    }
    Ok(out)
}

pub fn reservations(text: &str) -> Result<BTreeSet<String>, ProposalError> {
    read_reservations(text)
        .map_err(|e| ProposalError::input(format!("invalid claim anchor reservations: {e}")))
}

pub fn anchor_card_text(text: &str, path: &str) -> Result<String, ProposalError> {
    match anchor_text(text, path) {
        Ok((updated, _)) => Ok(updated),
        Err("opaque") => Ok(text.to_string()),
        Err(err) => Err(ProposalError::input(format!("cannot anchor card: {err}"))),
    }
}

pub fn claim_body(text: &str) -> String {
    let offset = body_offset(text);
    let raw_body = &text[offset..];
    if raw_body.contains("brigade:human-owned") {
        let mut out = String::with_capacity(raw_body.len());
        for segment in raw_body.split_inclusive('\n') {
            let (line, nl) = match segment.strip_suffix('\n') {
                Some(l) => (l, "\n"),
                None => (segment, ""),
            };
            let stripped = ANCHOR_SUFFIX_RE.replace(line, "");
            out.push_str(&stripped);
            out.push_str(nl);
        }
        return out;
    }
    let mut body = raw_body.to_string();
    if let Ok(list) = blocks(text) {
        for b in list.into_iter().rev() {
            if let Some(m) = ANCHOR_SUFFIX_RE.find(&b.text) {
                let start = b.start + m.start() - offset;
                let end = b.start + m.end() - offset;
                if end <= body.len() {
                    body.replace_range(start..end, "");
                }
            }
        }
    }
    body
}

fn format_frontmatter_value(value: &Value) -> String {
    match value {
        Value::String(s) => {
            if s.is_empty()
                || s.contains('\n')
                || s.contains(':')
                || s.contains('#')
                || s.starts_with(['[', '{', '"', '\'', ' '])
            {
                pyjson::dumps(value, Style::Default)
            } else {
                s.clone()
            }
        }
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::Number(n) => n.to_string(),
        Value::Array(_) | Value::Object(_) => pyjson::dumps(value, Style::Default),
        Value::Null => "null".to_string(),
    }
}

pub fn update_metadata(text: &str, fields: &BTreeMap<String, Value>) -> String {
    let offset = body_offset(text);
    let header = if offset > 0 {
        &text[..offset]
    } else {
        "---\n---\n"
    };
    let ending = if header.starts_with("---\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let norm = header.replace("\r\n", "\n");
    let trimmed = norm.strip_suffix('\n').unwrap_or(&norm);
    let mut lines: Vec<String> = trimmed.split('\n').map(str::to_string).collect();
    if lines.len() < 2 {
        lines = vec!["---".to_string(), "---".to_string()];
    }
    let mut closing = lines.len() - 1;
    for (key, value) in fields {
        let rendered = format!("{key}: {}", format_frontmatter_value(value));
        if let Some(idx) = (1..closing).find(|&i| {
            lines[i]
                .split_once(':')
                .is_some_and(|(k, _)| k.trim() == key.as_str())
        }) {
            lines[idx] = rendered;
        } else {
            lines.insert(closing, rendered);
            closing += 1;
        }
    }
    let mut updated = lines.join("\n");
    updated.push('\n');
    let rendered_header = if ending == "\r\n" {
        updated.replace('\n', "\r\n")
    } else {
        updated
    };
    format!("{rendered_header}{}", &text[offset..])
}

pub fn append_history(text: &str, old: &str, now: Option<&str>) -> String {
    let cleaned = ANCHOR_SUFFIX_RE.replace(old.trim_end_matches(['\r', '\n']), "");
    let flat = cleaned.lines().collect::<Vec<_>>().join(" ");
    let suffix = match now {
        Some(n) => format!(", now {n}"),
        None => String::new(),
    };
    format!(
        "{}\n\npreviously {flat}{suffix}\n",
        text.trim_end_matches(['\r', '\n'])
    )
}

fn evidence_refs_from_meta(meta: &Frontmatter) -> Vec<String> {
    let mut refs = Vec::new();
    for key in ["evidence", "evidence_references", "source_evidence"] {
        match meta.get(key) {
            Some(crate::frontmatter::Value::Lit(crate::frontmatter::Lit::Str(ps))) => {
                let s = ps.text.trim();
                if !s.is_empty() && !s.starts_with(['[', '{']) {
                    refs.push(s.to_string());
                }
            }
            Some(crate::frontmatter::Value::Lit(crate::frontmatter::Lit::List(arr))) => {
                for item in arr {
                    if let crate::frontmatter::Lit::Str(ps) = item {
                        let s = ps.text.trim();
                        if !s.is_empty() {
                            refs.push(s.to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    refs
}

pub fn parse_card_meta(text: &str) -> Result<Frontmatter, ProposalError> {
    let norm = text.replace("\r\n", "\n");
    let (fm, valid) = care_frontmatter(&norm);
    if norm.trim_start().starts_with("---") && !valid {
        return Err(ProposalError::input("malformed canonical frontmatter"));
    }
    Ok(fm)
}

pub fn apply_v2_op(
    target: &Path,
    texts: &mut BTreeMap<String, Option<String>>,
    op: &Map<String, Value>,
    resolved: &BTreeSet<String>,
) -> Result<(), ProposalError> {
    let kind = op
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| ProposalError::input("invalid typed op schema"))?;
    let expected_extras: &[&str] = match kind {
        "append_evidence" => &["evidence_ids"],
        "replace_block" => &["text"],
        "remove_block" => &[],
        "add_previously" => &["text"],
        "supersede_card" | "merge_exact_duplicates" => &["other_card"],
        _ => return Err(ProposalError::input("invalid typed op schema")),
    };
    let mut expected: BTreeSet<&str> = ["type", "card_path", "block_id", "expected_block_hash"]
        .into_iter()
        .collect();
    for e in expected_extras {
        expected.insert(*e);
    }
    let actual: BTreeSet<&str> = op
        .keys()
        .map(String::as_str)
        .filter(|k| !(kind == "append_evidence" && *k == "last_consolidated"))
        .collect();
    if actual != expected {
        return Err(ProposalError::input("invalid typed op schema"));
    }

    let card_path_raw = op
        .get("card_path")
        .and_then(Value::as_str)
        .ok_or_else(|| ProposalError::input("invalid typed op schema"))?;
    let path = check_relative(card_path_raw)?;
    let text = texts
        .get(&path)
        .and_then(|opt| opt.as_ref())
        .cloned()
        .ok_or_else(|| ProposalError::input("op addresses a removed or unknown card"))?;

    let block_id = op
        .get("block_id")
        .and_then(Value::as_str)
        .ok_or_else(|| ProposalError::input("op block id is not a valid claim anchor"))?;
    if !ANCHOR_ID_RE.is_match(block_id) {
        return Err(ProposalError::input(
            "op block id is not a valid claim anchor",
        ));
    }
    let expected_hash = op
        .get("expected_block_hash")
        .and_then(Value::as_str)
        .ok_or_else(|| ProposalError::input("block id or expected block hash mismatch"))?;
    let card_blocks = blocks(&text)?;
    let matching: Vec<&ClaimBlockView> = card_blocks
        .iter()
        .filter(|b| b.block_id.as_deref() == Some(block_id))
        .collect();
    if matching.len() != 1 || matching[0].sha256 != expected_hash {
        return Err(ProposalError::input(
            "block id or expected block hash mismatch",
        ));
    }
    let block = matching[0].clone();

    if matches!(kind, "replace_block" | "add_previously") {
        let wording = op
            .get("text")
            .and_then(Value::as_str)
            .ok_or_else(|| ProposalError::input("invalid claim wording"))?;
        if wording.trim().is_empty() || wording.len() > MAX_REASON_BYTES {
            return Err(ProposalError::input("invalid claim wording"));
        }
        check_clean(wording)?;
        if wording.contains('\n') || wording.contains('\r') || wording.contains('^') {
            return Err(ProposalError::input(
                "claim wording must be one unanchored block",
            ));
        }
        let parsed = blocks(wording)?;
        if parsed.len() != 1 || parsed[0].text != wording {
            return Err(ProposalError::input("claim wording is not a claim block"));
        }
    }

    let updated = match kind {
        "append_evidence" => {
            let refs = op
                .get("evidence_ids")
                .and_then(Value::as_array)
                .ok_or_else(|| ProposalError::input("op evidence does not resolve"))?;
            if refs.is_empty() || refs.len() > MAX_LIST {
                return Err(ProposalError::input("op evidence does not resolve"));
            }
            let mut new_refs = BTreeSet::new();
            for item in refs {
                let Some(s) = item.as_str() else {
                    return Err(ProposalError::input("op evidence does not resolve"));
                };
                if !resolved.contains(s) {
                    return Err(ProposalError::input("op evidence does not resolve"));
                }
                new_refs.insert(s.to_string());
            }
            let meta = parse_card_meta(&text)?;
            for existing in evidence_refs_from_meta(&meta) {
                new_refs.insert(existing);
            }
            if new_refs.len() > MAX_LIST {
                return Err(ProposalError::input("evidence list limit exceeded"));
            }
            let proof_count = new_refs
                .iter()
                .filter(|r| resolved.contains(*r))
                .map(|r| crate::reflect::candidates::evidence_id(r))
                .collect::<BTreeSet<_>>()
                .len();
            let merged_vec: Vec<String> = new_refs.into_iter().collect();
            let mut updates = BTreeMap::new();
            updates.insert("evidence".to_string(), json!(merged_vec));
            updates.insert("proof_count".to_string(), json!(proof_count));
            if let Some(lc_val) = op.get("last_consolidated") {
                let lc = lc_val.as_str().ok_or_else(|| {
                    ProposalError::input("last_consolidated must be an ISO timestamp string")
                })?;
                let lc_boundary = consolidation_boundary_micros(lc).ok_or_else(|| {
                    ProposalError::input("last_consolidated must be a valid ISO timestamp")
                })?;
                let ledger = crate::reflect::evidence::EvidenceLog::load_checked(target)
                    .map_err(|e| ProposalError::input(format!("last_consolidated: {e}")))?;
                if ledger.unsupported
                    || ledger.invalid_warning_count > 0
                    || ledger.scan_window_truncated
                {
                    return Err(ProposalError::input(
                        "last_consolidated: evidence log is incomplete or unreadable",
                    ));
                }
                let identity = crate::identity::card_identity(&meta, &path);
                let mut raw_rows = Vec::new();
                for key in std::iter::once(identity.card_id.as_str())
                    .chain(identity.aliases.iter().map(String::as_str))
                {
                    if let Some(rows) = ledger.by_identity.get(key) {
                        for row in rows {
                            let mut cloned = row.clone();
                            cloned.evidence_id =
                                crate::reflect::candidates::evidence_id(&row.evidence_id);
                            raw_rows.push(cloned);
                        }
                    }
                }
                let support: BTreeSet<String> = refs
                    .iter()
                    .filter_map(Value::as_str)
                    .map(crate::reflect::candidates::evidence_id)
                    .collect();
                let cited: BTreeSet<String> = evidence_refs_from_meta(&meta)
                    .into_iter()
                    .map(|r| crate::reflect::candidates::evidence_id(&r))
                    .collect();
                let mut newest = raw_rows.clone();
                newest.sort_by(|a, b| {
                    b.ts.cmp(&a.ts)
                        .then_with(|| b.evidence_id.cmp(&a.evidence_id))
                });
                let mut check_ids: BTreeSet<String> = BTreeSet::new();
                for row in newest.iter().take(MAX_LIST) {
                    check_ids.insert(row.evidence_id.clone());
                }
                check_ids.extend(cited.iter().cloned());
                check_ids.extend(support.iter().cloned());
                let raw_card = crate::reflect::candidates::Card {
                    path: path.clone(),
                    text: text.clone(),
                    meta: meta.clone(),
                    identity: identity.clone(),
                    rows: raw_rows.clone(),
                };
                let invalid =
                    crate::reflect::candidates::invalid_outcome_ids(target, &raw_card, &check_ids);
                let valid_rows: Vec<_> = raw_rows
                    .iter()
                    .filter(|r| !invalid.contains(&r.evidence_id))
                    .cloned()
                    .collect();
                let has_support_row = valid_rows.iter().any(|r| {
                    r.kind != "reinforced"
                        && r.kind != "negative-outcome"
                        && support.contains(&r.evidence_id)
                        && r.ts == lc
                });
                if !has_support_row {
                    return Err(ProposalError::input(
                        "last_consolidated does not match a valid non-reinforced evidence-log row",
                    ));
                }
                let has_cutoff = crate::reflect::evidence::fm_str(&meta, "last_consolidated")
                    .and_then(crate::pytime::parse_timestamp_micros)
                    .is_some()
                    || crate::reflect::evidence::fm_first_str(
                        &meta,
                        &["last_reviewed", "last_reviewed_at", "reviewed_at"],
                    )
                    .and_then(crate::pytime::parse_timestamp_micros)
                    .is_some();
                let mut pending = if has_cutoff {
                    let mut p =
                        crate::reflect::candidates::pending_rows_for_meta(&meta, &valid_rows);
                    p.extend(
                        crate::reflect::candidates::pending_rows_for_meta(&meta, &raw_rows)
                            .into_iter()
                            .filter(|r| r.kind == "negative-outcome"),
                    );
                    p
                } else {
                    let mut p = valid_rows.clone();
                    p.extend(
                        raw_rows
                            .iter()
                            .filter(|r| r.kind == "negative-outcome")
                            .cloned(),
                    );
                    p
                };
                let accounted: BTreeSet<String> = support.union(&cited).cloned().collect();
                let hides_pending = pending.drain(..).any(|row| {
                    if row.kind == "reinforced" {
                        return false;
                    }
                    let ts = crate::pytime::parse_timestamp_micros(&row.ts).unwrap_or(0);
                    ts <= lc_boundary
                        && (row.kind == "negative-outcome" || !accounted.contains(&row.evidence_id))
                });
                if hides_pending {
                    return Err(ProposalError::input(
                        "last_consolidated would hide uncited pending evidence",
                    ));
                }
                let mut final_lc = lc.to_string();
                if let Some(existing) = crate::reflect::evidence::fm_str(&meta, "last_consolidated")
                {
                    if let Some(existing_boundary) = consolidation_boundary_micros(existing) {
                        if existing_boundary >= lc_boundary {
                            final_lc = existing.to_string();
                        }
                    }
                }
                updates.insert("last_consolidated".to_string(), json!(final_lc));
            }
            update_metadata(&text, &updates)
        }
        "replace_block" => {
            let wording = op.get("text").and_then(Value::as_str).unwrap_or("");
            let replacement = format!("{wording} ^{block_id}");
            let mut next = String::with_capacity(text.len() + replacement.len());
            next.push_str(&text[..block.start]);
            next.push_str(&replacement);
            next.push_str(&text[block.end..]);
            append_history(&next, &block.text, Some(wording))
        }
        "remove_block" => {
            let used: Vec<String> = reservations(&text)?.into_iter().collect();
            let mut next = String::with_capacity(text.len());
            next.push_str(&text[..block.start]);
            next.push_str(&text[block.end..]);
            let mut updates = BTreeMap::new();
            updates.insert("claim_anchor_ids".to_string(), json!(used));
            let with_meta = update_metadata(&next, &updates);
            append_history(&with_meta, &block.text, None)
        }
        "add_previously" => {
            let wording = op.get("text").and_then(Value::as_str).unwrap_or("");
            append_history(&text, wording, None)
        }
        "supersede_card" => {
            let other_raw = op
                .get("other_card")
                .and_then(Value::as_str)
                .ok_or_else(|| ProposalError::input("op requires another retained source card"))?;
            let other = check_relative(other_raw)?;
            if other == path || !texts.get(&other).is_some_and(Option::is_some) {
                return Err(ProposalError::input(
                    "op requires another retained source card",
                ));
            }
            let mut updates = BTreeMap::new();
            updates.insert("status".to_string(), json!("superseded"));
            updates.insert("superseded_by".to_string(), json!(other));
            update_metadata(&text, &updates)
        }
        "merge_exact_duplicates" => {
            let other_raw = op
                .get("other_card")
                .and_then(Value::as_str)
                .ok_or_else(|| ProposalError::input("op requires another retained source card"))?;
            let other = check_relative(other_raw)?;
            if other == path {
                return Err(ProposalError::input(
                    "op requires another retained source card",
                ));
            }
            let other_text = texts
                .get(&other)
                .and_then(|opt| opt.as_ref())
                .cloned()
                .ok_or_else(|| ProposalError::input("op requires another retained source card"))?;
            let norm_a: String = claim_body(&text)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let norm_b: String = claim_body(&other_text)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if norm_a != norm_b {
                return Err(ProposalError::input(
                    "merge requires exact duplicate claims",
                ));
            }
            let meta = parse_card_meta(&text)?;
            let other_meta = parse_card_meta(&other_text)?;
            let own = crate::identity::card_identity(&meta, &path);
            let other_id = crate::identity::card_identity(&other_meta, &other);
            let mut aliases: BTreeSet<String> = own.aliases.iter().cloned().collect();
            aliases.insert(other_id.card_id.clone());
            for a in &other_id.aliases {
                aliases.insert(a.clone());
            }
            aliases.remove(&own.card_id);
            let mut refs: BTreeSet<String> = evidence_refs_from_meta(&meta).into_iter().collect();
            for r in evidence_refs_from_meta(&other_meta) {
                refs.insert(r);
            }
            if aliases.len() > MAX_LIST || refs.len() > MAX_LIST {
                return Err(ProposalError::input("merged metadata list limit exceeded"));
            }
            let proof_count = refs
                .iter()
                .filter(|r| {
                    resolved.contains(*r)
                        || (check_relative(r).is_ok()
                            && !crate::care::has_symlink_component(target, r)
                            && target.join(r).is_file())
                })
                .map(|r| crate::reflect::candidates::evidence_id(r))
                .collect::<BTreeSet<_>>()
                .len();
            let mut merged_anchors = reservations(&text)?;
            for a in reservations(&other_text)? {
                merged_anchors.insert(a);
            }
            let mut updates = BTreeMap::new();
            if meta.get("id").is_none() {
                updates.insert("id".to_string(), json!(own.card_id));
            }
            updates.insert(
                "aliases".to_string(),
                json!(aliases.into_iter().collect::<Vec<_>>()),
            );
            updates.insert(
                "evidence".to_string(),
                json!(refs.into_iter().collect::<Vec<_>>()),
            );
            updates.insert("proof_count".to_string(), json!(proof_count));
            updates.insert(
                "claim_anchor_ids".to_string(),
                json!(merged_anchors.into_iter().collect::<Vec<_>>()),
            );
            texts.insert(other, None);
            update_metadata(&text, &updates)
        }
        _ => return Err(ProposalError::input("invalid typed op schema")),
    };

    if updated.len() > MAX_CARD_BYTES {
        return Err(ProposalError::input("proposed card exceeds size limit"));
    }
    texts.insert(path, Some(updated));
    Ok(())
}

/// Parse handoff markdown sections (`## Heading` -> body) for `replace-preference`.
pub fn parse_handoff_sections(text: &str) -> BTreeMap<String, String> {
    let mut sections: BTreeMap<String, String> = BTreeMap::new();
    let mut current: Option<String> = None;
    let mut buf: Vec<&str> = Vec::new();
    let normalized = text.replace("\r\n", "\n");
    for line in normalized.lines() {
        if let Some(heading) = line.strip_prefix("## ") {
            if let Some(key) = current.take() {
                sections.insert(key, buf.join("\n").trim().to_string());
                buf.clear();
            }
            current = Some(heading.trim().to_ascii_lowercase());
        } else if current.is_some() {
            buf.push(line);
        }
    }
    if let Some(key) = current {
        sections.insert(key, buf.join("\n").trim().to_string());
    }
    sections
}

fn consolidation_boundary_micros(value: &str) -> Option<i64> {
    let stamp = crate::pytime::parse_timestamp_micros(value)?;
    if let Some(days) = crate::pytime::parse_iso_date(value) {
        Some((days + 1) * 86_400_000_000 - 1)
    } else {
        Some(stamp)
    }
}
