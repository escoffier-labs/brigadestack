//! `brigade memory anchor`: deterministic claim-anchor backfill
//! (`memory_anchor_cmd.py`, `memory_proposal_v2_ops.anchor_text`, `memory_claim_blocks.py`).

use crate::care::dumps_pretty;
use crate::care::scan::{card_paths, glob_match, is_read_only};
use crate::config::config_or_default;
use crate::frontmatter::Frontmatter;
use crate::fsio::{is_symlink, resolve, write_text_atomic};
use regex::Regex;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

pub const SCHEMA: &str = "brigade.memory-anchor.v1";
pub const MAX_CARD_BYTES: usize = 64 * 1024;
pub const MAX_ANCHORS: usize = 4096;

pub const SKIP_REASONS: [&str; 11] = [
    "symlink",
    "outside-roots",
    "read-only",
    "unreadable",
    "byte-order-mark",
    "too-large",
    "withheld",
    "unsupported-frontmatter",
    "invalid-anchor-state",
    "reservation-limit",
    "opaque",
];

#[derive(Debug, Clone)]
pub struct AnchorResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone)]
struct ClaimBlock {
    end_byte: usize,
    start_char: usize,
    block_id: Option<String>,
}

fn anchor_suffix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[ \t]+\^(c-[0-9a-f]{6})[ \t]*$").expect("anchor suffix regex"))
}

fn any_anchor_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\^(c-[0-9a-f]{6})\b").expect("any anchor regex"))
}

fn anchor_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^c-[0-9a-f]{6}$").expect("anchor id regex"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn is_withheld(text: &str) -> bool {
    let meta = Frontmatter::parse(text);
    if !meta.present {
        return false;
    }
    if let Some(vis) = meta.str("visibility") {
        let v = vis.trim().to_lowercase();
        if matches!(
            v.as_str(),
            "private" | "local" | "local-only" | "withheld" | "secret"
        ) {
            return true;
        }
    }
    if let Some(share) = meta.str("share") {
        if matches!(
            share.trim().to_lowercase().as_str(),
            "false" | "no" | "0" | "never"
        ) {
            return true;
        }
    }
    false
}

fn body_offset(text: &str) -> usize {
    if !text.starts_with("---\n") && !text.starts_with("---\r\n") {
        return 0;
    }
    let mut pos = if text.starts_with("---\r\n") { 5 } else { 4 };
    while pos < text.len() {
        let line_end = text[pos..].find('\n').map_or(text.len(), |i| pos + i);
        let line = text[pos..line_end].trim_end_matches('\r');
        let next_pos = if line_end < text.len() {
            line_end + 1
        } else {
            text.len()
        };
        if line == "---" {
            return next_pos;
        }
        pos = next_pos;
    }
    0
}

fn is_fence_open(line: &str) -> Option<(char, usize)> {
    let trimmed = line.trim_start();
    let ch = trimmed.chars().next()?;
    if ch != '`' && ch != '~' {
        return None;
    }
    let count = trimmed.chars().take_while(|&c| c == ch).count();
    if count >= 3 { Some((ch, count)) } else { None }
}

fn is_fence_close(line: &str, ch: char, min_len: usize) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }
    let count = trimmed.chars().take_while(|&c| c == ch).count();
    count >= min_len && count == trimmed.len()
}

fn is_list_item(line: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.starts_with("- ") || trimmed.starts_with("* ") || trimmed.starts_with("+ ") {
        return true;
    }
    let digits = trimmed.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits > 0 {
        let rest = &trimmed[digits..];
        if rest.starts_with(". ") || rest.starts_with(") ") {
            return true;
        }
    }
    false
}

/// Extract structurally addressable Markdown claim blocks (`memory_claim_blocks.claim_spans`).
fn extract_blocks(text: &str) -> Result<Vec<ClaimBlock>, &'static str> {
    let start_off = body_offset(text);
    let mut blocks: Vec<ClaimBlock> = Vec::new();
    let mut pos = start_off;
    let mut fence: Option<(char, usize)> = None;
    let mut in_human_owned = false;
    let mut para_start: Option<usize> = None;
    let mut para_end: usize = 0;

    let flush_para = |blocks: &mut Vec<ClaimBlock>,
                      para_start: &mut Option<usize>,
                      para_end: usize,
                      text: &str| {
        if let Some(ps) = para_start.take() {
            if para_end > ps {
                let slice = &text[ps..para_end];
                if !slice.trim().is_empty() {
                    let bid = anchor_suffix_re()
                        .captures(slice)
                        .and_then(|c| c.get(1))
                        .map(|m| m.as_str().to_string());
                    let start_char = text[..ps].chars().count();
                    blocks.push(ClaimBlock {
                        end_byte: para_end,
                        start_char,
                        block_id: bid,
                    });
                }
            }
        }
    };

    while pos < text.len() {
        let line_end_nl = text[pos..].find('\n').map_or(text.len(), |i| pos + i);
        let raw_line = &text[pos..line_end_nl];
        let line = raw_line.trim_end_matches('\r');
        let line_content_end = pos + line.len();
        let next_pos = if line_end_nl < text.len() {
            line_end_nl + 1
        } else {
            text.len()
        };

        let trimmed = line.trim();
        if trimmed == "<!-- brigade:human-owned:start -->" {
            flush_para(&mut blocks, &mut para_start, para_end, text);
            in_human_owned = true;
            pos = next_pos;
            continue;
        }
        if trimmed == "<!-- brigade:human-owned:end -->" {
            in_human_owned = false;
            pos = next_pos;
            continue;
        }
        if in_human_owned {
            pos = next_pos;
            continue;
        }

        if let Some((fch, flen)) = fence {
            if is_fence_close(line, fch, flen) {
                fence = None;
            }
            pos = next_pos;
            continue;
        }
        if let Some(opened) = is_fence_open(line) {
            flush_para(&mut blocks, &mut para_start, para_end, text);
            fence = Some(opened);
            pos = next_pos;
            continue;
        }

        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with('|')
            || trimmed.starts_with('>')
            || trimmed.starts_with("<!--")
            || trimmed == "---"
            || trimmed == "***"
            || trimmed == "___"
        {
            flush_para(&mut blocks, &mut para_start, para_end, text);
            pos = next_pos;
            continue;
        }

        if is_list_item(line) {
            flush_para(&mut blocks, &mut para_start, para_end, text);
            let bid = anchor_suffix_re()
                .captures(line)
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().to_string());
            let start_char = text[..pos].chars().count();
            blocks.push(ClaimBlock {
                end_byte: line_content_end,
                start_char,
                block_id: bid,
            });
            pos = next_pos;
            continue;
        }

        if para_start.is_none() {
            para_start = Some(pos);
        }
        para_end = line_content_end;
        pos = next_pos;
    }
    flush_para(&mut blocks, &mut para_start, para_end, text);

    let mut seen = BTreeSet::new();
    for b in &blocks {
        if let Some(id) = &b.block_id {
            if !seen.insert(id.clone()) {
                return Err("invalid-anchor-state");
            }
        }
    }
    Ok(blocks)
}

fn read_reservations(text: &str) -> Result<BTreeSet<String>, &'static str> {
    let meta = Frontmatter::parse(text);
    let mut used: BTreeSet<String> = BTreeSet::new();
    if meta.present {
        if let Some(val) = meta.get("claim_anchor_ids") {
            match val {
                crate::frontmatter::Value::Lit(crate::frontmatter::Lit::List(items)) => {
                    if items.len() > MAX_ANCHORS {
                        return Err("reservation-limit");
                    }
                    for item in items {
                        let crate::frontmatter::Lit::Str(ps) = item else {
                            return Err("invalid-anchor-state");
                        };
                        if !anchor_id_re().is_match(&ps.text) {
                            return Err("invalid-anchor-state");
                        }
                        used.insert(ps.text.clone());
                    }
                }
                _ => return Err("invalid-anchor-state"),
            }
        }
    }
    for caps in any_anchor_re().captures_iter(text) {
        if let Some(m) = caps.get(1) {
            used.insert(m.as_str().to_string());
        }
    }
    if used.len() > MAX_ANCHORS {
        return Err("reservation-limit");
    }
    Ok(used)
}

fn update_claim_anchor_ids(text: &str, ids: &BTreeSet<String>) -> Result<String, &'static str> {
    let list_json = serde_json::to_string(&ids.iter().collect::<Vec<_>>())
        .map_err(|_| "unsupported-frontmatter")?;
    let line_val = format!("claim_anchor_ids: {list_json}");
    let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };

    if text.starts_with("---\n") || text.starts_with("---\r\n") {
        let lines: Vec<&str> = text.split(newline).collect();
        let closing = lines
            .iter()
            .enumerate()
            .skip(1)
            .find(|(_, l)| **l == "---")
            .map(|(i, _)| i)
            .ok_or("unsupported-frontmatter")?;
        let mut out: Vec<String> = lines.iter().map(|s| (*s).to_string()).collect();
        let existing_idx = (1..closing).find(|&i| {
            lines[i]
                .split_once(':')
                .is_some_and(|(k, _)| k.trim() == "claim_anchor_ids")
        });
        if let Some(idx) = existing_idx {
            out[idx] = line_val;
        } else {
            out.insert(closing, line_val);
        }
        return Ok(out.join(newline));
    }

    Ok(format!("---{newline}{line_val}{newline}---{newline}{text}"))
}

/// Deterministic `memory_proposal_v2_ops.anchor_text` implementation.
pub fn anchor_text(text: &str, rel_path: &str) -> Result<(String, usize), &'static str> {
    let mut used = read_reservations(text)?;
    let blocks = extract_blocks(text)?;
    if blocks.is_empty() {
        return Err("opaque");
    }
    let text_sha = sha256_hex(text.as_bytes());
    let mut edits: Vec<(usize, String)> = Vec::new();
    for block in &blocks {
        if block.block_id.is_some() {
            continue;
        }
        let mut nonce: u64 = 0;
        let ident = loop {
            let payload =
                serde_json::to_string(&json!([rel_path, text_sha, block.start_char, nonce]))
                    .unwrap_or_default();
            let candidate = format!("c-{}", &sha256_hex(payload.as_bytes())[..6]);
            if !used.contains(&candidate) {
                break candidate;
            }
            nonce += 1;
        };
        used.insert(ident.clone());
        if used.len() > MAX_ANCHORS {
            return Err("reservation-limit");
        }
        edits.push((block.end_byte, format!(" ^{ident}")));
    }
    let added = edits.len();
    if added == 0 {
        return Ok((text.to_string(), 0));
    }
    let mut updated = text.to_string();
    for (pos, suffix) in edits.into_iter().rev() {
        updated.insert_str(pos, &suffix);
    }
    let final_text = update_claim_anchor_ids(&updated, &used)?;
    Ok((final_text, added))
}

fn symlinked_between(path: &Path, target: &Path) -> bool {
    let mut current = path.to_path_buf();
    while current != target {
        if is_symlink(&current) {
            return true;
        }
        let Some(parent) = current.parent() else {
            return true;
        };
        if parent == current {
            return true;
        }
        current = parent.to_path_buf();
    }
    false
}

pub fn run(
    target: &Path,
    apply: bool,
    path_globs: &[String],
    limit: Option<i64>,
    json_output: bool,
) -> AnchorResult {
    let target = resolve(target);
    if !target.is_dir() {
        return AnchorResult {
            exit_code: 2,
            stdout: String::new(),
            stderr: format!("error: --target is not a directory: {}\n", target.display()),
        };
    }
    if let Some(lim) = limit {
        if lim < 1 {
            return AnchorResult {
                exit_code: 2,
                stdout: String::new(),
                stderr: "error: --limit must be >= 1\n".to_string(),
            };
        }
    }
    for pat in path_globs {
        if pat.starts_with('/') || pat.contains("..") {
            return AnchorResult {
                exit_code: 2,
                stdout: String::new(),
                stderr: format!("error: unsafe --path pattern: {pat}\n"),
            };
        }
    }

    let config = match config_or_default(&target) {
        Ok(c) => c,
        Err(e) => {
            return AnchorResult {
                exit_code: 2,
                stdout: String::new(),
                stderr: format!("error: invalid memory-care config: {e}\n"),
            };
        }
    };

    let mut skipped: BTreeMap<&'static str, usize> = SKIP_REASONS
        .iter()
        .map(|&reason| (reason, 0usize))
        .collect();
    let mut files_scanned = 0usize;
    let mut files_already_anchored = 0usize;
    let mut files_to_change = 0usize;
    let mut blocks_to_anchor = 0usize;
    let mut files_changed = 0usize;
    let mut blocks_anchored = 0usize;
    let mut files_deferred = 0usize;
    let mut files_failed = 0usize;

    let cards = card_paths(&target, &config);
    for (path, rel) in cards {
        if !path_globs.is_empty() && !path_globs.iter().any(|g| glob_match(g, &rel)) {
            continue;
        }
        files_scanned += 1;

        if symlinked_between(&path, &target) {
            *skipped.entry("symlink").or_insert(0) += 1;
            continue;
        }
        if is_read_only(&config, &rel) {
            *skipped.entry("read-only").or_insert(0) += 1;
            continue;
        }
        let Ok(raw_bytes) = fs::read(&path) else {
            *skipped.entry("unreadable").or_insert(0) += 1;
            continue;
        };
        if raw_bytes.len() > MAX_CARD_BYTES {
            *skipped.entry("too-large").or_insert(0) += 1;
            continue;
        }
        if raw_bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            *skipped.entry("byte-order-mark").or_insert(0) += 1;
            continue;
        }
        let Ok(text) = std::str::from_utf8(&raw_bytes) else {
            *skipped.entry("unreadable").or_insert(0) += 1;
            continue;
        };
        if is_withheld(text) {
            *skipped.entry("withheld").or_insert(0) += 1;
            continue;
        }

        let (updated, added) = match anchor_text(text, &rel) {
            Ok(pair) => pair,
            Err(reason) => {
                *skipped.entry(reason).or_insert(0) += 1;
                continue;
            }
        };

        if added == 0 {
            files_already_anchored += 1;
            continue;
        }

        if let Some(lim) = limit {
            if files_to_change >= lim as usize {
                files_deferred += 1;
                continue;
            }
        }

        files_to_change += 1;
        blocks_to_anchor += added;

        if apply {
            // Verify file hasn't changed before atomic replacement.
            match fs::read(&path) {
                Ok(current)
                    if current == raw_bytes && write_text_atomic(&path, &updated).is_ok() =>
                {
                    files_changed += 1;
                    blocks_anchored += added;
                }
                _ => {
                    files_failed += 1;
                }
            }
        }
    }

    let skipped_total: usize = skipped.values().sum();
    let mut skipped_map = Map::new();
    for reason in SKIP_REASONS {
        skipped_map.insert(reason.to_string(), json!(skipped[reason]));
    }

    let payload = json!({
        "schema": SCHEMA,
        "target": target.display().to_string(),
        "mode": if apply { "apply" } else { "dry-run" },
        "limit": limit,
        "files_scanned": files_scanned,
        "files_already_anchored": files_already_anchored,
        "files_to_change": files_to_change,
        "blocks_to_anchor": blocks_to_anchor,
        "files_changed": files_changed,
        "blocks_anchored": blocks_anchored,
        "files_deferred": files_deferred,
        "files_failed": files_failed,
        "files_skipped": Value::Object(skipped_map),
        "files_skipped_total": skipped_total,
    });

    let stdout = if json_output {
        format!("{}\n", dumps_pretty(&payload))
    } else {
        let mode = if apply { "apply" } else { "dry-run" };
        let mut lines = vec![format!(
            "memory anchor ({mode}): scanned={files_scanned} already_anchored={files_already_anchored} to_change={files_to_change} blocks={blocks_to_anchor}"
        )];
        if apply {
            lines.push(format!(
                "changed={files_changed} blocks_anchored={blocks_anchored} failed={files_failed}"
            ));
        }
        if files_deferred > 0 {
            lines.push(format!("deferred={files_deferred}"));
        }
        if skipped_total > 0 {
            let reasons: Vec<String> = SKIP_REASONS
                .iter()
                .filter(|&&r| skipped[r] > 0)
                .map(|&r| format!("{r}={}", skipped[r]))
                .collect();
            lines.push(format!("skipped={skipped_total} ({})", reasons.join(", ")));
        }
        format!("{}\n", lines.join("\n"))
    };

    AnchorResult {
        exit_code: if files_failed > 0 { 1 } else { 0 },
        stdout,
        stderr: String::new(),
    }
}
