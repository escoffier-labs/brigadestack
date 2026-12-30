//! `brigade memory anchor`: deterministic claim-anchor backfill
//! (`memory_anchor_cmd.py`, `memory_proposal_v2_ops.anchor_text`, `memory_claim_blocks.py`).

use crate::care::dumps_pretty;
use crate::care::scan::{card_paths, glob_match, is_read_only};
use crate::config::config_or_default;
use crate::frontmatter::Frontmatter;
#[cfg(unix)]
use crate::fsio::FileLock;
use crate::fsio::{is_symlink, random_hex, resolve};
use regex::Regex;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::OnceLock;

pub const SCHEMA: &str = "brigade.memory-anchor.v1";
pub const MAX_CARD_BYTES: usize = 256 * 1024;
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
pub(crate) struct ClaimBlock {
    pub(crate) start_byte: usize,
    pub(crate) end_byte: usize,
    pub(crate) start_char: usize,
    pub(crate) block_id: Option<String>,
}

fn anchor_suffix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r" \^(c-[0-9a-f]{6})[ \t]*$").expect("anchor suffix regex"))
}

fn any_anchor_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\^(c-[0-9a-f]{6})\b").expect("any anchor regex"))
}

fn anchor_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^c-[0-9a-f]{6}$").expect("anchor id regex"))
}

fn fence_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^ {0,3}(`{3,}|~{3,})(.*)$").expect("fence regex"))
}

fn list_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^ {0,3}(?:[-+*]|\d+[.)])( +|$)").expect("list regex"))
}

fn setext_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^ {0,3}(?:=+|-+)[ \t]*$").expect("setext regex"))
}

fn thematic_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^ {0,3}(?:(?:\* *){3,}|(?:_ *){3,}|(?:- *){3,})$").expect("thematic regex")
    })
}

fn heading_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^ {0,3}#{1,6}(?: |$)").expect("heading regex"))
}

fn reference_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^ {0,3}\[[^\]\n]+\]: *(.*)$").expect("reference regex"))
}

fn table_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^ {0,3}\|? *:?-+:? *(?:\| *:?-+:? *)*\|? *$").expect("table regex")
    })
}

fn previously_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^previously\b").expect("previously regex"))
}

fn raw_html_rules() -> &'static [(Regex, Regex)] {
    static RULES: OnceLock<Vec<(Regex, Regex)>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            (
                Regex::new(r"^ {0,3}<!--").expect("html comment open"),
                Regex::new(r"-->").expect("html comment close"),
            ),
            (
                Regex::new(r"(?i)^ {0,3}<(?:pre|script|style|textarea)(?:[ >]|$)")
                    .expect("raw tag open"),
                Regex::new(r"(?i)</(?:pre|script|style|textarea)>").expect("raw tag close"),
            ),
            (
                Regex::new(r"^ {0,3}<\?").expect("pi open"),
                Regex::new(r"\?>").expect("pi close"),
            ),
            (
                Regex::new(r"^ {0,3}<!\[CDATA\[").expect("cdata open"),
                Regex::new(r"\]\]>").expect("cdata close"),
            ),
            (
                Regex::new(r"^ {0,3}<![A-Z]").expect("decl open"),
                Regex::new(r">").expect("decl close"),
            ),
        ]
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn strip_quoted_visibility(s: &str) -> Option<&str> {
    let (quote, rest) = if let Some(r) = s.strip_prefix('\'') {
        (Some('\''), r)
    } else if let Some(r) = s.strip_prefix('"') {
        (Some('"'), r)
    } else {
        (None, s)
    };
    if !rest
        .as_bytes()
        .get(..10)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"visibility"))
    {
        return None;
    }
    let after_word = &rest[10..];
    match quote {
        Some(q) => after_word.strip_prefix(q),
        None => Some(after_word),
    }
}

fn parse_visibility_line(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    let after_key = strip_quoted_visibility(trimmed)?;
    after_key.trim_start().strip_prefix(':')
}

fn matches_visibility_key(line: &str) -> bool {
    let mut s = line.trim_start();
    loop {
        if let Some(rest) = s.strip_prefix('?').or_else(|| s.strip_prefix('{')) {
            s = rest.trim_start();
            continue;
        }
        if s.starts_with('&') || s.starts_with('!') {
            let mut chars = s.char_indices();
            chars.next();
            let mut end = s.len();
            for (idx, ch) in chars {
                if ch.is_whitespace() || matches!(ch, '{' | '}' | '?') {
                    end = idx;
                    break;
                }
            }
            if end > 1 {
                let tail = &s[end..];
                let trimmed_tail = tail.trim_start();
                if trimmed_tail.len() < tail.len() {
                    s = trimmed_tail;
                    continue;
                }
            }
        }
        break;
    }
    let Some(after_key) = strip_quoted_visibility(s) else {
        return false;
    };
    match after_key.chars().next() {
        None => true,
        Some(ch) => ch.is_whitespace() || matches!(ch, ':' | '}' | ','),
    }
}

/// Fail-closed port of `memory_hub_sync.withheld(text)`.
/// Returns `true` when the card must be withheld from hub anchoring/sync.
pub fn is_withheld(text: &str) -> bool {
    let stripped = text.strip_prefix('\u{feff}').unwrap_or(text);
    let normalized = stripped.replace("\r\n", "\n");
    let lines: Vec<&str> = normalized.split('\n').collect();
    let mut start = 0usize;
    while start < lines.len() && lines[start].trim().is_empty() {
        start += 1;
    }
    let (block, parsed): (&[&str], bool) = if start < lines.len() && lines[start] == "---" {
        let rest = &lines[start + 1..];
        let end = rest.iter().position(|l| l.trim() == "---");
        let parsed = start == 0 && end.is_some();
        let slice = match end {
            Some(idx) => &rest[..idx],
            None => rest,
        };
        (slice, parsed)
    } else if start < lines.len() && lines[start].trim().starts_with("---") {
        let rest = &lines[start + 1..];
        let end = rest.iter().position(|l| l.trim() == "---");
        let slice = match end {
            Some(idx) => &rest[..idx],
            None => rest,
        };
        (slice, false)
    } else {
        let rest = &lines[start..];
        let end = rest.iter().position(|l| l.trim().is_empty());
        let slice = match end {
            Some(idx) => &rest[..idx],
            None => rest,
        };
        (slice, false)
    };

    let mut values: Vec<&str> = Vec::new();
    for &line in block {
        if let Some(val) = parse_visibility_line(line) {
            values.push(val);
        } else if matches_visibility_key(line) {
            return true;
        }
    }
    if values.is_empty() {
        return false;
    }
    if !parsed {
        return true;
    }
    for val in values {
        let word = val
            .split_whitespace()
            .next()
            .map(|w| w.trim_matches(|c| c == '\'' || c == '"').to_lowercase())
            .unwrap_or_default();
        if word != "public" {
            return true;
        }
    }
    false
}

/// Port of `memory_proposals._body_offset`: only LF/CRLF `---[ \t]*` fences delimit frontmatter.
pub(crate) fn body_offset(text: &str) -> usize {
    let first_nl = match text.find('\n') {
        Some(idx) => idx,
        None => return 0,
    };
    let first_line = text[..first_nl].trim_end_matches('\r');
    if !first_line.starts_with("---") || !first_line[3..].bytes().all(|b| b == b' ' || b == b'\t') {
        return 0;
    }
    let mut pos = first_nl + 1;
    while pos <= text.len() {
        let line_end = text[pos..].find('\n').map_or(text.len(), |i| pos + i);
        let line = text[pos..line_end].trim_end_matches('\r');
        let next_pos = if line_end < text.len() {
            line_end + 1
        } else {
            text.len()
        };
        if line.starts_with("---") && line[3..].bytes().all(|b| b == b' ' || b == b'\t') {
            return next_pos;
        }
        if line_end == text.len() {
            break;
        }
        pos = next_pos;
    }
    0
}

/// Port of `memory_proposals._meta` frontmatter validation.
fn validate_canonical_frontmatter(text: &str) -> Result<Frontmatter, &'static str> {
    let normalized = text.replace("\r\n", "\n");
    let meta = Frontmatter::parse(&normalized);
    if normalized.trim_start().starts_with("---") && !meta.present {
        return Err("unsupported-frontmatter");
    }
    if meta.present {
        let offset = body_offset(&normalized);
        if offset == 0 {
            return Err("unsupported-frontmatter");
        }
        let header_str = normalized[..offset]
            .strip_suffix('\n')
            .unwrap_or(&normalized[..offset]);
        let header: Vec<&str> = header_str.split('\n').collect();
        if header.len() < 2 {
            return Err("unsupported-frontmatter");
        }
        let mut seen: HashSet<&str> = HashSet::new();
        for &line in &header[1..header.len() - 1] {
            if line.trim().is_empty() || line.trim_start().starts_with('#') {
                continue;
            }
            if !line.contains(':') || line.starts_with(char::is_whitespace) {
                return Err("unsupported-frontmatter");
            }
            let key = line.split_once(':').map_or("", |(k, _)| k).trim();
            if key.starts_with('\'') || key.starts_with('"') || !seen.insert(key) {
                return Err("unsupported-frontmatter");
            }
        }
    }
    Ok(meta)
}

fn expand_tabs_4(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut col = 0usize;
    for ch in line.chars() {
        if ch == '\t' {
            let spaces = 4 - (col % 4);
            for _ in 0..spaces {
                out.push(' ');
            }
            col += spaces;
        } else {
            out.push(ch);
            col += 1;
        }
    }
    out
}

fn leading_spaces(s: &str) -> usize {
    s.bytes().take_while(|&b| b == b' ').count()
}

fn relative_slice(line: &str, base: usize) -> &str {
    let cut = leading_spaces(line).min(base);
    &line[cut..]
}

fn closes_fence(marker_run: &str, rest: &str, fence: &str) -> bool {
    marker_run.as_bytes().first() == fence.as_bytes().first()
        && marker_run.len() >= fence.len()
        && rest.trim().is_empty()
}

fn container_view<'a>(
    line: &'a str,
    containers: &mut Vec<usize>,
    lazy: bool,
) -> (&'a str, bool, usize) {
    let indent = leading_spaces(line);
    let trimmed = line.trim_start();
    let interrupt = fence_re().is_match(line)
        || heading_re().is_match(line)
        || reference_re().is_match(line)
        || thematic_re().is_match(line)
        || list_re().is_match(&line[indent..])
        || trimmed.starts_with('>')
        || trimmed.starts_with('<');
    while let Some(&top) = containers.last() {
        if indent >= top {
            break;
        }
        if lazy && !interrupt {
            break;
        }
        containers.pop();
    }
    let mut base = containers.last().map_or(0, |&top| indent.min(top));
    let mut view = &line[base..];
    let mut bullet = false;
    while let Some(caps) = list_re().captures(view) {
        if thematic_re().is_match(view) || (lazy && setext_re().is_match(view)) {
            break;
        }
        let m_all = caps.get(0).unwrap();
        let padding = caps.get(1).map_or(0, |m| m.as_str().len());
        let width = m_all.end() - if padding >= 5 { padding - 1 } else { 0 };
        base += width + usize::from(padding == 0);
        containers.push(base);
        view = &view[width..];
        bullet = true;
    }
    (view, bullet, base)
}

fn find_unescaped(s: &str, target: char) -> bool {
    let mut escaped = false;
    for ch in s.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == target {
            return true;
        }
    }
    false
}

fn reference_end(expanded: &[String], index: usize, destination_init: &str, base: usize) -> usize {
    let mut end = index + 1;
    let mut dest_owned = destination_init.to_string();
    if dest_owned.trim().is_empty()
        && end < expanded.len()
        && !relative_slice(&expanded[end], base).trim().is_empty()
    {
        dest_owned = relative_slice(&expanded[end], base).trim().to_string();
        end += 1;
    }
    let find_title_open = |s: &str| -> Option<(char, usize)> {
        let bytes = s.as_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            if matches!(b, b'"' | b'\'' | b'(') && (i == 0 || matches!(bytes[i - 1], b' ' | b'\t'))
            {
                return Some((b as char, i + 1));
            }
        }
        None
    };
    let mut title = find_title_open(&dest_owned);
    if title.is_none()
        && end < expanded.len()
        && relative_slice(&expanded[end], base)
            .trim_start()
            .starts_with(['"', '\'', '('])
    {
        dest_owned = relative_slice(&expanded[end], base)
            .trim_start()
            .to_string();
        let ch = dest_owned.chars().next().unwrap();
        title = Some((ch, 1));
        end += 1;
    }
    if let Some((open_ch, after_open)) = title {
        let closing = if open_ch == '(' { ')' } else { open_ch };
        let mut tail = dest_owned[after_open..].to_string();
        while !find_unescaped(&tail, closing)
            && end < expanded.len()
            && !relative_slice(&expanded[end], base).trim().is_empty()
        {
            tail = relative_slice(&expanded[end], base).to_string();
            end += 1;
        }
    }
    while end < expanded.len() {
        let rel = relative_slice(&expanded[end], base);
        if !rel.trim().is_empty() && rel.starts_with("    ") {
            end += 1;
        } else {
            break;
        }
    }
    end
}

/// Extract structurally addressable Markdown claim blocks (`memory_claim_blocks.claim_spans`).
pub(crate) fn extract_blocks(text: &str) -> Result<Vec<ClaimBlock>, &'static str> {
    let offset = body_offset(text);
    let body = &text[offset..];
    let raw_lines: Vec<&str> = body.split_inclusive('\n').collect();
    let expanded: Vec<String> = raw_lines
        .iter()
        .map(|l| expand_tabs_4(l.trim_end_matches(['\r', '\n'])))
        .collect();
    let mut positions: Vec<usize> = Vec::with_capacity(raw_lines.len() + 1);
    positions.push(offset);
    for l in &raw_lines {
        positions.push(*positions.last().unwrap() + l.len());
    }

    let mut containers: Vec<usize> = Vec::new();
    let mut result: Vec<ClaimBlock> = Vec::new();
    let mut start: Option<usize> = None;
    let mut end = offset;
    let mut fence: Option<String> = None;
    let mut fence_base = 0usize;
    let mut comment = false;
    let mut quote = false;
    let mut opaque = false;
    let mut table = false;
    let mut empty_item = false;
    let mut raw_end: Option<&'static Regex> = None;
    let mut raw_base = 0usize;
    let mut raw_comment = false;
    let mut raw_blank = false;
    let mut index = 0usize;

    let finish = |start: &mut Option<usize>, end: usize, result: &mut Vec<ClaimBlock>| {
        if let Some(s) = start.take() {
            let mut stop = end;
            while stop > s && matches!(text.as_bytes()[stop - 1], b'\r' | b'\n') {
                stop -= 1;
            }
            let slice = &text[s..stop];
            let bid = anchor_suffix_re()
                .captures(slice)
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().to_string());
            let start_char = text[..s].chars().count();
            result.push(ClaimBlock {
                start_byte: s,
                end_byte: stop,
                start_char,
                block_id: bid,
            });
        }
    };

    while index < raw_lines.len() {
        let raw = &expanded[index];
        let indent = leading_spaces(raw);
        if let Some(ref f) = fence {
            if !raw.trim().is_empty() && indent < fence_base {
                fence = None;
            } else {
                let sub = &raw[indent.min(fence_base)..];
                if let Some(caps) = fence_re().captures(sub) {
                    if closes_fence(&caps[1], &caps[2], f) {
                        fence = None;
                    }
                }
                index += 1;
                continue;
            }
        }
        if let Some(closer) = raw_end {
            if !raw.trim().is_empty() && indent < raw_base {
                raw_end = None;
            } else {
                raw_blank = raw_blank || raw.trim().is_empty();
                if closer.is_match(raw) {
                    if raw_comment && raw_blank && raw_base > 0 {
                        opaque = true;
                    }
                    raw_end = None;
                }
                index += 1;
                continue;
            }
        }
        if comment {
            comment = !raw.contains("-->");
            index += 1;
            continue;
        }
        if raw.trim().is_empty() {
            finish(&mut start, end, &mut result);
            if empty_item {
                containers.pop();
                empty_item = false;
            }
            quote = false;
            opaque = false;
            table = false;
            index += 1;
            continue;
        }
        if opaque {
            index += 1;
            continue;
        }

        let (line, bullet, base) = container_view(raw, &mut containers, start.is_some() || quote);
        empty_item = false;
        let marker = fence_re().captures(line);
        let heading = heading_re().is_match(line);
        let thematic = thematic_re().is_match(line);
        let reference = reference_re().captures(line);
        if bullet {
            finish(&mut start, end, &mut result);
            quote = false;
            table = false;
        }
        let line_trim_start = line.trim_start();
        let boundary = marker.is_some()
            || heading
            || thematic
            || (reference.is_some() && !table)
            || bullet
            || line_trim_start.starts_with('>')
            || line_trim_start.starts_with('<');
        if quote || table {
            if !boundary {
                index += 1;
                continue;
            }
            quote = false;
            table = false;
        }
        if let Some(m) = marker {
            finish(&mut start, end, &mut result);
            let run = &m[1];
            let rest = &m[2];
            if run.starts_with('`') && rest.contains('`') {
                opaque = true;
            } else {
                fence = Some(run.to_string());
                fence_base = base;
            }
            index += 1;
            continue;
        }
        if line_trim_start.starts_with('>') {
            finish(&mut start, end, &mut result);
            quote = true;
            index += 1;
            continue;
        }
        if bullet && line.trim().is_empty() {
            empty_item = true;
            index += 1;
            continue;
        }
        if let Some(ref_caps) = reference {
            finish(&mut start, end, &mut result);
            index = reference_end(&expanded, index, &ref_caps[1], base);
            continue;
        }
        if line.contains('|')
            && index + 1 < raw_lines.len()
            && table_re().is_match(relative_slice(&expanded[index + 1], base))
        {
            finish(&mut start, end, &mut result);
            table = true;
            index += 2;
            continue;
        }
        if start.is_some() && setext_re().is_match(line) {
            start = None;
            index += 1;
            continue;
        }
        if thematic
            || heading
            || (line.starts_with("    ") && start.is_none())
            || line_trim_start.starts_with('|')
        {
            finish(&mut start, end, &mut result);
            index += 1;
            continue;
        }
        if let Some((_, closer)) = raw_html_rules().iter().find(|(op, _)| op.is_match(line)) {
            finish(&mut start, end, &mut result);
            raw_end = if closer.is_match(line) {
                None
            } else {
                Some(closer)
            };
            raw_base = base;
            raw_comment = line_trim_start.starts_with("<!--");
            raw_blank = false;
            index += 1;
            continue;
        }
        if let Some((_, after_open)) = line.split_once("<!--") {
            start = None;
            opaque = true;
            comment = !after_open.contains("-->");
            index += 1;
            continue;
        }
        if (start.is_none() && previously_re().is_match(line)) || line_trim_start.starts_with('<') {
            finish(&mut start, end, &mut result);
            opaque = true;
            index += 1;
            continue;
        }
        if start.is_none() {
            start = Some(positions[index]);
        }
        end = positions[index + 1];
        index += 1;
    }
    finish(&mut start, end, &mut result);

    let mut seen = BTreeSet::new();
    for b in &result {
        if let Some(id) = &b.block_id {
            if !seen.insert(id.clone()) {
                return Err("invalid-anchor-state");
            }
        }
    }
    Ok(result)
}

pub(crate) fn read_reservations(text: &str) -> Result<BTreeSet<String>, &'static str> {
    let meta = validate_canonical_frontmatter(text)?;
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
    let ids_vec: Vec<&str> = ids.iter().map(String::as_str).collect();
    let list_json = crate::pyjson::dumps(&json!(ids_vec), crate::pyjson::Style::Default);
    let line_val = format!("claim_anchor_ids: {list_json}");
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
    let norm_header = header.replace("\r\n", "\n");
    let trimmed = norm_header.strip_suffix('\n').unwrap_or(&norm_header);
    let mut lines: Vec<String> = trimmed.split('\n').map(str::to_string).collect();
    if lines.len() < 2 {
        return Err("unsupported-frontmatter");
    }
    let closing = lines.len() - 1;
    let existing_idx = (1..closing).find(|&i| {
        lines[i]
            .split_once(':')
            .is_some_and(|(k, _)| k.trim() == "claim_anchor_ids")
    });
    if let Some(idx) = existing_idx {
        lines[idx] = line_val;
    } else {
        lines.insert(closing, line_val);
    }
    let mut updated = lines.join("\n");
    updated.push('\n');
    let rendered_header = if ending == "\r\n" {
        updated.replace('\n', "\r\n")
    } else {
        updated
    };
    Ok(format!("{rendered_header}{}", &text[offset..]))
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
            let mut payload =
                serde_json::to_string(&json!([rel_path, text_sha, block.start_char, nonce]))
                    .unwrap_or_default();
            payload.push('\n');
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

/// Safe locked atomic replacement matching `memory_anchor_cmd._replace`.
fn read_bounded_from_file(file: &fs::File, limit: usize) -> std::io::Result<Vec<u8>> {
    let mut reader = file;
    reader.seek(SeekFrom::Start(0))?;
    let mut buf = Vec::new();
    reader.take((limit as u64) + 1).read_to_end(&mut buf)?;
    if buf.len() > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "card exceeds maximum byte limit",
        ));
    }
    Ok(buf)
}

fn replace_card_locked(
    path: &Path,
    target: &Path,
    original: &[u8],
    updated: &[u8],
) -> std::io::Result<()> {
    if symlinked_between(path, target) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "card path contains a symlink",
        ));
    }
    #[cfg(unix)]
    let lock = FileLock::lock_existing_readonly(path)?;
    #[cfg(unix)]
    let card_file = lock.file();
    #[cfg(not(unix))]
    let card_file = &fs::File::open(path)?;

    if symlinked_between(path, target) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "card path contains a symlink",
        ));
    }
    let before = card_file.metadata()?;
    if !before.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "card must be a regular file",
        ));
    }
    #[cfg(unix)]
    let (before_dev, before_ino, before_uid, before_gid, before_mode, before_stamp) = {
        use std::os::unix::fs::MetadataExt;
        if before.nlink() != 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "card must be a regular single-link file",
            ));
        }
        let lstat = fs::symlink_metadata(path)?;
        if !lstat.file_type().is_file()
            || (lstat.dev(), lstat.ino()) != (before.dev(), before.ino())
        {
            return Err(std::io::Error::other(
                "card was replaced since it was opened",
            ));
        }
        (
            before.dev(),
            before.ino(),
            before.uid(),
            before.gid(),
            before.mode() & 0o7777,
            (
                before.size(),
                before.mtime(),
                before.mtime_nsec(),
                before.ctime(),
                before.ctime_nsec(),
            ),
        )
    };
    if read_bounded_from_file(card_file, MAX_CARD_BYTES)? != original {
        return Err(std::io::Error::other("card changed since it was scanned"));
    }

    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::other("card has no parent directory"))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| std::io::Error::other("invalid card filename"))?;
    let suffix = random_hex(4)?;
    let temp_path = parent.join(format!(".{name}.anchor-{suffix}.tmp"));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut out = opts.open(&temp_path)?;
        out.write_all(updated)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let temp_meta = out.metadata()?;
            if temp_meta.uid() != before_uid || temp_meta.gid() != before_gid {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "cannot preserve card owner or group",
                ));
            }
            out.set_permissions(fs::Permissions::from_mode(before_mode))?;
        }
        out.sync_all()?;
        drop(out);

        if symlinked_between(path, target) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "card path contains a symlink",
            ));
        }
        let live = fs::symlink_metadata(path)?;
        if !live.file_type().is_file() {
            return Err(std::io::Error::other(
                "card was replaced since it was scanned",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let live_stamp = (
                live.size(),
                live.mtime(),
                live.mtime_nsec(),
                live.ctime(),
                live.ctime_nsec(),
            );
            if (live.dev(), live.ino()) != (before_dev, before_ino) || live_stamp != before_stamp {
                return Err(std::io::Error::other("card changed since it was scanned"));
            }
        }
        if read_bounded_from_file(card_file, MAX_CARD_BYTES)? != original {
            return Err(std::io::Error::other("card changed since it was scanned"));
        }
        fs::rename(&temp_path, path)?;
        #[cfg(unix)]
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    write_res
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

        if updated.len() > MAX_CARD_BYTES {
            *skipped.entry("too-large").or_insert(0) += 1;
            continue;
        }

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
            match replace_card_locked(&path, &target, &raw_bytes, updated.as_bytes()) {
                Ok(()) => {
                    files_changed += 1;
                    blocks_anchored += added;
                }
                Err(_) => {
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
        exit_code: if files_failed == 0 { 0 } else { 1 },
        stdout,
        stderr: String::new(),
    }
}
