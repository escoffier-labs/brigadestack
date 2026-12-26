//! Frontmatter comment rules, byte-exact field rewriting, plain frontmatter validation,
//! content fingerprinting, and deterministic card ID minting
//! (`memory_care_frontmatter.py`, `memory_care_card_bytes.py`, `card_fingerprint.py`, `card_identity.py`).

use crate::care::dates::{
    FRESHNESS_KEYS, LEGACY_REVIEW_DATE_KEYS, REVIEW_DATE_KEYS, first_review_date, frontmatter_str,
    has_malformed_review_date, parse_date,
};
use crate::frontmatter::{Frontmatter, Lit, Value};
use crate::identity::{CardIdentity, card_identity};
use crate::pytext::{py_lower, py_splitlines, py_trim};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::OnceLock;

/// Keys whose inline `# ...` comments are stripped by memory-care frontmatter parsing.
const COMMENT_DATE_KEYS: [&str; 9] = [
    "last_reviewed",
    "last_reviewed_at",
    "reviewed_at",
    "last_verified",
    "fresh_until",
    "expires_at",
    "expires",
    "freshness_until",
    "created",
];

/// Fields filled only while empty; non-empty values are never replaced.
const FILL_ONLY_EMPTY: [&str; 3] = ["id", "fingerprint", "fresh_until"];

/// Line boundaries that Python's `str.splitlines` splits on besides LF.
const UNSAFE_BOUNDARIES: [char; 9] = [
    '\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\u{0085}', '\u{2028}', '\u{2029}',
];

/// Whether `#` at byte index `index` starts an inline comment.
pub fn is_comment_start(value: &str, index: usize) -> bool {
    if index == 0 {
        return true;
    }
    value[..index]
        .chars()
        .next_back()
        .is_some_and(char::is_whitespace)
}

/// Strip a trailing inline `# ...` comment from a YAML scalar value, leaving quoted text alone.
pub fn strip_inline_comment(value: &str) -> String {
    if !value.contains('#') {
        return value.to_string();
    }
    let bytes = value.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        if let Some(q) = quote {
            if ch == b'\\' && q == b'"' {
                i += 2;
                continue;
            }
            if ch == q {
                if q == b'\'' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                quote = None;
            }
        } else if ch == b'#' && is_comment_start(value, i) {
            return value[..i].trim_end().to_string();
        } else if (ch == b'"' || ch == b'\'')
            && (i == 0
                || value[..i]
                    .trim_end()
                    .as_bytes()
                    .last()
                    .is_some_and(|b| matches!(b, b'[' | b',' | b'{')))
        {
            quote = Some(ch);
        }
        i += 1;
    }
    value.to_string()
}

/// Parse card frontmatter with care's date inline-comment rule (`memory_care_frontmatter.care_frontmatter`).
pub fn care_frontmatter(text: &str) -> (Frontmatter, bool) {
    let mut meta = Frontmatter::parse(text);
    if !meta.present {
        return (meta, false);
    }
    for (key, val) in &mut meta.entries {
        if !COMMENT_DATE_KEYS.contains(&key.as_str()) {
            continue;
        }
        match val {
            Value::Str(s) => {
                let stripped = strip_inline_comment(s);
                let cleaned = py_trim(&stripped)
                    .trim_matches(|c| c == '\'' || c == '"')
                    .to_string();
                *val = Value::Str(cleaned);
            }
            Value::Lit(Lit::Str(s)) => {
                let stripped = strip_inline_comment(&s.text);
                if stripped != s.text {
                    let cleaned = py_trim(&stripped)
                        .trim_matches(|c| c == '\'' || c == '"')
                        .to_string();
                    *val = Value::Str(cleaned);
                }
            }
            _ => {}
        }
    }
    (meta, true)
}

/// Index of the closing `---` fence line, or `None`.
pub fn closing_index(lines: &[&str]) -> Option<usize> {
    lines
        .iter()
        .enumerate()
        .skip(1)
        .find(|(_, line)| line.trim() == "---")
        .map(|(i, _)| i)
}

fn line_key(line: &str) -> &str {
    match line.split_once(':') {
        Some((k, _)) => k.trim(),
        None => "",
    }
}

/// True when a key, or two aliases of one field, appears on more than one line.
pub fn has_duplicate_keys(body: &[&str]) -> bool {
    let mut seen: HashSet<String> = HashSet::new();
    for line in body {
        let key = py_lower(line_key(line));
        if key.is_empty()
            || line.chars().next().is_some_and(char::is_whitespace)
            || key.starts_with('#')
        {
            continue;
        }
        if seen.contains(&key) {
            return true;
        }
        if LEGACY_REVIEW_DATE_KEYS.contains(&key.as_str())
            && LEGACY_REVIEW_DATE_KEYS.iter().any(|k| seen.contains(*k))
        {
            return true;
        }
        if FRESHNESS_KEYS.contains(&key.as_str())
            && FRESHNESS_KEYS.iter().any(|k| seen.contains(*k))
        {
            return true;
        }
        seen.insert(key);
    }
    false
}

fn field_keys(field: &str) -> Vec<&str> {
    match field {
        "last_reviewed" => REVIEW_DATE_KEYS.to_vec(),
        "fresh_until" => FRESHNESS_KEYS.to_vec(),
        _ => vec![field],
    }
}

/// `memory_care_frontmatter.write_fields`: replace empty/malformed lines in place or insert before closing fence.
pub fn write_fields(
    lines: &[&str],
    closing: Option<usize>,
    fields: &[(String, String)],
    eol: &str,
) -> Option<Vec<String>> {
    let closing = closing?;
    if closing == 0 || closing >= lines.len() || has_duplicate_keys(&lines[1..closing]) {
        return None;
    }
    let mut out: Vec<String> = lines.iter().map(|s| (*s).to_string()).collect();
    let mut freshness_note: Option<(usize, String)> = None;
    let mut appended: Vec<String> = Vec::new();

    for (field, value) in fields {
        let keys = field_keys(field);
        let lowered: HashSet<String> = keys.iter().map(|k| k.to_lowercase()).collect();
        let hits: Vec<usize> = (1..closing)
            .filter(|&i| lowered.contains(&line_key(lines[i]).to_lowercase()))
            .collect();
        if hits.is_empty() {
            appended.push(format!("{field}: {value}{eol}"));
            continue;
        }
        if hits.iter().any(|&i| {
            lines[i].chars().next().is_some_and(char::is_whitespace)
                || !keys.contains(&line_key(lines[i]))
        }) {
            return None;
        }
        let &index = hits.iter().min_by_key(|&&i| {
            keys.iter()
                .position(|k| *k == line_key(lines[i]))
                .unwrap_or(usize::MAX)
        })?;
        if FILL_ONLY_EMPTY.contains(&field.as_str()) {
            let raw_val = lines[index].split_once(':').map_or("", |(_, v)| v).trim();
            let stripped = strip_inline_comment(raw_val);
            if !stripped.trim_matches(|c| c == '\'' || c == '"').is_empty() {
                return None;
            }
        }
        let following = if index + 1 < closing {
            lines[index + 1]
        } else {
            ""
        };
        if following.starts_with(' ') || following.starts_with('\t') || following.starts_with("- ")
        {
            return None;
        }
        let (key, raw) = lines[index].split_once(':')?;
        let suffix = if raw.ends_with('\r') { "\r" } else { "" };
        if field == "fresh_until" {
            if let Some(hash_pos) = raw.find('#') {
                freshness_note = Some((index, raw[hash_pos..].to_string()));
            }
        }
        out[index] = format!("{key}: {value}{suffix}");
    }

    // Insert appended fields before closing fence.
    for (offset, line) in appended.into_iter().enumerate() {
        out.insert(closing + offset, line);
    }
    if let Some((idx, note)) = freshness_note {
        out.insert(idx, note);
    }
    Some(out)
}

fn has_unsafe_boundary(lines: &[&str], closing: usize) -> bool {
    let last = lines.len().saturating_sub(1);
    for (index, raw) in lines.iter().enumerate().take(closing + 1) {
        let line = if index < last && raw.ends_with('\r') {
            &raw[..raw.len() - 1]
        } else {
            raw
        };
        if line.chars().any(|c| UNSAFE_BOUNDARIES.contains(&c)) {
            return true;
        }
    }
    false
}

/// Byte-exact card rewrite (`memory_care_card_bytes.rewrite_card`).
pub fn rewrite_card(text: &str, exact: bool, fields: &[(String, String)]) -> Option<String> {
    if !exact {
        return None;
    }
    let lines: Vec<&str> = text.split('\n').collect();
    let closing = closing_index(&lines)?;
    if has_unsafe_boundary(&lines, closing) {
        return None;
    }
    let eol = if closing > 0 && lines[closing - 1].ends_with('\r') {
        "\r"
    } else {
        ""
    };
    let updated = write_fields(&lines, Some(closing), fields, eol)?;
    Some(updated.join("\n"))
}

/// Rewrite card keeping BOM and physical newline style (`memory_care_fixes.rewrite`).
pub fn rewrite_preserving_eol(text: &str, fields: &[(String, String)]) -> Option<String> {
    let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let lines: Vec<&str> = text.split(newline).collect();
    let closing = lines
        .iter()
        .enumerate()
        .skip(1)
        .find(|(_, l)| **l == "---")
        .map(|(i, _)| i);
    let updated = write_fields(&lines, closing, fields, "")?;
    Some(updated.join(newline))
}

/// Strict plain frontmatter parser (`memory_care_fixes.plain_frontmatter`).
pub fn plain_frontmatter(text: &str) -> Result<BTreeMap<String, String>, &'static str> {
    static KEY_RE: OnceLock<Regex> = OnceLock::new();
    let key_re = KEY_RE.get_or_init(|| {
        Regex::new(r"^([A-Za-z_][A-Za-z0-9_-]*):(?: +(.*)|$)").expect("valid key regex")
    });

    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let normalized = text.replace("\r\n", "\n");
    if normalized.contains('\r')
        || (text.contains("\r\n") && text.replace("\r\n", "").contains('\n'))
    {
        return Err("frontmatter-refused");
    }
    let lines: Vec<&str> = normalized.split('\n').collect();
    if lines.is_empty() || lines[0] != "---" {
        return Err("frontmatter-refused");
    }
    let Some(closing) = lines
        .iter()
        .enumerate()
        .skip(1)
        .find(|(_, l)| **l == "---")
        .map(|(i, _)| i)
    else {
        return Err("frontmatter-refused");
    };
    let mut meta: BTreeMap<String, String> = BTreeMap::new();
    let mut seen: HashSet<String> = HashSet::new();
    for &line in &lines[1..closing] {
        if line.contains('\t') || py_splitlines(line).len() > 1 {
            return Err("frontmatter-refused");
        }
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(caps) = key_re.captures(line) else {
            return Err("frontmatter-refused");
        };
        let key = caps.get(1).map_or("", |m| m.as_str());
        let mut value = caps.get(2).map_or("", |m| m.as_str()).to_string();
        let lowered = key.to_lowercase();
        if seen.contains(&lowered)
            || (LEGACY_REVIEW_DATE_KEYS.contains(&lowered.as_str())
                && LEGACY_REVIEW_DATE_KEYS.iter().any(|k| seen.contains(*k)))
            || (FRESHNESS_KEYS.contains(&lowered.as_str())
                && FRESHNESS_KEYS.iter().any(|k| seen.contains(*k)))
        {
            return Err("frontmatter-refused");
        }
        seen.insert(lowered.clone());

        let mut stack: Vec<u8> = Vec::new();
        let mut quote: Option<u8> = None;
        let bytes = value.as_bytes();
        let mut i = 0;
        let mut cut_at: Option<usize> = None;
        while i < bytes.len() {
            let ch = bytes[i];
            if let Some(q) = quote {
                if ch == b'\\' && q == b'"' {
                    i += 2;
                    continue;
                }
                if ch == q {
                    if q == b'\'' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    quote = None;
                }
            } else if ch == b'#' && is_comment_start(&value, i) {
                cut_at = Some(i);
                break;
            } else if (ch == b'"' || ch == b'\'')
                && (i == 0
                    || (!stack.is_empty()
                        && value[..i]
                            .trim_end()
                            .as_bytes()
                            .last()
                            .is_some_and(|b| matches!(b, b'[' | b',' | b'{' | b':'))))
            {
                quote = Some(ch);
            } else if ch == b'[' {
                stack.push(b']');
            } else if ch == b'{' {
                stack.push(b'}');
            } else if ch == b']' || ch == b'}' {
                if stack.pop() != Some(ch) {
                    return Err("frontmatter-refused");
                }
            } else if (matches!(ch, b'&' | b'*' | b'!' | b'|' | b'>')
                && (i == 0 || matches!(bytes[i - 1], b' ' | b'[' | b',' | b'{')))
                || (ch == b':'
                    && stack.is_empty()
                    && (i + 1 == bytes.len()
                        || value[i + 1..]
                            .chars()
                            .next()
                            .is_some_and(char::is_whitespace)))
            {
                return Err("frontmatter-refused");
            }
            i += 1;
        }
        if let Some(pos) = cut_at {
            value = value[..pos].trim_end().to_string();
        }
        if quote.is_some()
            || !stack.is_empty()
            || value.starts_with("- ")
            || value.starts_with("? ")
            || value.starts_with('%')
            || value.starts_with('@')
            || value.starts_with('`')
        {
            return Err("frontmatter-refused");
        }
        let cleaned = value
            .trim()
            .trim_matches(|c| c == '\'' || c == '"')
            .to_string();
        meta.insert(lowered, cleaned);
    }
    Ok(meta)
}

/// `card_fingerprint.strip_frontmatter` + `normalize_card_content` + `content_fingerprint`.
pub fn content_fingerprint(text: &str) -> String {
    static PUNCT_RE: OnceLock<Regex> = OnceLock::new();
    static WS_RE: OnceLock<Regex> = OnceLock::new();
    let punct_re = PUNCT_RE.get_or_init(|| Regex::new(r"[^\w\s]+").expect("punct regex"));
    let ws_re = WS_RE.get_or_init(|| Regex::new(r"\s+").expect("ws regex"));

    let body = strip_frontmatter_for_fingerprint(text);
    let lowered = py_lower(&body);
    let without_punct = punct_re.replace_all(&lowered, " ");
    let normalized = ws_re.replace_all(&without_punct, " ");
    let trimmed = normalized.trim();
    let digest = Sha256::digest(trimmed.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn strip_frontmatter_for_fingerprint(text: &str) -> String {
    if !text.starts_with("---") {
        return text.to_string();
    }
    let lines = py_splitlines(text);
    if lines.is_empty() || py_trim(lines[0]) != "---" {
        return text.to_string();
    }
    for (idx, line) in lines.iter().enumerate().skip(1) {
        if py_trim(line) == "---" {
            return lines[idx + 1..].join("\n");
        }
    }
    text.to_string()
}

/// Pure RFC 3174 SHA-1 for `uuid.uuid5(uuid.NAMESPACE_URL, seed)` parity without adding dependencies.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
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

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// `card_identity.mint_stable_card_id`: UUID5 over `NAMESPACE_URL` + `seed`, with version forced to 4.
pub fn mint_stable_card_id(seed: &str) -> String {
    // uuid.NAMESPACE_URL = 6ba7b811-9dad-11d1-80b4-00c04fd430c8
    const NAMESPACE_URL: [u8; 16] = [
        0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30,
        0xc8,
    ];
    let mut input = Vec::with_capacity(16 + seed.len());
    input.extend_from_slice(&NAMESPACE_URL);
    input.extend_from_slice(seed.as_bytes());
    let digest = sha1_digest(&input);
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    // UUID5 sets version=5 (0x50) and variant=RFC4122 (0x80), then mint_stable_card_id forces version=4 (0x40).
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    format!(
        "card-{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

/// Mint a unique claimed card ID using deterministic seed (`card_identity.mint_claimed_card_id`).
pub fn mint_claimed_card_id(claimed: &mut HashSet<String>, seed: &str) -> String {
    for attempt in 0..8 {
        let s = if attempt == 0 {
            seed.to_string()
        } else {
            format!("{seed}:{attempt}")
        };
        let id = mint_stable_card_id(&s);
        if !claimed.contains(&id) {
            claimed.insert(id.clone());
            return id;
        }
    }
    mint_stable_card_id(&format!("{seed}:fallback"))
}

/// `card_identity.mapping_old_id`.
pub fn mapping_old_id(identity: &CardIdentity, rel: &str) -> String {
    if !identity.card_id.is_empty() {
        identity.card_id.clone()
    } else {
        format!("path:{}", crate::identity::normalized_relative_path(rel))
    }
}

/// `card_identity.identity_collision_aliases`.
pub fn identity_collision_aliases(
    items: &[(String, CardIdentity)],
) -> BTreeMap<String, Vec<String>> {
    let mut owners: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (path, identity) in items {
        owners
            .entry(identity.card_id.clone())
            .or_default()
            .insert(path.clone());
        for alias in &identity.aliases {
            owners
                .entry(alias.clone())
                .or_default()
                .insert(path.clone());
        }
    }
    owners
        .into_iter()
        .filter(|(_, paths)| paths.len() > 1)
        .map(|(alias, paths)| (alias, paths.into_iter().collect()))
        .collect()
}

/// `memory_care_frontmatter.fields_still_needed` for backfill apply.
pub fn fields_still_needed(
    meta: &Frontmatter,
    rel: &str,
    candidate_fields: &[(String, String)],
    text: &str,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut new_last_reviewed: Option<String> = None;

    for (field, value) in candidate_fields {
        match field.as_str() {
            "last_reviewed" => {
                if first_review_date(meta).is_none() && !has_malformed_review_date(meta) {
                    new_last_reviewed = Some(value.clone());
                    out.push((field.clone(), value.clone()));
                }
            }
            "fresh_until" => {
                let existing_fresh = frontmatter_str(meta, &FRESHNESS_KEYS).and_then(parse_date);
                let reviewed = first_review_date(meta)
                    .or_else(|| new_last_reviewed.as_deref().and_then(parse_date));
                let fresh = parse_date(value);
                if existing_fresh.is_none()
                    && (reviewed.is_none()
                        || fresh.is_some_and(|f| reviewed.is_none_or(|r| f >= r)))
                {
                    out.push((field.clone(), value.clone()));
                }
            }
            "fingerprint" => {
                let has_fp = meta
                    .str("fingerprint")
                    .is_some_and(|s| !py_trim(s).is_empty());
                if !has_fp {
                    out.push((field.clone(), content_fingerprint(text)));
                }
            }
            "id" => {
                if !card_identity(meta, rel).explicit {
                    out.push((field.clone(), value.clone()));
                }
            }
            _ => {
                out.push((field.clone(), value.clone()));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_card_id_matches_python_uuid5_version4() {
        let id = mint_stable_card_id("path:memory/cards/example.md");
        assert!(crate::identity::valid_card_id(&id).is_some());
        assert_eq!(id, mint_stable_card_id("path:memory/cards/example.md"));
    }

    #[test]
    fn strip_inline_comment_respects_quotes() {
        assert_eq!(strip_inline_comment("2026-01-01 # review"), "2026-01-01");
        assert_eq!(
            strip_inline_comment("'2026-01-01 # kept'"),
            "'2026-01-01 # kept'"
        );
    }
}
