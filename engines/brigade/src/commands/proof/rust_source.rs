//! Rust source masking and item location for the Kani audits. Every masked
//! text keeps byte offsets and newlines, so spans map back to the original.

use super::util::{find_all, is_match};

fn mask(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend(bytes.iter().map(|b| if *b == b'\n' { b'\n' } else { b' ' }));
}

/// Length of a raw string literal starting at `text`, if there is one.
fn raw_string(text: &str) -> Option<usize> {
    let body = text.strip_prefix(['b', 'c']).unwrap_or(text);
    let body = body.strip_prefix('r')?;
    let hashes = body.bytes().take_while(|b| *b == b'#').count();
    let content = body[hashes..].strip_prefix('"')?;
    let closer = format!("\"{}", &body[..hashes]);
    let start = text.len() - content.len();
    Some(
        content
            .find(&closer)
            .map_or(text.len(), |at| start + at + closer.len()),
    )
}

/// Length of a char or byte literal starting at `text` (not a lifetime).
fn char_literal(text: &str) -> Option<usize> {
    let mut chars = text.char_indices().skip(1);
    let (_, first) = chars.next()?;
    if first == '\'' || first == '\n' {
        return None;
    }
    if first == '\\' && chars.next()?.1 == '\n' {
        return None;
    }
    let (at, close) = chars.next()?;
    (close == '\'').then_some(at + 1)
}

/// Mask comments, string literals and char literals.
pub(super) fn strip_comments(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut previous = ' ';
    while let Some(ch) = text[i..].chars().next() {
        let rest = &text[i..];
        let word_before = previous.is_alphanumeric() || previous == '_';
        let end = if let Some(length) = raw_string(rest).filter(|_| !word_before) {
            i + length
        } else if let Some(length) = (ch == '\'').then(|| char_literal(rest)).flatten() {
            i + length
        } else if rest.starts_with("//") {
            i + rest.find('\n').unwrap_or(rest.len())
        } else if rest.starts_with("/*") {
            let mut depth = 1;
            let mut at = i + 2;
            while at < bytes.len() && depth > 0 {
                match bytes.get(at..at + 2) {
                    Some(b"/*") => (depth, at) = (depth + 1, at + 2),
                    Some(b"*/") => (depth, at) = (depth - 1, at + 2),
                    _ => at += 1,
                }
            }
            at
        } else if ch == '"' {
            let mut at = i + 1;
            while at < bytes.len() && bytes[at] != b'"' {
                at += if bytes[at] == b'\\' { 2 } else { 1 };
            }
            let close = at.min(bytes.len());
            out.push(b'"');
            mask(&mut out, &bytes[i + 1..close]);
            if close < bytes.len() {
                out.push(b'"');
            }
            i = (close + 1).min(bytes.len());
            previous = '"';
            // An escape can skip the first byte of a multi-byte character.
            while !text.is_char_boundary(i) {
                out.push(b' ');
                i += 1;
            }
            continue;
        } else {
            out.extend_from_slice(&bytes[i..i + ch.len_utf8()]);
            i += ch.len_utf8();
            previous = ch;
            continue;
        };
        mask(&mut out, &bytes[i..end]);
        previous = bytes[end - 1] as char;
        i = end;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Every balanced `kani::assume(...)` call as `(expression, offset)`.
pub(super) fn assumes(text: &str) -> Vec<(String, usize)> {
    find_all(r"\bkani\s*::\s*assume\s*\(", text)
        .into_iter()
        .map(|(start, open)| {
            let mut depth = 1;
            let mut end = open;
            for byte in text[open..].bytes() {
                depth += match byte {
                    b'(' => 1,
                    b')' => -1,
                    _ => 0,
                };
                if depth == 0 {
                    break;
                }
                end += 1;
            }
            (super::util::collapse(&text[open..end]), start)
        })
        .collect()
}

/// Start of the item (attributes included) that holds the `fn` at `offset`.
fn item_start(text: &str, offset: usize) -> usize {
    let (mut braces, mut parens, mut brackets) = (0usize, 0usize, 0usize);
    for (index, byte) in text.as_bytes()[..offset].iter().enumerate().rev() {
        match byte {
            b'}' | b';' if braces == 0 && parens == 0 && brackets == 0 => return index + 1,
            b']' => brackets += 1,
            b'[' => brackets = brackets.saturating_sub(1),
            b')' => parens += 1,
            b'(' => parens = parens.saturating_sub(1),
            b'}' => braces += 1,
            b'{' => braces = braces.saturating_sub(1),
            _ => {}
        }
    }
    0
}

fn matching_brace(text: &str, open: usize) -> Option<usize> {
    let mut depth = 0;
    for (index, byte) in text.bytes().enumerate().skip(open) {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
    }
    None
}

/// Every `fn name` as `(fn_start, after_name)`.
fn functions(text: &str, name: &str) -> Vec<(usize, usize)> {
    find_all(&format!(r"\bfn\s+\Q{name}\E\b"), text)
}

/// The harness `fn`, preferring one marked `#[kani::proof]` over a decoy.
fn harness_fn(text: &str, harness: &str) -> Option<(usize, usize, usize)> {
    let name = harness.rsplit("::").next().unwrap_or(harness);
    let found = functions(text, name);
    let marked = found
        .iter()
        .find(|(start, _)| text[item_start(text, *start)..*start].contains("kani::proof"));
    let (start, end) = marked.or(found.first())?;
    Some((item_start(text, *start), *start, *end))
}

/// Mask everything outside the harness attributes and body.
pub(super) fn harness_region(text: &str, harness: &str) -> String {
    let mut out = Vec::with_capacity(text.len());
    let span = harness_fn(text, harness).and_then(|(start, _, after)| {
        let open = after + text[after..].find('{')?;
        Some((
            start,
            matching_brace(text, open).map_or(text.len(), |close| close + 1),
        ))
    });
    let (start, end) = span.unwrap_or((text.len(), text.len()));
    mask(&mut out, &text.as_bytes()[..start]);
    out.extend_from_slice(&text.as_bytes()[start..end]);
    mask(&mut out, &text.as_bytes()[end..]);
    String::from_utf8_lossy(&out).into_owned()
}

/// `(open_brace, close_brace)` of the body after a function name.
fn body_span(text: &str, after_name: usize) -> Option<(usize, usize)> {
    let (mut parens, mut brackets) = (0usize, 0usize);
    for (index, byte) in text.bytes().enumerate().skip(after_name) {
        match byte {
            b'(' => parens += 1,
            b')' => parens = parens.saturating_sub(1),
            b'[' => brackets += 1,
            b']' => brackets = brackets.saturating_sub(1),
            b';' if parens == 0 && brackets == 0 => return None,
            b'{' if parens == 0 && brackets == 0 => {
                return matching_brace(text, index).map(|close| (index, close));
            }
            _ => {}
        }
    }
    None
}

pub(super) struct HarnessSpan {
    pub item: usize,
    pub start: usize,
    pub open: usize,
    pub close: usize,
}

pub(super) fn harness_span(text: &str, harness: &str) -> Option<HarnessSpan> {
    let (item, start, after) = harness_fn(text, harness)?;
    let (open, close) = body_span(text, after)?;
    Some(HarnessSpan {
        item,
        start,
        open,
        close,
    })
}

/// Header text of every block that encloses `offset`.
fn enclosing_headers(text: &str, offset: usize) -> Vec<&str> {
    let mut stack = Vec::new();
    for (index, byte) in text.as_bytes()[..offset].iter().enumerate() {
        match byte {
            b'{' => {
                let start = text[..index].rfind(['}', ';']).map_or(0, |at| at + 1);
                stack.push(&text[start..index]);
            }
            b'}' => {
                stack.pop();
            }
            _ => {}
        }
    }
    stack
}

/// Bodies of every function that `path` (`fn` or `Type::method`) can name.
pub(super) fn body_candidates(text: &str, path: &str) -> Vec<(usize, usize)> {
    let mut qualifiers: Vec<&str> = path.split("::").collect();
    let name = qualifiers.pop().unwrap_or(path);
    functions(text, name)
        .into_iter()
        .filter_map(|(start, after)| {
            let span = body_span(text, after)?;
            let mut wanted = qualifiers.iter().peekable();
            for header in enclosing_headers(text, start) {
                if let Some(qualifier) = wanted.peek() {
                    let pattern = format!(r"\b(?:impl|mod)\b[^\{{;]*\b\Q{qualifier}\E\b");
                    if is_match(&pattern, header) {
                        wanted.next();
                    }
                }
            }
            wanted.peek().is_none().then_some(span)
        })
        .collect()
}
