//! Search-result citations (`memory_citations.py`).
//!
//! A citation names where a card's subject is declared in source:
//! `{revision, path, symbol, line}`. This module holds the type, the bounded
//! manifest loader, and `repair`, which resolves hints against pinned Git
//! blobs under a bounded time and byte budget.
use crate::pytext::is_printable;
use crate::search::SearchMatch;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub const MAX_MANIFEST_BYTES: u64 = 32 * 1024;
pub const MAX_ENTRIES: usize = 32;
pub const MAX_BLOB_BYTES: usize = 256 * 1024;
pub const GIT_BUDGET: Duration = Duration::from_secs(3);

/// Where a card's subject is declared, attached to a search match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Citation {
    pub revision: String,
    pub path: String,
    pub symbol: String,
    pub line: u64,
}
impl Citation {
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "revision": self.revision,
            "path": self.path,
            "symbol": self.symbol,
            "line": self.line,
        })
    }
}

/// A validated citation manifest: one `(path, symbol)` hint per card id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub revision: String,
    pub hints: BTreeMap<String, (String, String)>,
}

fn is_oid(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `(?:[A-Za-z0-9_][A-Za-z0-9_.-]*/)*[A-Za-z0-9_][A-Za-z0-9_.-]*\.py`
fn is_source_path(path: &str) -> bool {
    let segment = |s: &str| {
        let mut bytes = s.bytes();
        bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
            && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    path.len() <= 240 && path.ends_with(".py") && path.len() > 3 && path.split('/').all(segment)
}

/// `str.isidentifier()` for the ASCII names the manifest may carry. A
/// non-ASCII identifier is refused here, which only drops the hint.
fn is_identifier(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Object keys of a JSON document, to refuse a duplicate field as Python does.
fn has_duplicate_keys(raw: &str) -> bool {
    struct Dup(bool);
    impl<'de> serde::de::DeserializeSeed<'de> for &mut Dup {
        type Value = ();
        fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
            d.deserialize_any(self)
        }
    }
    impl<'de> serde::de::Visitor<'de> for &mut Dup {
        type Value = ();
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("any JSON value")
        }
        fn visit_bool<E>(self, _: bool) -> Result<(), E> {
            Ok(())
        }
        fn visit_i64<E>(self, _: i64) -> Result<(), E> {
            Ok(())
        }
        fn visit_u64<E>(self, _: u64) -> Result<(), E> {
            Ok(())
        }
        fn visit_f64<E>(self, _: f64) -> Result<(), E> {
            Ok(())
        }
        fn visit_str<E>(self, _: &str) -> Result<(), E> {
            Ok(())
        }
        fn visit_unit<E>(self) -> Result<(), E> {
            Ok(())
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
            while seq.next_element_seed(&mut *self)?.is_some() {}
            Ok(())
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            let mut seen = std::collections::HashSet::new();
            while let Some(key) = map.next_key::<String>()? {
                if !seen.insert(key) {
                    self.0 = true;
                }
                map.next_value_seed(&mut *self)?;
            }
            Ok(())
        }
    }
    let mut dup = Dup(false);
    let mut de = serde_json::Deserializer::from_str(raw);
    serde::de::DeserializeSeed::deserialize(&mut dup, &mut de).is_err() || dup.0
}

/// Validate manifest text (`memory_citations._load_manifest` after the read).
pub fn parse_manifest(raw: &str) -> Option<Manifest> {
    if has_duplicate_keys(raw) {
        return None;
    }
    let data: Value = serde_json::from_str(raw).ok()?;
    let object = data.as_object()?;
    if object.len() != 3 {
        return None;
    }
    let revision = object.get("revision")?.as_str().filter(|r| is_oid(r))?;
    let paths = object.get("paths")?.as_array()?;
    let rows = object.get("hints")?.as_array()?;
    if paths.len().max(rows.len()) > MAX_ENTRIES {
        return None;
    }
    let allowed: Vec<&str> = paths
        .iter()
        .filter_map(Value::as_str)
        .filter(|p| is_source_path(p))
        .collect();
    let id_of = |row: &Value| {
        row.as_object()?
            .get("card_id")?
            .as_str()
            .map(str::to_string)
    };
    let ids: Vec<String> = rows.iter().filter_map(id_of).collect();
    let mut hints = BTreeMap::new();
    for row in rows {
        let Some(row) = row.as_object() else {
            continue;
        };
        let (Some(card_id), Some(path), Some(symbol)) =
            (row.get("card_id"), row.get("path"), row.get("symbol"))
        else {
            continue;
        };
        if row.len() != 3 {
            continue;
        }
        let Some(card_id) = card_id.as_str() else {
            continue;
        };
        let length = card_id.chars().count();
        if length == 0
            || length > 128
            || !card_id.chars().all(is_printable)
            || ids.iter().filter(|id| *id == card_id).count() != 1
        {
            continue;
        }
        let Some(path) = path.as_str().filter(|p| allowed.contains(p)) else {
            continue;
        };
        if let Some(symbol) = symbol.as_str() {
            if symbol.chars().count() <= 128 && symbol.split('.').all(is_identifier) {
                hints.insert(card_id.to_string(), (path.to_string(), symbol.to_string()));
            }
        }
    }
    Some(Manifest {
        revision: revision.to_string(),
        hints,
    })
}

/// Read and validate a citation manifest. `None` for a missing, oversized or malformed file.
pub fn load_manifest(path: &Path) -> Option<Manifest> {
    let expanded = crate::fsio::expand_user(path);
    if !expanded.is_file() {
        return None;
    }
    let data = crate::fsio::read_bounded(&expanded, MAX_MANIFEST_BYTES).ok()?;
    parse_manifest(std::str::from_utf8(&data).ok()?)
}

const GIT_STRIP_ENV: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_CEILING_DIRECTORIES",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_REPLACE_REFS",
    "GIT_NO_REPLACE_OBJECTS",
    "GIT_LITERAL_PATHSPECS",
    "GIT_GLOB_PATHSPECS",
    "GIT_NOGLOB_PATHSPECS",
    "GIT_ICASE_PATHSPECS",
];

fn sanitized_git_command(target: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new("git");
    cmd.env_clear();
    for (k, v) in std::env::vars_os() {
        if let Some(ks) = k.to_str() {
            if GIT_STRIP_ENV.contains(&ks)
                || ks.starts_with("GIT_CONFIG_KEY_")
                || ks.starts_with("GIT_CONFIG_VALUE_")
            {
                continue;
            }
        }
        cmd.env(k, v);
    }
    let devnull = if cfg!(windows) { "NUL" } else { "/dev/null" };
    cmd.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", devnull)
        .env("LC_ALL", "C")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_TERMINAL_PROMPT", "0");
    cmd.arg("-C")
        .arg(target)
        .arg("--no-replace-objects")
        .arg("--literal-pathspecs")
        .arg("--git-dir=.git")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    cmd
}

/// Run one bounded, sanitized git command under a wall-clock deadline.
fn bounded_git_output(target: &Path, deadline: Instant, args: &[&str]) -> Option<Vec<u8>> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return None;
    }
    let mut child = sanitized_git_command(target, args).spawn().ok()?;
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let limit = (MAX_BLOB_BYTES as u64) + 1;
        let _ = stdout.by_ref().take(limit).read_to_end(&mut buf);
        let _ = tx.send(buf);
    });
    let data = match rx.recv_timeout(remaining) {
        Ok(data) => data,
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            return None;
        }
    };
    let overflow = data.len() > MAX_BLOB_BYTES;
    if overflow {
        let _ = child.kill();
    }
    let status = child.wait().ok()?;
    let _ = reader.join();
    if overflow || !status.success() {
        return None;
    }
    Some(data)
}

/// Read a regular-file blob from `revision:path` after verifying `ls-tree -l -z`.
fn read_source(target: &Path, deadline: Instant, revision: &str, path: &str) -> Option<Vec<u8>> {
    let entry = bounded_git_output(
        target,
        deadline,
        &["ls-tree", "-l", "-z", revision, "--", path],
    )?;
    if entry.is_empty() {
        return None;
    }
    let tab = entry.iter().position(|b| *b == b'\t')?;
    let metadata = &entry[..tab];
    let entry_path = &entry[tab + 1..];
    if entry_path.len() != path.len() + 1
        || &entry_path[..path.len()] != path.as_bytes()
        || entry_path[path.len()] != 0
    {
        return None;
    }
    let fields: Vec<&[u8]> = metadata
        .split(|b| b.is_ascii_whitespace())
        .filter(|s| !s.is_empty())
        .collect();
    if fields.len() != 4 {
        return None;
    }
    let (mode, kind, oid, size_bytes) = (fields[0], fields[1], fields[2], fields[3]);
    if (mode != b"100644" && mode != b"100755") || kind != b"blob" {
        return None;
    }
    if size_bytes.is_empty() || size_bytes.len() > 6 || !size_bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let size: usize = std::str::from_utf8(size_bytes).ok()?.parse().ok()?;
    if size > MAX_BLOB_BYTES {
        return None;
    }
    if oid.len() != revision.len() || !oid.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let oid_str = std::str::from_utf8(oid).ok()?;
    let source = bounded_git_output(target, deadline, &["cat-file", "blob", oid_str])?;
    (source.len() == size).then_some(source)
}

#[derive(Clone, Debug)]
struct LogicalLine {
    lineno: u64,
    indent: usize,
    text: String,
}

/// Split Python source into logical lines, validating string/bracket balance.
/// Returns `None` on invalid UTF-8, NUL bytes, unclosed strings, or unbalanced brackets.
fn split_logical_lines(source: &[u8]) -> Option<Vec<LogicalLine>> {
    if source.contains(&0) {
        return None;
    }
    let text = std::str::from_utf8(source).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut lineno: u64 = 1;
    let mut lines: Vec<LogicalLine> = Vec::new();
    let mut cur = String::new();
    let mut cur_lineno: Option<u64> = None;
    let mut cur_indent: usize = 0;
    let mut at_line_start = true;
    let mut indent_width: usize = 0;
    let mut paren_stack: Vec<u8> = Vec::new();

    while i < len {
        let b = bytes[i];
        if at_line_start {
            if b == b' ' {
                indent_width += 1;
                i += 1;
                continue;
            }
            if b == b'\t' {
                indent_width = (indent_width / 8 + 1) * 8;
                i += 1;
                continue;
            }
            if b == 0x0c {
                // Python resets the column count on a leading form feed (\f).
                indent_width = 0;
                i += 1;
                continue;
            }
            if b == b'\r' {
                i += 1;
                if i < len && bytes[i] == b'\n' {
                    i += 1;
                }
                lineno += 1;
                indent_width = 0;
                continue;
            }
            if b == b'\n' {
                i += 1;
                lineno += 1;
                indent_width = 0;
                continue;
            }
            if b == b'#' {
                while i < len && bytes[i] != b'\n' && bytes[i] != b'\r' {
                    i += 1;
                }
                continue;
            }
            if cur_lineno.is_none() {
                cur_lineno = Some(lineno);
                cur_indent = indent_width;
            }
            at_line_start = false;
        }

        match b {
            b'#' => {
                while i < len && bytes[i] != b'\n' && bytes[i] != b'\r' {
                    i += 1;
                }
            }
            b'\\' => {
                if i + 1 < len && bytes[i + 1] == b'\n' {
                    i += 2;
                    lineno += 1;
                    cur.push(' ');
                    continue;
                }
                if i + 2 < len && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
                    i += 3;
                    lineno += 1;
                    cur.push(' ');
                    continue;
                }
                cur.push('\\');
                i += 1;
            }
            b'\'' | b'"' => {
                let quote = b;
                let triple = i + 2 < len && bytes[i + 1] == quote && bytes[i + 2] == quote;
                if triple {
                    i += 3;
                    cur.push_str("\"\"\"");
                    let mut closed = false;
                    while i < len {
                        if bytes[i] == b'\\' {
                            i += 1;
                            if i < len {
                                if bytes[i] == b'\n' {
                                    lineno += 1;
                                } else if bytes[i] == b'\r' {
                                    lineno += 1;
                                    if i + 1 < len && bytes[i + 1] == b'\n' {
                                        i += 1;
                                    }
                                }
                                i += 1;
                            }
                            continue;
                        }
                        if bytes[i] == quote
                            && i + 2 < len
                            && bytes[i + 1] == quote
                            && bytes[i + 2] == quote
                        {
                            i += 3;
                            closed = true;
                            break;
                        }
                        if bytes[i] == b'\n' {
                            lineno += 1;
                        } else if bytes[i] == b'\r' {
                            lineno += 1;
                            if i + 1 < len && bytes[i + 1] == b'\n' {
                                i += 1;
                            }
                        }
                        i += 1;
                    }
                    if !closed {
                        return None;
                    }
                } else {
                    i += 1;
                    cur.push('"');
                    let mut closed = false;
                    while i < len {
                        if bytes[i] == b'\\' {
                            i += 1;
                            if i < len {
                                if bytes[i] == b'\n' {
                                    lineno += 1;
                                } else if bytes[i] == b'\r' {
                                    lineno += 1;
                                    if i + 1 < len && bytes[i + 1] == b'\n' {
                                        i += 1;
                                    }
                                }
                                i += 1;
                            }
                            continue;
                        }
                        if bytes[i] == b'\n' || bytes[i] == b'\r' {
                            return None;
                        }
                        if bytes[i] == quote {
                            i += 1;
                            closed = true;
                            break;
                        }
                        i += 1;
                    }
                    if !closed {
                        return None;
                    }
                    cur.push('"');
                }
            }
            b'(' | b'[' | b'{' => {
                paren_stack.push(b);
                cur.push(b as char);
                i += 1;
            }
            b')' | b']' | b'}' => {
                let expected = match b {
                    b')' => b'(',
                    b']' => b'[',
                    b'}' => b'{',
                    _ => unreachable!(),
                };
                if paren_stack.pop() != Some(expected) {
                    return None;
                }
                cur.push(b as char);
                i += 1;
            }
            b'\r' | b'\n' => {
                if b == b'\r' && i + 1 < len && bytes[i + 1] == b'\n' {
                    i += 2;
                } else {
                    i += 1;
                }
                lineno += 1;
                if paren_stack.is_empty() {
                    let trimmed = cur.trim().to_string();
                    if !trimmed.is_empty() {
                        lines.push(LogicalLine {
                            lineno: cur_lineno.unwrap_or(lineno - 1),
                            indent: cur_indent,
                            text: trimmed,
                        });
                    }
                    cur.clear();
                    cur_lineno = None;
                    indent_width = 0;
                    at_line_start = true;
                } else {
                    cur.push(' ');
                }
            }
            _ => {
                // Copy full UTF-8 char
                let ch = text[i..].chars().next()?;
                cur.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    if !paren_stack.is_empty() {
        return None;
    }
    let trimmed = cur.trim().to_string();
    if !trimmed.is_empty() {
        lines.push(LogicalLine {
            lineno: cur_lineno.unwrap_or(lineno),
            indent: cur_indent,
            text: trimmed,
        });
    }
    Some(lines)
}

/// Find the header colon at bracket depth 0, returning `(header, inline_suite)`.
fn split_header_colon(text: &str) -> Option<(&str, &str)> {
    let mut depth = 0usize;
    for (idx, ch) in text.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ':' if depth == 0 => {
                return Some((&text[..idx], text[idx + 1..].trim()));
            }
            _ => {}
        }
    }
    None
}

fn parse_keyword_ident<'a>(text: &'a str, kw: &str) -> Option<(&'a str, &'a str)> {
    let rest = text.strip_prefix(kw)?;
    let first = rest.chars().next()?;
    if !first.is_ascii_whitespace() {
        return None;
    }
    let rest = rest.trim_start();
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    let name = &rest[..end];
    if !is_identifier(name) {
        return None;
    }
    Some((name, rest[end..].trim_start()))
}

fn is_control_header(text: &str) -> bool {
    const KEYWORDS: &[&str] = &[
        "if",
        "elif",
        "else",
        "for",
        "async for",
        "while",
        "try",
        "except",
        "finally",
        "with",
        "async with",
        "match",
        "case",
    ];
    for kw in KEYWORDS {
        if let Some(rest) = text.strip_prefix(kw) {
            if rest.is_empty()
                || rest.starts_with(|c: char| c.is_ascii_whitespace() || c == ':' || c == '(')
            {
                return split_header_colon(text).is_some();
            }
        }
    }
    false
}

#[derive(Clone, Debug)]
enum ScopeKind {
    Module,
    Class { prefix: String, direct: bool },
    Function,
    Control,
}

#[derive(Clone, Debug)]
struct Scope {
    header_indent: usize,
    kind: ScopeKind,
    has_body: bool,
}

/// Skip optional PEP 695 type parameters (`[T, U: int]`) after a `def` or `class` name.
fn skip_optional_type_params(s: &str) -> Option<&str> {
    let trimmed = s.trim_start();
    if !trimmed.starts_with('[') {
        return Some(trimmed);
    }
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    let mut depth = 0usize;
    let mut in_quote: Option<(u8, bool)> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some((q, triple)) = in_quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if triple {
                if i + 2 < bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                    in_quote = None;
                    i += 3;
                    continue;
                }
            } else if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' | b'"' => {
                // `split_logical_lines` normalizes triple-quoted string literals to a standalone `"""` placeholder.
                if i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b {
                    if b == b'"' {
                        i += 3;
                        continue;
                    }
                    in_quote = Some((b, true));
                    i += 3;
                    continue;
                }
                in_quote = Some((b, false));
            }
            b'[' => depth += 1,
            b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    if trimmed[1..i].trim().is_empty() {
                        return None;
                    }
                    return Some(trimmed[i + 1..].trim_start());
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Extract unique direct top-level and class-nested Python declarations (`memory_citations._declarations`).
pub fn python_declarations(source: &[u8]) -> BTreeMap<String, u64> {
    let Some(lines) = split_logical_lines(source) else {
        return BTreeMap::new();
    };
    let mut definitions: HashMap<String, Vec<Option<u64>>> = HashMap::new();
    let mut stack: Vec<Scope> = vec![Scope {
        header_indent: 0,
        kind: ScopeKind::Module,
        has_body: true,
    }];

    for line in &lines {
        // Pop scopes whose header_indent >= line.indent (except Module at stack[0]).
        while stack.len() > 1 && line.indent <= stack.last().unwrap().header_indent {
            let popped = stack.pop().unwrap();
            if !popped.has_body {
                return BTreeMap::new();
            }
        }
        // Any logical line nested inside the current scope satisfies its required body.
        stack.last_mut().unwrap().has_body = true;

        // If inside a Function scope, ignore declarations but still track nested block headers
        // so empty suites (IndentationError in Python) fail closed.
        if stack.iter().any(|s| matches!(s.kind, ScopeKind::Function)) {
            let text = line.text.as_str();
            let nested_header = parse_keyword_ident(text, "class").is_some()
                || parse_keyword_ident(text, "def").is_some()
                || text
                    .strip_prefix("async")
                    .filter(|r| r.starts_with(|c: char| c.is_ascii_whitespace()))
                    .and_then(|r| parse_keyword_ident(r.trim_start(), "def"))
                    .is_some()
                || is_control_header(text);
            if nested_header {
                if let Some((_hdr, inline_suite)) = split_header_colon(text) {
                    if inline_suite.is_empty() {
                        stack.push(Scope {
                            header_indent: line.indent,
                            kind: ScopeKind::Function,
                            has_body: false,
                        });
                    } else if parse_keyword_ident(inline_suite, "class").is_some()
                        || parse_keyword_ident(inline_suite, "def").is_some()
                        || inline_suite
                            .strip_prefix("async")
                            .filter(|r| r.starts_with(|c: char| c.is_ascii_whitespace()))
                            .and_then(|r| parse_keyword_ident(r.trim_start(), "def"))
                            .is_some()
                    {
                        return BTreeMap::new();
                    }
                }
            }
            continue;
        }

        let text = line.text.as_str();
        if text.starts_with('@') {
            continue;
        }

        let current_direct = !stack.iter().any(|s| match s.kind {
            ScopeKind::Control => true,
            ScopeKind::Class { direct, .. } => !direct,
            _ => false,
        });
        let current_prefix = stack
            .iter()
            .rev()
            .find_map(|s| match &s.kind {
                ScopeKind::Class { prefix, .. } => Some(prefix.as_str()),
                _ => None,
            })
            .unwrap_or("");

        // Handle `class <name>[T](...):`
        if let Some((name, after_name)) = parse_keyword_ident(text, "class") {
            let Some(after_params) = skip_optional_type_params(after_name) else {
                return BTreeMap::new();
            };
            let Some((_hdr, inline_suite)) = split_header_colon(after_params) else {
                return BTreeMap::new();
            };
            let full = format!("{current_prefix}{name}");
            definitions
                .entry(full.clone())
                .or_default()
                .push(current_direct.then_some(line.lineno));
            if inline_suite.is_empty() {
                stack.push(Scope {
                    header_indent: line.indent,
                    kind: ScopeKind::Class {
                        prefix: format!("{full}."),
                        direct: current_direct,
                    },
                    has_body: false,
                });
            }
            continue;
        }

        // Handle `def <name>[T](...):` or `async def <name>[T](...):`
        let def_match = parse_keyword_ident(text, "def").or_else(|| {
            text.strip_prefix("async")
                .filter(|r| r.starts_with(|c: char| c.is_ascii_whitespace()))
                .and_then(|r| parse_keyword_ident(r.trim_start(), "def"))
        });
        if let Some((name, after_name)) = def_match {
            let Some(after_params) = skip_optional_type_params(after_name) else {
                return BTreeMap::new();
            };
            if !after_params.starts_with('(') {
                return BTreeMap::new();
            }
            let Some((_hdr, inline_suite)) = split_header_colon(after_params) else {
                return BTreeMap::new();
            };
            let full = format!("{current_prefix}{name}");
            definitions
                .entry(full)
                .or_default()
                .push(current_direct.then_some(line.lineno));
            if inline_suite.is_empty() {
                stack.push(Scope {
                    header_indent: line.indent,
                    kind: ScopeKind::Function,
                    has_body: false,
                });
            }
            continue;
        }

        // Handle control-flow headers (`if`, `try`, `for`, `with`, `match`, etc.)
        if is_control_header(text) {
            if let Some((_hdr, inline_suite)) = split_header_colon(text) {
                if inline_suite.is_empty() {
                    stack.push(Scope {
                        header_indent: line.indent,
                        kind: ScopeKind::Control,
                        has_body: false,
                    });
                } else {
                    // Inline compound statements (`if cond: def f(): pass`) are SyntaxErrors in Python.
                    let inline_decl = parse_keyword_ident(inline_suite, "class")
                        .or_else(|| parse_keyword_ident(inline_suite, "def"))
                        .or_else(|| {
                            inline_suite
                                .strip_prefix("async")
                                .filter(|r| r.starts_with(|c: char| c.is_ascii_whitespace()))
                                .and_then(|r| parse_keyword_ident(r.trim_start(), "def"))
                        });
                    if inline_decl.is_some() {
                        return BTreeMap::new();
                    }
                }
            }
        }
    }

    if stack.iter().any(|s| !s.has_body) {
        return BTreeMap::new();
    }

    let unique: BTreeMap<String, u64> = definitions
        .into_iter()
        .filter_map(|(name, lines)| {
            if lines.len() == 1 {
                lines[0].map(|lineno| (name, lineno))
            } else {
                None
            }
        })
        .collect();
    unique
        .iter()
        .filter(|(name, _)| {
            name.match_indices('.')
                .all(|(idx, _)| unique.contains_key(&name[..idx]))
        })
        .map(|(k, v)| (k.clone(), *v))
        .collect()
}

/// Attach citations after ranking, consulting only hinted, returned card IDs
/// (`memory_citations.repair`).
pub fn repair<'a, I>(
    target: &Path,
    manifest_path: &Path,
    matches: &mut [SearchMatch],
    eligible_ids: I,
) where
    I: IntoIterator<Item = &'a str>,
{
    if matches.is_empty() {
        return;
    }
    let Some(manifest) = load_manifest(manifest_path) else {
        return;
    };
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for id in eligible_ids {
        *counts.entry(id).or_insert(0) += 1;
    }
    let candidate_indices: Vec<usize> = matches
        .iter()
        .enumerate()
        .filter(|(_, m)| {
            manifest.hints.contains_key(&m.card_id)
                && counts.get(m.card_id.as_str()).copied() == Some(1)
        })
        .map(|(idx, _)| idx)
        .collect();
    if candidate_indices.is_empty() {
        return;
    }
    let deadline = Instant::now() + GIT_BUDGET;
    let commit_spec = format!("{}^{{commit}}", manifest.revision);
    let Some(resolved) =
        bounded_git_output(target, deadline, &["rev-parse", "--verify", &commit_spec])
    else {
        return;
    };
    let expected = format!("{}\n", manifest.revision);
    if resolved != expected.as_bytes() {
        return;
    }
    let mut cache: HashMap<String, BTreeMap<String, u64>> = HashMap::new();
    for idx in candidate_indices {
        let Some((path, symbol)) = manifest.hints.get(&matches[idx].card_id) else {
            continue;
        };
        let decls = cache.entry(path.clone()).or_insert_with(|| {
            read_source(target, deadline, &manifest.revision, path)
                .map(|src| python_declarations(&src))
                .unwrap_or_default()
        });
        if let Some(&line) = decls.get(symbol) {
            matches[idx].citation = Some(Citation {
                revision: manifest.revision.clone(),
                path: path.clone(),
                symbol: symbol.clone(),
                line,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REV: &str = "0123456789abcdef0123456789abcdef01234567";

    #[test]
    fn accepts_a_well_formed_manifest() {
        let raw = format!(
            r#"{{"revision":"{REV}","paths":["src/brigade/memory_cmd.py","../x.py"],
            "hints":[{{"card_id":"a","path":"src/brigade/memory_cmd.py","symbol":"Cls.method"}},
                     {{"card_id":"b","path":"../x.py","symbol":"f"}},
                     {{"card_id":"c","path":"src/brigade/memory_cmd.py","symbol":"1bad"}}]}}"#
        );
        let manifest = parse_manifest(&raw).unwrap();
        assert_eq!(manifest.revision, REV);
        assert_eq!(manifest.hints.len(), 1);
        assert_eq!(manifest.hints["a"].1, "Cls.method");
    }

    #[test]
    fn refuses_bad_shapes() {
        assert!(parse_manifest(r#"{"revision":"abc","paths":[],"hints":[]}"#).is_none());
        let extra = format!(r#"{{"revision":"{REV}","paths":[],"hints":[],"x":1}}"#);
        assert!(parse_manifest(&extra).is_none());
        let dup = format!(r#"{{"revision":"{REV}","paths":[],"hints":[],"hints":[]}}"#);
        assert!(parse_manifest(&dup).is_none());
        let repeated = format!(
            r#"{{"revision":"{REV}","paths":["a.py"],"hints":[
            {{"card_id":"a","path":"a.py","symbol":"f"}},{{"card_id":"a","path":"a.py","symbol":"g"}}]}}"#
        );
        assert!(parse_manifest(&repeated).unwrap().hints.is_empty());
    }
}
