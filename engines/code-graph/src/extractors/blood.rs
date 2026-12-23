//! Blood extractor: pure-Rust lexer and structural parser for `.blood` source
//! files and `package.blood` / `workspace.blood` manifests (Blood v0.0.19).
//!
//! No external `blood` binary or extra tree-sitter crate is required, so
//! indexing stays deterministic, network-free, and compatible with the locked
//! workspace `Cargo.lock`.

use std::collections::{HashMap, HashSet};

use anyhow::Result;

use crate::extractors::common::{cap_signature, hex_hash, symbol_id};
use crate::model::{CallKind, FileGraph, Import, PendingCall, Symbol};

/// Bump when Blood extraction output can change for the same file content.
pub const EXTRACTOR_FINGERPRINT: &str = "blood-extractor-v1";

/// Blood keywords that can precede `(` or `{` and are never call targets.
const BLOOD_KEYWORDS: &[&str] = &[
    "all",
    "as",
    "assert",
    "break",
    "bundle",
    "catch",
    "const",
    "continue",
    "default",
    "defer",
    "dyn",
    "else",
    "ensures",
    "enum",
    "errdefer",
    "extern",
    "fail",
    "fails",
    "false",
    "fn",
    "for",
    "fork",
    "from",
    "if",
    "impl",
    "in",
    "is",
    "layer",
    "let",
    "linear",
    "loop",
    "match",
    "move",
    "mut",
    "namespace",
    "needs",
    "priv",
    "prop",
    "provide",
    "pub",
    "race",
    "requires",
    "return",
    "scope",
    "service",
    "shareable",
    "struct",
    "test",
    "trait",
    "true",
    "try",
    "type",
    "view",
    "where",
    "while",
    "with_timeout",
];

/// Blood built-in callables that never resolve to a project symbol.
const BLOOD_SKIP: &[&str] = &["dbg"];

const MAX_INTERP_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind {
    Ident(String),
    RawIdent(String),
    StringLit(String),
    Number,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    LAngle,
    RAngle,
    Dot,
    DotDot,
    Comma,
    Colon,
    Semi,
    Eq,
    Arrow,
    FatArrow,
    At,
    Other,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokKind,
    line: usize,
}

impl Token {
    fn is_ident(&self, expected: &str) -> bool {
        matches!(&self.kind, TokKind::Ident(s) if s == expected)
    }

    fn as_ident(&self) -> Option<&str> {
        match &self.kind {
            TokKind::Ident(s) | TokKind::RawIdent(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn is_raw_ident(&self) -> bool {
        matches!(&self.kind, TokKind::RawIdent(_))
    }
}

/// Extract symbols, package dependency imports, and pending calls from a Blood
/// source file or manifest.
pub fn extract_blood(path: &str, content: &str, content_hash: &str) -> Result<FileGraph> {
    let mut parse_errors = false;
    let tokens = lex_blood(content, 1, true, 0, &mut parse_errors);
    let lines: Vec<&str> = content.lines().collect();

    let mut parser = BloodParser {
        path,
        content,
        content_hash,
        lines: &lines,
        tokens: &tokens,
        pos: 0,
        parse_errors,
        current_namespace: None,
        occurrences: HashMap::new(),
        symbols: Vec::new(),
        imports: Vec::new(),
        calls: Vec::new(),
    };
    parser.parse_file();

    Ok(FileGraph {
        path: path.to_string(),
        language: String::new(),
        hash: content_hash.to_string(),
        size: 0,
        modified_at: 0,
        symbols: parser.symbols,
        imports: parser.imports,
        calls: parser.calls,
        parse_errors: parser.parse_errors,
        exports: None,
        conditional_symbols: Vec::new(),
        module_assignments: Vec::new(),
    })
}

fn lex_blood(
    source: &str,
    start_line: usize,
    allow_shebang: bool,
    depth: usize,
    parse_errors: &mut bool,
) -> Vec<Token> {
    if depth > MAX_INTERP_DEPTH {
        *parse_errors = true;
        return Vec::new();
    }
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut line = start_line;
    let mut tokens = Vec::new();

    // Optional shebang on line 1 (top-level file only).
    if allow_shebang && start_line == 1 && bytes.starts_with(b"#!") {
        while i < len && bytes[i] != b'\n' {
            i += 1;
        }
    }

    while i < len {
        let b = bytes[i];
        match b {
            b' ' | b'\t' | b'\r' => {
                i += 1;
            }
            b'\n' => {
                line += 1;
                i += 1;
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'/' => {
                i += 2;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
                // Blood explicitly refuses block comments (`/* */`).
                *parse_errors = true;
                i += 2;
                while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    if bytes[i] == b'\n' {
                        line += 1;
                    }
                    i += 1;
                }
                if i + 1 < len {
                    i += 2;
                } else {
                    i = len;
                }
            }
            b'"' => {
                if i + 2 < len && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' {
                    lex_block_string(source, &mut i, &mut line, depth, &mut tokens, parse_errors);
                } else {
                    lex_regular_string(
                        source,
                        &mut i,
                        &mut line,
                        depth,
                        &mut tokens,
                        parse_errors,
                        true,
                    );
                }
            }
            b'r' if i + 1 < len && bytes[i + 1] == b'#' && is_ident_start_at(bytes, i + 2) => {
                // Raw identifier: `r#test`, `r#if`.
                let tok_line = line;
                i += 2;
                let start = i;
                while i < len && is_ident_continue(bytes[i]) {
                    i += 1;
                }
                tokens.push(Token {
                    kind: TokKind::RawIdent(source[start..i].to_string()),
                    line: tok_line,
                });
            }
            b'r' if is_raw_string_start(bytes, i) => {
                lex_raw_string(source, &mut i, &mut line, &mut tokens, parse_errors);
            }
            b'b' if i + 1 < len && bytes[i + 1] == b'"' => {
                i += 1;
                lex_regular_string(
                    source,
                    &mut i,
                    &mut line,
                    depth,
                    &mut tokens,
                    parse_errors,
                    false,
                );
            }
            b'\'' => {
                let tok_line = line;
                i += 1;
                let mut closed = false;
                while i < len {
                    if bytes[i] == b'\\' && i + 1 < len {
                        if bytes[i + 1] == b'\n' {
                            line += 1;
                        }
                        i += 2;
                    } else if bytes[i] == b'\'' {
                        i += 1;
                        closed = true;
                        break;
                    } else if bytes[i] == b'\n' {
                        break;
                    } else {
                        i += 1;
                    }
                }
                if !closed {
                    *parse_errors = true;
                }
                tokens.push(Token {
                    kind: TokKind::Number,
                    line: tok_line,
                });
            }
            b'0'..=b'9' => {
                let tok_line = line;
                i += 1;
                while i < len {
                    let ch = bytes[i];
                    if ch.is_ascii_alphanumeric()
                        || ch == b'_'
                        || (ch == b'.' && i + 1 < len && bytes[i + 1].is_ascii_digit())
                    {
                        i += 1;
                    } else {
                        break;
                    }
                }
                tokens.push(Token {
                    kind: TokKind::Number,
                    line: tok_line,
                });
            }
            _ if is_ident_start(b) => {
                let tok_line = line;
                let start = i;
                i += 1;
                while i < len && is_ident_continue(bytes[i]) {
                    i += 1;
                }
                tokens.push(Token {
                    kind: TokKind::Ident(source[start..i].to_string()),
                    line: tok_line,
                });
            }
            b'(' => {
                tokens.push(Token {
                    kind: TokKind::LParen,
                    line,
                });
                i += 1;
            }
            b')' => {
                tokens.push(Token {
                    kind: TokKind::RParen,
                    line,
                });
                i += 1;
            }
            b'{' => {
                tokens.push(Token {
                    kind: TokKind::LBrace,
                    line,
                });
                i += 1;
            }
            b'}' => {
                tokens.push(Token {
                    kind: TokKind::RBrace,
                    line,
                });
                i += 1;
            }
            b'[' => {
                tokens.push(Token {
                    kind: TokKind::LBracket,
                    line,
                });
                i += 1;
            }
            b']' => {
                tokens.push(Token {
                    kind: TokKind::RBracket,
                    line,
                });
                i += 1;
            }
            b'<' => {
                if i + 1 < len && (bytes[i + 1] == b'=' || bytes[i + 1] == b'<') {
                    tokens.push(Token {
                        kind: TokKind::Other,
                        line,
                    });
                    i += 2;
                } else {
                    tokens.push(Token {
                        kind: TokKind::LAngle,
                        line,
                    });
                    i += 1;
                }
            }
            b'>' => {
                if i + 1 < len && bytes[i + 1] == b'=' {
                    tokens.push(Token {
                        kind: TokKind::Other,
                        line,
                    });
                    i += 2;
                } else {
                    tokens.push(Token {
                        kind: TokKind::RAngle,
                        line,
                    });
                    i += 1;
                }
            }
            b'.' => {
                if i + 1 < len && bytes[i + 1] == b'.' {
                    tokens.push(Token {
                        kind: TokKind::DotDot,
                        line,
                    });
                    i += 2;
                    if i < len && bytes[i] == b'=' {
                        i += 1;
                    }
                } else {
                    tokens.push(Token {
                        kind: TokKind::Dot,
                        line,
                    });
                    i += 1;
                }
            }
            b',' => {
                tokens.push(Token {
                    kind: TokKind::Comma,
                    line,
                });
                i += 1;
            }
            b':' => {
                tokens.push(Token {
                    kind: TokKind::Colon,
                    line,
                });
                i += 1;
            }
            b';' => {
                tokens.push(Token {
                    kind: TokKind::Semi,
                    line,
                });
                i += 1;
            }
            b'@' => {
                tokens.push(Token {
                    kind: TokKind::At,
                    line,
                });
                i += 1;
            }
            b'-' if i + 1 < len && bytes[i + 1] == b'>' => {
                tokens.push(Token {
                    kind: TokKind::Arrow,
                    line,
                });
                i += 2;
            }
            b'=' if i + 1 < len && bytes[i + 1] == b'>' => {
                tokens.push(Token {
                    kind: TokKind::FatArrow,
                    line,
                });
                i += 2;
            }
            b'=' if i + 1 < len && bytes[i + 1] == b'=' => {
                tokens.push(Token {
                    kind: TokKind::Other,
                    line,
                });
                i += 2;
            }
            b'=' => {
                tokens.push(Token {
                    kind: TokKind::Eq,
                    line,
                });
                i += 1;
            }
            b'!' | b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^'
                if i + 1 < len && bytes[i + 1] == b'=' =>
            {
                tokens.push(Token {
                    kind: TokKind::Other,
                    line,
                });
                i += 2;
            }
            b'!' | b'?' | b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^' | b'~' | b'$' => {
                tokens.push(Token {
                    kind: TokKind::Other,
                    line,
                });
                i += 1;
            }
            _ => {
                // Non-ASCII bytes in comments/strings are handled above; stray
                // invalid characters in code mark a parse error.
                *parse_errors = true;
                i += 1;
            }
        }
    }

    tokens
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_ident_start_at(bytes: &[u8], idx: usize) -> bool {
    idx < bytes.len() && is_ident_start(bytes[idx])
}

fn is_raw_string_start(bytes: &[u8], idx: usize) -> bool {
    let mut j = idx + 1;
    while j < bytes.len() && bytes[j] == b'#' {
        j += 1;
    }
    j < bytes.len() && bytes[j] == b'"'
}

fn lex_raw_string(
    source: &str,
    i: &mut usize,
    line: &mut usize,
    tokens: &mut Vec<Token>,
    parse_errors: &mut bool,
) {
    let bytes = source.as_bytes();
    let tok_line = *line;
    *i += 1; // skip 'r'
    let mut hashes = 0usize;
    while *i < bytes.len() && bytes[*i] == b'#' {
        hashes += 1;
        *i += 1;
    }
    *i += 1; // skip '"'
    let content_start = *i;
    let mut closed = false;
    while *i < bytes.len() {
        if bytes[*i] == b'\n' {
            *line += 1;
            *i += 1;
        } else if bytes[*i] == b'"' {
            let mut h = 0;
            while h < hashes && *i + 1 + h < bytes.len() && bytes[*i + 1 + h] == b'#' {
                h += 1;
            }
            if h == hashes {
                let text = source[content_start..*i].to_string();
                *i += 1 + hashes;
                tokens.push(Token {
                    kind: TokKind::StringLit(text),
                    line: tok_line,
                });
                closed = true;
                break;
            }
            *i += 1;
        } else {
            *i += 1;
        }
    }
    if !closed {
        *parse_errors = true;
        tokens.push(Token {
            kind: TokKind::StringLit(String::new()),
            line: tok_line,
        });
    }
}

fn lex_regular_string(
    source: &str,
    i: &mut usize,
    line: &mut usize,
    depth: usize,
    tokens: &mut Vec<Token>,
    parse_errors: &mut bool,
    allow_interpolation: bool,
) {
    let bytes = source.as_bytes();
    let tok_line = *line;
    *i += 1; // skip '"'
    let content_start = *i;
    let mut interp_tokens: Vec<Token> = Vec::new();
    let mut closed = false;

    while *i < bytes.len() {
        let b = bytes[*i];
        if b == b'\\' && *i + 1 < bytes.len() {
            if bytes[*i + 1] == b'\n' {
                *line += 1;
            }
            *i += 2;
        } else if allow_interpolation && b == b'$' && *i + 1 < bytes.len() && bytes[*i + 1] == b'$'
        {
            *i += 2;
        } else if allow_interpolation && b == b'$' && *i + 1 < bytes.len() && bytes[*i + 1] == b'{'
        {
            let expr_line = *line;
            *i += 2;
            let expr_start = *i;
            let expr_end = scan_interpolation_end(bytes, i, line, depth + 1, parse_errors);
            let sub = lex_blood(
                &source[expr_start..expr_end],
                expr_line,
                false,
                depth + 1,
                parse_errors,
            );
            if !sub.is_empty() {
                interp_tokens.push(Token {
                    kind: TokKind::Other,
                    line: expr_line,
                });
                interp_tokens.extend(sub);
                interp_tokens.push(Token {
                    kind: TokKind::Other,
                    line: *line,
                });
            }
        } else if b == b'"' {
            let text = source[content_start..*i].to_string();
            *i += 1;
            tokens.push(Token {
                kind: TokKind::StringLit(text),
                line: tok_line,
            });
            closed = true;
            break;
        } else if b == b'\n' {
            // Regular single-line string cannot span an unescaped newline.
            break;
        } else {
            *i += 1;
        }
    }

    if !closed {
        *parse_errors = true;
        tokens.push(Token {
            kind: TokKind::StringLit(String::new()),
            line: tok_line,
        });
    }
    tokens.extend(interp_tokens);
}

fn lex_block_string(
    source: &str,
    i: &mut usize,
    line: &mut usize,
    depth: usize,
    tokens: &mut Vec<Token>,
    parse_errors: &mut bool,
) {
    let bytes = source.as_bytes();
    let tok_line = *line;
    *i += 3; // skip `"""`
    let content_start = *i;
    let mut interp_tokens: Vec<Token> = Vec::new();
    let mut closed = false;

    while *i < bytes.len() {
        let b = bytes[*i];
        if b == b'\\' && *i + 1 < bytes.len() {
            if bytes[*i + 1] == b'\n' {
                *line += 1;
            }
            *i += 2;
        } else if b == b'$' && *i + 1 < bytes.len() && bytes[*i + 1] == b'$' {
            *i += 2;
        } else if b == b'$' && *i + 1 < bytes.len() && bytes[*i + 1] == b'{' {
            let expr_line = *line;
            *i += 2;
            let expr_start = *i;
            let expr_end = scan_interpolation_end(bytes, i, line, depth + 1, parse_errors);
            let sub = lex_blood(
                &source[expr_start..expr_end],
                expr_line,
                false,
                depth + 1,
                parse_errors,
            );
            if !sub.is_empty() {
                interp_tokens.push(Token {
                    kind: TokKind::Other,
                    line: expr_line,
                });
                interp_tokens.extend(sub);
                interp_tokens.push(Token {
                    kind: TokKind::Other,
                    line: *line,
                });
            }
        } else if b == b'"'
            && *i + 2 < bytes.len()
            && bytes[*i + 1] == b'"'
            && bytes[*i + 2] == b'"'
        {
            let text = source[content_start..*i].to_string();
            *i += 3;
            tokens.push(Token {
                kind: TokKind::StringLit(text),
                line: tok_line,
            });
            closed = true;
            break;
        } else {
            if b == b'\n' {
                *line += 1;
            }
            *i += 1;
        }
    }

    if !closed {
        *parse_errors = true;
        tokens.push(Token {
            kind: TokKind::StringLit(String::new()),
            line: tok_line,
        });
    }
    tokens.extend(interp_tokens);
}

fn scan_interpolation_end(
    bytes: &[u8],
    i: &mut usize,
    line: &mut usize,
    interp_depth: usize,
    parse_errors: &mut bool,
) -> usize {
    if interp_depth > MAX_INTERP_DEPTH {
        *parse_errors = true;
        return *i;
    }
    let mut brace_depth = 1usize;
    while *i < bytes.len() && brace_depth > 0 {
        match bytes[*i] {
            b'/' if *i + 1 < bytes.len() && bytes[*i + 1] == b'/' => {
                *i += 2;
                while *i < bytes.len() && bytes[*i] != b'\n' {
                    *i += 1;
                }
            }
            b'{' => {
                brace_depth += 1;
                *i += 1;
            }
            b'}' => {
                brace_depth -= 1;
                if brace_depth == 0 {
                    let end = *i;
                    *i += 1;
                    return end;
                }
                *i += 1;
            }
            b'\'' => {
                *i += 1;
                while *i < bytes.len() {
                    if bytes[*i] == b'\\' && *i + 1 < bytes.len() {
                        *i += 2;
                    } else if bytes[*i] == b'\'' {
                        *i += 1;
                        break;
                    } else if bytes[*i] == b'\n' {
                        *parse_errors = true;
                        break;
                    } else {
                        *i += 1;
                    }
                }
            }
            b'r' if is_raw_string_start(bytes, *i) => {
                *i += 1;
                let mut hashes = 0usize;
                while *i < bytes.len() && bytes[*i] == b'#' {
                    hashes += 1;
                    *i += 1;
                }
                if *i < bytes.len() && bytes[*i] == b'"' {
                    *i += 1;
                }
                while *i < bytes.len() {
                    if bytes[*i] == b'"' {
                        let mut matched = 0usize;
                        while matched < hashes
                            && *i + 1 + matched < bytes.len()
                            && bytes[*i + 1 + matched] == b'#'
                        {
                            matched += 1;
                        }
                        if matched == hashes {
                            *i += 1 + hashes;
                            break;
                        }
                    }
                    if bytes[*i] == b'\n' {
                        *line += 1;
                    }
                    *i += 1;
                }
            }
            b'b' if *i + 1 < bytes.len() && bytes[*i + 1] == b'"' => {
                *i += 2;
                while *i < bytes.len() {
                    if bytes[*i] == b'\\' && *i + 1 < bytes.len() {
                        *i += 2;
                    } else if bytes[*i] == b'"' {
                        *i += 1;
                        break;
                    } else if bytes[*i] == b'\n' {
                        break;
                    } else {
                        *i += 1;
                    }
                }
            }
            b'"' if *i + 2 < bytes.len() && bytes[*i + 1] == b'"' && bytes[*i + 2] == b'"' => {
                *i += 3;
                while *i < bytes.len() {
                    if bytes[*i] == b'\\' && *i + 1 < bytes.len() {
                        if bytes[*i + 1] == b'\n' {
                            *line += 1;
                        }
                        *i += 2;
                    } else if bytes[*i] == b'$' && *i + 1 < bytes.len() && bytes[*i + 1] == b'$' {
                        *i += 2;
                    } else if bytes[*i] == b'$' && *i + 1 < bytes.len() && bytes[*i + 1] == b'{' {
                        *i += 2;
                        let _ =
                            scan_interpolation_end(bytes, i, line, interp_depth + 1, parse_errors);
                    } else if bytes[*i] == b'"'
                        && *i + 2 < bytes.len()
                        && bytes[*i + 1] == b'"'
                        && bytes[*i + 2] == b'"'
                    {
                        *i += 3;
                        break;
                    } else {
                        if bytes[*i] == b'\n' {
                            *line += 1;
                        }
                        *i += 1;
                    }
                }
            }
            b'"' => {
                *i += 1;
                while *i < bytes.len() {
                    if (bytes[*i] == b'\\' && *i + 1 < bytes.len())
                        || (bytes[*i] == b'$' && *i + 1 < bytes.len() && bytes[*i + 1] == b'$')
                    {
                        *i += 2;
                    } else if bytes[*i] == b'$' && *i + 1 < bytes.len() && bytes[*i + 1] == b'{' {
                        *i += 2;
                        let _ =
                            scan_interpolation_end(bytes, i, line, interp_depth + 1, parse_errors);
                    } else if bytes[*i] == b'"' {
                        *i += 1;
                        break;
                    } else if bytes[*i] == b'\n' {
                        *line += 1;
                        *i += 1;
                        break;
                    } else {
                        *i += 1;
                    }
                }
            }
            b'\n' => {
                *line += 1;
                *i += 1;
            }
            _ => {
                *i += 1;
            }
        }
    }
    *parse_errors = true;
    *i
}

struct BloodParser<'a> {
    path: &'a str,
    content: &'a str,
    content_hash: &'a str,
    lines: &'a [&'a str],
    tokens: &'a [Token],
    pos: usize,
    parse_errors: bool,
    current_namespace: Option<String>,
    occurrences: HashMap<String, usize>,
    symbols: Vec<Symbol>,
    imports: Vec<Import>,
    calls: Vec<PendingCall>,
}

impl<'a> BloodParser<'a> {
    fn peek(&self) -> Option<&'a Token> {
        self.tokens.get(self.pos)
    }

    fn peek_at(&self, offset: usize) -> Option<&'a Token> {
        self.tokens.get(self.pos + offset)
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.tokens.len()
    }

    fn parse_file(&mut self) {
        if self.is_eof() {
            return;
        }
        // Package / Workspace manifest (`package.blood` / `workspace.blood`).
        if let Some(first) = self.peek() {
            if (first.is_ident("Package") || first.is_ident("Workspace"))
                && self
                    .peek_at(1)
                    .is_some_and(|tok| tok.kind == TokKind::LBrace)
            {
                self.parse_manifest();
                return;
            }
        }

        while !self.is_eof() {
            let before = self.pos;
            self.parse_top_level_item();
            if self.pos == before {
                self.parse_errors = true;
                self.pos += 1;
            }
        }
    }

    fn parse_manifest(&mut self) {
        let kw_tok = &self.tokens[self.pos];
        let manifest_kind = kw_tok.as_ident().unwrap_or("Package");
        let start_line = kw_tok.line;
        let sig_line = start_line;
        self.pos += 1; // skip Package / Workspace

        let block_start = self.pos;
        let Some(block_end) = self.find_matching_brace(block_start) else {
            self.parse_errors = true;
            self.pos = self.tokens.len();
            return;
        };
        let end_line = self.tokens[block_end].line;

        let mut pkg_name: Option<String> = None;
        let mut entry: Option<(String, usize)> = None;

        // Scan top-level fields inside `Package { ... }` or `Workspace { ... }`.
        let mut i = block_start + 1;
        let mut depth = 0usize;
        while i < block_end {
            match self.tokens[i].kind {
                TokKind::LBrace | TokKind::LBracket | TokKind::LParen => {
                    depth += 1;
                    i += 1;
                    continue;
                }
                TokKind::RBrace | TokKind::RBracket | TokKind::RParen => {
                    depth = depth.saturating_sub(1);
                    i += 1;
                    continue;
                }
                _ => {}
            }
            if depth == 0 {
                if let Some(field_name) = self.tokens[i].as_ident() {
                    if i + 2 < block_end && self.tokens[i + 1].kind == TokKind::Colon {
                        match field_name {
                            "name" => {
                                if let TokKind::StringLit(ref s) = self.tokens[i + 2].kind {
                                    pkg_name = Some(s.clone());
                                }
                                i += 3;
                                continue;
                            }
                            "entry" => {
                                if let TokKind::StringLit(ref s) = self.tokens[i + 2].kind {
                                    entry = Some((s.clone(), self.tokens[i + 2].line));
                                }
                                i += 3;
                                continue;
                            }
                            "deps" if self.tokens[i + 2].kind == TokKind::LBracket => {
                                if let Some(bracket_end) = self.find_matching_bracket(i + 2) {
                                    self.extract_manifest_deps(i + 3, bracket_end);
                                    i = bracket_end + 1;
                                    continue;
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            i += 1;
        }

        let name = pkg_name.unwrap_or_else(|| manifest_kind.to_ascii_lowercase());
        let pkg_id = self.push_symbol("package", &name, None, start_line, end_line, sig_line);

        if let Some((entry_path, entry_line)) = entry {
            let trimmed = entry_path.trim();
            if !trimmed.is_empty() {
                if let Some((qual, target)) = trimmed.rsplit_once('.') {
                    if !qual.is_empty() && !target.is_empty() {
                        self.calls.push(PendingCall {
                            source_id: pkg_id,
                            target_name: target.to_string(),
                            qualifier: Some(qual.to_string()),
                            kind: CallKind::Scoped,
                            line: entry_line,
                            source_file: self.path.to_string(),
                        });
                    }
                } else {
                    self.calls.push(PendingCall {
                        source_id: pkg_id,
                        target_name: trimmed.to_string(),
                        qualifier: None,
                        kind: CallKind::Bare,
                        line: entry_line,
                        source_file: self.path.to_string(),
                    });
                }
            }
        }

        self.pos = block_end + 1;
    }

    fn extract_manifest_deps(&mut self, start: usize, end: usize) {
        let mut i = start;
        while i < end {
            if self.tokens[i].is_ident("Dep")
                && i + 1 < end
                && self.tokens[i + 1].kind == TokKind::LBrace
            {
                if let Some(dep_end) = self.find_matching_brace(i + 1) {
                    let mut j = i + 2;
                    while j + 2 < dep_end {
                        if self.tokens[j].is_ident("name")
                            && self.tokens[j + 1].kind == TokKind::Colon
                        {
                            if let TokKind::StringLit(ref dep_name) = self.tokens[j + 2].kind {
                                if !dep_name.is_empty() {
                                    self.imports.push(Import {
                                        module: dep_name.clone(),
                                        local_name: Some(dep_name.clone()),
                                        imported_name: None,
                                        alias: None,
                                        line: self.tokens[j + 2].line,
                                        module_scope: true,
                                        conditional: false,
                                    });
                                }
                            }
                            break;
                        }
                        j += 1;
                    }
                    i = dep_end + 1;
                    continue;
                }
            }
            i += 1;
        }
    }

    fn parse_top_level_item(&mut self) {
        // Skip stray semicolons.
        if self.peek().is_some_and(|tok| tok.kind == TokKind::Semi) {
            self.pos += 1;
            return;
        }

        let attr_start = self.skip_attributes();
        let vis_start = self.skip_visibility();
        let item_start = attr_start.or(vis_start);

        let Some(tok) = self.peek() else {
            return;
        };

        // Modifiers before `struct` / `enum` / `service`.
        if tok.is_ident("linear") {
            let start = item_start.unwrap_or(tok.line);
            self.pos += 1;
            if let Some(next) = self.peek() {
                if next.is_ident("struct") {
                    self.parse_block_type_item("struct", start, vis_start.unwrap_or(next.line));
                    return;
                }
                if next.is_ident("enum") {
                    self.parse_block_type_item("enum", start, vis_start.unwrap_or(next.line));
                    return;
                }
            }
            self.parse_errors = true;
            return;
        }

        if tok.is_ident("shareable") || tok.is_ident("extern") {
            let start = item_start.unwrap_or(tok.line);
            let sig_line = vis_start.unwrap_or(tok.line);
            while self
                .peek()
                .is_some_and(|t| t.is_ident("shareable") || t.is_ident("extern"))
            {
                self.pos += 1;
            }
            if self.peek().is_some_and(|t| t.is_ident("service")) {
                self.parse_service_item(start, sig_line);
                return;
            }
            self.parse_errors = true;
            return;
        }

        let decl_line = tok.line;
        let start_line = item_start.unwrap_or(decl_line);
        let sig_line = vis_start.unwrap_or(decl_line);

        if tok.is_raw_ident() {
            self.parse_errors = true;
            self.recover_to_next_item();
            return;
        }

        match tok.as_ident() {
            Some("namespace") => self.parse_namespace_item(),
            Some("fn") => {
                let ns = self.current_namespace.clone();
                self.parse_fn_item(start_line, sig_line, ns.as_deref(), false, None);
            }
            Some("struct") => self.parse_block_type_item("struct", start_line, sig_line),
            Some("enum") => self.parse_block_type_item("enum", start_line, sig_line),
            Some("type") => self.parse_type_alias_item(start_line, sig_line),
            Some("const") => {
                let ns = self.current_namespace.clone();
                self.parse_const_item(start_line, sig_line, ns.as_deref(), false);
            }
            Some("service") => self.parse_service_item(start_line, sig_line),
            Some("layer") => self.parse_layer_item(start_line, sig_line),
            Some("bundle") => self.parse_bundle_item(start_line, sig_line),
            Some("trait") => self.parse_trait_item(start_line, sig_line),
            Some("impl") => self.parse_impl_item(),
            Some("test") | Some("prop") => self.parse_test_item(start_line, sig_line),
            _ => {
                // Unexpected token at top level: mark parse error and recover.
                self.parse_errors = true;
                self.recover_to_next_item();
            }
        }
    }

    fn skip_attributes(&mut self) -> Option<usize> {
        let mut first_line = None;
        while self.peek().is_some_and(|tok| tok.kind == TokKind::At) {
            let at_line = self.tokens[self.pos].line;
            if first_line.is_none() {
                first_line = Some(at_line);
            }
            self.pos += 1;
            // Attribute path: `@derive` or `@cli.Command`.
            let _ = self.parse_dotted_ident();
            // Optional `(...)` argument list on the same line.
            if self
                .peek()
                .is_some_and(|tok| tok.kind == TokKind::LParen && tok.line == at_line)
            {
                if let Some(close) = self.find_matching_paren(self.pos) {
                    self.pos = close + 1;
                } else {
                    self.parse_errors = true;
                    self.pos = self.tokens.len();
                    break;
                }
            }
        }
        first_line
    }

    fn skip_visibility(&mut self) -> Option<usize> {
        if let Some(tok) = self.peek() {
            if tok.is_ident("pub") || tok.is_ident("priv") {
                let line = tok.line;
                self.pos += 1;
                return Some(line);
            }
        }
        None
    }

    fn parse_namespace_item(&mut self) {
        self.pos += 1; // skip `namespace`
        if let Some(ns) = self.parse_dotted_ident() {
            self.current_namespace = Some(ns);
        } else {
            self.parse_errors = true;
        }
        if self.peek().is_some_and(|tok| tok.kind == TokKind::Semi) {
            self.pos += 1;
        }
    }

    fn parse_fn_item(
        &mut self,
        start_line: usize,
        sig_line: usize,
        enclosing_container: Option<&str>,
        in_container_body: bool,
        extra_locals: Option<&HashSet<String>>,
    ) {
        self.pos += 1; // skip `fn`
        let Some(raw_name) = self.parse_dotted_ident() else {
            self.parse_errors = true;
            self.recover_to_next_item();
            return;
        };

        // Optional generic type parameters `<T, U: Eq>`.
        if self.peek().is_some_and(|tok| tok.kind == TokKind::LAngle) {
            self.skip_angle_group();
        }

        // Parameter list `(...)`.
        let mut locals = extra_locals.cloned().unwrap_or_default();
        if self.peek().is_some_and(|tok| tok.kind == TokKind::LParen) {
            if let Some(close) = self.find_matching_param_paren(self.pos) {
                self.collect_param_names(self.pos + 1, close, &mut locals);
                self.pos = close + 1;
            } else {
                self.parse_errors = true;
                self.recover_to_next_item();
                return;
            }
        } else {
            self.parse_errors = true;
        }

        // Determine symbol kind, name, and container.
        let (kind, name, container) = if let Some((owner, method_name)) = raw_name.rsplit_once('.')
        {
            if is_blood_ns_start(owner) {
                let is_type_owner = owner
                    .rsplit('.')
                    .next()
                    .is_some_and(|seg| seg.starts_with(|c: char| c.is_ascii_uppercase()));
                (
                    if is_type_owner { "method" } else { "function" },
                    method_name.to_string(),
                    Some(owner.to_string()),
                )
            } else {
                (
                    "method",
                    method_name.to_string(),
                    join_container(enclosing_container, owner),
                )
            }
        } else if in_container_body {
            (
                "method",
                raw_name,
                enclosing_container.map(ToString::to_string),
            )
        } else {
            (
                "function",
                raw_name,
                enclosing_container.map(ToString::to_string),
            )
        };

        // Advance through return type and clauses (`needs { .. }`, `fails { .. }`,
        // `where ...`, `requires ...`, `ensures ...`, `from ...`) until the
        // body `{ ... }`, `= <expr>`, or `;` (trait/service signature).
        let clause_start = self.pos;
        let body_loc = self.advance_to_fn_body(in_container_body);

        let (end_line, body_range) = match body_loc {
            FnBody::Block(open_brace) => {
                if let Some(close_brace) = self.find_matching_brace(open_brace) {
                    let end = self.tokens[close_brace].line;
                    self.pos = close_brace + 1;
                    (end, Some((open_brace + 1, close_brace)))
                } else {
                    self.parse_errors = true;
                    let end = self.tokens.last().map_or(sig_line, |t| t.line);
                    self.pos = self.tokens.len();
                    (end, Some((open_brace + 1, self.tokens.len())))
                }
            }
            FnBody::Expr(eq_idx) => {
                let expr_start = eq_idx + 1;
                let expr_end = self.find_expr_item_end(expr_start, in_container_body);
                let end = if expr_end > expr_start {
                    self.tokens[expr_end - 1].line
                } else {
                    self.tokens[eq_idx].line
                };
                self.pos = expr_end;
                if self.peek().is_some_and(|tok| tok.kind == TokKind::Semi) {
                    self.pos += 1;
                }
                (end, Some((expr_start, expr_end)))
            }
            FnBody::SignatureOnly(end_idx) => {
                let end = self
                    .tokens
                    .get(end_idx.saturating_sub(1))
                    .map_or(sig_line, |t| t.line);
                self.pos = end_idx;
                (end, None)
            }
        };

        let sym_id = self.push_symbol(
            kind,
            &name,
            container.as_deref(),
            start_line,
            end_line,
            sig_line,
        );

        // Scan any `requires`/`ensures` clauses for calls, then the body.
        let clause_end = match body_loc {
            FnBody::Block(b) | FnBody::Expr(b) | FnBody::SignatureOnly(b) => b,
        };
        if clause_end > clause_start {
            self.scan_clause_calls(clause_start, clause_end, &sym_id, &locals);
        }
        if let Some((b_start, b_end)) = body_range {
            self.scan_body_calls(b_start, b_end, &sym_id, &mut locals);
        }
    }

    fn advance_to_fn_body(&mut self, in_container_body: bool) -> FnBody {
        while !self.is_eof() {
            let tok = &self.tokens[self.pos];
            match tok.kind {
                TokKind::Semi => {
                    let next = self.pos + 1;
                    return FnBody::SignatureOnly(next);
                }
                TokKind::Eq => {
                    return FnBody::Expr(self.pos);
                }
                TokKind::LBrace => {
                    // Skip `{ ... }` belonging to `needs { ... }`, `fails { ... }`,
                    // `from { ... }`, or `ensures { r => ... }`.
                    if self.pos > 0
                        && self.tokens[self.pos - 1].as_ident().is_some_and(|prev| {
                            matches!(prev, "needs" | "fails" | "from" | "ensures")
                        })
                    {
                        if let Some(close) = self.find_matching_brace(self.pos) {
                            self.pos = close + 1;
                            continue;
                        }
                        self.parse_errors = true;
                        self.pos = self.tokens.len();
                        return FnBody::SignatureOnly(self.pos);
                    }
                    return FnBody::Block(self.pos);
                }
                TokKind::RBrace if in_container_body => {
                    // End of enclosing service/trait block without semicolon.
                    return FnBody::SignatureOnly(self.pos);
                }
                TokKind::LParen => {
                    if let Some(close) = self.find_matching_paren(self.pos) {
                        self.pos = close + 1;
                    } else {
                        self.parse_errors = true;
                        self.pos = self.tokens.len();
                        return FnBody::SignatureOnly(self.pos);
                    }
                }
                TokKind::LBracket => {
                    if let Some(close) = self.find_matching_bracket(self.pos) {
                        self.pos = close + 1;
                    } else {
                        self.parse_errors = true;
                        self.pos = self.tokens.len();
                        return FnBody::SignatureOnly(self.pos);
                    }
                }
                _ => {
                    // In a trait or service, a signature without `;` ends when
                    // the next item starts on a new line.
                    if in_container_body
                        && self.pos > 0
                        && tok.line > self.tokens[self.pos - 1].line
                        && is_member_start(tok)
                    {
                        return FnBody::SignatureOnly(self.pos);
                    }
                    if !in_container_body
                        && self.pos > 0
                        && tok.line > self.tokens[self.pos - 1].line
                        && is_top_level_item_start(tok)
                    {
                        self.parse_errors = true;
                        return FnBody::SignatureOnly(self.pos);
                    }
                    self.pos += 1;
                }
            }
        }
        if !in_container_body {
            self.parse_errors = true;
        }
        FnBody::SignatureOnly(self.pos)
    }

    fn parse_block_type_item(&mut self, kind: &str, start_line: usize, sig_line: usize) {
        self.pos += 1; // skip `struct` / `enum`
        let Some(name) = self.parse_dotted_ident() else {
            self.parse_errors = true;
            self.recover_to_next_item();
            return;
        };
        if self.peek().is_some_and(|tok| tok.kind == TokKind::LAngle) {
            self.skip_angle_group();
        }
        let end_line = if self.peek().is_some_and(|tok| tok.kind == TokKind::LBrace) {
            if let Some(close) = self.find_matching_brace(self.pos) {
                let line = self.tokens[close].line;
                self.pos = close + 1;
                line
            } else {
                self.parse_errors = true;
                let line = self.tokens.last().map_or(sig_line, |t| t.line);
                self.pos = self.tokens.len();
                line
            }
        } else {
            self.parse_errors = true;
            sig_line
        };

        let ns = self.current_namespace.clone();
        self.push_symbol(kind, &name, ns.as_deref(), start_line, end_line, sig_line);
    }

    fn parse_type_alias_item(&mut self, start_line: usize, sig_line: usize) {
        self.pos += 1; // skip `type`
        let Some(name) = self.parse_dotted_ident() else {
            self.parse_errors = true;
            self.recover_to_next_item();
            return;
        };
        let end_idx = self.find_expr_item_end(self.pos, false);
        let end_line = if end_idx > self.pos {
            self.tokens[end_idx - 1].line
        } else {
            sig_line
        };
        self.pos = end_idx;
        if self.peek().is_some_and(|tok| tok.kind == TokKind::Semi) {
            self.pos += 1;
        }
        let ns = self.current_namespace.clone();
        self.push_symbol("type", &name, ns.as_deref(), start_line, end_line, sig_line);
    }

    fn parse_const_item(
        &mut self,
        start_line: usize,
        sig_line: usize,
        enclosing_container: Option<&str>,
        in_member_block: bool,
    ) {
        self.pos += 1; // skip `const`
        let Some(name) = self.parse_dotted_ident() else {
            self.parse_errors = true;
            self.recover_to_next_item();
            return;
        };
        let mut eq_idx = None;
        let scan_start = self.pos;
        let end_idx = self.find_expr_item_end(scan_start, in_member_block);
        for (idx, tok) in self
            .tokens
            .iter()
            .enumerate()
            .take(end_idx)
            .skip(scan_start)
        {
            if tok.kind == TokKind::Eq {
                eq_idx = Some(idx);
                break;
            }
        }
        let end_line = if end_idx > scan_start {
            self.tokens[end_idx - 1].line
        } else {
            sig_line
        };
        self.pos = end_idx;
        if self.peek().is_some_and(|tok| tok.kind == TokKind::Semi) {
            self.pos += 1;
        }
        let sym_id = self.push_symbol(
            "const",
            &name,
            enclosing_container,
            start_line,
            end_line,
            sig_line,
        );
        if let Some(eq) = eq_idx {
            let mut locals = HashSet::new();
            self.scan_body_calls(eq + 1, end_idx, &sym_id, &mut locals);
        }
    }

    fn parse_service_item(&mut self, start_line: usize, sig_line: usize) {
        self.pos += 1; // skip `service`
        let Some(name) = self.parse_dotted_ident() else {
            self.parse_errors = true;
            self.recover_to_next_item();
            return;
        };
        // Skip optional `<T>` and `default Greeter.Plain` until `{`.
        while !self.is_eof() && self.tokens[self.pos].kind != TokKind::LBrace {
            if self.pos > 0
                && self.tokens[self.pos].line > self.tokens[self.pos - 1].line
                && is_top_level_item_start(&self.tokens[self.pos])
            {
                self.parse_errors = true;
                return;
            }
            self.pos += 1;
        }
        if self.is_eof() {
            self.parse_errors = true;
            return;
        }
        let open = self.pos;
        let Some(close) = self.find_matching_brace(open) else {
            self.parse_errors = true;
            self.pos = self.tokens.len();
            return;
        };
        let end_line = self.tokens[close].line;
        let ns = self.current_namespace.clone();
        let _svc_id = self.push_symbol(
            "service",
            &name,
            ns.as_deref(),
            start_line,
            end_line,
            sig_line,
        );
        let container = join_container(ns.as_deref(), &name);
        self.parse_container_members(open + 1, close, container.as_deref(), None);
        self.pos = close + 1;
    }

    fn parse_layer_item(&mut self, start_line: usize, sig_line: usize) {
        self.pos += 1; // skip `layer`
        let Some(name) = self.parse_dotted_ident() else {
            self.parse_errors = true;
            self.recover_to_next_item();
            return;
        };
        let mut layer_locals = HashSet::new();
        if self.peek().is_some_and(|tok| tok.kind == TokKind::LParen) {
            if let Some(close) = self.find_matching_param_paren(self.pos) {
                self.collect_param_names(self.pos + 1, close, &mut layer_locals);
                self.pos = close + 1;
            } else {
                self.parse_errors = true;
                self.recover_to_next_item();
                return;
            }
        }

        // `layer Alias = { ... }` / `layer Alias = OtherLayer` vs `layer L: S { ... }`.
        if self.peek().is_some_and(|tok| tok.kind == TokKind::Eq) {
            let eq_line = self.tokens[self.pos].line;
            self.pos += 1;
            let end_line = if self.peek().is_some_and(|tok| tok.kind == TokKind::LBrace) {
                if let Some(close) = self.find_matching_brace(self.pos) {
                    let line = self.tokens[close].line;
                    self.pos = close + 1;
                    line
                } else {
                    self.parse_errors = true;
                    self.pos = self.tokens.len();
                    sig_line
                }
            } else if self.is_eof()
                || (self.tokens[self.pos].line > eq_line
                    && is_top_level_item_start(&self.tokens[self.pos]))
            {
                self.parse_errors = true;
                sig_line
            } else {
                let expr_start = self.pos;
                let expr_end = self.find_expr_item_end(expr_start, false);
                let line = if expr_end > expr_start {
                    self.tokens[expr_end - 1].line
                } else {
                    sig_line
                };
                self.pos = expr_end;
                line
            };
            if self.peek().is_some_and(|tok| tok.kind == TokKind::Semi) {
                self.pos += 1;
            }
            let ns = self.current_namespace.clone();
            self.push_symbol(
                "layer",
                &name,
                ns.as_deref(),
                start_line,
                end_line,
                sig_line,
            );
            return;
        }

        // Advance past `: Service, ... needs { .. } fails { .. }` to the layer body `{`.
        while !self.is_eof() {
            if self.pos > 0
                && self.tokens[self.pos].line > self.tokens[self.pos - 1].line
                && is_top_level_item_start(&self.tokens[self.pos])
            {
                self.parse_errors = true;
                return;
            }
            if self.tokens[self.pos].kind == TokKind::LBrace {
                if self.pos > 0
                    && self.tokens[self.pos - 1]
                        .as_ident()
                        .is_some_and(|prev| matches!(prev, "needs" | "fails"))
                {
                    if let Some(close) = self.find_matching_brace(self.pos) {
                        self.pos = close + 1;
                        continue;
                    }
                    self.parse_errors = true;
                    self.pos = self.tokens.len();
                    return;
                }
                break;
            }
            self.pos += 1;
        }
        if self.is_eof() {
            self.parse_errors = true;
            return;
        }
        let open = self.pos;
        let Some(close) = self.find_matching_brace(open) else {
            self.parse_errors = true;
            self.pos = self.tokens.len();
            return;
        };
        let end_line = self.tokens[close].line;
        let ns = self.current_namespace.clone();
        let layer_id = self.push_symbol(
            "layer",
            &name,
            ns.as_deref(),
            start_line,
            end_line,
            sig_line,
        );
        let container = join_container(ns.as_deref(), &name);
        self.parse_container_members(
            open + 1,
            close,
            container.as_deref(),
            Some((&layer_id, &mut layer_locals)),
        );
        self.pos = close + 1;
    }

    fn parse_bundle_item(&mut self, start_line: usize, sig_line: usize) {
        self.pos += 1; // skip `bundle`
        let Some(name) = self.parse_dotted_ident() else {
            self.parse_errors = true;
            self.recover_to_next_item();
            return;
        };
        while !self.is_eof() && self.tokens[self.pos].kind != TokKind::LBrace {
            if self.pos > 0
                && self.tokens[self.pos].line > self.tokens[self.pos - 1].line
                && is_top_level_item_start(&self.tokens[self.pos])
            {
                self.parse_errors = true;
                return;
            }
            self.pos += 1;
        }
        let end_line = if !self.is_eof() && self.tokens[self.pos].kind == TokKind::LBrace {
            if let Some(close) = self.find_matching_brace(self.pos) {
                let line = self.tokens[close].line;
                self.pos = close + 1;
                line
            } else {
                self.parse_errors = true;
                self.pos = self.tokens.len();
                sig_line
            }
        } else {
            self.parse_errors = true;
            sig_line
        };
        if self.peek().is_some_and(|tok| tok.kind == TokKind::Semi) {
            self.pos += 1;
        }
        let ns = self.current_namespace.clone();
        self.push_symbol(
            "bundle",
            &name,
            ns.as_deref(),
            start_line,
            end_line,
            sig_line,
        );
    }

    fn parse_trait_item(&mut self, start_line: usize, sig_line: usize) {
        self.pos += 1; // skip `trait`
        let Some(name) = self.parse_dotted_ident() else {
            self.parse_errors = true;
            self.recover_to_next_item();
            return;
        };
        if self.peek().is_some_and(|tok| tok.kind == TokKind::LAngle) {
            self.skip_angle_group();
        }
        while !self.is_eof() && self.tokens[self.pos].kind != TokKind::LBrace {
            if self.pos > 0
                && self.tokens[self.pos].line > self.tokens[self.pos - 1].line
                && is_top_level_item_start(&self.tokens[self.pos])
            {
                self.parse_errors = true;
                return;
            }
            self.pos += 1;
        }
        if self.is_eof() {
            self.parse_errors = true;
            return;
        }
        let open = self.pos;
        let Some(close) = self.find_matching_brace(open) else {
            self.parse_errors = true;
            self.pos = self.tokens.len();
            return;
        };
        let end_line = self.tokens[close].line;
        let ns = self.current_namespace.clone();
        self.push_symbol(
            "trait",
            &name,
            ns.as_deref(),
            start_line,
            end_line,
            sig_line,
        );
        let container = join_container(ns.as_deref(), &name);
        self.parse_container_members(open + 1, close, container.as_deref(), None);
        self.pos = close + 1;
    }

    fn parse_impl_item(&mut self) {
        self.pos += 1; // skip `impl`
        if self.peek().is_some_and(|tok| tok.kind == TokKind::LAngle) {
            self.skip_angle_group();
        }
        // Scan until `for` to find the target type, then until `{` or `;`.
        let mut target_type: Option<String> = None;
        while !self.is_eof() {
            if self.pos > 0
                && self.tokens[self.pos].line > self.tokens[self.pos - 1].line
                && is_top_level_item_start(&self.tokens[self.pos])
            {
                self.parse_errors = true;
                return;
            }
            if self.tokens[self.pos].is_ident("for") {
                self.pos += 1;
                if let Some(next) = self.peek() {
                    if !is_top_level_item_start(next) {
                        if let Some(ty) = self.parse_dotted_ident() {
                            target_type = Some(ty);
                        }
                    }
                }
                break;
            }
            if matches!(self.tokens[self.pos].kind, TokKind::LBrace | TokKind::Semi) {
                break;
            }
            self.pos += 1;
        }
        while !self.is_eof()
            && !matches!(self.tokens[self.pos].kind, TokKind::LBrace | TokKind::Semi)
        {
            if self.pos > 0
                && self.tokens[self.pos].line > self.tokens[self.pos - 1].line
                && is_top_level_item_start(&self.tokens[self.pos])
            {
                self.parse_errors = true;
                return;
            }
            self.pos += 1;
        }
        if self.is_eof() {
            self.parse_errors = true;
            return;
        }
        if self.tokens[self.pos].kind == TokKind::Semi {
            self.pos += 1;
            return;
        }
        let open = self.pos;
        let Some(close) = self.find_matching_brace(open) else {
            self.parse_errors = true;
            self.pos = self.tokens.len();
            return;
        };
        let ns = self.current_namespace.clone();
        let container = match target_type {
            Some(ty) if ty.contains('.') && is_blood_ns_start(&ty) => Some(ty),
            Some(ty) => join_container(ns.as_deref(), &ty),
            None => ns,
        };
        self.parse_container_members(open + 1, close, container.as_deref(), None);
        self.pos = close + 1;
    }

    fn parse_test_item(&mut self, start_line: usize, sig_line: usize) {
        self.pos += 1; // skip `test` / `prop`
        let title = match self.peek() {
            Some(Token {
                kind: TokKind::StringLit(s),
                ..
            }) => {
                let title = s.clone();
                self.pos += 1;
                title
            }
            _ => {
                self.parse_errors = true;
                self.recover_to_next_item();
                return;
            }
        };

        let mut locals = HashSet::new();
        if self.peek().is_some_and(|tok| tok.kind == TokKind::LParen) {
            if let Some(close) = self.find_matching_param_paren(self.pos) {
                self.collect_param_names(self.pos + 1, close, &mut locals);
                self.pos = close + 1;
            } else {
                self.parse_errors = true;
                self.recover_to_next_item();
                return;
            }
        }

        // Advance past optional `where <expr>` / `provide { ... }` to body `{`.
        while !self.is_eof() {
            if self.pos > 0
                && self.tokens[self.pos].line > self.tokens[self.pos - 1].line
                && is_top_level_item_start(&self.tokens[self.pos])
            {
                self.parse_errors = true;
                return;
            }
            if self.tokens[self.pos].kind == TokKind::LBrace {
                if self.pos > 0 && self.tokens[self.pos - 1].is_ident("provide") {
                    if let Some(close) = self.find_matching_brace(self.pos) {
                        self.pos = close + 1;
                        continue;
                    }
                    self.parse_errors = true;
                    self.pos = self.tokens.len();
                    return;
                }
                break;
            }
            self.pos += 1;
        }
        if self.is_eof() {
            self.parse_errors = true;
            return;
        }
        let open = self.pos;
        let Some(close) = self.find_matching_brace(open) else {
            self.parse_errors = true;
            self.pos = self.tokens.len();
            return;
        };
        let end_line = self.tokens[close].line;
        let ns = self.current_namespace.clone();
        let sym_id = self.push_symbol(
            "test",
            &title,
            ns.as_deref(),
            start_line,
            end_line,
            sig_line,
        );
        self.scan_body_calls(open + 1, close, &sym_id, &mut locals);
        self.pos = close + 1;
    }

    fn parse_container_members(
        &mut self,
        start: usize,
        end: usize,
        container: Option<&str>,
        mut owner_for_stmts: Option<(&str, &mut HashSet<String>)>,
    ) {
        let saved_pos = self.pos;
        self.pos = start;
        while self.pos < end {
            if self.tokens[self.pos].kind == TokKind::Semi
                || self.tokens[self.pos].kind == TokKind::DotDot
                || self.tokens[self.pos].kind == TokKind::Comma
            {
                self.pos += 1;
                continue;
            }
            let before = self.pos;
            let attr_start = self.skip_attributes();
            let vis_start = self.skip_visibility();
            if self.pos >= end {
                break;
            }
            let tok = &self.tokens[self.pos];
            let start_line = attr_start.or(vis_start).unwrap_or(tok.line);
            let sig_line = vis_start.unwrap_or(tok.line);
            if tok.is_ident("fn") {
                let extra = owner_for_stmts.as_ref().map(|(_, locals)| &**locals);
                self.parse_fn_item(start_line, sig_line, container, true, extra);
                if self.pos > end {
                    self.pos = end;
                }
            } else if tok.is_ident("const") {
                self.parse_const_item(start_line, sig_line, container, true);
                if self.pos > end {
                    self.pos = end;
                }
            } else if tok.is_ident("let") || tok.is_ident("defer") || tok.is_ident("errdefer") {
                // Stateful layer `let` / `defer` / `errdefer` steps.
                let stmt_start = self.pos;
                let stmt_end = self.find_expr_item_end(stmt_start + 1, true).min(end);
                if let Some((owner_id, ref mut locals)) = owner_for_stmts {
                    self.scan_body_calls(stmt_start, stmt_end, owner_id, locals);
                }
                self.pos = stmt_end;
            } else {
                self.pos += 1;
            }
            if self.pos == before {
                self.pos += 1;
            }
        }
        self.pos = saved_pos;
    }

    fn scan_clause_calls(
        &mut self,
        start: usize,
        end: usize,
        source_id: &str,
        locals: &HashSet<String>,
    ) {
        let mut i = start;
        while i < end {
            if self.tokens[i].is_ident("requires") || self.tokens[i].is_ident("ensures") {
                let mut clause_locals = locals.clone();
                self.scan_body_calls(i + 1, end, source_id, &mut clause_locals);
                return;
            }
            i += 1;
        }
    }

    fn scan_body_calls(
        &mut self,
        start: usize,
        end: usize,
        source_id: &str,
        locals: &mut HashSet<String>,
    ) {
        struct ScopeFrame {
            locals: Vec<String>,
            header_expr: bool,
        }
        let mut i = start;
        let mut suppress_brace_call = false;
        let mut scope_stack: Vec<ScopeFrame> = Vec::new();
        let mut pending_block_locals: Vec<String> = Vec::new();
        let mut paren_depth = 0usize;
        let mut bracket_depth = 0usize;
        while i < end {
            match self.tokens[i].kind {
                TokKind::LParen => paren_depth += 1,
                TokKind::RParen => paren_depth = paren_depth.saturating_sub(1),
                TokKind::LBracket => bracket_depth += 1,
                TokKind::RBracket => bracket_depth = bracket_depth.saturating_sub(1),
                _ => {}
            }
            // Reset block-header suppression once the header's `{` or statement end is reached.
            if matches!(
                self.tokens[i].kind,
                TokKind::LBrace | TokKind::RBrace | TokKind::Semi
            ) {
                if self.tokens[i].kind == TokKind::LBrace {
                    let in_header_expr = scope_stack.iter().any(|frame| frame.header_expr);
                    let is_loop_body = !pending_block_locals.is_empty()
                        && !in_header_expr
                        && paren_depth == 0
                        && bracket_depth == 0
                        && !self.brace_has_header_continuation(i, end);
                    let header_expr = !is_loop_body && !pending_block_locals.is_empty();
                    let mut frame = if is_loop_body {
                        std::mem::take(&mut pending_block_locals)
                    } else {
                        Vec::new()
                    };
                    self.collect_closure_header_params(i + 1, end, locals, &mut frame);
                    scope_stack.push(ScopeFrame {
                        locals: frame,
                        header_expr,
                    });
                } else if self.tokens[i].kind == TokKind::RBrace {
                    let closed_header_expr = if let Some(frame) = scope_stack.pop() {
                        for name in frame.locals {
                            locals.remove(&name);
                        }
                        frame.header_expr
                    } else {
                        false
                    };
                    if !closed_header_expr {
                        for name in pending_block_locals.drain(..) {
                            locals.remove(&name);
                        }
                    }
                } else if paren_depth == 0
                    && bracket_depth == 0
                    && !scope_stack.iter().any(|frame| frame.header_expr)
                {
                    for name in pending_block_locals.drain(..) {
                        locals.remove(&name);
                    }
                }
                suppress_brace_call = false;
                i += 1;
                continue;
            }

            // Control-flow headers (`match`, `if`, `while`, `for`, `else`, `provide`)
            // precede a block `{`, never a trailing-brace closure call.
            if matches!(
                self.tokens[i]
                    .as_ident()
                    .filter(|_| !self.tokens[i].is_raw_ident()),
                Some("match" | "if" | "while" | "else" | "provide")
            ) {
                suppress_brace_call = true;
                i += 1;
                continue;
            }

            // Track local bindings from `let [mut|view|move] x`, `let (a, b)`, and `for x in`
            // so `x.method()` is classified as a Member call rather than a Scoped namespace call.
            if self.tokens[i].is_ident("let") || self.tokens[i].is_ident("for") {
                let is_for = self.tokens[i].is_ident("for");
                if is_for {
                    suppress_brace_call = true;
                }
                let mut bind_idx = i + 1;
                while bind_idx < end
                    && matches!(
                        self.tokens[bind_idx]
                            .as_ident()
                            .filter(|_| !self.tokens[bind_idx].is_raw_ident()),
                        Some("mut" | "view" | "move")
                    )
                {
                    bind_idx += 1;
                }
                let mut bind_local = |name: String| {
                    if locals.insert(name.clone()) {
                        if is_for {
                            pending_block_locals.push(name);
                        } else if let Some(frame) = scope_stack.last_mut() {
                            frame.locals.push(name);
                        }
                    }
                };
                if bind_idx < end {
                    if self.tokens[bind_idx].kind == TokKind::LParen {
                        if let Some(close) = self.find_matching_paren(bind_idx) {
                            let limit = close.min(end);
                            for tok in &self.tokens[bind_idx + 1..limit] {
                                if let Some(local) = tok.as_ident() {
                                    if tok.is_raw_ident() || !BLOOD_KEYWORDS.contains(&local) {
                                        bind_local(local.to_string());
                                    }
                                }
                            }
                        }
                    } else if let Some(local) = self.tokens[bind_idx].as_ident() {
                        if self.tokens[bind_idx].is_raw_ident() || !BLOOD_KEYWORDS.contains(&local)
                        {
                            bind_local(local.to_string());
                        }
                    }
                }
                i += 1;
                continue;
            }

            // Skip type annotations after `fn` / `struct` / `enum` inside blocks if any.
            let Some(first_ident) = self.tokens[i].as_ident() else {
                i += 1;
                continue;
            };

            // Leading-dot enum constructors `.Some(x)` or chained member calls
            // `foo().bar()` are preceded by `.`.
            let preceded_by_dot = i > start && self.tokens[i - 1].kind == TokKind::Dot;
            if preceded_by_dot {
                let chained_receiver = i >= start + 2
                    && matches!(
                        self.tokens[i - 2].kind,
                        TokKind::RParen | TokKind::RBracket | TokKind::RBrace
                    );
                if chained_receiver {
                    let after_generics = self.skip_optional_type_args_from(i + 1, end);
                    if self.is_call_opener_at(
                        after_generics,
                        end,
                        self.tokens[i].line,
                        !suppress_brace_call,
                    ) && (self.tokens[i].is_raw_ident()
                        || !BLOOD_KEYWORDS.contains(&first_ident))
                        && !BLOOD_SKIP.contains(&first_ident)
                    {
                        self.calls.push(PendingCall {
                            source_id: source_id.to_string(),
                            target_name: first_ident.to_string(),
                            qualifier: None,
                            kind: CallKind::Member,
                            line: self.tokens[i].line,
                            source_file: self.path.to_string(),
                        });
                    }
                }
                i += 1;
                continue;
            }

            // Skip `@attr(...)` invocations.
            if i > start && self.tokens[i - 1].kind == TokKind::At {
                i += 1;
                continue;
            }

            // Collect a dotted path: `a`, `a.b`, `shop.cart.Line.total`.
            let mut segments = vec![first_ident];
            let mut last_idx = i;
            while last_idx + 2 < end && self.tokens[last_idx + 1].kind == TokKind::Dot {
                if let Some(seg) = self.tokens[last_idx + 2].as_ident() {
                    segments.push(seg);
                    last_idx += 2;
                } else {
                    break;
                }
            }

            let call_line = self.tokens[last_idx].line;
            let after_generics = self.skip_optional_type_args_from(last_idx + 1, end);
            if self.is_call_opener_at(after_generics, end, call_line, !suppress_brace_call) {
                let target_name = *segments.last().unwrap();
                let target_is_keyword =
                    !self.tokens[last_idx].is_raw_ident() && BLOOD_KEYWORDS.contains(&target_name);
                if !target_is_keyword && !BLOOD_SKIP.contains(&target_name) {
                    if segments.len() == 1 {
                        self.calls.push(PendingCall {
                            source_id: source_id.to_string(),
                            target_name: target_name.to_string(),
                            qualifier: None,
                            kind: CallKind::Bare,
                            line: call_line,
                            source_file: self.path.to_string(),
                        });
                    } else {
                        let qualifier = segments[..segments.len() - 1].join(".");
                        let is_member = segments.len() == 2
                            && (segments[0] == "self"
                                || (is_blood_ns_start(segments[0])
                                    && locals.contains(segments[0])));
                        let kind = if is_member {
                            CallKind::Member
                        } else {
                            CallKind::Scoped
                        };
                        self.calls.push(PendingCall {
                            source_id: source_id.to_string(),
                            target_name: target_name.to_string(),
                            qualifier: Some(qualifier),
                            kind,
                            line: call_line,
                            source_file: self.path.to_string(),
                        });
                    }
                }
                i = last_idx + 1;
            } else {
                i = last_idx + 1;
            }
        }
        while let Some(frame) = scope_stack.pop() {
            for name in frame.locals {
                locals.remove(&name);
            }
        }
        for name in pending_block_locals.drain(..) {
            locals.remove(&name);
        }
    }

    fn brace_has_header_continuation(&self, open: usize, end: usize) -> bool {
        let Some(close) = self.find_matching_brace(open) else {
            return true;
        };
        if close + 1 >= end {
            return false;
        }
        let next = &self.tokens[close + 1];
        if next.is_ident("else") {
            return true;
        }
        let next_same_line = next.line == self.tokens[close].line;
        if matches!(
            next.kind,
            TokKind::Dot | TokKind::LParen | TokKind::LBracket
        ) {
            return next_same_line;
        }
        if next.kind != TokKind::LBrace {
            return false;
        }
        if next_same_line {
            return true;
        }
        if self.brace_is_closure(open, end) || self.brace_starts_like_struct_or_match(open, close) {
            return true;
        }
        open.checked_sub(1)
            .and_then(|prev| self.tokens.get(prev))
            .is_some_and(|prev| prev.is_ident("in") || prev.is_ident("else"))
            || (open >= 2
                && self.tokens[open - 2].is_ident("if")
                && matches!(self.tokens[open - 1].kind, TokKind::Ident(_)))
    }

    fn brace_starts_like_struct_or_match(&self, open: usize, close: usize) -> bool {
        let first = open + 1;
        if first + 1 >= close {
            return false;
        }
        let a = &self.tokens[first];
        let b = &self.tokens[first + 1];
        (matches!(a.kind, TokKind::Ident(_) | TokKind::RawIdent(_))
            && matches!(b.kind, TokKind::Colon | TokKind::FatArrow))
            || (matches!(a.kind, TokKind::Number | TokKind::StringLit(_))
                && b.kind == TokKind::FatArrow)
    }

    fn collect_closure_header_params(
        &self,
        start: usize,
        end: usize,
        locals: &mut HashSet<String>,
        scope_frame: &mut Vec<String>,
    ) {
        // Closure header inside `{ ... }`: `[mut] p1[: Type], p2 => ...` (bounded scan).
        let limit = (start + 16).min(end);
        let mut names: Vec<String> = Vec::new();
        let mut in_type = false;
        let mut type_depth = 0usize;
        let mut j = start;
        while j < limit {
            let kind = &self.tokens[j].kind;
            if *kind == TokKind::FatArrow {
                for name in names {
                    if locals.insert(name.clone()) {
                        scope_frame.push(name);
                    }
                }
                return;
            }
            if in_type {
                match kind {
                    TokKind::LAngle | TokKind::LParen | TokKind::LBracket => type_depth += 1,
                    TokKind::RAngle | TokKind::RParen | TokKind::RBracket => {
                        type_depth = type_depth.saturating_sub(1);
                    }
                    TokKind::Comma if type_depth == 0 => in_type = false,
                    TokKind::Ident(_)
                    | TokKind::RawIdent(_)
                    | TokKind::Dot
                    | TokKind::Arrow
                    | TokKind::Colon
                    | TokKind::Comma
                    | TokKind::Other => {}
                    _ => return,
                }
                j += 1;
                continue;
            }
            match kind {
                TokKind::Colon => {
                    in_type = true;
                    type_depth = 0;
                }
                TokKind::Ident(s) if matches!(s.as_str(), "mut" | "view" | "move") => {}
                TokKind::Ident(s) => {
                    if !BLOOD_KEYWORDS.contains(&s.as_str()) {
                        names.push(s.clone());
                    }
                }
                TokKind::RawIdent(s) => names.push(s.clone()),
                TokKind::Comma => {}
                _ => return,
            }
            j += 1;
        }
    }

    fn skip_optional_type_args_from(&self, idx: usize, end: usize) -> usize {
        if idx >= end || self.tokens[idx].kind != TokKind::LAngle {
            return idx;
        }
        let start_line = self.tokens[idx].line;
        let mut depth = 0usize;
        let mut j = idx;
        while j < end {
            let tok = &self.tokens[j];
            if tok.line != start_line {
                return idx;
            }
            match tok.kind {
                TokKind::LAngle => depth += 1,
                TokKind::RAngle => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return j + 1;
                    }
                }
                TokKind::Ident(_)
                | TokKind::RawIdent(_)
                | TokKind::Number
                | TokKind::Comma
                | TokKind::Colon
                | TokKind::Dot
                | TokKind::LBracket
                | TokKind::RBracket
                | TokKind::LParen
                | TokKind::RParen
                | TokKind::Arrow => {}
                _ => return idx,
            }
            j += 1;
        }
        idx
    }

    fn is_call_opener_at(
        &self,
        idx: usize,
        end: usize,
        callee_line: usize,
        allow_brace_closure: bool,
    ) -> bool {
        if idx >= end {
            return false;
        }
        let tok = &self.tokens[idx];
        if tok.line != callee_line {
            return false;
        }
        if tok.kind == TokKind::LParen {
            return true;
        }
        // Blood v0.0.17+ trailing brace closure: `xs.filter { x => x.ok }` or
        // `retry { => refresh() }`. Struct literals (`Row { n: 5 }`) have no
        // closure header `=>`, and control-flow blocks (`match x { ... => }`)
        // pass `allow_brace_closure = false`.
        if allow_brace_closure && tok.kind == TokKind::LBrace {
            return self.brace_is_closure(idx, end);
        }
        false
    }

    fn brace_is_closure(&self, open: usize, end: usize) -> bool {
        // A Blood closure header `{ => ... }` or `{ x: Type, y => ... }` places
        // `=>` immediately after its parameter list (bounded scan to avoid
        // quadratic rescanning on large blocks).
        let limit = (open + 1 + 16).min(end);
        let mut in_type = false;
        let mut type_depth = 0usize;
        let mut j = open + 1;
        while j < limit {
            let kind = &self.tokens[j].kind;
            if *kind == TokKind::FatArrow {
                return true;
            }
            if in_type {
                match kind {
                    TokKind::LAngle | TokKind::LParen | TokKind::LBracket => type_depth += 1,
                    TokKind::RAngle | TokKind::RParen | TokKind::RBracket => {
                        type_depth = type_depth.saturating_sub(1);
                    }
                    TokKind::Comma if type_depth == 0 => in_type = false,
                    TokKind::Ident(_)
                    | TokKind::RawIdent(_)
                    | TokKind::Dot
                    | TokKind::Arrow
                    | TokKind::Colon
                    | TokKind::Comma
                    | TokKind::Other => {}
                    _ => return false,
                }
                j += 1;
                continue;
            }
            match kind {
                TokKind::Colon => {
                    in_type = true;
                    type_depth = 0;
                }
                TokKind::Ident(_)
                | TokKind::RawIdent(_)
                | TokKind::Comma
                | TokKind::Dot
                | TokKind::LParen
                | TokKind::RParen => {}
                _ => return false,
            }
            j += 1;
        }
        false
    }

    fn collect_param_names(&self, start: usize, end: usize, locals: &mut HashSet<String>) {
        // Parameters have the shape `[...] [@attr] [mut|move|view] name: Type [= default]`.
        let mut depth = 0usize;
        let mut i = start;
        while i < end {
            match self.tokens[i].kind {
                TokKind::LParen | TokKind::LBrace | TokKind::LBracket | TokKind::LAngle => {
                    depth += 1;
                }
                TokKind::RParen | TokKind::RBrace | TokKind::RBracket | TokKind::RAngle => {
                    depth = depth.saturating_sub(1);
                }
                TokKind::Colon if depth == 0 && i > start => {
                    if let Some(name) = self.tokens[i - 1].as_ident() {
                        if self.tokens[i - 1].is_raw_ident() || !BLOOD_KEYWORDS.contains(&name) {
                            locals.insert(name.to_string());
                        }
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }

    fn parse_dotted_ident(&mut self) -> Option<String> {
        let first = self.peek()?.as_ident()?.to_string();
        self.pos += 1;
        let mut out = first;
        while self.peek().is_some_and(|tok| tok.kind == TokKind::Dot) {
            if let Some(next) = self.peek_at(1).and_then(Token::as_ident) {
                out.push('.');
                out.push_str(next);
                self.pos += 2;
            } else {
                break;
            }
        }
        Some(out)
    }

    fn skip_angle_group(&mut self) {
        let mut depth = 0usize;
        while !self.is_eof() {
            match self.tokens[self.pos].kind {
                TokKind::LAngle => {
                    depth += 1;
                    self.pos += 1;
                }
                TokKind::RAngle => {
                    depth = depth.saturating_sub(1);
                    self.pos += 1;
                    if depth == 0 {
                        return;
                    }
                }
                TokKind::LBrace | TokKind::RBrace | TokKind::Semi => {
                    self.parse_errors = true;
                    return;
                }
                _ => {
                    self.pos += 1;
                }
            }
        }
        self.parse_errors = true;
    }

    fn find_matching_brace(&self, open: usize) -> Option<usize> {
        self.find_matching_delim(open, TokKind::LBrace, TokKind::RBrace)
    }

    fn find_matching_paren(&self, open: usize) -> Option<usize> {
        self.find_matching_delim(open, TokKind::LParen, TokKind::RParen)
    }

    fn find_matching_param_paren(&self, open: usize) -> Option<usize> {
        let mut depth = 0usize;
        let mut i = open;
        while i < self.tokens.len() {
            let tok = &self.tokens[i];
            if depth == 1
                && i > open
                && tok.line > self.tokens[i - 1].line
                && tok.kind != TokKind::At
                && is_top_level_item_start(tok)
            {
                return None;
            }
            if tok.kind == TokKind::LParen {
                depth += 1;
            } else if tok.kind == TokKind::RParen {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            i += 1;
        }
        None
    }

    fn find_matching_bracket(&self, open: usize) -> Option<usize> {
        self.find_matching_delim(open, TokKind::LBracket, TokKind::RBracket)
    }

    fn find_matching_delim(
        &self,
        open: usize,
        open_kind: TokKind,
        close_kind: TokKind,
    ) -> Option<usize> {
        let mut depth = 0usize;
        let mut i = open;
        while i < self.tokens.len() {
            if self.tokens[i].kind == open_kind {
                depth += 1;
            } else if self.tokens[i].kind == close_kind {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            i += 1;
        }
        None
    }

    fn find_expr_item_end(&self, start: usize, in_container: bool) -> usize {
        let mut depth = 0usize;
        let mut i = start;
        while i < self.tokens.len() {
            let tok = &self.tokens[i];
            match tok.kind {
                TokKind::LParen | TokKind::LBrace | TokKind::LBracket => {
                    depth += 1;
                }
                TokKind::RParen | TokKind::RBracket => {
                    depth = depth.saturating_sub(1);
                }
                TokKind::RBrace => {
                    if depth == 0 && in_container {
                        return i;
                    }
                    depth = depth.saturating_sub(1);
                }
                TokKind::Semi if depth == 0 => {
                    return i;
                }
                _ => {
                    if depth == 0 && i > start && tok.line > self.tokens[i - 1].line {
                        let next_item = if in_container {
                            is_member_start(tok)
                        } else {
                            is_top_level_item_start(tok)
                        };
                        if next_item {
                            return i;
                        }
                    }
                }
            }
            i += 1;
        }
        self.tokens.len()
    }

    fn recover_to_next_item(&mut self) {
        if self.is_eof() {
            return;
        }
        let start_line = self.tokens[self.pos].line;
        self.pos += 1;
        while !self.is_eof() {
            let tok = &self.tokens[self.pos];
            if tok.line > start_line && is_top_level_item_start(tok) {
                return;
            }
            self.pos += 1;
        }
    }

    fn push_symbol(
        &mut self,
        kind: &str,
        name: &str,
        container: Option<&str>,
        start_line: usize,
        end_line: usize,
        sig_line: usize,
    ) -> String {
        let (effective_name, effective_container): (&str, Option<&str>) = if kind != "test"
            && kind != "package"
        {
            if let Some((explicit_parent, short_name)) = name.rsplit_once('.').filter(|(p, s)| {
                !s.is_empty()
                    && is_blood_ns_start(p)
                    && p.split('.').chain(std::iter::once(*s)).all(|seg| {
                        !seg.is_empty()
                            && seg.bytes().enumerate().all(|(idx, b)| {
                                if idx == 0 {
                                    is_ident_start(b)
                                } else {
                                    is_ident_continue(b)
                                }
                            })
                    })
            }) {
                (short_name, Some(explicit_parent))
            } else {
                (name, container.filter(|parent| !parent.is_empty()))
            }
        } else {
            (name, container.filter(|parent| !parent.is_empty()))
        };
        let qualified_name = match effective_container {
            Some(parent) => format!("{parent}.{effective_name}"),
            None => effective_name.to_string(),
        };
        let occurrence = {
            let counter = self
                .occurrences
                .entry(format!("{}:{qualified_name}:{kind}", self.path))
                .or_insert(0);
            let current = *counter;
            *counter += 1;
            current
        };
        let id = symbol_id(self.path, &qualified_name, kind, occurrence);
        let signature = cap_signature(
            self.lines
                .get(sig_line.saturating_sub(1))
                .map_or("", |line| *line)
                .trim(),
        );
        let body_hash = hex_hash(line_span_text(self.content, start_line, end_line).as_bytes());
        self.symbols.push(Symbol {
            id: id.clone(),
            kind: kind.to_string(),
            name: effective_name.to_string(),
            qualified_name,
            file_path: self.path.to_string(),
            start_line,
            end_line: end_line.max(start_line),
            signature,
            container: effective_container.map(ToString::to_string),
            content_hash: self.content_hash.to_string(),
            body_hash: Some(body_hash),
        });
        id
    }
}

enum FnBody {
    Block(usize),
    Expr(usize),
    SignatureOnly(usize),
}

fn is_blood_ns_start(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
}

fn join_container(prefix: Option<&str>, segment: &str) -> Option<String> {
    match prefix {
        Some(p) if !p.is_empty() => Some(format!("{p}.{segment}")),
        _ => Some(segment.to_string()),
    }
}

fn is_top_level_item_start(tok: &Token) -> bool {
    if tok.kind == TokKind::At {
        return true;
    }
    matches!(
        &tok.kind,
        TokKind::Ident(ident)
            if matches!(
                ident.as_str(),
                "namespace"
                    | "pub"
                    | "priv"
                    | "linear"
                    | "shareable"
                    | "extern"
                    | "fn"
                    | "struct"
                    | "enum"
                    | "type"
                    | "const"
                    | "service"
                    | "layer"
                    | "bundle"
                    | "trait"
                    | "impl"
                    | "test"
                    | "prop"
            )
    )
}

fn is_member_start(tok: &Token) -> bool {
    if tok.kind == TokKind::At {
        return true;
    }
    matches!(
        &tok.kind,
        TokKind::Ident(ident)
            if matches!(
                ident.as_str(),
                "pub" | "priv" | "fn" | "const" | "let" | "defer" | "errdefer"
            )
    )
}

fn line_span_text(content: &str, start_line: usize, end_line: usize) -> String {
    if start_line == 0 || end_line < start_line {
        return String::new();
    }
    content
        .split_inclusive('\n')
        .enumerate()
        .filter_map(|(idx, line)| {
            let line_no = idx + 1;
            (start_line <= line_no && line_no <= end_line).then_some(line)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blood_extracts_namespace_structs_enums_functions_and_companions() {
        let g = extract_blood(
            "src/cart.blood",
            r#"namespace shop.cart

/// A line item.
pub struct Line {
    sku: str
    qty: u64 = 1
}

@derive(Copy, Eq)
pub enum Status {
    Open
    Paid { at: u64 }
}

const MAX_LINES: u64 = 100

pub fn add(a: u64, b: u64) -> u64 { a + b }

pub fn Line.total(l: Line) -> u64 {
    add(l.qty, 1)
}
"#,
            "hash",
        )
        .unwrap();

        assert!(!g.parse_errors);
        let qnames: Vec<(&str, &str)> = g
            .symbols
            .iter()
            .map(|s| (s.kind.as_str(), s.qualified_name.as_str()))
            .collect();
        assert!(qnames.contains(&("struct", "shop.cart.Line")), "{qnames:?}");
        assert!(qnames.contains(&("enum", "shop.cart.Status")), "{qnames:?}");
        assert!(
            qnames.contains(&("const", "shop.cart.MAX_LINES")),
            "{qnames:?}"
        );
        assert!(
            qnames.contains(&("function", "shop.cart.add")),
            "{qnames:?}"
        );
        assert!(
            qnames.contains(&("method", "shop.cart.Line.total")),
            "{qnames:?}"
        );

        let status = g.symbols.iter().find(|s| s.name == "Status").unwrap();
        assert_eq!(status.start_line, 9);
        assert_eq!(status.signature, "pub enum Status {");

        let call = g
            .calls
            .iter()
            .find(|c| c.target_name == "add")
            .expect("call to add");
        assert_eq!(call.kind, CallKind::Bare);
        assert_eq!(call.line, 20);
    }

    #[test]
    fn blood_extracts_services_layers_bundles_traits_impls_and_tests() {
        let g = extract_blood(
            "src/greeter.blood",
            r#"namespace demo

pub service Greeter default Greeter.Plain {
    fn greet(name: str) -> str;
}

pub layer Greeter.Plain: Greeter {
    fn greet(name: str) -> str {
        format_name(name)
    }
}

pub bundle Quiet = { std.sys.Clock.Fixed, Greeter.Plain }

pub trait Label {
    fn label(self: Self) -> str;
}

impl Label for Greeter {
    fn label(self: Greeter) -> str { "greeter" }
}

priv fn format_name(name: str) -> str { "hi $name" }

test "plain greeter formats name" {
    provide { Quiet } {
        assert Greeter.greet("world") == "hi world"
    }
}
"#,
            "hash",
        )
        .unwrap();

        assert!(!g.parse_errors);
        let qnames: Vec<(&str, &str)> = g
            .symbols
            .iter()
            .map(|s| (s.kind.as_str(), s.qualified_name.as_str()))
            .collect();
        assert!(qnames.contains(&("service", "demo.Greeter")), "{qnames:?}");
        assert!(
            qnames.contains(&("method", "demo.Greeter.greet")),
            "{qnames:?}"
        );
        assert!(
            qnames.contains(&("layer", "demo.Greeter.Plain")),
            "{qnames:?}"
        );
        assert!(
            qnames.contains(&("method", "demo.Greeter.Plain.greet")),
            "{qnames:?}"
        );
        assert!(qnames.contains(&("bundle", "demo.Quiet")), "{qnames:?}");
        assert!(qnames.contains(&("trait", "demo.Label")), "{qnames:?}");
        assert!(
            qnames.contains(&("method", "demo.Greeter.label")),
            "{qnames:?}"
        );
        assert!(
            qnames.contains(&("test", "demo.plain greeter formats name")),
            "{qnames:?}"
        );

        let greet_call = g
            .calls
            .iter()
            .find(|c| c.target_name == "greet")
            .expect("Greeter.greet call");
        assert_eq!(greet_call.qualifier.as_deref(), Some("Greeter"));
        assert_eq!(greet_call.kind, CallKind::Scoped);
    }

    #[test]
    fn blood_extracts_package_manifest_deps_and_entry() {
        let g = extract_blood(
            "package.blood",
            r#"Package {
    name: "llm-gateway"
    src: "src"
    entry: "llm_gateway.main"
    deps: [
        Dep { name: "http", caps: [.Net] }
        Dep { name: "json", caps: [] }
    ]
}
"#,
            "hash",
        )
        .unwrap();

        assert!(!g.parse_errors);
        assert!(
            g.symbols
                .iter()
                .any(|s| s.kind == "package" && s.name == "llm-gateway")
        );
        let deps: Vec<&str> = g.imports.iter().map(|i| i.module.as_str()).collect();
        assert_eq!(deps, vec!["http", "json"]);
        assert!(g.calls.iter().any(|c| {
            c.target_name == "main"
                && c.qualifier.as_deref() == Some("llm_gateway")
                && c.kind == CallKind::Scoped
        }));
    }

    #[test]
    fn blood_handles_multiline_nested_trailing_closure_and_interpolated_calls() {
        let g = extract_blood(
            "src/flow.blood",
            r#"namespace flow

pub fn run(xs: Vec<u64>) -> str {
    let filtered = xs.filter { x => check_item(x) }
    let total = outer(
        inner_a(1, 2),
        shop.cart.add(
            first(),
            second(),
        ),
    )
    "sum=${render(total)} count=${filtered.len()}"
}
"#,
            "hash",
        )
        .unwrap();

        assert!(!g.parse_errors);
        let names: Vec<&str> = g.calls.iter().map(|c| c.target_name.as_str()).collect();
        for expected in [
            "filter",
            "check_item",
            "outer",
            "inner_a",
            "add",
            "first",
            "second",
            "render",
            "len",
        ] {
            assert!(names.contains(&expected), "missing {expected} in {names:?}");
        }
        let filter = g.calls.iter().find(|c| c.target_name == "filter").unwrap();
        assert_eq!(filter.kind, CallKind::Member);
        assert_eq!(filter.qualifier.as_deref(), Some("xs"));

        let add = g.calls.iter().find(|c| c.target_name == "add").unwrap();
        assert_eq!(add.kind, CallKind::Scoped);
        assert_eq!(add.qualifier.as_deref(), Some("shop.cart"));
    }

    #[test]
    fn blood_recovers_from_malformed_syntax_and_marks_parse_errors() {
        let g = extract_blood(
            "src/broken.blood",
            r#"namespace broken

/* block comment is forbidden in Blood */
pub fn incomplete(a: u64

pub fn valid_after() -> u64 {
    helper()
}
"#,
            "hash",
        )
        .unwrap();

        assert!(g.parse_errors);
        assert!(
            g.symbols.iter().any(|s| s.name == "valid_after"),
            "should recover subsequent definitions: {:?}",
            g.symbols
        );
        assert!(g.calls.iter().any(|c| c.target_name == "helper"));
    }

    #[test]
    fn blood_allows_multiline_parameter_attributes() {
        let g = extract_blood(
            "src/attrs.blood",
            r#"namespace demo

pub fn handle(
    @unused req: str,
    count: u64,
) -> u64 {
    helper(count)
}
"#,
            "hash",
        )
        .unwrap();

        assert!(!g.parse_errors);
        assert!(g.symbols.iter().any(|s| s.qualified_name == "demo.handle"));
        assert!(g.calls.iter().any(|c| c.target_name == "helper"));
    }

    #[test]
    fn blood_namespaced_const_does_not_swallow_following_top_level_decls() {
        let g = extract_blood(
            "src/consts.blood",
            r#"namespace demo

const LIMIT: u64 = 10

struct Item {
    id: u64
}

test "uses limit" {
    assert LIMIT == 10
}
"#,
            "hash",
        )
        .unwrap();

        assert!(!g.parse_errors);
        assert!(g.symbols.iter().any(|s| s.qualified_name == "demo.LIMIT"));
        assert!(g.symbols.iter().any(|s| s.qualified_name == "demo.Item"));
        assert!(g.symbols.iter().any(|s| s.kind == "test"));
    }

    #[test]
    fn blood_handles_nested_generic_closing_angles() {
        let g = extract_blood(
            "src/generics.blood",
            r#"namespace demo

pub fn wrap<T: Option<Vec<u64>>>(x: T) -> u64 {
    decode<Option<Vec<u64>>>(x)
}

pub fn after() -> u64 {
    1
}
"#,
            "hash",
        )
        .unwrap();

        assert!(!g.parse_errors);
        assert!(g.symbols.iter().any(|s| s.qualified_name == "demo.wrap"));
        assert!(g.symbols.iter().any(|s| s.qualified_name == "demo.after"));
        assert!(g.calls.iter().any(|c| c.target_name == "decode"));
    }

    #[test]
    fn blood_explicitly_qualified_declarations_do_not_duplicate_namespace() {
        let g = extract_blood(
            "src/qualified.blood",
            r#"namespace app.core

pub struct app.core.Widget {
    id: u64
}

pub fn app.core.helper() -> u64 {
    1
}

pub fn app.core.Widget.value(w: app.core.Widget) -> u64 {
    w.id
}
"#,
            "hash",
        )
        .unwrap();

        assert!(!g.parse_errors);
        let qnames: Vec<(&str, &str, Option<&str>)> = g
            .symbols
            .iter()
            .map(|s| {
                (
                    s.kind.as_str(),
                    s.qualified_name.as_str(),
                    s.container.as_deref(),
                )
            })
            .collect();
        assert!(qnames.contains(&("struct", "app.core.Widget", Some("app.core"))));
        assert!(qnames.contains(&("function", "app.core.helper", Some("app.core"))));
        assert!(qnames.contains(&("method", "app.core.Widget.value", Some("app.core.Widget"))));
    }

    #[test]
    fn blood_manifest_nested_batch_names_do_not_overwrite_package_name() {
        let g = extract_blood(
            "package.blood",
            r#"Package {
    name: "real-pkg"
    batches: [
        Batch { name: "unit", files: ["src/a.blood"] }
        Batch { name: "integration", files: ["src/b.blood"] }
    ]
}
"#,
            "hash",
        )
        .unwrap();

        assert!(!g.parse_errors);
        assert!(
            g.symbols
                .iter()
                .any(|s| s.kind == "package" && s.name == "real-pkg")
        );
    }

    #[test]
    fn blood_interpolation_skips_char_literal_braces() {
        let g = extract_blood(
            "src/interp.blood",
            r#"namespace demo

pub fn render(c: char) -> str {
    "match=${check(c == '}', fallback())}"
}
"#,
            "hash",
        )
        .unwrap();

        assert!(!g.parse_errors);
        let names: Vec<&str> = g.calls.iter().map(|c| c.target_name.as_str()).collect();
        assert!(names.contains(&"check"), "missing check in {names:?}");
        assert!(names.contains(&"fallback"), "missing fallback in {names:?}");
    }

    #[test]
    fn blood_dotted_test_title_preserves_enclosing_namespace() {
        let g = extract_blood(
            "src/dotted_tests.blood",
            r#"namespace shop.cart

test "handles v1.0 total." {
    assert helper() == 1
}
"#,
            "hash",
        )
        .unwrap();

        assert!(!g.parse_errors);
        let test_sym = g.symbols.iter().find(|s| s.kind == "test").unwrap();
        assert_eq!(test_sym.container.as_deref(), Some("shop.cart"));
        assert_eq!(test_sym.name, "handles v1.0 total.");
        assert_eq!(test_sym.qualified_name, "shop.cart.handles v1.0 total.");
    }

    #[test]
    fn blood_interpolation_depth_cap_comments_raw_and_nested_strings() {
        // Depth cap prevents stack overflow on deeply nested interpolations.
        let mut deep = String::from("pub fn deep() -> Str { ");
        for _ in 0..48 {
            deep.push_str("\"${");
        }
        deep.push_str("leaf()");
        for _ in 0..48 {
            deep.push_str("}\"");
        }
        deep.push_str(" }\n");
        let deep_graph = extract_blood("src/deep.blood", &deep, "hash").unwrap();
        assert!(deep_graph.parse_errors);

        // Comments with `}` and `'`, raw strings, block strings, and nested `${...}`
        // inside inner quoted strings all scan cleanly.
        let g = extract_blood(
            "src/interp_edge.blood",
            r##"pub fn f(x: u64) -> Str {
    let a = "${wrap("a=${inner(x)}")}"
    let b = "${
        // comment with } and '
        with_raw(r#"}"#, """}""")
    }"
    a
}
"##,
            "hash",
        )
        .unwrap();
        assert!(!g.parse_errors);
        let names: Vec<&str> = g.calls.iter().map(|c| c.target_name.as_str()).collect();
        assert!(names.contains(&"wrap"), "missing wrap in {names:?}");
        assert!(names.contains(&"inner"), "missing inner in {names:?}");
        assert!(names.contains(&"with_raw"), "missing with_raw in {names:?}");

        // Line-1 interpolation starting with `#!` must not trigger shebang skipping.
        let line1 = extract_blood(
            "src/line1.blood",
            r#"pub fn f() -> Str { "${#!after()}" }"#,
            "hash",
        )
        .unwrap();
        let line1_names: Vec<&str> = line1.calls.iter().map(|c| c.target_name.as_str()).collect();
        assert!(
            line1_names.contains(&"after"),
            "line-1 interpolation triggered shebang skip: {line1_names:?}"
        );
    }

    #[test]
    fn blood_match_scrutinee_and_comparisons_do_not_fabricate_calls() {
        let g = extract_blood(
            "src/no_fake_calls.blood",
            r#"namespace demo

pub fn check(status: Status, a: u64, b: u64, c: u64, d: u64, e: u64) -> u64 {
    let ok = a < b && c > (d + e)
    let parsed = parse<u64>(d)
    match status {
        Open => 0,
        Paid => parsed,
    }
}
"#,
            "hash",
        )
        .unwrap();
        assert!(!g.parse_errors);
        let names: Vec<&str> = g.calls.iter().map(|c| c.target_name.as_str()).collect();
        assert_eq!(names, vec!["parse"]);
    }

    #[test]
    fn blood_let_mut_tuple_closure_and_layer_locals_classify_as_member() {
        let g = extract_blood(
            "src/locals.blood",
            r#"namespace demo

pub fn run(xs: Vec<Item>) {
    let mut cart = make()
    cart.add(1)
    let (first, second) = pair()
    first.ping()
    let _tmp = make()
    _tmp.len()
    xs.map { item => item.ok() }
}

pub layer DbLayer(pool: Pool): Db {
    fn query_all() {
        pool.query()
    }
}
"#,
            "hash",
        )
        .unwrap();
        assert!(!g.parse_errors);
        for target in ["add", "ping", "len", "ok", "query"] {
            let call = g
                .calls
                .iter()
                .find(|c| c.target_name == target)
                .unwrap_or_else(|| panic!("missing call {target} in {:?}", g.calls));
            assert_eq!(
                call.kind,
                CallKind::Member,
                "expected {target} to be Member, got {:?}",
                call
            );
        }
    }

    #[test]
    fn blood_ne_and_compound_ops_do_not_break_fn_clauses() {
        let g = extract_blood(
            "src/clauses.blood",
            r#"namespace demo

pub trait Ops {
    fn diff(a: u64, b: u64) -> u64 requires a != b;
}

pub fn step(mut a: u64, b: u64) -> u64 requires a != b {
    a += b
    helper(a)
}
"#,
            "hash",
        )
        .unwrap();
        assert!(!g.parse_errors);
        assert!(
            g.symbols
                .iter()
                .any(|s| s.qualified_name == "demo.Ops.diff")
        );
        assert!(g.symbols.iter().any(|s| s.qualified_name == "demo.step"));
        assert!(g.calls.iter().any(|c| c.target_name == "helper"));
    }

    #[test]
    fn blood_impl_for_qualified_type_and_underscore_namespace_preserve_container() {
        let g = extract_blood(
            "src/qual_impl.blood",
            r#"namespace app._priv

pub fn _internal.helper() -> u64 {
    1
}

impl Display for shop.cart.Line {
    fn fmt() -> Str {
        "line"
    }
}
"#,
            "hash",
        )
        .unwrap();
        assert!(!g.parse_errors);
        let helper = g.symbols.iter().find(|s| s.name == "helper").unwrap();
        assert_eq!(helper.container.as_deref(), Some("_internal"));
        assert_eq!(helper.qualified_name, "_internal.helper");

        let fmt = g.symbols.iter().find(|s| s.name == "fmt").unwrap();
        assert_eq!(fmt.container.as_deref(), Some("shop.cart.Line"));
        assert_eq!(fmt.qualified_name, "shop.cart.Line.fmt");
    }

    #[test]
    fn blood_header_recovery_layer_alias_raw_idents_and_manifest_edge_cases() {
        let g = extract_blood(
            "src/recover.blood",
            r#"namespace demo

pub layer Alias = OtherLayer

trait BrokenTrait
pub fn after_trait() -> u64 { r#test() }

impl BrokenImpl
pub fn after_impl() -> u64 { 1 }

layer BrokenLayer(x: u64
pub fn after_layer() -> u64 { 2 }

test "broken" (x: u64
pub fn after_test() -> u64 { 3 }
"#,
            "hash",
        )
        .unwrap();
        assert!(g.parse_errors);
        let names: Vec<&str> = g.symbols.iter().map(|s| s.name.as_str()).collect();
        for expected in [
            "Alias",
            "after_trait",
            "after_impl",
            "after_layer",
            "after_test",
        ] {
            assert!(names.contains(&expected), "missing {expected} in {names:?}");
        }
        assert!(
            g.calls
                .iter()
                .any(|c| c.target_name == "test" && c.kind == CallKind::Bare),
            "r#test() should emit a Bare call to test: {:?}",
            g.calls
        );

        let clean_alias = extract_blood(
            "src/alias.blood",
            "namespace demo\npub layer Alias = OtherLayer\n",
            "hash",
        )
        .unwrap();
        assert!(!clean_alias.parse_errors);

        let ws = extract_blood(
            "workspace.blood",
            r#"Workspace {
    name: "fleet",
    entry: "pkg.",
}
"#,
            "hash",
        )
        .unwrap();
        assert!(!ws.parse_errors);
        assert!(
            ws.symbols
                .iter()
                .any(|s| s.kind == "package" && s.name == "fleet")
        );
        assert!(
            ws.calls.is_empty(),
            "malformed entry 'pkg.' must not emit empty-target call: {:?}",
            ws.calls
        );
    }

    #[test]
    fn blood_incomplete_layer_alias_does_not_swallow_following_decl() {
        let g = extract_blood(
            "src/incomplete_alias.blood",
            "namespace demo\npub layer Alias =\npub fn surviving() -> u64 { 1 }\n",
            "hash",
        )
        .unwrap();
        assert!(g.parse_errors);
        assert!(
            g.symbols.iter().any(|s| s.name == "surviving"),
            "missing surviving fn: {:?}",
            g.symbols
        );
    }

    #[test]
    fn blood_multiline_raw_keyword_params_do_not_break_declarations() {
        let g = extract_blood(
            "src/raw_params.blood",
            r#"namespace demo

pub layer RawLayer(
    r#test: u64,
): Svc {
    fn run(
        r#fn: u64,
    ) -> u64 {
        r#test
    }
}

test "raw param" (
    r#test: u64,
) {
    assert r#test == 0
}
"#,
            "hash",
        )
        .unwrap();
        assert!(!g.parse_errors);
        assert!(g.symbols.iter().any(|s| s.name == "RawLayer"));
        assert!(g.symbols.iter().any(|s| s.name == "run"));
        assert!(g.symbols.iter().any(|s| s.name == "raw param"));
    }

    #[test]
    fn blood_closure_and_block_locals_do_not_leak_past_closing_brace() {
        let g = extract_blood(
            "src/scope.blood",
            r#"namespace demo

pub fn run(xs: Vec<Box<Item>>) {
    xs.map { util: Box<Item> => util.ok() }
    util.helper()
    for item in Range { start: 0, end: 10 } {
        item.process()
    }
}
"#,
            "hash",
        )
        .unwrap();
        assert!(!g.parse_errors);
        let ok_call = g.calls.iter().find(|c| c.target_name == "ok").unwrap();
        assert_eq!(ok_call.kind, CallKind::Member);
        let helper_call = g.calls.iter().find(|c| c.target_name == "helper").unwrap();
        assert_eq!(helper_call.kind, CallKind::Scoped);
        assert_eq!(helper_call.qualifier.as_deref(), Some("util"));
        let process_call = g.calls.iter().find(|c| c.target_name == "process").unwrap();
        assert_eq!(process_call.kind, CallKind::Member);
    }
}
