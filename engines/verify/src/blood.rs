//! Blood (v0.0.19 pre-alpha) test discovery, TIA planning, RFC 3.3 JSONL
//! runner shim, and fail-closed execution core.
//!
//! Blood 0.0.19 emits a single JSON document on stdout from
//! `blood [--db DIR] test [TARGET...] [-k NAME]... [--exact] [--engine vm|native] --json`.
//! This module:
//! - discovers Blood test/prop declarations (`test "..."` / `prop "..."`) in
//!   repo-relative `.blood` files with a pure-Rust scanner (no extra crates),
//! - computes language-isolated TIA plans through the shared
//!   [`crate::planner::plan_with_canary`] core using `brigade-code-graph
//!   affected` output (`affected_tests[].file_path`),
//! - executes `blood` with explicit argv (never through a shell), a scrubbed
//!   environment with disposable `HOME` and `--db` store, `BLOOD_NO_VERDICT_CACHE=1`,
//!   and per-run timeouts with process-group cleanup,
//! - translates Blood's JSON output into RFC 3.3 JSONL events that round-trip
//!   through [`crate::protocol::parse_batch`], [`crate::protocol::Batch::summarize`],
//!   and [`crate::evaluate::evaluate`].
//!
//! Honest pre-alpha limitations (recorded in every report's `gaps`):
//! - Blood 0.0.19 `test --json` does not emit per-test dynamic file or line
//!   coverage; `touched` contains only the resolved declaring `.blood` file
//!   and `covered` is empty. Source-to-test TIA therefore relies on static
//!   code-graph edges, changed-file selection, and explicit ownership rules.
//! - Native execution (`--engine native` / default `auto`) requires Clang 16+;
//!   pure tests can run without Clang via `--engine vm`, while `prop` and
//!   host-effect tests refuse on the VM and fail closed as `error` events.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tempfile::{NamedTempFile, TempDir};

use crate::evaluate::{Verdict, VerdictKind, evaluate};
#[cfg(target_os = "linux")]
use crate::gate::child_has_exited_without_reaping;
use crate::gate::{
    CommandStatus, DEFAULT_COMMAND_TIMEOUT_SECS, MAX_CAPTURE_BYTES, SignalGuard,
    kill_process_group, sanitize_text,
};
use crate::hermetic::{EnvSpec, ScrubbedEnv, build_scrubbed_env, process_env, validate_repo_path};
use crate::planner::{
    CanaryConfig, Edge, OwnershipRule, Plan, PlanInput, Selection, SelectionSource, normalize_path,
    plan_with_canary,
};
use crate::protocol::{Batch, EventsSummary, parse_batch};
use crate::receipt_index::{Receipt, ReceiptIndex};

pub const BLOOD_PLAN_SCHEMA: &str = "brigade.verify_blood_plan.v1";
pub const BLOOD_RUN_SCHEMA: &str = "brigade.verify_blood_run.v1";
pub const BLOOD_POLICY_PATH: &str = "verify/blood-policy.json";
pub const BLOOD_POLICY_SCHEMA: &str = "brigade.verify_blood_policy.v1";
/// Maximum size of a `verify/blood-policy.json` declaration (1 MiB).
pub const MAX_BLOOD_POLICY_BYTES: usize = 1024 * 1024;
pub const BLOOD_RUNNER_VERSION: &str = "blood-0.0.19/verify-shim-v1";
/// Maximum stdout bytes captured from `blood test --json` (16 MiB).
pub const MAX_BLOOD_STDOUT_BYTES: usize = 16 * 1024 * 1024;
const OUTPUT_PIPE_GRACE: Duration = Duration::from_secs(3);

const SKIP_WALK_DIRS: [&str; 7] = [
    ".git",
    ".brigade",
    ".blood",
    ".venv",
    "__pycache__",
    "node_modules",
    "target",
];

/// Whether `path` is a Blood source/test file (`.blood`).
pub fn is_blood_file(path: &str) -> bool {
    let lower = normalize_path(path).to_ascii_lowercase();
    lower.ends_with(".blood")
}

/// Path-based Blood test file predicate aligned with
/// `engines/code-graph/src/query/affected.rs::is_test_file`.
///
/// Recognizes `*_tests.blood`, `*_test.blood`, `test_*.blood`, `*.test.blood`,
/// `*.spec.blood`, and `.blood` files under `tests/`, `test/`, `__tests__/`,
/// or `spec/` (excluding fixture directories unless test-named).
pub fn is_blood_test_file(path: &str) -> bool {
    let normalized = normalize_path(path);
    let lower = normalized.to_ascii_lowercase();
    if !lower.ends_with(".blood") {
        return false;
    }
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    let has_test_name = file_name.starts_with("test_")
        || file_name.ends_with("_test.blood")
        || file_name.ends_with("_tests.blood")
        || file_name.contains(".test.")
        || file_name.contains(".spec.");
    let in_fixture_dir = lower.split('/').any(|segment| {
        matches!(
            segment,
            "fixtures" | "fixture" | "golden" | "snapshots" | "testdata"
        )
    });
    if in_fixture_dir {
        return has_test_name;
    }
    let in_test_dir = lower
        .split('/')
        .any(|segment| matches!(segment, "tests" | "test" | "__tests__" | "spec"));
    in_test_dir || has_test_name
}

/// Kind of Blood test block discovered in a `.blood` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BloodTestKind {
    Test,
    Prop,
}

/// One discovered Blood `test "..."` or `prop "..."` declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BloodTestSymbol {
    pub file_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub name: String,
    /// Blood's qualified test identifier (`<namespace>.<name>` or `<name>`).
    pub qualified_name: String,
    pub kind: BloodTestKind,
    pub line: usize,
    /// Canonical verify nodeid: `<file_path>::<qualified_name>`.
    pub nodeid: String,
}

/// Discovered Blood tests across a repository tree.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BloodDiscovery {
    pub test_files: Vec<String>,
    pub tests: Vec<BloodTestSymbol>,
    /// Test files with no statically discoverable `test`/`prop` blocks; they
    /// receive file-level fallback nodeids `<file_path>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_fallback_nodeids: Vec<String>,
    /// All known nodeids (sorted, deduplicated): per-test nodeids plus any
    /// file-level fallback nodeids.
    pub known_nodeids: Vec<String>,
    /// Reverse index from Blood `qualified_name` to declaring repo-relative
    /// file path(s), used to map `blood test --json` choices back to files.
    pub name_to_files: BTreeMap<String, Vec<String>>,
    /// Any unreadable or skipped files encountered during discovery.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gaps: Vec<String>,
}

/// Build the canonical verify nodeid for a Blood test symbol.
pub fn blood_nodeid(file_path: &str, qualified_name: &str) -> String {
    format!("{}::{}", normalize_path(file_path), qualified_name.trim())
}

/// Split a Blood nodeid into `(file_path, optional_blood_test_name)`.
pub fn split_blood_nodeid(nodeid: &str) -> (String, Option<String>) {
    match nodeid.split_once("::") {
        Some((file, name)) => {
            let trimmed = name.trim();
            (
                normalize_path(file),
                (!trimmed.is_empty()).then(|| trimmed.to_string()),
            )
        }
        None => (normalize_path(nodeid), None),
    }
}

/// Scan one `.blood` source string for top-level `namespace` and `test`/`prop`
/// declarations. Pure-Rust, zero extra dependencies; ignores comments,
/// string contents, and nested blocks.
pub fn discover_blood_tests_in_str(file_path: &str, source: &str) -> Vec<BloodTestSymbol> {
    discover_blood_tests_in_str_with_gaps(file_path, source).0
}

fn discover_blood_tests_in_str_with_gaps(
    file_path: &str,
    source: &str,
) -> (Vec<BloodTestSymbol>, Vec<String>) {
    let norm_path = normalize_path(file_path);
    let (tokens, lex_gaps) = scan_blood_tokens(source);
    let mut namespace: Option<String> = None;
    let mut tests = Vec::new();
    let mut brace_depth: usize = 0;
    let mut i = 0usize;

    while i < tokens.len() {
        match &tokens[i].kind {
            ScanTok::LBrace => {
                brace_depth += 1;
                i += 1;
            }
            ScanTok::RBrace => {
                brace_depth = brace_depth.saturating_sub(1);
                i += 1;
            }
            ScanTok::Ident(word) if brace_depth == 0 && word == "namespace" => {
                let mut parts = Vec::new();
                let mut j = i + 1;
                while j < tokens.len() {
                    if let ScanTok::Ident(seg) = &tokens[j].kind {
                        parts.push(seg.as_str());
                        j += 1;
                        if j < tokens.len() && tokens[j].kind == ScanTok::Dot {
                            j += 1;
                            continue;
                        }
                    }
                    break;
                }
                if !parts.is_empty() {
                    namespace = Some(parts.join("."));
                }
                i = j;
            }
            ScanTok::Ident(word) if brace_depth == 0 && (word == "test" || word == "prop") => {
                let kind = if word == "test" {
                    BloodTestKind::Test
                } else {
                    BloodTestKind::Prop
                };
                let line = tokens[i].line;
                if i + 1 < tokens.len() {
                    if let ScanTok::Str(name) = &tokens[i + 1].kind {
                        if !name.trim().is_empty() {
                            let qualified_name = match &namespace {
                                Some(ns) => format!("{ns}.{name}"),
                                None => name.clone(),
                            };
                            let nodeid = blood_nodeid(&norm_path, &qualified_name);
                            tests.push(BloodTestSymbol {
                                file_path: norm_path.clone(),
                                namespace: namespace.clone(),
                                name: name.clone(),
                                qualified_name,
                                kind,
                                line,
                                nodeid,
                            });
                        }
                        i += 2;
                        continue;
                    }
                }
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    let formatted_gaps: Vec<String> = lex_gaps
        .into_iter()
        .map(|g| format!("{g}:{norm_path}"))
        .collect();
    (tests, formatted_gaps)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ScanTok {
    Ident(String),
    Str(String),
    Dot,
    LBrace,
    RBrace,
    Other,
}

#[derive(Debug, Clone)]
struct PositionedTok {
    kind: ScanTok,
    line: usize,
}

const MAX_BLOOD_INTERP_DEPTH: usize = 32;

fn is_blood_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_blood_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_blood_raw_string_start(bytes: &[u8], idx: usize) -> bool {
    let mut j = idx + 1;
    while j < bytes.len() && bytes[j] == b'#' {
        j += 1;
    }
    j < bytes.len() && bytes[j] == b'"'
}

fn decode_blood_escape(source: &str, i: &mut usize, line: &mut usize, out: &mut String) {
    let bytes = source.as_bytes();
    let len = bytes.len();
    // Caller sits on '\\' with *i + 1 < len.
    let next = bytes[*i + 1];
    match next {
        b'n' => {
            out.push('\n');
            *i += 2;
        }
        b'r' => {
            out.push('\r');
            *i += 2;
        }
        b't' => {
            out.push('\t');
            *i += 2;
        }
        b'0' => {
            out.push('\0');
            *i += 2;
        }
        b'\\' => {
            out.push('\\');
            *i += 2;
        }
        b'"' => {
            out.push('"');
            *i += 2;
        }
        b'\'' => {
            out.push('\'');
            *i += 2;
        }
        b'x' if *i + 3 < len
            && bytes[*i + 2].is_ascii_hexdigit()
            && bytes[*i + 3].is_ascii_hexdigit() =>
        {
            if let Ok(code) = u8::from_str_radix(&source[*i + 2..*i + 4], 16) {
                out.push(code as char);
                *i += 4;
            } else {
                out.push('\\');
                out.push('x');
                *i += 2;
            }
        }
        b'u' if *i + 2 < len && bytes[*i + 2] == b'{' => {
            let mut j = *i + 3;
            while j < len && bytes[j].is_ascii_hexdigit() && j - (*i + 3) < 8 {
                j += 1;
            }
            if j < len && j > *i + 3 && bytes[j] == b'}' {
                if let Some(ch) = u32::from_str_radix(&source[*i + 3..j], 16)
                    .ok()
                    .and_then(char::from_u32)
                {
                    out.push(ch);
                    *i = j + 1;
                    return;
                }
            }
            out.push('\\');
            out.push('u');
            *i += 2;
        }
        _ => {
            let ch = source[*i + 1..].chars().next().unwrap_or('\u{FFFD}');
            if ch == '\n' {
                *line += 1;
            }
            out.push('\\');
            out.push(ch);
            *i += 1 + ch.len_utf8();
        }
    }
}

fn scan_blood_interpolation_end(
    bytes: &[u8],
    i: &mut usize,
    line: &mut usize,
    depth: usize,
    gaps: &mut BTreeSet<String>,
) {
    if depth > MAX_BLOOD_INTERP_DEPTH {
        gaps.insert("blood_interpolation_depth_exceeded".to_string());
        return;
    }
    let len = bytes.len();
    let mut brace_depth = 1usize;
    while *i < len && brace_depth > 0 {
        match bytes[*i] {
            b'/' if *i + 1 < len && bytes[*i + 1] == b'/' => {
                *i += 2;
                while *i < len && bytes[*i] != b'\n' {
                    *i += 1;
                }
            }
            b'{' => {
                brace_depth += 1;
                *i += 1;
            }
            b'}' => {
                brace_depth -= 1;
                *i += 1;
            }
            b'\'' => {
                *i += 1;
                while *i < len {
                    if bytes[*i] == b'\\' && *i + 1 < len {
                        *i += 2;
                    } else if bytes[*i] == b'\'' {
                        *i += 1;
                        break;
                    } else if bytes[*i] == b'\n' {
                        break;
                    } else {
                        *i += 1;
                    }
                }
            }
            b'r' if is_blood_raw_string_start(bytes, *i) => {
                *i += 1;
                let mut hashes = 0usize;
                while *i < len && bytes[*i] == b'#' {
                    hashes += 1;
                    *i += 1;
                }
                if *i < len && bytes[*i] == b'"' {
                    *i += 1;
                }
                while *i < len {
                    if bytes[*i] == b'"' {
                        let mut h = 0usize;
                        while h < hashes && *i + 1 + h < len && bytes[*i + 1 + h] == b'#' {
                            h += 1;
                        }
                        if h == hashes {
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
            b'b' if *i + 1 < len && bytes[*i + 1] == b'"' => {
                *i += 2;
                while *i < len {
                    if bytes[*i] == b'\\' && *i + 1 < len {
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
            b'"' if *i + 2 < len && bytes[*i + 1] == b'"' && bytes[*i + 2] == b'"' => {
                *i += 3;
                while *i < len {
                    if bytes[*i] == b'\\' && *i + 1 < len {
                        if bytes[*i + 1] == b'\n' {
                            *line += 1;
                        }
                        *i += 2;
                    } else if bytes[*i] == b'$' && *i + 1 < len && bytes[*i + 1] == b'$' {
                        *i += 2;
                    } else if bytes[*i] == b'$' && *i + 1 < len && bytes[*i + 1] == b'{' {
                        *i += 2;
                        scan_blood_interpolation_end(bytes, i, line, depth + 1, gaps);
                    } else if bytes[*i] == b'"'
                        && *i + 2 < len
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
                while *i < len {
                    if (bytes[*i] == b'\\' && *i + 1 < len)
                        || (bytes[*i] == b'$' && *i + 1 < len && bytes[*i + 1] == b'$')
                    {
                        *i += 2;
                    } else if bytes[*i] == b'$' && *i + 1 < len && bytes[*i + 1] == b'{' {
                        *i += 2;
                        scan_blood_interpolation_end(bytes, i, line, depth + 1, gaps);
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
    if brace_depth > 0 {
        gaps.insert("blood_unterminated_interpolation".to_string());
    }
}

fn scan_blood_tokens(source: &str) -> (Vec<PositionedTok>, Vec<String>) {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut gaps = BTreeSet::new();
    let mut i = 0usize;
    let mut line = 1usize;

    // Optional shebang on line 1.
    if bytes.starts_with(b"#!") {
        while i < len && bytes[i] != b'\n' {
            i += 1;
        }
    }

    while i < len {
        let b = bytes[i];
        match b {
            b'\n' => {
                line += 1;
                i += 1;
            }
            b' ' | b'\t' | b'\r' => {
                i += 1;
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'/' => {
                i += 2;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
                // Blood v0.0.19 refuses block comments (`/* */`); record a gap
                // and skip through the closing `*/` so discovery stays bounded.
                gaps.insert("blood_block_comment_unsupported".to_string());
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
            b'r' if i + 2 < len && bytes[i + 1] == b'#' && is_blood_ident_start(bytes[i + 2]) => {
                // Raw identifier (`r#test`, `r#if`): not a keyword.
                let start_line = line;
                i += 2;
                while i < len && is_blood_ident_continue(bytes[i]) {
                    i += 1;
                }
                out.push(PositionedTok {
                    kind: ScanTok::Other,
                    line: start_line,
                });
            }
            b'r' if is_blood_raw_string_start(bytes, i) => {
                let start_line = line;
                i += 1; // skip 'r'
                let mut hashes = 0usize;
                while i < len && bytes[i] == b'#' {
                    hashes += 1;
                    i += 1;
                }
                i += 1; // skip '"'
                let content_start = i;
                let mut closed = false;
                while i < len {
                    if bytes[i] == b'\n' {
                        line += 1;
                        i += 1;
                    } else if bytes[i] == b'"' {
                        let mut h = 0usize;
                        while h < hashes && i + 1 + h < len && bytes[i + 1 + h] == b'#' {
                            h += 1;
                        }
                        if h == hashes {
                            let val = source[content_start..i].to_string();
                            i += 1 + hashes;
                            out.push(PositionedTok {
                                kind: ScanTok::Str(val),
                                line: start_line,
                            });
                            closed = true;
                            break;
                        }
                        i += 1;
                    } else {
                        i += 1;
                    }
                }
                if !closed {
                    gaps.insert("blood_unterminated_raw_string".to_string());
                    out.push(PositionedTok {
                        kind: ScanTok::Other,
                        line: start_line,
                    });
                }
            }
            b'b' if i + 1 < len && bytes[i + 1] == b'"' => {
                // Byte string literal `b"..."` (single-line, no interpolation).
                let start_line = line;
                i += 2;
                let mut closed = false;
                while i < len {
                    if bytes[i] == b'\\' && i + 1 < len {
                        if bytes[i + 1] == b'\n' {
                            line += 1;
                        }
                        i += 2;
                    } else if bytes[i] == b'"' {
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
                    gaps.insert("blood_unterminated_string".to_string());
                }
                out.push(PositionedTok {
                    kind: ScanTok::Other,
                    line: start_line,
                });
            }
            b'"' if i + 2 < len && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' => {
                // Block string literal `"""..."""` with `${...}` interpolation.
                let start_line = line;
                i += 3;
                let mut val = String::new();
                let mut closed = false;
                while i < len {
                    let c = bytes[i];
                    if c == b'\\' && i + 1 < len {
                        decode_blood_escape(source, &mut i, &mut line, &mut val);
                    } else if c == b'$' && i + 1 < len && bytes[i + 1] == b'$' {
                        val.push('$');
                        i += 2;
                    } else if c == b'$' && i + 1 < len && bytes[i + 1] == b'{' {
                        i += 2;
                        scan_blood_interpolation_end(bytes, &mut i, &mut line, 1, &mut gaps);
                    } else if c == b'"'
                        && i + 2 < len
                        && bytes[i + 1] == b'"'
                        && bytes[i + 2] == b'"'
                    {
                        i += 3;
                        closed = true;
                        break;
                    } else {
                        if c == b'\n' {
                            line += 1;
                        }
                        let ch = source[i..].chars().next().unwrap_or('\u{FFFD}');
                        val.push(ch);
                        i += ch.len_utf8();
                    }
                }
                if !closed {
                    gaps.insert("blood_unterminated_block_string".to_string());
                }
                out.push(PositionedTok {
                    kind: if closed {
                        ScanTok::Str(val)
                    } else {
                        ScanTok::Other
                    },
                    line: start_line,
                });
            }
            b'"' => {
                // Regular single-line string literal `"..."` with `${...}` interpolation.
                let start_line = line;
                i += 1;
                let mut val = String::new();
                let mut closed = false;
                while i < len {
                    let c = bytes[i];
                    if c == b'\\' && i + 1 < len {
                        decode_blood_escape(source, &mut i, &mut line, &mut val);
                    } else if c == b'$' && i + 1 < len && bytes[i + 1] == b'$' {
                        val.push('$');
                        i += 2;
                    } else if c == b'$' && i + 1 < len && bytes[i + 1] == b'{' {
                        i += 2;
                        scan_blood_interpolation_end(bytes, &mut i, &mut line, 1, &mut gaps);
                    } else if c == b'"' {
                        i += 1;
                        closed = true;
                        break;
                    } else if c == b'\n' {
                        // Regular strings cannot span an unescaped newline; recover at EOL.
                        break;
                    } else {
                        let ch = source[i..].chars().next().unwrap_or('\u{FFFD}');
                        val.push(ch);
                        i += ch.len_utf8();
                    }
                }
                if !closed {
                    gaps.insert("blood_unterminated_string".to_string());
                }
                out.push(PositionedTok {
                    kind: if closed {
                        ScanTok::Str(val)
                    } else {
                        ScanTok::Other
                    },
                    line: start_line,
                });
            }
            b'\'' => {
                // Skip single-quoted character literals (`'{'`, `'}'`, `'\''`, `'\u{...}'`)
                // so literal braces do not corrupt block brace depth.
                i += 1;
                if i < len && bytes[i] == b'\\' {
                    i += 1;
                    if i < len {
                        let ch = source[i..].chars().next().unwrap_or(' ');
                        i += ch.len_utf8();
                    }
                    while i < len && bytes[i] != b'\'' && bytes[i] != b'\n' {
                        let ch = source[i..].chars().next().unwrap_or(' ');
                        i += ch.len_utf8();
                    }
                    if i < len && bytes[i] == b'\'' {
                        i += 1;
                    }
                } else if i < len && bytes[i] != b'\n' {
                    let ch = source[i..].chars().next().unwrap_or(' ');
                    let after_ch = i + ch.len_utf8();
                    if after_ch < len && bytes[after_ch] == b'\'' {
                        i = after_ch + 1;
                    }
                }
                out.push(PositionedTok {
                    kind: ScanTok::Other,
                    line,
                });
            }
            b'{' => {
                out.push(PositionedTok {
                    kind: ScanTok::LBrace,
                    line,
                });
                i += 1;
            }
            b'}' => {
                out.push(PositionedTok {
                    kind: ScanTok::RBrace,
                    line,
                });
                i += 1;
            }
            b'.' => {
                out.push(PositionedTok {
                    kind: ScanTok::Dot,
                    line,
                });
                i += 1;
            }
            c if is_blood_ident_start(c) => {
                let start = i;
                i += 1;
                while i < len && is_blood_ident_continue(bytes[i]) {
                    i += 1;
                }
                out.push(PositionedTok {
                    kind: ScanTok::Ident(source[start..i].to_string()),
                    line,
                });
            }
            _ => {
                out.push(PositionedTok {
                    kind: ScanTok::Other,
                    line,
                });
                let ch = source[i..].chars().next().unwrap_or(' ');
                i += ch.len_utf8();
            }
        }
    }
    (out, gaps.into_iter().collect())
}

/// Walk `root` (skipping symlinks and build/VCS dirs) and discover all Blood
/// tests and test files.
pub fn discover_blood_tests(root: &Path) -> Result<BloodDiscovery> {
    let canonical_root =
        fs::canonicalize(root).with_context(|| format!("resolving root {}", root.display()))?;
    let mut blood_files = Vec::new();
    let mut gaps = Vec::new();
    walk_blood_files(
        &canonical_root,
        &canonical_root,
        &mut blood_files,
        &mut gaps,
    );
    blood_files.sort();
    blood_files.dedup();

    let mut test_files = BTreeSet::new();
    let mut tests = Vec::new();
    let mut file_fallback_nodeids = BTreeSet::new();
    let mut known_nodeids = BTreeSet::new();
    let mut name_to_files: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for rel in blood_files {
        let abs = canonical_root.join(&rel);
        let content = match fs::read_to_string(&abs) {
            Ok(text) => text,
            Err(err) => {
                gaps.push(format!("unreadable_blood_file:{rel}:{err}"));
                if is_blood_test_file(&rel) {
                    test_files.insert(rel.clone());
                    file_fallback_nodeids.insert(rel.clone());
                    known_nodeids.insert(rel);
                }
                continue;
            }
        };
        let (found, lex_gaps) = discover_blood_tests_in_str_with_gaps(&rel, &content);
        gaps.extend(lex_gaps);
        if !found.is_empty() {
            test_files.insert(rel.clone());
            for sym in found {
                name_to_files
                    .entry(sym.qualified_name.clone())
                    .or_default()
                    .insert(sym.file_path.clone());
                known_nodeids.insert(sym.nodeid.clone());
                tests.push(sym);
            }
        } else if is_blood_test_file(&rel) {
            test_files.insert(rel.clone());
            file_fallback_nodeids.insert(rel.clone());
            known_nodeids.insert(rel.clone());
            gaps.push(format!("blood_test_file_without_parsed_tests:{rel}"));
        }
    }

    tests.sort_by(|a, b| a.nodeid.cmp(&b.nodeid).then(a.line.cmp(&b.line)));
    gaps.sort();
    gaps.dedup();

    Ok(BloodDiscovery {
        test_files: test_files.into_iter().collect(),
        tests,
        file_fallback_nodeids: file_fallback_nodeids.into_iter().collect(),
        known_nodeids: known_nodeids.into_iter().collect(),
        name_to_files: name_to_files
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect(),
        gaps,
    })
}

fn walk_blood_files(root: &Path, dir: &Path, out: &mut Vec<String>, gaps: &mut Vec<String>) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) => {
            if let Ok(rel) = dir.strip_prefix(root) {
                gaps.push(format!(
                    "unreadable_dir:{}:{err}",
                    normalize_path(&rel.to_string_lossy())
                ));
            }
            return;
        }
    };
    for entry in entries {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if meta.is_dir() {
            if SKIP_WALK_DIRS.contains(&name_str.as_ref()) {
                continue;
            }
            walk_blood_files(root, &path, out, gaps);
        } else if meta.is_file() {
            let Ok(rel) = path.strip_prefix(root) else {
                continue;
            };
            let rel_str = normalize_path(&rel.to_string_lossy());
            if is_blood_file(&rel_str) {
                out.push(rel_str);
            }
        }
    }
}

/// Request for Blood TIA planning.
#[derive(Debug, Clone, Default)]
pub struct BloodPlanRequest {
    pub root: PathBuf,
    pub changed_files: Vec<String>,
    /// Test file paths from `brigade-code-graph affected` (`affected_tests[].file_path`).
    pub static_affected_files: Vec<String>,
    /// Affected test file paths that explicitly require file-level fallback
    /// (from `file_level_fallbacks`, truncation, malformed edges, or legacy
    /// reports without `static_edges`). Filtered to `.blood` paths.
    pub static_file_level_fallbacks: Vec<String>,
    /// Fail-closed gap codes from an upstream code-graph `affected` report.
    /// Filtered to global gaps and `.blood`-scoped gaps inside `plan_blood`.
    pub static_affected_gaps: Vec<String>,
    /// Whether the caller supplied a code-graph `affected` report (even if it
    /// returned zero affected tests). When `false` and a non-test `.blood`
    /// source file changed, planning fails closed by selecting all discovered
    /// Blood tests as unobserved.
    pub has_static_affected_report: bool,
    /// Optional `missing_files` from a code-graph `affected` report.
    pub code_graph_missing_files: Vec<String>,
    /// Whether the code-graph `affected` report set `"truncated": true`.
    pub code_graph_truncated: bool,
    pub dynamic_edges: Vec<Edge>,
    pub static_edges: Vec<Edge>,
    pub ownership: Vec<OwnershipRule>,
    /// Optional explicit known Blood nodeids. When empty, discovered from `root`.
    pub known_nodeids: Vec<String>,
    pub canary: CanaryConfig,
}

/// Blood TIA plan output wrapping the shared [`Plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BloodPlanReport {
    pub schema: String,
    pub plan: Plan,
    pub selected_nodeids: Vec<String>,
    pub selected_files: Vec<String>,
    pub discovered_test_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignored_non_blood_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gaps: Vec<String>,
}

/// Compute a language-isolated Blood TIA plan via [`plan_with_canary`].
pub fn plan_blood(request: &BloodPlanRequest) -> Result<BloodPlanReport> {
    let discovery = discover_blood_tests(&request.root)?;
    let mut gaps = discovery.gaps.clone();

    let mut changed_blood = BTreeSet::new();
    let mut ignored_non_blood = BTreeSet::new();
    let mut missing_files = BTreeSet::new();
    // Build Blood-only ownership rules BEFORE scanning changed_files so
    // non-Blood rules cannot leak non-Blood paths into `plan.changed_files`
    // or shift the derived canary seed.
    let blood_ownership: Vec<OwnershipRule> = request
        .ownership
        .iter()
        .filter_map(|rule| {
            let nodeids: Vec<String> = rule
                .nodeids
                .iter()
                .filter(|n| is_blood_file(&split_blood_nodeid(n).0))
                .cloned()
                .collect();
            let nodeid_prefixes: Vec<String> = rule
                .nodeid_prefixes
                .iter()
                .filter(|p| is_blood_nodeid_prefix(p))
                .cloned()
                .collect();
            if nodeids.is_empty() && nodeid_prefixes.is_empty() {
                None
            } else {
                Some(OwnershipRule {
                    prefix: rule.prefix.clone(),
                    nodeids,
                    nodeid_prefixes,
                })
            }
        })
        .collect();

    let mut ownership_changed = BTreeSet::new();

    for raw in &request.changed_files {
        let norm = normalize_path(raw);
        if norm.is_empty() {
            continue;
        }
        if validate_repo_path(&norm).is_err() {
            gaps.push(format!("rejected_non_repo_changed_path:{raw}"));
            continue;
        }
        if is_blood_file(&norm) {
            changed_blood.insert(norm.clone());
            if !request.root.join(&norm).exists() {
                missing_files.insert(norm);
            }
        } else {
            ignored_non_blood.insert(norm.clone());
            // Keep non-Blood changed paths ONLY if a Blood-targeting ownership
            // rule matches them; they can never match Blood self-edges.
            if matches_any_ownership_prefix(&norm, &blood_ownership) {
                ownership_changed.insert(norm);
            }
        }
    }

    for raw in &request.code_graph_missing_files {
        let norm = normalize_path(raw);
        if !norm.is_empty() && is_blood_file(&norm) {
            missing_files.insert(norm.clone());
            gaps.push(format!("code_graph_missing_blood_file:{norm}"));
        }
    }

    let mut blood_static_affected = BTreeSet::new();
    for raw in &request.static_affected_files {
        let norm = normalize_path(raw);
        if norm.is_empty() {
            continue;
        }
        if validate_repo_path(&norm).is_err() {
            gaps.push(format!("rejected_non_repo_static_affected:{raw}"));
            continue;
        }
        if is_blood_file(&norm) {
            blood_static_affected.insert(norm);
        } else {
            // Language-family isolation: never let non-Blood affected_tests
            // select Blood tests or leak into Blood plans.
            ignored_non_blood.insert(norm);
        }
    }

    // Known Blood nodeids: filter caller-supplied nodeids to Blood-only files
    // for language-family isolation; fall back to discovered Blood nodeids when
    // no Blood nodeids were explicitly supplied.
    let supplied_blood_known: BTreeSet<String> = request
        .known_nodeids
        .iter()
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty() && is_blood_file(&split_blood_nodeid(n).0))
        .collect();
    let mut known: BTreeSet<String> = if supplied_blood_known.is_empty() {
        discovery.known_nodeids.iter().cloned().collect()
    } else {
        supplied_blood_known
    };

    // Ensure every changed Blood test file and statically affected Blood test
    // file has at least one known nodeid (file-level fallback if newly added or
    // missing from disk/parse), so changed Blood test files ALWAYS select.
    let known_files: BTreeSet<String> = known.iter().map(|n| split_blood_nodeid(n).0).collect();
    for path in changed_blood
        .iter()
        .filter(|p| is_blood_test_file(p))
        .chain(blood_static_affected.iter())
    {
        if !known_files.contains(path) {
            known.insert(path.clone());
        }
    }

    let changed_blood_source_exists = changed_blood.iter().any(|p| !is_blood_test_file(p));
    let has_missing_changed_blood_source = changed_blood
        .iter()
        .any(|p| !is_blood_test_file(p) && missing_files.contains(p));
    if changed_blood_source_exists && !request.has_static_affected_report {
        gaps.push("no_code_graph_affected_for_blood_source_changes".to_string());
    }
    if has_missing_changed_blood_source {
        gaps.push("missing_changed_blood_source_file".to_string());
    }
    if request.code_graph_truncated {
        gaps.push("code_graph_affected_truncated".to_string());
    }
    let fail_closed_unobserved = changed_blood_source_exists
        && (!request.has_static_affected_report
            || has_missing_changed_blood_source
            || request.code_graph_truncated);

    // Filter dynamic/static edges to Blood-only nodeids (language isolation).
    // When failing closed due to missing/incomplete code-graph attribution,
    // drop self-file-only dynamic edges (from prior Blood runs that lack
    // dynamic source coverage) so they do not suppress the Unobserved fallback.
    let mut static_edges: Vec<Edge> = request
        .static_edges
        .iter()
        .filter(|e| is_blood_file(&split_blood_nodeid(&e.nodeid).0))
        .cloned()
        .collect();
    let dynamic_edges: Vec<Edge> = request
        .dynamic_edges
        .iter()
        .filter(|e| {
            let (node_file, _) = split_blood_nodeid(&e.nodeid);
            if !is_blood_file(&node_file) {
                return false;
            }
            if fail_closed_unobserved {
                let touches_non_self = e
                    .touched
                    .iter()
                    .chain(e.files.iter())
                    .map(|f| normalize_path(f))
                    .any(|f| !f.is_empty() && f != node_file);
                if !touches_non_self {
                    return false;
                }
            }
            true
        })
        .cloned()
        .collect();

    // When we are NOT failing closed due to missing/incomplete code-graph
    // attribution for changed Blood source files, attach a self-file static
    // edge to every known Blood nodeid so planner::plan_with_canary treats
    // them as observed on their own `.blood` file rather than spuriously
    // selecting unrelated Blood tests as Unobserved.
    if !fail_closed_unobserved {
        for nodeid in &known {
            let (file_part, _) = split_blood_nodeid(nodeid);
            if is_blood_file(&file_part) {
                static_edges.push(Edge::new(nodeid.clone(), vec![file_part]));
            }
        }
    }

    let mut blood_static_file_level_fallbacks = BTreeSet::new();
    for raw in &request.static_file_level_fallbacks {
        let norm = normalize_path(raw);
        if norm.is_empty() {
            continue;
        }
        if validate_repo_path(&norm).is_err() {
            gaps.push(format!("rejected_non_repo_static_fallback:{raw}"));
            continue;
        }
        if is_blood_file(&norm) {
            blood_static_file_level_fallbacks.insert(norm);
        }
    }
    if request.code_graph_truncated {
        blood_static_file_level_fallbacks.extend(blood_static_affected.iter().cloned());
    }

    let blood_static_affected_gaps: Vec<String> = request
        .static_affected_gaps
        .iter()
        .map(|g| g.trim().to_string())
        .filter(|g| !g.is_empty() && is_blood_relevant_gap(g))
        .collect();

    let mut planner_changed: BTreeSet<String> = changed_blood.clone();
    planner_changed.extend(ownership_changed);

    let plan_input = PlanInput {
        changed_files: planner_changed.into_iter().collect(),
        dynamic_edges,
        static_edges,
        static_affected_files: blood_static_affected.into_iter().collect(),
        static_file_level_fallbacks: blood_static_file_level_fallbacks.into_iter().collect(),
        static_affected_gaps: blood_static_affected_gaps,
        known_nodeids: known.into_iter().collect(),
        ownership: blood_ownership,
    };
    let computed = plan_with_canary(&plan_input, &request.canary);
    gaps.extend(computed.gaps.iter().cloned());

    let selected_nodeids: Vec<String> =
        computed.selected.iter().map(|s| s.nodeid.clone()).collect();
    let selected_files: Vec<String> = selected_nodeids
        .iter()
        .map(|n| split_blood_nodeid(n).0)
        .filter(|f| is_blood_file(f))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    gaps.sort();
    gaps.dedup();

    Ok(BloodPlanReport {
        schema: BLOOD_PLAN_SCHEMA.to_string(),
        plan: computed,
        selected_nodeids,
        selected_files,
        discovered_test_files: discovery.test_files,
        missing_files: missing_files.into_iter().collect(),
        ignored_non_blood_files: ignored_non_blood.into_iter().collect(),
        gaps,
    })
}

fn is_blood_relevant_gap(gap: &str) -> bool {
    if matches!(
        gap,
        "code_graph_affected_truncated" | "static_edges_truncated"
    ) || gap.starts_with("malformed_code_graph_")
    {
        return true;
    }
    if let Some(nodeid) = gap.strip_prefix("unmapped_static_edge_nodeid:") {
        return is_blood_file(&split_blood_nodeid(nodeid).0);
    }
    if let Some((_, tail)) = gap.rsplit_once(':') {
        return is_blood_file(&normalize_path(tail));
    }
    true
}

fn is_blood_nodeid_prefix(prefix: &str) -> bool {
    let trimmed = prefix.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some((file_part, _)) = trimmed.split_once("::") {
        return is_blood_file(file_part);
    }
    if is_blood_file(trimmed) {
        return true;
    }
    let last_seg = trimmed
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("");
    let Some((_, ext)) = last_seg.rsplit_once('.') else {
        return true;
    };
    !matches!(
        ext.to_ascii_lowercase().as_str(),
        "py" | "pyi"
            | "rs"
            | "go"
            | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "java"
            | "kt"
            | "c"
            | "cc"
            | "cpp"
            | "h"
            | "hpp"
            | "cs"
            | "rb"
            | "php"
            | "swift"
            | "scala"
            | "sh"
            | "md"
            | "json"
            | "toml"
            | "yaml"
            | "yml"
    )
}

fn matches_any_ownership_prefix(path: &str, rules: &[OwnershipRule]) -> bool {
    rules.iter().any(|rule| {
        let prefix = normalize_path(&rule.prefix);
        let prefix = prefix.trim_end_matches('/');
        !prefix.is_empty() && (path == prefix || path.starts_with(&format!("{prefix}/")))
    })
}

/// Execution engine flag for `blood test --engine`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BloodEngine {
    #[default]
    Auto,
    Vm,
    Native,
}

impl BloodEngine {
    pub fn as_flag(self) -> Option<&'static str> {
        match self {
            Self::Auto => None,
            Self::Vm => Some("vm"),
            Self::Native => Some("native"),
        }
    }
}

/// Parsed JSON report emitted by `blood test --json` (Blood v0.0.19).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BloodTestReport {
    #[serde(default)]
    pub route: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub compiler_hash: Option<String>,
    #[serde(default)]
    pub requested_engine: Option<String>,
    #[serde(default)]
    pub listing: bool,
    pub choices: Vec<BloodChoice>,
    #[serde(default)]
    pub exclusions: Vec<Value>,
    #[serde(default)]
    pub refusals: Vec<BloodRefusal>,
    #[serde(default)]
    pub listed: u64,
    #[serde(default)]
    pub picked: u64,
    #[serde(default)]
    pub executed: u64,
    #[serde(default)]
    pub cached: u64,
    #[serde(default)]
    pub passed: u64,
    #[serde(default)]
    pub failed: u64,
    #[serde(default)]
    pub skipped: u64,
    #[serde(default)]
    pub refused: u64,
    #[serde(default)]
    pub omitted: u64,
    pub ok: bool,
    #[serde(default)]
    pub exit_code: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BloodChoice {
    pub name: String,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub depth: Option<u64>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub tier: Option<String>,
    #[serde(default)]
    pub engine: Option<String>,
    #[serde(default)]
    pub limit_ms: Option<u64>,
    #[serde(default)]
    pub refusal: String,
    #[serde(default)]
    pub observation: Option<BloodObservation>,
    #[serde(default)]
    pub cached: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BloodObservation {
    #[serde(default)]
    pub engine: Option<String>,
    pub stop: String,
    #[serde(default)]
    pub ran: u64,
    #[serde(default)]
    pub budget_reached: bool,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
    #[serde(default)]
    pub rerun: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BloodRefusal {
    pub name: String,
    #[serde(default)]
    pub why: String,
}

/// Compact summary of the Blood JSON payload preserved in [`BloodRunReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BloodReportSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiler_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_engine: Option<String>,
    pub picked: u64,
    pub executed: u64,
    pub cached: u64,
    pub passed: u64,
    pub failed: u64,
    pub skipped: u64,
    pub refused: u64,
    pub omitted: u64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
}

impl From<&BloodTestReport> for BloodReportSummary {
    fn from(r: &BloodTestReport) -> Self {
        Self {
            route: r.route.clone(),
            scope: r.scope.clone(),
            target: r.target.clone(),
            compiler_hash: r.compiler_hash.clone(),
            requested_engine: r.requested_engine.clone(),
            picked: r.picked,
            executed: r.executed,
            cached: r.cached,
            passed: r.passed,
            failed: r.failed,
            skipped: r.skipped,
            refused: r.refused,
            omitted: r.omitted,
            ok: r.ok,
            exit_code: r.exit_code,
        }
    }
}

/// Parse stdout from `blood test --json` strictly.
pub fn parse_blood_test_json(stdout: &str, source: &str) -> Result<BloodTestReport> {
    let trimmed = stdout.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        bail!("{source}: blood test produced empty stdout (expected JSON object)");
    }
    let report: BloodTestReport = serde_json::from_str(trimmed)
        .with_context(|| format!("{source}: parsing blood test --json output"))?;
    if report.listing {
        bail!(
            "{source}: blood test output has listing=true; cannot treat --list output as execution evidence"
        );
    }
    Ok(report)
}

/// Options controlling how a [`BloodTestReport`] is converted to RFC 3.3 JSONL.
#[derive(Debug, Clone, Default)]
pub struct BloodEventOptions {
    /// Reverse lookup `qualified_name -> declaring file path(s)` from discovery.
    pub name_to_files: BTreeMap<String, Vec<String>>,
    /// If the run targeted a single validated repo-relative `.blood` file, used
    /// as a fallback when a choice name is not in `name_to_files`.
    pub single_target_file: Option<String>,
    /// Scrubbed environment fingerprint recorded on the `meta` event.
    pub env_fingerprint: Option<String>,
}

/// Output of translating a [`BloodTestReport`] into RFC 3.3 JSONL.
#[derive(Debug, Clone)]
pub struct BloodConversion {
    pub jsonl: String,
    pub batch: Batch,
    pub emitted_nodeids: Vec<String>,
    pub unmapped_nodeids: Vec<String>,
    pub gaps: Vec<String>,
}

/// Translate a parsed [`BloodTestReport`] into RFC 3.3 JSONL events and
/// round-trip them through [`parse_batch`].
pub fn blood_report_to_jsonl(
    report: &BloodTestReport,
    options: &BloodEventOptions,
) -> Result<BloodConversion> {
    let mut lines: Vec<String> = Vec::new();
    let mut unmapped_nodeids = BTreeSet::new();
    let mut gaps = BTreeSet::new();
    let mut emitted_names = BTreeSet::new();
    let mut emitted_nodeids = Vec::new();
    let mut saw_non_pass = false;

    gaps.insert(
        "blood_no_dynamic_file_or_line_coverage: Blood 0.0.19 test --json does not emit per-test dynamic file or line coverage; touched contains only the resolved declaring test file".to_string(),
    );

    let mut terminal_records: Vec<Value> = Vec::new();
    let mut start_records: Vec<Value> = Vec::new();
    let mut choice_has_refusal: BTreeSet<String> = BTreeSet::new();
    let mut seen_nodeid_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut emitted_nodeid_set: BTreeSet<String> = BTreeSet::new();
    let mut emitted_fail: u64 = 0;
    let mut emitted_error: u64 = 0;
    let mut emitted_skip: u64 = 0;

    for choice in &report.choices {
        let choice_name = choice.name.trim();
        if choice_name.is_empty() {
            bail!("blood test JSON contains a choice with an empty name");
        }
        emitted_names.insert(choice_name.to_string());

        let (base_nodeid, resolved_file) =
            resolve_choice_nodeid(choice_name, options, &mut unmapped_nodeids, &mut gaps);
        let count = seen_nodeid_counts
            .entry(base_nodeid.clone())
            .and_modify(|c| *c += 1)
            .or_insert(1);
        let preferred = if *count == 1 {
            base_nodeid.clone()
        } else {
            gaps.insert(format!("duplicate_blood_choice_nodeid:{base_nodeid}"));
            let suffix = choice.id.as_deref().unwrap_or("").trim();
            if suffix.is_empty() {
                format!("{base_nodeid}#dup{count}")
            } else {
                format!("{base_nodeid}#{suffix}")
            }
        };
        let nodeid = claim_unique_nodeid(
            preferred,
            &base_nodeid,
            &base_nodeid,
            *count,
            &mut emitted_nodeid_set,
            &mut gaps,
        );
        let touched: Vec<String> = match resolved_file {
            Some(ref file) if validate_repo_path(file).is_ok() => vec![file.clone()],
            _ => Vec::new(),
        };

        start_records.push(json!({
            "event": "start",
            "nodeid": nodeid,
        }));

        let (event_kind, reason): (&str, Option<String>) = if !choice.refusal.trim().is_empty() {
            choice_has_refusal.insert(choice_name.to_string());
            saw_non_pass = true;
            emitted_error += 1;
            ("error", Some(choice.refusal.trim().to_string()))
        } else if let Some(obs) = &choice.observation {
            if obs.budget_reached {
                saw_non_pass = true;
                emitted_error += 1;
                gaps.insert(format!("blood_budget_reached:{choice_name}"));
                let detail = if obs.detail.trim().is_empty() {
                    "blood test reached execution budget".to_string()
                } else {
                    format!("budget reached: {}", obs.detail.trim())
                };
                ("error", Some(detail))
            } else {
                match obs.stop.as_str() {
                    "Complete" => ("pass", None),
                    "Failed" => {
                        saw_non_pass = true;
                        emitted_fail += 1;
                        let detail = if obs.detail.trim().is_empty() {
                            "blood test failed".to_string()
                        } else {
                            obs.detail.trim().to_string()
                        };
                        ("fail", Some(detail))
                    }
                    "Skipped" => {
                        saw_non_pass = true;
                        emitted_skip += 1;
                        let detail = if obs.detail.trim().is_empty() {
                            "blood test skipped".to_string()
                        } else {
                            obs.detail.trim().to_string()
                        };
                        ("skip", Some(detail))
                    }
                    other => {
                        saw_non_pass = true;
                        emitted_error += 1;
                        let detail = if obs.detail.trim().is_empty() {
                            format!("blood test stopped with {other:?}")
                        } else {
                            format!("{other}: {}", obs.detail.trim())
                        };
                        ("error", Some(detail))
                    }
                }
            }
        } else {
            saw_non_pass = true;
            emitted_error += 1;
            (
                "error",
                Some("blood test choice had neither observation nor refusal".to_string()),
            )
        };

        let mut ev = serde_json::Map::new();
        ev.insert("event".into(), Value::String(event_kind.into()));
        ev.insert("nodeid".into(), Value::String(nodeid.clone()));
        ev.insert("duration_s".into(), json!(0.0));
        ev.insert("retry".into(), json!(0));
        if !touched.is_empty() {
            ev.insert("touched".into(), json!(touched));
        }
        if let Some(reason_text) = reason {
            ev.insert("reason".into(), Value::String(reason_text));
        }
        emitted_nodeids.push(nodeid);
        terminal_records.push(Value::Object(ev));
    }

    for (idx, excl) in report.exclusions.iter().enumerate() {
        let (excl_name, excl_reason) = parse_exclusion_entry(excl);
        if excl_name.is_empty() {
            saw_non_pass = true;
            emitted_error += 1;
            gaps.insert(format!("malformed_blood_exclusion:{idx}"));
            let nodeid = format!("blood::__malformed_exclusion_{idx}__");
            unmapped_nodeids.insert(nodeid.clone());
            let mut ev = serde_json::Map::new();
            ev.insert("event".into(), Value::String("error".into()));
            ev.insert("nodeid".into(), Value::String(nodeid.clone()));
            ev.insert("duration_s".into(), json!(0.0));
            ev.insert("retry".into(), json!(0));
            ev.insert(
                "reason".into(),
                Value::String(format!("malformed blood exclusion entry at index {idx}")),
            );
            emitted_nodeids.push(nodeid);
            terminal_records.push(Value::Object(ev));
            continue;
        }
        if emitted_names.contains(&excl_name) {
            continue;
        }
        emitted_names.insert(excl_name.clone());
        saw_non_pass = true;
        emitted_skip += 1;
        let (nodeid, resolved_file) =
            resolve_choice_nodeid(&excl_name, options, &mut unmapped_nodeids, &mut gaps);
        let touched: Vec<String> = match resolved_file {
            Some(ref file) if validate_repo_path(file).is_ok() => vec![file.clone()],
            _ => Vec::new(),
        };
        let mut ev = serde_json::Map::new();
        ev.insert("event".into(), Value::String("skip".into()));
        ev.insert("nodeid".into(), Value::String(nodeid.clone()));
        ev.insert("duration_s".into(), json!(0.0));
        ev.insert("retry".into(), json!(0));
        ev.insert("reason".into(), Value::String(excl_reason));
        if !touched.is_empty() {
            ev.insert("touched".into(), json!(touched));
        }
        emitted_nodeids.push(nodeid);
        terminal_records.push(Value::Object(ev));
    }

    for (idx, refusal) in report.refusals.iter().enumerate() {
        let rname = refusal.name.trim();
        let why = if refusal.why.trim().is_empty() {
            "blood test refusal".to_string()
        } else {
            refusal.why.trim().to_string()
        };
        if rname.is_empty() {
            saw_non_pass = true;
            emitted_error += 1;
            gaps.insert(format!("unnamed_blood_refusal:{idx}"));
            let nodeid = format!("blood::__unnamed_refusal_{idx}__");
            unmapped_nodeids.insert(nodeid.clone());
            let mut ev = serde_json::Map::new();
            ev.insert("event".into(), Value::String("error".into()));
            ev.insert("nodeid".into(), Value::String(nodeid.clone()));
            ev.insert("duration_s".into(), json!(0.0));
            ev.insert("retry".into(), json!(0));
            ev.insert("reason".into(), Value::String(why));
            emitted_nodeids.push(nodeid);
            terminal_records.push(Value::Object(ev));
            continue;
        }
        if choice_has_refusal.contains(rname) {
            continue;
        }
        choice_has_refusal.insert(rname.to_string());
        saw_non_pass = true;
        emitted_error += 1;
        let (base_nodeid, resolved_file) =
            resolve_choice_nodeid(rname, options, &mut unmapped_nodeids, &mut gaps);
        let preferred = if seen_nodeid_counts.contains_key(&base_nodeid) {
            gaps.insert(format!("unmirrored_blood_refusal:{rname}"));
            format!("{base_nodeid}#refusal")
        } else {
            base_nodeid.clone()
        };
        let dup_stem = preferred.clone();
        let nodeid = claim_unique_nodeid(
            preferred,
            &base_nodeid,
            &dup_stem,
            2,
            &mut emitted_nodeid_set,
            &mut gaps,
        );
        let touched: Vec<String> = match resolved_file {
            Some(ref file) if validate_repo_path(file).is_ok() => vec![file.clone()],
            _ => Vec::new(),
        };
        let mut ev = serde_json::Map::new();
        ev.insert("event".into(), Value::String("error".into()));
        ev.insert("nodeid".into(), Value::String(nodeid.clone()));
        ev.insert("duration_s".into(), json!(0.0));
        ev.insert("retry".into(), json!(0));
        ev.insert("reason".into(), Value::String(why));
        if !touched.is_empty() {
            ev.insert("touched".into(), json!(touched));
        }
        emitted_nodeids.push(nodeid);
        terminal_records.push(Value::Object(ev));
    }

    if report.omitted > 0 {
        saw_non_pass = true;
        emitted_error += 1;
        gaps.insert(format!("blood_choices_omitted:{}", report.omitted));
        let nodeid = "blood::__omitted__".to_string();
        unmapped_nodeids.insert(nodeid.clone());
        let mut ev = serde_json::Map::new();
        ev.insert("event".into(), Value::String("error".into()));
        ev.insert("nodeid".into(), Value::String(nodeid.clone()));
        ev.insert("duration_s".into(), json!(0.0));
        ev.insert("retry".into(), json!(0));
        ev.insert(
            "reason".into(),
            Value::String(format!(
                "blood test omitted {} choice(s) from the run",
                report.omitted
            )),
        );
        emitted_nodeids.push(nodeid);
        terminal_records.push(Value::Object(ev));
    }

    if report.failed > emitted_fail || report.refused > emitted_error {
        saw_non_pass = true;
        gaps.insert("blood_counter_mismatch".to_string());
        let nodeid = "blood::__counter_mismatch__".to_string();
        unmapped_nodeids.insert(nodeid.clone());
        let mut ev = serde_json::Map::new();
        ev.insert("event".into(), Value::String("error".into()));
        ev.insert("nodeid".into(), Value::String(nodeid.clone()));
        ev.insert("duration_s".into(), json!(0.0));
        ev.insert("retry".into(), json!(0));
        ev.insert(
            "reason".into(),
            Value::String(format!(
                "blood test counters (failed={}, refused={}) exceeded emitted fail/error events (fail={}, error={})",
                report.failed, report.refused, emitted_fail, emitted_error
            )),
        );
        emitted_nodeids.push(nodeid);
        terminal_records.push(Value::Object(ev));
    }

    if report.skipped > emitted_skip {
        saw_non_pass = true;
        gaps.insert("blood_skipped_counter_mismatch".to_string());
        let nodeid = "blood::__counter_skipped_mismatch__".to_string();
        unmapped_nodeids.insert(nodeid.clone());
        let mut ev = serde_json::Map::new();
        ev.insert("event".into(), Value::String("error".into()));
        ev.insert("nodeid".into(), Value::String(nodeid.clone()));
        ev.insert("duration_s".into(), json!(0.0));
        ev.insert("retry".into(), json!(0));
        ev.insert(
            "reason".into(),
            Value::String(format!(
                "blood test counter skipped={} exceeded emitted skip events ({})",
                report.skipped, emitted_skip
            )),
        );
        emitted_nodeids.push(nodeid);
        terminal_records.push(Value::Object(ev));
    }

    // Fail-closed invariant: if Blood reported ok=false or non-zero exit_code
    // without any failing/error/skipped event, synthesize an explicit runner
    // error event so evaluate() can never report pass.
    let nonzero_reported = report.exit_code.is_some_and(|c| c != 0);
    if (!report.ok || nonzero_reported) && !saw_non_pass {
        let nodeid = "blood::__runner_error__".to_string();
        unmapped_nodeids.insert(nodeid.clone());
        let mut ev = serde_json::Map::new();
        ev.insert("event".into(), Value::String("error".into()));
        ev.insert("nodeid".into(), Value::String(nodeid.clone()));
        ev.insert("duration_s".into(), json!(0.0));
        ev.insert("retry".into(), json!(0));
        ev.insert(
            "reason".into(),
            Value::String(format!(
                "blood test reported ok={} exit_code={:?} without failing or refused choices",
                report.ok, report.exit_code
            )),
        );
        emitted_nodeids.push(nodeid);
        terminal_records.push(Value::Object(ev));
    }

    // Record `meta` event. When `picked` is non-zero and there were no run-level
    // extra refusals/exclusions, carry `collected = report.picked` so
    // evaluate() catches any truncated choice list as `collected_mismatch`.
    let mut meta = serde_json::Map::new();
    meta.insert("event".into(), Value::String("meta".into()));
    meta.insert(
        "runner_version".into(),
        Value::String(BLOOD_RUNNER_VERSION.into()),
    );
    if let Some(fp) = &options.env_fingerprint {
        meta.insert("env_fingerprint".into(), Value::String(fp.clone()));
    }
    if report.picked > 0
        && report.exclusions.is_empty()
        && report.refusals.len() <= report.choices.len()
    {
        meta.insert("collected".into(), json!(report.picked));
    }
    lines.push(serde_json::to_string(&Value::Object(meta))?);

    for rec in start_records {
        lines.push(serde_json::to_string(&rec)?);
    }
    for rec in terminal_records {
        lines.push(serde_json::to_string(&rec)?);
    }

    let mut jsonl = lines.join("\n");
    if !jsonl.is_empty() {
        jsonl.push('\n');
    }

    let batch = parse_batch(&jsonl, "blood-runner-events.jsonl")
        .context("validating generated RFC 3.3 Blood JSONL batch")?;

    Ok(BloodConversion {
        jsonl,
        batch,
        emitted_nodeids,
        unmapped_nodeids: unmapped_nodeids.into_iter().collect(),
        gaps: gaps.into_iter().collect(),
    })
}

fn parse_exclusion_entry(value: &Value) -> (String, String) {
    match value {
        Value::String(s) => (s.trim().to_string(), "excluded by blood test".to_string()),
        Value::Object(map) => {
            let name = map
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let reason = map
                .get("why")
                .or_else(|| map.get("reason"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("excluded by blood test")
                .to_string();
            (name, reason)
        }
        _ => (String::new(), "excluded by blood test".to_string()),
    }
}

/// Reserve `preferred` in `emitted`, or the first free `{dup_stem}#dup{n}`
/// (from `first_dup`) with a gap recorded when it is already taken.
fn claim_unique_nodeid(
    preferred: String,
    base_nodeid: &str,
    dup_stem: &str,
    first_dup: usize,
    emitted: &mut BTreeSet<String>,
    gaps: &mut BTreeSet<String>,
) -> String {
    if emitted.insert(preferred.clone()) {
        return preferred;
    }
    gaps.insert(format!("duplicate_blood_choice_nodeid:{base_nodeid}"));
    let mut n = first_dup;
    loop {
        let candidate = format!("{dup_stem}#dup{n}");
        if emitted.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}

fn resolve_choice_nodeid(
    choice_name: &str,
    options: &BloodEventOptions,
    unmapped_nodeids: &mut BTreeSet<String>,
    gaps: &mut BTreeSet<String>,
) -> (String, Option<String>) {
    if let Some(files) = options.name_to_files.get(choice_name) {
        if files.len() == 1 {
            let file = files[0].clone();
            return (blood_nodeid(&file, choice_name), Some(file));
        }
        if files.len() > 1 {
            let fallback = format!("blood::{choice_name}");
            unmapped_nodeids.insert(fallback.clone());
            gaps.insert(format!(
                "ambiguous_blood_test_name:{choice_name}:{}",
                files.join(",")
            ));
            return (fallback, None);
        }
    }
    if let Some(target) = &options.single_target_file {
        let norm = normalize_path(target);
        if validate_repo_path(&norm).is_ok() && is_blood_file(&norm) {
            return (blood_nodeid(&norm, choice_name), Some(norm));
        }
    }
    let fallback = format!("blood::{choice_name}");
    unmapped_nodeids.insert(fallback.clone());
    gaps.insert(format!("unmapped_blood_test_name:{choice_name}"));
    (fallback, None)
}

/// Configuration for executing Blood tests via [`run_blood_tests`].
#[derive(Debug, Clone)]
pub struct BloodRunOptions {
    pub root: PathBuf,
    /// Path or program name of the `blood` binary (default `"blood"`).
    pub blood_bin: PathBuf,
    /// Repo-relative `.blood` target file paths to pass to `blood test`.
    pub targets: Vec<String>,
    /// Selected verify nodeids (e.g. `src/math_tests.blood::probe.math_tests.adds`).
    /// Target files and exact `-k` names are derived from these when present.
    pub nodeids: Vec<String>,
    /// Optional explicit plan to evaluate against. When `None`, a plan is
    /// derived from `nodeids` (or from the executed nodeids if `nodeids` is empty).
    pub plan: Option<Plan>,
    pub engine: BloodEngine,
    pub timeout_s: u64,
    /// Optional explicit Clang binary path forwarded as `BLOOD_CC`.
    pub blood_cc: Option<PathBuf>,
    pub env_spec: EnvSpec,
    pub caller_env: BTreeMap<String, String>,
    /// Optional destination path to write the emitted RFC 3.3 JSONL stream.
    pub events_out: Option<PathBuf>,
}

impl BloodRunOptions {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            blood_bin: PathBuf::from("blood"),
            targets: Vec::new(),
            nodeids: Vec::new(),
            plan: None,
            engine: BloodEngine::Auto,
            timeout_s: DEFAULT_COMMAND_TIMEOUT_SECS,
            blood_cc: None,
            env_spec: EnvSpec::default(),
            caller_env: process_env(),
            events_out: None,
        }
    }
}

/// Report returned by [`run_blood_tests`].
#[derive(Debug, Clone, Serialize)]
pub struct BloodRunReport {
    pub schema: String,
    pub status: CommandStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub argv: Vec<String>,
    pub env_fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blood_report: Option<BloodReportSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub events_out: Option<String>,
    pub event_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<EventsSummary>,
    pub verdict: Verdict,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dynamic_edges: Vec<Edge>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmapped_nodeids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gaps: Vec<String>,
    pub stdout_truncated: bool,
    pub stderr: String,
    pub stderr_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Validate targets/nodeids and construct the explicit `blood` argv (no shell).
pub fn build_blood_argv(options: &BloodRunOptions, db_dir: &Path) -> Result<Vec<String>> {
    let bin = options.blood_bin.to_string_lossy().trim().to_string();
    if bin.is_empty() {
        bail!("blood_bin must not be empty");
    }
    if bin.contains('\0') {
        bail!("blood_bin contains a NUL byte");
    }
    if options.timeout_s == 0 {
        bail!("timeout_s must be positive");
    }

    let mut target_files = BTreeSet::new();
    let mut exact_names = BTreeSet::new();
    let mut has_file_level_nodeid = false;

    for raw in &options.targets {
        let validated = validate_blood_target(raw)?;
        target_files.insert(validated);
        // Explicit file targets request all tests in that file, so never narrow
        // the invocation with `-k <name> --exact` from companion `--nodeid` flags.
        has_file_level_nodeid = true;
    }

    for raw in &options.nodeids {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains('\0') || trimmed.chars().any(char::is_control) {
            bail!("nodeid contains a control character: {trimmed:?}");
        }
        let (file_part, test_name) = split_blood_nodeid(trimmed);
        if file_part == "blood" && test_name.is_none() {
            bail!("blood nodeid \"blood\" without a test name is invalid");
        }
        if file_part != "blood" && !file_part.is_empty() {
            let validated = validate_blood_target(&file_part)?;
            target_files.insert(validated);
        }
        match test_name {
            Some(name) => {
                if name.starts_with('-') {
                    bail!("blood test name must not start with '-': {name:?}");
                }
                exact_names.insert(name);
            }
            None => {
                has_file_level_nodeid = true;
            }
        }
    }

    let mut argv = vec![
        bin,
        "--db".to_string(),
        db_dir.to_string_lossy().to_string(),
        "test".to_string(),
    ];

    for target in target_files {
        argv.push(target);
    }

    // Only apply `-k <name> --exact` when every selected nodeid names an
    // individual test; if any file-level nodeid is present, run all tests in
    // the targeted file(s) so nothing is silently narrowed away.
    if !exact_names.is_empty() && !has_file_level_nodeid {
        for name in exact_names {
            argv.push("-k".to_string());
            argv.push(name);
        }
        argv.push("--exact".to_string());
    }

    if let Some(engine_flag) = options.engine.as_flag() {
        argv.push("--engine".to_string());
        argv.push(engine_flag.to_string());
    }

    argv.push("--json".to_string());
    Ok(argv)
}

fn validate_blood_target(raw: &str) -> Result<String> {
    if raw.contains('\0') {
        bail!("blood target contains a NUL byte");
    }
    let trimmed = raw.trim();
    if trimmed.starts_with('-') {
        bail!("blood target must not start with '-': {raw:?}");
    }
    let validated =
        validate_repo_path(trimmed).with_context(|| format!("invalid blood target {raw:?}"))?;
    if !is_blood_file(&validated) {
        bail!("blood target must be a .blood file, got {raw:?}");
    }
    Ok(validated)
}

/// Execute Blood tests with scrubbed env, disposable `--db` and `HOME`,
/// explicit argv (never a shell), timeout, and fail-closed RFC 3.3 evaluation.
pub fn run_blood_tests(options: &BloodRunOptions) -> Result<BloodRunReport> {
    let canonical_root = fs::canonicalize(&options.root)
        .with_context(|| format!("resolving root {}", options.root.display()))?;

    // Validate every option BEFORE touching `--events-out` or taking the
    // empty-plan shortcut so invalid input is never masked.
    let scratch = TempDir::new().context("creating scratch directory for blood runner")?;
    let db_dir = scratch.path().join("blood-db");
    let mut argv = build_blood_argv(options, &db_dir)?;
    let blood_cc = match &options.blood_cc {
        Some(cc) => Some(resolve_blood_tool_path(cc, "blood_cc")?),
        None => None,
    };
    let blood_bin = resolve_blood_tool_path(&options.blood_bin, "blood_bin")?;
    argv[0] = blood_bin.to_string_lossy().to_string();
    let target_files = collect_blood_target_files(options)?;
    for rel in &target_files {
        ensure_blood_target_within_root(&canonical_root, rel)?;
    }
    let timeout = Duration::from_secs(options.timeout_s);
    Instant::now()
        .checked_add(timeout)
        .with_context(|| format!("timeout_s {} is too large", options.timeout_s))?;

    let discovery = discover_blood_tests(&canonical_root)?;

    // Clear any stale events file before running so a failed/timed-out rerun
    // can never leave a prior passing JSONL stream behind at `--events-out`.
    if let Some(out_path) = &options.events_out {
        remove_stale_events_file(out_path)?;
    }

    // Fail closed without spawning an unfiltered `blood test` run when an
    // explicit plan selected zero Blood tests and no explicit target/nodeid
    // override was provided.
    if let Some(plan) = &options.plan {
        if plan.selected.is_empty() && options.targets.is_empty() && options.nodeids.is_empty() {
            let mut verdict = evaluate(plan, &Batch::default());
            verdict
                .reasons
                .push("empty_blood_plan_not_executed".to_string());
            verdict.reasons.sort();
            verdict.reasons.dedup();
            return Ok(BloodRunReport {
                status: CommandStatus::EventsMissing,
                argv: Vec::new(),
                error: Some(
                    "empty Blood plan selected no tests; blood was not invoked".to_string(),
                ),
                ..base_run_report(Vec::new(), String::new(), verdict, discovery.gaps)
            });
        }
    }

    // Build scrubbed environment with disposable scratch dir as HOME/TMPDIR.
    let mut env_spec = options.env_spec.clone();
    env_spec.scratch_dir = Some(scratch.path().to_path_buf());
    if let Some(bin_dir) = blood_bin.parent().filter(|p| !p.as_os_str().is_empty()) {
        if env_spec.path_entries.is_empty() {
            env_spec.path_entries = crate::hermetic::default_path_entries(&options.caller_env);
        }
        let dir_buf = bin_dir.to_path_buf();
        if !env_spec.path_entries.iter().any(|p| p == &dir_buf) {
            env_spec.path_entries.push(dir_buf);
        }
    }
    let scrubbed: ScrubbedEnv = build_scrubbed_env(&env_spec, &options.caller_env);
    let env_fingerprint = scrubbed.digest.clone();
    let mut child_env = scrubbed.vars.clone();
    child_env.insert("BLOOD_NO_VERDICT_CACHE".to_string(), "1".to_string());
    let timeout_ms = options.timeout_s.saturating_mul(1000);
    child_env.insert("BLOOD_TEST_TIMEOUT_MS".to_string(), timeout_ms.to_string());
    if let Some(cc) = &blood_cc {
        child_env.insert("BLOOD_CC".to_string(), cc.to_string_lossy().to_string());
    }

    let mut command = Command::new(&argv[0]);
    command
        .args(&argv[1..])
        .current_dir(&canonical_root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .envs(&child_env);

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }

    let selected_for_failure = FailureSelection {
        plan: &options.plan,
        targets: &options.targets,
        nodeids: &options.nodeids,
    };

    let started = Instant::now();
    let deadline = started
        .checked_add(timeout)
        .with_context(|| format!("timeout_s {} is too large", options.timeout_s))?;
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(err) => {
            let msg = if err.kind() == std::io::ErrorKind::NotFound {
                format!(
                    "blood binary {:?} not found on PATH or at configured path; install Blood v0.0.19 or pass --blood-bin PATH",
                    options.blood_bin
                )
            } else {
                format!("spawning blood binary {:?}: {err}", options.blood_bin)
            };
            let verdict = fail_closed_verdict(&selected_for_failure, &msg);
            return Ok(BloodRunReport {
                status: CommandStatus::SpawnError,
                duration_ms: elapsed_ms(started),
                error: Some(msg),
                ..base_run_report(argv, env_fingerprint, verdict, discovery.gaps)
            });
        }
    };

    let pid = child.id();
    let signals = SignalGuard::install();
    let stdout_reader = child
        .stdout
        .take()
        .map(|pipe| spawn_bounded_reader(pipe, MAX_BLOOD_STDOUT_BYTES));
    let stderr_reader = child
        .stderr
        .take()
        .map(|pipe| spawn_bounded_reader(pipe, MAX_CAPTURE_BYTES));

    let mut timed_out = false;
    let mut status: Option<ExitStatus> = None;
    let mut wait_error: Option<String> = None;
    let mut child_reaped = false;
    loop {
        if let Some(signum) = signals.received() {
            kill_process_group(pid);
            let _ = child.kill();
            let _ = child.wait();
            signals.reraise(signum);
        }
        // On Linux, detect exit without reaping so the child's PID (and
        // process group id) stays reserved while descendants may still hold
        // the output pipes open.
        #[cfg(target_os = "linux")]
        let poll = child_has_exited_without_reaping(pid);
        #[cfg(not(target_os = "linux"))]
        let poll = match child.try_wait() {
            Ok(Some(exited)) => {
                status = Some(exited);
                child_reaped = true;
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(err) => Err(err),
        };
        match poll {
            Ok(true) => break,
            Ok(false) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    kill_process_group(pid);
                    let _ = child.kill();
                    #[cfg(not(target_os = "linux"))]
                    {
                        match child.wait() {
                            Ok(exited) => status = Some(exited),
                            Err(err) => wait_error = Some(err.to_string()),
                        }
                        child_reaped = true;
                    }
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => {
                wait_error = Some(format!("waiting for blood process: {err}"));
                if !child_reaped {
                    kill_process_group(pid);
                }
                let _ = child.kill();
                if let Ok(exited) = child.wait() {
                    status = Some(exited);
                }
                child_reaped = true;
                break;
            }
        }
    }

    // One shared grace deadline for both pipes; a descendant that keeps a
    // pipe open past it has its process group killed and the run fails closed.
    let grace_deadline = Instant::now() + OUTPUT_PIPE_GRACE;
    let can_kill_group = !child_reaped;
    let (stdout_buf, stdout_truncated, stdout_err) =
        collect_bounded_reader(stdout_reader, grace_deadline, pid, can_kill_group);
    let (stderr_buf, stderr_truncated, stderr_err) =
        collect_bounded_reader(stderr_reader, grace_deadline, pid, can_kill_group);
    #[cfg(target_os = "linux")]
    if !child_reaped {
        match child.wait() {
            Ok(exited) => status = Some(exited),
            Err(err) => {
                if wait_error.is_none() {
                    wait_error = Some(format!("waiting for blood process: {err}"));
                }
            }
        }
    }
    if let Some(signum) = signals.received() {
        kill_process_group(pid);
        signals.reraise(signum);
    }
    drop(signals);

    let duration_ms = elapsed_ms(started);
    let (exit_code, signal) = exit_code_and_signal(status.as_ref());
    let stdout_text = String::from_utf8_lossy(&stdout_buf).to_string();
    let stderr_text = sanitize_text(&String::from_utf8_lossy(&stderr_buf), stderr_truncated);

    let failed_base = |verdict: Verdict| BloodRunReport {
        exit_code,
        signal,
        duration_ms,
        stdout_truncated,
        stderr: stderr_text.clone(),
        stderr_truncated,
        ..base_run_report(
            argv.clone(),
            env_fingerprint.clone(),
            verdict,
            discovery.gaps.clone(),
        )
    };

    if timed_out {
        let msg = format!("blood test timed out after {}s", options.timeout_s);
        let verdict = fail_closed_verdict(&selected_for_failure, &msg);
        return Ok(BloodRunReport {
            status: CommandStatus::TimedOut,
            timed_out: true,
            error: Some(msg),
            ..failed_base(verdict)
        });
    }

    if let Some(io_err) = wait_error.or(stdout_err).or(stderr_err) {
        let msg = sanitize_text(&io_err, false);
        let verdict = fail_closed_verdict(&selected_for_failure, &msg);
        return Ok(BloodRunReport {
            status: CommandStatus::Failed,
            error: Some(msg),
            ..failed_base(verdict)
        });
    }

    if stdout_truncated {
        let msg = format!(
            "blood test --json stdout exceeded {MAX_BLOOD_STDOUT_BYTES} bytes and was truncated"
        );
        let verdict = fail_closed_verdict(&selected_for_failure, &msg);
        return Ok(BloodRunReport {
            status: CommandStatus::EventsInvalid,
            error: Some(msg),
            ..failed_base(verdict)
        });
    }

    let parsed = match parse_blood_test_json(&stdout_text, "blood test --json") {
        Ok(report) => report,
        Err(err) => {
            let msg = sanitize_text(&format!("{err:#}"), false);
            let verdict = fail_closed_verdict(&selected_for_failure, &msg);
            return Ok(BloodRunReport {
                status: CommandStatus::EventsInvalid,
                error: Some(msg),
                ..failed_base(verdict)
            });
        }
    };

    let single_target_file = if target_files.len() == 1 {
        target_files.iter().next().cloned()
    } else {
        None
    };

    let known_nodeids = discovery.known_nodeids.clone();
    let conversion = blood_report_to_jsonl(
        &parsed,
        &BloodEventOptions {
            name_to_files: discovery.name_to_files.clone(),
            single_target_file,
            env_fingerprint: Some(env_fingerprint.clone()),
        },
    )?;

    if let Some(out_path) = &options.events_out {
        write_blood_events_atomic(out_path, &conversion.jsonl)?;
    }

    let eval_plan = build_eval_plan(
        &options.plan,
        &options.targets,
        &options.nodeids,
        &conversion.emitted_nodeids,
        &known_nodeids,
    );
    let mut verdict = evaluate(&eval_plan, &conversion.batch);
    let summary = conversion.batch.summarize();
    let dynamic_edges = conversion.batch.dynamic_edges();

    // Fail-closed: a non-zero process exit code can never produce a Pass verdict.
    let process_ok = status.is_some_and(|s| s.success());
    let mut error = None;
    if !process_ok && verdict.verdict == VerdictKind::Pass {
        verdict.verdict = VerdictKind::Fail;
        let reason = format!(
            "blood_process_nonzero_exit:{}",
            exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".to_string())
        );
        verdict.reasons.push(reason.clone());
        verdict.reasons.sort();
        verdict.reasons.dedup();
        error = Some(reason);
    }
    if parsed.listing && verdict.verdict == VerdictKind::Pass {
        verdict.verdict = VerdictKind::Indeterminate;
        verdict.reasons.push("blood_listing_only_run".to_string());
        verdict.reasons.sort();
        verdict.reasons.dedup();
    }

    let cmd_status = if process_ok && verdict.verdict == VerdictKind::Pass {
        CommandStatus::Passed
    } else {
        CommandStatus::Failed
    };

    let mut all_gaps = discovery.gaps.clone();
    all_gaps.extend(conversion.gaps);
    all_gaps.sort();
    all_gaps.dedup();

    Ok(BloodRunReport {
        status: cmd_status,
        blood_report: Some(BloodReportSummary::from(&parsed)),
        events_out: options
            .events_out
            .as_ref()
            .map(|p| p.to_string_lossy().to_string()),
        event_count: conversion.batch.events.len(),
        summary: Some(summary),
        dynamic_edges,
        unmapped_nodeids: conversion.unmapped_nodeids,
        gaps: all_gaps,
        stdout_truncated: false,
        error,
        ..failed_base(verdict)
    })
}

fn base_run_report(
    argv: Vec<String>,
    env_fingerprint: String,
    verdict: Verdict,
    gaps: Vec<String>,
) -> BloodRunReport {
    BloodRunReport {
        schema: BLOOD_RUN_SCHEMA.to_string(),
        status: CommandStatus::Failed,
        exit_code: None,
        signal: None,
        timed_out: false,
        duration_ms: 0,
        argv,
        env_fingerprint,
        blood_report: None,
        events_out: None,
        event_count: 0,
        summary: None,
        verdict,
        dynamic_edges: Vec::new(),
        unmapped_nodeids: Vec::new(),
        gaps,
        stdout_truncated: false,
        stderr: String::new(),
        stderr_truncated: false,
        error: None,
    }
}

/// Resolve a tool path from the caller's cwd: bare names (`blood`) stay
/// PATH-resolved; relative paths with a separator become absolute against the
/// current directory so `current_dir(root)` cannot reinterpret them.
fn resolve_blood_tool_path(path: &Path, label: &str) -> Result<PathBuf> {
    let text = path.to_string_lossy();
    if text.trim().is_empty() {
        bail!("{label} must not be empty");
    }
    if text.contains('\0') {
        bail!("{label} contains a NUL byte");
    }
    if path.is_absolute() || path.components().count() <= 1 {
        return Ok(path.to_path_buf());
    }
    let cwd = std::env::current_dir().context("resolving current directory")?;
    Ok(cwd.join(path))
}

/// Union of validated repo-relative `.blood` files named by `--target` and
/// `--nodeid` (file parts only).
fn collect_blood_target_files(options: &BloodRunOptions) -> Result<BTreeSet<String>> {
    let mut files = BTreeSet::new();
    for raw in &options.targets {
        files.insert(validate_blood_target(raw)?);
    }
    for raw in &options.nodeids {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (file_part, _) = split_blood_nodeid(trimmed);
        if file_part != "blood" && !file_part.is_empty() {
            files.insert(validate_blood_target(&file_part)?);
        }
    }
    Ok(files)
}

/// Reject targets that resolve through a symlink or outside `root`.
fn ensure_blood_target_within_root(root: &Path, rel: &str) -> Result<()> {
    let mut current = root.to_path_buf();
    for segment in rel.split('/') {
        current.push(segment);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                bail!("blood target {rel:?} traverses a symlink; symlinked targets are refused");
            }
            Ok(_) => {}
            Err(_) => return Ok(()),
        }
    }
    let canonical =
        fs::canonicalize(&current).with_context(|| format!("resolving blood target {rel:?}"))?;
    if !canonical.starts_with(root) {
        bail!("blood target {rel:?} resolves outside the repository root");
    }
    Ok(())
}

fn remove_stale_events_file(out_path: &Path) -> Result<()> {
    match fs::remove_file(out_path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => {
            Err(err).with_context(|| format!("clearing stale events file {}", out_path.display()))
        }
    }
}

/// Atomically write RFC 3.3 JSONL to `out_path` via a sibling temp file and
/// rename, so interrupted writes never leave a truncated events file.
pub fn write_blood_events_atomic(out_path: &Path, jsonl: &str) -> Result<()> {
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    fs::create_dir_all(&parent).with_context(|| format!("creating {}", parent.display()))?;
    let mut tmp = NamedTempFile::new_in(&parent)
        .with_context(|| format!("creating temp file in {}", parent.display()))?;
    tmp.write_all(jsonl.as_bytes())
        .with_context(|| format!("writing temp events for {}", out_path.display()))?;
    tmp.as_file()
        .sync_all()
        .with_context(|| format!("syncing temp events for {}", out_path.display()))?;
    tmp.persist(out_path)
        .map_err(|e| e.error)
        .with_context(|| format!("writing {}", out_path.display()))?;
    Ok(())
}

/// Clear a stale `--events-out` file (used when `blood parse` fails).
pub fn clear_blood_events_out(out_path: &Path) -> Result<()> {
    remove_stale_events_file(out_path)
}

/// Store a [`BloodRunReport`] in the SQLite receipt index as `blood_<verdict>`.
pub fn store_blood_receipt(
    db: &Path,
    id: &str,
    head: &str,
    created_at_unix: i64,
    report: &BloodRunReport,
) -> Result<()> {
    let index = ReceiptIndex::open(db)?;
    let status = format!("blood_{}", report.verdict.verdict.label());
    let payload_json = serde_json::to_string(report)?;
    index.put(&Receipt {
        id: id.to_string(),
        head_sha: head.to_string(),
        status,
        created_at_unix,
        payload_json,
    })?;
    Ok(())
}

struct FailureSelection<'a> {
    plan: &'a Option<Plan>,
    targets: &'a [String],
    nodeids: &'a [String],
}

fn expand_file_level_selection(
    nodeid: &str,
    emitted: &[String],
    known_nodeids: &[String],
) -> Vec<String> {
    let (file_part, test_name) = split_blood_nodeid(nodeid);
    if test_name.is_some() {
        return vec![nodeid.to_string()];
    }
    let mut matched = BTreeSet::new();
    for candidate in known_nodeids.iter().chain(emitted.iter()) {
        let (cand_file, cand_test) = split_blood_nodeid(candidate);
        if cand_file == file_part && cand_test.is_some() {
            matched.insert(candidate.clone());
        }
    }
    if matched.is_empty() {
        vec![file_part]
    } else {
        matched.into_iter().collect()
    }
}

fn build_eval_plan(
    explicit: &Option<Plan>,
    requested_targets: &[String],
    requested_nodeids: &[String],
    emitted: &[String],
    known_nodeids: &[String],
) -> Plan {
    if let Some(plan) = explicit {
        let mut expanded_selected = Vec::new();
        let mut seen = BTreeSet::new();
        for sel in &plan.selected {
            for id in expand_file_level_selection(&sel.nodeid, emitted, known_nodeids) {
                if seen.insert(id.clone()) {
                    expanded_selected.push(Selection {
                        nodeid: id,
                        sources: sel.sources.clone(),
                        matched_files: sel.matched_files.clone(),
                    });
                }
            }
        }
        return Plan {
            changed_files: plan.changed_files.clone(),
            selected: expanded_selected,
            source_counts: plan.source_counts.clone(),
            gaps: plan.gaps.clone(),
        };
    }

    let mut raw_ids: Vec<String> = requested_nodeids
        .iter()
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .collect();
    for target in requested_targets {
        let norm = normalize_path(target);
        if !norm.is_empty() {
            raw_ids.push(norm);
        }
    }

    let ids: BTreeSet<String> = if !raw_ids.is_empty() {
        raw_ids
            .iter()
            .flat_map(|id| expand_file_level_selection(id, emitted, known_nodeids))
            .collect()
    } else {
        emitted.iter().cloned().collect()
    };
    let selected: Vec<Selection> = ids
        .into_iter()
        .map(|nodeid| Selection {
            nodeid,
            sources: vec![SelectionSource::Static],
            matched_files: Vec::new(),
        })
        .collect();
    Plan {
        changed_files: Vec::new(),
        selected,
        source_counts: BTreeMap::new(),
        gaps: Vec::new(),
    }
}

fn fail_closed_verdict(selection: &FailureSelection<'_>, reason: &str) -> Verdict {
    let selected: Vec<String> = if let Some(plan) = selection.plan {
        plan.selected.iter().map(|s| s.nodeid.clone()).collect()
    } else {
        let mut ids = BTreeSet::new();
        for n in selection.nodeids {
            let trimmed = n.trim();
            if !trimmed.is_empty() {
                ids.insert(trimmed.to_string());
            }
        }
        for t in selection.targets {
            let norm = normalize_path(t);
            if !norm.is_empty() {
                ids.insert(norm);
            }
        }
        ids.into_iter().collect()
    };
    Verdict {
        verdict: VerdictKind::Fail,
        selected_count: selected.len(),
        passed_nodeids: Vec::new(),
        failed_nodeids: Vec::new(),
        error_nodeids: Vec::new(),
        skipped_nodeids: Vec::new(),
        missing_nodeids: selected,
        unexpected_nodeids: Vec::new(),
        unexpected_failed_nodeids: Vec::new(),
        recovered_on_retry_nodeids: Vec::new(),
        conflicted_nodeids: Vec::new(),
        reasons: vec![format!("runner_error:{reason}")],
    }
}

type BoundedReaderHandle = (
    mpsc::Receiver<std::io::Result<(Vec<u8>, bool)>>,
    thread::JoinHandle<()>,
);

fn spawn_bounded_reader<R: Read + Send + 'static>(
    mut reader: R,
    max_bytes: usize,
) -> BoundedReaderHandle {
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let mut out = Vec::new();
        let mut truncated = false;
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => {
                    let _ = tx.send(Ok((out, truncated)));
                    break;
                }
                Ok(n) => {
                    if out.len() < max_bytes {
                        let room = max_bytes - out.len();
                        let take = n.min(room);
                        out.extend_from_slice(&buf[..take]);
                        if take < n {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                }
                Err(err) => {
                    let _ = tx.send(Err(err));
                    break;
                }
            }
        }
    });
    (rx, handle)
}

fn collect_bounded_reader(
    handle: Option<BoundedReaderHandle>,
    grace_deadline: Instant,
    pid: u32,
    can_kill_group: bool,
) -> (Vec<u8>, bool, Option<String>) {
    let Some((rx, join)) = handle else {
        return (Vec::new(), false, None);
    };
    let remaining = grace_deadline.saturating_duration_since(Instant::now());
    match rx.recv_timeout(remaining) {
        Ok(Ok((bytes, truncated))) => {
            let _ = join.join();
            (bytes, truncated, None)
        }
        Ok(Err(err)) => {
            let _ = join.join();
            (
                Vec::new(),
                false,
                Some(format!("reading blood output: {err}")),
            )
        }
        Err(_) => {
            if can_kill_group {
                kill_process_group(pid);
            }
            if let Ok(Ok((bytes, truncated))) = rx.recv_timeout(Duration::from_millis(500)) {
                let _ = join.join();
                return (
                    bytes,
                    truncated,
                    Some("blood output pipe did not close; terminated process group".to_string()),
                );
            }
            (
                Vec::new(),
                false,
                Some("blood output pipe did not close".to_string()),
            )
        }
    }
}

fn exit_code_and_signal(status: Option<&ExitStatus>) -> (Option<i32>, Option<i32>) {
    let Some(status) = status else {
        return (None, None);
    };
    let code = status.code();
    #[cfg(unix)]
    let signal = {
        use std::os::unix::process::ExitStatusExt;
        if code.is_none() {
            status.signal()
        } else {
            None
        }
    };
    #[cfg(not(unix))]
    let signal = None;
    (code, signal)
}

fn elapsed_ms(started: Instant) -> u64 {
    let millis = started.elapsed().as_millis();
    u64::try_from(millis).unwrap_or(u64::MAX)
}

/// How `work_run` / `brigade work verify run` handles `verify/blood-policy.json`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BloodPolicyMode {
    /// Run the optional Blood runner if and only if the repository declares an
    /// enabled `verify/blood-policy.json` (default).
    #[default]
    Auto,
    /// Require an enabled `verify/blood-policy.json` declaration and execute
    /// Blood; fail closed if missing, invalid, or disabled.
    Require,
    /// Skip Blood policy evaluation for this invocation (used by inner
    /// per-command calls when an outer runner invokes Blood once per receipt).
    Off,
}

/// Parsed opt-in Blood verify-policy declaration (`verify/blood-policy.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BloodPolicy {
    pub schema: String,
    pub enabled: bool,
    pub blood_bin: PathBuf,
    pub engine: BloodEngine,
    pub timeout_s: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blood_cc: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ownership: Vec<OwnershipRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_source: Option<String>,
}

/// Optional Blood TIA plan attached to `brigade.verify_required.v1` when a
/// repository declares an enabled `verify/blood-policy.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BloodRequiredPlan {
    pub schema: String,
    pub policy_path: String,
    pub policy_sha256: String,
    pub engine: BloodEngine,
    pub selected_nodeids: Vec<String>,
    pub selected_files: Vec<String>,
    pub discovered_test_files: Vec<String>,
    pub run_argv: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gaps: Vec<String>,
}

fn validate_policy_program_string(label: &str, raw: &str) -> Result<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("{BLOOD_POLICY_PATH}: {label} must be a non-empty string");
    }
    if trimmed.starts_with('-') {
        bail!("{BLOOD_POLICY_PATH}: {label} cannot start with '-'");
    }
    if trimmed.chars().any(|ch| {
        ch == '`' || matches!(ch, '\n' | '\r' | '\u{2028}' | '\u{2029}') || ch.is_control()
    }) {
        bail!(
            "{BLOOD_POLICY_PATH}: {label} cannot contain backticks, line breaks, or control characters"
        );
    }
    let candidate = PathBuf::from(trimmed);
    if !candidate.is_absolute()
        && (trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains(':')
            || trimmed == "."
            || trimmed == "..")
    {
        bail!(
            "{BLOOD_POLICY_PATH}: {label} must be a bare executable name or an absolute path (repository-relative and drive-relative paths are rejected)"
        );
    }
    Ok(candidate)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BloodPolicyOwnershipRule {
    prefix: String,
    #[serde(default)]
    nodeids: Vec<String>,
    #[serde(default)]
    nodeid_prefixes: Vec<String>,
}

fn validate_policy_repo_prefix(label: &str, raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("{BLOOD_POLICY_PATH}: {label} must be a non-empty string");
    }
    if trimmed.chars().any(|ch| ch.is_control()) {
        bail!("{BLOOD_POLICY_PATH}: {label} cannot contain control characters");
    }
    if trimmed.starts_with('/') || trimmed.contains('\\') || trimmed.contains(':') {
        bail!("{BLOOD_POLICY_PATH}: {label} must be a repo-relative POSIX path prefix");
    }
    for segment in trimmed.split('/') {
        if segment == ".." {
            bail!("{BLOOD_POLICY_PATH}: {label} cannot traverse above repository root");
        }
    }
    Ok(trimmed.to_string())
}

fn parse_policy_ownership_rules(raw: &Value) -> Result<Vec<OwnershipRule>> {
    let parsed: Vec<BloodPolicyOwnershipRule> = serde_json::from_value(raw.clone())
        .with_context(|| format!("{BLOOD_POLICY_PATH}: invalid ownership rules"))?;
    let mut rules = Vec::with_capacity(parsed.len());
    for (idx, rule) in parsed.into_iter().enumerate() {
        let prefix =
            validate_policy_repo_prefix(&format!("ownership[{idx}].prefix"), &rule.prefix)?;
        if rule.nodeids.is_empty() && rule.nodeid_prefixes.is_empty() {
            bail!(
                "{BLOOD_POLICY_PATH}: ownership[{idx}] must declare at least one entry in nodeids or nodeid_prefixes"
            );
        }
        let mut nodeids = Vec::with_capacity(rule.nodeids.len());
        for (nidx, raw_nodeid) in rule.nodeids.iter().enumerate() {
            let trimmed = raw_nodeid.trim();
            if trimmed.is_empty() || trimmed.chars().any(|ch| ch.is_control()) {
                bail!(
                    "{BLOOD_POLICY_PATH}: ownership[{idx}].nodeids[{nidx}] must be a non-empty string without control characters"
                );
            }
            let (raw_file_part, rest) = match trimmed.split_once("::") {
                Some((file, name)) => (file, Some(name)),
                None => (trimmed, None),
            };
            if let Some(name) = rest {
                if name.trim().is_empty() {
                    bail!(
                        "{BLOOD_POLICY_PATH}: ownership[{idx}].nodeids[{nidx}] cannot have an empty test name after '::'"
                    );
                }
            }
            validate_policy_repo_prefix(
                &format!("ownership[{idx}].nodeids[{nidx}]"),
                raw_file_part,
            )?;
            validate_blood_target(raw_file_part).with_context(|| {
                format!("{BLOOD_POLICY_PATH}: invalid ownership[{idx}].nodeids[{nidx}]")
            })?;
            nodeids.push(trimmed.to_string());
        }
        let mut nodeid_prefixes = Vec::with_capacity(rule.nodeid_prefixes.len());
        for (pidx, raw_pref) in rule.nodeid_prefixes.iter().enumerate() {
            let trimmed = raw_pref.trim();
            if trimmed.is_empty() || trimmed.chars().any(|ch| ch.is_control()) {
                bail!(
                    "{BLOOD_POLICY_PATH}: ownership[{idx}].nodeid_prefixes[{pidx}] must be a non-empty string without control characters"
                );
            }
            let (raw_file_part, rest) = match trimmed.split_once("::") {
                Some((file, rest)) => (file, Some(rest)),
                None => (trimmed, None),
            };
            validate_policy_repo_prefix(
                &format!("ownership[{idx}].nodeid_prefixes[{pidx}]"),
                raw_file_part,
            )?;
            if !is_blood_nodeid_prefix(trimmed) {
                bail!(
                    "{BLOOD_POLICY_PATH}: ownership[{idx}].nodeid_prefixes[{pidx}] must target Blood paths or tests"
                );
            }
            if let Some(suffix) = rest {
                if !suffix.is_empty() {
                    bail!(
                        "{BLOOD_POLICY_PATH}: ownership[{idx}].nodeid_prefixes[{pidx}] cannot include a partial test name after '::' (use 'file.blood::' for all tests in a file or declare exact names in nodeids)"
                    );
                }
                validate_blood_target(raw_file_part).with_context(|| {
                    format!("{BLOOD_POLICY_PATH}: invalid ownership[{idx}].nodeid_prefixes[{pidx}]")
                })?;
            } else if raw_file_part.to_ascii_lowercase().ends_with(".blood") {
                validate_blood_target(raw_file_part).with_context(|| {
                    format!("{BLOOD_POLICY_PATH}: invalid ownership[{idx}].nodeid_prefixes[{pidx}]")
                })?;
            }
            nodeid_prefixes.push(trimmed.to_string());
        }
        rules.push(OwnershipRule {
            prefix,
            nodeids,
            nodeid_prefixes,
        });
    }
    Ok(rules)
}

/// Strictly parse a `verify/blood-policy.json` declaration (`brigade.verify_blood_policy.v1`).
///
/// Fail-closed: rejects oversized payloads, malformed JSON, unsupported schema,
/// unknown keys, invalid engine values, non-positive timeouts, control
/// characters, and non-Blood or escaping target paths.
pub fn parse_blood_policy(raw: &[u8], commit: Option<&str>) -> Result<BloodPolicy> {
    if raw.len() > MAX_BLOOD_POLICY_BYTES {
        bail!("{BLOOD_POLICY_PATH} exceeds the size limit ({MAX_BLOOD_POLICY_BYTES} bytes)");
    }
    let value: Value = serde_json::from_slice(raw)
        .with_context(|| format!("{BLOOD_POLICY_PATH} must be valid UTF-8 JSON"))?;
    let Some(map) = value.as_object() else {
        bail!("{BLOOD_POLICY_PATH} must be a JSON object");
    };
    const ALLOWED_KEYS: [&str; 8] = [
        "schema",
        "enabled",
        "blood_bin",
        "engine",
        "timeout_s",
        "blood_cc",
        "targets",
        "ownership",
    ];
    for key in map.keys() {
        if !ALLOWED_KEYS.contains(&key.as_str()) {
            bail!("{BLOOD_POLICY_PATH} has unsupported key {key:?}");
        }
    }
    if map.get("schema").and_then(Value::as_str) != Some(BLOOD_POLICY_SCHEMA) {
        bail!("{BLOOD_POLICY_PATH}: expected schema {BLOOD_POLICY_SCHEMA}");
    }
    let enabled = map
        .get("enabled")
        .and_then(Value::as_bool)
        .with_context(|| format!("{BLOOD_POLICY_PATH}: enabled must be a boolean"))?;
    let blood_bin = match map.get("blood_bin") {
        None | Some(Value::Null) => PathBuf::from("blood"),
        Some(Value::String(s)) => validate_policy_program_string("blood_bin", s)?,
        Some(_) => bail!("{BLOOD_POLICY_PATH}: blood_bin must be a string"),
    };
    let engine = match map.get("engine") {
        None | Some(Value::Null) => BloodEngine::Auto,
        Some(Value::String(s)) => match s.as_str() {
            "auto" => BloodEngine::Auto,
            "vm" => BloodEngine::Vm,
            "native" => BloodEngine::Native,
            other => {
                bail!("{BLOOD_POLICY_PATH}: unsupported engine {other:?} (expected auto|vm|native)")
            }
        },
        Some(_) => bail!("{BLOOD_POLICY_PATH}: engine must be auto, vm, or native"),
    };
    let timeout_s = match map.get("timeout_s") {
        None | Some(Value::Null) => DEFAULT_COMMAND_TIMEOUT_SECS,
        Some(v) => {
            let secs = v.as_u64().with_context(|| {
                format!("{BLOOD_POLICY_PATH}: timeout_s must be a positive integer")
            })?;
            if secs == 0 {
                bail!("{BLOOD_POLICY_PATH}: timeout_s must be positive");
            }
            secs
        }
    };
    let blood_cc = match map.get("blood_cc") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(validate_policy_program_string("blood_cc", s)?),
        Some(_) => bail!("{BLOOD_POLICY_PATH}: blood_cc must be a string or null"),
    };
    let mut targets_set = BTreeSet::new();
    match map.get("targets") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            for item in items {
                let raw_target = item.as_str().with_context(|| {
                    format!("{BLOOD_POLICY_PATH}: targets must be an array of .blood file paths")
                })?;
                let validated = validate_blood_target(raw_target)
                    .with_context(|| format!("{BLOOD_POLICY_PATH}: invalid target"))?;
                targets_set.insert(validated);
            }
        }
        Some(_) => bail!("{BLOOD_POLICY_PATH}: targets must be an array of .blood file paths"),
    }
    let ownership: Vec<OwnershipRule> = match map.get("ownership") {
        None | Some(Value::Null) => Vec::new(),
        Some(val @ Value::Array(_)) => parse_policy_ownership_rules(val)?,
        Some(_) => bail!("{BLOOD_POLICY_PATH}: ownership must be an array"),
    };
    Ok(BloodPolicy {
        schema: BLOOD_POLICY_SCHEMA.to_string(),
        enabled,
        blood_bin,
        engine,
        timeout_s,
        blood_cc,
        targets: targets_set.into_iter().collect(),
        ownership,
        policy_sha256: Some(crate::sha256::sha256_hex(raw)),
        base_commit: commit.map(str::to_string),
        fallback_source: None,
    })
}

/// Build the recommended `brigade work verify blood run` argv for a planned
/// Blood selection under `policy`.
pub fn build_blood_required_run_argv(
    policy: &BloodPolicy,
    selected_files: &[String],
    selected_nodeids: &[String],
) -> Vec<String> {
    if selected_nodeids.is_empty() && selected_files.is_empty() {
        return Vec::new();
    }
    let mut argv = vec![
        "brigade".to_string(),
        "work".to_string(),
        "verify".to_string(),
        "blood".to_string(),
        "run".to_string(),
    ];
    if policy.blood_bin != Path::new("blood") {
        argv.push("--blood-bin".to_string());
        argv.push(policy.blood_bin.to_string_lossy().into_owned());
    }
    if let Some(flag) = policy.engine.as_flag() {
        argv.push("--engine".to_string());
        argv.push(flag.to_string());
    }
    if policy.timeout_s != DEFAULT_COMMAND_TIMEOUT_SECS {
        argv.push("--timeout-s".to_string());
        argv.push(policy.timeout_s.to_string());
    }
    if let Some(cc) = &policy.blood_cc {
        argv.push("--blood-cc".to_string());
        argv.push(cc.to_string_lossy().into_owned());
    }
    if !selected_files.is_empty() {
        for file in selected_files {
            argv.push("--file".to_string());
            argv.push(file.clone());
        }
    } else {
        for nodeid in selected_nodeids {
            argv.push("--nodeid".to_string());
            argv.push(nodeid.clone());
        }
    }
    argv
}

fn deleted_blood_test_paths(root: &Path, changed_files: &[String]) -> BTreeSet<String> {
    changed_files
        .iter()
        .map(|raw| normalize_path(raw))
        .filter(|norm| {
            !norm.is_empty()
                && validate_repo_path(norm).is_ok()
                && is_blood_test_file(norm)
                && !root.join(norm).is_file()
        })
        .collect()
}

fn prune_deleted_blood_tests(report: &mut BloodPlanReport, deleted: &BTreeSet<String>) {
    if deleted.is_empty() {
        return;
    }
    report
        .selected_nodeids
        .retain(|nodeid| !deleted.contains(&split_blood_nodeid(nodeid).0));
    report.selected_files.retain(|file| !deleted.contains(file));
    report.missing_files.retain(|file| !deleted.contains(file));
    report
        .plan
        .selected
        .retain(|sel| !deleted.contains(&split_blood_nodeid(&sel.nodeid).0));
}

/// Compute the optional Blood TIA plan for a repository that declared an
/// enabled `verify/blood-policy.json`.
pub fn plan_blood_for_policy(
    root: &Path,
    policy: &BloodPolicy,
    changed_files: &[String],
) -> Result<BloodRequiredPlan> {
    let deleted = deleted_blood_test_paths(root, changed_files);
    let mut report = plan_blood(&BloodPlanRequest {
        root: root.to_path_buf(),
        changed_files: changed_files.to_vec(),
        ownership: policy.ownership.clone(),
        canary: CanaryConfig { bps: 0, seed: None },
        ..BloodPlanRequest::default()
    })?;
    prune_deleted_blood_tests(&mut report, &deleted);
    let mut selected_nodeids = report.selected_nodeids;
    let mut selected_files = report.selected_files;
    let mut missing_files = report.missing_files;
    let mut gaps = report.gaps;

    if selected_nodeids.is_empty() && selected_files.is_empty() && !policy.targets.is_empty() {
        for target in &policy.targets {
            if !root.join(target).is_file() {
                if !missing_files.contains(target) {
                    missing_files.push(target.clone());
                }
                gaps.push(format!("missing_policy_blood_target:{target}"));
            } else {
                selected_files.push(target.clone());
                selected_nodeids.push(target.clone());
            }
        }
        selected_files.sort();
        selected_files.dedup();
        selected_nodeids.sort();
        selected_nodeids.dedup();
        missing_files.sort();
        missing_files.dedup();
        gaps.sort();
        gaps.dedup();
    }

    let run_argv = build_blood_required_run_argv(policy, &selected_files, &selected_nodeids);
    Ok(BloodRequiredPlan {
        schema: BLOOD_PLAN_SCHEMA.to_string(),
        policy_path: BLOOD_POLICY_PATH.to_string(),
        policy_sha256: policy.policy_sha256.clone().unwrap_or_default(),
        engine: policy.engine,
        selected_nodeids,
        selected_files,
        discovered_test_files: report.discovered_test_files,
        run_argv,
        missing_files,
        gaps,
    })
}

pub(crate) fn blood_plan_fail_closed_reason(
    missing_files: &[String],
    discovered_test_files: &[String],
    selected_files: &[String],
    gaps: &[String],
) -> Option<String> {
    if !missing_files.is_empty() {
        return Some(format!("missing files: {}", missing_files.join(", ")));
    }
    let all_discovered_selected = !discovered_test_files.is_empty()
        && discovered_test_files
            .iter()
            .all(|f| selected_files.contains(f));
    let critical_gaps: Vec<&str> = gaps
        .iter()
        .filter(|gap| {
            !(gap.starts_with("blood_test_file_without_parsed_tests:")
                || (gap.as_str() == "no_code_graph_affected_for_blood_source_changes"
                    && all_discovered_selected))
        })
        .map(String::as_str)
        .collect();
    if !critical_gaps.is_empty() {
        return Some(critical_gaps.join(", "));
    }
    None
}

fn materialize_git_blood_files(root: &Path) -> Result<Option<tempfile::TempDir>> {
    let git = crate::work_plan::Git::new(root, crate::work_plan::planner_env(), None);
    let (status, stdout, _) = git.run_output(&[
        "ls-files",
        "-z",
        "--cached",
        "--others",
        "--exclude-standard",
    ])?;
    if !status.success() {
        return Ok(None);
    }
    let canonical_root =
        fs::canonicalize(root).with_context(|| format!("resolving root {}", root.display()))?;
    let temp = tempfile::tempdir().context("creating Blood policy planning directory")?;
    for raw in stdout.split(|b| *b == 0) {
        if raw.is_empty() {
            continue;
        }
        let Ok(rel) = std::str::from_utf8(raw) else {
            continue;
        };
        if !is_blood_file(rel) {
            continue;
        }
        let norm = normalize_path(rel);
        if norm.is_empty()
            || norm == ".."
            || norm.starts_with("../")
            || Path::new(&norm).is_absolute()
        {
            continue;
        }
        if ensure_blood_target_within_root(&canonical_root, &norm).is_err() {
            continue;
        }
        let src = canonical_root.join(&norm);
        let Ok(meta) = fs::symlink_metadata(&src) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let dst = temp.path().join(&norm);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        fs::copy(&src, &dst)
            .with_context(|| format!("copying {} to {}", src.display(), dst.display()))?;
    }
    Ok(Some(temp))
}

/// Execute the optional Blood runner for an enabled `verify/blood-policy.json`.
///
/// Returns `Ok(None)` only when `require_non_empty` is `false`, `policy.targets`
/// is empty, and the Blood TIA plan selected no tests and recorded no gaps
/// (e.g., a non-Blood edit in a mixed repository). Otherwise runs
/// [`run_blood_tests`] with the policy's `blood_bin`, `engine`, `timeout_s`,
/// and `blood_cc`, preserving all fail-closed semantics.
pub fn run_blood_for_policy(
    root: &Path,
    policy: &BloodPolicy,
    changed_files: &[String],
    engine_override: Option<BloodEngine>,
    timeout_override: Option<u64>,
    require_non_empty: bool,
) -> Result<Option<BloodRunReport>> {
    let deleted = deleted_blood_test_paths(root, changed_files);
    let materialized = materialize_git_blood_files(root)?;
    let plan_root = materialized
        .as_ref()
        .map(tempfile::TempDir::path)
        .unwrap_or(root);
    let mut plan_report = plan_blood(&BloodPlanRequest {
        root: plan_root.to_path_buf(),
        changed_files: changed_files.to_vec(),
        ownership: policy.ownership.clone(),
        canary: CanaryConfig { bps: 0, seed: None },
        ..BloodPlanRequest::default()
    })?;
    prune_deleted_blood_tests(&mut plan_report, &deleted);

    if let Some(reason) = blood_plan_fail_closed_reason(
        &plan_report.missing_files,
        &plan_report.discovered_test_files,
        &plan_report.selected_files,
        &plan_report.gaps,
    ) {
        bail!("Blood TIA planning failed closed: {reason}");
    }

    let mut targets = Vec::new();
    let mut nodeids = Vec::new();
    let mut explicit_plan = None;

    if !plan_report.selected_nodeids.is_empty() {
        nodeids = plan_report.selected_nodeids.clone();
        explicit_plan = Some(plan_report.plan.clone());
    } else if !policy.targets.is_empty() {
        for target in &policy.targets {
            if !root.join(target).is_file() {
                bail!("{BLOOD_POLICY_PATH}: declared target {target:?} does not exist");
            }
        }
        targets = policy.targets.clone();
    } else if require_non_empty {
        if plan_report.discovered_test_files.is_empty() {
            bail!(
                "{BLOOD_POLICY_PATH} is enabled, but no Blood test files were discovered under {}",
                root.display()
            );
        }
        targets = plan_report.discovered_test_files.clone();
    } else {
        return Ok(None);
    }

    let timeout_s = match timeout_override {
        Some(0) => bail!("timeout_s must be positive"),
        Some(t) => t.min(policy.timeout_s),
        None => policy.timeout_s,
    };

    let mut opts = BloodRunOptions::new(root);
    opts.blood_bin = policy.blood_bin.clone();
    opts.engine = engine_override.unwrap_or(policy.engine);
    opts.timeout_s = timeout_s;
    opts.blood_cc = policy.blood_cc.clone();
    opts.targets = targets;
    opts.nodeids = nodeids;
    opts.plan = explicit_plan;

    let report = run_blood_tests(&opts)?;
    Ok(Some(report))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blood_test_file_conventions_match_code_graph() {
        for p in [
            "src/cart_tests.blood",
            "src/cart_test.blood",
            "tests/cart.blood",
            "test/unit.blood",
            "src/test_math.blood",
            "fixtures/cart_tests.blood",
        ] {
            assert!(is_blood_test_file(p), "{p} should be a Blood test file");
        }
        for p in [
            "src/cart.blood",
            "package.blood",
            "workspace.blood",
            "fixtures/sample.blood",
            "tests/fixtures/sample.blood",
            "tests/test_cart.py",
            "src/cart_test.rs",
            "pkg/cart_test.go",
        ] {
            assert!(
                !is_blood_test_file(p),
                "{p} should not be a Blood test file"
            );
        }
    }

    #[test]
    fn discovers_namespace_tests_and_props_ignoring_comments_and_nested_blocks() {
        let src = r#"
// test "commented out" {}
/* prop "block comment" (x: i64) {} */
namespace probe.math_tests

pub fn helper() -> i64 {
    let s = "test \"inside string\"";
    1i64
}

@tag("fast")
test "adds positive numbers" {
    assert 2i64 + 3i64 == 5i64
}

prop "addition commutes" (a: i64, b: i64) {
    assert a + b == b + a
}
"#;
        let syms = discover_blood_tests_in_str("src/math_tests.blood", src);
        assert_eq!(syms.len(), 2);
        assert_eq!(syms[0].kind, BloodTestKind::Test);
        assert_eq!(
            syms[0].qualified_name,
            "probe.math_tests.adds positive numbers"
        );
        assert_eq!(
            syms[0].nodeid,
            "src/math_tests.blood::probe.math_tests.adds positive numbers"
        );
        assert_eq!(syms[1].kind, BloodTestKind::Prop);
        assert_eq!(syms[1].qualified_name, "probe.math_tests.addition commutes");
        assert_eq!(
            syms[1].nodeid,
            "src/math_tests.blood::probe.math_tests.addition commutes"
        );
    }

    #[test]
    fn build_blood_argv_rejects_escaping_and_flag_like_targets() {
        let db = Path::new("/tmp/db");
        let mut opts = BloodRunOptions::new(".");
        opts.targets = vec!["../outside_tests.blood".into()];
        assert!(build_blood_argv(&opts, db).is_err());

        opts.targets = vec!["--flag.blood".into()];
        assert!(build_blood_argv(&opts, db).is_err());

        opts.targets = vec!["src/not_blood.rs".into()];
        assert!(build_blood_argv(&opts, db).is_err());

        opts.targets = vec!["src/math_tests.blood".into()];
        opts.engine = BloodEngine::Vm;
        let argv = build_blood_argv(&opts, db).unwrap();
        assert_eq!(
            argv,
            vec![
                "blood",
                "--db",
                "/tmp/db",
                "test",
                "src/math_tests.blood",
                "--engine",
                "vm",
                "--json"
            ]
        );
    }
}
