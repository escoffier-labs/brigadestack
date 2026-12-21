//! Write-tool and confident Bash write detection for Claude work-loop hooks.
//!
//! Recognizes direct write tools (`Edit`, `Write`, `NotebookEdit`) and common
//! confident shell writes (output redirections, `tee`, `cp`, `mv`, `rm`,
//! `touch`, `mkdir`, `install`, `patch`, `apply_patch`, and mutating `git`
//! subcommands) with target/repository containment checks.
//!
//! Full shell recursion, heredocs, dynamic variable expansion, and arbitrary
//! script-runner attribution remain documented residuals.

use std::path::{Path, PathBuf};

use brigade_memory::fsio::expand_user;
use serde_json::{Map, Value};

use crate::hooks::paths::{operator_home, resolved_path};

pub const WRITE_TOOLS: &[&str] = &["Edit", "Write", "NotebookEdit"];
const MAX_BASH_COMMAND_BYTES: usize = 65_536;

/// True when `tool_name` is a direct Claude Code file-editing tool.
pub fn is_write_tool(tool_name: &str) -> bool {
    WRITE_TOOLS.contains(&tool_name)
}

/// Extract the non-empty `tool_input.command` string from a hook payload.
pub fn bash_command(payload: &Map<String, Value>) -> Option<&str> {
    payload
        .get("tool_input")
        .and_then(Value::as_object)
        .and_then(|input| input.get("command"))
        .and_then(Value::as_str)
        .filter(|cmd| !cmd.trim().is_empty())
}

/// Extract optional `tool_use_id` from a hook payload.
pub fn payload_tool_use_id(payload: &Map<String, Value>) -> Option<&str> {
    payload
        .get("tool_use_id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
}

fn path_is_within(path: &Path, root: &Path) -> bool {
    path == root || path.starts_with(root)
}

fn is_ignored_device(raw: &str) -> bool {
    raw == "/dev/null"
        || raw == "/dev/stdout"
        || raw == "/dev/stderr"
        || raw.starts_with("/dev/fd/")
}

fn resolve_against(raw: &str, base: &Path) -> Option<PathBuf> {
    if raw.is_empty() || raw.contains('\0') {
        return None;
    }
    let expanded = expand_user(Path::new(raw));
    let candidate = if expanded.is_absolute() {
        expanded
    } else {
        base.join(expanded)
    };
    resolved_path(&candidate)
}

fn operand_within_target(raw: &str, base: &Path, target: &Path) -> bool {
    if raw.is_empty() || is_ignored_device(raw) {
        return false;
    }
    resolve_against(raw, base).is_some_and(|resolved| path_is_within(&resolved, target))
}

#[derive(Debug, Default)]
struct Segment {
    words: Vec<String>,
    output_redirs: Vec<String>,
}

/// Split a POSIX shell command string into sequential/piped segments,
/// extracting words and output redirection targets while respecting quotes.
fn parse_segments(command: &str) -> Vec<Segment> {
    let mut segments: Vec<Segment> = Vec::new();
    let mut current = Segment::default();
    let mut word = String::new();
    let mut in_word = false;
    let mut expect_redir_target = false;
    let mut quote: Option<char> = None;

    let chars: Vec<char> = command.chars().collect();
    let mut i = 0usize;

    let flush_word =
        |word: &mut String, in_word: &mut bool, expect_redir: &mut bool, seg: &mut Segment| {
            if *in_word {
                let taken = std::mem::take(word);
                *in_word = false;
                if *expect_redir {
                    seg.output_redirs.push(taken);
                    *expect_redir = false;
                } else {
                    seg.words.push(taken);
                }
            }
        };

    while i < chars.len() {
        let ch = chars[i];
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    word.push(ch);
                }
                i += 1;
            }
            Some('"') => {
                if ch == '"' {
                    quote = None;
                    i += 1;
                } else if ch == '\\' && i + 1 < chars.len() {
                    let next = chars[i + 1];
                    if matches!(next, '"' | '\\' | '$' | '`' | '\n') {
                        word.push(next);
                        i += 2;
                    } else {
                        word.push(ch);
                        i += 1;
                    }
                } else {
                    word.push(ch);
                    i += 1;
                }
            }
            Some(_) => unreachable!(),
            None => match ch {
                ' ' | '\t' | '\r' => {
                    flush_word(
                        &mut word,
                        &mut in_word,
                        &mut expect_redir_target,
                        &mut current,
                    );
                    i += 1;
                }
                '\n' | ';' => {
                    flush_word(
                        &mut word,
                        &mut in_word,
                        &mut expect_redir_target,
                        &mut current,
                    );
                    expect_redir_target = false;
                    if !current.words.is_empty() || !current.output_redirs.is_empty() {
                        segments.push(std::mem::take(&mut current));
                    }
                    i += 1;
                }
                '#' if !in_word => {
                    // Comment runs until newline.
                    while i < chars.len() && chars[i] != '\n' {
                        i += 1;
                    }
                }
                '|' => {
                    flush_word(
                        &mut word,
                        &mut in_word,
                        &mut expect_redir_target,
                        &mut current,
                    );
                    expect_redir_target = false;
                    if !current.words.is_empty() || !current.output_redirs.is_empty() {
                        segments.push(std::mem::take(&mut current));
                    }
                    if i + 1 < chars.len() && chars[i + 1] == '|' {
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                '&' => {
                    if i + 1 < chars.len() && chars[i + 1] == '>' {
                        // `&>` or `&>>` combined output redirection.
                        flush_word(
                            &mut word,
                            &mut in_word,
                            &mut expect_redir_target,
                            &mut current,
                        );
                        i += 2;
                        if i < chars.len() && chars[i] == '>' {
                            i += 1;
                        }
                        expect_redir_target = true;
                    } else {
                        flush_word(
                            &mut word,
                            &mut in_word,
                            &mut expect_redir_target,
                            &mut current,
                        );
                        expect_redir_target = false;
                        if !current.words.is_empty() || !current.output_redirs.is_empty() {
                            segments.push(std::mem::take(&mut current));
                        }
                        if i + 1 < chars.len() && chars[i + 1] == '&' {
                            i += 2;
                        } else {
                            i += 1;
                        }
                    }
                }
                '>' => {
                    // If `word` is pure digits (e.g. `1>` or `2>`), treat it as fd prefix.
                    let had_fd_prefix =
                        in_word && !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit());
                    if had_fd_prefix {
                        word.clear();
                        in_word = false;
                    } else {
                        flush_word(
                            &mut word,
                            &mut in_word,
                            &mut expect_redir_target,
                            &mut current,
                        );
                    }
                    if i + 1 < chars.len() && chars[i + 1] == '&' {
                        i += 2;
                        let mut j = i;
                        while j < chars.len() && matches!(chars[j], ' ' | '\t') {
                            j += 1;
                        }
                        let mut end = j;
                        while end < chars.len()
                            && !matches!(
                                chars[end],
                                ' ' | '\t' | '\n' | '\r' | '|' | '&' | ';' | '<' | '>' | '(' | ')'
                            )
                        {
                            end += 1;
                        }
                        let tok = &chars[j..end];
                        let is_fd_dup = !tok.is_empty()
                            && (tok == ['-']
                                || tok.iter().all(|c| c.is_ascii_digit())
                                || (tok.len() > 1
                                    && tok[tok.len() - 1] == '-'
                                    && tok[..tok.len() - 1].iter().all(|c| c.is_ascii_digit())));
                        if had_fd_prefix || is_fd_dup {
                            i = end;
                        } else {
                            // Bash combined stdout+stderr redirect (`>&file`).
                            expect_redir_target = true;
                        }
                    } else if i + 1 < chars.len() && matches!(chars[i + 1], '>' | '|') {
                        i += 2;
                        expect_redir_target = true;
                    } else {
                        i += 1;
                        expect_redir_target = true;
                    }
                }
                '<' if i + 1 < chars.len() && chars[i + 1] == '>' => {
                    flush_word(
                        &mut word,
                        &mut in_word,
                        &mut expect_redir_target,
                        &mut current,
                    );
                    i += 2;
                    expect_redir_target = true;
                }
                '\'' | '"' => {
                    quote = Some(ch);
                    in_word = true;
                    i += 1;
                }
                '\\' if i + 1 < chars.len() => {
                    word.push(chars[i + 1]);
                    in_word = true;
                    i += 2;
                }
                _ => {
                    word.push(ch);
                    in_word = true;
                    i += 1;
                }
            },
        }
    }

    flush_word(
        &mut word,
        &mut in_word,
        &mut expect_redir_target,
        &mut current,
    );
    if !current.words.is_empty() || !current.output_redirs.is_empty() {
        segments.push(current);
    }
    segments
}

fn is_env_assignment(word: &str) -> bool {
    let Some((name, _)) = word.split_once('=') else {
        return false;
    };
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn command_basename(word: &str) -> &str {
    Path::new(word)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(word)
}

/// Strip leading env assignments and common command wrappers (`env`, `command`,
/// `nohup`, `nice`, `sudo`, `time`, `timeout`), returning the remaining argv
/// slice or `None` if the wrapper itself is read-only (e.g. `command -v`).
fn unwrap_command(words: &[String]) -> Option<&[String]> {
    let mut idx = 0usize;
    loop {
        while idx < words.len() && is_env_assignment(&words[idx]) {
            idx += 1;
        }
        if idx >= words.len() {
            return None;
        }
        match command_basename(&words[idx]) {
            "env" => {
                idx += 1;
                while idx < words.len() {
                    let w = words[idx].as_str();
                    if w == "--" {
                        idx += 1;
                        break;
                    }
                    if matches!(w, "-u" | "-C" | "-S") {
                        idx += 2;
                        continue;
                    }
                    if w.starts_with('-') || is_env_assignment(w) {
                        idx += 1;
                        continue;
                    }
                    break;
                }
            }
            "command" => {
                idx += 1;
                while idx < words.len() && words[idx].starts_with('-') {
                    let w = words[idx].as_str();
                    if w == "--" {
                        idx += 1;
                        break;
                    }
                    if w.contains('v') || w.contains('V') {
                        return None;
                    }
                    idx += 1;
                }
            }
            "nohup" => {
                idx += 1;
            }
            "time" => {
                idx += 1;
                while idx < words.len() && words[idx].starts_with('-') {
                    let w = words[idx].as_str();
                    idx += 1;
                    if w == "--" {
                        break;
                    }
                }
            }
            "nice" => {
                idx += 1;
                if idx < words.len() && words[idx] == "-n" {
                    idx += 2;
                } else if idx < words.len() && words[idx].starts_with('-') {
                    idx += 1;
                }
            }
            "sudo" => {
                idx += 1;
                while idx < words.len() && words[idx].starts_with('-') {
                    let w = words[idx].as_str();
                    if w == "--" {
                        idx += 1;
                        break;
                    }
                    if matches!(w, "-u" | "-g" | "-C" | "-p" | "-h") {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
            }
            "timeout" => {
                idx += 1;
                while idx < words.len() && words[idx].starts_with('-') {
                    let w = words[idx].as_str();
                    if w == "--" {
                        idx += 1;
                        break;
                    }
                    if matches!(w, "-k" | "-s" | "--kill-after" | "--signal") {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
                // Skip duration argument.
                if idx < words.len() {
                    idx += 1;
                }
            }
            _ => return Some(&words[idx..]),
        }
    }
}

fn collect_operands<'a>(
    args: &'a [String],
    value_flags: &[&str],
) -> (Vec<&'a str>, Option<&'a str>) {
    let mut operands = Vec::new();
    let mut target_dir: Option<&'a str> = None;
    let mut after_dd = false;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if after_dd {
            operands.push(arg);
            i += 1;
            continue;
        }
        if arg == "--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if arg == "-t" || arg == "--target-directory" {
            if let Some(dir) = args.get(i + 1) {
                target_dir = Some(dir.as_str());
            }
            i += 2;
            continue;
        }
        if let Some(dir) = arg.strip_prefix("--target-directory=") {
            target_dir = Some(dir);
            i += 1;
            continue;
        }
        if value_flags.contains(&arg) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            i += 1;
            continue;
        }
        operands.push(arg);
        i += 1;
    }
    (operands, target_dir)
}

fn is_git_write(args: &[String], cwd: &Path, target: &Path) -> bool {
    let mut git_cwd = cwd.to_path_buf();
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-C" {
            if let Some(dir) = args.get(i + 1) {
                if let Some(resolved) = resolve_against(dir, &git_cwd) {
                    git_cwd = resolved;
                }
            }
            i += 2;
            continue;
        }
        if let Some(dir) = arg.strip_prefix("-C") {
            if !dir.is_empty() {
                if let Some(resolved) = resolve_against(dir, &git_cwd) {
                    git_cwd = resolved;
                }
                i += 1;
                continue;
            }
        }
        if arg == "--work-tree" {
            if let Some(dir) = args.get(i + 1) {
                if let Some(resolved) = resolve_against(dir, cwd) {
                    git_cwd = resolved;
                }
            }
            i += 2;
            continue;
        }
        if let Some(dir) = arg.strip_prefix("--work-tree=") {
            if let Some(resolved) = resolve_against(dir, cwd) {
                git_cwd = resolved;
            }
            i += 1;
            continue;
        }
        if matches!(arg, "-c" | "--git-dir" | "--namespace" | "--config-env") {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }

    let Some(subcmd) = args.get(i).map(String::as_str) else {
        return false;
    };
    let rest = &args[i + 1..];
    if rest
        .iter()
        .any(|a| a == "--help" || a == "-h" || a == "--dry-run")
    {
        return false;
    }

    let is_mutating = match subcmd {
        "add" | "commit" | "checkout" | "switch" | "merge" | "rebase" | "reset" | "restore"
        | "revert" | "rm" | "mv" | "cherry-pick" | "am" | "pull" => true,
        "apply" => {
            rest.iter().any(|a| a == "--apply")
                || !rest
                    .iter()
                    .any(|a| matches!(a.as_str(), "--check" | "--stat" | "--numstat" | "--summary"))
        }
        "clean" => !git_clean_is_dry_run(rest),
        "stash" => {
            let first_non_flag = rest
                .iter()
                .find(|a| !a.starts_with('-'))
                .map(String::as_str);
            !matches!(first_non_flag, Some("list" | "show"))
        }
        _ => false,
    };

    is_mutating && path_is_within(&git_cwd, target)
}

fn git_clean_is_dry_run(args: &[String]) -> bool {
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if arg == "-e" || arg == "--exclude" {
            i += 2;
            continue;
        }
        if arg == "--dry-run" {
            return true;
        }
        if arg.starts_with('-') && !arg.starts_with("--") {
            for ch in arg[1..].chars() {
                if ch == 'e' {
                    break;
                }
                if ch == 'n' {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn is_patch_write(cmd: &str, args: &[String], cwd: &Path, target: &Path) -> bool {
    if args
        .iter()
        .any(|a| a == "--dry-run" || a == "--help" || a == "-h")
    {
        return false;
    }
    let mut patch_cwd = cwd.to_path_buf();
    if cmd == "patch" {
        let mut i = 0usize;
        while i < args.len() {
            let arg = args[i].as_str();
            if arg == "-d" || arg == "--directory" {
                if let Some(dir) = args.get(i + 1) {
                    if let Some(resolved) = resolve_against(dir, cwd) {
                        patch_cwd = resolved;
                    }
                }
                i += 2;
                continue;
            }
            if let Some(dir) = arg.strip_prefix("--directory=") {
                if let Some(resolved) = resolve_against(dir, cwd) {
                    patch_cwd = resolved;
                }
            }
            i += 1;
        }
    }
    path_is_within(&patch_cwd, target)
}

/// Return `true` when `command` contains a confident write targeting `target`.
pub fn is_confident_bash_write(command: &str, cwd: &Path, target: &Path) -> bool {
    if command.is_empty() || command.len() > MAX_BASH_COMMAND_BYTES {
        return false;
    }
    let Some(resolved_target) = resolved_path(target) else {
        return false;
    };
    let mut current_cwd = resolved_path(cwd).unwrap_or_else(|| resolved_target.clone());

    for seg in parse_segments(command) {
        if seg
            .output_redirs
            .iter()
            .any(|dest| operand_within_target(dest, &current_cwd, &resolved_target))
        {
            return true;
        }
        let Some(argv) = unwrap_command(&seg.words) else {
            continue;
        };
        let cmd = command_basename(&argv[0]);
        let args = &argv[1..];

        if cmd == "cd" {
            let dest = args
                .iter()
                .find(|a| !a.starts_with('-') || a.as_str() == "-")
                .map(String::as_str);
            match dest {
                None => {
                    if let Some(home) = operator_home().and_then(|h| resolved_path(&h)) {
                        current_cwd = home;
                    }
                }
                Some("-") => {}
                Some(dir) => {
                    if let Some(resolved) = resolve_against(dir, &current_cwd) {
                        current_cwd = resolved;
                    }
                }
            }
            continue;
        }

        match cmd {
            "tee" => {
                let (operands, _) = collect_operands(args, &[]);
                if operands
                    .into_iter()
                    .filter(|op| *op != "-")
                    .any(|op| operand_within_target(op, &current_cwd, &resolved_target))
                {
                    return true;
                }
            }
            "cp" => {
                let (operands, target_dir) = collect_operands(args, &["-S", "--suffix"]);
                if let Some(dir) = target_dir {
                    if operand_within_target(dir, &current_cwd, &resolved_target) {
                        return true;
                    }
                } else if let Some(dest) = operands.last() {
                    if operands.len() >= 2
                        && operand_within_target(dest, &current_cwd, &resolved_target)
                    {
                        return true;
                    }
                }
            }
            "install" => {
                let dir_mode = args.iter().any(|a| a == "-d" || a == "--directory");
                let (operands, target_dir) =
                    collect_operands(args, &["-m", "-o", "-g", "-S", "--suffix"]);
                if let Some(dir) = target_dir {
                    if operand_within_target(dir, &current_cwd, &resolved_target) {
                        return true;
                    }
                } else if dir_mode {
                    if operands
                        .into_iter()
                        .any(|op| operand_within_target(op, &current_cwd, &resolved_target))
                    {
                        return true;
                    }
                } else if let Some(dest) = operands.last() {
                    if operands.len() >= 2
                        && operand_within_target(dest, &current_cwd, &resolved_target)
                    {
                        return true;
                    }
                }
            }
            "mv" => {
                let (operands, target_dir) = collect_operands(args, &["-S", "--suffix"]);
                if let Some(dir) = target_dir {
                    if operand_within_target(dir, &current_cwd, &resolved_target) {
                        return true;
                    }
                }
                if operands
                    .into_iter()
                    .any(|op| operand_within_target(op, &current_cwd, &resolved_target))
                {
                    return true;
                }
            }
            "rm" => {
                let (operands, _) = collect_operands(args, &[]);
                if operands
                    .into_iter()
                    .any(|op| operand_within_target(op, &current_cwd, &resolved_target))
                {
                    return true;
                }
            }
            "mkdir" => {
                let (operands, _) = collect_operands(args, &["-m", "--mode", "-Z"]);
                if operands
                    .into_iter()
                    .any(|op| operand_within_target(op, &current_cwd, &resolved_target))
                {
                    return true;
                }
            }
            "touch" => {
                let (operands, _) =
                    collect_operands(args, &["-d", "--date", "-r", "--reference", "-t"]);
                if operands
                    .into_iter()
                    .any(|op| operand_within_target(op, &current_cwd, &resolved_target))
                {
                    return true;
                }
            }
            "patch" | "apply_patch" => {
                if is_patch_write(cmd, args, &current_cwd, &resolved_target) {
                    return true;
                }
            }
            "git" if is_git_write(args, &current_cwd, &resolved_target) => {
                return true;
            }
            _ => {}
        }
    }

    false
}
