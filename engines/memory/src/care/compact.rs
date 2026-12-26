//! `brigade memory compact` (`memory_doctor/compact.py`, `safety.py`, `git.py`).

use crate::care::dates::{format_iso_date, today_utc_days};
use crate::care::normalize_lexical;
use crate::doctor::PathConfig;
use crate::fsio::{is_symlink, resolve, write_text_atomic};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

pub const DEFAULT_MAX_HOOK_CHARS: usize = 140;

#[derive(Debug, Clone)]
pub struct CompactResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone)]
struct Flatten {
    title: String,
    target_name: String,
    bullet_text: String,
    detail_line_idxs: Vec<usize>,
    detail_lines: Vec<String>,
}

#[derive(Debug, Clone)]
struct Tighten {
    line_idx: usize,
    title: String,
    target_name: String,
    full_hook: String,
    short_hook: String,
}

#[derive(Debug, Clone)]
struct CompactionPlan {
    original_lines: usize,
    projected_lines: usize,
    original_bytes: usize,
    projected_bytes: usize,
    flattens: Vec<Flatten>,
    tightens: Vec<Tighten>,
    missing_targets: Vec<String>,
    unsafe_targets: Vec<String>,
}

fn bullet_link_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(\s*-\s+\[([^\]]+)\]\(([^)]+)\))(.*)$").expect("bullet link regex")
    })
}

fn normalize_unicode(text: &str) -> String {
    text.replace(['\u{2014}', '\u{2013}', '\u{2015}', '\u{00b7}'], "-")
        .replace('\u{2192}', "->")
        .replace('\u{2265}', ">=")
        .replace('\u{2264}', "<=")
        .replace('\u{2248}', "~")
}

fn has_normalizable(text: &str) -> bool {
    text.chars().any(|c| {
        matches!(
            c,
            '\u{2014}'
                | '\u{2013}'
                | '\u{2015}'
                | '\u{2192}'
                | '\u{2265}'
                | '\u{2264}'
                | '\u{2248}'
                | '\u{00b7}'
        )
    })
}

fn normalize_target_name(raw: &str) -> String {
    let without_frag = raw.split('#').next().unwrap_or("").trim();
    without_frag
        .strip_prefix("cards/")
        .unwrap_or(without_frag)
        .to_string()
}

fn resolve_card_target(memory_dir: &Path, target_name: &str) -> Result<PathBuf, ()> {
    if target_name.is_empty()
        || target_name.trim() != target_name
        || target_name.starts_with('/')
        || target_name.starts_with('\\')
        || target_name.starts_with("http://")
        || target_name.starts_with("https://")
    {
        return Err(());
    }
    let clean = target_name.strip_prefix("cards/").unwrap_or(target_name);
    if clean.is_empty()
        || clean.split('/').any(|seg| seg == "..")
        || clean.contains('/')
        || clean.contains('\\')
    {
        return Err(());
    }
    if crate::care::has_symlink_component(memory_dir, clean) {
        return Err(());
    }
    let candidate = memory_dir.join(clean);
    if is_symlink(&candidate) {
        return Err(());
    }
    let base = memory_dir
        .canonicalize()
        .unwrap_or_else(|_| memory_dir.to_path_buf());
    let resolved = if candidate.exists() {
        candidate.canonicalize().map_err(|_| ())?
    } else {
        let parent = candidate.parent().ok_or(())?;
        let resolved_parent = if parent.exists() {
            parent.canonicalize().map_err(|_| ())?
        } else {
            normalize_lexical(parent)
        };
        resolved_parent.join(candidate.file_name().ok_or(())?)
    };
    if !resolved.starts_with(&base) {
        return Err(());
    }
    Ok(candidate)
}

fn shorten_hook(hook: &str, max_chars: usize) -> String {
    let cleaned = normalize_unicode(hook.trim());
    let chars: Vec<char> = cleaned.chars().collect();
    if chars.len() <= max_chars {
        return cleaned;
    }
    let cut = max_chars.saturating_sub(3);
    let prefix: String = chars[..cut].iter().collect();
    let trimmed = match prefix.rfind(' ') {
        Some(idx) if idx > cut / 2 => prefix[..idx].trim_end(),
        _ => prefix.trim_end(),
    };
    format!("{trimmed}...")
}

fn flatten_marker(today: &str, flatten: &Flatten) -> String {
    let payload = [
        flatten.target_name.as_str(),
        flatten.title.as_str(),
        flatten.bullet_text.trim(),
        &flatten.detail_lines.join("\n"),
    ]
    .join("|");
    let hex: String = Sha256::digest(payload.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("<!-- compact:{today}:{} -->", &hex[..12])
}

fn tighten_marker(today: &str, tighten: &Tighten) -> String {
    let payload = [
        tighten.target_name.as_str(),
        tighten.title.as_str(),
        tighten.full_hook.trim(),
    ]
    .join("|");
    let hex: String = Sha256::digest(payload.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("<!-- compact:tighten:{today}:{} -->", &hex[..12])
}

fn rewrite_index_lines(
    lines: &[String],
    flattens: &[Flatten],
    tightens: &[Tighten],
) -> Vec<String> {
    let mut drop_idxs: HashSet<usize> = HashSet::new();
    for f in flattens {
        for &idx in &f.detail_line_idxs {
            drop_idxs.insert(idx);
        }
    }
    let mut tighten_map: HashMap<usize, &Tighten> = HashMap::new();
    for t in tightens {
        tighten_map.insert(t.line_idx, t);
    }
    let mut out = Vec::with_capacity(lines.len());
    for (idx, line) in lines.iter().enumerate() {
        if drop_idxs.contains(&idx) {
            continue;
        }
        if let Some(t) = tighten_map.get(&idx) {
            if let Some(caps) = bullet_link_re().captures(line) {
                let prefix = caps.get(1).map_or("", |m| m.as_str());
                let rewritten = format!("{prefix} - {}", t.short_hook);
                out.push(normalize_unicode(&rewritten));
                continue;
            }
        }
        out.push(normalize_unicode(line));
    }
    out
}

fn plan_compaction(memory_dir: &Path, max_hook_chars: usize) -> CompactionPlan {
    let index_path = memory_dir.join("MEMORY.md");
    let raw_bytes = fs::read(&index_path).unwrap_or_default();
    let original_bytes = raw_bytes.len();
    let text = String::from_utf8_lossy(&raw_bytes);
    let lines: Vec<String> = text.lines().map(str::to_string).collect();
    let original_lines = lines.len();

    let mut flattens: Vec<Flatten> = Vec::new();
    let mut tightens: Vec<Tighten> = Vec::new();
    let mut missing_targets: Vec<String> = Vec::new();
    let mut unsafe_targets: Vec<String> = Vec::new();

    let re = bullet_link_re();
    let mut i = 0;
    while i < lines.len() {
        let line = &lines[i];
        if let Some(caps) = re.captures(line) {
            let title = caps.get(2).map_or("", |m| m.as_str()).to_string();
            let raw_target = caps.get(3).map_or("", |m| m.as_str());
            let target_name = normalize_target_name(raw_target);
            let rest = caps.get(4).map_or("", |m| m.as_str());

            // Collect indented continuation lines.
            let mut detail_idxs = Vec::new();
            let mut detail_lines = Vec::new();
            let mut j = i + 1;
            while j < lines.len() {
                let next = &lines[j];
                if (next.starts_with("  ") || next.starts_with('\t')) && !next.trim().is_empty() {
                    detail_idxs.push(j);
                    detail_lines.push(next.trim().to_string());
                    j += 1;
                } else {
                    break;
                }
            }

            if !detail_lines.is_empty() {
                match resolve_card_target(memory_dir, &target_name) {
                    Err(()) => {
                        unsafe_targets.push(target_name);
                    }
                    Ok(target_path) => {
                        if !target_path.exists() {
                            missing_targets.push(target_name);
                        } else {
                            flattens.push(Flatten {
                                title,
                                target_name,
                                bullet_text: rest.to_string(),
                                detail_line_idxs: detail_idxs,
                                detail_lines,
                            });
                        }
                    }
                }
                i = j;
                continue;
            }

            let hook = rest
                .trim_start()
                .trim_start_matches(['-', '\u{2014}', '\u{2013}', ':'])
                .trim();
            if hook.chars().count() > max_hook_chars {
                match resolve_card_target(memory_dir, &target_name) {
                    Err(()) => {
                        unsafe_targets.push(target_name);
                    }
                    Ok(target_path) => {
                        if target_path.exists() {
                            let short = shorten_hook(hook, max_hook_chars);
                            tightens.push(Tighten {
                                line_idx: i,
                                title,
                                target_name,
                                full_hook: hook.to_string(),
                                short_hook: short,
                            });
                        }
                    }
                }
            }
        }
        i += 1;
    }

    let rewritten = rewrite_index_lines(&lines, &flattens, &tightens);
    let projected_lines = rewritten.len();
    let projected_text = if rewritten.is_empty() {
        String::new()
    } else {
        format!("{}\n", rewritten.join("\n"))
    };
    let projected_bytes = projected_text.len();

    CompactionPlan {
        original_lines,
        projected_lines,
        original_bytes,
        projected_bytes,
        flattens,
        tightens,
        missing_targets,
        unsafe_targets,
    }
}

fn apply_flatten(memory_dir: &Path, plan: &CompactionPlan) -> std::io::Result<()> {
    let index_path = memory_dir.join("MEMORY.md");
    let raw_bytes = fs::read(&index_path)?;
    let text = String::from_utf8_lossy(&raw_bytes);
    let lines: Vec<String> = text.lines().map(str::to_string).collect();
    let today = format_iso_date(today_utc_days());

    let mut applied: Vec<Flatten> = Vec::new();
    for f in &plan.flattens {
        let Ok(target_path) = resolve_card_target(memory_dir, &f.target_name) else {
            continue;
        };
        let existing = fs::read_to_string(&target_path)?;
        let marker = flatten_marker(&today, f);
        if existing.contains(&marker) {
            applied.push(f.clone());
            continue;
        }
        let sep = if existing.ends_with("\n\n") {
            ""
        } else if existing.ends_with('\n') {
            "\n"
        } else {
            "\n\n"
        };
        let appended = format!(
            "{existing}{sep}{marker}\n## From index ({today})\n\n{}\n\n{}\n",
            f.bullet_text.trim(),
            f.detail_lines.join("\n")
        );
        write_text_atomic(&target_path, &appended)?;
        applied.push(f.clone());
    }

    let mut applied_tightens: Vec<Tighten> = Vec::new();
    for t in &plan.tightens {
        let Ok(target_path) = resolve_card_target(memory_dir, &t.target_name) else {
            continue;
        };
        if !target_path.exists() {
            continue;
        }
        let existing = fs::read_to_string(&target_path)?;
        let marker = tighten_marker(&today, t);
        if !existing.contains(&marker) {
            let sep = if existing.ends_with("\n\n") {
                ""
            } else if existing.ends_with('\n') {
                "\n"
            } else {
                "\n\n"
            };
            let appended = format!(
                "{existing}{sep}{marker}\n## From index ({today})\n\n{}\n",
                t.full_hook.trim()
            );
            write_text_atomic(&target_path, &appended)?;
        }
        applied_tightens.push(t.clone());
    }

    let rewritten = rewrite_index_lines(&lines, &applied, &applied_tightens);
    let out = if rewritten.is_empty() {
        String::new()
    } else {
        format!("{}\n", rewritten.join("\n"))
    };
    write_text_atomic(&index_path, &out)?;
    Ok(())
}

fn validate_author_format(author: Option<&str>) -> Option<&'static str> {
    let a = author?;
    let trimmed = a.trim();
    if trimmed.is_empty() {
        return Some("author cannot be empty");
    }
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^[^<>]+<[^<>\s]+@[^<>\s]+>$").expect("author regex"));
    if !re.is_match(trimmed) {
        return Some("must match `Name <email>`");
    }
    None
}

fn is_git_repo(dir: &Path) -> bool {
    let Ok(out) = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(dir)
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let top = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if top.is_empty() {
        return false;
    }
    resolve(Path::new(&top)) == resolve(dir)
}

fn working_tree_sane(dir: &Path) -> Result<(), &'static str> {
    let git_dir_out = Command::new("git")
        .args(["rev-parse", "--git-dir"])
        .current_dir(dir)
        .output()
        .ok();
    let Some(out) = git_dir_out else {
        return Ok(());
    };
    if !out.status.success() {
        return Ok(());
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let git_dir = if Path::new(&raw).is_absolute() {
        PathBuf::from(raw)
    } else {
        dir.join(raw)
    };
    if git_dir.join("MERGE_HEAD").exists() {
        return Err("merge");
    }
    if git_dir.join("rebase-merge").exists() || git_dir.join("rebase-apply").exists() {
        return Err("rebase");
    }
    if git_dir.join("CHERRY_PICK_HEAD").exists() {
        return Err("cherry-pick");
    }
    if git_dir.join("BISECT_LOG").exists() {
        return Err("bisect");
    }
    Ok(())
}

fn files_have_uncommitted_changes(dir: &Path, files: &[PathBuf]) -> Vec<(PathBuf, String)> {
    let mut dirty = Vec::new();
    for file in files {
        let rel = file.strip_prefix(dir).unwrap_or(file);
        let Ok(out) = Command::new("git")
            .args(["status", "--porcelain", "--"])
            .arg(rel)
            .current_dir(dir)
            .output()
        else {
            continue;
        };
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout);
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                let code = trimmed.get(..2).unwrap_or("M").trim().to_string();
                dirty.push((file.clone(), code));
            }
        }
    }
    dirty
}

pub fn run(
    cfg: &PathConfig,
    apply: bool,
    commit: bool,
    commit_author: Option<&str>,
    max_hook_chars: usize,
) -> CompactResult {
    let mut stdout = String::new();
    let mut stderr = String::new();

    if commit && !apply {
        stdout.push_str("brigade memory compact: skipping commit (dry-run; use --apply)\n");
    }

    let index_path = cfg.memory_dir.join("MEMORY.md");
    if !index_path.exists() {
        stdout.push_str(&format!(
            "brigade memory compact: {} does not exist\n",
            index_path.display()
        ));
        return CompactResult {
            exit_code: 0,
            stdout,
            stderr,
        };
    }

    if is_symlink(&index_path) {
        stderr.push_str(&format!(
            "error: refusing symlinked MEMORY.md: {}\n",
            index_path.display()
        ));
        return CompactResult {
            exit_code: 2,
            stdout,
            stderr,
        };
    }

    let plan = plan_compaction(&cfg.memory_dir, max_hook_chars);
    let raw_bytes = fs::read(&index_path).unwrap_or_default();
    let index_text = String::from_utf8_lossy(&raw_bytes);
    let has_unicode = has_normalizable(&index_text);
    let max_lines = usize::try_from(cfg.max_lines).unwrap_or(0);
    let max_bytes = usize::try_from(cfg.max_bytes).unwrap_or(0);
    let over_lines = plan.original_lines > max_lines;
    let over_bytes = plan.original_bytes > max_bytes;
    let has_work = !plan.flattens.is_empty()
        || !plan.tightens.is_empty()
        || !plan.missing_targets.is_empty()
        || !plan.unsafe_targets.is_empty()
        || has_unicode;

    if !over_lines && !over_bytes && !has_work {
        stdout.push_str(&format!(
            "brigade memory compact: {} lines <= {}, {} bytes <= {}, no action needed\n",
            plan.original_lines, cfg.max_lines, plan.original_bytes, cfg.max_bytes
        ));
        return CompactResult {
            exit_code: 0,
            stdout,
            stderr,
        };
    }

    let mode = if apply { "APPLY" } else { "dry-run" };
    stdout.push_str(&format!(
        "brigade memory compact ({mode}): MEMORY.md {} -> ~{} lines, {} -> ~{} bytes\n",
        plan.original_lines, plan.projected_lines, plan.original_bytes, plan.projected_bytes
    ));

    if !plan.unsafe_targets.is_empty() {
        stdout.push_str(
            "\nWARNING: skipping entries with unsafe targets (path traversal / escapes memory dir):\n",
        );
        for t in &plan.unsafe_targets {
            stdout.push_str(&format!("  - {t}\n"));
        }
    }

    if !plan.missing_targets.is_empty() {
        stdout.push_str("\nERROR: target topic files missing for some flatten candidates:\n");
        for t in &plan.missing_targets {
            stdout.push_str(&format!("  - {t}\n"));
        }
        stdout.push_str(
            "\nRefusing to compact: would orphan content. Create the missing card(s) first.\n",
        );
        return CompactResult {
            exit_code: 2,
            stdout,
            stderr,
        };
    }

    if !plan.flattens.is_empty() {
        stdout.push_str("\nFlatten candidates:\n");
        for f in &plan.flattens {
            stdout.push_str(&format!(
                "  [{}] -> {} (+{} line(s))\n",
                f.title,
                f.target_name,
                f.detail_lines.len()
            ));
        }
    }

    if !plan.tightens.is_empty() {
        stdout.push_str("\nTighten candidates:\n");
        for t in &plan.tightens {
            stdout.push_str(&format!(
                "  [{}] -> {} ({} -> {} chars)\n",
                t.title,
                t.target_name,
                t.full_hook.chars().count(),
                t.short_hook.chars().count()
            ));
        }
    }

    if plan.flattens.is_empty() && plan.tightens.is_empty() {
        if has_unicode {
            stdout.push_str(
                "\nNo flatten/tighten candidates; normalizing unicode punctuation only.\n",
            );
        } else {
            stdout
                .push_str("\nNo multi-line entries to flatten and no overlong hooks to tighten.\n");
            stdout.push_str("Manual archival of older sections is required.\n");
        }
    }

    if plan.projected_lines > max_lines {
        stdout.push_str(&format!(
            "\nWARNING: even after compacting, MEMORY.md would be {} lines (still over {}).\n",
            plan.projected_lines, cfg.max_lines
        ));
        stdout.push_str("Manual archival of older entries is required.\n");
    }
    if plan.projected_bytes > max_bytes {
        stdout.push_str(&format!(
            "\nWARNING: even after compacting, MEMORY.md would be {} bytes (still over {}).\n",
            plan.projected_bytes, cfg.max_bytes
        ));
        stdout.push_str("Manual archival of older entries is required.\n");
    }

    if !apply {
        return CompactResult {
            exit_code: 0,
            stdout,
            stderr,
        };
    }

    if commit {
        if let Some(err) = validate_author_format(commit_author) {
            stderr.push_str(&format!(
                "brigade memory: invalid --commit-author: {err}\n  fix: use `--commit-author \"Name <email>\"`\n"
            ));
            return CompactResult {
                exit_code: 2,
                stdout,
                stderr,
            };
        }
        if !is_git_repo(&cfg.memory_dir) {
            stderr.push_str(&format!(
                "brigade memory: --commit requires the memory dir to be a git repo\n  memory dir: {}\n  fix: run `brigade memory init-git` once, then retry\n",
                cfg.memory_dir.display()
            ));
            return CompactResult {
                exit_code: 2,
                stdout,
                stderr,
            };
        }
        if let Err(reason) = working_tree_sane(&cfg.memory_dir) {
            stderr.push_str(&format!(
                "brigade memory: refusing to commit, git is in the middle of a {reason}\n  fix: complete or abort the in-progress operation, then retry\n"
            ));
            return CompactResult {
                exit_code: 2,
                stdout,
                stderr,
            };
        }
        let mut planned: Vec<PathBuf> = plan
            .flattens
            .iter()
            .map(|f| cfg.memory_dir.join(&f.target_name))
            .chain(
                plan.tightens
                    .iter()
                    .map(|t| cfg.memory_dir.join(&t.target_name)),
            )
            .collect();
        planned.push(index_path.clone());
        let dirty = files_have_uncommitted_changes(&cfg.memory_dir, &planned);
        if !dirty.is_empty() {
            stderr.push_str(
                "brigade memory: refusing to commit, target files have uncommitted local changes:\n",
            );
            for (path, st) in dirty {
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                stderr.push_str(&format!("  - {name} ({st})\n"));
            }
            stderr.push_str("  fix: review with `git diff`, commit/stash/discard, then retry\n");
            return CompactResult {
                exit_code: 2,
                stdout,
                stderr,
            };
        }
    }

    if let Err(e) = apply_flatten(&cfg.memory_dir, &plan) {
        stderr.push_str(&format!("error: compact apply failed: {e}\n"));
        return CompactResult {
            exit_code: 1,
            stdout,
            stderr,
        };
    }
    stdout.push_str(&format!(
        "\nApplied. MEMORY.md now {} lines, ~{} bytes.\n",
        plan.projected_lines, plan.projected_bytes
    ));

    if !commit {
        return CompactResult {
            exit_code: 0,
            stdout,
            stderr,
        };
    }

    let mut seen: HashSet<String> = HashSet::new();
    let mut files: Vec<PathBuf> = Vec::new();
    for name in plan
        .flattens
        .iter()
        .map(|f| f.target_name.as_str())
        .chain(plan.tightens.iter().map(|t| t.target_name.as_str()))
    {
        if seen.insert(name.to_string()) {
            files.push(cfg.memory_dir.join(name));
        }
    }
    files.push(index_path);

    let mut add_cmd = Command::new("git");
    add_cmd.arg("add").arg("--").current_dir(&cfg.memory_dir);
    for f in &files {
        add_cmd.arg(f.strip_prefix(&cfg.memory_dir).unwrap_or(f));
    }
    match add_cmd.output() {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            stderr.push_str(&format!(
                "\nerror: commit failed (add): {}\n",
                String::from_utf8_lossy(&o.stderr).trim()
            ));
            return CompactResult {
                exit_code: 1,
                stdout,
                stderr,
            };
        }
        Err(e) => {
            stderr.push_str(&format!("\nerror: commit failed (add): {e}\n"));
            return CompactResult {
                exit_code: 1,
                stdout,
                stderr,
            };
        }
    }

    let n_flat = plan.flattens.len();
    let n_tight = plan.tightens.len();
    let subject = format!(
        "brigade memory compact: {n_flat} flattened, {n_tight} tightened, MEMORY.md {} -> {} lines, {} -> {} bytes",
        plan.original_lines, plan.projected_lines, plan.original_bytes, plan.projected_bytes
    );
    let mut body_lines: Vec<String> = plan
        .flattens
        .iter()
        .map(|f| {
            format!(
                "- {} (appended {}-line detail block from index)",
                f.target_name,
                f.detail_lines.len()
            )
        })
        .collect();
    for t in &plan.tightens {
        body_lines.push(format!(
            "- {} (moved overlong hook from index, {} chars)",
            t.target_name,
            t.full_hook.chars().count()
        ));
    }
    let line_delta = plan.original_lines as isize - plan.projected_lines as isize;
    let byte_delta = plan.original_bytes as isize - plan.projected_bytes as isize;
    let fmt_delta = |d: isize| {
        if d >= 0 {
            format!("-{d}")
        } else {
            format!("+{}", -d)
        }
    };
    body_lines.push(format!(
        "- MEMORY.md ({} lines, {} bytes)",
        fmt_delta(line_delta),
        fmt_delta(byte_delta)
    ));
    let message = format!("{subject}\n\n{}", body_lines.join("\n"));

    let mut commit_cmd = Command::new("git");
    commit_cmd
        .args(["commit", "-m", &message, "--only"])
        .current_dir(&cfg.memory_dir);
    if let Some(a) = commit_author {
        commit_cmd.args(["--author", a]);
    }
    commit_cmd.arg("--");
    for f in &files {
        commit_cmd.arg(f.strip_prefix(&cfg.memory_dir).unwrap_or(f));
    }
    match commit_cmd.output() {
        Ok(o) if o.status.success() => {
            let sha = Command::new("git")
                .args(["rev-parse", "--short", "HEAD"])
                .current_dir(&cfg.memory_dir)
                .output()
                .ok()
                .filter(|r| r.status.success())
                .map(|r| String::from_utf8_lossy(&r.stdout).trim().to_string())
                .unwrap_or_default();
            stdout.push_str(&format!("\nCommitted {sha}\n"));
            CompactResult {
                exit_code: 0,
                stdout,
                stderr,
            }
        }
        Ok(o) => {
            stderr.push_str(&format!(
                "\nerror: commit failed: {}\n",
                String::from_utf8_lossy(&o.stderr).trim()
            ));
            CompactResult {
                exit_code: 1,
                stdout,
                stderr,
            }
        }
        Err(e) => {
            stderr.push_str(&format!("\nerror: commit failed: {e}\n"));
            CompactResult {
                exit_code: 1,
                stdout,
                stderr,
            }
        }
    }
}
