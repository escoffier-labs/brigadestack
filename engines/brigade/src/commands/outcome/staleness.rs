//! Weekly instruction staleness scan and inbox cleanup request filing.
//!
//! Parity port of `src/brigade/instruction_staleness.py` for `brigade outcome instruction-staleness`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use brigade_memory::pyjson::{self, Style};
use brigade_work::clock::Timestamp;
use serde_json::{Map, Value, json};

use super::proposals::{file_cleanup_request, merge_ratchet_report_block};
use crate::commands::expand_user;
use crate::commands::work_verify_lifecycle::sha256_bytes_hex;

pub(crate) const DEFAULT_BYTE_BUDGET: u64 = 20_000;
const INSPECTION_CEILING: u64 = 2 * 1024 * 1024;
const MAX_ROWS: usize = 20;
const CONTRACT_MAX_CHARS: usize = 4000;

fn canonicalize_provider(raw: &str) -> Option<String> {
    let text = raw.trim().to_ascii_lowercase();
    if text.is_empty() {
        return None;
    }
    match text.as_str() {
        "codex" | "openai-codex" => Some("openai".to_string()),
        _ => Some(text),
    }
}

fn model_prefixes(provider: &str) -> Vec<String> {
    let Some(canon) = canonicalize_provider(provider) else {
        return Vec::new();
    };
    let mut prefixes = vec![canon.clone()];
    for (alias, target) in [("codex", "openai"), ("openai-codex", "openai")] {
        if target == canon {
            prefixes.push(alias.to_string());
        }
    }
    prefixes
}

fn normalize_model(raw: &str, provider: &str) -> Option<String> {
    let mut text = raw.trim().to_ascii_lowercase();
    if text.is_empty() {
        return None;
    }
    let prefixes = model_prefixes(provider);
    if prefixes.is_empty() {
        return None;
    }
    for prefix in prefixes {
        for sep in ['/', ':'] {
            let marker = format!("{prefix}{sep}");
            if let Some(rest) = text.strip_prefix(&marker) {
                text = rest.trim().to_string();
                break;
            }
        }
    }
    if text.is_empty() { None } else { Some(text) }
}

fn bound_contract_text(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let take = max_chars.saturating_sub(3);
    let prefix: String = s.chars().take(take).collect();
    format!("{prefix}...")
}

const RETIRED_TOOLS_JSON: &str =
    include_str!("../../../../../src/brigade/templates/memory-care/retired-tools.json");

fn packaged_retired_tools() -> Result<BTreeSet<String>, String> {
    let parsed: Value = serde_json::from_str(RETIRED_TOOLS_JSON)
        .map_err(|_| "invalid packaged retired tool names".to_string())?;
    let Some(arr) = parsed.as_array() else {
        return Err("invalid packaged retired tool names".to_string());
    };
    let mut out = BTreeSet::new();
    for item in arr {
        let Some(name) = item.as_str().filter(|s| !s.is_empty()) else {
            return Err("invalid packaged retired tool names".to_string());
        };
        out.insert(name.to_ascii_lowercase());
    }
    Ok(out)
}

const ALWAYS_LOADED_NAMES: &[&str] = &[
    "AGENTS.override.md",
    "AGENTS.md",
    "CLAUDE.md",
    ".claude/CLAUDE.md",
    ".github/copilot-instructions.md",
    "GEMINI.md",
    "CODEX.md",
    ".codex/instructions.md",
];

const SKILL_INSTALL_PARENTS: &[&str] = &[
    "skills",
    ".claude/skills",
    ".codex/skills",
    ".cursor/skills",
    ".windsurf/skills",
    ".cline/skills",
    ".roo/skills",
    ".continue/skills",
    ".copilot/skills",
    ".qwen/skills",
    ".kimi/skills",
    ".adal/skills",
    ".openhands/skills",
    ".grok/skills",
    ".amp/skills",
    ".crush/skills",
    ".openclaw/skills",
    ".hermes/skills",
    ".devin/skills",
];

#[derive(Debug, Clone)]
struct Finding {
    root_id: String,
    relative: String,
    path: String,
    kind: &'static str,
    detail: String,
}

fn read_memory_care_config(target: &Path) -> Result<toml::Table, String> {
    let path = target.join(".brigade").join("memory-care.toml");
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return Ok(toml::Table::new());
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > INSPECTION_CEILING {
        return Err("could not read memory-care configuration".to_string());
    }
    let bytes =
        fs::read(&path).map_err(|_| "could not read memory-care configuration".to_string())?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| "could not parse memory-care configuration".to_string())?;
    let trimmed = text.strip_prefix('\u{feff}').unwrap_or(text);
    trimmed
        .parse::<toml::Table>()
        .map_err(|_| "could not parse memory-care configuration".to_string())
}

fn resolve_config_path(raw: &str, target: &Path) -> Result<PathBuf, String> {
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err("expected a nonempty path".to_string());
    }
    let expanded = expand_user(Path::new(raw));
    let joined = if expanded.is_absolute() {
        expanded
    } else {
        target.join(expanded)
    };
    Ok(normalize_path(&joined))
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn config_roots(
    config: &toml::Table,
    key: &str,
    defaults: Vec<PathBuf>,
    target: &Path,
) -> Result<Vec<PathBuf>, String> {
    let Some(val) = config.get(key) else {
        return Ok(defaults);
    };
    let Some(arr) = val.as_array() else {
        return Err(format!("{key} must be an array of paths"));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(format!("{key} must be an array of paths"));
        };
        out.push(resolve_config_path(s, target)?);
    }
    Ok(out)
}

fn valid_model_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
}

fn retired_models_from_config(
    target: &Path,
    config: &toml::Table,
) -> Result<(BTreeSet<String>, &'static str), String> {
    let Some(roster_val) = config.get("roster_file") else {
        return Ok((BTreeSet::new(), "unavailable"));
    };
    let Some(roster_raw) = roster_val.as_str() else {
        return Err("roster_file must be a path string".to_string());
    };
    let path = resolve_config_path(roster_raw, target)?;
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return Ok((BTreeSet::new(), "unavailable"));
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > INSPECTION_CEILING {
        return Ok((BTreeSet::new(), "unavailable"));
    }
    let Ok(bytes) = fs::read(&path) else {
        return Ok((BTreeSet::new(), "unavailable"));
    };
    let Ok(Value::Object(payload)) = serde_json::from_slice::<Value>(&bytes) else {
        return Ok((BTreeSet::new(), "unavailable"));
    };
    let Some(rows) = payload.get("retired_models").and_then(Value::as_array) else {
        return Ok((BTreeSet::new(), "unavailable"));
    };
    let mut names = BTreeSet::new();
    for row in rows {
        let Some(obj) = row.as_object() else {
            return Ok((BTreeSet::new(), "unavailable"));
        };
        let Some(provider) = obj.get("provider").and_then(Value::as_str) else {
            return Ok((BTreeSet::new(), "unavailable"));
        };
        let Some(family) = obj.get("family").and_then(Value::as_str) else {
            return Ok((BTreeSet::new(), "unavailable"));
        };
        let Some(candidate) = normalize_model(family, provider) else {
            return Ok((BTreeSet::new(), "unavailable"));
        };
        if !valid_model_name(&candidate) {
            return Ok((BTreeSet::new(), "unavailable"));
        }
        names.insert(candidate);
    }
    Ok((names, "file"))
}

fn is_word_ascii(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_left_boundary(bytes: &[u8], start: usize) -> bool {
    if start == 0 {
        return true;
    }
    let prev = bytes[start - 1];
    !(is_word_ascii(prev) || prev == b'.' || prev == b'-')
}

fn is_right_boundary(bytes: &[u8], end: usize, family: bool) -> bool {
    if end >= bytes.len() {
        return true;
    }
    let next = bytes[end];
    if family {
        if matches!(next, b'-' | b'/' | b':') {
            return end + 1 < bytes.len() && is_word_ascii(bytes[end + 1]);
        }
        if next == b'.' {
            return !(end + 1 < bytes.len() && is_word_ascii(bytes[end + 1]));
        }
        !(is_word_ascii(next) || next == b'.' || next == b'-')
    } else {
        if next == b'.' {
            return !(end + 1 < bytes.len() && is_word_ascii(bytes[end + 1]));
        }
        !(is_word_ascii(next) || next == b'-')
    }
}

fn find_matches(text: &str, names: &BTreeSet<String>, family: bool) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    if names.is_empty() || text.is_empty() {
        return found;
    }
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    for name in names {
        let needle = name.as_str();
        if needle.is_empty() {
            continue;
        }
        let mut offset = 0;
        while let Some(pos) = lower[offset..].find(needle) {
            let start = offset + pos;
            let end = start + needle.len();
            if is_left_boundary(bytes, start) && is_right_boundary(bytes, end, family) {
                found.insert(needle.to_string());
                break;
            }
            offset = start + 1;
            if offset >= lower.len() {
                break;
            }
        }
    }
    found
}

fn walk_markdown_files(root: &Path, out: &mut BTreeSet<PathBuf>) {
    let Ok(canon) = fs::canonicalize(root) else {
        return;
    };
    if canon != root || !root.is_dir() {
        return;
    }
    fn recurse(dir: &Path, out: &mut BTreeSet<PathBuf>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if meta.is_dir() {
                if !name.starts_with('.') {
                    recurse(&path, out);
                }
            } else if meta.is_file() {
                let lower = name.to_ascii_lowercase();
                if lower.ends_with(".md") || lower.ends_with(".mdc") {
                    out.insert(path);
                }
            }
        }
    }
    recurse(root, out);
}

fn workspace_memory_card_roots(ws: &Path) -> Vec<PathBuf> {
    let cfg_path = ws.join(".brigade").join("memory-care.toml");
    if let Ok(raw) = fs::read_to_string(&cfg_path) {
        if let Ok(parsed) = raw.parse::<toml::Value>() {
            let roots_val = parsed
                .get("memory_care")
                .and_then(toml::Value::as_table)
                .and_then(|t| t.get("card_roots"))
                .or_else(|| parsed.get("card_roots"));
            if let Some(arr) = roots_val.and_then(toml::Value::as_array) {
                let mut out = Vec::new();
                for item in arr {
                    if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        if let Ok(path) = resolve_config_path(s, ws) {
                            out.push(path);
                        }
                    }
                }
                if !out.is_empty() {
                    return out;
                }
            }
        }
    }
    vec![ws.join("memory").join("cards")]
}

fn default_card_roots(workspaces: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for ws in workspaces {
        out.extend(workspace_memory_card_roots(ws));
    }
    out
}

fn repository_root(workspace: &Path) -> PathBuf {
    let mut cur = Some(workspace);
    while let Some(dir) = cur {
        if dir.join(".git").exists() {
            return dir.to_path_buf();
        }
        if dir.join(".brigade").join("config.json").is_file() {
            return dir.to_path_buf();
        }
        cur = dir.parent();
    }
    workspace.to_path_buf()
}

fn discover_always_loaded(
    workspaces: &[PathBuf],
    home: &Path,
) -> (BTreeSet<PathBuf>, Vec<PathBuf>) {
    let mut out = BTreeSet::new();
    let mut inherited_roots = Vec::new();
    for name in ["AGENTS.md", "CLAUDE.md"] {
        let p = home.join(name);
        if p.is_file() && !p.is_symlink() {
            out.insert(p);
        }
    }
    let roots: Vec<&Path> = if workspaces.is_empty() {
        vec![home]
    } else {
        workspaces.iter().map(PathBuf::as_path).collect()
    };
    for ws in roots {
        for rel in ALWAYS_LOADED_NAMES {
            let p = ws.join(rel);
            if p.is_file() && !p.is_symlink() {
                out.insert(p);
            }
        }
        if !ws.is_dir() {
            continue;
        }
        let project = repository_root(ws);
        let mut parent = ws.parent();
        while let Some(dir) = parent {
            if !dir.starts_with(&project) {
                break;
            }
            for rel in ALWAYS_LOADED_NAMES {
                let p = dir.join(rel);
                if p.is_file() && !p.is_symlink() {
                    if let Ok(resolved) = fs::canonicalize(&p) {
                        if resolved == p {
                            out.insert(p);
                        }
                    }
                }
            }
            if dir == project || workspaces.iter().any(|w| w == dir) || dir == home {
                inherited_roots.push(dir.to_path_buf());
                break;
            }
            parent = dir.parent();
        }
    }
    (out, inherited_roots)
}

fn format_location(
    path: &Path,
    target: &Path,
    home: &Path,
    roots: &[PathBuf],
) -> Option<(String, String, String)> {
    if let Ok(rel) = path.strip_prefix(target) {
        let rel_s = rel.to_string_lossy().replace('\\', "/");
        return Some(("target".to_string(), rel_s.clone(), rel_s));
    }
    if let Ok(rel) = path.strip_prefix(home) {
        let rel_s = rel.to_string_lossy().replace('\\', "/");
        return Some(("home".to_string(), rel_s.clone(), format!("~/{rel_s}")));
    }
    for (idx, root) in roots.iter().enumerate() {
        if let Ok(rel) = path.strip_prefix(root) {
            let rel_s = rel.to_string_lossy().replace('\\', "/");
            let id = format!("root-{}", idx + 1);
            return Some((id.clone(), rel_s.clone(), format!("<{id}>/{rel_s}")));
        }
    }
    None
}

fn field_fmt(key: &str, value: &str) -> String {
    let clean: String = value
        .chars()
        .map(|c| {
            if c == '\n' || c == '\r' || c == '\t' {
                ' '
            } else {
                c
            }
        })
        .collect();
    let escaped = clean.replace('\\', "\\\\").replace('"', "\\\"");
    format!("{key}=\"{escaped}\"")
}

fn file_finding_proposal(target: &Path, finding: &Finding) -> (&'static str, Option<String>) {
    let detail_key = if finding.kind == "over-budget" {
        ""
    } else {
        finding.detail.as_str()
    };
    let key_payload = json!([finding.root_id, finding.relative, finding.kind, detail_key]);
    let rendered = pyjson::dumps(&key_payload, Style::Compact);
    let dedupe_key = format!(
        "instruction-staleness:{}",
        sha256_bytes_hex(rendered.as_bytes())
    );
    let evidence = format!(
        "{} {} {}",
        finding.kind,
        field_fmt("path", &finding.path),
        field_fmt("detail", &finding.detail)
    );
    let mut contract = Map::new();
    contract.insert("schema_version".into(), json!(1));
    contract.insert(
        "reason".into(),
        Value::String(
            "The weekly instruction staleness scan found a file that needs cleanup.".to_string(),
        ),
    );
    contract.insert(
        "addressed_failure".into(),
        Value::String(bound_contract_text(&evidence, CONTRACT_MAX_CHARS)),
    );
    contract.insert(
        "change_category".into(),
        Value::String("clarification".to_string()),
    );
    contract.insert("baseline_fingerprint".into(), Value::Null);
    contract.insert(
        "expected_observable_behavior".into(),
        json!([{
            "id": finding.kind,
            "description": bound_contract_text(
                &format!("A repeat scan no longer reports {evidence}."),
                CONTRACT_MAX_CHARS,
            ),
        }]),
    );
    match file_cleanup_request(target, &dedupe_key, &contract) {
        Ok((pid, true)) => ("filed", Some(pid)),
        Ok((pid, false)) => ("existing", Some(pid)),
        Err(err) => {
            eprintln!("warning: instruction cleanup proposal failed ({err})");
            ("failed", None)
        }
    }
}

pub(crate) fn run_instruction_staleness_scan(
    target: &Path,
    report: bool,
    json_output: bool,
) -> Result<i32, String> {
    let target_canon = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    let care = read_memory_care_config(&target_canon)?;
    let empty_table = toml::Table::new();
    let config = match care.get("instruction_staleness") {
        None => &empty_table,
        Some(toml::Value::Table(t)) => t,
        Some(_) => return Err("expected an [instruction_staleness] table".to_string()),
    };

    let budget: u64 = match config.get("byte_budget") {
        None => DEFAULT_BYTE_BUDGET,
        Some(toml::Value::Integer(v)) if *v >= 1 => *v as u64,
        Some(_) => return Err("byte_budget must be a positive 64-bit integer".to_string()),
    };

    let default_home = std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| target_canon.clone());
    let home = match config.get("home_root") {
        Some(toml::Value::String(s)) => resolve_config_path(s, &target_canon)?,
        Some(_) => return Err("home_root must be a string path".to_string()),
        None => normalize_path(&default_home),
    };
    let openclaw = home.join(".openclaw").join("workspace");
    let workspaces = config_roots(
        config,
        "workspace_roots",
        vec![target_canon.clone(), openclaw],
        &target_canon,
    )?;
    let default_rules: Vec<PathBuf> = workspaces.iter().map(|w| w.join("rules")).collect();
    let rules = config_roots(config, "rules_roots", default_rules, &target_canon)?;

    let mut default_skills = Vec::new();
    for ws in &workspaces {
        for rel in SKILL_INSTALL_PARENTS {
            default_skills.push(ws.join(rel));
        }
    }
    let skills = config_roots(config, "skill_roots", default_skills, &target_canon)?;

    let default_cards = default_card_roots(&workspaces);
    let cards = config_roots(config, "card_roots", default_cards, &target_canon)?;

    let (retired_models, roster_source) = retired_models_from_config(&target_canon, config)?;
    let retired_tools = packaged_retired_tools()?;

    let (always_loaded, inherited_roots) = discover_always_loaded(&workspaces, &home);
    let mut all_files = always_loaded.clone();
    for root in rules.iter().chain(skills.iter()).chain(cards.iter()) {
        walk_markdown_files(root, &mut all_files);
    }

    let mut roots = Vec::new();
    roots.extend(workspaces.iter().cloned());
    roots.extend(inherited_roots);
    roots.extend(rules.iter().cloned());
    roots.extend(skills.iter().cloned());
    roots.extend(cards.iter().cloned());

    let mut findings = Vec::new();
    let mut skipped_files = 0usize;

    for path in all_files {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            skipped_files += 1;
            continue;
        }
        let size = meta.len();
        let Some((root_id, relative, label)) = format_location(&path, &target_canon, &home, &roots)
        else {
            continue;
        };
        if always_loaded.contains(&path) && size > budget {
            findings.push(Finding {
                root_id: root_id.clone(),
                relative: relative.clone(),
                path: label.clone(),
                kind: "over-budget",
                detail: format!("{size} / {budget} bytes"),
            });
        }
        if size > INSPECTION_CEILING {
            skipped_files += 1;
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            skipped_files += 1;
            continue;
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            skipped_files += 1;
            continue;
        };
        if text.contains('\0') {
            skipped_files += 1;
            continue;
        }
        for m in find_matches(text, &retired_models, true) {
            findings.push(Finding {
                root_id: root_id.clone(),
                relative: relative.clone(),
                path: label.clone(),
                kind: "retired-model",
                detail: m,
            });
        }
        for t in find_matches(text, &retired_tools, false) {
            findings.push(Finding {
                root_id: root_id.clone(),
                relative: relative.clone(),
                path: label.clone(),
                kind: "retired-tool",
                detail: t,
            });
        }
    }

    let mut counts: BTreeMap<&'static str, usize> =
        BTreeMap::from([("filed", 0), ("existing", 0), ("failed", 0)]);
    let mut rows = Vec::with_capacity(findings.len());
    for f in &findings {
        let mut row = Map::new();
        row.insert("path".into(), Value::String(f.path.clone()));
        row.insert("kind".into(), Value::String(f.kind.to_string()));
        row.insert("detail".into(), Value::String(f.detail.clone()));
        if report {
            let (status, pid) = file_finding_proposal(&target_canon, f);
            *counts.entry(status).or_insert(0) += 1;
            row.insert("proposal_status".into(), Value::String(status.to_string()));
            row.insert(
                "proposal_id".into(),
                pid.map(Value::String).unwrap_or(Value::Null),
            );
        }
        rows.push(Value::Object(row));
    }

    let generated_at = Timestamp::now().isoformat();
    let result = json!({
        "generated_at": generated_at,
        "byte_budget": budget,
        "roster": roster_source,
        "skipped_files": skipped_files,
        "total": rows.len(),
        "counts": {
            "filed": counts["filed"],
            "existing": counts["existing"],
            "failed": counts["failed"],
        },
        "findings": rows,
    });

    if report {
        let report_rows: Vec<Value> = result["findings"]
            .as_array()
            .map(|arr| arr.iter().take(MAX_ROWS).cloned().collect())
            .unwrap_or_default();
        let report_block = json!({
            "generated_at": generated_at,
            "byte_budget": budget,
            "roster": roster_source,
            "skipped_files": skipped_files,
            "total": rows.len(),
            "counts": {
                "filed": counts["filed"],
                "existing": counts["existing"],
                "failed": counts["failed"],
            },
            "findings": report_rows,
        });
        merge_ratchet_report_block(&target_canon, "instruction_staleness", report_block)?;
    }

    if json_output {
        println!("{}", pyjson::dumps(&result, Style::Indent2));
    } else {
        println!(
            "instruction_staleness: findings={} byte_budget={} roster={} skipped_files={} filed={} existing={} failed={}",
            rows.len(),
            budget,
            roster_source,
            skipped_files,
            counts["filed"],
            counts["existing"],
            counts["failed"]
        );
        for f in findings.iter().take(MAX_ROWS) {
            println!(
                "  - {} {} {}",
                f.kind,
                field_fmt("path", &f.path),
                field_fmt("detail", &f.detail)
            );
        }
        if findings.len() > MAX_ROWS {
            println!("  - +{} more", findings.len() - MAX_ROWS);
        }
    }

    Ok(if counts["failed"] > 0 { 1 } else { 0 })
}
