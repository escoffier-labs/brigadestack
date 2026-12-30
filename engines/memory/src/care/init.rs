//! `brigade memory care init` (`memory_cmd.init`).

use crate::config::{CONFIG_REL_PATH, DEFAULT_OUTPUT_PATH, MemoryCareConfig};
use crate::fsio::{resolve, write_text_atomic};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};

const GITIGNORE_BEGIN: &str = "# >>> brigade managed >>>";
const GITIGNORE_END: &str = "# <<< brigade managed <<<";
const LEGACY_GITIGNORE_BEGIN: &str = "# >>> brigadestack managed >>>";
const LEGACY_GITIGNORE_END: &str = "# <<< brigadestack managed <<<";

const MEMORY_CARE_RUNBOOKS_REL: &str = ".brigade/memory-care/runbooks";

#[derive(Debug, Clone)]
pub struct InitResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

fn toml_str_list(values: &[String]) -> String {
    json!(values).to_string()
}

pub fn format_config(config: &MemoryCareConfig) -> String {
    [
        "# Local memory-care scanner config. Brigade scans and imports issues, but never edits cards automatically.".to_string(),
        format!("card_roots = {}", toml_str_list(&config.card_roots)),
        format!("index_paths = {}", toml_str_list(&config.index_paths)),
        format!("stale_after_days = {}", config.stale_after_days),
        format!("created_only_fresh_days = {}", config.created_only_fresh_days),
        format!("expiry_warning_days = {}", config.expiry_warning_days),
        format!("minimum_confidence = {}", json!(config.minimum_confidence)),
        format!(
            "require_evidence = {}",
            if config.require_evidence { "true" } else { "false" }
        ),
        format!("include_paths = {}", toml_str_list(&config.include_paths)),
        format!("exclude_paths = {}", toml_str_list(&config.exclude_paths)),
        format!("output_path = {}", json!(config.output_path)),
        format!("enabled_checks = {}", toml_str_list(&config.enabled_checks)),
        format!("max_card_bytes = {}", config.max_card_bytes),
        format!("read_only_paths = {}", toml_str_list(&config.read_only_paths)),
        String::new(),
    ]
    .join("\n")
}

fn build_default_gitignore_block() -> String {
    [
        GITIGNORE_BEGIN,
        "# Managed by `brigade init`. Edit between the markers to customize.",
        "# Re-running `brigade init` replaces only the content between markers.",
        "",
        "# Daily session logs are machine-local raw context.",
        "memory/20[0-9][0-9]-[0-1][0-9]-[0-3][0-9].md",
        "",
        "# Review inbox: ambiguous handoffs awaiting human triage.",
        "memory/handoff-inbox/",
        "",
        "# brigade local state (logs, scrub cache, dogfood runs, work sessions).",
        ".brigade/",
        "!.brigade/",
        ".brigade/*",
        ".brigade/receipt-signing-key",
        ".brigade/backups/",
        ".brigade/backups.toml",
        ".brigade/center/",
        ".brigade/context/",
        ".brigade/dogfood.toml",
        ".brigade/handoffs/",
        ".brigade/handoff-sources.json",
        ".brigade/learn/",
        ".brigade/projects.toml",
        ".brigade/release/",
        ".brigade/repos.toml",
        ".brigade/campaigns/",
        ".brigade/chat-surfaces.toml",
        ".brigade/daily.toml",
        ".brigade/memory-care.toml",
        ".brigade/node.toml",
        ".brigade/vault.toml",
        ".brigade/vault-index/",
        ".brigade/vault-propose/",
        ".brigade/reviews.toml",
        ".brigade/scanners.toml",
        ".brigade/security.toml",
        ".brigade/tools.toml",
        ".brigade/logs/",
        ".brigade/runs/",
        ".brigade/scrub-cache/",
        ".brigade/scanners/",
        ".brigade/security/",
        ".brigade/tools/",
        ".brigade/chat-memory-sweeps/",
        ".brigade/work/",
        "# The code graph index is derived from source and rebuilt by `brigade code sync`.",
        ".brigade/code-graph/",
        "# .brigade/mcp.json is the shared canonical MCP server catalog: keep it tracked.",
        "!.brigade/mcp.json",
        ".brigade/mcp/",
        "# .brigade/proof-policy.json is the tracked proof policy; runtime proof artifacts stay local.",
        "!.brigade/proof-policy.json",
        ".brigade/proof/",
        "",
        "# Generated tool projections are local harness state.",
        ".claude/commands/",
        ".codex/skills/",
        ".opencode/commands/",
        ".opencode/superpowers/",
        ".agents/commands/",
        ".agents/superpowers/",
        "# Legacy Antigravity projection paths (pre-#2810): can go after the next release.",
        ".antigravity/commands/",
        ".antigravity/superpowers/",
        ".pi/commands/",
        ".pi/superpowers/",
        ".cursor/rules/",
        ".cursor/skills/",
        ".aider/commands/",
        ".aider/skills/",
        ".goose/commands/",
        ".goose/skills/",
        ".continue/rules/",
        ".continue/skills/",
        ".copilot/instructions/",
        ".copilot/skills/",
        ".qwen/commands/",
        ".qwen/skills/",
        ".kimi/commands/",
        ".kimi/skills/",
        ".adal/commands/",
        ".adal/skills/",
        ".openhands/instructions/",
        ".openhands/skills/",
        ".grok/instructions/",
        ".grok/skills/",
        ".amp/instructions/",
        ".amp/skills/",
        ".crush/instructions/",
        ".crush/skills/",
        ".hermes/commands/",
        ".hermes/superpowers/",
        ".devin/skills/",
        ".openclaw/commands/",
        ".openclaw/superpowers/",
        ".mcp/",
        "scripts/*.md",
        GITIGNORE_END,
        "",
    ]
    .join("\n")
}

fn replace_managed_gitignore_blocks(existing: &str, block: &str) -> (String, bool) {
    let markers = [
        (GITIGNORE_BEGIN, GITIGNORE_END),
        (LEGACY_GITIGNORE_BEGIN, LEGACY_GITIGNORE_END),
    ];
    let mut output = String::new();
    let mut cursor = 0usize;
    let mut inserted = false;
    let mut replaced = false;
    loop {
        let mut next_block: Option<(usize, usize)> = None;
        for (begin, end) in markers {
            let Some(rel_start) = existing[cursor..].find(begin) else {
                continue;
            };
            let start = cursor + rel_start;
            let search_from = start + begin.len();
            let Some(rel_end) = existing[search_from..].find(end) else {
                continue;
            };
            let mut stop = search_from + rel_end + end.len();
            if existing[stop..].starts_with('\n') {
                stop += 1;
            }
            if next_block.is_none_or(|(s, _)| start < s) {
                next_block = Some((start, stop));
            }
        }
        let Some((start, stop)) = next_block else {
            output.push_str(&existing[cursor..]);
            break;
        };
        output.push_str(&existing[cursor..start]);
        if !inserted {
            output.push_str(block);
            inserted = true;
        }
        replaced = true;
        cursor = stop;
    }
    (output, replaced)
}

fn apply_gitignore(target: &Path) -> std::io::Result<()> {
    let block = build_default_gitignore_block();
    let gi = target.join(".gitignore");
    if crate::fsio::is_symlink(&gi) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing to write symlinked .gitignore",
        ));
    }
    if !gi.exists() {
        write_text_atomic(&gi, &block)?;
        return Ok(());
    }
    let existing = fs::read_to_string(&gi)?;
    let (new_text, replaced) = replace_managed_gitignore_blocks(&existing, &block);
    if replaced {
        write_text_atomic(&gi, &new_text)?;
        return Ok(());
    }
    let sep = if existing.ends_with('\n') { "" } else { "\n" };
    write_text_atomic(&gi, &format!("{existing}{sep}\n{block}"))?;
    Ok(())
}

pub fn init(target: &Path, force: bool, update_gitignore: bool, with_runbooks: bool) -> InitResult {
    let target = resolve(target);
    if !target.is_dir() {
        return InitResult {
            exit_code: 2,
            stdout: String::new(),
            stderr: format!("error: --target is not a directory: {}\n", target.display()),
        };
    }
    let path: PathBuf = target.join(CONFIG_REL_PATH);
    if (path.exists() || crate::fsio::is_symlink(&path)) && !force {
        return InitResult {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!(
                "error: memory-care config already exists: {}\n",
                path.display()
            ),
        };
    }
    if crate::care::has_symlink_component(&target, CONFIG_REL_PATH) {
        return InitResult {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!(
                "error: refusing symlink in memory-care config path: {}\n",
                path.display()
            ),
        };
    }
    let mut runbook_stdout = String::new();
    if with_runbooks {
        let published = crate::care::runbooks::ensure_memory_care_runbooks(&target, force);
        if published.exit_code != 0 {
            return InitResult {
                exit_code: published.exit_code,
                stdout: published.stdout,
                stderr: published.stderr,
            };
        }
        runbook_stdout = published.stdout;
    }
    if update_gitignore && crate::fsio::is_symlink(&target.join(".gitignore")) {
        return InitResult {
            exit_code: 1,
            stdout: String::new(),
            stderr: "error: refusing to write symlinked .gitignore\n".to_string(),
        };
    }
    if let Some(parent) = path.parent() {
        if let Err(e) = fs::create_dir_all(parent) {
            return InitResult {
                exit_code: 1,
                stdout: String::new(),
                stderr: format!("error: {e}\n"),
            };
        }
    }
    let fresh = !path.exists();
    let mut content = format_config(&MemoryCareConfig::default());
    if fresh {
        content.push_str("\n[verify]\nnew_workspace_version = 1\n");
    }
    if let Err(e) = write_text_atomic(&path, &content) {
        return InitResult {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("error: {e}\n"),
        };
    }
    if update_gitignore {
        if let Err(e) = apply_gitignore(&target) {
            return InitResult {
                exit_code: 1,
                stdout: String::new(),
                stderr: format!("error: {e}\n"),
            };
        }
    }
    let mut stdout = runbook_stdout;
    stdout.push_str(&format!(
        "memory_care_config: {}\noutput_path: {DEFAULT_OUTPUT_PATH}\n",
        path.display()
    ));
    if with_runbooks {
        stdout.push_str(&format!(
            "memory_care_runbooks: {}\n",
            target.join(MEMORY_CARE_RUNBOOKS_REL).display()
        ));
    }
    stdout.push_str("next_command: brigade memory care scan\n");
    InitResult {
        exit_code: 0,
        stdout,
        stderr: String::new(),
    }
}
