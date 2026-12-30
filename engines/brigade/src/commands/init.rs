//! `brigade init` command: materialize a selection into a target directory.
//!
//! Mirrors `src/brigade/cli/init.py`, `src/brigade/install.py`,
//! `src/brigade/selection.py`, `src/brigade/template_profiles.py`, and
//! `src/brigade/init_care.py`.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::IsTerminal;
use std::path::{Component, Path, PathBuf};

use brigade_memory::fsio::{is_symlink, resolve};
use brigade_memory::pyjson::{self, Style};
use brigade_verify_engine::sha256_hex;
use clap::{Args, ValueEnum};
use serde_json::{Map, Value, json};

use crate::CommandOutcome;
use crate::commands::expand_user;
use crate::commands::work_verify_push_gate_hook::py_repr;
use crate::hooks::install::{HooksScope, hooks_install, load_workspace_config};
use crate::work_mode::canonical_mode;

pub(crate) const KNOWN_DEPTHS: [&str; 2] = ["repo", "workspace"];

pub(crate) const KNOWN_HARNESSES: [&str; 20] = [
    "claude",
    "codex",
    "opencode",
    "antigravity",
    "pi",
    "cursor",
    "aider",
    "goose",
    "continue",
    "copilot",
    "qwen",
    "kimi",
    "adal",
    "openhands",
    "grok",
    "amp",
    "crush",
    "openclaw",
    "hermes",
    "devin",
];

pub(crate) const KNOWN_INCLUDES: [&str; 2] = ["publisher", "repo-extras"];

const HARNESS_PRIORITY: [&str; 5] = ["openclaw", "hermes", "claude", "codex", "this-repo"];
const DEFAULT_WIRED_SKILLS: [&str; 2] = ["brigade-work", "ultra-work-scout"];
const PROFILE_SNAPSHOT_SCHEMA: &str = "brigade.template_profile_snapshot.v1";
const PROFILE_SNAPSHOT_NAME: &str = "template-profile-snapshot.json";

const GITIGNORE_BEGIN: &str = "# >>> brigade gitignore block >>>";
const GITIGNORE_END: &str = "# <<< brigade gitignore block <<<";
const LEGACY_GITIGNORE_BEGIN: &str = "# >>> solo-mise gitignore block >>>";
const LEGACY_GITIGNORE_END: &str = "# <<< solo-mise gitignore block <<<";

const CURSOR_HOOK_EVENTS: [&str; 3] = ["sessionStart", "postToolUse", "sessionEnd"];
const CURSOR_LEGACY_HOOK_COMMAND: &str =
    "exec brigade work presence-hook --harness cursor --stdin --context cursor-work-loop";
const CURSOR_PROJECT_HOOK_COMMAND: &str =
    "exec brigade work presence-hook --harness cursor --stdin --context cursor-work-loop-project";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DepthChoice {
    Repo,
    Workspace,
}

impl DepthChoice {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Repo => "repo",
            Self::Workspace => "workspace",
        }
    }
}

#[derive(Debug, Args)]
#[command(about = "Materialize a selection into a target directory.")]
pub struct InitArgs {
    /// Where to install.
    #[arg(short = 't', long = "target", default_value = ".")]
    pub target: PathBuf,

    /// Overwrite existing template files. A wired SKILL.md is never overwritten.
    #[arg(long = "force")]
    pub force: bool,

    /// Override the safety guard that refuses to install directly into $HOME.
    #[arg(long = "allow-home")]
    pub allow_home: bool,

    /// Do not create or update the target's .gitignore.
    #[arg(long = "no-gitignore")]
    pub no_gitignore: bool,

    /// Do not install built-in work-loop skills into harness skill dirs.
    #[arg(long = "no-wire")]
    pub no_wire: bool,

    /// Write Brigade ignores to .git/info/exclude (local-only) instead of .gitignore.
    #[arg(long = "git-exclude")]
    pub git_exclude: bool,

    /// Show what would happen without writing files.
    #[arg(long = "dry-run")]
    pub dry_run: bool,

    /// Do not turn on extras or install the care schedule.
    #[arg(long = "no-care")]
    pub no_care: bool,

    /// Print one machine-readable JSON result on stdout (install narration moves to stderr).
    #[arg(long = "json")]
    pub json: bool,

    /// Named bundled template profile (e.g. repo-claude). Mutually exclusive with --depth and --harnesses.
    #[arg(long = "profile")]
    pub profile: Option<String>,

    /// Install depth: 'repo' (minimal) or 'workspace' (full home).
    #[arg(long = "depth", value_enum)]
    pub depth: Option<DepthChoice>,

    /// Comma-separated harness ids, or 'none' for a generic install.
    #[arg(long = "harnesses")]
    pub harnesses: Option<String>,

    /// Override the canonical memory owner. Must be 'this-repo' or one of --harnesses.
    #[arg(long = "owner")]
    pub owner: Option<String>,

    /// Optional add-on ('publisher', 'repo-extras'). May be repeated.
    #[arg(long = "include")]
    pub includes: Vec<String>,

    /// Repo depth: also install the full kit (rules/, hooks/pre-push, INSTALL_FOR_AGENTS.md).
    #[arg(long = "full")]
    pub full: bool,

    /// Off mode (default for fresh workspaces): keep shared context and optional manual verification receipts.
    #[arg(long = "off", visible_alias = "yolo", group = "work_mode_flag")]
    pub off: bool,

    /// Strict mode: route checks through `brigade work verify run` and enable the Stop receipt gate.
    #[arg(long = "strict", visible_alias = "engineer", group = "work_mode_flag")]
    pub strict: bool,

    /// Observe mode: no verification enforcement.
    #[arg(long = "observe", group = "work_mode_flag")]
    pub observe: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Selection {
    depth: String,
    harnesses: Vec<String>,
    owner: String,
    includes: Vec<String>,
}

#[derive(Debug, Clone)]
struct ManifestFile {
    src: String,
    dst: String,
    depth: Option<String>,
    mode: Option<String>,
}

pub(crate) fn writer_inbox(harness: &str) -> Option<&'static str> {
    match harness {
        "claude" => Some(".claude/memory-handoffs"),
        "codex" => Some(".codex/memory-handoffs"),
        "opencode" => Some(".opencode/memory-handoffs"),
        "antigravity" => Some(".antigravity/memory-handoffs"),
        "pi" => Some(".pi/memory-handoffs"),
        "cursor" => Some(".cursor/memory-handoffs"),
        "aider" => Some(".aider/memory-handoffs"),
        "goose" => Some(".goose/memory-handoffs"),
        "continue" => Some(".continue/memory-handoffs"),
        "copilot" => Some(".copilot/memory-handoffs"),
        "qwen" => Some(".qwen/memory-handoffs"),
        "kimi" => Some(".kimi/memory-handoffs"),
        "adal" => Some(".adal/memory-handoffs"),
        "openhands" => Some(".openhands/memory-handoffs"),
        "grok" => Some(".grok/memory-handoffs"),
        "amp" => Some(".amp/memory-handoffs"),
        "crush" => Some(".crush/memory-handoffs"),
        "hermes" => Some(".hermes/memory-handoffs"),
        "devin" => Some(".devin/memory-handoffs"),
        _ => None,
    }
}

pub(crate) fn harness_skill_base(harness: &str) -> Option<&'static str> {
    Some(match harness {
        "antigravity" => ".agents/skills",
        "claude" => ".claude/skills",
        "codex" => ".codex/skills",
        "opencode" => ".opencode/skills",
        "pi" => ".pi/skills",
        "cursor" => ".cursor/skills",
        "aider" => ".aider/skills",
        "goose" => ".goose/skills",
        "continue" => ".continue/skills",
        "copilot" => ".copilot/skills",
        "qwen" => ".qwen/skills",
        "kimi" => ".kimi/skills",
        "adal" => ".adal/skills",
        "openhands" => ".openhands/skills",
        "grok" => ".grok/skills",
        "amp" => ".amp/skills",
        "crush" => ".crush/skills",
        "openclaw" => ".openclaw/skills",
        "hermes" => ".hermes/skills",
        "devin" => ".devin/skills",
        _ => return None,
    })
}

fn skill_install_rel(harness: &str, skill_id: &str) -> Option<String> {
    let base = harness_skill_base(harness)?;
    Some(format!("{base}/{skill_id}"))
}

fn harness_memory_owner(harness: &str) -> String {
    match harness {
        "openclaw" => "OpenClaw".to_string(),
        "hermes" => "Hermes".to_string(),
        "generic" | "this-repo" => {
            "this repo's memory directory until an orchestrator ingests it".to_string()
        }
        "this-workspace" => "this workspace's memory directory".to_string(),
        other => other.to_string(),
    }
}

fn py_tuple_repr(items: &[&str]) -> String {
    let inner = items
        .iter()
        .map(|item| py_repr(item))
        .collect::<Vec<_>>()
        .join(", ");
    format!("({inner})")
}

fn py_list_repr(items: &[String]) -> String {
    let inner = items
        .iter()
        .map(|item| py_repr(item))
        .collect::<Vec<_>>()
        .join(", ");
    format!("[{inner}]")
}

fn resolve_owner(harnesses: &[String], override_owner: Option<&str>) -> Result<String, String> {
    if let Some(owner) = override_owner {
        if owner == "this-repo" {
            return Ok(owner.to_string());
        }
        if !harnesses.iter().any(|item| item == owner) {
            return Err(format!(
                "owner override {} not in selected harnesses {}",
                py_repr(owner),
                py_list_repr(harnesses)
            ));
        }
        return Ok(owner.to_string());
    }
    for candidate in HARNESS_PRIORITY {
        if candidate == "this-repo" {
            continue;
        }
        if harnesses.iter().any(|item| item == candidate) {
            return Ok(candidate.to_string());
        }
    }
    Ok("this-repo".to_string())
}

impl Selection {
    fn validate(&self) -> Result<(), String> {
        if !KNOWN_DEPTHS.contains(&self.depth.as_str()) {
            return Err(format!(
                "unknown depth: {} (valid: {})",
                py_repr(&self.depth),
                py_tuple_repr(&KNOWN_DEPTHS)
            ));
        }
        for harness in &self.harnesses {
            if !KNOWN_HARNESSES.contains(&harness.as_str()) {
                return Err(format!(
                    "unknown harness: {} (valid: {})",
                    py_repr(harness),
                    py_tuple_repr(&KNOWN_HARNESSES)
                ));
            }
        }
        for inc in &self.includes {
            if !KNOWN_INCLUDES.contains(&inc.as_str()) {
                return Err(format!(
                    "unknown include: {} (valid: {})",
                    py_repr(inc),
                    py_tuple_repr(&KNOWN_INCLUDES)
                ));
            }
        }
        if self.owner != "this-repo" && !self.harnesses.iter().any(|h| h == &self.owner) {
            return Err(format!(
                "owner {} not in selected harnesses {}",
                py_repr(&self.owner),
                py_list_repr(&self.harnesses)
            ));
        }
        Ok(())
    }
}

fn requested_work_mode(args: &InitArgs) -> Option<&'static str> {
    if args.off {
        Some("off")
    } else if args.strict {
        Some("strict")
    } else if args.observe {
        Some("observe")
    } else {
        None
    }
}

fn resolve_target_path(raw: &Path) -> PathBuf {
    resolve(&expand_user(raw))
}

fn resolve_home_dir() -> Option<PathBuf> {
    let raw = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())?;
    Some(resolve(Path::new(&raw)))
}

fn is_safe_shell_arg(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '/' | '.' | '_' | '-' | ':' | '@'))
}

fn quote_shell_arg(value: &str) -> String {
    if is_safe_shell_arg(value) {
        value.to_string()
    } else if value
        .chars()
        .any(|ch| ch == '\0' || ch == '\n' || ch == '\r')
    {
        "<target>".to_string()
    } else {
        format!("'{}'", value.replace('\'', "'\"'\"'"))
    }
}

fn care_command(target: &Path) -> String {
    let rendered = target.to_string_lossy();
    format!(
        "brigade care install --target {}",
        quote_shell_arg(&rendered)
    )
}

fn care_plan(target: &Path) -> Value {
    json!({
        "care": {
            "status": "dry-run",
            "command": care_command(target),
        }
    })
}

fn care_skipped(target: &Path, reason: &str) -> Value {
    json!({
        "care": {
            "status": "skipped",
            "reason": reason,
            "command": care_command(target),
        }
    })
}

fn care_not_run(reason: &str) -> Value {
    json!({
        "care": {
            "status": "not-run",
            "reason": reason,
        }
    })
}

pub(crate) fn extract_care_install_error(out: &CommandOutcome, fallback: &str) -> String {
    if let Some(line) = out
        .stderr
        .as_deref()
        .and_then(|s| s.lines().find(|l| !l.trim().is_empty()))
        .map(str::trim)
    {
        return line.to_string();
    }
    if let Some(stdout) = out.stdout.as_deref() {
        if let Ok(val) = serde_json::from_str::<Value>(stdout) {
            if let Some(errors) = val.get("systemctl_errors").and_then(Value::as_array) {
                let msgs: Vec<&str> = errors
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if !msgs.is_empty() {
                    return msgs.join("; ");
                }
            }
            for key in ["error", "reason", "detail"] {
                if let Some(msg) = val
                    .get(key)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return msg.to_string();
                }
            }
        }
        if let Some(line) = stdout
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !matches!(*l, "{" | "}" | "[" | "]"))
        {
            return line.to_string();
        }
    }
    fallback.to_string()
}

fn care_run(target: &Path) -> Value {
    use crate::commands::care::{CareArgs, CareBackend, CareCommand, CareInstallArgs};
    let out = crate::commands::care::dispatch(&CareArgs {
        command: CareCommand::Install(CareInstallArgs {
            target: target.to_path_buf(),
            backend: CareBackend::Auto,
            dry_run: false,
            no_enable: false,
            adopt: false,
            json: true,
            entry_ids: Vec::new(),
            schedule_specs: Vec::new(),
            reflect_auto_apply: false,
            scope: None,
        }),
    });
    if out.exit_code == 0 {
        return json!({
            "care": {
                "status": "installed",
                "command": care_command(target),
            }
        });
    }
    let reason = extract_care_install_error(&out, "care schedule install failed");
    json!({
        "care": {
            "status": "failed",
            "reason": reason,
            "command": care_command(target),
        }
    })
}

fn append_care_report(care_obj: &Value, stdout: &mut Vec<String>, stderr: &mut Vec<String>) {
    let Some(care) = care_obj.get("care").and_then(Value::as_object) else {
        return;
    };
    let status = care.get("status").and_then(Value::as_str).unwrap_or("");
    let command = care.get("command").and_then(Value::as_str).unwrap_or("");
    let reason = care
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("unknown error");
    match status {
        "installed" => {
            stdout.push(format!("brigade: care schedule installed ({command})"));
        }
        "dry-run" => {
            stdout.push(format!(
                "brigade: [dry-run] would install the care schedule ({command}); skip with --no-care"
            ));
        }
        "skipped" => {
            stdout.push(format!(
                "brigade: care schedule skipped ({reason}). Install the schedule later with `{command}`"
            ));
        }
        "not-run" => {}
        _ => {
            stderr.push(format!(
                "warning: care schedule not installed ({reason}); run `{command}` later"
            ));
        }
    }
}

fn resolve_templates_root() -> Result<PathBuf, String> {
    if let Some(raw) = env::var_os("BRIGADE_TEMPLATES_DIR") {
        let candidate = PathBuf::from(&raw);
        if candidate.is_dir() {
            return Ok(resolve(&candidate));
        }
        return Err(format!(
            "BRIGADE_TEMPLATES_DIR is not a directory: {}",
            candidate.display()
        ));
    }

    if let Ok(exe) = env::current_exe() {
        for ancestor in exe.ancestors().skip(1) {
            let candidate = ancestor.join("src/brigade/templates");
            if candidate.is_dir() {
                return Ok(resolve(&candidate));
            }
        }
    }

    let manifest_fallback =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../src/brigade/templates");
    if manifest_fallback.is_dir() {
        return Ok(resolve(&manifest_fallback));
    }

    Err("unable to locate Brigade templates directory (set BRIGADE_TEMPLATES_DIR)".to_string())
}

fn confined_relative_path(root: &Path, relative: &str) -> Result<PathBuf, String> {
    let rel_path = Path::new(relative);
    if rel_path.is_absolute() {
        return Err(format!("template path must be relative: {relative}"));
    }
    for component in rel_path.components() {
        match component {
            Component::Normal(_) | Component::CurDir => {}
            _ => {
                return Err(format!("template path escapes the data root: {relative}"));
            }
        }
    }
    let resolved_root = resolve(root);
    let candidate = resolve(&resolved_root.join(rel_path));
    if !candidate.starts_with(&resolved_root) {
        return Err(format!("template path escapes the data root: {relative}"));
    }
    Ok(candidate)
}

type ManifestBundle = (Vec<ManifestFile>, Vec<String>, Vec<String>);

fn load_layered_manifest(
    root: &Path,
    kind: &str,
    manifest_id: &str,
    visited: &mut BTreeSet<String>,
) -> Result<ManifestBundle, String> {
    let key = format!("{kind}/{manifest_id}");
    if !visited.insert(key.clone()) {
        return Err(format!("cyclic template manifest inheritance: {key}"));
    }
    let path = confined_relative_path(root, &format!("{kind}/{manifest_id}.json"))?;
    if !path.is_file() {
        return Err(format!(
            "Unknown {kind}: {manifest_id} (looked at {})",
            path.display()
        ));
    }
    let raw = fs::read_to_string(&path)
        .map_err(|err| format!("failed to read manifest {}: {err}", path.display()))?;
    let payload: Value = serde_json::from_str(&raw)
        .map_err(|err| format!("invalid JSON in manifest {}: {err}", path.display()))?;
    let Some(obj) = payload.as_object() else {
        return Err(format!("manifest {} must be a JSON object", path.display()));
    };

    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let mut notes = Vec::new();

    if let Some(parent_id) = obj.get("extends").and_then(Value::as_str) {
        let (p_files, p_dirs, p_notes) = load_layered_manifest(root, kind, parent_id, visited)?;
        files.extend(p_files);
        dirs.extend(p_dirs);
        notes.extend(p_notes);
    }

    if let Some(arr) = obj.get("files").and_then(Value::as_array) {
        for item in arr {
            let Some(entry) = item.as_object() else {
                continue;
            };
            let Some(src) = entry.get("src").and_then(Value::as_str) else {
                continue;
            };
            let Some(dst) = entry.get("dst").and_then(Value::as_str) else {
                continue;
            };
            files.push(ManifestFile {
                src: src.to_string(),
                dst: dst.to_string(),
                depth: entry.get("depth").and_then(Value::as_str).map(String::from),
                mode: entry.get("mode").and_then(Value::as_str).map(String::from),
            });
        }
    }
    if let Some(arr) = obj.get("dirs").and_then(Value::as_array) {
        for item in arr {
            if let Some(dir) = item.as_str() {
                dirs.push(dir.to_string());
            }
        }
    }
    if let Some(arr) = obj.get("post_install_notes").and_then(Value::as_array) {
        for item in arr {
            if let Some(note) = item.as_str() {
                notes.push(note.to_string());
            }
        }
    }

    Ok((files, dirs, notes))
}

fn resolve_manifests(root: &Path, selection: &Selection) -> Result<ManifestBundle, String> {
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let mut notes = Vec::new();

    let (d_files, d_dirs, d_notes) =
        load_layered_manifest(root, "depth", &selection.depth, &mut BTreeSet::new())?;
    files.extend(d_files);
    dirs.extend(d_dirs);
    notes.extend(d_notes);

    for harness in &selection.harnesses {
        let (h_files, h_dirs, h_notes) =
            load_layered_manifest(root, "harnesses", harness, &mut BTreeSet::new())?;
        files.extend(h_files);
        dirs.extend(h_dirs);
        notes.extend(h_notes);
    }

    for include in &selection.includes {
        let (i_files, i_dirs, i_notes) =
            load_layered_manifest(root, "includes", include, &mut BTreeSet::new())?;
        files.extend(i_files);
        dirs.extend(i_dirs);
        notes.extend(i_notes);
    }

    // Filter by optional depth and deduplicate by dst (last-wins, preserving order).
    let mut order: Vec<String> = Vec::new();
    let mut by_dst: BTreeMap<String, ManifestFile> = BTreeMap::new();
    for entry in files {
        if entry
            .depth
            .as_deref()
            .is_some_and(|d| d != selection.depth.as_str())
        {
            continue;
        }
        if !by_dst.contains_key(&entry.dst) {
            order.push(entry.dst.clone());
        }
        by_dst.insert(entry.dst.clone(), entry);
    }
    let deduped_files = order
        .into_iter()
        .filter_map(|dst| by_dst.remove(&dst))
        .collect();
    let deduped_dirs = dirs
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    Ok((deduped_files, deduped_dirs, notes))
}

fn resolve_profile(root: &Path, profile_name: &str) -> Result<Selection, (bool, String)> {
    let snapshot_path = root.join(PROFILE_SNAPSHOT_NAME);
    let raw = fs::read_to_string(&snapshot_path).map_err(|_| {
        (
            false,
            format!(
                "template profile snapshot could not be loaded: {}",
                snapshot_path.display()
            ),
        )
    })?;
    let payload: Value = serde_json::from_str(&raw).map_err(|_| {
        (
            false,
            format!(
                "template profile snapshot could not be loaded: {}",
                snapshot_path.display()
            ),
        )
    })?;
    let Some(obj) = payload.as_object() else {
        return Err((
            false,
            format!("template profile snapshot schema must be {PROFILE_SNAPSHOT_SCHEMA}"),
        ));
    };
    if obj.get("schema").and_then(Value::as_str) != Some(PROFILE_SNAPSHOT_SCHEMA) {
        return Err((
            false,
            format!("template profile snapshot schema must be {PROFILE_SNAPSHOT_SCHEMA}"),
        ));
    }
    let Some(profiles) = obj.get("profiles").and_then(Value::as_object) else {
        return Err((
            false,
            "template profile snapshot profiles must be an object".to_string(),
        ));
    };
    let Some(profile_obj) = profiles.get(profile_name).and_then(Value::as_object) else {
        return Err((
            true,
            format!("unknown template profile: {}", py_repr(profile_name)),
        ));
    };
    let Some(sel_obj) = profile_obj.get("selection").and_then(Value::as_object) else {
        return Err((
            false,
            format!(
                "profile {} selection must be an object",
                py_repr(profile_name)
            ),
        ));
    };
    let depth = sel_obj
        .get("depth")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            (
                false,
                "profile selection.depth must be a string".to_string(),
            )
        })?
        .to_string();
    let harnesses = sel_obj
        .get("harnesses")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            (
                false,
                "profile selection.harnesses must be a string list".to_string(),
            )
        })?
        .iter()
        .map(|item| {
            item.as_str().map(String::from).ok_or_else(|| {
                (
                    false,
                    "profile selection.harnesses must be a string list".to_string(),
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let owner = sel_obj
        .get("owner")
        .and_then(Value::as_str)
        .unwrap_or("this-repo")
        .to_string();
    let includes = sel_obj
        .get("includes")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|item| {
                    item.as_str().map(String::from).ok_or_else(|| {
                        (
                            false,
                            "profile selection.includes must be a string list".to_string(),
                        )
                    })
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?
        .unwrap_or_default();

    let sel = Selection {
        depth,
        harnesses,
        owner,
        includes,
    };
    sel.validate().map_err(|err| (false, err))?;
    Ok(sel)
}

fn is_text_template(src: &str) -> bool {
    matches!(
        Path::new(src)
            .extension()
            .and_then(|ext| ext.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("md" | "txt")
    )
}

fn is_skill_md(dst: &str) -> bool {
    let parts: Vec<&str> = Path::new(dst)
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    parts.len() >= 2 && parts.last() == Some(&"SKILL.md")
}

fn build_render_context(selection: &Selection) -> BTreeMap<&'static str, String> {
    let owner_label = harness_memory_owner(&selection.owner);
    let mut inboxes: Vec<&str> = selection
        .harnesses
        .iter()
        .filter_map(|h| writer_inbox(h))
        .collect();
    if let Some(owner_inbox) = writer_inbox(&selection.owner) {
        inboxes.retain(|item| *item != owner_inbox);
        inboxes.insert(0, owner_inbox);
    }
    if inboxes.is_empty() {
        inboxes.push(".claude/memory-handoffs");
    }
    let mut ctx = BTreeMap::new();
    ctx.insert("memory_owner", selection.owner.clone());
    ctx.insert("memory_owner_name", owner_label);
    ctx.insert("harness", selection.owner.clone());
    ctx.insert("handoff_inbox", format!("{}/", inboxes[0]));
    ctx.insert(
        "handoff_inboxes",
        inboxes
            .iter()
            .map(|p| format!("`{p}/`"))
            .collect::<Vec<_>>()
            .join(", "),
    );
    ctx
}

fn render_template(text: &str, context: &BTreeMap<&'static str, String>) -> String {
    let mut rendered = text.replace("\r\n", "\n").replace('\r', "\n");
    for (key, value) in context {
        rendered = rendered.replace(&format!("{{{{{key}}}}}"), value);
    }
    rendered
}

fn canonical_template_bytes(path: &Path) -> Result<Vec<u8>, String> {
    let data = fs::read(path)
        .map_err(|err| format!("failed to read template {}: {err}", path.display()))?;
    match std::str::from_utf8(&data) {
        Ok(text) => Ok(text.replace("\r\n", "\n").replace('\r', "\n").into_bytes()),
        Err(_) => Ok(data),
    }
}

fn has_symlink_component(root: &Path, rel: &Path) -> bool {
    let mut cur = root.to_path_buf();
    for component in rel.components() {
        if let Component::Normal(part) = component {
            cur.push(part);
            if is_symlink(&cur) {
                return true;
            }
        }
    }
    false
}

fn writer_inbox_gitignore_lines(inbox: &str) -> Vec<String> {
    let parts: Vec<&str> = Path::new(inbox)
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    if parts.len() < 2 {
        return vec![
            format!("{inbox}/*"),
            format!("!{inbox}/TEMPLATE.md"),
            format!("!{inbox}/.gitkeep"),
        ];
    }
    let harness_root = parts[0];
    vec![
        format!("!{harness_root}/"),
        format!("{harness_root}/*"),
        format!("!{inbox}/"),
        format!("{inbox}/*"),
        format!("!{inbox}/TEMPLATE.md"),
        format!("!{inbox}/.gitkeep"),
    ]
}

fn build_gitignore_block(selection: &Selection) -> String {
    let mut lines: Vec<String> = vec![
        GITIGNORE_BEGIN.to_string(),
        "# Managed by `brigade init`. Edit between the markers to customize.".to_string(),
        "# Re-running `brigade init` replaces only the content between markers.".to_string(),
        String::new(),
    ];
    for harness in &selection.harnesses {
        if let Some(inbox) = writer_inbox(harness) {
            lines.push(format!(
                "# {harness}: handoffs are session-local and may contain private context."
            ));
            lines.extend(writer_inbox_gitignore_lines(inbox));
            lines.push(String::new());
        }
    }
    let tail = [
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
    ];
    lines.extend(tail.into_iter().map(String::from));
    lines.join("\n")
}

fn git_info_dir(target: &Path) -> Option<PathBuf> {
    let git_path = target.join(".git");
    if git_path.is_dir() {
        return Some(git_path.join("info"));
    }
    if git_path.is_file() {
        let content = fs::read_to_string(&git_path).ok()?;
        let trimmed = content.trim();
        if let Some(rest) = trimmed.strip_prefix("gitdir:") {
            let mut gitdir = PathBuf::from(rest.trim());
            if !gitdir.is_absolute() {
                gitdir = resolve(&target.join(gitdir));
            }
            if gitdir.is_dir() {
                return Some(gitdir.join("info"));
            }
        }
    }
    None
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
            if let Some(rel_start) = existing[cursor..].find(begin) {
                let start = cursor + rel_start;
                let after_begin = start + begin.len();
                if let Some(rel_end) = existing[after_begin..].find(end) {
                    let stop = after_begin + rel_end + end.len();
                    if next_block.is_none_or(|(best_start, _)| start < best_start) {
                        next_block = Some((start, stop));
                    }
                }
            }
        }
        let Some((start, stop)) = next_block else {
            break;
        };
        output.push_str(&existing[cursor..start]);
        if !inserted {
            output.push_str(block);
            inserted = true;
        }
        cursor = stop;
        replaced = true;
    }

    if !replaced {
        return (existing.to_string(), false);
    }
    output.push_str(&existing[cursor..]);
    (output, true)
}

fn write_repo_bytes_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "destination has no parent directory",
        )
    })?;
    fs::create_dir_all(parent)?;
    let existing_mode: Option<u32> = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::symlink_metadata(path)
                .ok()
                .filter(|m| !m.file_type().is_symlink())
                .map(|m| m.permissions().mode() & 0o7777)
        }
        #[cfg(not(unix))]
        {
            None
        }
    };
    let pid = std::process::id();
    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("brigade");
    let mut attempt = 0u32;
    let (mut file, tmp_path) = loop {
        let candidate = parent.join(format!(".{base_name}.tmp.{pid}.{attempt}"));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => break (f, candidate),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists && attempt < 128 => {
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    };
    use std::io::Write;
    let write_res = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = existing_mode.unwrap_or(0o644);
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode))?;
        }
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

fn write_repo_text_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    write_repo_bytes_atomic(path, text.as_bytes())
}

fn apply_gitignore(
    target: &Path,
    selection: &Selection,
    use_git_exclude: bool,
) -> Result<String, String> {
    let block = build_gitignore_block(selection);
    let exclude_dir = if use_git_exclude {
        let git_path = target.join(".git");
        if is_symlink(&git_path) {
            return Err(format!(
                "refusing to write git info/exclude through symlink: {}",
                git_path.display()
            ));
        }
        git_info_dir(target)
    } else {
        None
    };
    let (gi_path, location) = if let Some(dir) = exclude_dir {
        if is_symlink(&dir) {
            return Err(format!(
                "refusing to write git info/exclude through symlink: {}",
                dir.display()
            ));
        }
        fs::create_dir_all(&dir)
            .map_err(|err| format!("failed to create {}: {err}", dir.display()))?;
        let exclude_path = dir.join("exclude");
        if is_symlink(&exclude_path) {
            return Err(format!(
                "refusing to write git info/exclude through symlink: {}",
                exclude_path.display()
            ));
        }
        let resolved_dir = resolve(&dir);
        let resolved_exclude = resolve(&exclude_path);
        if !resolved_exclude.starts_with(&resolved_dir) {
            return Err(format!(
                "refusing to write git info/exclude outside gitdir: {}",
                exclude_path.display()
            ));
        }
        (exclude_path, "git info/exclude")
    } else {
        if has_symlink_component(target, Path::new(".gitignore")) {
            return Err(format!(
                "refusing to write .gitignore through symlink: {}",
                target.join(".gitignore").display()
            ));
        }
        (target.join(".gitignore"), ".gitignore")
    };
    if !gi_path.exists() {
        write_repo_text_atomic(&gi_path, &block)
            .map_err(|err| format!("failed to write {}: {err}", gi_path.display()))?;
        return Ok(format!("created ({location})"));
    }
    let existing = fs::read_to_string(&gi_path)
        .map_err(|err| format!("failed to read {}: {err}", gi_path.display()))?;
    let (new_text, replaced) = replace_managed_gitignore_blocks(&existing, &block);
    let final_text = if replaced {
        new_text
    } else {
        let sep = if existing.ends_with('\n') { "" } else { "\n" };
        format!("{existing}{sep}\n{block}")
    };
    write_repo_text_atomic(&gi_path, &final_text)
        .map_err(|err| format!("failed to write {}: {err}", gi_path.display()))?;
    Ok(format!("updated ({location})"))
}

fn write_merged_config(
    target: &Path,
    selection: &Selection,
    new_workspace: bool,
    requested_mode: Option<&str>,
    stderr: &mut Vec<String>,
) -> Result<String, String> {
    let cfg_path = target.join(".brigade/config.json");
    let legacy_path = target.join(".solo-mise/config.json");
    let read_path = if cfg_path.is_file() {
        Some(&cfg_path)
    } else if legacy_path.is_file() {
        Some(&legacy_path)
    } else {
        None
    };

    let mut obj = match read_path {
        Some(path) => match fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')).ok())
        {
            Some(Value::Object(map)) if map.get("version").and_then(Value::as_i64) == Some(1) => {
                map
            }
            _ => {
                stderr.push(
                    "warning: replacing unreadable .brigade/config.json (invalid JSON or unsupported version)"
                        .to_string(),
                );
                Map::new()
            }
        },
        None => Map::new(),
    };

    let existing_mode = obj
        .get("work")
        .and_then(Value::as_object)
        .and_then(|w| w.get("mode"))
        .and_then(Value::as_str)
        .and_then(canonical_mode);

    let default_mode = if new_workspace { "off" } else { "strict" };
    let final_mode = requested_mode
        .or(existing_mode)
        .unwrap_or(default_mode)
        .to_string();

    obj.insert("version".to_string(), json!(1));
    obj.insert("depth".to_string(), json!(selection.depth));
    obj.insert("harnesses".to_string(), json!(selection.harnesses));
    obj.insert("owner".to_string(), json!(selection.owner));
    obj.insert("includes".to_string(), json!(selection.includes));

    let work_map = obj
        .entry("work".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Value::Object(map) = work_map {
        map.insert("mode".to_string(), json!(final_mode));
    } else {
        *work_map = json!({ "mode": final_mode });
    }

    if has_symlink_component(target, Path::new(".brigade/config.json")) {
        return Err(format!(
            "refusing to write Brigade config through symlink: {}",
            cfg_path.display()
        ));
    }
    let rendered = format!("{}\n", pyjson::dumps(&Value::Object(obj), Style::Indent2));
    write_repo_text_atomic(&cfg_path, &rendered)
        .map_err(|err| format!("failed to write {}: {err}", cfg_path.display()))?;
    Ok(final_mode)
}

fn seed_new_workspace_reflect_policy(target: &Path) -> Result<(), String> {
    let seed_files = [
        (
            ".brigade/new-workspace.v1.json",
            json!({
                "schema": "brigade.new-workspace.v1",
                "reflect_auto_apply": true
            }),
        ),
        (
            ".brigade/memory/reflect/policy.json",
            json!({
                "schema": "brigade.memory-reflect-policy.v1",
                "auto_apply": true,
                "tier0_op_classes": ["append_evidence", "merge_exact_duplicates", "anchor_blocks"]
            }),
        ),
    ];
    for (rel, value) in seed_files {
        let rel_path = Path::new(rel);
        let path = target.join(rel_path);
        if is_symlink(&path) || has_symlink_component(target, rel_path) {
            return Err(format!(
                "refusing to write reflect policy through symlink: {}",
                path.display()
            ));
        }
        if path.exists() {
            continue;
        }
        let rendered = format!("{}\n", pyjson::dumps(&value, Style::Indent2));
        write_repo_text_atomic(&path, &rendered)
            .map_err(|err| format!("failed to write {}: {err}", path.display()))?;
    }
    Ok(())
}

fn infer_harness_and_skill_id(rel_dst: &str) -> (String, String) {
    let normalized = rel_dst.replace('\\', "/");
    for harness in KNOWN_HARNESSES {
        if let Some(base) = harness_skill_base(harness) {
            let prefix = format!("{base}/");
            if let Some(rest) = normalized.strip_prefix(&prefix) {
                if let Some(skill_id) = rest.strip_suffix("/SKILL.md") {
                    return ((*harness).to_string(), skill_id.to_string());
                }
            }
        }
    }
    let skill_id = Path::new(&normalized)
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_string();
    ("workspace".to_string(), skill_id)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WireOutcome {
    Written,
    Identical,
    Edited,
    Symlinked,
    Blocked,
}

fn wire_skill_file(
    target: &Path,
    rel_dst: &str,
    harness: &str,
    skill_id: &str,
    content: &str,
    wired_records: &mut Map<String, Value>,
    stderr: &mut Vec<String>,
) -> WireOutcome {
    let rel_path = Path::new(rel_dst);
    if has_symlink_component(target, rel_path) {
        stderr.push(format!(
            "brigade: kept symlinked skill path untouched: {rel_dst}"
        ));
        return WireOutcome::Symlinked;
    }
    let dst = target.join(rel_path);
    let normalized = content.replace("\r\n", "\n");
    let digest = sha256_hex(normalized.as_bytes());
    if dst.exists() {
        if !dst.is_file() {
            return WireOutcome::Blocked;
        }
        let Ok(existing) = fs::read_to_string(&dst) else {
            return WireOutcome::Blocked;
        };
        let existing_norm = existing.replace("\r\n", "\n");
        if existing_norm == normalized {
            return WireOutcome::Identical;
        }
        stderr.push(format!(
            "brigade: kept existing edited skill untouched: {rel_dst}"
        ));
        return WireOutcome::Edited;
    }
    if let Err(err) = write_repo_text_atomic(&dst, &normalized) {
        stderr.push(format!("warning: unable to write skill {rel_dst}: {err}"));
        return WireOutcome::Blocked;
    }
    wired_records.insert(
        rel_dst.to_string(),
        json!({
            "harness": harness,
            "skill_id": skill_id,
            "sha256": digest,
            "brigade_version": crate::VERSION,
            "template_sha256": digest,
        }),
    );
    WireOutcome::Written
}

fn install_cursor_project_presence_hooks(target: &Path) -> Result<(), String> {
    let rel = Path::new(".cursor/hooks.json");
    if has_symlink_component(target, rel) {
        return Err("refusing to write .cursor/hooks.json through a symlink".to_string());
    }
    let hooks_path = target.join(rel);
    let mut root = if hooks_path.is_file() {
        let raw = fs::read_to_string(&hooks_path).map_err(|err| err.to_string())?;
        let parsed: Value = serde_json::from_str(&raw).map_err(|err| err.to_string())?;
        parsed
            .as_object()
            .cloned()
            .ok_or_else(|| "hooks.json root must be an object".to_string())?
    } else {
        let mut map = Map::new();
        map.insert("version".to_string(), json!(1));
        map
    };

    if !root.contains_key("version") {
        root.insert("version".to_string(), json!(1));
    }
    let hooks_val = root
        .entry("hooks".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let hooks_obj = hooks_val
        .as_object_mut()
        .ok_or_else(|| "hooks.json 'hooks' field must be an object".to_string())?;

    let managed_entry = json!({ "command": CURSOR_PROJECT_HOOK_COMMAND });
    for event in CURSOR_HOOK_EVENTS {
        let list = hooks_obj
            .entry(event.to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        let arr = list
            .as_array_mut()
            .ok_or_else(|| format!("hooks.json 'hooks.{event}' must be a list"))?;
        arr.retain(|item| {
            let cmd = item
                .as_object()
                .and_then(|obj| obj.get("command"))
                .and_then(Value::as_str);
            !matches!(
                cmd,
                Some(CURSOR_LEGACY_HOOK_COMMAND | CURSOR_PROJECT_HOOK_COMMAND)
            )
        });
        arr.push(managed_entry.clone());
    }

    let rendered = format!("{}\n", pyjson::dumps(&Value::Object(root), Style::Indent2));
    write_repo_text_atomic(&hooks_path, &rendered).map_err(|err| err.to_string())
}

fn install_selection(
    target: &Path,
    templates_root: &Path,
    selection: &Selection,
    args: &InitArgs,
    stdout: &mut Vec<String>,
    stderr: &mut Vec<String>,
) -> u8 {
    if let Err(err) = selection.validate() {
        stderr.push(format!("error: {err}"));
        return 2;
    }

    if !args.allow_home && resolve_home_dir().is_some_and(|home| home == target) {
        stderr.push(format!(
            "error: refusing to install directly into $HOME ({}).",
            target.display()
        ));
        return 5;
    }

    let (files, dirs, notes) = match resolve_manifests(templates_root, selection) {
        Ok(resolved) => resolved,
        Err(err) => {
            stderr.push(format!("error: {err}"));
            return 2;
        }
    };

    let harnesses_label = if selection.harnesses.is_empty() {
        "(none)".to_string()
    } else {
        selection.harnesses.join(",")
    };
    let includes_label = if selection.includes.is_empty() {
        "(none)".to_string()
    } else {
        selection.includes.join(",")
    };

    if args.dry_run {
        stdout.push(format!("[dry-run] target: {}", target.display()));
        stdout.push(format!("[dry-run] depth: {}", selection.depth));
        stdout.push(format!("[dry-run] harnesses: {harnesses_label}"));
        stdout.push(format!("[dry-run] owner: {}", selection.owner));
        stdout.push(format!("[dry-run] includes: {includes_label}"));
        stdout.push(format!(
            "[dry-run] would create {} dir(s) and {} file(s)",
            dirs.len(),
            files.len()
        ));
        for dir in &dirs {
            stdout.push(format!("  dir   {}", target.join(dir).display()));
        }
        for entry in &files {
            let dst = target.join(&entry.dst);
            if dst.exists() {
                stdout.push(format!("  file  {} (exists; kept)", dst.display()));
            } else {
                stdout.push(format!("  file  {}", dst.display()));
            }
        }
        return 0;
    }

    let new_workspace = !target.join(".brigade").exists()
        && !is_symlink(&target.join(".brigade"))
        && !target.join(".solo-mise").exists()
        && !is_symlink(&target.join(".solo-mise"));

    if let Err(err) = fs::create_dir_all(target) {
        stderr.push(format!(
            "error: unable to create target {}: {err}",
            target.display()
        ));
        return 1;
    }
    for dir in &dirs {
        let dir_path = match confined_relative_path(target, dir) {
            Ok(p) => p,
            Err(err) => {
                stderr.push(format!("error: {err}"));
                return 2;
            }
        };
        if let Err(err) = fs::create_dir_all(&dir_path) {
            stderr.push(format!(
                "error: unable to create dir {}: {err}",
                dir_path.display()
            ));
            return 1;
        }
    }

    let context = build_render_context(selection);
    let mut kept_files = 0usize;
    let mut deferred_skills: Vec<(String, String)> = Vec::new();

    for entry in &files {
        let src = match confined_relative_path(templates_root, &entry.src) {
            Ok(p) => p,
            Err(err) => {
                stderr.push(format!("error: {err}"));
                return 4;
            }
        };
        if !src.is_file() {
            stderr.push(format!("error: template missing: {}", src.display()));
            return 4;
        }
        let dst = match confined_relative_path(target, &entry.dst) {
            Ok(p) => p,
            Err(err) => {
                stderr.push(format!("error: {err}"));
                return 2;
            }
        };
        if is_skill_md(&entry.dst) {
            let Ok(raw) = fs::read_to_string(&src) else {
                stderr.push(format!("error: failed to read template: {}", src.display()));
                return 4;
            };
            deferred_skills.push((entry.dst.clone(), render_template(&raw, &context)));
            continue;
        }
        if has_symlink_component(target, Path::new(&entry.dst)) {
            stderr.push(format!(
                "error: refusing to write template through symlink: {}",
                entry.dst
            ));
            return 2;
        }
        if dst.exists() && !args.force {
            kept_files += 1;
            continue;
        }
        if let Some(parent) = dst.parent() {
            if let Err(err) = fs::create_dir_all(parent) {
                stderr.push(format!(
                    "error: unable to create dir {}: {err}",
                    parent.display()
                ));
                return 1;
            }
        }
        if is_text_template(&entry.src) {
            let Ok(raw) = fs::read_to_string(&src) else {
                stderr.push(format!("error: failed to read template: {}", src.display()));
                return 4;
            };
            let rendered = render_template(&raw, &context);
            if let Err(err) = write_repo_text_atomic(&dst, &rendered) {
                stderr.push(format!("error: unable to write {}: {err}", dst.display()));
                return 1;
            }
        } else {
            let bytes = match canonical_template_bytes(&src) {
                Ok(b) => b,
                Err(err) => {
                    stderr.push(format!("error: {err}"));
                    return 4;
                }
            };
            if let Err(err) = write_repo_bytes_atomic(&dst, &bytes) {
                stderr.push(format!("error: unable to write {}: {err}", dst.display()));
                return 1;
            }
        }
        #[cfg(unix)]
        if let Some(mode_str) = entry.mode.as_deref() {
            if let Ok(mode_val) = u32::from_str_radix(mode_str, 8) {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(mode_val));
            }
        }
    }

    let mode = match write_merged_config(
        target,
        selection,
        new_workspace,
        requested_work_mode(args),
        stderr,
    ) {
        Ok(mode) => mode,
        Err(err) => {
            stderr.push(format!("error: {err}"));
            return 1;
        }
    };

    if new_workspace {
        if let Err(err) = seed_new_workspace_reflect_policy(target) {
            stderr.push(format!("error: {err}"));
            return 1;
        }
    }

    let mut wired_records: Map<String, Value> = {
        let wired_rel = Path::new(".brigade/skills/wired.json");
        if has_symlink_component(target, wired_rel) {
            Map::new()
        } else {
            let wired_path = target.join(wired_rel);
            fs::read_to_string(&wired_path)
                .ok()
                .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
                .and_then(|val| val.get("skills").and_then(Value::as_object).cloned())
                .unwrap_or_default()
        }
    };

    let mut wired_skills: Vec<(String, String)> = Vec::new();
    let mut wired_changed = false;
    for (rel_dst, rendered) in deferred_skills {
        let (harness, skill_id) = infer_harness_and_skill_id(&rel_dst);
        let status = wire_skill_file(
            target,
            &rel_dst,
            &harness,
            &skill_id,
            &rendered,
            &mut wired_records,
            stderr,
        );
        if status == WireOutcome::Written {
            wired_changed = true;
        }
    }

    if !args.no_wire {
        for skill_id in DEFAULT_WIRED_SKILLS {
            let skill_src = templates_root
                .join("skills")
                .join(skill_id)
                .join("SKILL.md");
            let Ok(skill_text) = fs::read_to_string(&skill_src) else {
                stderr.push(format!(
                    "warning: built-in skill template missing: {}",
                    skill_src.display()
                ));
                continue;
            };
            for harness in &selection.harnesses {
                let Some(rel_dir) = skill_install_rel(harness, skill_id) else {
                    continue;
                };
                if !rel_dir.starts_with('.') {
                    continue;
                }
                let rel_dst = format!("{rel_dir}/SKILL.md");
                let status = wire_skill_file(
                    target,
                    &rel_dst,
                    harness,
                    skill_id,
                    &skill_text,
                    &mut wired_records,
                    stderr,
                );
                if status == WireOutcome::Written {
                    wired_changed = true;
                }
                if !matches!(status, WireOutcome::Symlinked | WireOutcome::Blocked) {
                    wired_skills.push((harness.clone(), skill_id.to_string()));
                }
            }
        }
    }

    if wired_changed {
        let wired_rel = Path::new(".brigade/skills/wired.json");
        if !has_symlink_component(target, wired_rel) {
            let wired_payload = json!({
                "version": 1,
                "skills": Value::Object(wired_records),
            });
            let rendered = format!("{}\n", pyjson::dumps(&wired_payload, Style::Indent2));
            if let Err(err) = write_repo_text_atomic(&target.join(wired_rel), &rendered) {
                stderr.push(format!(
                    "warning: could not record wired skills in .brigade/skills/wired.json: {err}"
                ));
            }
        }
    }

    if !args.no_wire && selection.harnesses.iter().any(|h| h == "claude") {
        let hook_res = hooks_install(target, HooksScope::Project, None);
        if hook_res.exit_code != 0 {
            stderr.push(format!(
                "warning: unable to wire project-scoped Claude work-loop hooks; run `brigade work hooks install --target {}` after checking .claude/settings.json",
                target.display()
            ));
        }
    }

    if !args.no_wire && selection.harnesses.iter().any(|h| h == "cursor") {
        if let Err(err) = install_cursor_project_presence_hooks(target) {
            stderr.push(format!(
                "warning: unable to wire project-scoped Cursor presence hooks; check .cursor/hooks.json ({err})"
            ));
        }
    }

    if !args.no_wire && selection.harnesses.iter().any(|h| h == "antigravity") {
        stderr.push(
            "warning: Antigravity presence hook installation and legacy .antigravity/ migration are not ported to the Rust CLI yet"
                .to_string(),
        );
    }

    if !args.no_gitignore {
        match apply_gitignore(target, selection, args.git_exclude) {
            Ok(label) => stdout.push(format!("brigade: gitignore {label}")),
            Err(err) => {
                stderr.push(format!("error: {err}"));
                return 1;
            }
        }
    } else {
        stdout.push("brigade: gitignore skipped (--no-gitignore)".to_string());
    }

    stdout.push(format!(
        "brigade: installed depth={} harnesses={} -> {}",
        selection.depth,
        harnesses_label,
        target.display()
    ));
    stdout.push(format!(
        "brigade: memory owner -> {}",
        context
            .get("memory_owner_name")
            .map(String::as_str)
            .unwrap_or(&selection.owner)
    ));
    stdout.push(format!("brigade: work mode: {mode}"));
    if kept_files > 0 {
        stdout.push(format!(
            "brigade: kept {kept_files} existing file(s); re-run init only if you intend to replace them with current templates (e.g. to refresh AGENTS.md / CLAUDE.md with the latest directives)."
        ));
    }
    if !wired_skills.is_empty() {
        let harnesses: Vec<String> = wired_skills
            .iter()
            .map(|(h, _)| h.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let skills: Vec<String> = wired_skills
            .iter()
            .map(|(_, s)| s.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        stdout.push(String::new());
        stdout.push(format!(
            "brigade: wired built-in skills ({}) into {} so your agent USES Brigade, not just installs it.",
            skills.join(", "),
            harnesses.join(", ")
        ));
        if mode == "off" || mode == "observe" {
            stdout.push(format!(
                "Agent: {mode} work mode - verification is not enforced here -"
            ));
            stdout.push(
                "  1. `brigade work brief --target .`                                  (see pending work)"
                    .to_string(),
            );
            stdout.push(
                "  2. when the work calls for a check, run it directly or use `brigade work verify run` for an optional receipt"
                    .to_string(),
            );
            stdout.push(
                "  3. write a Memory Handoff only if the session learned something durable, else end with `Nothing durable: <reason>`."
                    .to_string(),
            );
            stdout.push(
                "  `brigade work mode set strict` enables verification enforcement.".to_string(),
            );
        } else {
            stdout.push("Agent: each work session, follow the `brigade-work` skill -".to_string());
            stdout.push(
                "  1. `brigade work brief --target .`                                  (see pending work)"
                    .to_string(),
            );
            stdout.push(
                "  2. `brigade work verify run --target . --command \"<test>\" --capture auto`  (verify THROUGH brigade, not raw)"
                    .to_string(),
            );
            stdout.push(
                "  3. `--capture auto` records the result. A typed id still works after the fact with `brigade outcome capture`"
                    .to_string(),
            );
            stdout.push(
                "  4. write a Memory Handoff only if the session learned something durable, else end with `Nothing durable: <reason>`."
                    .to_string(),
            );
            stdout.push(
                "  If `brigade outcome rank` ever says \"ranking: none\", work is not flowing through Brigade."
                    .to_string(),
            );
        }
    }
    if selection.harnesses.iter().any(|h| h == "hermes") {
        stderr.push(
            "brigade: the hermes adapter is validated against a real Hermes install (handoffs and skill install). Reviewed skills install into your Hermes store."
                .to_string(),
        );
    }
    if !notes.is_empty() {
        stdout.push(String::new());
        stdout.push("Next steps:".to_string());
        for note in notes {
            stdout.push(format!("  - {note}"));
        }
    }
    0
}

fn run_install(
    args: &InitArgs,
    target: &Path,
    stdout: &mut Vec<String>,
    stderr: &mut Vec<String>,
) -> u8 {
    let templates_root = match resolve_templates_root() {
        Ok(root) => root,
        Err(err) => {
            stderr.push(format!("error: {err}"));
            return 2;
        }
    };

    if let Some(profile_name) = args.profile.as_deref() {
        if args.depth.is_some() || args.harnesses.is_some() {
            stderr.push(
                "error: --profile cannot be combined with --depth or --harnesses".to_string(),
            );
            return 2;
        }
        let mut sel = match resolve_profile(&templates_root, profile_name) {
            Ok(sel) => sel,
            Err((true, msg)) => {
                stderr.push(format!("error: {msg}"));
                return 2;
            }
            Err((false, msg)) => {
                stderr.push(format!("error: template profile snapshot invalid: {msg}"));
                return 2;
            }
        };
        for inc in &args.includes {
            if !sel.includes.contains(inc) {
                sel.includes.push(inc.clone());
            }
        }
        if args.full && sel.depth == "repo" && !sel.includes.iter().any(|i| i == "repo-extras") {
            sel.includes.push("repo-extras".to_string());
        }
        if let Some(override_owner) = args.owner.as_deref() {
            match resolve_owner(&sel.harnesses, Some(override_owner)) {
                Ok(owner) => sel.owner = owner,
                Err(err) => {
                    stderr.push(format!("error: {err}"));
                    return 2;
                }
            }
        }
        return install_selection(target, &templates_root, &sel, args, stdout, stderr);
    }

    if args.depth.is_some() || args.harnesses.is_some() {
        let recorded = load_workspace_config(target).ok().flatten();
        let depth = args
            .depth
            .map(|d| d.as_str().to_string())
            .or_else(|| recorded.as_ref().map(|cfg| cfg.depth.clone()))
            .unwrap_or_else(|| "repo".to_string());

        let harnesses: Vec<String> = match args.harnesses.as_deref() {
            None | Some("") => recorded
                .as_ref()
                .map(|cfg| cfg.harnesses.clone())
                .unwrap_or_else(|| vec!["claude".to_string()]),
            Some("none") => Vec::new(),
            Some(raw) => raw
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(String::from)
                .collect(),
        };
        for harness in &harnesses {
            if !KNOWN_HARNESSES.contains(&harness.as_str()) {
                stderr.push(format!(
                    "error: unknown harness {} (valid: {})",
                    py_repr(harness),
                    py_tuple_repr(&KNOWN_HARNESSES)
                ));
                return 2;
            }
        }
        let owner = if let Some(cfg) = recorded
            .as_ref()
            .filter(|cfg| args.owner.is_none() && harnesses == cfg.harnesses)
        {
            cfg.owner.clone()
        } else {
            match resolve_owner(&harnesses, args.owner.as_deref()) {
                Ok(owner) => owner,
                Err(err) => {
                    stderr.push(format!("error: {err}"));
                    return 2;
                }
            }
        };
        let mut includes = recorded
            .as_ref()
            .map(|cfg| cfg.includes.clone())
            .unwrap_or_default();
        for inc in &args.includes {
            if !includes.contains(inc) {
                includes.push(inc.clone());
            }
        }
        if args.full && depth == "repo" && !includes.iter().any(|i| i == "repo-extras") {
            includes.push("repo-extras".to_string());
        }
        let sel = Selection {
            depth,
            harnesses,
            owner,
            includes,
        };
        return install_selection(target, &templates_root, &sel, args, stdout, stderr);
    }

    if !std::io::stdin().is_terminal() {
        stderr.push(
            "error: interactive init requires a TTY; pass --depth/--harnesses or --profile"
                .to_string(),
        );
        return 2;
    }
    stderr.push(
        "brigade: `brigade init` interactive prompt is not ported yet: pass --depth/--harnesses or --profile"
            .to_string(),
    );
    crate::EXIT_NOT_PORTED
}

pub fn dispatch(args: &InitArgs) -> CommandOutcome {
    let target = resolve_target_path(&args.target);
    let mut install_out = Vec::new();
    let mut install_err = Vec::new();

    let rc = run_install(args, &target, &mut install_out, &mut install_err);

    let care = if rc != 0 {
        care_not_run(&format!("init exited {rc}"))
    } else if args.no_care {
        care_skipped(&target, "--no-care")
    } else if args.dry_run {
        care_plan(&target)
    } else {
        care_run(&target)
    };

    if args.json {
        let mut stderr_lines = install_out;
        stderr_lines.extend(install_err);
        let mut payload = Map::new();
        payload.insert("exit_code".to_string(), json!(rc));
        payload.insert("target".to_string(), json!(target.to_string_lossy()));
        if let Some(care_map) = care.as_object() {
            for (key, value) in care_map {
                payload.insert(key.clone(), value.clone());
            }
        }
        let rendered = pyjson::dumps(&Value::Object(payload), Style::Indent2);
        return CommandOutcome {
            exit_code: rc,
            stdout: Some(rendered),
            stderr: (!stderr_lines.is_empty()).then(|| stderr_lines.join("\n")),
        };
    }

    if rc == 0 {
        append_care_report(&care, &mut install_out, &mut install_err);
    }

    CommandOutcome {
        exit_code: rc,
        stdout: (!install_out.is_empty()).then(|| install_out.join("\n")),
        stderr: (!install_err.is_empty()).then(|| install_err.join("\n")),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn seed_new_workspace_reflect_policy_refuses_symlinked_policy() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_file = outside.path().join("policy.json");
        fs::write(&outside_file, "{}").unwrap();
        fs::create_dir_all(dir.path().join(".brigade/memory/reflect")).unwrap();
        symlink(
            &outside_file,
            dir.path().join(".brigade/memory/reflect/policy.json"),
        )
        .unwrap();
        let err = seed_new_workspace_reflect_policy(dir.path()).unwrap_err();
        assert!(err.contains("symlink"), "unexpected error: {err}");
    }

    #[test]
    fn extract_care_install_error_parses_json_systemctl_errors() {
        let out = CommandOutcome {
            exit_code: 1,
            stdout: Some(
                "{\n  \"status\": \"installed\",\n  \"systemctl_errors\": [\n    \"systemctl --user daemon-reload failed\"\n  ]\n}"
                    .to_string(),
            ),
            stderr: Some(String::new()),
        };
        let reason = extract_care_install_error(&out, "fallback");
        assert_eq!(reason, "systemctl --user daemon-reload failed");
        assert_ne!(reason, "{");
    }
}
