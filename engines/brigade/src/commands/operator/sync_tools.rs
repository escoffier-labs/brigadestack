//! Native Rust implementation of `brigade operator sync-tools`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use brigade_verify_engine::sha256_hex;
use serde_json::{Map, Value, json};

use crate::CommandOutcome;
use crate::commands::security_models::utc_now_iso_z;
use crate::commands::{expand_user, json_pretty};

const PROJECTION_MARKER: &str = "brigade-tool-projection:";

const KNOWN_HARNESSES: &[&str] = &[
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
    "hermes",
    "devin",
    "openclaw",
    "mcp",
    "scripts",
];

#[derive(Debug, Clone)]
pub(crate) struct ToolEntry {
    pub id: String,
    pub name: String,
    pub family: String,
    pub enabled: bool,
    pub description: String,
    pub source_path: Option<String>,
    pub command: Option<String>,
    pub supported_harnesses: Vec<String>,
    pub projections: BTreeMap<String, String>,
    pub extra: Map<String, Value>,
}

impl ToolEntry {
    pub(crate) fn to_value(&self) -> Value {
        let mut obj = self.extra.clone();
        obj.insert("id".to_string(), json!(self.id));
        obj.insert("name".to_string(), json!(self.name));
        obj.insert("family".to_string(), json!(self.family));
        obj.insert("enabled".to_string(), json!(self.enabled));
        obj.insert("description".to_string(), json!(self.description));
        if let Some(ref sp) = self.source_path {
            obj.insert("source_path".to_string(), json!(sp));
        }
        if let Some(ref cmd) = self.command {
            obj.insert("command".to_string(), json!(cmd));
        }
        obj.insert(
            "supported_harnesses".to_string(),
            json!(self.supported_harnesses),
        );
        let mut proj = Map::new();
        for (k, v) in &self.projections {
            proj.insert(k.clone(), json!(v));
        }
        obj.insert("projections".to_string(), Value::Object(proj));
        Value::Object(obj)
    }

    pub(crate) fn from_value(val: &Value) -> Option<Self> {
        let obj = val.as_object()?;
        let id = obj.get("id")?.as_str()?.trim().to_string();
        if id.is_empty() {
            return None;
        }
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(&id)
            .to_string();
        let family = obj
            .get("family")
            .and_then(Value::as_str)
            .unwrap_or("custom")
            .to_string();
        let enabled = obj.get("enabled").and_then(Value::as_bool).unwrap_or(true);
        let description = obj
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let source_path = obj
            .get("source_path")
            .and_then(Value::as_str)
            .map(str::to_string);
        let command = obj
            .get("command")
            .and_then(Value::as_str)
            .map(str::to_string);
        let supported_harnesses = obj
            .get("supported_harnesses")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let mut projections = BTreeMap::new();
        if let Some(proj) = obj.get("projections").and_then(Value::as_object) {
            for (k, v) in proj {
                if let Some(s) = v.as_str() {
                    projections.insert(k.clone(), s.to_string());
                }
            }
        }
        let mut extra = Map::new();
        for (k, v) in obj {
            if !matches!(
                k.as_str(),
                "id" | "name"
                    | "family"
                    | "enabled"
                    | "description"
                    | "source_path"
                    | "command"
                    | "supported_harnesses"
                    | "projections"
            ) {
                extra.insert(k.clone(), v.clone());
            }
        }
        Some(Self {
            id,
            name,
            family,
            enabled,
            description,
            source_path,
            command,
            supported_harnesses,
            projections,
            extra,
        })
    }
}

fn default_projection_path(tool_id: &str, family: &str, harness: &str) -> String {
    match harness {
        "claude" => format!(".claude/commands/{tool_id}.md"),
        "codex" => format!(".codex/skills/{tool_id}/SKILL.md"),
        "opencode" => {
            if family == "superpower" {
                format!(".opencode/superpowers/{tool_id}.md")
            } else {
                format!(".opencode/commands/{tool_id}.md")
            }
        }
        "antigravity" => {
            if family == "superpower" {
                format!(".agents/superpowers/{tool_id}.md")
            } else {
                format!(".agents/commands/{tool_id}.md")
            }
        }
        "pi" => {
            if family == "superpower" {
                format!(".pi/superpowers/{tool_id}.md")
            } else {
                format!(".pi/commands/{tool_id}.md")
            }
        }
        "cursor" => format!(".cursor/rules/{tool_id}.md"),
        "aider" => format!(".aider/commands/{tool_id}.md"),
        "goose" => format!(".goose/commands/{tool_id}.md"),
        "continue" => format!(".continue/rules/{tool_id}.md"),
        "copilot" => format!(".copilot/instructions/{tool_id}.md"),
        "qwen" => format!(".qwen/commands/{tool_id}.md"),
        "kimi" => format!(".kimi/commands/{tool_id}.md"),
        "adal" => format!(".adal/commands/{tool_id}.md"),
        "openhands" => format!(".openhands/instructions/{tool_id}.md"),
        "grok" => format!(".grok/instructions/{tool_id}.md"),
        "amp" => format!(".amp/instructions/{tool_id}.md"),
        "crush" => format!(".crush/instructions/{tool_id}.md"),
        "hermes" => {
            if family == "superpower" {
                format!(".hermes/superpowers/{tool_id}.md")
            } else {
                format!(".hermes/commands/{tool_id}.md")
            }
        }
        "devin" => format!(".devin/skills/{tool_id}/SKILL.md"),
        "openclaw" => {
            if family == "superpower" {
                format!(".openclaw/superpowers/{tool_id}.md")
            } else {
                format!(".openclaw/commands/{tool_id}.md")
            }
        }
        "mcp" => format!(".mcp/{tool_id}.md"),
        "scripts" => format!("scripts/{tool_id}.md"),
        other => format!(".{other}/commands/{tool_id}.md"),
    }
}

fn default_tools(scope: Option<&BTreeSet<String>>) -> Vec<ToolEntry> {
    let defs: &[(&str, &str, &str, &str)] = &[
        (
            "simplify",
            "Simplify",
            "slash-command",
            "Portable simplify command placeholder.",
        ),
        (
            "superpowers",
            "Superpowers",
            "superpower",
            "Portable superpowers placeholder.",
        ),
        (
            "frontend",
            "Frontend",
            "skill",
            "Frontend implementation and visual quality workflow.",
        ),
        (
            "antislop",
            "Anti-Slop",
            "skill",
            "Quality review workflow for removing vague or unfinished work.",
        ),
    ];
    defs.iter()
        .map(|(id, name, family, desc)| {
            let harnesses: Vec<String> = KNOWN_HARNESSES
                .iter()
                .filter(|h| scope.is_none_or(|s| s.contains(**h)))
                .map(|h| (*h).to_string())
                .collect();
            let mut projections = BTreeMap::new();
            for h in &harnesses {
                projections.insert(h.clone(), default_projection_path(id, family, h));
            }
            ToolEntry {
                id: (*id).to_string(),
                name: (*name).to_string(),
                family: (*family).to_string(),
                enabled: true,
                description: (*desc).to_string(),
                source_path: Some(format!("tools/{id}.md")),
                command: None,
                supported_harnesses: harnesses,
                projections,
                extra: Map::new(),
            }
        })
        .collect()
}

fn default_source_text(tool_id: &str) -> &'static str {
    match tool_id {
        "simplify" => {
            r####"# Simplify

Use this cross-harness tool source when a repo needs a concise explanation, cleanup plan, or smaller version of a complex artifact.

## Intent

Turn dense local context into a clear, actionable summary without changing files, running commands, or hiding important uncertainty.

## Use When

- A plan, issue, design note, or handoff is too broad to act on.
- A user asks for a shorter version of existing local material.
- A harness needs the same simplification behavior projected into its native command or skill format.

## Procedure

1. Identify the source material and the target audience.
2. Preserve concrete facts, commands, file paths, blockers, and decisions.
3. Remove repetition, speculation, and incidental implementation detail.
4. Keep unresolved questions explicit.
5. End with the next concrete action when one is known.

## Boundaries

- Do not invent missing facts.
- Do not remove safety, privacy, approval, or verification requirements.
- Do not edit source files unless the user explicitly asks.
- Do not run commands only to simplify text.

## Output Shape

Prefer:

- one short answer-first paragraph
- a short list of material facts or decisions
- a final next action when useful
"####
        }
        "superpowers" => {
            r####"# Superpowers

Use this cross-harness tool source to expose repo-reviewed workflows, skills, and repeatable operating patterns to any agent harness.

## Intent

Make higher-level capabilities discoverable across Claude, Codex, OpenCode, OpenClaw, Hermes, scripts, MCP adapters, and future harnesses without treating any one harness as canonical.

## Use When

- A repo has a reviewed workflow that should be reused by more than one harness.
- A command, skill, checklist, or operating pattern needs a single source document before projection.
- Agents need to know which local capability to use before starting work.

## Procedure

1. Start from the tracked source document in `tools/`.
2. Project only reviewed content into harness-specific locations.
3. Keep generated projections local unless the repo intentionally tracks them.
4. Re-run the relevant Brigade health check after changing source or projections.
5. Write a handoff when the available cross-harness capability changes in a durable way.

## Boundaries

- Do not auto-install harness plugins or skills.
- Do not overwrite harness-specific files without an explicit command.
- Do not store secrets, private host paths, tokens, or user-specific credentials in shared source docs.
- Do not use projections to bypass repo guidance, approvals, or safety rules.

## Useful Commands

```bash
brigade tools doctor --target .
brigade tools list --target .
brigade tools plan --target .
```

Use `brigade tools apply` only when the operator explicitly wants reviewed projections written.
"####
        }
        "frontend" => {
            r####"# Frontend

Use this cross-harness tool source when implementing, reviewing, or polishing a user-facing frontend.

## Intent

Build interfaces that are usable, coherent, responsive, and visually appropriate for the product context instead of generic demo screens.

## Use When

- A task changes a web, mobile, dashboard, game, or interactive UI.
- A feature needs layout, components, interaction states, or responsive behavior.
- A frontend should be checked for visual quality before handoff.

## Procedure

1. Read the existing app structure, design system, routes, and component patterns before inventing new UI.
2. Identify the primary user workflow and make the first screen useful for that workflow.
3. Use established local components, icons, spacing, colors, and state patterns where they exist.
4. Build complete controls and states: loading, empty, error, active, disabled, hover, focus, and mobile layouts when relevant.
5. Keep text fitted to its containers and check for overlap at common desktop and mobile sizes.
6. Verify with the smallest meaningful browser or screenshot check when the app can run locally.

## Boundaries

- Do not create a landing page when the user asked for an app, tool, game, or workflow screen.
- Do not add decorative gradients, blobs, cards, or large hero sections unless they serve the product.
- Do not introduce new UI dependencies unless the task explicitly requires them or the repo already uses them.
- Do not leave placeholder controls, fake actions, or unreachable states when the user expects a working experience.

## Output Shape

Prefer:

- the implemented UI change
- the verification command or browser check
- any remaining responsive or asset caveat
"####
        }
        "antislop" => {
            r####"# Anti-Slop

Use this cross-harness tool source to remove vague, low-quality, performative, or unfinished work before handoff.

## Intent

Force the work to become specific, testable, and useful. Replace generic filler with concrete behavior, evidence, and clear next actions.

## Use When

- An answer, plan, UI, document, or code change feels generic or padded.
- A task claims success without enough verification.
- A workflow has placeholders, fake completeness, weak assumptions, or unexplained tradeoffs.
- A user asks for sharper, less sloppy, or more production-ready work.

## Procedure

1. Name the actual goal in one sentence.
2. Remove decorative text, vague praise, generic best practices, and unsupported certainty.
3. Check whether every claim is backed by a file, command, source, screenshot, test, or explicit assumption.
4. Replace placeholders with working behavior, or label the blocker and the exact missing input.
5. Prefer root-cause fixes over cosmetic patches.
6. Run the smallest meaningful verification step before saying the work is done.
7. Report only the changes, evidence, caveats, and next action that matter.

## Boundaries

- Do not use anti-slop as an excuse to broaden scope.
- Do not rewrite user intent into a different task.
- Do not hide uncertainty, skipped verification, or known gaps.
- Do not make prose terse at the cost of losing required technical detail.

## Output Shape

Prefer:

- concise answer first
- concrete evidence or verification
- explicit caveats only when they affect the user
"####
        }
        _ => "# Tool\n",
    }
}

pub(crate) fn config_path(target: &Path) -> PathBuf {
    target.join(".brigade").join("tools.toml")
}

fn contains_json_null(val: &Value) -> bool {
    match val {
        Value::Null => true,
        Value::Array(arr) => arr.iter().any(contains_json_null),
        Value::Object(map) => map.values().any(contains_json_null),
        _ => false,
    }
}

pub(crate) fn validate_tool_entry_value(item: &Value) -> Result<ToolEntry, String> {
    let Some(obj) = item.as_object() else {
        return Err("entry must be a table".to_string());
    };
    let id = match obj.get("id").and_then(Value::as_str).map(str::trim) {
        Some(s) if !s.is_empty() => s,
        _ => return Err("missing valid string 'id'".to_string()),
    };
    if let Some(name) = obj.get("name") {
        if !name.as_str().is_some_and(|s| !s.trim().is_empty()) {
            return Err(format!("{id}: name must be a non-empty string"));
        }
    }
    if let Some(family) = obj.get("family") {
        if !family.as_str().is_some_and(|s| !s.trim().is_empty()) {
            return Err(format!("{id}: family must be a non-empty string"));
        }
    }
    if let Some(enabled) = obj.get("enabled") {
        if !enabled.is_boolean() {
            return Err(format!("{id}: enabled must be true or false"));
        }
    }
    for field in ["description", "source_path", "command"] {
        if let Some(v) = obj.get(field) {
            if !v.is_string() {
                return Err(format!("{id}: {field} must be a string"));
            }
        }
    }
    if obj.values().any(contains_json_null) {
        return Err(format!(
            "{id}: null values are not supported in tool entries"
        ));
    }
    if let Some(harnesses) = obj.get("supported_harnesses") {
        let Some(arr) = harnesses.as_array() else {
            return Err(format!(
                "{id}: supported_harnesses must be a list of strings"
            ));
        };
        if arr.iter().any(|v| !v.is_string()) {
            return Err(format!(
                "{id}: supported_harnesses must be a list of strings"
            ));
        }
    }
    if let Some(projections) = obj.get("projections") {
        let Some(map) = projections.as_object() else {
            return Err(format!("{id}: projections must be a table of strings"));
        };
        if map.values().any(|v| !v.is_string()) {
            return Err(format!("{id}: projections must be a table of strings"));
        }
    }
    ToolEntry::from_value(item).ok_or_else(|| format!("{id}: invalid tool entry"))
}

pub(crate) fn read_tool_entries(path: &Path) -> Result<Vec<ToolEntry>, Vec<String>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(err) => return Err(vec![format!("cannot read {}: {err}", path.display())]),
    };
    let parsed: toml::Value = match toml::from_str(&raw) {
        Ok(v) => v,
        Err(err) => return Err(vec![format!("invalid TOML in {}: {err}", path.display())]),
    };
    let json_val = match serde_json::to_value(parsed) {
        Ok(v) => v,
        Err(err) => return Err(vec![format!("cannot convert {}: {err}", path.display())]),
    };
    let Some(obj) = json_val.as_object() else {
        return Err(vec![format!("{} must be a TOML table", path.display())]);
    };
    let Some(arr) = obj.get("tool") else {
        return Ok(Vec::new());
    };
    let Some(items) = arr.as_array() else {
        return Err(vec![format!(
            "{}: 'tool' must be an array of tables",
            path.display()
        )]);
    };
    let mut entries = Vec::new();
    let mut errors = Vec::new();
    let mut seen_ids = BTreeSet::new();
    for (idx, item) in items.iter().enumerate() {
        match validate_tool_entry_value(item) {
            Ok(entry) => {
                if !seen_ids.insert(entry.id.clone()) {
                    errors.push(format!(
                        "{}: tool[{idx}] duplicate id {}",
                        path.display(),
                        entry.id
                    ));
                    continue;
                }
                entries.push(entry);
            }
            Err(err) => errors.push(format!("{}: tool[{idx}]: {err}", path.display())),
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(entries)
}

pub(crate) fn format_tool_entries(entries: &[ToolEntry]) -> Result<String, String> {
    let mut root = toml::map::Map::new();
    let mut arr = Vec::with_capacity(entries.len());
    for entry in entries {
        let value = toml::Value::try_from(entry.to_value())
            .map_err(|err| format!("failed to serialize tool {}: {err}", entry.id))?;
        arr.push(value);
    }
    root.insert("tool".to_string(), toml::Value::Array(arr));
    toml::to_string_pretty(&toml::Value::Table(root))
        .map_err(|err| format!("failed to serialize tool catalog: {err}"))
}

fn projection_scope(target: &Path) -> Option<BTreeSet<String>> {
    let cfg_path = target.join(".brigade").join("config.json");
    let raw = std::fs::read_to_string(cfg_path).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    let harnesses = val.get("harnesses")?.as_array()?;
    let mut set = BTreeSet::new();
    for h in harnesses {
        if let Some(s) = h.as_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                set.insert(trimmed.to_string());
            }
        }
    }
    if set.is_empty() {
        return None;
    }
    if let Some(owner) = val.get("owner").and_then(Value::as_str) {
        let trimmed = owner.trim();
        if !trimmed.is_empty() {
            set.insert(trimmed.to_string());
        }
    }
    set.insert("scripts".to_string());
    Some(set)
}

fn path_within_target(target: &Path, candidate: &Path) -> bool {
    if candidate
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return false;
    }
    candidate.starts_with(target)
}

pub(super) fn path_confined_no_symlinks(root: &Path, candidate: &Path) -> bool {
    if !path_within_target(root, candidate) {
        return false;
    }
    let Ok(canon_root) = std::fs::canonicalize(root) else {
        return false;
    };
    let Ok(rel) = candidate.strip_prefix(root) else {
        return false;
    };
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => cur.push(seg),
            Component::CurDir => continue,
            _ => return false,
        }
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return false;
                }
                let Ok(canon_cur) = std::fs::canonicalize(&cur) else {
                    return false;
                };
                if !canon_cur.starts_with(&canon_root) {
                    return false;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(_) => return false,
        }
    }
    true
}

fn resolve_rel_path(target: &Path, raw: Option<&str>) -> Option<PathBuf> {
    let s = raw?.trim();
    if s.is_empty() {
        return None;
    }
    let p = Path::new(s);
    if p.is_absolute() {
        Some(p.to_path_buf())
    } else {
        Some(target.join(p))
    }
}

fn text_hash(text: &str) -> String {
    sha256_hex(text.as_bytes()).chars().take(16).collect()
}

fn is_codex_skill_projection(tool: &ToolEntry, harness: &str, projection_path: &Path) -> bool {
    harness == "codex"
        && projection_path.file_name().and_then(|s| s.to_str()) == Some("SKILL.md")
        && matches!(
            tool.family.as_str(),
            "slash-command" | "skill" | "superpower"
        )
}

fn render_projection_body(
    tool: &ToolEntry,
    harness: &str,
    source_text: &str,
    source_ref: &str,
) -> String {
    match tool.family.as_str() {
        "slash-command" | "skill" | "superpower" => {
            if source_text.ends_with('\n') {
                source_text.to_string()
            } else {
                format!("{source_text}\n")
            }
        }
        "script" => {
            let mut lines = vec![
                format!("# {}", tool.name),
                String::new(),
                "Managed Brigade script projection.".to_string(),
                String::new(),
                format!("- tool_id: `{}`", tool.id),
                format!("- harness: `{harness}`"),
                format!("- source: `{source_ref}`"),
                format!("- command: `{}`", tool.command.as_deref().unwrap_or("")),
            ];
            if !tool.description.is_empty() {
                lines.push(String::new());
                lines.push(tool.description.clone());
            }
            lines.extend([
                String::new(),
                "## Source".to_string(),
                String::new(),
                "```text".to_string(),
                source_text.trim_end().to_string(),
                "```".to_string(),
                String::new(),
            ]);
            lines.join("\n")
        }
        "mcp" => {
            let mut lines = vec![
                format!("# {}", tool.name),
                String::new(),
                "Managed Brigade MCP projection stub.".to_string(),
                String::new(),
                format!("- tool_id: `{}`", tool.id),
                format!("- harness: `{harness}`"),
                format!("- source: `{source_ref}`"),
                String::new(),
                "This projection documents the catalog entry only. Runtime MCP server configs are managed separately by `brigade mcp` (see `.brigade/mcp.json`); Brigade does not start MCP servers.".to_string(),
            ];
            if !tool.description.is_empty() {
                lines.push(String::new());
                lines.push(tool.description.clone());
            }
            format!("{}\n", lines.join("\n"))
        }
        _ => {
            let mut lines = vec![
                format!("# {}", tool.name),
                String::new(),
                "Managed Brigade tool projection.".to_string(),
                String::new(),
                format!("- tool_id: `{}`", tool.id),
                format!("- family: `{}`", tool.family),
                format!("- harness: `{harness}`"),
                format!("- source: `{source_ref}`"),
            ];
            if !tool.description.is_empty() {
                lines.push(String::new());
                lines.push(tool.description.clone());
            }
            if !source_text.trim().is_empty() {
                lines.extend([
                    String::new(),
                    "## Source".to_string(),
                    String::new(),
                    "```text".to_string(),
                    source_text.trim_end().to_string(),
                    "```".to_string(),
                ]);
            }
            format!("{}\n", lines.join("\n"))
        }
    }
}

fn projection_managed_body(
    tool: &ToolEntry,
    harness: &str,
    projection_path: &Path,
    body: &str,
) -> String {
    if is_codex_skill_projection(tool, harness, projection_path) && !body.starts_with("---\n") {
        let name_json = serde_json::to_string(&tool.id).unwrap_or_else(|_| "\"tool\"".into());
        let desc_clean = if tool.description.is_empty() {
            format!("Use this Brigade-managed skill for {}.", tool.id)
        } else {
            tool.description
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        };
        let desc_json = serde_json::to_string(&desc_clean).unwrap_or_else(|_| "\"\"".into());
        format!("---\nname: {name_json}\ndescription: {desc_json}\n---\n{body}")
    } else {
        body.to_string()
    }
}

fn compact_json_sorted(val: &Value) -> String {
    serde_json::to_string(val).unwrap_or_else(|_| "{}".to_string())
}

fn render_managed_projection(
    metadata: &Value,
    tool: &ToolEntry,
    harness: &str,
    projection_path: &Path,
    managed_body: &str,
) -> String {
    let rendered_meta = compact_json_sorted(metadata);
    if is_codex_skill_projection(tool, harness, projection_path)
        && managed_body.starts_with("---\n")
    {
        let rest = &managed_body["---\n".len()..];
        format!("---\n# {PROJECTION_MARKER} {rendered_meta}\n{rest}")
    } else {
        format!("<!-- {PROJECTION_MARKER} {rendered_meta} -->\n{managed_body}")
    }
}

fn read_projection(path: &Path) -> (Option<Value>, Option<String>) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return (None, None);
    };
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    if lines.is_empty() {
        return (None, Some(text));
    }
    let first = lines[0].trim();
    let html_prefix = format!("<!-- {PROJECTION_MARKER} ");
    if first.starts_with(&html_prefix) && first.ends_with(" -->") {
        let raw = &first[html_prefix.len()..first.len() - " -->".len()];
        if let Ok(meta) = serde_json::from_str::<Value>(raw) {
            if meta.is_object() {
                return (Some(meta), Some(lines[1..].concat()));
            }
        }
        return (None, Some(text));
    }
    if first == "---" {
        let yaml_prefix = format!("# {PROJECTION_MARKER} ");
        for (idx, line) in lines.iter().enumerate().skip(1) {
            let stripped = line.trim();
            if stripped == "---" {
                break;
            }
            if let Some(raw) = stripped.strip_prefix(&yaml_prefix) {
                if let Ok(meta) = serde_json::from_str::<Value>(raw) {
                    if meta.is_object() {
                        let mut body = String::new();
                        for (i, l) in lines.iter().enumerate() {
                            if i != idx {
                                body.push_str(l);
                            }
                        }
                        return (Some(meta), Some(body));
                    }
                }
                return (None, Some(text));
            }
        }
    }
    (None, Some(text))
}

fn projection_item(
    target: &Path,
    tool: &ToolEntry,
    harness: &str,
    generated_at: &str,
    force: bool,
) -> (Value, Option<String>) {
    let source_path = resolve_rel_path(target, tool.source_path.as_deref());
    let proj_raw = tool.projections.get(harness).map(String::as_str);
    let projection_path = resolve_rel_path(target, proj_raw);
    let mut item = json!({
        "tool_id": tool.id,
        "name": tool.name,
        "family": tool.family,
        "harness": harness,
        "source_path": source_path.as_ref().map(|p| p.display().to_string()),
        "projection_path": projection_path.as_ref().map(|p| p.display().to_string()),
        "managed": false,
        "metadata": Value::Null,
    });
    let Some(proj_path) = projection_path else {
        item["status"] = json!("missing");
        item["action"] = json!("skip");
        item["detail"] = json!(format!("missing projection target for {harness}"));
        return (item, None);
    };
    if !path_confined_no_symlinks(target, &proj_path) {
        item["status"] = json!("invalid");
        item["action"] = json!("skip");
        item["detail"] = json!(format!(
            "projection path escapes target: {}",
            proj_raw.unwrap_or("")
        ));
        return (item, None);
    }
    if let Some(src) = source_path.as_ref() {
        if !path_confined_no_symlinks(target, src) {
            item["status"] = json!("invalid");
            item["action"] = json!("skip");
            item["detail"] = json!(format!(
                "source path escapes target: {}",
                tool.source_path.as_deref().unwrap_or("")
            ));
            return (item, None);
        }
    }
    let Some(src_path) = source_path.as_ref().filter(|p| p.is_file()) else {
        item["status"] = json!("missing_source");
        item["action"] = json!("skip");
        item["detail"] = json!(format!(
            "missing source: {}",
            source_path
                .as_ref()
                .map_or_else(|| "None".to_string(), |p| p.display().to_string())
        ));
        return (item, None);
    };
    let source_text = match std::fs::read_to_string(src_path) {
        Ok(t) => t,
        Err(err) => {
            item["status"] = json!("missing_source");
            item["action"] = json!("skip");
            item["detail"] = json!(format!("cannot read source: {err}"));
            return (item, None);
        }
    };
    let source_ref = src_path
        .strip_prefix(target)
        .unwrap_or(src_path)
        .display()
        .to_string();
    let source_fp = text_hash(&source_text);
    let body = render_projection_body(tool, harness, &source_text, &source_ref);
    let managed_body = projection_managed_body(tool, harness, &proj_path, &body);
    let proj_fp = text_hash(&managed_body);
    item["source_fingerprint"] = json!(source_fp);
    item["expected_fingerprint"] = json!(proj_fp);
    item["expected_projection_fingerprint"] = json!(proj_fp);
    let metadata = json!({
        "family": tool.family,
        "generated_at": generated_at,
        "harness": harness,
        "projection_fingerprint": proj_fp,
        "source_fingerprint": source_fp,
        "tool_id": tool.id,
    });
    let rendered = render_managed_projection(&metadata, tool, harness, &proj_path, &managed_body);
    if !proj_path.exists() {
        item["status"] = json!("missing");
        item["action"] = json!("create");
        item["detail"] = json!("projection will be created");
        return (item, Some(rendered));
    }
    let (existing_meta, existing_body) = read_projection(&proj_path);
    let Some(meta) = existing_meta else {
        item["status"] = json!("unmanaged");
        item["action"] = json!(if force { "update" } else { "conflict" });
        item["detail"] = json!("existing projection is not managed by Brigade");
        return (item, Some(rendered));
    };
    item["managed"] = json!(true);
    item["metadata"] = meta.clone();
    let existing_proj_fp = meta
        .get("projection_fingerprint")
        .and_then(Value::as_str)
        .unwrap_or("");
    let actual_proj_fp = text_hash(existing_body.as_deref().unwrap_or(""));
    item["actual_projection_fingerprint"] = json!(actual_proj_fp);
    if existing_proj_fp != actual_proj_fp {
        item["status"] = json!("conflicted");
        item["action"] = json!(if force { "update" } else { "conflict" });
        item["detail"] = json!("managed projection has local edits");
        return (item, Some(rendered));
    }
    if meta.get("source_fingerprint").and_then(Value::as_str) == Some(source_fp.as_str())
        && existing_proj_fp == proj_fp
    {
        item["status"] = json!("current");
        item["action"] = json!("skip");
        item["detail"] = json!("projection is current");
        return (item, Some(rendered));
    }
    item["status"] = json!("stale");
    item["action"] = json!("update");
    item["detail"] = json!("projection will be updated");
    (item, Some(rendered))
}

fn run_defaults(target: &Path, dry_run: bool, force: bool) -> (u8, Value) {
    let path = config_path(target);
    if !path_confined_no_symlinks(target, &path) {
        return (
            1,
            json!({
                "target": target.display().to_string(),
                "config_path": path.display().to_string(),
                "valid": false,
                "errors": [format!(
                    "refusing to read tool catalog outside workspace via symlink: {}",
                    path.display()
                )],
                "dry_run": dry_run,
                "force": force,
                "created": false,
                "added": [],
                "updated": [],
                "skipped": [],
                "conflicts": [],
            }),
        );
    }
    let entries = match read_tool_entries(&path) {
        Ok(e) => e,
        Err(errors) => {
            return (
                1,
                json!({
                    "target": target.display().to_string(),
                    "config_path": path.display().to_string(),
                    "valid": false,
                    "errors": errors,
                    "dry_run": dry_run,
                    "force": force,
                    "created": false,
                    "added": [],
                    "updated": [],
                    "skipped": [],
                    "conflicts": [],
                }),
            );
        }
    };
    let scope = projection_scope(target);
    let defaults = default_tools(scope.as_ref());
    let mut existing_by_id: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, e) in entries.iter().enumerate() {
        existing_by_id.insert(e.id.clone(), idx);
    }
    let mut merged = entries;
    let mut added = Vec::new();
    let mut updated = Vec::new();
    let mut skipped = Vec::new();
    let mut conflicts = Vec::new();
    for def in &defaults {
        match existing_by_id.get(&def.id).copied() {
            None => {
                merged.push(def.clone());
                added.push(def.id.clone());
            }
            Some(idx) => {
                let existing = &merged[idx];
                let existing_src = existing.source_path.as_deref().unwrap_or("");
                let default_src = def.source_path.as_deref().unwrap_or("");
                if force || existing_src == default_src {
                    if existing.to_value() == def.to_value() {
                        skipped.push(def.id.clone());
                    } else {
                        merged[idx] = def.clone();
                        updated.push(def.id.clone());
                    }
                } else {
                    conflicts.push(json!({
                        "tool_id": def.id,
                        "existing_source_path": existing_src,
                        "default_source_path": default_src,
                        "detail": "existing tool id uses a different source_path",
                    }));
                }
            }
        }
    }
    let created = !path.exists();
    let mut errors: Vec<String> = Vec::new();
    if !dry_run {
        for def in &defaults {
            let src_path = target.join("tools").join(format!("{}.md", def.id));
            if !path_confined_no_symlinks(target, &src_path) {
                errors.push(format!(
                    "refusing to read/write tool source outside workspace via symlink: {}",
                    src_path.display()
                ));
            }
        }
    }
    if !dry_run && conflicts.is_empty() && errors.is_empty() {
        if !path_confined_no_symlinks(target, &path) {
            errors.push(format!(
                "refusing to write tool catalog outside workspace via symlink: {}",
                path.display()
            ));
        } else {
            match format_tool_entries(&merged) {
                Err(err) => errors.push(err),
                Ok(rendered) => {
                    let mut can_write = true;
                    if let Some(parent) = path.parent() {
                        if let Err(err) = std::fs::create_dir_all(parent) {
                            errors.push(format!("failed to create {}: {err}", parent.display()));
                            can_write = false;
                        }
                    }
                    if can_write && !path_confined_no_symlinks(target, &path) {
                        errors.push(format!(
                            "refusing to write tool catalog outside workspace via symlink: {}",
                            path.display()
                        ));
                        can_write = false;
                    }
                    if can_write {
                        if let Err(err) = std::fs::write(&path, rendered) {
                            errors.push(format!("failed to write {}: {err}", path.display()));
                        }
                    }
                }
            }
        }
    }
    let mut source_results = Vec::new();
    let mut source_created_count = 0usize;
    let mut source_skipped_count = 0usize;
    for def in &defaults {
        let rel = format!("tools/{}.md", def.id);
        let src_path = target.join(&rel);
        if !path_confined_no_symlinks(target, &src_path) {
            errors.push(format!(
                "refusing to read/write tool source outside workspace via symlink: {}",
                src_path.display()
            ));
            source_results.push(json!({
                "tool_id": def.id,
                "path": src_path.display().to_string(),
                "action": "error",
                "detail": "tool source escapes workspace via symlink",
            }));
            continue;
        }
        if src_path.is_file() {
            source_skipped_count += 1;
            source_results.push(json!({
                "tool_id": def.id,
                "path": src_path.display().to_string(),
                "action": "skip",
            }));
        } else if !dry_run && conflicts.is_empty() {
            if !errors.is_empty() {
                source_results.push(json!({
                    "tool_id": def.id,
                    "path": src_path.display().to_string(),
                    "action": "skip",
                    "detail": "tool catalog failed validation; sources not written",
                }));
                continue;
            }
            let mut write_error: Option<String> = None;
            if !path_confined_no_symlinks(target, &src_path) {
                write_error = Some(format!(
                    "refusing to write tool source outside workspace via symlink: {}",
                    src_path.display()
                ));
            } else {
                if let Some(parent) = src_path.parent() {
                    if let Err(err) = std::fs::create_dir_all(parent) {
                        write_error = Some(format!("failed to create {}: {err}", parent.display()));
                    }
                }
                if write_error.is_none() && !path_confined_no_symlinks(target, &src_path) {
                    write_error = Some(format!(
                        "refusing to write tool source outside workspace via symlink: {}",
                        src_path.display()
                    ));
                }
                if write_error.is_none() {
                    if let Err(err) = std::fs::write(&src_path, default_source_text(&def.id)) {
                        write_error =
                            Some(format!("failed to write {}: {err}", src_path.display()));
                    }
                }
            }
            if let Some(err) = write_error {
                errors.push(err.clone());
                source_results.push(json!({
                    "tool_id": def.id,
                    "path": src_path.display().to_string(),
                    "action": "error",
                    "detail": err,
                }));
            } else {
                source_created_count += 1;
                source_results.push(json!({
                    "tool_id": def.id,
                    "path": src_path.display().to_string(),
                    "action": "create",
                }));
            }
        } else {
            source_results.push(json!({
                "tool_id": def.id,
                "path": src_path.display().to_string(),
                "action": "would_create",
            }));
        }
    }
    let valid = conflicts.is_empty() && errors.is_empty();
    let payload = json!({
        "target": target.display().to_string(),
        "config_path": path.display().to_string(),
        "valid": valid,
        "errors": errors,
        "dry_run": dry_run,
        "force": force,
        "created": created,
        "added": added,
        "updated": updated,
        "skipped": skipped,
        "conflicts": conflicts,
        "sources": source_results,
        "source_created_count": source_created_count,
        "source_skipped_count": source_skipped_count,
        "tool_count": merged.len(),
        "default_count": defaults.len(),
        "projection_scope": scope.map(|s| s.into_iter().collect::<Vec<_>>()),
        "gitignore": "skipped",
        "next_command": "brigade tools apply --target . --all",
    });
    (if valid { 0 } else { 1 }, payload)
}

fn run_apply(target: &Path, dry_run: bool, force: bool) -> (u8, Value) {
    let path = config_path(target);
    let (tools, errors) = if !path_confined_no_symlinks(target, &path) {
        (
            Vec::new(),
            vec![format!(
                "refusing to read tool catalog outside workspace via symlink: {}",
                path.display()
            )],
        )
    } else {
        match read_tool_entries(&path) {
            Ok(t) => (t, Vec::new()),
            Err(e) => (Vec::new(), e),
        }
    };
    let generated_at = utc_now_iso_z();
    let mut applied = Vec::new();
    let mut skipped = Vec::new();
    let mut conflicts = Vec::new();
    for tool in tools.iter().filter(|t| t.enabled) {
        for harness in &tool.supported_harnesses {
            let (mut item, rendered) = projection_item(target, tool, harness, &generated_at, force);
            let action = item
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("skip")
                .to_string();
            if action == "conflict" {
                conflicts.push(item);
                continue;
            }
            if action != "create" && action != "update" {
                skipped.push(item);
                continue;
            }
            if dry_run {
                item["dry_run"] = json!(true);
                applied.push(item);
                continue;
            }
            if let (Some(p_str), Some(content)) = (
                item.get("projection_path").and_then(Value::as_str),
                rendered,
            ) {
                let proj_path = Path::new(p_str);
                if !path_confined_no_symlinks(target, proj_path) {
                    item["status"] = json!("error");
                    item["detail"] = json!("projection path escapes target via symlink");
                    conflicts.push(item);
                    continue;
                }
                if let Some(parent) = proj_path.parent() {
                    if let Err(err) = std::fs::create_dir_all(parent) {
                        item["status"] = json!("error");
                        item["detail"] = json!(format!("mkdir failed: {err}"));
                        conflicts.push(item);
                        continue;
                    }
                }
                if !path_confined_no_symlinks(target, proj_path) {
                    item["status"] = json!("error");
                    item["detail"] = json!("projection path escapes target via symlink");
                    conflicts.push(item);
                    continue;
                }
                if let Err(err) = std::fs::write(proj_path, content) {
                    item["status"] = json!("error");
                    item["detail"] = json!(format!("write failed: {err}"));
                    conflicts.push(item);
                    continue;
                }
            }
            applied.push(item);
        }
    }
    let ok = errors.is_empty() && conflicts.is_empty();
    let payload = json!({
        "target": target.display().to_string(),
        "config_path": path.display().to_string(),
        "valid": errors.is_empty(),
        "errors": errors,
        "tool_id": Value::Null,
        "all": true,
        "dry_run": dry_run,
        "force": force,
        "applied": applied,
        "skipped": skipped,
        "conflicts": conflicts,
        "applied_count": applied.len(),
        "skipped_count": skipped.len(),
        "conflict_count": conflicts.len(),
    });
    (if ok { 0 } else { 1 }, payload)
}

pub(crate) fn tool_health(target: &Path) -> Value {
    let path = config_path(target);
    let (tools, errors) = if !path_confined_no_symlinks(target, &path) {
        (
            Vec::new(),
            vec![format!(
                "refusing to read tool catalog outside workspace via symlink: {}",
                path.display()
            )],
        )
    } else {
        match read_tool_entries(&path) {
            Ok(t) => (t, Vec::new()),
            Err(e) => (Vec::new(), e),
        }
    };
    let generated_at = utc_now_iso_z();
    let mut issues = Vec::new();
    let enabled_tools: Vec<&ToolEntry> = tools.iter().filter(|t| t.enabled).collect();
    if !errors.is_empty() {
        issues.push(json!({
            "status": "warn",
            "name": "tool_config",
            "issue_type": "config",
            "detail": errors.join("; "),
        }));
    }
    for tool in &enabled_tools {
        if let Some(ref sp) = tool.source_path {
            let src = resolve_rel_path(target, Some(sp));
            if let Some(ref src_path) = src {
                if !path_confined_no_symlinks(target, src_path) {
                    issues.push(json!({
                        "status": "warn",
                        "tool_id": tool.id,
                        "issue_type": "invalid_source",
                        "detail": format!("source path escapes target: {sp}"),
                    }));
                    continue;
                }
            }
            if src.as_ref().is_none_or(|p| !p.is_file()) {
                issues.push(json!({
                    "status": "warn",
                    "tool_id": tool.id,
                    "issue_type": "missing_source",
                    "detail": format!("missing source: {sp}"),
                }));
            }
        }
        for harness in &tool.supported_harnesses {
            let (item, _) = projection_item(target, tool, harness, &generated_at, false);
            let status = item
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("missing");
            if matches!(
                status,
                "missing" | "stale" | "conflicted" | "unmanaged" | "invalid"
            ) {
                issues.push(json!({
                    "status": "warn",
                    "tool_id": tool.id,
                    "harness": harness,
                    "issue_type": format!("{status}_projection"),
                    "detail": item.get("detail").and_then(Value::as_str).unwrap_or(""),
                }));
            }
        }
    }
    json!({
        "valid": errors.is_empty(),
        "tool_count": enabled_tools.len(),
        "issue_count": issues.len(),
        "top_issue": issues.first().cloned().unwrap_or(Value::Null),
        "sync_plan": Value::Null,
    })
}

pub(crate) fn sync_tools_json(target: &Path, dry_run: bool, force: bool) -> (u8, Value) {
    let (defaults_rc, defaults_payload) = run_defaults(target, dry_run, force);
    if defaults_rc != 0 {
        let payload = json!({
            "target": target.display().to_string(),
            "dry_run": dry_run,
            "force": force,
            "defaults": defaults_payload,
            "apply": {"applied_count": 0, "skipped_count": 0, "conflict_count": 0},
            "tool_health": {
                "valid": false,
                "tool_count": Value::Null,
                "issue_count": Value::Null,
                "top_issue": Value::Null,
                "sync_plan": Value::Null,
            },
            "projection_paths": [],
            "status": "warn",
        });
        return (1, payload);
    }
    let (apply_rc, apply_payload) = run_apply(target, dry_run, force);
    let health = tool_health(target);
    let issue_count = health
        .get("issue_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let ok = apply_rc == 0 && (dry_run || issue_count == 0);
    let mut projection_paths = Vec::new();
    for key in ["applied", "skipped"] {
        if let Some(arr) = apply_payload.get(key).and_then(Value::as_array) {
            for item in arr {
                if let Some(p) = item.get("projection_path").and_then(Value::as_str) {
                    projection_paths.push(json!(p));
                }
            }
        }
    }
    let payload = json!({
        "target": target.display().to_string(),
        "dry_run": dry_run,
        "force": force,
        "defaults": defaults_payload,
        "apply": apply_payload,
        "tool_health": health,
        "projection_paths": projection_paths,
        "status": if ok { "ok" } else { "warn" },
    });
    (if ok { 0 } else { 1 }, payload)
}

pub(crate) fn run_sync_tools(
    raw_target: &Path,
    dry_run: bool,
    force: bool,
    json_output: bool,
) -> CommandOutcome {
    let target =
        std::fs::canonicalize(expand_user(raw_target)).unwrap_or_else(|_| expand_user(raw_target));
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }
    let (code, payload) = sync_tools_json(&target, dry_run, force);
    if json_output {
        return CommandOutcome {
            exit_code: code,
            stdout: Some(json_pretty(&payload)),
            stderr: None,
        };
    }
    let mut lines = vec![format!("operator sync-tools: {}", target.display())];
    if !payload["defaults"]["valid"].as_bool().unwrap_or(false) {
        lines.push("defaults: failed".to_string());
        if let Some(errs) = payload["defaults"]["errors"].as_array() {
            for e in errs.iter().filter_map(Value::as_str) {
                lines.push(format!("error: {e}"));
            }
        }
        if let Some(confs) = payload["defaults"]["conflicts"].as_array() {
            for c in confs {
                lines.push(format!(
                    "- conflict: {} {}",
                    c["tool_id"].as_str().unwrap_or(""),
                    c["detail"].as_str().unwrap_or("")
                ));
            }
        }
        return CommandOutcome {
            exit_code: code,
            stdout: Some(lines.join("\n")),
            stderr: None,
        };
    }
    lines.push(format!(
        "dry_run: {}",
        if dry_run { "True" } else { "False" }
    ));
    lines.push(format!("force: {}", if force { "True" } else { "False" }));
    lines.push(format!(
        "defaults_added: {}",
        payload["defaults"]["added"].as_array().map_or(0, Vec::len)
    ));
    lines.push(format!(
        "defaults_updated: {}",
        payload["defaults"]["updated"]
            .as_array()
            .map_or(0, Vec::len)
    ));
    lines.push(format!(
        "applied: {}",
        payload["apply"]["applied_count"].as_u64().unwrap_or(0)
    ));
    lines.push(format!(
        "skipped: {}",
        payload["apply"]["skipped_count"].as_u64().unwrap_or(0)
    ));
    lines.push(format!(
        "conflicts: {}",
        payload["apply"]["conflict_count"].as_u64().unwrap_or(0)
    ));
    lines.push(format!(
        "tool_issues: {}",
        payload["tool_health"]["issue_count"]
            .as_u64()
            .map_or_else(|| "None".to_string(), |n| n.to_string())
    ));
    if let Some(applied) = payload["apply"]["applied"].as_array() {
        let verb = if dry_run { "would_write" } else { "wrote" };
        for item in applied {
            lines.push(format!(
                "- {verb}: {} {} {}",
                item["tool_id"].as_str().unwrap_or(""),
                item["harness"].as_str().unwrap_or(""),
                item["projection_path"].as_str().unwrap_or("")
            ));
        }
    }
    if let Some(confs) = payload["apply"]["conflicts"].as_array() {
        for item in confs {
            lines.push(format!(
                "- conflict: {} {} {}",
                item["tool_id"].as_str().unwrap_or(""),
                item["harness"].as_str().unwrap_or(""),
                item["detail"].as_str().unwrap_or("")
            ));
        }
    }
    if let Some(top) = payload["tool_health"]["top_issue"].as_object() {
        lines.push(format!(
            "top_issue: {}/{}: {}",
            top.get("tool_id").and_then(Value::as_str).unwrap_or("None"),
            top.get("issue_type")
                .and_then(Value::as_str)
                .unwrap_or("None"),
            top.get("detail").and_then(Value::as_str).unwrap_or("")
        ));
    }
    CommandOutcome {
        exit_code: code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}
